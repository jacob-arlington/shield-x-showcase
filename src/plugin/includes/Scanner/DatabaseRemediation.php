<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter,WordPress.DB.SlowDBQuery.slow_db_query_meta_key,WordPress.DB.SlowDBQuery.slow_db_query_meta_value,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.I18n.NonSingularStringLiteralText -- Database remediation operates on plugin-owned dynamic backup SQL and storage folders after capability and nonce checks.

use ShieldX\Storage\FileStorage;
use ShieldX\Security\RateLimitRecoveryMetadata;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Core\RequestCache;
use ShieldX\Security\AuditLogger;
use ShieldX\Maintenance\BackupScope;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\SetupFieldDiff;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\Json;
use ShieldX\Support\PrivateStoragePath;

final class DatabaseRemediation
{
    public const REMOTE_COMPONENT = 'database.repair';
    private const MAX_UNSERIALIZE_BYTES = 1048576;
    private const MAX_REPAIR_SCOPE_BYTES = 4194304;
    private const MAX_REPAIR_BACKUP_BYTES = 6291456;
    private const AUTOLOAD_BACKUP_FORMAT = 'shieldx-db-autoload-v1';
    private const CONTENT_BACKUP_FORMAT = 'shieldx-db-content-v1';

    private const AUTOLOAD_DISABLE_EXACT_ALLOWLIST = [
        'rewrite_rules',
        'dashboard_widget_options',
        'recently_activated',
        'uninstall_plugins',
    ];

    private const AUTOLOAD_DISABLE_PREFIX_ALLOWLIST = [
        '_transient_',
        '_site_transient_',
        'transient_',
        'site_transient_',
        'rss_',
        'cache_',
        'cached_',
    ];

    private const AUTOLOAD_DISABLE_CONTAINS_ALLOWLIST = [
        '_cache',
        'cache_',
        '_cached_',
    ];

    /** @var object|null */
    private $wpdb;

    /** @var ScanRepository */
    private $repository;

    /** @var FileStorage */
    private $storage;

    /** @var bool */
    private $rateMutationGuardActive = false;

    /** @var callable */
    private $rateMutationGuard;

    public function __construct($wpdb, ScanRepository $repository, FileStorage $storage, ?callable $rateMutationGuard = null)
    {
        $this->wpdb = $wpdb;
        $this->repository = $repository;
        $this->storage = $storage;
        $this->rateMutationGuard = $rateMutationGuard ?: static function (callable $operation) {
            return TargetedMutationFence::withRecoveryBroadMutation(static function () use ($operation) {
                return TargetedMutationFence::fromWordPress()->withMutation($operation);
            });
        };
    }

    public static function fromWordPress(): self
    {
        global $wpdb;

        return new self($wpdb, ScanRepository::fromWordPress(), FileStorage::fromWordPress());
    }

    /**
     * @return array<string,mixed>
     */
    public function previewIssue(string $threatId, bool $includeFingerprint = false): array
    {
        $issue = $this->repository->issueByThreatId($threatId);
        if (!$issue) {
            return ['ok' => false, 'error' => $this->text('Database issue was not found.')];
        }

        $issueStatus = (string) ($issue['status'] ?? 'active');
        $target = $this->targetFromIssue($issue);
        if (!$target) {
            return ['ok' => false, 'error' => $this->text('This scanner issue is not a database finding.')];
        }

        $row = $this->readTarget($target);
        if (!$row) {
            $readError = $this->lastDatabaseError();
            if ($readError !== '') {
                return [
                    'ok' => false,
                    'error' => $this->text('SHIELD-X could not read the database row for review. The finding was left open.'),
                    'issue' => $issue,
                    'target' => $target,
                ];
            }

            $reviewIssue = $issue;
            if ($issueStatus === 'active') {
                $reviewIssue['status'] = 'resolved';
            }

            return [
                'ok' => true,
                'issue' => $reviewIssue,
                'target' => $target,
                'row' => $this->missingTargetReviewRow($issue, $target),
                'actions' => [],
                'resolved' => true,
                'stale' => true,
                'notice' => $this->text('The database row is no longer present. SHIELD-X kept the last finding evidence below; run a recheck to close this finding after the exact row is inspected.'),
                'history' => $this->backupsForPath((string) ($issue['affected_path'] ?? ''), 5),
            ];
        }

        $preview = [
            'ok' => true,
            'issue' => $issue,
            'target' => $target,
            'row' => $this->redactedRow($row),
            'actions' => $issueStatus === 'active' ? $this->availableActions($issue, $target) : [],
            'resolved' => $issueStatus !== 'active',
            'history' => $this->backupsForPath((string) ($issue['affected_path'] ?? ''), 5),
        ];
        if ($includeFingerprint) {
            $preview['review_fingerprint'] = $this->reviewFingerprint($issue, $target, $row);
        }
        return $preview;
    }

    /**
     * @param array<string,mixed> $issue
     * @param array<string,string> $target
     * @return array<string,mixed>
     */
    private function missingTargetReviewRow(array $issue, array $target): array
    {
        return [
            'state' => $this->text('Database row no longer exists'),
            'target' => (string) ($target['path'] ?? ''),
            'kind' => (string) ($target['kind'] ?? ''),
            'id' => (string) ($target['id'] ?? ''),
            'last_recorded_rule' => (string) ($issue['rule_id'] ?? ''),
            'last_recorded_description' => (string) ($issue['description'] ?? ''),
            'last_detected' => (string) ($issue['last_detected'] ?? ''),
        ];
    }

    private function reviewFingerprint(array $issue, array $target, array $row): string
    {
        return hash_hmac('sha256', serialize([$issue['threat_id'], $issue['rule_id'] ?? '', $issue['type'] ?? '', $target, $row]), wp_salt('auth'));
    }

    /** @return array{ok:bool,message:string,path:string} */
    public function remediate(string $threatId, string $action, int $userId = 0, string $nonceAction = 'shieldx_remediate_db_issue', string $nonce = '', string $fingerprint = ''): array
    {
        $guardError = $this->adminWriteGuard($nonceAction, $nonce);
        if ($guardError !== '') {
            return $this->result(false, $guardError);
        }

        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return $this->result(false, $this->text('Database repair is unavailable while targeted backup coverage for its records is being prepared.'));
        }

        $issue = $this->repository->issueByThreatId($threatId);
        if (!$issue) {
            return $this->result(false, $this->text('Database issue was not found.'));
        }

        if ((string) ($issue['status'] ?? 'active') !== 'active') {
            return $this->result(false, $this->text('This database issue is already resolved.'), (string) ($issue['affected_path'] ?? ''));
        }

        $target = $this->targetFromIssue($issue);
        if (!$target) {
            return $this->result(false, $this->text('This scanner issue is not a database finding.'));
        }

        $action = $this->normalizeAction($action);
        $sharedError = $this->sharedTableError($action);
        if ($sharedError !== '') {
            return $this->result(false, $sharedError, (string) ($issue['affected_path'] ?? ''));
        }
        $allowed = array_column($this->availableActions($issue, $target), 'id');
        if (!in_array($action, $allowed, true)) {
            return $this->result(false, $this->text('This action is not available for that database finding.'), (string) ($issue['affected_path'] ?? ''));
        }
        if ($fingerprint !== '' && (!defined('WPINC') || !in_array($action, ['sanitize_post', 'sanitize_postmeta', 'sanitize_comment', 'sanitize_option', 'disable_autoload'], true))) {
            return $this->result(false, $this->text('This repair cannot verify a reviewed row.'));
        }
        if ($action === 'disable_autoload') {
            return $this->remediateAutoload($issue, $target, $userId, $fingerprint);
        }
        if ($action === 'accept_baseline') {
            return $this->acceptBaseline($issue, $target, $userId);
        }
        if (defined('WPINC') && TargetedDatabaseRepair::supports($action)) {
            return $this->remediateContent($issue, $target, $action, $userId, $fingerprint);
        }

        $row = $this->readTarget($target);
        if (!$row) {
            return $this->result(false, $this->text('Database row was not found.'), (string) ($issue['affected_path'] ?? ''));
        }

        $rateTarget = false;
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            try {
                $rateTarget = $action === 'sanitize_option' && $this->isRateSettingsRow($target, $row);
            } catch (\Throwable $error) {
                return $this->result(false, $this->text('SHIELD-X could not verify the target option safely.'), (string) ($issue['affected_path'] ?? ''));
            }
        }

        if ($rateTarget && !$this->rateMutationGuardActive) {
            try {
                return ($this->rateMutationGuard)(function () use ($threatId, $action, $userId, $nonceAction, $nonce): array {
                    $this->rateMutationGuardActive = true;
                    try {
                        return $this->remediate($threatId, $action, $userId, $nonceAction, $nonce);
                    } finally {
                        $this->rateMutationGuardActive = false;
                    }
                });
            } catch (\Throwable $error) {
                return $this->result(false, $this->text('SHIELD-X could not verify its recovery interlock for this option.'), (string) ($issue['affected_path'] ?? ''));
            }
        }

        $transactionSafetyError = $this->transactionSafetyError($target, $action);
        if ($transactionSafetyError !== '') {
            return $this->result(false, $transactionSafetyError, (string) ($issue['affected_path'] ?? ''));
        }

        $backup = [];
        $requiresLockedTargetRead = $action === 'delete_cron_hook' || $rateTarget;
        if (!$requiresLockedTargetRead) {
            $backup = $this->backup($issue, $target, $row, $action, $userId);
            if (empty($backup['backup_id'])) {
                return $this->result(false, $this->text('SHIELD-X could not create a secure remediation backup.'), (string) ($issue['affected_path'] ?? ''));
            }
        }

        $ok = false;

        $transactionStarted = $this->beginTransaction();
        if (!$transactionStarted) {
            return $this->result(false, $this->text('SHIELD-X could not start a database transaction for remediation.'), (string) ($issue['affected_path'] ?? ''));
        }

        try {
            if ($requiresLockedTargetRead) {
                $row = $this->readTargetForUpdate($target);
                if (!$row) {
                    $this->rollbackTransaction($transactionStarted);

                    return $this->result(false, $this->text('Database row was not found.'), (string) ($issue['affected_path'] ?? ''));
                }

                if ($rateTarget && !$this->isRateSettingsRow($target, $row)) {
                    throw new \RuntimeException('The target option changed during remediation.');
                }

                $backup = $this->backup($issue, $target, $row, $action, $userId);
                if (empty($backup['backup_id'])) {
                    $this->rollbackTransaction($transactionStarted);

                    return $this->result(false, $this->text('SHIELD-X could not create a secure remediation backup.'), (string) ($issue['affected_path'] ?? ''));
                }
            }

            if ($action === 'sanitize_option') {
                $ok = $this->sanitizeOption($target, $row, $rateTarget);
            } elseif ($action === 'delete_cron_hook') {
                $ok = $this->deleteCronHook($target, $row);
            } elseif ($action === 'sanitize_post') {
                $ok = $this->sanitizePost($target, $row);
            } elseif ($action === 'sanitize_postmeta') {
                $ok = $this->sanitizePostMeta($target, $row);
            } elseif ($action === 'sanitize_comment') {
                $ok = $this->sanitizeComment($target, $row);
            } elseif ($action === 'flag_admin') {
                $ok = $this->flagAdminUser($target, $issue, $userId);
            }

            if (!$ok) {
                $this->rollbackTransaction($transactionStarted);

                return $this->result(false, $this->text('SHIELD-X could not update that database row.'), (string) ($issue['affected_path'] ?? ''));
            }

            $this->resolveRemediatedIssues($issue, $target, $action, $userId);
            $this->commitTransaction($transactionStarted);
        } catch (\Throwable $error) {
            $this->rollbackTransaction($transactionStarted);

            return $this->result(false, $this->text('SHIELD-X could not update that database row.'), (string) ($issue['affected_path'] ?? ''));
        }

        if ($rateTarget) {
            $this->invalidateRateSettingsCache();
        }
        $recheck = $this->runRecheckForPaths($this->recheckPathsForTarget($target));

        return $this->result(true, sprintf($this->text('Database remediation completed. Backup: %s'), (string) ($backup['backup_id'] ?? '')), (string) ($issue['affected_path'] ?? ''), [
            'backup_id' => (string) ($backup['backup_id'] ?? ''),
            'recheck' => $recheck,
        ]);
    }

    /** Record the reviewed value as the new baseline. The database row itself is not changed. */
    private function acceptBaseline(array $issue, array $target, int $userId): array
    {
        $path = $target['path'];
        if (!$this->databaseScanner()->acceptCurrentState($path, (string) ($issue['description'] ?? '') . "\n" . (string) ($issue['evidence'] ?? ''))) {
            return $this->result(false, $this->text('The current state was not accepted because it changed after this finding was recorded, or because it could not be read. Recheck the finding, review it, and try again.'), $path);
        }
        (new AuditLogger($this->storage))->warning('scanner.baseline_accepted', [
            'user_id' => $userId,
            'rule_id' => (string) ($issue['rule_id'] ?? ''),
            'path' => $path,
            'threat_id' => (string) ($issue['threat_id'] ?? ''),
        ]);
        $notice = $this->text('The current state was accepted as the new baseline. Later changes will be reported again.');

        return $this->result(true, $notice, $path, [
            'remediation_notice' => $notice,
            'recheck' => $this->runRecheckForPaths($this->recheckPathsForTarget($target)),
        ]);
    }

    private function remediateContent(array $issue, array $target, string $action, int $userId, string $fingerprint = ''): array
    {
        $path = $target['path'];
        $id = '';
        $backup = null;
        $lock = null;
        $rawPolicy = get_option(RestorePointSettings::OPTION_NAME, []);
        $protect = (new RestorePointSettings(is_array($rawPolicy) ? $rawPolicy : []))->enabled();
        $remoteReceipt = null;
        try {
            $remote = $protect && BackupStorageSettings::fromWordPress()->usesGoogle();
            $editor = new TargetedDatabaseRepair($this->wpdb);
            $changed = $editor->transaction($action, function () use ($editor, $issue, $target, $action, $userId, $protect, $remote, &$remoteReceipt, &$backup, &$id, &$lock, $fingerprint): bool {
                $row = $editor->readLocked($action, $target);
                if ($fingerprint !== '' && (!$protect || !hash_equals($fingerprint, $this->reviewFingerprint($issue, $target, $this->readTarget($target) ?: [])))) {
                    throw new \RuntimeException('The reviewed row or backup policy changed.');
                }
                $flag = $action === 'flag_admin';
                $change = $flag ? $this->planReviewFlag($row['flag'], $issue, $userId) : $this->planTargetedRepair($editor, $action, $target, $row);
                if ($change === null) {
                    return false;
                }
                $findings = $editor->findingsLocked($action, $target['path']);
                if (!isset($findings[$issue['threat_id']])) {
                    throw new \RuntimeException('The scanner finding changed before repair.');
                }
                // A review flag annotates an open finding without resolving it.
                $plan = $change['scope'] + ['target' => $target, 'findings' => $flag ? [] : $findings];
                $fields = $flag ? $change['labels'] : array_merge($change['labels'], ['finding.status', 'finding.resolved_at']);
                if ($remote) {
                    $remoteReceipt = ['action' => $action, 'target' => $target, 'plan' => $plan,
                        'fields' => $fields, 'threat_id' => $issue['threat_id']];
                    return true;
                }
                if ($protect) {
                    $this->storage->ensure();
                    PrivateStoragePath::assertOutsideServedRoot($this->backupDirectory());
                    $id = bin2hex(random_bytes(8));
                    $lock = $this->lockContentBackup($id);
                    $bytes = serialize($plan);
                    if (strlen($bytes) > self::MAX_REPAIR_SCOPE_BYTES) {
                        throw new \RuntimeException('The repair exceeds the synchronous backup limit.');
                    }
                    $scope = CryptoBox::protect($bytes, $this->repairBackupSignatureKey(), $this->contentBackupContext($id));
                    if ($scope === '') {
                        throw new \RuntimeException('Could not encrypt the protected rows.');
                    }
                    $backup = [
                        'format' => self::CONTENT_BACKUP_FORMAT, 'backup_id' => $id, 'created_at' => gmdate('c'),
                        'created_by' => $userId, 'action' => $action, 'path' => $target['path'], 'threat_id' => $issue['threat_id'],
                        'rule_id' => (string) ($issue['rule_id'] ?? ''),
                        'scope_fields' => $fields, 'site_url' => site_url('/'),
                        'scope_status' => 'prepared', 'scope' => $scope,
                    ];
                    if (!$this->writeBackup($id, $backup)) {
                        throw new \RuntimeException('Could not verify the required database repair backup.');
                    }
                    $stored = $this->backupById($id);
                    $metadata = $this->readRepairBackupMetadata($id);
                    if ($stored === null || !is_array($metadata) || !$this->repairBackupMetadataIsComplete($metadata, $id)
                        || CryptoBox::reveal($stored['scope'], $this->repairBackupSignatureKey(), $this->contentBackupContext($id)) !== $bytes) {
                        throw new \RuntimeException('Could not verify the required database repair backup.');
                    }
                }
                if ($flag) {
                    $editor->writeFlag($target, $row['flag'], $plan['flag_before'], $plan['flag_after'], false);
                } else {
                    $editor->write($action, $target, $change['before'], $change['after'], $plan['findings'], $row);
                }
                return true;
            });
            if ($remoteReceipt !== null) {
                return $this->queueDatabaseRepair($remoteReceipt, $userId);
            }
        } catch (\Throwable $error) {
            return $this->result(false, $this->text('The database repair or its required targeted backup could not be completed. Review the current row before retrying.'), $path);
        }
        if (!$changed) {
            $notice = $this->text('The database fields already match the repair.');
            return $this->result(true, $notice, $path, ['remediation_notice' => $notice]);
        }
        $this->invalidateRepairedContent($target);
        if ($backup !== null) {
            $backup['scope_status'] = 'ready';
            $notice = $this->writeBackup($id, $backup)
                ? $this->text('Database repair completed with a targeted backup.')
                : $this->text('Database repair completed. Its targeted backup awaits verification against the current rows.');
        } else {
            $notice = $this->text('Database repair completed without an automatic backup because restore points were disabled.');
        }
        if (is_resource($lock)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Use a local advisory lock around the private remediation receipt.
            fclose($lock);
        }
        $extra = ['backup_id' => $id, 'remediation_notice' => $notice];
        if ($action !== 'flag_admin') {
            $extra['recheck'] = ['status' => 'clean', 'remaining_count' => 0, 'inspected_paths' => [$path], 'issues' => []];
        }
        return $this->result(true, $notice, $path, $extra);
    }

    private function planReviewFlag(?array $current, array $issue, int $userId): ?array
    {
        $payload = $this->reviewFlagData($issue, $userId);
        if ($current === null) {
            // Distinguish a flag inserted by this receipt from a later replacement.
            $payload['review_id'] = bin2hex(random_bytes(12));
        }
        $next = serialize($payload);
        if ($current !== null && $current['meta_value'] === $next) {
            return null;
        }
        return ['scope' => ['flag_before' => $current, 'flag_after' => $next], 'labels' => [TargetedDatabaseRepair::ADMIN_FLAG_KEY]];
    }

    /** Project the write separately from the persisted fields or event slots. */
    private function planTargetedRepair(TargetedDatabaseRepair $editor, string $action, array $target, array $row): ?array
    {
        $scope = [];
        if ($action === 'delete_cron_hook') {
            [$hook, $signature] = $this->cronHookTargetParts($target['id']);
            $raw = (string) $row['option_value'];
            $events = TargetedCronEvents::capture($raw, $hook, $signature);
            if ($events === []) {
                return null;
            }
            $scope = ['option_id' => $row['option_id'], 'cron_events' => $events];
            return ['scope' => $scope, 'before' => ['option_value' => $raw],
                'after' => ['option_value' => TargetedCronEvents::project($raw, $hook, $events, false)], 'labels' => ['cron.events']];
        }
        if ($action === 'sanitize_option') {
            foreach (['home', 'siteurl', 'cron'] as $name) {
                if ($editor->matchesNamedOption($name, $row)) {
                    throw new \RuntimeException('This option requires its own remediation workflow.');
                }
            }
            $raw = (string) $row['option_value'];
            $clean = $this->sanitizeStoredColumn($raw);
            $rate = $editor->matchesNamedOption(RateLimitSettings::OPTION_NAME, $row);
            if ($rate && $clean !== $raw) {
                $clean = RateLimitRecoveryMetadata::stripFromSerialized($clean);
            }
            $values = ['option_value' => $clean];
            $scope = ['option_id' => $row['option_id'], 'rate_option' => $rate];
            // A PHP reference changes several fields at once. Then the whole value is backed up and restored.
            if (!$rate && $clean !== $raw && !preg_match('~[;{][rR]:[0-9]+;~', $raw)) {
                $beforeMap = $this->canonicalOptionValue($raw);
                $afterMap = $this->canonicalOptionValue($clean);
                if ($beforeMap !== null && $afterMap !== null) {
                    $fields = SetupFieldDiff::capture($beforeMap, $afterMap);
                    if ($fields !== []) {
                        $scope['option_fields'] = $fields;
                    }
                }
            }
        } else {
            $values = $this->sanitizedContent($action, $row);
        }
        $next = array_diff_assoc($values, $row);
        $issues = $this->databaseScanner()->inspectRepairContent($target['kind'], array_replace($row, $next));
        foreach ($issues as $issue) {
            if (TargetedDatabaseRepair::protectsFinding($action, (string) $issue['type'])) {
                throw new \RuntimeException('The reviewed content still contains a scanner finding after the proposed repair.');
            }
        }
        if ($next === []) {
            return null;
        }
        $before = array_intersect_key($row, $next);
        $labels = array_keys($next);
        if (isset($scope['option_fields'])) {
            $labels = ['option_value (selected fields)'];
        } else {
            $scope += ['before' => $before, 'after' => $next];
        }
        return ['scope' => $scope, 'before' => $before, 'after' => $next, 'labels' => $labels];
    }

    private function canonicalOptionValue(string $raw): ?array
    {
        $value = $this->maybeUnserialize($raw);
        return is_array($value) && serialize($value) === $raw ? $value : null;
    }

    private function contentBackupContext(string $id, ?string $siteUrl = null): string
    {
        return self::CONTENT_BACKUP_FORMAT . '/' . $id . '/' . ($siteUrl ?? site_url('/'));
    }

    /**
     * The scope is encrypted for the address the site had when the backup was
     * made. The signed backup names that address. Earlier backups do not, so
     * also try the current address with the other scheme.
     */
    private function revealBackupScope(array $backup, string $id, bool $content): string
    {
        $current = function_exists('site_url') ? (string) site_url('/') : '';
        $addresses = is_string($backup['site_url'] ?? null) ? [$backup['site_url']]
            : [$current, (string) preg_replace('~^https~i', 'http', $current), (string) preg_replace('~^http:~i', 'https:', $current)];
        foreach (array_unique($addresses) as $address) {
            foreach (array_merge([$this->storage->baseDir()], $this->storage->earlierFolders((string) ($backup['created_at'] ?? ''))) as $folder) {
                $bytes = CryptoBox::reveal((string) ($backup['scope'] ?? ''), $this->repairBackupSignatureKey($folder),
                    $content ? $this->contentBackupContext($id, $address) : $this->autoloadBackupContext($id, $address));
                if ($bytes !== '') {
                    return $bytes;
                }
            }
        }

        return '';
    }

    private function queueDatabaseRepair(array $receipt, int $userId): array
    {
        $id = RemoteSettingsSave::queueDatabaseRepair($receipt, $userId);
        $notice = $this->text('The database repair is waiting for its required backup.');
        return $this->result(true, $notice, $receipt['target']['path'], ['backup_job_id' => $id, 'review_threat_id' => $receipt['threat_id']]);
    }

    /** The authenticated manifest exposes row identities and fields without their values. */
    public static function remoteBackupScope(array $receipt): array
    {
        $stored = $receipt['plan'];
        $findings = $receipt['action'] === 'disable_autoload'
            ? (isset($stored['finding']['id']) ? [$stored['finding']['id']] : [])
            : array_keys($stored['findings']);
        $fields = $receipt['fields'];
        if (isset($stored['option_fields'])) {
            $paths = array_map(static function (array $field): string {
                return 'option_value.' . implode('.', $field['path']);
            }, $stored['option_fields']);
            $fields = array_merge($paths, array_values(array_diff($fields, ['option_value (selected fields)'])));
        }
        return ['path' => $receipt['target']['path'], 'action' => $receipt['action'], 'fields' => $fields, 'findings' => $findings];
    }

    public static function validateRemoteReceipt(array $manifest, array $component): void
    {
        if (($manifest['setup_mode'] ?? '') !== RestorePointManager::DATABASE_REPAIR
            || ($manifest['scope_file_targets'] ?? null) !== []
            || !in_array($component['status'] ?? '', ['attempted', 'completed'], true)
            || ($component['intent'] ?? null) !== ['applied' => true]
            || !is_array($component['before'] ?? null)
            || ($manifest['scope_database_repair'] ?? null) !== self::remoteBackupScope($component['before'])) {
            throw new \RuntimeException('The prepared database repair does not match its authenticated scope.');
        }
    }

    public function applyPreparedRemote(array $receipt, callable $checkpoint): void
    {
        [$action, $target, $plan] = $this->readRemotePlan($receipt);
        $issue = $this->repository->issueByThreatId($receipt['threat_id']);
        if (!is_array($issue) || ($issue['status'] ?? '') !== 'active' || $this->targetFromIssue($issue) !== $target
            || !in_array($action, array_column($this->availableActions($issue, $target), 'id'), true)) {
            throw new \RuntimeException('The reviewed database finding changed while its backup was pending.');
        }
        if ($action === 'disable_autoload') {
            $editor = new AutoloadRemediation($this->wpdb);
            $this->requireAutoloadTransactions($editor, $plan);
            $editor->assertMatches($plan);
            $checkpoint();
            if (!$editor->apply($plan)) {
                throw new \RuntimeException('The protected option or finding changed before the repair could be applied.');
            }
            return;
        }

        $editor = new TargetedDatabaseRepair($this->wpdb);
        $editor->transaction($action, function () use ($editor, $action, $target, $plan, $receipt, $checkpoint): void {
            $row = $editor->readLocked($action, $target);
            if (!isset($editor->findingsLocked($action, $target['path'])[$receipt['threat_id']])) {
                throw new \RuntimeException('The reviewed scanner finding is no longer active.');
            }
            if ($action === 'flag_admin') {
                if ($row['flag'] !== $plan['flag_before']) {
                    throw new \RuntimeException('The administrator review flag changed while its backup was pending.');
                }
                $checkpoint();
                $editor->writeFlag($target, $row['flag'], $plan['flag_before'], $plan['flag_after'], false);
                return;
            }
            $change = $this->planTargetedRepair($editor, $action, $target, $row);
            if ($change === null || $change['scope'] !== array_diff_key($plan, ['findings' => true, 'target' => true])) {
                throw new \RuntimeException('The affected database fields changed while their backup was pending.');
            }
            $editor->write($action, $target, $change['before'], $change['after'], $plan['findings'], $row, false, false, $checkpoint);
        });
        $this->invalidateRepairedContent($target);
    }

    public function restorePreparedRemote(array $receipt, bool $preflight): void
    {
        [$action, $target, $plan] = $this->readRemotePlan($receipt);
        if ($action === 'disable_autoload') {
            $editor = new AutoloadRemediation($this->wpdb);
            $this->requireAutoloadTransactions($editor, $plan);
            if ($preflight) {
                $editor->assertMatches($plan, true);
            } elseif (!$editor->apply($plan, true)) {
                throw new \RuntimeException('The affected option or finding changed after the repair.');
            }
            return;
        }
        $this->restoreContentPlan($action, $target, $plan, $preflight);
    }

    private function readRemotePlan(array $receipt): array
    {
        $action = $receipt['action'] ?? '';
        $target = $receipt['target'];
        $plan = $receipt['plan'];
        if ($this->targetFromIssue(['affected_path' => $target['path']]) !== $target) {
            throw new \RuntimeException('The protected database record cannot be identified.');
        }
        if ($action === 'disable_autoload') {
            if ($target['kind'] !== 'options' || $plan['option_name'] !== $target['id'] || $plan['path'] !== $target['path']
                || !$this->autoloadDisableAllowed($target['id'])) {
                throw new \RuntimeException('The protected autoload option cannot be verified.');
            }
        } elseif (!TargetedDatabaseRepair::supports($action) || $plan['target'] !== $target) {
            throw new \RuntimeException('The protected database repair cannot be verified.');
        }
        return [$action, $target, $plan];
    }

    /** @return resource */
    private function lockContentBackup(string $id)
    {
        if (preg_match('/^[a-f0-9]{16}$/D', $id) !== 1) {
            throw new \RuntimeException('The database backup identifier is invalid.');
        }
        $path = $this->backupDirectory() . '/' . $id . '.lock';
        // The lock is in private SHIELD-X storage and contains no recovery data.
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Use a local advisory lock around the private remediation receipt.
        $lock = is_link($path) ? false : @fopen($path, 'c+b');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            throw new \RuntimeException('Another request is using this database repair backup.');
        }
        return $lock;
    }

    private function invalidateRepairedContent(array $target): void
    {
        if ($target['kind'] === 'comments') {
            clean_comment_cache((int) $target['id']);
        } elseif ($target['kind'] === 'posts') {
            clean_post_cache((int) $target['id']);
        } elseif ($target['kind'] === 'cron' || $target['kind'] === 'options') {
            $this->invalidateOptionCache($target['kind'] === 'cron' ? 'cron' : $target['id']);
        } elseif ($target['kind'] === 'users') {
            wp_cache_delete((int) $target['id'], 'user_meta');
        } else {
            $row = $this->readTarget($target);
            if (isset($row['post_id'])) {
                wp_cache_delete((int) $row['post_id'], 'post_meta');
            }
        }
    }

    private function remediateAutoload(array $issue, array $target, int $userId, string $fingerprint = ''): array
    {
        $id = '';
        $backup = null;
        $path = $target['path'];
        try {
            $editor = new AutoloadRemediation($this->wpdb);
            $plan = $editor->plan($target['id'], $path);
            if ($plan === null) {
                $notice = $this->text('Autoload is already disabled for this option.');
                return $this->result(true, $notice, $path, ['remediation_notice' => $notice]);
            }
            $this->requireAutoloadTransactions($editor, $plan);
            $rawPolicy = get_option(RestorePointSettings::OPTION_NAME, []);
            $protect = (new RestorePointSettings(is_array($rawPolicy) ? $rawPolicy : []))->enabled();
            if ($fingerprint !== '' && (!$protect || ($plan['finding']['id'] ?? '') !== $issue['threat_id']
                || !hash_equals($fingerprint, $this->reviewFingerprint($issue, $target, $this->readTarget($target) ?: [])))) {
                throw new \RuntimeException('The reviewed option or backup policy changed.');
            }
            if ($protect) {
                $fields = $plan['finding'] === null ? ['autoload'] : ['autoload', 'finding.status', 'finding.resolved_at'];
                if (BackupStorageSettings::fromWordPress()->usesGoogle()) {
                    return $this->queueDatabaseRepair(['action' => 'disable_autoload', 'target' => $target, 'plan' => $plan,
                        'fields' => $fields, 'threat_id' => $issue['threat_id']], $userId);
                }
                $this->storage->ensure();
                PrivateStoragePath::assertOutsideServedRoot($this->backupDirectory());
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Check the local private directory for the pre-remediation backup.
                if (!is_writable($this->backupDirectory())) {
                    throw new \RuntimeException('The private autoload backup directory is read-only.');
                }
                $id = bin2hex(random_bytes(8));
                $serialized = wp_json_encode($plan);
                $scope = is_string($serialized) ? CryptoBox::protect($serialized, $this->repairBackupSignatureKey(), $this->autoloadBackupContext($id)) : '';
                if ($scope === '') {
                    throw new \RuntimeException('Could not encrypt the autoload backup.');
                }
                $backup = [
                    'format' => self::AUTOLOAD_BACKUP_FORMAT, 'backup_id' => $id, 'created_at' => gmdate('c'),
                    'created_by' => $userId, 'action' => 'disable_autoload', 'path' => $path, 'threat_id' => $issue['threat_id'],
                    'rule_id' => (string) ($issue['rule_id'] ?? ''), 'scope_fields' => $fields, 'scope_status' => 'prepared', 'scope' => $scope,
                    'site_url' => function_exists('site_url') ? site_url('/') : '',
                ];
                if (!$this->writeBackup($id, $backup) || $this->backupById($id) === null) {
                    throw new \RuntimeException('Could not verify the autoload backup.');
                }
            }
        } catch (\Throwable $error) {
            return $this->result(false, $this->text('SHIELD-X could not prepare the targeted autoload change or backup. No database rows were changed.'), $path);
        }

        try {
            $applied = $editor->apply($plan);
        } catch (\Throwable $error) {
            $applied = false;
        }
        if (!$applied) {
            return $this->result(false, $this->text('The option or its scanner finding changed before the autoload repair could be saved.'), $path);
        }
        if ($backup !== null) {
            $backup['scope_status'] = 'ready';
            if (!$this->writeBackup($id, $backup)) {
                $notice = $this->text('Autoload was disabled. The original backup is available and awaits verification.');
                return $this->result(true, $notice, $path, ['backup_id' => $id, 'remediation_notice' => $notice]);
            }
        }
        $message = $backup === null
            ? $this->text('Autoload was disabled without an automatic backup because restore points were disabled.')
            : $this->text('Autoload was disabled and backed up.');
        return $this->result(true, $message, $path, ['backup_id' => $id, 'remediation_notice' => $message]);
    }

    private function requireAutoloadTransactions(AutoloadRemediation $editor, array $plan): void
    {
        foreach ($editor->tables($plan) as $table) {
            if (strcasecmp($this->tableStorageEngine($table), 'InnoDB') !== 0) {
                throw new \RuntimeException('The targeted autoload change requires transactional tables.');
            }
        }
    }

    private function autoloadBackupContext(string $id, ?string $siteUrl = null): string
    {
        return self::AUTOLOAD_BACKUP_FORMAT . '/' . $id . '/' . ($siteUrl ?? (function_exists('site_url') ? site_url('/') : ''));
    }

    private function beginTransaction(): bool
    {
        if (!method_exists($this->wpdb, 'query')) {
            return false;
        }

        return $this->wpdb->query('START TRANSACTION') !== false;
    }

    private function commitTransaction(bool $started): void
    {
        if ($started && method_exists($this->wpdb, 'query')) {
            $this->wpdb->query('COMMIT');
        }
    }

    private function rollbackTransaction(bool $started): void
    {
        if ($started && method_exists($this->wpdb, 'query')) {
            $this->wpdb->query('ROLLBACK');
        }
    }

    /**
     * @param array<string,string> $target
     */
    private function transactionSafetyError(array $target, string $action): string
    {
        foreach ($this->transactionTargetTables($target, $action) as $table) {
            $engine = $this->tableStorageEngine($table);
            if ($engine === '') {
                return $this->text('SHIELD-X could not verify that the target database table supports rollback.');
            }

            if (!in_array(strtolower($engine), ['innodb', 'bdb'], true)) {
                return $this->text('SHIELD-X refused database remediation because the target table is not using a transactional storage engine.');
            }
        }

        return '';
    }

    /**
     * @param array<string,string> $target
     * @return array<int,string>
     */
    private function transactionTargetTables(array $target, string $action): array
    {
        unset($action);

        if ($target['kind'] === 'options' || $target['kind'] === 'cron') {
            return [(string) $this->wpdb->options];
        }

        if ($target['kind'] === 'posts') {
            return [(string) $this->wpdb->posts];
        }

        if ($target['kind'] === 'postmeta' && isset($this->wpdb->postmeta)) {
            return [(string) $this->wpdb->postmeta];
        }

        if ($target['kind'] === 'comments' && isset($this->wpdb->comments)) {
            return [(string) $this->wpdb->comments];
        }

        if ($target['kind'] === 'users' && isset($this->wpdb->usermeta)) {
            return [(string) $this->wpdb->usermeta];
        }

        return [];
    }

    private function tableStorageEngine(string $table): string
    {
        if ($table === '' || !method_exists($this->wpdb, 'prepare') || !method_exists($this->wpdb, 'get_row')) {
            return '';
        }

        $row = $this->wpdb->get_row(
            $this->wpdb->prepare('SHOW TABLE STATUS WHERE Name = %s', $table),
            defined('ARRAY_A') ? constant('ARRAY_A') : 'ARRAY_A'
        );
        if (!is_array($row)) {
            return '';
        }

        $engine = $row['Engine'] ?? ($row['engine'] ?? '');

        return is_scalar($engine) ? (string) $engine : '';
    }

    /**
     * @return array<string,mixed>
     */
    public function recheckIssue(string $threatId, string $nonceAction = 'shieldx_recheck_db_issue', string $nonce = ''): array
    {
        $guardError = $this->adminWriteGuard($nonceAction, $nonce);
        if ($guardError !== '') {
            return $this->result(false, $guardError);
        }

        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return $this->result(false, $this->text('Database recheck is unavailable while targeted backup coverage for scanner records is being prepared.'));
        }

        $issue = $this->repository->issueByThreatId($threatId);
        if (!$issue) {
            return $this->result(false, $this->text('Database issue was not found.'));
        }

        $target = $this->targetFromIssue($issue);
        if (!$target) {
            return $this->result(false, $this->text('This scanner issue is not a database finding.'));
        }

        $recheck = $this->runRecheckForPaths($this->recheckPathsForTarget($target));

        return $this->result(true, $this->recheckMessage($recheck), (string) ($issue['affected_path'] ?? ''), [
            'recheck' => $recheck,
            'threat_id' => $threatId,
        ]);
    }

    /**
     * @return array{ok:bool,message:string,path:string}
     */
    public function restoreBackup(string $backupId, int $userId = 0, string $nonceAction = 'shieldx_restore_db_backup', string $nonce = ''): array
    {
        $guardError = $this->adminWriteGuard($nonceAction, $nonce);
        if ($guardError !== '') {
            return $this->result(false, $guardError);
        }

        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return $this->result(false, $this->text('Database repair restore is unavailable while targeted backup coverage for its records is being prepared.'));
        }

        $backup = $this->backupById($backupId);
        if (!$backup) {
            return $this->result(false, $this->text('Database backup was not found or failed integrity verification.'));
        }
        $sharedError = $this->sharedTableError((string) ($backup['action'] ?? ''));
        if ($sharedError !== '') {
            return $this->result(false, $sharedError, (string) ($backup['path'] ?? ''));
        }
        if (($backup['format'] ?? '') === self::AUTOLOAD_BACKUP_FORMAT) {
            return $this->restoreAutoload($backup, $userId);
        }
        if (($backup['format'] ?? '') === self::CONTENT_BACKUP_FORMAT) {
            return $this->restoreContent($backup, $userId);
        }
        if (defined('WPINC')) {
            return $this->result(false, $this->text('This database repair backup requires manual recovery.'), (string) ($backup['path'] ?? ''));
        }

        $target = isset($backup['target']) && is_array($backup['target']) ? $backup['target'] : null;
        $row = isset($backup['row']) && is_array($backup['row']) ? $backup['row'] : null;
        if (!$target || !$row) {
            return $this->result(false, $this->text('Database backup is incomplete.'));
        }

        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true
            && ($target['kind'] ?? '') === 'options') {
            return $this->result(false, $this->text('This option repair backup cannot be restored safely as a whole row. Review the current option before restoring it manually.'), (string) ($backup['path'] ?? ''));
        }

        $ok = $this->restoreTarget($target, $row);
        if (!$ok) {
            return $this->result(false, $this->text('SHIELD-X could not restore that database backup. The target may have changed; review it before retrying.'));
        }

        $backup['restored_at'] = gmdate('c');
        $backup['restored_by'] = $userId;
        $this->writeBackup($backupId, $backup);

        return $this->result(true, $this->text('Database backup restored.'), (string) ($backup['path'] ?? ''));
    }

    private function restoreContent(array $backup, int $userId): array
    {
        $id = (string) $backup['backup_id'];
        $path = (string) $backup['path'];
        try {
            PrivateStoragePath::assertOutsideServedRoot($this->backupDirectory());
            $lock = $this->lockContentBackup($id);
            $backup = $this->backupById($id);
            $action = (string) ($backup['action'] ?? '');
            if (($backup['format'] ?? '') !== self::CONTENT_BACKUP_FORMAT || !empty($backup['restored_at']) || !TargetedDatabaseRepair::supports($action)) {
                throw new \RuntimeException('The targeted database restore is unavailable.');
            }
            $bytes = $this->revealBackupScope($backup, $id, true);
            $plan = $bytes !== '' ? unserialize($bytes, ['allowed_classes' => false]) : null;
            $target = $this->targetFromIssue(['affected_path' => $path]);
            if (!is_array($plan) || $target === null || ($plan['target'] ?? null) !== $target) {
                throw new \RuntimeException('The protected database scope could not be verified.');
            }
            $this->restoreContentPlan($action, $target, $plan, false);
        } catch (\Throwable $error) {
            return $this->result(false, $this->text('The targeted backup could not be restored. Review the affected fields and findings for later changes.'), $path);
        }
        $backup['restored_at'] = gmdate('c');
        $backup['restored_by'] = $userId;
        $backup['scope_status'] = 'restored';
        $notice = $this->writeBackup($id, $backup)
            ? $this->text('The targeted database repair backup was restored.')
            : $this->text('The database fields were restored. The backup status could not be updated.');
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Use a local advisory lock around the private remediation receipt.
        fclose($lock);
        return $this->result(true, $notice, $path, ['remediation_notice' => $notice]);
    }

    private function restoreContentPlan(string $action, array $target, array $plan, bool $preflight): void
    {
        $editor = new TargetedDatabaseRepair($this->wpdb);
        $editor->transaction($action, function () use ($editor, $action, $target, $plan, $preflight): void {
            $row = $editor->readLocked($action, $target);
            if ($action === 'flag_admin') {
                $editor->writeFlag($target, $row['flag'], $plan['flag_before'], $plan['flag_after'], true, $preflight);
                return;
            }
            if (isset($plan['option_id']) && (string) $plan['option_id'] !== (string) $row['option_id']) {
                throw new \RuntimeException('The targeted option row was replaced after the backup.');
            }
            $expected = $plan['after'] ?? ['option_value' => (string) $row['option_value']];
            $next = $plan['before'] ?? [];
            if (isset($plan['cron_events'])) {
                [$hook] = $this->cronHookTargetParts($target['id']);
                $next = ['option_value' => TargetedCronEvents::project((string) $row['option_value'], $hook, $plan['cron_events'], true)];
            } elseif (isset($plan['option_fields'])) {
                $value = $this->canonicalOptionValue((string) $row['option_value']);
                if ($value === null) {
                    throw new \RuntimeException('The stored option no longer contains its protected fields.');
                }
                $next = ['option_value' => serialize(SetupFieldDiff::restore($value, $plan['option_fields']))];
            } elseif (!empty($plan['rate_option'])) {
                $next['option_value'] = RateLimitRecoveryMetadata::stripFromSerialized($next['option_value']);
            }
            $editor->write($action, $target, $expected, $next, $plan['findings'], $row, true, $preflight);
        });
        if (!$preflight) {
            $this->invalidateRepairedContent($target);
        }
    }

    private function restoreAutoload(array $backup, int $userId): array
    {
        $id = (string) $backup['backup_id'];
        $path = (string) $backup['path'];
        try {
            PrivateStoragePath::assertOutsideServedRoot($this->backupDirectory());
            if (!empty($backup['restored_at'])) {
                throw new \RuntimeException('The targeted backup has already been restored.');
            }
            $decoded = $this->revealBackupScope($backup, $id, false);
            $plan = \ShieldX\Support\Json::decodeArray($decoded, 65536);
            if (!is_array($plan) || ($plan['path'] ?? null) !== $path || !$this->autoloadDisableAllowed((string) ($plan['option_name'] ?? ''))) {
                throw new \RuntimeException('The targeted autoload backup cannot be verified.');
            }
            $editor = new AutoloadRemediation($this->wpdb);
            $this->requireAutoloadTransactions($editor, $plan);
            if (!$editor->apply($plan, true)) {
                throw new \RuntimeException('The protected option or finding changed after the backup.');
            }
        } catch (\Throwable $error) {
            return $this->result(false, $this->text('The autoload backup could not be restored safely. Review the current option and scanner finding.'), $path);
        }
        $backup['restored_at'] = gmdate('c');
        $backup['restored_by'] = $userId;
        $backup['scope_status'] = 'restored';
        $this->writeBackup($id, $backup);
        return $this->result(true, $this->text('The targeted autoload backup was restored.'), $path);
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function recentBackups(int $limit = 8): array
    {
        $directory = $this->backupDirectory();
        if (!is_dir($directory)) {
            return [];
        }

        $files = glob($directory . '/*.json');
        if (!is_array($files)) {
            return [];
        }

        $entries = [];
        foreach ($files as $file) {
            $backupId = $this->repairBackupIdFromFilename($file);
            if ($backupId === '') {
                continue;
            }

            $stat = $this->repairBackupFileStat($file);
            if (!is_array($stat)) {
                continue;
            }

            $entries[] = [
                'backup_id' => $backupId,
                'path' => $file,
                'mtime' => max(0, (int) ($stat['mtime'] ?? 0)),
                'size' => max(0, (int) ($stat['size'] ?? 0)),
            ];
        }

        usort($entries, static function (array $left, array $right): int {
            $byModified = ((int) ($right['mtime'] ?? 0)) <=> ((int) ($left['mtime'] ?? 0));

            return $byModified !== 0
                ? $byModified
                : strcmp((string) ($right['backup_id'] ?? ''), (string) ($left['backup_id'] ?? ''));
        });

        $items = [];
        foreach (array_slice($entries, 0, max(1, min(50, $limit))) as $entry) {
            $backupId = (string) ($entry['backup_id'] ?? '');
            $metadata = $this->readRepairBackupMetadata($backupId);
            if (is_array($metadata) && $this->repairBackupMetadataIsComplete($metadata, $backupId)) {
                $metadata['backup_id'] = $backupId;
                $metadata['metadata_complete'] = true;
                $metadata['size'] = max(0, (int) ($entry['size'] ?? 0));
                $items[] = $metadata;
                continue;
            }

        }

        return $items;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    private function backupsForPath(string $path, int $limit): array
    {
        if ($path === '') {
            return [];
        }

        $items = [];
        foreach ($this->recentBackups(50) as $backup) {
            if ((string) ($backup['path'] ?? '') !== $path) {
                continue;
            }

            $items[] = $backup;
            if (count($items) >= $limit) {
                break;
            }
        }

        return $items;
    }

    /**
     * @param array<string,mixed> $issue
     * @return array<string,string>|null
     */
    private function targetFromIssue(array $issue): ?array
    {
        $path = (string) ($issue['affected_path'] ?? '');
        if (strpos($path, 'db:') !== 0) {
            return null;
        }

        $parts = explode(':', $path, 3);
        if (count($parts) !== 3 || $parts[1] === '' || $parts[2] === '') {
            return null;
        }

        return [
            'kind' => $parts[1],
            'id' => $parts[2],
            'path' => $path,
        ];
    }

    /**
     * @param array<string,string> $target
     * @return array<string,mixed>|null
     */
    private function readTarget(array $target): ?array
    {
        if (!$this->available()) {
            return null;
        }

        if ($target['kind'] === 'options' || $target['kind'] === 'cron') {
            $optionName = $target['kind'] === 'cron' ? 'cron' : $target['id'];
            return $this->row($this->wpdb->prepare(
                "SELECT option_name, option_value, autoload FROM {$this->wpdb->options} WHERE option_name = %s LIMIT 1",
                $optionName
            ));
        }

        if ($target['kind'] === 'posts') {
            return $this->row($this->wpdb->prepare(
                "SELECT ID, post_type, post_title, post_content, post_excerpt, post_status FROM {$this->wpdb->posts} WHERE ID = %d LIMIT 1",
                (int) $target['id']
            ));
        }

        if ($target['kind'] === 'postmeta' && isset($this->wpdb->postmeta)) {
            return $this->row($this->wpdb->prepare(
                "SELECT meta_id, post_id, meta_key, meta_value FROM {$this->wpdb->postmeta} WHERE meta_id = %d LIMIT 1",
                (int) $target['id']
            ));
        }

        if ($target['kind'] === 'comments' && isset($this->wpdb->comments)) {
            return $this->row($this->wpdb->prepare(
                "SELECT comment_ID, comment_post_ID, comment_author, comment_author_url, comment_content, comment_approved FROM {$this->wpdb->comments} WHERE comment_ID = %d LIMIT 1",
                (int) $target['id']
            ));
        }

        if ($target['kind'] === 'users') {
            return $this->row($this->wpdb->prepare(
                "SELECT ID, user_login, user_email, user_registered FROM {$this->wpdb->users} WHERE ID = %d LIMIT 1",
                (int) $target['id']
            ));
        }

        return null;
    }

    /**
     * @param array<string,string> $target
     * @return array<string,mixed>|null
     */
    private function readTargetForUpdate(array $target): ?array
    {
        if (!$this->available()) {
            return null;
        }

        if ($target['kind'] === 'options' || $target['kind'] === 'cron') {
            $optionName = $target['kind'] === 'cron' ? 'cron' : $target['id'];

            return $this->row($this->wpdb->prepare(
                "SELECT option_name, option_value, autoload FROM {$this->wpdb->options} WHERE option_name = %s LIMIT 1 FOR UPDATE",
                $optionName
            ));
        }

        return $this->readTarget($target);
    }

    /**
     * Compare the actual stored option name, not just a user-facing path: the
     * options table collation can make differently spelled names select one row.
     *
     * @param array<string,string> $target
     * @param array<string,mixed> $row
     */
    private function isRateSettingsRow(array $target, array $row): bool
    {
        if (($target['kind'] ?? '') !== 'options') {
            return false;
        }
        $actualName = $row['option_name'] ?? null;
        if (!is_string($actualName) || $actualName === '') {
            throw new \RuntimeException('The actual option name is unavailable.');
        }
        if (strcasecmp($actualName, RateLimitSettings::OPTION_NAME) === 0) {
            return true;
        }
        $protected = $this->readTarget(['kind' => 'options', 'id' => RateLimitSettings::OPTION_NAME, 'path' => '']);
        if ($protected === null) {
            if ($this->lastDatabaseError() !== '') {
                throw new \RuntimeException('The protected option could not be checked.');
            }
            return false;
        }
        if (!isset($protected['option_name']) || !is_string($protected['option_name'])) {
            throw new \RuntimeException('The protected option name is unavailable.');
        }
        return $actualName === $protected['option_name'];
    }

    /**
     * @param array<string,mixed> $issue
     * @param array<string,string> $target
     * @return array<int,array{id:string,label:string,tone:string}>
     */
    private function availableActions(array $issue, array $target): array
    {
        return array_values(array_filter($this->targetActions($issue, $target), function (array $item): bool {
            return $this->sharedTableError($item['id']) === '';
        }));
    }

    /** All sites of a network share the user tables, so a site administrator must not write there. */
    private function sharedTableError(string $action): string
    {
        return $action === 'flag_admin'
            ? BackupScope::sharedFilesError(function_exists('get_current_user_id') ? (int) get_current_user_id() : 0)
            : '';
    }

    /**
     * @param array<string,mixed> $issue
     * @param array<string,string> $target
     * @return array<int,array{id:string,label:string,tone:string}>
     */
    private function targetActions(array $issue, array $target): array
    {
        $ruleId = (string) ($issue['rule_id'] ?? '');

        if (DatabaseScanner::acceptsCurrentState($ruleId)) {
            $accept = [['id' => 'accept_baseline', 'label' => $this->text('Accept current state'), 'tone' => 'warning']];

            return $target['kind'] === 'users'
                ? array_merge($accept, [['id' => 'flag_admin', 'label' => $this->text('Flag admin for review'), 'tone' => 'warning']])
                : $accept;
        }

        if ($target['kind'] === 'cron') {
            return [['id' => 'delete_cron_hook', 'label' => $this->text('Delete cron hook'), 'tone' => 'danger']];
        }

        if ($target['kind'] === 'posts') {
            return [['id' => 'sanitize_post', 'label' => $this->text('Clean post content'), 'tone' => 'danger']];
        }

        if ($target['kind'] === 'postmeta') {
            return [['id' => 'sanitize_postmeta', 'label' => $this->text('Clean post metadata'), 'tone' => 'danger']];
        }

        if ($target['kind'] === 'comments') {
            return [['id' => 'sanitize_comment', 'label' => $this->text('Clean comment content'), 'tone' => 'danger']];
        }

        if ($target['kind'] === 'users') {
            return [['id' => 'flag_admin', 'label' => $this->text('Flag admin for review'), 'tone' => 'warning']];
        }

        if ($target['kind'] === 'options') {
            if ($ruleId === 'SX-DB-OPTION-001') {
                return $this->autoloadDisableAllowed((string) ($target['id'] ?? ''))
                    ? [['id' => 'disable_autoload', 'label' => $this->text('Disable autoload'), 'tone' => 'warning']]
                    : [];
            }

            if ($target['id'] === 'cron') {
                // A cron-option finding does not identify a single hook; only db:cron:<hook> may be remediated.
                return [];
            }

            if (in_array($target['id'], ['home', 'siteurl'], true)) {
                return [];
            }

            $actions = [['id' => 'sanitize_option', 'label' => $this->text('Clean option value'), 'tone' => 'danger']];
            if ($this->autoloadDisableAllowed((string) ($target['id'] ?? ''))) {
                $actions[] = ['id' => 'disable_autoload', 'label' => $this->text('Disable autoload'), 'tone' => 'warning'];
            }

            return $actions;
        }

        return [];
    }

    /**
     * @param array<string,string> $target
     * @param array<string,mixed> $row
     */
    private function sanitizeOption(array $target, array $row, bool $rateTarget = false): bool
    {
        if ($target['kind'] !== 'options') {
            return false;
        }

        try {
            $encoded = $this->sanitizeStoredColumn((string) ($row['option_value'] ?? ''));
        } catch (\RuntimeException $error) {
            return false;
        }
        if ($rateTarget || strpos($encoded, RateLimitSettings::TARGETED_FIELD_REVISIONS) !== false) {
            try {
                if ($rateTarget || $this->isRateSettingsRow($target, $row)) {
                    $encoded = RateLimitRecoveryMetadata::stripFromSerialized($encoded);
                }
            } catch (\Throwable $error) {
                return false;
            }
        }

        return $this->wpdb->update($this->wpdb->options, ['option_value' => $encoded], ['option_name' => $target['id']]) !== false;
    }

    /**
     * @param array<string,string> $target
     * @param array<string,mixed> $row
     */
    private function deleteCronHook(array $target, array $row): bool
    {
        $cron = $this->maybeUnserialize((string) ($row['option_value'] ?? ''));
        if (!is_array($cron)) {
            return false;
        }

        [$hookName, $eventSignature] = $this->cronHookTargetParts((string) ($target['id'] ?? ''));
        if ($hookName === '') {
            return false;
        }

        $removed = false;
        foreach ($cron as $timestamp => $hooks) {
            if (!is_array($hooks)) {
                continue;
            }

            if (!array_key_exists($hookName, $hooks)) {
                continue;
            }

            if ($eventSignature !== '' && is_array($hooks[$hookName] ?? null)) {
                if (array_key_exists($eventSignature, $hooks[$hookName])) {
                    unset($hooks[$hookName][$eventSignature]);
                    $removed = true;
                }

                if (empty($hooks[$hookName])) {
                    unset($hooks[$hookName]);
                }
            } elseif ($eventSignature === '') {
                unset($hooks[$hookName]);
                $removed = true;
            }

            if ($removed) {
                if (empty($hooks)) {
                    unset($cron[$timestamp]);
                } else {
                    $cron[$timestamp] = $hooks;
                }
            }
        }

        return $removed && $this->wpdb->update($this->wpdb->options, ['option_value' => $this->maybeSerialize($cron)], ['option_name' => 'cron']) !== false;
    }

    /**
     * @return array{0:string,1:string}
     */
    private function cronHookTargetParts(string $targetId): array
    {
        if (preg_match('/^(.+):([a-f0-9]{32})$/i', $targetId, $matches) === 1) {
            return [(string) $matches[1], strtolower((string) $matches[2])];
        }

        return [$targetId, ''];
    }

    /**
     * @param array<string,mixed> $row
     * @return array<int,string>
     */
    /**
     * @param array<string,string> $target
     * @param array<string,mixed> $row
     */
    private function sanitizePost(array $target, array $row): bool
    {
        if ($target['kind'] !== 'posts') {
            return false;
        }

        return $this->wpdb->update($this->wpdb->posts, $this->sanitizedContent('sanitize_post', $row), ['ID' => (int) $target['id']]) !== false;
    }

    /**
     * @param array<string,string> $target
     * @param array<string,mixed> $row
     */
    private function sanitizePostMeta(array $target, array $row): bool
    {
        if ($target['kind'] !== 'postmeta' || !isset($this->wpdb->postmeta)) {
            return false;
        }

        try {
            $clean = $this->sanitizedContent('sanitize_postmeta', $row);
        } catch (\RuntimeException $error) {
            return false;
        }
        return $this->wpdb->update($this->wpdb->postmeta, $clean, ['meta_id' => (int) $target['id']]) !== false;
    }

    private function sanitizedContent(string $action, array $row): array
    {
        $columns = ['sanitize_post' => ['post_content', 'post_excerpt'], 'sanitize_comment' => ['comment_content', 'comment_author_url']][$action] ?? [];
        if ($columns !== []) {
            $values = [];
            foreach ($columns as $column) {
                $values[$column] = (string) ($row[$column] ?? '');
            }
            $clean = $values;
            foreach ([self::CLEAN_REPORTED, self::CLEAN_ACTIVE, self::CLEAN_STARTING] as $scope) {
                // The scanner reads the fields together, so a finding can need more than one of them.
                if ($scope === self::CLEAN_ACTIVE && $clean !== $values && !$this->databaseScanner()->containsPayload(implode("\n", $clean), false)) {
                    continue;
                }
                if ($scope === self::CLEAN_STARTING && $clean === $values) {
                    break;
                }
                $clean = array_map(function (string $value) use ($scope): string {
                    // Posts and comments may show code, and the scanner does not report it there.
                    return $this->holdsPayload($value, $scope, $scope === self::CLEAN_ACTIVE) ? $this->sanitizeString($value, false) : $value;
                }, $clean);
            }

            return $clean;
        }
        return ['meta_value' => $this->sanitizeStoredColumn((string) ($row['meta_value'] ?? ''))];
    }

    private function sanitizeStoredColumn(string $value): string
    {
        $serialized = function_exists('is_serialized') && is_serialized($value);
        if ($this->containsSerializedObject($value)
            || ($serialized && strlen($value) > self::MAX_UNSERIALIZE_BYTES)) {
            throw new \RuntimeException('The stored value cannot be sanitized safely.');
        }

        $decoded = $this->maybeUnserialize($value);
        if (($serialized && $decoded === $value) || $this->containsObjectValue($decoded)) {
            throw new \RuntimeException('The stored value cannot be sanitized safely.');
        }

        $clean = $value;
        foreach ([self::CLEAN_REPORTED, self::CLEAN_ACTIVE, self::CLEAN_ACTIVE_AND_PHP] as $scope) {
            // The scanner reads the whole value, so a finding can need more than one of its strings.
            if (($clean !== $value || $scope === self::CLEAN_ACTIVE_AND_PHP) && !$this->databaseScanner()->containsPayload($clean)) {
                break;
            }
            $clean = $this->sanitizeStoredText($clean, $scope);
        }

        return $clean === $value ? $value : $this->sanitizeStoredText($clean, self::CLEAN_STARTING);
    }

    /**
     * Clean only the strings that hold a payload. Every other byte of a
     * serialized or JSON value stays as it was stored.
     */
    private function sanitizeStoredText(string $value, int $scope, int $depth = 0): string
    {
        // WordPress also reads a serialized value with white space around it.
        $inner = trim($value);
        if ($depth < 8 && preg_match('~^(?:a:[0-9]+:\{|[sS]:[0-9]+:")~', $inner) && @unserialize($inner, ['allowed_classes' => false]) !== false) {
            return (string) substr($value, 0, (int) strpos($value, $inner)) . $this->sanitizeSerializedText($inner, $scope, $depth)
                . (string) substr($value, (int) strpos($value, $inner) + strlen($inner));
        }
        $first = substr(ltrim($value), 0, 1);
        $tooDeep = $depth >= 8;
        if ($first === '[' || $first === '{') {
            if (!$tooDeep && is_array(Json::decodeArrayRaw($value, self::MAX_UNSERIALIZE_BYTES, 128))) {
                return $this->sanitizeJsonText($value, $scope, $depth);
            }
            $tooDeep = $tooDeep || json_last_error() === JSON_ERROR_DEPTH;
        }
        if (!$this->holdsPayload($value, $scope)) {
            return $value;
        }
        if ($tooDeep) {
            throw new \RuntimeException('The stored value cannot be sanitized safely.');
        }

        return $this->sanitizeString($value);
    }

    private function sanitizeSerializedText(string $value, int $scope, int $depth): string
    {
        $result = '';
        $offset = 0;
        $length = strlen($value);
        // Each open array alternates between a key and its value.
        $expectsKey = [];
        while ($offset < $length) {
            if (preg_match('~\G(?:a:[0-9]+:\{|\}|N;|[bidrR]:[^;]*;|s:([0-9]+):")~', $value, $match, 0, $offset) !== 1) {
                throw new \RuntimeException('The stored value cannot be sanitized safely.');
            }
            $token = $match[0];
            $level = count($expectsKey) - 1;
            $isKey = $level >= 0 && $token !== '}' && $expectsKey[$level];
            if ($level >= 0 && $token !== '}') {
                $expectsKey[$level] = !$expectsKey[$level];
            }
            if ($token[0] === 'a') {
                $expectsKey[] = true;
            } elseif ($token === '}') {
                array_pop($expectsKey);
            }
            $offset += strlen($token);
            if (!isset($match[1])) {
                $result .= $token;
                continue;
            }
            $text = substr($value, $offset, (int) $match[1]);
            $offset += (int) $match[1];
            if (strlen($text) !== (int) $match[1] || substr($value, $offset, 2) !== '";') {
                throw new \RuntimeException('The stored value cannot be sanitized safely.');
            }
            $offset += 2;
            $clean = $isKey ? $text : $this->sanitizeStoredText($text, $scope, $depth + 1);
            $result .= 's:' . ($clean === $text ? $match[1] : (string) strlen($clean)) . ':"' . $clean . '";';
        }
        if (@unserialize($result, ['allowed_classes' => false]) === false) {
            throw new \RuntimeException('The stored value cannot be sanitized safely.');
        }

        return $result;
    }

    private function sanitizeJsonText(string $value, int $scope, int $depth): string
    {
        $clean = preg_replace_callback('~"((?:[^"\\\\]++|\\\\.)*+)"(\s*+:)?~s', function (array $match) use ($scope, $depth): string {
            $text = isset($match[2]) ? null : Json::decodeStringRaw('"' . $match[1] . '"');
            if (!is_string($text) || $text === '') {
                return $match[0];
            }
            $clean = $this->sanitizeStoredText($text, $scope, $depth + 1);
            if ($clean === $text) {
                return $match[0];
            }
            // Keep the escaping style of the original text.
            $flags = (strpos($match[1], '\\/') === false ? JSON_UNESCAPED_SLASHES : 0)
                | (preg_match('~[\x80-\xff]~', $match[1]) ? JSON_UNESCAPED_UNICODE : 0)
                | (stripos($match[1], '\\u003c') === false ? 0 : JSON_HEX_TAG)
                | (stripos($match[1], '\\u0022') === false ? 0 : JSON_HEX_QUOT)
                | (stripos($match[1], '\\u0027') === false ? 0 : JSON_HEX_APOS)
                | (stripos($match[1], '\\u0026') === false ? 0 : JSON_HEX_AMP);
            $encoded = wp_json_encode($clean, $flags);
            if (!is_string($encoded)) {
                throw new \RuntimeException('The stored value cannot be sanitized safely.');
            }

            return $encoded;
        }, $value);
        if (!is_string($clean) || !is_array(Json::decodeArrayRaw($clean, self::MAX_UNSERIALIZE_BYTES, 128))) {
            throw new \RuntimeException('The stored value cannot be sanitized safely.');
        }

        return $clean;
    }

    /** Which strings of a row are cleaned: those the scanner reports, */
    private const CLEAN_REPORTED = 0;
    /** those with markup that runs as soon as the page shows it, */
    private const CLEAN_STARTING = 1;
    /** those with any script or event handler, */
    private const CLEAN_ACTIVE = 2;
    /** or also those with a PHP mark. */
    private const CLEAN_ACTIVE_AND_PHP = 3;

    private function holdsPayload(string $value, int $scope, bool $code = true): bool
    {
        return $this->databaseScanner()->containsPayload($value, $code)
            || ($scope === self::CLEAN_STARTING && $this->startsByItself($value))
            || ($scope >= self::CLEAN_ACTIVE && $this->hasActiveMarkup($value))
            || ($scope === self::CLEAN_ACTIVE_AND_PHP && preg_match('~<\?(?!xml)~i', $value));
    }

    /** Whether a tag runs hostile code without any user action. The scanner does not report these forms on their own. */
    private function startsByItself(string $value): bool
    {
        if (!preg_match('~srcdoc|[\s"\'/]on[a-z]|script|&\#~i', $value) || !preg_match_all('~<([a-z][a-z0-9:-]*+)' . self::TAG_INSIDE . '>?~i', $value, $tags, PREG_SET_ORDER)) {
            return false;
        }
        foreach ($tags as $tag) {
            preg_match_all('~(?:[\s/]++|(?<=["\']))([a-z][a-z0-9:-]*+)(?:\s*+=\s*+("[^"]*+"|\'[^\']*+\'|[^\s>"\'][^\s>]*+))?~i', substr($tag[0], strlen($tag[1]) + 1), $attributes, PREG_SET_ORDER);
            $names = array_flip(array_map('strtolower', array_column($attributes, 1)));
            foreach ($attributes as $attribute) {
                $name = strtolower($attribute[1]);
                $text = (string) preg_replace('~&\#(x[0-9a-f]++|[0-9]++);?~i', '&#$1;', (string) preg_replace('~^(["\'])(.*)\1$~sD', '$2', $attribute[2] ?? ''));
                $text = html_entity_decode($text, ENT_QUOTES | ENT_HTML5, 'UTF-8');
                if (preg_match('~^(?:iframe|frame|object|embed)$~iD', $tag[1])
                    && (($name === 'srcdoc' && $this->holdsPayload($text, self::CLEAN_ACTIVE))
                        || preg_match('~^(?:java|vb)script:(?!void\(0\);?$)~i', (string) preg_replace('~[\x00-\x20]+~', '', $text)))) {
                    return true;
                }
                if (((isset($names['autofocus']) && ($name === 'onfocus' || $name === 'onfocusin')) || (isset($names['open']) && $name === 'ontoggle')
                    || preg_match('~^on(?:(?:webkit)?(?:animation|transition)\w+|begin|end|repeat|start|pageshow|loadstart|loadeddata|loadedmetadata|canplay|canplaythrough)$~D', $name))
                    && !$this->isOrdinaryHandler($text)) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Themes use handlers that adjust their own element or make one plain call. Neither can carry code of its own. */
    private function isOrdinaryHandler(string $code): bool
    {
        if (strlen($code) > 500) {
            return false;
        }
        $code = (string) preg_replace('~"[^"\'<>()=\\\\`/%]*+"|\'[^"\'<>()=\\\\`/%]*+\'~', '0', $code);
        if (preg_match('~\b(?:alert|confirm|prompt|eval|Function|setTimeout|setInterval|getScript|globalEval|writeln?|execScript|import|fetch|constructor|location)\b~', $code)) {
            return false;
        }
        $value = '(?:[0-9.]++|(?:true|false|null|this|event)\b)';
        $own = 'this\.(?:value|defaultValue|placeholder|title|className|id|checked|hidden|disabled|muted|volume|currentTime|playbackRate|controls|loop|style\.\w++)';

        return preg_match('~^\s*+(?:(?:if\s*+\(\s*+!?' . $own . '\s*+(?:[!=]==?\s*+(?:' . $own . '|' . $value . ')\s*+)?\)\s*+)?+\{?\s*+(?:return\s++)?+(?:' . $own . '\s*+=\s*+(?:' . $own . '|' . $value . ')|[\w$]++(?:\.[\w$]++)*+\(\s*+(?:' . $value . '\s*+,?+\s*+)*+\)|' . $value . ')\s*+(?:[;}]\s*+)*+(?:(?<=[;}\s])|$))*+$~D', $code) === 1;
    }

    /** The inside of a tag, as browsers read it: a quote groups text only after an equals sign. */
    private const TAG_INSIDE = '(?:=\s*+(?:"[^"]*+"|\'[^\']*+\'|[^\s>"\'][^\s>]*+)?|[^>=]++)*+';

    /** The text a browser sees in an attribute, without the spacing it ignores in an address. */
    private function decodedAttribute(string $value): string
    {
        // Browsers also accept numbered characters without the closing semicolon.
        $value = (string) preg_replace('~&\#(x[0-9a-f]++|[0-9]++);?~i', '&#$1;', $value);

        return (string) preg_replace('~[\x00-\x20]+~', '', html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8'));
    }

    private function hasActiveMarkup(string $value): bool
    {
        if (preg_match('~<\s*/?\s*(?:script|object|embed|applet|base)\b|<[^>]*[\s"\'/]on[a-z]{3,}\s*=~i', $value)) {
            return true;
        }
        $found = preg_match_all('~<[a-z]' . self::TAG_INSIDE . '>?~i', $value, $tags);
        if (!$found) {
            return $found === false;
        }
        foreach ($tags[0] as $tag) {
            if (preg_match('~[\s"\'/]on[a-z]{3,}\s*=~i', $tag) || preg_match('~^<iframe\b.*[\s"\'/]srcdoc\s*=~is', $tag)) {
                return true;
            }
            $decoded = $this->decodedAttribute($tag);
            $decoded = (string) preg_replace('~href=(["\'])javascript:void\(0\);?\1~i', '', $decoded);
            if (preg_match('~(?:java|vb)script:|=["\']?data:text/html~i', $decoded)) {
                return true;
            }
        }

        return false;
    }

    /** Remove active elements and attributes, and leave the layout around them alone. */
    private function removeActiveMarkup(string $value): string
    {
        $scanner = $this->databaseScanner();
        for ($pass = 0; $pass < 10; ++$pass) {
            $before = $value;
            $value = (string) preg_replace([
                // An opening mark without its end hides text only up to the next bracket. Keep what follows.
                '~<\?(?!xml)(?:(?:[^?<]++|\?(?!>)|<(?!\?))*+\?>|[^>]*+(?:>|\z))~i',
                '~<script\b[^>]*+>.*?</script\b[^>]*+>~is',
                '~<(object|applet)\b[^>]*+>.*?</\1\s*+>~is',
                '~</?(?:script|object|applet|embed|base)\b[^>]*+>~i',
                '~<meta\b[^>]*?http-equiv\s*=\s*["\']?refresh[^>]*+>~i',
            ], '', $value);
            foreach (['iframe', 'svg'] as $element) {
                $value = (string) preg_replace_callback('~(?:<noscript>\s*)?<' . $element . '\b' . self::TAG_INSIDE . '>(?:.*?</' . $element . '\s*+>(?:\s*</noscript>)?)?~is', function (array $match) use ($scanner): string {
                    return $scanner->containsPayload($match[0]) || $this->hasActiveMarkup($match[0]) ? '' : $match[0];
                }, $value);
            }
            $value = (string) preg_replace_callback('~<[a-z]' . self::TAG_INSIDE . '>~i', function (array $match): string {
                return (string) preg_replace_callback('~(?:[\s/]++|(?<=["\']))([a-z][a-z0-9:-]*+)\s*+=\s*+("[^"]*+"|\'[^\']*+\'|[^\s>"\'][^\s>]*+)~i', function (array $attribute): string {
                    if (stripos($attribute[1], 'on') === 0) {
                        return '';
                    }
                    $link = trim($this->decodedAttribute($attribute[2]), '"\'');

                    return preg_match('~^(?:javascript|vbscript|data:text/html)~i', $link) && !preg_match('~^javascript:void\(0\);?$~iD', $link) ? '' : $attribute[0];
                }, $match[0]);
            }, $value);
            if ($value === $before) {
                break;
            }
        }

        return $value;
    }

    /**
     * @param array<string,string> $target
     * @param array<string,mixed> $row
     */
    private function sanitizeComment(array $target, array $row): bool
    {
        if ($target['kind'] !== 'comments' || !isset($this->wpdb->comments)) {
            return false;
        }

        return $this->wpdb->update($this->wpdb->comments, $this->sanitizedContent('sanitize_comment', $row), ['comment_ID' => (int) $target['id']]) !== false;
    }

    /**
     * @param array<string,string> $target
     * @param array<string,mixed> $issue
     */
    private function flagAdminUser(array $target, array $issue, int $userId): bool
    {
        $payload = $this->reviewFlagData($issue, $userId);

        if (function_exists('update_user_meta')) {
            return update_user_meta((int) $target['id'], 'shieldx_admin_review_flag', $payload) !== false;
        }

        if (!isset($this->wpdb->usermeta)) {
            return false;
        }

        return $this->wpdb->insert($this->wpdb->usermeta, [
            'user_id' => (int) $target['id'],
            'meta_key' => 'shieldx_admin_review_flag',
            'meta_value' => $this->maybeSerialize($payload),
        ]) !== false;
    }

    private function reviewFlagData(array $issue, int $userId): array
    {
        return [
            'flagged_at' => gmdate('c'),
            'flagged_by' => $userId,
            'threat_id' => (string) ($issue['threat_id'] ?? ''),
            'rule_id' => (string) ($issue['rule_id'] ?? ''),
            'reason' => (string) ($issue['description'] ?? ''),
        ];
    }

    /**
     * @param array<string,mixed>  $issue
     * @param array<string,string> $target
     */
    private function resolveRemediatedIssues(array $issue, array $target, string $action, int $userId): void
    {
        $path = (string) ($issue['affected_path'] ?? '');
        if ($path === '') {
            return;
        }

        if ($action === 'sanitize_option') {
            $this->repository->resolveScannerIssuesForPathTypes($path ? [$path] : [], [
                'database_code_injection',
                'database_injected_script',
                'database_widget_script',
                'database_redirect',
            ]);
            return;
        }

        if ($action === 'sanitize_post') {
            $this->repository->resolveScannerIssuesForPathTypes([$path], [
                'database_post_script',
                'database_post_redirect',
            ]);
            return;
        }

        if ($action === 'sanitize_postmeta') {
            $this->repository->resolveScannerIssuesForPathTypes([$path], [
                'database_postmeta_code',
                'database_postmeta_script',
                'database_postmeta_redirect',
            ]);
            return;
        }

        if ($action === 'sanitize_comment') {
            $this->repository->resolveScannerIssuesForPathTypes([$path], [
                'database_comment_script',
                'database_comment_redirect',
            ]);
            return;
        }

        if ($action === 'delete_cron_hook') {
            $this->repository->resolveScannerIssuesForPathTypes([$path], ['database_cron_hook']);
            return;
        }

        if ($action === 'flag_admin') {
            $this->repository->resolveScannerIssuesForPathTypes([$path], [
                'database_unknown_admin',
                'database_suspicious_admin',
            ]);
            return;
        }

        $this->repository->markIssueStatus((string) ($issue['threat_id'] ?? ''), 'resolved', $userId);
    }

    /**
     * @param array<string,string> $target
     * @return array<int,string>
     */
    private function recheckPathsForTarget(array $target): array
    {
        $paths = [(string) ($target['path'] ?? '')];

        return array_values(array_unique(array_filter($paths)));
    }

    /**
     * @param array<int,string> $paths
     * @return array<string,mixed>
     */
    private function runRecheckForPaths(array $paths): array
    {
        $scanner = $this->databaseScanner();
        $result = $scanner->scanPaths($paths);
        $issues = isset($result['issues']) && is_array($result['issues']) ? $result['issues'] : [];
        $inspectedPaths = isset($result['inspected_paths']) && is_array($result['inspected_paths'])
            ? array_values(array_filter(array_map('strval', $result['inspected_paths'])))
            : $paths;
        $activeThreatIds = [];

        foreach ($issues as $issue) {
            if (!is_array($issue)) {
                continue;
            }

            $activeThreatIds[] = (string) ($issue['threat_id'] ?? '');
            $this->repository->upsertIssue($issue);
        }

        $this->repository->resolveScannerIssuesForInspectedPaths($activeThreatIds, $inspectedPaths);

        return [
            'status' => array_diff($paths, $inspectedPaths) ? 'incomplete' : (empty($activeThreatIds) ? 'clean' : 'remaining'),
            'remaining_count' => count($activeThreatIds),
            'inspected_paths' => $inspectedPaths,
            'issues' => array_values(array_filter($issues, 'is_array')),
        ];
    }

    private function recheckMessage(array $recheck): string
    {
        if (($recheck['status'] ?? '') === 'incomplete') {
            return $this->text('Recheck could not fully inspect the requested database record. Existing findings were retained.');
        }
        $remaining = (int) ($recheck['remaining_count'] ?? 0);
        if ($remaining > 0) {
            return sprintf($this->text('Recheck completed. %d database finding still matches.'), $remaining);
        }

        return $this->text('Recheck completed. No remaining database payload was found.');
    }

    private function databaseScanner(): DatabaseScanner
    {
        $homeUrl = '';
        if (function_exists('home_url')) {
            try {
                $homeUrl = (string) home_url('/');
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X database remediation home_url failed: ' . $error->getMessage());
            }
        }

        return new DatabaseScanner($this->wpdb, null, $homeUrl);
    }

    private function isSuspiciousCronHook(string $hook): bool
    {
        return (bool) preg_match('~(?:^|[_-])(?:backdoor|shell|payload|inject|base64|eval|malware|cmd)(?:[_-]|$)~i', $hook);
    }

    /**
     * @param mixed $payload
     */
    private function cronPayloadIsSuspicious($payload): bool
    {
        $surface = $this->flattenText($payload);

        return (bool) preg_match('~\b(?:eval|assert|base64_decode|gzinflate|str_rot13|shell_exec|system|passthru|proc_open|popen|exec)\s*\(~i', $surface)
            || (bool) preg_match('~\b(?:wp_remote_get|wp_remote_post|file_get_contents|curl_exec)\s*\([^)]*https?://~i', $surface)
            || (bool) preg_match('~https?://[^"\']+\.(?:php|txt|dat)(?:\?|$)~i', $surface);
    }

    /**
     * @param mixed $value
     */
    private function flattenText($value, int $depth = 0, ?int &$budget = null): string
    {
        // A stored value can contain itself or repeat a part without end.
        $budget = $budget ?? 200000;
        if (--$budget < 0 || $depth > 32) {
            return '';
        }
        if (is_scalar($value) || $value === null) {
            return (string) $value;
        }

        if (is_array($value)) {
            $parts = [];
            foreach ($value as $key => $item) {
                $parts[] = (string) $key;
                $parts[] = $this->flattenText($item, $depth + 1, $budget);
            }

            return implode("\n", $parts);
        }

        return '';
    }

    /**
     * @param array<string,mixed> $issue
     * @param array<string,string> $target
     * @param array<string,mixed> $row
     * @return array<string,mixed>
     */
    private function backup(array $issue, array $target, array $row, string $action, int $userId): array
    {
        $this->storage->ensure();
        try {
            $backupId = bin2hex(random_bytes(8));
        } catch (\Throwable $error) {
            return [];
        }

        $payload = [
            'backup_id' => $backupId,
            'created_at' => gmdate('c'),
            'created_by' => $userId,
            'action' => $action,
            'path' => (string) ($issue['affected_path'] ?? ''),
            'threat_id' => (string) ($issue['threat_id'] ?? ''),
            'rule_id' => (string) ($issue['rule_id'] ?? ''),
            'target' => $target,
            'row' => $row,
        ];

        return $this->writeBackup($backupId, $payload) ? $payload : [];
    }

    /**
     * @return array<string,mixed>|null
     */
    private function backupById(string $backupId): ?array
    {
        if (!preg_match('/^[a-f0-9]{16}$/i', $backupId)) {
            return null;
        }

        $path = $this->storage->sensitiveFile($this->backupDirectory() . '/' . strtolower($backupId) . '.json');
        if (is_link($path) || !is_file($path)) {
            return null;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded local read of a private backup, never a URL.
        $contents = file_get_contents($path, false, null, 0, self::MAX_REPAIR_BACKUP_BYTES + 1);
        if (!is_string($contents) || strlen($contents) > self::MAX_REPAIR_BACKUP_BYTES) {
            return null;
        }

        $decoded = \ShieldX\Support\Json::decodeArrayRaw($contents, self::MAX_REPAIR_BACKUP_BYTES);

        if (!is_array($decoded) || !$this->repairBackupSignatureValid($decoded)) {
            return null;
        }

        return strtolower((string) ($decoded['backup_id'] ?? '')) === strtolower($backupId) ? $decoded : null;
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function writeBackup(string $backupId, array $payload): bool
    {
        $payload['signature'] = [
            'alg' => 'hmac-sha256',
            'value' => $this->signRepairBackupPayload($payload),
        ];
        $json = wp_json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if (!is_string($json) || strlen($json) >= self::MAX_REPAIR_BACKUP_BYTES) {
            return false;
        }

        $path = $this->storage->sensitiveFile($this->backupDirectory() . '/' . strtolower($backupId) . '.json', true);
        if ($path !== '' && $this->writeBackupJson($path, $json . "\n")) {
            $this->writeRepairBackupMetadata($backupId, $payload);
            return true;
        }

        return false;
    }

    private function writeBackupJson(string $path, string $json): bool
    {
        $directory = dirname($path);
        $this->makeDirectory($directory);

        $temporary = FileStorage::temporaryFile($directory, 'shieldx-db-repair-');
        if (!is_string($temporary) || $temporary === '') {
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- This writes private SHIELD-X repair-backup JSON, not a host-managed WordPress file.
        if (file_put_contents($temporary, $json, LOCK_EX) === false) {
            $this->removeTemporaryBackupFile($temporary);
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Defense-in-depth for private repair-backup JSON alongside deny rules.
        chmod($temporary, 0600);

        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Atomic same-directory replacement prevents partial repair-backup JSON reads.
        if (!rename($temporary, $path)) {
            $this->removeTemporaryBackupFile($temporary);
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Keep final repair-backup JSON private where filesystem modes are honored.
        chmod($path, 0600);

        return true;
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function repairBackupSignatureValid(array $payload): bool
    {
        $signature = isset($payload['signature']) && is_array($payload['signature']) ? $payload['signature'] : [];
        $algorithm = (string) ($signature['alg'] ?? '');
        $value = (string) ($signature['value'] ?? '');
        if ($algorithm !== 'hmac-sha256' || preg_match('/^[a-f0-9]{64}$/i', $value) !== 1) {
            return false;
        }

        if (hash_equals($this->signRepairBackupPayload($payload), $value)) {
            return true;
        }
        foreach ($this->storage->earlierFolders((string) ($payload['created_at'] ?? '')) as $folder) {
            if (hash_equals($this->signRepairBackupPayload($payload, $folder), $value)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function signRepairBackupPayload(array $payload, ?string $folder = null): string
    {
        unset($payload['signature']);
        $this->sortRepairBackupPayload($payload);
        $json = wp_json_encode($payload, JSON_UNESCAPED_SLASHES);

        return is_string($json) ? hash_hmac('sha256', $json, $this->repairBackupSignatureKey($folder)) : '';
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function sortRepairBackupPayload(array &$payload): void
    {
        ksort($payload);
        foreach ($payload as &$value) {
            if (is_array($value)) {
                $this->sortRepairBackupPayload($value);
            }
        }
        unset($value);
    }

    private function repairBackupSignatureKey(?string $folder = null): string
    {
        $salt = function_exists('wp_salt') ? (string) wp_salt('auth') : '';

        return hash('sha256', $salt . '|shieldx-db-repair-backup|' . ($folder ?? $this->storage->baseDir()), true);
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function writeRepairBackupMetadata(string $backupId, array $payload): void
    {
        $backupId = strtolower($backupId);
        if (!preg_match('/^[a-f0-9]{16}$/', $backupId)) {
            return;
        }

        $metadata = [
            'backup_id' => $backupId,
            'created_at' => (string) ($payload['created_at'] ?? ''),
            'created_by' => (int) ($payload['created_by'] ?? 0),
            'action' => (string) ($payload['action'] ?? ''),
            'path' => (string) ($payload['path'] ?? ''),
            'threat_id' => (string) ($payload['threat_id'] ?? ''),
            'rule_id' => (string) ($payload['rule_id'] ?? ''),
            'metadata_complete' => true,
        ];
        if (isset($payload['restored_at'])) {
            $metadata['restored_at'] = (string) $payload['restored_at'];
        }
        if (isset($payload['restored_by'])) {
            $metadata['restored_by'] = (int) $payload['restored_by'];
        }
        if (in_array(($payload['format'] ?? ''), [self::AUTOLOAD_BACKUP_FORMAT, self::CONTENT_BACKUP_FORMAT], true)) {
            $metadata['scope_fields'] = $payload['scope_fields'];
            $metadata['scope_status'] = $payload['scope_status'];
        }

        $json = wp_json_encode($metadata, JSON_UNESCAPED_SLASHES);
        if (is_string($json)) {
            $this->writeBackupJson($this->repairBackupMetadataPath($backupId, true), $json . "\n");
        }
    }

    /**
     * @return array<string,mixed>|null
     */
    private function readRepairBackupMetadata(string $backupId): ?array
    {
        $path = $this->repairBackupMetadataPath($backupId);
        // A missing sidecar is normal for backups created before metadata listing support.
        if (is_link($path) || !is_file($path)) {
            return null;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bound the local metadata read before decoding.
        $raw = @file_get_contents($path, false, null, 0, 65537);
        $decoded = is_string($raw) ? \ShieldX\Support\Json::decodeArray($raw, 65536) : null;

        return is_array($decoded) ? $decoded : null;
    }

    private function repairBackupMetadataPath(string $backupId, bool $forWrite = false): string
    {
        return $this->storage->sensitiveFile($this->backupDirectory() . '/' . strtolower($backupId) . '.meta.json', $forWrite);
    }

    private function repairBackupIdFromFilename(string $file): string
    {
        $filename = FileStorage::logicalFilename($file);
        if (!preg_match('/^([a-f0-9]{16})\.json$/i', $filename, $matches)) {
            return '';
        }

        return strtolower($matches[1]);
    }

    /**
     * @return array<string,int>|null
     */
    private function repairBackupFileStat(string $path): ?array
    {
        // A repair backup can be deleted between glob() and the listing pass.
        $stat = @stat($path);
        if (!is_array($stat) || !isset($stat['mode']) || (((int) $stat['mode'] & 0170000) !== 0100000)) {
            return null;
        }

        return $stat;
    }

    /**
     * @param array<string,mixed> $metadata
     */
    private function repairBackupMetadataIsComplete(array $metadata, string $backupId): bool
    {
        return strtolower((string) ($metadata['backup_id'] ?? '')) === $backupId
            && isset($metadata['created_at'], $metadata['action'], $metadata['path']);
    }

    private function removeTemporaryBackupFile(string $path): void
    {
        if (is_file($path)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Remove failed private repair-backup temp file from SHIELD-X managed storage.
            unlink($path);
        }
    }

    /**
     * @param array<string,string> $target
     * @param array<string,mixed> $row
     */
    private function restoreTarget(array $target, array $row, ?array $currentOption = null): bool
    {
        if ($target['kind'] === 'options' && defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return is_array($currentOption) && $this->restoreOptionIfUnchanged($row, $currentOption);
        }
        if ($target['kind'] === 'options' || $target['kind'] === 'cron') {
            $optionName = (string) ($row['option_name'] ?? ($target['kind'] === 'cron' ? 'cron' : $target['id']));
            $optionValue = (string) ($row['option_value'] ?? '');
            if ($target['kind'] === 'options' && strpos($optionValue, RateLimitSettings::TARGETED_FIELD_REVISIONS) !== false) {
                try {
                    if ($this->isRateSettingsRow($target, $row)) {
                        $optionValue = RateLimitRecoveryMetadata::stripFromSerialized($optionValue);
                        $row['option_value'] = $optionValue;
                    }
                } catch (\Throwable $error) {
                    return false;
                }
            }
            return $this->updateAndVerifyRestoredTarget($target, $row, $this->wpdb->options, [
                'option_value' => $optionValue,
                'autoload' => (string) ($row['autoload'] ?? 'no'),
            ], ['option_name' => $optionName]) !== false;
        }

        if ($target['kind'] === 'posts') {
            return $this->updateAndVerifyRestoredTarget($target, $row, $this->wpdb->posts, [
                'post_content' => (string) ($row['post_content'] ?? ''),
                'post_excerpt' => (string) ($row['post_excerpt'] ?? ''),
            ], ['ID' => (int) ($row['ID'] ?? $target['id'])]) !== false;
        }

        if ($target['kind'] === 'postmeta' && isset($this->wpdb->postmeta)) {
            return $this->updateAndVerifyRestoredTarget($target, $row, $this->wpdb->postmeta, [
                'meta_value' => (string) ($row['meta_value'] ?? ''),
            ], ['meta_id' => (int) ($row['meta_id'] ?? $target['id'])]);
        }

        if ($target['kind'] === 'comments' && isset($this->wpdb->comments)) {
            return $this->updateAndVerifyRestoredTarget($target, $row, $this->wpdb->comments, [
                'comment_content' => (string) ($row['comment_content'] ?? ''),
                'comment_author_url' => (string) ($row['comment_author_url'] ?? ''),
            ], ['comment_ID' => (int) ($row['comment_ID'] ?? $target['id'])]);
        }

        if ($target['kind'] === 'users' && function_exists('delete_user_meta')) {
            try {
                delete_user_meta((int) $target['id'], 'shieldx_admin_review_flag');

                return true;
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X database remediation user-meta restore failed: ' . $error->getMessage());

                return false;
            }
        }

        return $target['kind'] === 'users';
    }

    /** @param array<string,mixed> $backupRow @param array<string,mixed> $observed */
    private function restoreOptionIfUnchanged(array $backupRow, array $observed): bool
    {
        foreach (['option_name', 'option_value', 'autoload'] as $field) {
            if (!isset($observed[$field]) || !is_scalar($observed[$field])) {
                return false;
            }
        }
        $table = (string) ($this->wpdb->options ?? '');
        if (preg_match('/^[A-Za-z0-9_]+$/D', $table) !== 1) {
            return false;
        }
        $value = (string) ($backupRow['option_value'] ?? '');
        $autoload = (string) ($backupRow['autoload'] ?? 'no');
        $sql = $this->wpdb->prepare(
            "UPDATE `{$table}` SET option_value = %s, autoload = %s WHERE BINARY option_name = BINARY %s AND BINARY option_value = BINARY %s AND BINARY autoload = BINARY %s",
            $value,
            $autoload,
            (string) $observed['option_name'],
            (string) $observed['option_value'],
            (string) $observed['autoload']
        );
        $updated = $this->wpdb->query($sql);
        if ($updated === false) {
            return false;
        }
        if ((int) $updated === 1) {
            $this->invalidateOptionCache((string) $observed['option_name']);
            return true;
        }
        if ((string) $observed['option_value'] !== $value || (string) $observed['autoload'] !== $autoload) {
            return false;
        }
        $current = $this->readTarget(['kind' => 'options', 'id' => (string) $observed['option_name'], 'path' => '']);
        return is_array($current) && $current === $observed;
    }

    private function invalidateRateSettingsCache(): void
    {
        $this->invalidateOptionCache(RateLimitSettings::OPTION_NAME);
    }

    private function invalidateOptionCache(string $optionName): void
    {
        RequestCache::forgetOption($optionName);
        if (function_exists('wp_cache_delete')) {
            wp_cache_delete($optionName, 'options');
            wp_cache_delete('alloptions', 'options');
            wp_cache_delete('notoptions', 'options');
        }
    }

    /**
     * @param array<string,string> $target
     * @param array<string,mixed> $expected
     * @param array<string,mixed> $data
     * @param array<string,mixed> $where
     */
    private function updateAndVerifyRestoredTarget(array $target, array $expected, string $table, array $data, array $where): bool
    {
        try {
            $result = $this->wpdb->update($table, $data, $where);
            if ($result === false) {
                return false;
            }

            if ($this->rowsAffectedFromUpdateResult($result) > 0) {
                return true;
            }

            $current = $this->readTarget($target);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X database remediation restore update failed: ' . $error->getMessage());

            return false;
        }

        return is_array($current) && $this->restoredTargetMatches($target, $expected, $current);
    }

    /**
     * @param mixed $result
     */
    private function rowsAffectedFromUpdateResult($result): int
    {
        if (is_int($result)) {
            return max(0, $result);
        }

        if (is_object($this->wpdb) && property_exists($this->wpdb, 'rows_affected')) {
            $affected = $this->wpdb->rows_affected;

            return is_numeric($affected) ? max(0, (int) $affected) : 0;
        }

        return $result === true ? 1 : 0;
    }

    /**
     * @param array<string,string> $target
     * @param array<string,mixed> $expected
     * @param array<string,mixed> $current
     */
    private function restoredTargetMatches(array $target, array $expected, array $current): bool
    {
        if ($target['kind'] === 'options' || $target['kind'] === 'cron') {
            return (string) ($current['option_value'] ?? '') === (string) ($expected['option_value'] ?? '')
                && (string) ($current['autoload'] ?? 'no') === (string) ($expected['autoload'] ?? 'no');
        }

        if ($target['kind'] === 'posts') {
            return (string) ($current['post_content'] ?? '') === (string) ($expected['post_content'] ?? '')
                && (string) ($current['post_excerpt'] ?? '') === (string) ($expected['post_excerpt'] ?? '');
        }

        if ($target['kind'] === 'postmeta') {
            return (string) ($current['meta_value'] ?? '') === (string) ($expected['meta_value'] ?? '');
        }

        if ($target['kind'] === 'comments') {
            return (string) ($current['comment_content'] ?? '') === (string) ($expected['comment_content'] ?? '')
                && (string) ($current['comment_author_url'] ?? '') === (string) ($expected['comment_author_url'] ?? '');
        }

        return false;
    }

    private function sanitizeString(string $value, bool $code = true): string
    {
        $layout = $this->removeActiveMarkup($value);
        if (preg_last_error() === PREG_NO_ERROR && !$this->holdsPayload($layout, self::CLEAN_ACTIVE, $code)) {
            return $layout;
        }
        // Reduce the text to basic markup when a payload cannot be removed on its own.
        $clean = $this->sanitizeHtml($value);
        $swept = $this->removeDangerousTextPayloads($clean);
        if ($swept !== $clean) {
            return trim($swept);
        }

        $decoded = $this->decodeSanitizationSurface($value);
        if ($decoded !== $value) {
            $decodedClean = $this->sanitizeHtml($decoded);
            $decodedSwept = $this->removeDangerousTextPayloads($decodedClean);
            if ($decodedClean !== $decoded || $decodedSwept !== $decodedClean) {
                return trim($decodedSwept);
            }
        }

        return trim($clean);
    }

    private function sanitizeHtml(string $value): string
    {
        if (function_exists('wp_kses')) {
            return (string) wp_kses($value, $this->allowedRemediationHtml(), $this->allowedRemediationProtocols());
        }

        return $this->stripAllHtml($value);
    }

    private function autoloadDisableAllowed(string $optionName): bool
    {
        $optionName = strtolower(trim($optionName));
        if ($optionName === '') {
            return false;
        }

        if (in_array($optionName, self::AUTOLOAD_DISABLE_EXACT_ALLOWLIST, true)) {
            return true;
        }

        foreach (self::AUTOLOAD_DISABLE_PREFIX_ALLOWLIST as $prefix) {
            if (strpos($optionName, $prefix) === 0) {
                return true;
            }
        }

        foreach (self::AUTOLOAD_DISABLE_CONTAINS_ALLOWLIST as $token) {
            if (strpos($optionName, $token) !== false) {
                return true;
            }
        }

        return false;
    }

    private function containsSerializedObject(string $value): bool
    {
        if ($value === '') {
            return false;
        }

        return preg_match('~(?:^|[;{])(?:O|C):\d+:"[^"]+"~', $value) === 1;
    }

    /**
     * @param mixed $value
     */
    private function containsObjectValue($value, int $depth = 0, ?int &$budget = null): bool
    {
        // A small stored value can repeat its own parts almost without end.
        $budget = $budget ?? 1000000;
        if (--$budget < 0 || $depth > 32 || is_object($value)) {
            return true;
        }

        if (!is_array($value)) {
            return false;
        }

        foreach ($value as $item) {
            if ($this->containsObjectValue($item, $depth + 1, $budget)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<string,array<string,bool>>
     */
    private function allowedRemediationHtml(): array
    {
        return [
            'a' => [
                'href' => true,
                'title' => true,
                'rel' => true,
                'target' => true,
            ],
            'abbr' => ['title' => true],
            'acronym' => ['title' => true],
            'b' => [],
            'blockquote' => ['cite' => true],
            'br' => [],
            'cite' => [],
            'code' => [],
            'del' => ['datetime' => true],
            'em' => [],
            'figcaption' => [],
            'figure' => [],
            'h1' => [],
            'h2' => [],
            'h3' => [],
            'h4' => [],
            'h5' => [],
            'h6' => [],
            'i' => [],
            'img' => [
                'alt' => true,
                'height' => true,
                'loading' => true,
                'src' => true,
                'title' => true,
                'width' => true,
            ],
            'li' => [],
            'ol' => [],
            'p' => [],
            'pre' => [],
            's' => [],
            'span' => [],
            'strong' => [],
            'ul' => [],
        ];
    }

    /**
     * @return array<int,string>
     */
    private function allowedRemediationProtocols(): array
    {
        return ['http', 'https', 'mailto', 'tel'];
    }

    private function decodeSanitizationSurface(string $value): string
    {
        for ($i = 0; $i < 3; $i++) {
            $decoded = html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            $decoded = rawurldecode($decoded);
            if ($decoded === $value) {
                break;
            }
            $value = $decoded;
        }

        return $value;
    }

    /**
     * Secondary regex sweep after wp_kses has already stripped disallowed tags
     * and protocols. The allowlist is the primary defense; these expressions
     * catch script-context payloads that survive decoding or attribute cleanup.
     */
    private function removeDangerousTextPayloads(string $value): string
    {
        $value = (string) preg_replace('~\b(?:java\s*script|vb\s*script|data)\s*:~i', '', $value);
        $value = (string) preg_replace('~\b(?:alert|eval|atob|btoa|prompt|confirm|Function|setTimeout|setInterval)\s*\([^)]*\)\s*;?~i', '', $value);
        $value = (string) preg_replace('~</?\s*script\b[^>]*>?~i', '', $value);
        $value = (string) preg_replace('~\b(?:window|document|top)\s*\.\s*location(?:\s*\.\s*href|\s*\.\s*replace)?\s*=\s*[^;\n\r]+;?~i', '', $value);
        $value = (string) preg_replace('~\blocation\s*\.\s*(?:href|replace)\s*\([^;\n\r]*\)\s*;?~i', '', $value);

        return $value;
    }

    private function stripAllHtml(string $value): string
    {
        if (function_exists('wp_strip_all_tags')) {
            return (string) wp_strip_all_tags($value);
        }

        return (string) preg_replace('~<[^>]*>~', '', $value);
    }

    /**
     * @param array<string,mixed> $row
     * @return array<string,mixed>
     */
    private function redactedRow(array $row): array
    {
        $redacted = [];
        foreach ($row as $key => $value) {
            $redacted[$key] = $this->redactedValue((string) $key, $value);
        }

        return $redacted;
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    private function redactedValue(string $key, $value, int $depth = 0)
    {
        if ($this->isSensitiveFieldName($key)) {
            return '[redacted]';
        }

        if ($depth > 4) {
            return '[complex value]';
        }

        if (is_array($value)) {
            $redacted = [];
            foreach ($value as $childKey => $childValue) {
                $redacted[$childKey] = $this->redactedValue((string) $childKey, $childValue, $depth + 1);
            }

            return $redacted;
        }

        if (!is_scalar($value)) {
            return '[complex value]';
        }

        $value = (string) $value;
        $serialized = $this->redactedSerializedValue($value, $depth);
        if ($serialized !== null) {
            return $serialized;
        }

        if ($this->looksLikeSecretValue($value)) {
            return '[redacted]';
        }

        return strlen($value) > 1200 ? substr($value, 0, 1200) . "\n...[truncated]" : $value;
    }

    /**
     * @return mixed|null
     */
    private function redactedSerializedValue(string $value, int $depth)
    {
        $trimmed = trim($value);
        if (strlen($trimmed) > self::MAX_UNSERIALIZE_BYTES || !preg_match('~^(?:a|O|C):~', $trimmed)) {
            return null;
        }
        if (preg_match('~[;{][rR]:[0-9]+;~', $trimmed)) {
            // References can repeat a part of the value without end.
            return '[complex value]';
        }

        $decoded = @unserialize($trimmed, ['allowed_classes' => false, 'max_depth' => 32]);
        if ($decoded === false && $trimmed !== 'b:0;') {
            return null;
        }

        if (is_object($decoded)) {
            return '[serialized object]';
        }

        if (!is_array($decoded)) {
            return '[serialized value]';
        }

        return $this->redactedValue('serialized', $decoded, $depth + 1);
    }

    private function isSensitiveFieldName(string $key): bool
    {
        return preg_match('~(?:password|passwd|secret|token|salt|nonce|session|cookie|authorization|bearer|auth[_-]?key|api[_-]?key|private[_-]?key|client[_-]?secret|refresh[_-]?token|access[_-]?token|aws[_-]?(?:access|secret|session)?|secret[_-]?access[_-]?key|credential|(?:^|_)key(?:$|_))~i', $key) === 1;
    }

    private function looksLikeSecretValue(string $value): bool
    {
        return preg_match('#(?:\bBearer\s+[A-Za-z0-9._~+/\-=]+|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})#', $value) === 1;
    }

    private function available(): bool
    {
        return is_object($this->wpdb)
            && isset($this->wpdb->options, $this->wpdb->posts, $this->wpdb->users, $this->wpdb->prefix)
            && method_exists($this->wpdb, 'get_row')
            && method_exists($this->wpdb, 'update');
    }

    /**
     * @return array<string,mixed>|null
     */
    private function row(string $sql): ?array
    {
        $format = defined('ARRAY_A') ? constant('ARRAY_A') : 'ARRAY_A';
        if (property_exists($this->wpdb, 'last_error')) {
            $this->wpdb->last_error = '';
        }
        $row = $this->wpdb->get_row($sql, $format);

        return is_array($row) ? $row : null;
    }

    private function lastDatabaseError(): string
    {
        if (!is_object($this->wpdb) || !property_exists($this->wpdb, 'last_error')) {
            return '';
        }

        $error = $this->wpdb->last_error;

        return is_scalar($error) ? trim((string) $error) : '';
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    private function maybeUnserialize($value)
    {
        if (!is_string($value)) {
            return $value;
        }

        $trimmed = trim($value);
        if ($trimmed === '') {
            return $value;
        }

        if (strlen($trimmed) > self::MAX_UNSERIALIZE_BYTES) {
            return $value;
        }

        if (function_exists('is_serialized')) {
            if (!is_serialized($trimmed)) {
                return $value;
            }
        } elseif (!preg_match('~^(?:a|O|s|i|b|d|N;)[:;]~', $trimmed)) {
            return $value;
        }

        $decoded = @unserialize($trimmed, ['allowed_classes' => false]);
        if ($decoded === false && $trimmed !== 'b:0;') {
            return $value;
        }

        return $decoded;
    }

    /**
     * @param mixed $value
     */
    private function maybeSerialize($value): string
    {
        if (function_exists('maybe_serialize')) {
            return maybe_serialize($value);
        }

        return is_array($value) || is_object($value) ? serialize($value) : (string) $value;
    }

    private function backupDirectory(): string
    {
        return $this->storage->baseDir() . '/db-backups';
    }

    private function makeDirectory(string $path): void
    {
        if (is_dir($path)) {
            return;
        }

        if (function_exists('wp_mkdir_p')) {
            wp_mkdir_p($path);
            return;
        }

        mkdir($path, 0755, true);
    }

    private function normalizeAction(string $action): string
    {
        $action = strtolower(trim($action));
        return preg_match('/^[a-z0-9_]+$/', $action) ? $action : '';
    }

    /**
     * @return array{ok:bool,message:string,path:string}
     */
    private function result(bool $ok, string $message, string $path = '', array $extra = []): array
    {
        return array_merge([
            'ok' => $ok,
            'message' => $message,
            'path' => $path,
        ], $extra);
    }

    private function text(string $message): string
    {
        return $message;
    }

    private function adminReadGuard(): string
    {
        if (!function_exists('current_user_can')) {
            return $this->text('Administrator permission could not be verified for database remediation.');
        }

        $capability = defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options';

        return current_user_can($capability)
            ? ''
            : $this->text('Administrator permission is required for database remediation.');
    }

    private function adminWriteGuard(string $nonceAction, string $nonce = ''): string
    {
        if (defined('WP_CLI') && WP_CLI) {
            if (getenv('SHIELDX_CLI_CONFIRM') === 'yes') {
                return $this->adminReadGuard() === ''
                    ? ''
                    : $this->text('WP-CLI database remediation requires an administrator context. Re-run with --user=<admin>.');
            }

            return $this->text('WP-CLI database remediation requires SHIELDX_CLI_CONFIRM=yes and an administrator-gated command.');
        }

        $readGuard = $this->adminReadGuard();
        if ($readGuard !== '') {
            return $readGuard;
        }

        if ($nonceAction === '') {
            return $this->text('Missing security token context.');
        }

        if (!function_exists('wp_verify_nonce')) {
            return $this->text('WordPress nonce verification is not available.');
        }

        if ($nonce === '') {
            $nonce = $this->requestNonce();
        }

        return $nonce !== '' && wp_verify_nonce($nonce, $nonceAction) !== false
            ? ''
            : $this->text('Security check failed. Refresh the page and try again.');
    }

    private function requestNonce(): string
    {
        foreach (['_wpnonce', '_ajax_nonce'] as $key) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- This helper is retrieving the nonce value so adminWriteGuard() can verify it immediately.
            if (isset($_REQUEST[$key]) && is_scalar($_REQUEST[$key])) {
                // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Nonce value is unslashed and sanitized below before wp_verify_nonce().
                $value = $_REQUEST[$key];
                if (function_exists('wp_unslash')) {
                    $value = wp_unslash($value);
                }
                $value = (string) $value;

                return function_exists('sanitize_text_field') ? sanitize_text_field($value) : trim($value);
            }
        }

        return '';
    }
}
