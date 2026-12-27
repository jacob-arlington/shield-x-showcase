<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.WP.I18n.NonSingularStringLiteralText -- Malware remediation needs controlled quarantine/restore filesystem moves under SHIELD-X storage after admin approval.

use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Maintenance\BackupScope;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\ConfigCleanupBackup;
use ShieldX\Maintenance\QuarantineBackup;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\ReviewedFileBackup;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScannerTrustBackup;
use ShieldX\Maintenance\ScopedLocalFile;
use ShieldX\Maintenance\ShadowIndexBusy;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Maintenance\WordPressRewriteRepair;
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\FilesystemAdapter;
use ShieldX\Support\WordPressPaths;

final class ScannerRemediation
{
    // Quarantining these files can take WordPress offline. The admin UI offers
    // review, compare, repair, or manual cleanup actions for them instead.
    /** @var array<int,string> */
    private const PROTECTED_QUARANTINE_PATHS = [
        '.htaccess',
        '.user.ini',
        'index.php',
        '.env',
        'php.ini',
        'user.ini',
        'web.config',
        'wp-activate.php',
        'wp-blog-header.php',
        'wp-comments-post.php',
        'wp-config-docker.php',
        'wp-config.php',
        'wp-cron.php',
        'wp-links-opml.php',
        'wp-load.php',
        'wp-login.php',
        'wp-mail.php',
        'wp-settings.php',
        'wp-signup.php',
        'wp-trackback.php',
        'xmlrpc.php',
    ];

    /** @var array<int,string> */
    private const PROTECTED_QUARANTINE_PREFIXES = [
        'wp-admin/',
        'wp-content/mu-plugins/',
        'wp-content/plugins/xerotact-shield-x-extensions/',
        'wp-content/plugins/xerotact-shield-x-security/',
        'wp-includes/',
    ];

    // Drop-ins are single-file bootstrap integrations. Treat them like critical
    // WordPress files even though they live under wp-content.
    /** @var array<int,string> */
    private const PROTECTED_QUARANTINE_DROP_INS = [
        'wp-content/advanced-cache.php',
        'wp-content/blog-deleted.php',
        'wp-content/blog-inactive.php',
        'wp-content/blog-suspended.php',
        'wp-content/db-error.php',
        'wp-content/db.php',
        'wp-content/fatal-error-handler.php',
        'wp-content/install.php',
        'wp-content/maintenance.php',
        'wp-content/object-cache.php',
        'wp-content/sunrise.php',
    ];

    /** @var ScanRepository */
    private $repository;

    /** @var FileStorage */
    private $storage;

    /** @var string */
    private $rootDir;

    /** @var FilesystemAdapter */
    private $filesystem;

    /** @var FileShadowCopyManager|null */
    private $shadowCopyManager;
    private $wordpressTrust = false;

    public function __construct(ScanRepository $repository, FileStorage $storage, string $rootDir, ?FilesystemAdapter $filesystem = null)
    {
        $this->repository = $repository;
        $this->storage = $storage;
        $this->rootDir = rtrim($rootDir, '/\\');
        $this->filesystem = $filesystem ?: FilesystemAdapter::fromWordPress();
        $this->shadowCopyManager = new FileShadowCopyManager($storage, $this->rootDir);
    }

    public static function fromWordPress(): self
    {
        $root = WordPressPaths::root();
        if ($root === '' || !is_dir($root) || !is_readable($root)) {
            throw new \RuntimeException('WordPress root directory is unavailable for scanner remediation.');
        }

        $service = new self(
            ScanRepository::fromWordPress(),
            FileStorage::fromWordPress(),
            $root
        );
        $service->wordpressTrust = true;
        return $service;
    }

    public static function isProtectedQuarantinePath(string $path): bool
    {
        $path = ScanRuleEngine::normalizePath($path);
        if ($path === '' || strpos($path, 'db:') === 0) {
            return false;
        }

        // WordPress in its own folder needs the same protection as WordPress in the site root.
        foreach (array_unique([strtolower($path), strtolower(WordPressPaths::corePath($path))]) as $name) {
            if (in_array($name, self::PROTECTED_QUARANTINE_PATHS, true) || in_array($name, self::PROTECTED_QUARANTINE_DROP_INS, true)) {
                return true;
            }
            foreach (self::PROTECTED_QUARANTINE_PREFIXES as $prefix) {
                if (strpos($name, $prefix) === 0) {
                    return true;
                }
            }
        }

        return false;
    }

    public static function isProtectedShadowPath(string $path): bool
    {
        $path = ScanRuleEngine::normalizePath($path);
        if ($path === '' || strpos($path, 'db:') === 0) {
            return false;
        }

        // FileShadowCopyManager excludes PHP error logs. Back up only their
        // scanner metadata during a review, as for protected configuration.
        if (strtolower(basename($path)) === 'error_log') {
            return true;
        }

        return in_array(strtolower(WordPressPaths::corePath($path) ?: $path), [
            '.env',
            'wp-config-docker.php',
            'wp-config-sample.php',
            'wp-config.php',
        ], true);
    }

    public function useShadowCopyManager(FileShadowCopyManager $manager): void
    {
        $this->shadowCopyManager = $manager;
    }

    public function hasExistingFile(string $path): bool
    {
        return $this->existingFilePath($path) !== '';
    }

    /**
     * @return array<string,mixed>
     */
    public function quarantine(string $threatId, int $userId = 0, string $nonceAction = 'shieldx_quarantine_scan_issue', string $nonce = '', string $expectedHash = ''): array
    {
        $guardError = $this->sharedFilesGuard($nonceAction, $nonce);
        if ($guardError !== '') {
            return $this->result(false, $guardError);
        }
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return $this->result(false, $this->text('Quarantine requires a targeted file and scanner-metadata workflow that is not yet available.'));
        }

        $issue = $this->repository->issueByThreatId($threatId);
        if (!$issue) {
            return $this->result(false, $this->text('Scanner issue was not found.'));
        }

        $stored = (string) ($issue['affected_path'] ?? '');
        $path = ($issue['status'] ?? '') === 'active' ? $this->currentPath($stored) : $this->normalizeRelativePath($stored);
        if ($path !== $this->normalizeRelativePath($stored)) {
            $threatId = ScanRuleEngine::threatId((string) ($issue['rule_id'] ?? ''), $path);
            $issue = $this->repository->issueByThreatId($threatId);
            if (!$issue) {
                return $this->result(false, $this->text('Scanner issue was not found.'));
            }
        }
        if (self::isProtectedQuarantinePath($path)) {
            return $this->result(false, $this->text('This critical WordPress file is protected from quarantine. Use review, compare, or manual repair instead.'), $path);
        }

        // Backups work with plain names only. A name with encoded bytes gets the local quarantine copy.
        $encoded = ScanFile::decode($path) !== $path;
        try {
            $source = $encoded ? $this->encodedTarget($path) : ScopedLocalFile::target($path, $this->rootDir);
            $parent = ScopedLocalFile::parentIdentity($source);
            $identity = ScopedLocalFile::currentIdentity($source);
        } catch (\RuntimeException $error) {
            $identity = null;
        }
        if ($identity === null && ($issue['status'] ?? '') === 'quarantined' && isset($source)) {
            return $this->result(true, $this->text('This finding is already in quarantine with its file.'), $path);
        }
        if ($identity === null || !isset($source, $parent)) {
            return $this->result(false, $this->text('The affected file is missing, outside the site root, or cannot be quarantined.'), $path);
        }

        $findingHash = $this->repository->quarantineContentHash($issue);
        if (($this->wordpressTrust && (($issue['status'] ?? '') !== 'active' || $findingHash === ''))
            || ($expectedHash !== '' && $findingHash !== '' && !hash_equals($findingHash, $expectedHash))) {
            return $this->result(false, $this->text('Quarantine requires an active finding for the reviewed file. Recheck the file first.'), $path);
        }
        $expectedHash = $findingHash !== '' ? $findingHash : $expectedHash;
        $restoreId = '';
        $target = '';
        if (!$encoded && defined('WPINC') && RestorePointSettings::fromWordPress()->enabled()) {
            try {
                $capture = QuarantineBackup::save($path, $threatId, $userId, $expectedHash, $identity);
                if (!empty($capture['backup_job_id'])) {
                    return $this->result(true, $this->text('Quarantine is waiting for its required backup.'), $path, $capture);
                }
                $restoreId = $capture['restore_id'];
                $hash = $capture['sha256'];
                $size = $capture['size'];
            } catch (\Throwable $error) {
                return $this->result(false, $this->text('SHIELD-X could not complete protected quarantine. Review the file, finding, and any prepared point in Backup.') . ' ' . $error->getMessage(), $path);
            }
        } else {
            $directory = $this->quarantineDirectory($threatId);
            $this->storage->ensure();
            $this->makeDirectory($directory);
            $name = $encoded ? 'file-' . substr(hash('sha256', $path), 0, 32) : basename($path);
            $target = $directory . '/' . $name . '.quarantine';
            if (file_exists($target)) {
                $target = $directory . '/' . gmdate('His') . '-' . $name . '.quarantine';
            }
            $target = $this->storage->newSensitiveFile($target);
            try {
                $lock = ScopedLocalFile::lock($directory, $path);
                try {
                    $hash = ScopedLocalFile::quarantineAt($source, $parent, $identity, $target, $expectedHash);
                    $size = $identity['size'];
                    $this->repository->markIssueStatus($threatId, 'quarantined', $userId);
                } finally {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the native advisory lock after the quarantine operation.
                    fclose($lock);
                }
            } catch (\RuntimeException $error) {
                return $this->result(false, $this->text('SHIELD-X could not safely quarantine the reviewed file.') . ' ' . $error->getMessage(), $path);
            }
        }

        $this->recordQuarantine($threatId, $path, $issue, ['target' => $target, 'restore_id' => $restoreId, 'sha256' => $hash, 'size' => $size], $userId);

        $message = $this->text('File moved to SHIELD-X quarantine.');
        $backupDisabled = $restoreId === '' && defined('WPINC');
        if ($backupDisabled) {
            $message .= ' ' . $this->text($encoded
                ? 'Restore points do not support this file name. Quarantine retained its own copy.'
                : 'Automatic restore points are disabled. Quarantine retained its own copy.');
        }
        return $this->result(true, $message, $path, ['restore_id' => $restoreId, 'automatic_backup_disabled' => $backupDisabled]);
    }

    public function recordProtectedQuarantine(string $restoreId, array $receipt, int $userId): void
    {
        $threatId = $receipt['finding'];
        $issue = $this->repository->issueByThreatId($threatId) ?? [];
        $this->recordQuarantine($threatId, $receipt['path'], $issue, [
            'target' => '',
            'restore_id' => $restoreId,
            'sha256' => $receipt['file']['sha256'],
            'size' => $receipt['file']['size'],
        ], $userId);
    }

    private function recordQuarantine(string $threatId, string $path, array $issue, array $capture, int $userId): void
    {
        $directory = $this->quarantineDirectory($threatId);
        $this->makeDirectory($directory);
        // The other findings of this file move with it and come back with it. A repeated call must keep the first list.
        $previous = $this->metadata($threatId) ?? [];
        $related = ($previous['restore_id'] ?? '') === $capture['restore_id'] && ($previous['quarantined_path'] ?? '') === $capture['target']
            ? (array) ($previous['related_threat_ids'] ?? []) : [];
        $related = array_values(array_unique(array_merge($related, $this->repository->quarantineOtherFileIssues($path, $threatId, $userId))));
        $this->writeMetadata($directory, [
            'status' => 'quarantined',
            'threat_id' => $threatId,
            'rule_id' => (string) ($issue['rule_id'] ?? ''),
            'type' => (string) ($issue['type'] ?? ''),
            'severity' => (string) ($issue['severity'] ?? ''),
            'original_path' => $path,
            'related_threat_ids' => $related,
            'quarantined_path' => $capture['target'],
            'restore_id' => $capture['restore_id'],
            'sha256' => is_string($capture['sha256']) ? $capture['sha256'] : '',
            'size' => is_int($capture['size']) ? $capture['size'] : 0,
            'quarantined_at' => gmdate('c'),
            'quarantined_by' => $userId,
            'history' => [
                [
                    'event' => 'quarantined',
                    'at' => gmdate('c'),
                    'by' => $userId,
                    'message' => $this->text('File moved to quarantine.'),
                ],
            ],
        ]);

    }

    /**
     * @return array<string,mixed>
     */
    public function restore(string $threatId, int $userId = 0, string $nonceAction = 'shieldx_restore_quarantined_issue', string $nonce = ''): array
    {
        $guardError = $this->sharedFilesGuard($nonceAction, $nonce);
        if ($guardError !== '') {
            return $this->result(false, $guardError);
        }
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return $this->result(false, $this->text('Quarantine restoration requires a targeted file and scanner-metadata workflow that is not yet available.'));
        }

        $threatId = $this->quarantineOwner($threatId);
        $metadata = $this->metadata($threatId);
        if (!$metadata) {
            return $this->result(false, $this->text('Quarantine metadata was not found for this issue.'));
        }
        if (!empty($metadata['restore_id'])) {
            $path = (string) ($metadata['original_path'] ?? '');
            $id = (string) $metadata['restore_id'];
            try {
                $local = RestorePointManager::fromWordPress()->completedSetupManifest($id);
                if ($local === [] || isset($local['scope_file_archive'])) {
                    $source = $local === [] ? 'google' : 'local';
                    $scope = $local === [] ? BackupStorageManager::fromWordPress()->scopedSetupRemoteSummary($id) : $local;
                    if (($scope['scope_status'] ?? '') !== 'sealed' || ($scope['scope_mode'] ?? $scope['setup_mode'] ?? '') !== RestorePointManager::SCANNER_QUARANTINE
                        || ($scope['scope_quarantine']['path'] ?? '') !== $path || ($scope['scope_quarantine']['finding'] ?? '') !== $threatId) {
                        throw new \RuntimeException('The verified quarantine backup is unavailable.');
                    }
                    (new SetupScopeRestore())->start($id, $source, $userId);
                    return $this->result(true, $this->text('The quarantine restore is waiting for its encrypted file to be verified.'), $path, ['restore_job_id' => $id]);
                }
                QuarantineBackup::restoreFromPoint($id, $threatId);
                return $this->result(true, $this->text('Quarantined file and its scanner finding were restored.'), $path);
            } catch (\Throwable $error) {
                return $this->result(false, $error->getMessage(), $path);
            }
        }

        $path = (string) ($metadata['original_path'] ?? '');
        $source = (string) ($metadata['quarantined_path'] ?? '');
        if ($source !== '' && !is_file($source)) {
            // The private folder moved. The file is always in the folder of its finding.
            $source = $this->quarantineDirectory($threatId) . '/' . basename(str_replace('\\', '/', $source));
        }
        $target = $this->restoreTargetPath($path);

        if ($source === '' || !is_file($source) || $target === '') {
            $this->recordQuarantineEvent($threatId, $metadata, 'restore_failed', $userId, $this->text('Quarantined file or restore target was unavailable.'));
            return $this->result(false, $this->text('The quarantined file or restore target is no longer available.'), $path);
        }

        if (!$this->quarantinedFileMatchesMetadata($metadata, $source)) {
            $this->recordQuarantineEvent($threatId, $metadata, 'restore_failed', $userId, $this->text('Quarantined file hash did not match the signed restore metadata.'));
            return $this->result(false, $this->text('SHIELD-X blocked this restore because the quarantined file no longer matches its signed integrity hash.'), $path);
        }

        if (file_exists($target)) {
            $this->recordQuarantineEvent($threatId, $metadata, 'restore_blocked', $userId, $this->text('A file already exists at the original path.'));
            return $this->result(false, $this->text('A file already exists at the original path. Remove it or review it before restoring quarantine.'), $path);
        }

        $parent = dirname($target);
        if (!is_dir($parent)) {
            $this->makeDirectory($parent);
        }
        if (!is_dir($parent) || !$this->pathIsWritable($parent)) {
            $this->recordQuarantineEvent($threatId, $metadata, 'restore_failed', $userId, $this->text('Restore parent directory could not be recreated.'));
            return $this->result(false, $this->text('SHIELD-X could not recreate the restore directory. Check filesystem permissions.'), $path);
        }

        if (!$this->moveFile($source, $target)) {
            $this->recordQuarantineEvent($threatId, $metadata, 'restore_failed', $userId, $this->text('Filesystem move failed during restore.'));
            return $this->result(false, $this->text('SHIELD-X could not restore the quarantined file. Check filesystem permissions.'), $path);
        }

        $metadata['status'] = 'restored';
        $metadata['restored_at'] = gmdate('c');
        $metadata['restored_by'] = $userId;
        $metadata = $this->appendQuarantineHistory($metadata, 'restored', $userId, $this->text('Quarantined file restored to original path.'));
        $this->writeMetadata($this->quarantineDirectory($threatId), $metadata);
        $this->repository->markIssueStatus($threatId, 'restored', $userId);
        $this->reopenRelatedIssues($metadata, $userId);

        return $this->result(true, $this->text('Quarantined file restored to its original path.'), $path);
    }

    /**
     * @return array<string,mixed>
     */
    public function ignore(string $threatId, string $scope, int $userId = 0, string $nonceAction = 'shieldx_ignore_scan_issue', string $nonce = ''): array
    {
        $guardError = $this->adminWriteGuard($nonceAction, $nonce);
        if ($guardError !== '') {
            return $this->result(false, $guardError);
        }

        $scope = in_array($scope, ['once', 'file', 'rule'], true) ? $scope : 'once';
        $ok = $this->repository->ignoreIssue($threatId, $scope, $userId);

        // Plugin, theme and server findings of older versions get the data that this needs in the next vulnerability scan.
        $component = $scope === 'file' && preg_match('/^(?:plugin|theme|core|php|software):/', (string) ($this->repository->issueByThreatId($threatId)['affected_path'] ?? '')) === 1;
        if (!$ok) {
            return $this->result(false, $component
                ? $this->text('SHIELD-X could not ignore that item. Run a vulnerability scan, then try again.')
                : $this->text('SHIELD-X could not ignore that scanner issue.'));
        }

        if ($component) {
            return $this->result(true, $this->text('This item is ignored until its advisory or the installed version changes.'));
        }

        if ($scope === 'file') {
            return $this->result(true, $this->text('This file path was added to the scanner ignore list.'));
        }

        if ($scope === 'rule') {
            return $this->result(true, $this->text('This scanner rule was added to the ignore list.'));
        }

        return $this->result(true, $this->text('This scanner issue is ignored once. The next scan shows it again if it is still there.'));
    }

    /**
     * @return array<string,mixed>
     */
    public function removeIgnore(string $type, string $value, int $userId = 0, string $nonceAction = 'shieldx_remove_scan_ignore', string $nonce = ''): array
    {
        $guardError = $this->adminWriteGuard($nonceAction, $nonce);
        if ($guardError !== '') {
            return $this->result(false, $guardError);
        }

        $type = in_array($type, ['rule', 'finding'], true) ? $type : 'path';
        $value = trim($value);
        if ($value === '') {
            return $this->result(false, $this->text('Ignored scanner item was not provided.'));
        }

        $ok = $this->repository->removeIgnoredItem($type, $value, $userId);
        if (!$ok) {
            return $this->result(false, $this->text('SHIELD-X could not remove that scanner ignore item.'));
        }

        return $this->result(true, $this->text('Scanner ignore item was removed.'), $type === 'finding' ? '' : $value);
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function quarantineHistory(int $limit = 20): array
    {
        $root = $this->storage->baseDir() . '/quarantine/';
        $files = array_merge(glob($root . '*/metadata.json') ?: [], glob($root . '*/*-metadata.json') ?: []);

        $items = [];
        foreach ($files as $file) {
            $metadata = $this->readJson($file);
            if (empty($metadata)) {
                continue;
            }

            $items[] = $this->formatQuarantineHistoryItem($metadata, $file);
        }

        usort($items, static function (array $left, array $right): int {
            return strtotime((string) ($right['last_event_at'] ?? '')) <=> strtotime((string) ($left['last_event_at'] ?? ''));
        });

        return array_slice($items, 0, max(1, min(100, $limit)));
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function quarantineHistoryForPath(string $path, int $limit = 8): array
    {
        $path = $this->normalizeRelativePath($path);
        if ($path === '') {
            return [];
        }

        $items = array_values(array_filter($this->quarantineHistory(100), static function (array $item) use ($path): bool {
            return (string) ($item['original_path'] ?? '') === $path;
        }));

        return array_slice($items, 0, max(1, min(50, $limit)));
    }

    /**
     * @return array<string,mixed>
     */
    public function repairHtaccess(int $userId = 0, string $nonceAction = 'shieldx_repair_htaccess', string $nonce = ''): array
    {
        $guardError = $this->sharedFilesGuard($nonceAction, $nonce);
        if ($guardError !== '') {
            return $this->result(false, $guardError, '.htaccess');
        }
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return $this->result(false, $this->text('The .htaccess repair requires a targeted file and scanner-metadata workflow that is not yet available.'), '.htaccess');
        }
        if (defined('WPINC')) {
            try {
                global $wp_rewrite;
                $rules = !is_multisite() && $wp_rewrite instanceof \WP_Rewrite ? $wp_rewrite->mod_rewrite_rules() : '';
                if (!is_string($rules) || trim($rules) === '') {
                    return $this->result(false, $this->text('WordPress did not supply rewrite rules for this permalink configuration.'), '.htaccess');
                }
                $block = '# BEGIN WordPress' . "\n" . rtrim($rules) . "\n# END WordPress";
                $repair = WordPressRewriteRepair::save($block, $userId);
            } catch (\Throwable $error) {
                return $this->result(false, $this->text('The rewrite repair, its sandbox check, or its required backup could not be completed. Review the current file and Backup before retrying.'), '.htaccess');
            }
            if (!empty($repair['backup_job_id'])) {
                return $this->result(true, $this->text('The rewrite repair is waiting for its required backup.'), '.htaccess', $repair);
            }
            $result = ['restore_id' => $repair['restore_id'], 'recheck' => $this->recheckFileAfterGuard('.htaccess', false, true)];
            if (!$repair['changed']) {
                $result['targeted_status'] = 'rewrite_repair_unchanged';
            } elseif (!$repair['protected']) {
                $result['targeted_status'] = 'rewrite_repair_unprotected';
            }
            return $this->result(true, $this->text('WordPress rewrite rules were checked.'), '.htaccess', $result);
        }

        $path = $this->rootDir . '/.htaccess';
        $existing = is_file($path) ? file_get_contents($path) : '';
        $existing = is_string($existing) ? $existing : '';
        $next = $this->replaceWordPressHtaccessBlock($existing);
        $backup = '';

        if ($existing === $next && is_file($path)) {
            $this->recordTrustedBaseline('.htaccess', $path, $userId);
            $recheck = $this->recheckFileAfterGuard('.htaccess');

            return $this->result(true, $this->text('.htaccess already contains the default WordPress rewrite block.'), '.htaccess', ['recheck' => $recheck]);
        }

        if (is_file($path)) {
            $this->storage->ensure();
            $suffix = $this->backupTimestamp();
            if ($suffix === '') {
                return $this->result(false, $this->text('SHIELD-X could not create a unique .htaccess backup name.'), '.htaccess');
            }
            $backup = $this->storage->baseDir() . '/restore/htaccess-repair/' . $suffix . '/.htaccess';
            $this->makeDirectory(dirname($backup));
            $backupCopy = $this->filesystem->copy($path, $backup, 0600);
            if (empty($backupCopy['ok'])) {
                return $this->result(false, $this->text('SHIELD-X could not back up .htaccess before repair.'), '.htaccess');
            }
        }

        $write = $this->filesystem->putContents($path, $next, 0644);
        if (empty($write['ok'])) {
            return $this->result(false, $this->text('SHIELD-X could not write the repaired .htaccess file.'), '.htaccess');
        }

        $written = file_get_contents($path);
        if (!is_string($written) || $written !== $next) {
            if ($backup !== '' && is_file($backup)) {
                $this->filesystem->copy($backup, $path, 0644);
            }

            return $this->result(false, $this->text('SHIELD-X could not verify the repaired .htaccess file; the previous copy was restored.'), '.htaccess');
        }

        $this->recordTrustedBaseline('.htaccess', $path, $userId);

        $recheck = $this->recheckFileAfterGuard('.htaccess');

        return $this->result(true, $this->text('.htaccess WordPress rewrite block was repaired and backed up.'), '.htaccess', ['recheck' => $recheck]);
    }

    /**
     * @return array<string,mixed>
     */
    public function trustCurrentFile(string $path, int $userId = 0, string $nonceAction = 'shieldx_trust_scanner_file', string $nonce = '', string $expectedHash = ''): array
    {
        $guardError = $this->sharedFilesGuard($nonceAction, $nonce);
        if ($guardError !== '') {
            return $this->result(false, $guardError, $path);
        }

        $path = $this->currentPath($path);
        $source = $this->existingFilePath($path);
        if ($path === '' || $source === '') {
            return $this->result(false, $this->text('The selected file could not be found or trusted.'), $path);
        }
        if ($this->wordpressTrust && ScanFile::decode($path) === $path && RestorePointSettings::fromWordPress()->enabled()) {
            return $this->protectedTrust($path, $userId, $expectedHash);
        }
        if ($expectedHash !== '' && !hash_equals($expectedHash, (string) hash_file('sha256', $source))) {
            return $this->result(false, $this->text('The selected file changed after review.'), $path);
        }

        try {
            if (!$this->recordTrustedBaseline($path, $source, $userId, true, $expectedHash)) {
                return $this->result(false, $this->text('SHIELD-X could not update the trusted shadow copy.'), $path);
            }
        } catch (ShadowIndexBusy $error) {
            return $this->result(false, $error->getMessage(), $path);
        }

        $recheck = $this->recheckFileAfterGuard($path);
        if ((int) ($recheck['remaining_count'] ?? 0) > 0) {
            $this->repository->markScannerIssuesForPath($path, 'resolved', $userId);
            $recheck['status'] = 'trusted';
            $recheck['trusted_override'] = true;
            $recheck['remaining_count'] = 0;
        }

        return $this->result(true, $this->text('Current file hash was trusted and scanner findings for this path were resolved.'), $path,
            ['recheck' => $recheck, 'automatic_backup_disabled' => $this->wordpressTrust]);
    }

    /**
     * @return array<string,mixed>
     */
    public function acknowledgeMissingFile(string $path, int $userId = 0, string $nonceAction = 'shieldx_confirm_shadow_copy', string $nonce = ''): array
    {
        $guardError = $this->sharedFilesGuard($nonceAction, $nonce);
        if ($guardError !== '') {
            return $this->result(false, $guardError, $path);
        }

        $path = $this->currentPath($path) ?: $path;
        if ($this->wordpressTrust && RestorePointSettings::fromWordPress()->enabled()) {
            return $this->protectedMissingAcknowledgement($path, $userId);
        }
        try {
            $result = $this->shadowCopyManager()->acknowledgeMissing($path, $userId);
            return $result + ['automatic_backup_disabled' => !empty($result['ok']) && $this->wordpressTrust];
        } catch (ShadowIndexBusy $error) {
            return $this->result(false, $error->getMessage(), $path);
        }
    }

    /**
     * Trust an administrator-reviewed group without running the malware engine
     * again for every path. The explicit trust action resolves those findings.
     *
     * @param array<int,string> $paths
     * @return array<string,mixed>
     */
    public function trustCurrentFiles(array $paths, int $userId = 0, string $nonceAction = 'shieldx_confirm_shadow_session', string $nonce = '', bool $acknowledgeMissing = false, array $reviewedHashes = [], string $scanId = '', array $reviewedStates = []): array
    {
        $guardError = $this->sharedFilesGuard($nonceAction, $nonce);
        if ($guardError !== '') {
            return $this->result(false, $guardError, '', [
                'confirmed_count' => 0,
                'failed_count' => count($paths),
                'confirmed_paths' => [],
                'failed_paths' => array_values(array_map('strval', $paths)),
            ]);
        }

        $names = [];
        foreach (array_map('strval', $paths) as $path) {
            $name = $this->currentPath($path);
            $names[] = $name = $name === $this->normalizeRelativePath($path) ? $path : $name;
            if ($name !== $path && !isset($reviewedHashes[$name], $reviewedStates[$name])) {
                $reviewedHashes += array_intersect_key([$name => $reviewedHashes[$path] ?? ''], isset($reviewedHashes[$path]) ? [$name => true] : []);
                $reviewedStates += isset($reviewedStates[$path]) ? [$name => $reviewedStates[$path]] : [];
            }
        }
        $paths = array_values(array_unique($names));
        $confirmedPaths = [];
        $missingPaths = [];
        $failedPaths = [];
        $failures = [];
        $issues = [];
        $shadowManager = $this->shadowCopyManager();
        if ($this->wordpressTrust && RestorePointSettings::fromWordPress()->enabled()) {
            return $this->queueProtectedTrustBatch($paths, $reviewedHashes, $acknowledgeMissing, $userId, $scanId, $reviewedStates);
        }
        try {
            $shadowManager->beginIndexBatch();
        } catch (ShadowIndexBusy $error) {
            return $this->result(false, $error->getMessage(), '', [
                'confirmed_count' => 0, 'failed_count' => count($paths), 'confirmed_paths' => [], 'failed_paths' => $paths,
            ]);
        }

        try {
            foreach ($paths as $candidate) {
                $path = $this->normalizeRelativePath($candidate);
                $state = $shadowManager->currentFileState($path);
                if ($reviewedStates !== [] && ($reviewedStates[$path] ?? '') === 'outdated') {
                    $failedPaths[] = $path;
                    $issues[$path] = 'outdated';
                    $failures[$path] = $this->text('Rescan the outdated file before accepting it.');
                    continue;
                }
                if ($reviewedStates !== [] && (($state === 'missing') !== (($reviewedStates[$path] ?? '') === 'missing'))) {
                    $failedPaths[] = $path;
                    $issues[$path] = $state === 'missing' ? 'missing' : 'outdated';
                    $failures[$path] = $this->text('The file disappeared or returned during approval. Review it again.');
                    continue;
                }
                if ($acknowledgeMissing && $state === 'missing') {
                    $missingResult = $shadowManager->acknowledgeMissing($path, $userId);
                    if (!empty($missingResult['ok'])) {
                        $missingPaths[] = $path;
                        $issues[$path] = 'acknowledged';
                        continue;
                    }
                    $failedPaths[] = $path;
                    $failures[$path] = (string) $missingResult['message'];
                    $issues[$path] = 'unstable';
                    continue;
                }
                $source = $this->existingFilePath($path);
                if ($path === '' || $state !== 'available' || $source === '') {
                    $failedPaths[] = $path !== '' ? $path : $candidate;
                    $issues[$path !== '' ? $path : $candidate] = $state === 'available' ? 'unavailable' : $state;
                    $failures[$path !== '' ? $path : $candidate] = $state === 'missing'
                        ? $this->text('File is missing; acknowledge its deletion from the shadow review.')
                        : $this->text('File is unreadable, is not a regular file, or its path cannot be safely inspected. Check filesystem permissions and links.');
                    continue;
                }
                $outdated = false;
                if (!$this->recordTrustedBaseline($path, $source, $userId, false, (string) ($reviewedHashes[$path] ?? ''), $outdated)) {
                    $failedPaths[] = $path;
                    $issues[$path] = $outdated ? 'outdated' : 'write_failed';
                    $failures[$path] = $outdated ? $this->text('File changed after scanning. Rescan and review it again.')
                        : $this->text('Could not save the trusted shadow copy. The file is still pending.');
                    continue;
                }
                $confirmedPaths[] = $path;
            }
        } finally {
            $shadowManager->commitIndexBatch();
        }

        if ($confirmedPaths !== []) {
            $this->repository->resolveScannerIssuesForInspectedPaths([], $confirmedPaths);
        }

        $failedCount = count($failedPaths);

        return $this->result(
            $failedCount === 0,
            $failedCount === 0
                ? $this->text('Shadow review completed. Existing files were trusted; missing files were acknowledged separately.')
                : $this->text('Some reviewed files could not be trusted.'),
            '',
            [
                'confirmed_count' => count($confirmedPaths),
                'missing_acknowledged_count' => count($missingPaths),
                'failed_count' => $failedCount,
                'confirmed_paths' => $confirmedPaths,
                'missing_acknowledged_paths' => $missingPaths,
                'failed_paths' => $failedPaths,
                'failures' => $failures,
                'review_results' => $issues,
                'restore_ids' => [],
                'automatic_backup_disabled' => $this->wordpressTrust && ($confirmedPaths !== [] || $missingPaths !== []),
            ]
        );
    }

    private function queueProtectedTrustBatch(array $paths, array $reviewedHashes, bool $acknowledgeMissing, int $userId, string $scanId, array $reviewedStates): array
    {
        $targets = [];
        $issues = [];
        $manager = $this->shadowCopyManager();
        foreach ($paths as $candidate) {
            $path = $this->normalizeRelativePath($candidate);
            $state = $manager->currentFileState($path);
            if (($reviewedStates[$path] ?? '') === 'outdated') {
                $issues[$path] = 'outdated';
                continue;
            }
            if ($reviewedStates !== [] && (($state === 'missing') !== (($reviewedStates[$path] ?? '') === 'missing'))) {
                $issues[$path] = $state === 'missing' ? 'missing' : 'outdated';
                continue;
            }
            if ($acknowledgeMissing && $state === 'missing') {
                $targets[] = ['path' => $path, 'missing' => true];
                continue;
            }
            if ($path === '' || $state !== 'available') {
                $issues[$candidate] = $state === 'available' ? 'unavailable' : $state;
                continue;
            }
            $hash = $reviewedHashes[$path] ?? '';
            if (!is_string($hash) || (($hash !== '' || $scanId !== '') && !preg_match('/^[a-f0-9]{64}$/D', $hash))) {
                $issues[$path] = 'invalid_hash';
                continue;
            }
            try {
                $target = ScopedLocalFile::target($path);
                $identity = ScopedLocalFile::currentIdentity($target);
                if ($identity === null) {
                    $issues[$path] = 'missing';
                    continue;
                }
                if ($hash === '' && $identity['size'] <= ScopedLocalFile::MAX_INLINE_BYTES) {
                    $file = ScopedLocalFile::read($target);
                    if (($file['identity'] ?? null) !== $identity) {
                        $issues[$path] = 'unstable';
                        continue;
                    }
                    $hash = $file['state']['sha256'];
                }
            } catch (\RuntimeException $error) {
                $issues[$path] = 'unavailable';
                continue;
            }
            $targets[] = ['path' => $path, 'missing' => false, 'sha256' => $hash, 'identity' => $identity, 'is_core' => $this->isLikelyCoreFile($path)];
        }
        if ($paths === []) {
            return $this->result(true, $this->text('There are no remaining files to review.'), '', ['confirmed_count' => 0, 'failed_count' => 0]);
        }
        try {
            $id = RemoteSettingsSave::queueTrustBatch($targets, count($paths) - count($targets), $userId, $scanId, $issues);
            return $this->result(true, $this->text('The shadow review is waiting for its required backups.'), '', ['backup_job_id' => $id]);
        } catch (\RuntimeException $error) {
            return $this->result(false, $error->getMessage(), '', ['confirmed_count' => 0, 'failed_count' => count($paths)]);
        }
    }

    private function protectedTrust(string $path, int $userId, string $expectedHash = ''): array
    {
        try {
            $result = ScannerTrustBackup::apply($path, $userId, $this->isLikelyCoreFile($path), $expectedHash);
            if (!empty($result['backup_job_id'])) {
                return $this->result(true, $this->text('File trust is waiting for its required backup.'), $path, $result);
            }
            return $this->result(true, $this->text('Current file hash was trusted and the affected scanner findings were resolved.'), $path,
                $result + ['recheck' => ['status' => 'trusted', 'remaining_count' => 0, 'trusted_override' => true]]);
        } catch (\Throwable $error) {
            return $this->result(false, $error->getMessage(), $path);
        }
    }

    private function protectedMissingAcknowledgement(string $path, int $userId): array
    {
        try {
            $result = ScannerTrustBackup::acknowledgeMissing($path, $userId);
            if (!empty($result['backup_job_id'])) {
                return $this->result(true, $this->text('The missing-file acknowledgement is waiting for its required backup.'), $path, $result);
            }
            return $this->result(true, $this->text('Missing file acknowledged. The trusted shadow and scanner records were preserved.'), $path, $result);
        } catch (\Throwable $error) {
            return $this->result(false, $error->getMessage(), $path);
        }
    }

    /**
     * @return array<string,mixed>
     */
    public function previewProtectedConfigCleanup(string $path): array
    {
        $guardError = $this->adminReadGuard();
        if ($guardError !== '') {
            return [
                'ok' => false,
                'path' => $this->normalizeRelativePath($path),
                'message' => $guardError,
                'candidates' => [],
                'candidate_count' => 0,
            ];
        }

        $path = $this->currentPath($path);
        if (!$this->isConfigCleanupPath($path)) {
            return [
                'ok' => false,
                'path' => $path,
                'message' => $this->text('Guided cleanup is available for the active wp-config.php file only.'),
                'candidates' => [],
                'candidate_count' => 0,
            ];
        }

        $source = $this->existingFilePath($path);
        if ($source === '') {
            return [
                'ok' => false,
                'path' => $path,
                'message' => $this->text('The selected wp-config.php file could not be found.'),
                'candidates' => [],
                'candidate_count' => 0,
            ];
        }

        $lines = $this->readConfigLines($source);
        if (!is_array($lines)) {
            return [
                'ok' => false,
                'path' => $path,
                'message' => $this->text('SHIELD-X could not read wp-config.php for cleanup preview.'),
                'candidates' => [],
                'candidate_count' => 0,
            ];
        }

        $candidates = $this->protectedConfigCleanupCandidates($lines);

        return [
            'ok' => true,
            'path' => $path,
            'message' => '',
            'candidates' => $candidates,
            'candidate_count' => count($candidates),
            'config_hash' => hash('sha256', implode('', $lines)),
        ];
    }

    /**
     * @param array<int,int|string> $selectedLines
     * @return array<string,mixed>
     */
    public function cleanupProtectedConfig(string $path, array $selectedLines, int $userId = 0, string $nonceAction = 'shieldx_cleanup_config_file', string $nonce = '', string $expectedHash = ''): array
    {
        $guardError = $this->sharedFilesGuard($nonceAction, $nonce);
        if ($guardError !== '') {
            return $this->result(false, $guardError, $path);
        }
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return $this->result(false, $this->text('Configuration cleanup requires a targeted file and scanner-metadata workflow that is not yet available.'), $path);
        }

        $path = $this->currentPath($path);
        if (!$this->isConfigCleanupPath($path)) {
            return $this->result(false, $this->text('Guided cleanup is available for the active wp-config.php file only.'), $path);
        }

        $source = $this->existingFilePath($path);
        if ($source === '') {
            return $this->result(false, $this->text('The selected wp-config.php file could not be found.'), $path);
        }

        $lines = $this->readConfigLines($source);
        if (!is_array($lines)) {
            return $this->result(false, $this->text('SHIELD-X could not read wp-config.php for cleanup.'), $path);
        }
        if (defined('WPINC') && !hash_equals(hash('sha256', implode('', $lines)), $expectedHash)) {
            return $this->result(false, $this->text('wp-config.php changed since this cleanup was reviewed.'), $path);
        }

        $candidates = $this->protectedConfigCleanupCandidates($lines);
        $candidateLines = [];
        foreach ($candidates as $candidate) {
            if (!defined('WPINC') || empty($candidate['manual_only'])) {
                $candidateLines[(int) ($candidate['line'] ?? 0)] = true;
            }
        }

        $selected = [];
        foreach ($selectedLines as $line) {
            $line = is_numeric($line) ? (int) $line : 0;
            if ($line > 0 && isset($candidateLines[$line])) {
                $selected[$line] = true;
            }
        }

        if (empty($selected)) {
            return $this->result(false, $this->text('No selected cleanup lines matched the current wp-config.php preview.'), $path);
        }

        $nextLines = [];
        foreach ($lines as $index => $line) {
            $lineNumber = $index + 1;
            if (!isset($selected[$lineNumber])) {
                $nextLines[] = $line;
            }
        }

        $next = implode('', $nextLines);
        if (!$this->wpConfigLooksBootable($next)) {
            return $this->result(false, $this->text('SHIELD-X refused to write wp-config.php because the selected removal would break the WordPress bootstrap markers.'), $path);
        }
        if (defined('WPINC')) {
            try {
                $result = ConfigCleanupBackup::save($source, $lines, $selected, $next, $userId);
            } catch (\Throwable $error) {
                return $this->result(false, $this->text('Guided cleanup or its required backup could not be completed. Review wp-config.php and Backup before retrying.'), $path);
            }
            if (!empty($result['backup_job_id'])) {
                return $this->result(true, $this->text('The configuration cleanup is waiting for its required backup.'), $path, $result);
            }
            return $this->result(true, $this->text('Selected wp-config.php lines were removed.'), $path, [
                'restore_id' => $result['restore_id'],
                'targeted_status' => $result['protected'] ? 'config_cleanup_protected' : 'config_cleanup_unprotected',
                'removed_count' => count($selected),
                'recheck' => $this->recheckFileAfterGuard($path, false, true),
            ]);
        }

        $backup = $this->backupFile($source, $path, 'wp-config-cleanup');
        if ($backup === '') {
            return $this->result(false, $this->text('SHIELD-X could not back up wp-config.php before cleanup.'), $path);
        }

        $write = $this->filesystem->putContents($source, $next, 0644);
        if (empty($write['ok'])) {
            return $this->result(false, $this->text('SHIELD-X could not write the cleaned wp-config.php file.'), $path);
        }

        $recheck = $this->recheckFileAfterGuard($path, true, true);

        return $this->result(true, $this->text('Selected wp-config.php lines were removed after creating a backup.'), $path, [
            'backup_path' => $backup,
            'removed_count' => count($selected),
            'recheck' => $recheck,
        ]);
    }

    /**
     * Replace one complete administrator-reviewed text file. The caller must
     * bind the request to the exact displayed SHA-256 so a stale comparison
     * cannot overwrite a changed file.
     *
     * @return array<string,mixed>
     */
    public function replaceCurrentTextFile(string $path, string $expectedHash, string $replacement, int $userId = 0, string $nonceAction = 'shieldx_save_compared_plugin_file', string $nonce = ''): array
    {
        $guardError = $this->sharedFilesGuard($nonceAction, $nonce);
        if ($guardError !== '') {
            return $this->result(false, $guardError, $path);
        }

        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            return $this->result(false, $this->text('Reviewed file edits require the targeted file workflow, which is not yet available on this server.'), $path);
        }

        $path = $this->currentPath($path);
        $source = $this->existingFilePath($path);
        if ($path === '' || $source === '') {
            return $this->result(false, $this->text('The selected file could not be found for editing.'), $path);
        }
        $editError = self::fileEditError($path, $userId);
        if ($editError !== '') {
            return $this->result(false, $editError, $path);
        }

        $expectedHash = strtolower(trim($expectedHash));
        $deferHash = defined('WPINC') && RestorePointSettings::fromWordPress()->enabled() && filesize($source) > ScopedLocalFile::MAX_INLINE_BYTES;
        $currentHash = $deferHash ? '' : hash_file('sha256', $source);
        if (preg_match('/^[a-f0-9]{64}$/', $expectedHash) !== 1 || (!$deferHash && (!is_string($currentHash) || !hash_equals($expectedHash, $currentHash)))) {
            return $this->result(false, $this->text('SHIELD-X blocked this save because the file changed since it was compared.'), $path);
        }

        if (!$this->isEditableTextContents($replacement)) {
            return $this->result(false, $this->text('SHIELD-X can save only complete valid text content without binary bytes.'), $path);
        }
        $replacementHash = hash('sha256', $replacement);
        if (is_string($currentHash) && hash_equals($currentHash, $replacementHash)) {
            return $this->result(true, $this->text('The file is unchanged.'), $path);
        }
        if (defined('WPINC')) {
            try {
                $saved = ReviewedFileBackup::save($path, $expectedHash, $replacement, $userId);
            } catch (\Throwable $error) {
                return $this->result(false, $error->getMessage(), $path);
            }
            if (!empty($saved['backup_job_id'])) {
                return $this->result(true, $this->text('The reviewed edit is waiting for its required backup.'), $path, $saved);
            }
            $saved['recheck'] = $this->recheckFileAfterGuard($path, false, true);
            return $this->result(true, $this->text('The edited file was saved and rechecked.'), $path, $saved);
        }
        $backup = $this->backupFile($source, $path, 'plugin-compare-edit');
        if ($backup === '') {
            return $this->result(false, $this->text('SHIELD-X could not back up the current file before saving edits.'), $path);
        }

        $write = $this->filesystem->putContents($source, $replacement, 0644);
        $writtenHash = is_file($source) ? hash_file('sha256', $source) : false;
        if (empty($write['ok']) || !is_string($writtenHash) || !hash_equals($replacementHash, $writtenHash)) {
            $this->filesystem->copy($backup, $source, 0644);

            return $this->result(false, $this->text('SHIELD-X could not verify the saved file and restored the pre-change copy.'), $path);
        }

        $recheck = $this->recheckFileAfterGuard($path, true, true);

        return $this->result(true, $this->text('The edited file was saved, backed up, and rechecked.'), $path, [
            'backup_path' => $backup,
            'recheck' => $recheck,
        ]);
    }

    /**
     * @return array<string,mixed>
     */
    public function recheckFile(string $path, string $nonceAction = 'shieldx_recheck_scanner_file', string $nonce = '', bool $persist = true): array
    {
        $guardError = $this->adminWriteGuard($nonceAction, $nonce);
        if ($guardError !== '') {
            return [
                'ok' => false,
                'status' => 'security_check_failed',
                'message' => $guardError,
                'remaining_count' => 0,
                'path' => $this->normalizeRelativePath($path),
                'issues' => [],
            ];
        }

        $path = $persist ? $this->currentPath($path) : $this->normalizeRelativePath($path);
        $other = $persist && $path !== '' && $this->usesSiteRoot() && $this->repository->activeIssueCountForPath($path) > 0 ? ScanFile::otherPath($path) : '';
        if ($other === '') {
            return $this->recheckFileAfterGuard($path, $persist);
        }

        // Older scans could use this name for a file below the WordPress folder. Close the finding only after that file was inspected too.
        $below = $this->recheckFileAfterGuard($other, $persist);
        if (empty($below['ok'])) {
            return $below;
        }
        if (ScanFile::isGone($path, $this->rootDir)) {
            foreach ($this->repository->issuesForPath($path, 50) as $issue) {
                if (($issue['affected_path'] ?? '') === $path && strpos((string) ($issue['rule_id'] ?? ''), 'SX-SCAN-') === 0) {
                    $this->repository->resolveAbsentFile($path, (string) ($issue['threat_id'] ?? ''));
                }
            }

            return $below;
        }
        $result = $this->recheckFileAfterGuard($path, $persist);
        if (!empty($below['remaining_count'])) {
            $result['remaining_count'] += $below['remaining_count'];
            $result['issues'] = array_merge($result['issues'], $below['issues']);
            if (!empty($result['ok'])) {
                $result['status'] = 'remaining';
                $result['message'] = sprintf($this->text('Recheck completed. %d file finding still matches.'), $result['remaining_count']);
            }
        }

        return $result;
    }

    private function usesSiteRoot(): bool
    {
        return WordPressPaths::normalizeDirectory($this->rootDir) === WordPressPaths::root();
    }

    /** The name that is used now for a file that an older scan saved relative to the WordPress folder. */
    private function currentPath(string $path): string
    {
        $path = $this->normalizeRelativePath($path);

        return $path !== '' && $this->usesSiteRoot() ? $this->repository->adoptCurrentPath($path) : $path;
    }

    /**
     * @param bool $acceptChange True only after SHIELD-X changed the file itself. A recheck never accepts another change.
     * @return array<string,mixed>
     */
    private function recheckFileAfterGuard(string $path, bool $persist = true, bool $acceptChange = false): array
    {
        $path = $this->normalizeRelativePath($path);
        $source = $this->recheckSource($path);

        if ($path === '' || $source === '') {
            return $this->recheckMissingFile($path, $persist);
        }

        $file = $this->filePayloadForRecheck($path, $source);
        $engine = new ScanRuleEngine();
        $evaluated = [];
        if ($file !== null && !empty($file['content_stream'])) {
            $stream = $engine->evaluateFileStreamProgress($file);
            $evaluated = (array) ($stream['issues'] ?? []);
            $file = empty($stream['read_failed']) && !empty($stream['complete']) ? $file : null;
        } elseif ($file !== null) {
            $evaluated = $engine->evaluateFile($file);
        }
        if ($file === null) {
            return $this->recheckUnavailable($path);
        }

        $known = $this->repository->fileRecord($path);
        $knownHash = (string) ($known['file_hash'] ?? '');
        $changed = !$acceptChange && $knownHash !== '' && !hash_equals($knownHash, (string) $file['hash'])
            && empty($file['official_core_verified']) && empty($file['official_plugin_verified'])
            && (ScanFile::isExpectedWhenClean($path) ? $evaluated !== [] || $engine->ranOutOfTime()
                : !ScanFile::isExpectedChange($file, (string) $file['hash'], $knownHash, (int) ($known['file_size'] ?? -1)));
        if ($changed) {
            $evaluated[] = ScanFile::modifiedIssue($file, $knownHash);
        }

        $issues = [];
        $activeThreatIds = [];
        $failures = $this->repository->storageFailures();
        foreach ($evaluated as $issue) {
            $issue['evidence'] = trim((string) ($issue['evidence'] ?? '') . '; scan reason: targeted_recheck', '; ');
            $issue['content_hash'] = (string) $file['hash'];
            $issues[] = $issue;
            $activeThreatIds[] = (string) ($issue['threat_id'] ?? '');
            if ($persist) {
                $this->repository->upsertIssue($issue);
            }
        }

        if ($persist) {
            if ($this->repository->storageFailures() !== $failures) {
                $this->repository->requireRescan($path);
            } elseif (!$changed) {
                // The current rules read this whole file just now. Out of time, it must stay due for the next scan.
                $file['engine_version'] = $engine->ranOutOfTime() ? '' : ScanRuleEngine::ENGINE_VERSION;
                $this->repository->recordFileBaseline($file);
            }
            $this->repository->resolveScannerIssuesForInspectedPaths($activeThreatIds, [$path]);
        }

        if (empty($issues)) {
            $message = $this->text('Recheck completed. No remaining file finding was found.');
        } else {
            $message = sprintf($this->text('Recheck completed. %d file finding still matches.'), count($issues));
            if ($changed) {
                $message .= ' ' . $this->text('The file differs from its trusted version. Review it, then trust the current file to accept the change.');
            }
        }

        return [
            'ok' => true,
            'status' => empty($issues) ? 'clean' : 'remaining',
            'message' => $message,
            'remaining_count' => count($issues),
            'path' => $path,
            'issues' => $issues,
        ];
    }

    /** @return array<string,mixed> */
    private function recheckMissingFile(string $path, bool $persist): array
    {
        if ($path === '' || strpos($path, 'db:') === 0 || !ScanFile::isAbsent($path, $this->rootDir, $this->contentDir())) {
            return $this->recheckUnavailable($path);
        }
        $resolved = 0;
        foreach ($persist ? $this->repository->issuesForPath($path, 50) : [] as $issue) {
            if (($issue['affected_path'] ?? '') === $path && strpos((string) ($issue['rule_id'] ?? ''), 'SX-SCAN-') === 0
                && $this->repository->resolveAbsentFile($path, (string) ($issue['threat_id'] ?? ''))) {
                $resolved++;
            }
        }
        if ($persist && $this->repository->activeIssueCountForPath($path) > 0) {
            return $this->recheckUnavailable($path);
        }

        return [
            'ok' => true,
            'status' => 'missing',
            'message' => $resolved > 0
                ? sprintf($this->text('The file no longer exists. %d finding was closed.'), $resolved)
                : $this->text('Recheck skipped because the selected file no longer exists.'),
            'remaining_count' => 0,
            'path' => $path,
            'issues' => [],
        ];
    }

    /** @return array<string,mixed> */
    private function recheckUnavailable(string $path): array
    {
        return [
            'ok' => false,
            'status' => 'unavailable',
            'message' => $this->text('SHIELD-X could not inspect this file, so its findings stay open. Check that the file and its folder can be read.'),
            'remaining_count' => $path === '' ? 0 : $this->repository->activeIssueCountForPath($path),
            'path' => $path,
            'issues' => [],
        ];
    }

    private function contentDir(): string
    {
        return $this->wordpressTrust ? WordPressPaths::contentDir() : $this->rootDir . '/wp-content';
    }

    /** Scans also cover a configured content folder outside the root. File changes there stay unsupported. */
    private function recheckSource(string $path): string
    {
        $source = $this->existingFilePath($path);
        $content = $source === '' && $path !== '' && $this->wordpressTrust
            ? WordPressPaths::authorizedContentDir($this->rootDir, $this->contentDir()) : '';
        $absolute = $content !== '' ? ScanFile::absolute($path, $this->rootDir, $this->contentDir()) : '';
        $target = $absolute !== '' ? realpath($absolute) : false;

        return $source === '' && is_string($target) && is_file($target) && WordPressPaths::contains($content, WordPressPaths::normalizeDirectory($target))
            ? $target : $source;
    }

    /**
     * @return array<string,mixed>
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
            return $this->text('Administrator permission could not be verified for scanner remediation.');
        }

        $capability = defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options';

        return current_user_can($capability)
            ? ''
            : $this->text('Administrator permission is required for scanner remediation.');
    }

    /** Plugins, themes, WordPress and server files are shared by every site of a network. */
    private function sharedFilesGuard(string $nonceAction, string $nonce = ''): string
    {
        $guardError = $this->adminWriteGuard($nonceAction, $nonce);

        return $guardError !== '' ? $guardError : BackupScope::sharedFilesError();
    }

    /**
     * Why a user may not write edited or AI-made text into this file. Empty when it is allowed. Without a user id this
     * checks the current user. Quarantine and official restores do not need this.
     *
     * SHIELD-X turns the WordPress file editor off by default with DISALLOW_FILE_EDIT. That takes edit_plugins away from
     * everyone in current_user_can(), so this reads the rights of the role instead: the reviewed editor makes a backup and
     * checks the exact file, and it stays available.
     */
    public static function fileEditError(string $path, int $userId = 0): string
    {
        if ($userId <= 0 && function_exists('get_current_user_id')) {
            $userId = (int) get_current_user_id();
        }
        $shared = BackupScope::sharedFilesError($userId);
        if ($shared !== '') {
            return $shared;
        }
        if ($userId > 0 && BackupScope::multisite()) {
            return '';
        }
        $user = $userId > 0 && function_exists('get_userdata') ? get_userdata($userId) : null;
        $theme = strpos(WordPressPaths::corePath($path), 'wp-content/themes/') === 0;

        return is_object($user) && !empty($user->allcaps[$theme ? 'edit_themes' : 'edit_plugins'])
            ? ''
            : __('Your user role does not have permission to edit plugin and theme files, so the file was not changed.', 'xerotact-shield-x-security');
    }

    private function adminWriteGuard(string $nonceAction, string $nonce = ''): string
    {
        if (defined('WP_CLI') && WP_CLI) {
            if (getenv('SHIELDX_CLI_CONFIRM') === 'yes') {
                return $this->adminReadGuard() === ''
                    ? ''
                    : $this->text('WP-CLI scanner remediation requires an administrator context. Re-run with --user=<admin>.');
            }

            return $this->text('WP-CLI scanner remediation requires SHIELDX_CLI_CONFIRM=yes and an administrator-gated command.');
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

    private function existingFilePath(string $path): string
    {
        $path = $this->normalizeRelativePath($path);
        if ($path === '' || strpos($path, 'db:') === 0) {
            return '';
        }

        $root = realpath($this->rootDir);
        $absolute = ScanFile::absolute($path, $this->rootDir);
        $target = $absolute !== '' ? realpath($absolute) : false;

        if (!$root || !$target || !is_file($target)) {
            return '';
        }

        return $this->isInsideRoot($root, $target) ? $target : '';
    }

    private function restoreTargetPath(string $path): string
    {
        $path = $this->normalizeRelativePath($path);
        if ($path === '' || strpos($path, 'db:') === 0) {
            return '';
        }

        $root = realpath($this->rootDir);
        if (!$root) {
            return '';
        }

        $target = ScanFile::absolute($path, $root);
        $parent = $target !== '' ? $this->nearestExistingParent(dirname($target)) : '';

        return ($parent === '' || !$this->isInsideRoot($root, $parent)) ? '' : $target;
    }

    /** The folder check of ScopedLocalFile::target() for a name that it does not accept. */
    private function encodedTarget(string $path): string
    {
        $root = realpath($this->rootDir);
        $target = is_string($root) ? ScanFile::absolute($path, $root) : '';
        $parent = $target !== '' ? realpath(dirname($target)) : false;
        if ($target === '' || !is_string($parent) || str_replace('\\', '/', $parent) !== dirname($target)) {
            throw new \RuntimeException('The selected file directory is missing or has changed.');
        }

        return $target;
    }

    private function nearestExistingParent(string $path): string
    {
        $candidate = $path;
        while ($candidate !== '' && !is_dir($candidate)) {
            $next = dirname($candidate);
            if ($next === $candidate) {
                return '';
            }
            $candidate = $next;
        }

        $resolved = realpath($candidate);

        return is_string($resolved) ? $resolved : '';
    }

    private function normalizeRelativePath(string $path): string
    {
        $path = ScanRuleEngine::normalizePath($path);

        if ($path === '' || strpos($path, "\0") !== false || strpos($path, '../') !== false || strpos($path, '..\\') !== false) {
            return '';
        }

        return $path;
    }

    private function recordTrustedBaseline(string $path, string $source, int $userId, bool $resolveIssues = true, string $reviewedHash = '', bool &$outdated = false): bool
    {
        clearstatcache(true, $source);
        $hash = is_file($source) ? hash_file('sha256', $source) : '';
        $outdated = is_string($hash) && $hash !== '' && $reviewedHash !== '' && !hash_equals($reviewedHash, $hash);
        if (!is_string($hash) || $hash === '' || $outdated) {
            return false;
        }

        $baseline = [
            'path' => $path,
            'hash' => $hash,
            'size' => is_file($source) ? (int) filesize($source) : 0,
            'modified_at' => is_file($source) ? gmdate('Y-m-d H:i:s', (int) filemtime($source)) : gmdate('Y-m-d H:i:s'),
            'plugin_slug' => '',
            'is_core' => $this->isLikelyCoreFile($path),
            'engine_version' => $this->inspectedEngineVersion($path, $hash),
        ];
        if (!self::isProtectedShadowPath($path) && ScanFile::decode($path) === $path) {
            $shadowResult = $this->shadowCopyManager()->confirmCurrent($path, $userId, $reviewedHash);
            if (empty($shadowResult['ok'])) {
                return false;
            }
        }
        $this->repository->recordFileBaseline($baseline);

        if ($resolveIssues) {
            $this->repository->markScannerIssuesForPath($path, 'resolved', $userId);
        }

        return true;
    }

    /**
     * The rules that already read exactly this content. A scan leaves the file record as it was while a change waits for
     * review, but saves the hash of the content that it read with the finding. Other content must be scanned again.
     */
    private function inspectedEngineVersion(string $path, string $hash): string
    {
        foreach ($this->repository->issuesForPath($path, 50) as $issue) {
            if (($issue['affected_path'] ?? '') === $path && $this->repository->quarantineContentHash($issue) === strtolower($hash)) {
                return (string) ($this->repository->fileRecord($path)['engine_version'] ?? '');
            }
        }

        return '';
    }

    private function shadowCopyManager(): FileShadowCopyManager
    {
        if (!$this->shadowCopyManager instanceof FileShadowCopyManager) {
            $this->shadowCopyManager = FileShadowCopyManager::fromWordPress();
        }

        return $this->shadowCopyManager;
    }

    private function isConfigCleanupPath(string $path): bool
    {
        return $path === ($this->usesSiteRoot() ? WordPressPaths::configPath() : 'wp-config.php');
    }

    private function readConfigLines(string $path): ?array
    {
        $contents = file_get_contents($path, false, null, 0, ConfigCleanupBackup::MAX_BYTES + 1);
        return is_string($contents) ? ConfigCleanupBackup::splitLines($contents) : null;
    }

    /**
     * @param array<int,string> $lines
     * @return array<int,array{line:int,reason:string,snippet:string,manual_only:bool}>
     */
    private function protectedConfigCleanupCandidates(array $lines): array
    {
        $candidates = [];
        $constants = implode('|', ConfigCleanupBackup::BOOTSTRAP_CONSTANTS);

        foreach ($lines as $index => $line) {
            $reason = $this->configCleanupReason((string) $line);
            if ($reason === '') {
                continue;
            }

            $candidates[] = [
                'line' => $index + 1,
                'reason' => $reason,
                'snippet' => $this->redactedConfigSnippet((string) $line),
                'manual_only' => preg_match('~\b(?:' . $constants . ')\b|\$table_prefix\b|wp-settings\.php~i', $line) === 1,
            ];
        }

        return $candidates;
    }

    private function configCleanupReason(string $line): string
    {
        $line = $this->withoutSecretConfigDefinitions($line);
        if (trim($line) === '') {
            return '';
        }

        if (preg_match('~\b(?:eval|assert)\s*\(~i', $line)) {
            return $this->text('Dynamic PHP execution');
        }

        if (preg_match('~\b(?:base64_decode|gzinflate|str_rot13)\s*\(~i', $line)) {
            return $this->text('Encoded or obfuscated payload');
        }

        if (preg_match('~\b(?:shell_exec|system|passthru|proc_open|popen|exec)\s*\(~i', $line) || preg_match('~`[^`]+`~', $line)) {
            return $this->text('Operating system command execution');
        }

        if (preg_match('~\b(?:file_get_contents|wp_remote_get|wp_remote_post|wp_remote_request|fopen|readfile|curl_init|curl_setopt|curl_exec)\s*\([^;]{0,220}https?://~i', $line)) {
            return $this->text('Remote payload fetch');
        }

        if (preg_match('~\b(?:include|include_once|require|require_once)\s*\([^;]{0,220}(?:https?://|\$[a-z_][a-z0-9_]*)~i', $line)) {
            return $this->text('Dynamic or remote include');
        }

        if (preg_match('~preg_replace\s*\([^;]{0,220}/[a-z]*e[a-z]*[\'"]~is', $line)) {
            return $this->text('Legacy regex code execution');
        }

        if (preg_match('~\$_(?:GET|POST|REQUEST|COOKIE)\b[^;]{0,220}\b(?:call_user_func|create_function|include|require)\s*\(~i', $line)) {
            return $this->text('Request-controlled execution path');
        }

        return '';
    }

    private function withoutSecretConfigDefinitions(string $line): string
    {
        $filtered = preg_replace(
            '~define\s*\(\s*["\'](?:DB_PASSWORD|AUTH_KEY|SECURE_AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|AUTH_SALT|SECURE_AUTH_SALT|LOGGED_IN_SALT|NONCE_SALT)["\']\s*,\s*(?:"(?:\\\\.|[^"\\\\])*"|\'(?:\\\\.|[^\'\\\\])*\')\s*\)\s*;?~i',
            '',
            $line
        );

        return is_string($filtered) ? $filtered : $line;
    }

    private function redactedConfigSnippet(string $line): string
    {
        $line = trim($line);
        $line = (string) preg_replace(
            '~(define\s*\(\s*["\'](?:DB_PASSWORD|AUTH_KEY|SECURE_AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|AUTH_SALT|SECURE_AUTH_SALT|LOGGED_IN_SALT|NONCE_SALT)["\']\s*,\s*)["\'].*?["\'](\s*\)\s*;?)~i',
            '$1"[redacted]"$2',
            $line
        );

        if (strlen($line) > 220) {
            return substr($line, 0, 217) . '...';
        }

        return $line;
    }

    private function wpConfigLooksBootable(string $contents): bool
    {
        $required = [
            'DB_NAME',
            'DB_USER',
            'DB_PASSWORD',
            'DB_HOST',
            'ABSPATH',
            'wp-settings.php',
        ];

        foreach ($required as $marker) {
            if (strpos($contents, $marker) === false) {
                return false;
            }
        }

        return true;
    }

    private function backupFile(string $source, string $path, string $purpose): string
    {
        $this->storage->ensure();
        $safePurpose = preg_replace('~[^a-z0-9_-]+~i', '-', $purpose) ?: 'repair';
        $suffix = $this->backupTimestamp();
        if ($suffix === '') {
            return '';
        }
        $backup = $this->storage->baseDir() . '/restore/' . $safePurpose . '/' . $suffix . '/' . basename($path);
        $this->makeDirectory(dirname($backup));
        $copy = $this->filesystem->copy($source, $backup, 0600);

        return !empty($copy['ok']) ? $backup : '';
    }

    private function backupTimestamp(): string
    {
        try {
            return gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
        } catch (\Throwable $error) {
            return '';
        }
    }

    /**
     * @return array<string,mixed>|null
     */
    private function filePayloadForRecheck(string $path, string $source): ?array
    {
        clearstatcache(true, $source);
        $hash = is_file($source) && is_readable($source) ? hash_file('sha256', $source) : false;
        if (!is_string($hash) || $hash === '') {
            return null;
        }

        $modified = (int) filemtime($source);
        $changed = (int) filectime($source);

        return ScanFile::payload([
            'path' => $path,
            'absolute_path' => $source,
            'size' => (int) filesize($source),
            'modified_at' => $modified > 0 ? gmdate('Y-m-d H:i:s', $modified) : $this->nowMysql(),
            'metadata_changed_at' => gmdate('Y-m-d H:i:s', max($changed, 1)),
            'plugin_slug' => $this->pluginSlug($path),
            'is_core' => $this->isLikelyCoreFile($path),
            'official_core_verified' => $this->isOfficialCoreMatch($path, $hash),
            'official_plugin_verified' => $this->isOfficialPluginMatch($path, $hash),
        ], $source, $hash);
    }

    private function isOfficialCoreMatch(string $path, string $hash): bool
    {
        if ($hash === '' || !$this->isLikelyCoreFile($path)) {
            return false;
        }

        $version = function_exists('get_bloginfo') ? (string) get_bloginfo('version') : '';

        try {
            return (new CoreFileVerifier($this->storage, $this->rootDir, $version))->isOfficialCoreMatch($path, $hash);
        } catch (\Throwable $error) {
            return false;
        }
    }

    private function isOfficialPluginMatch(string $path, string $hash): bool
    {
        if ($hash === '' || strpos(WordPressPaths::corePath($path), 'wp-content/plugins/') !== 0) {
            return false;
        }

        try {
            return PluginFileVerifier::fromWordPress()->isOfficialPluginMatch($path, $hash);
        } catch (\Throwable $error) {
            return false;
        }
    }

    private function isEditableTextContents(string $contents): bool
    {
        if (strpos($contents, "\0") !== false) {
            return false;
        }

        return preg_match('//u', $contents) === 1;
    }

    private function pluginSlug(string $path): string
    {
        if (preg_match('~^wp-content/plugins/([^/]+)/~', WordPressPaths::corePath($path), $matches)) {
            return (string) $matches[1];
        }

        return '';
    }

    private function nowMysql(): string
    {
        return function_exists('current_time') ? (string) current_time('mysql', true) : gmdate('Y-m-d H:i:s');
    }

    private function replaceWordPressHtaccessBlock(string $contents): string
    {
        $block = $this->defaultWordPressHtaccessBlock();
        if (preg_match('~# BEGIN WordPress\b.*?# END WordPress~is', $contents) === 1) {
            $updated = preg_replace('~# BEGIN WordPress\b.*?# END WordPress~is', $block, $contents, 1);
            return is_string($updated) ? rtrim($updated) . "\n" : $contents;
        }

        return $block . "\n\n" . ltrim($contents);
    }

    private function defaultWordPressHtaccessBlock(): string
    {
        return <<<'HTACCESS'
# BEGIN WordPress
# The directives (lines) between "BEGIN WordPress" and "END WordPress" are
# dynamically generated, and should only be modified via WordPress filters.
# Any changes to the directives between these markers will be overwritten.
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
HTACCESS;
    }

    private function isLikelyCoreFile(string $path): bool
    {
        $path = WordPressPaths::corePath($path) ?: $path;

        return strpos($path, 'wp-admin/') === 0
            || strpos($path, 'wp-includes/') === 0
            || (strpos($path, 'wp-content/') !== 0 && strpos($path, '/') === false);
    }

    private function isInsideRoot(string $root, string $path): bool
    {
        $root = rtrim(str_replace('\\', '/', $root), '/');
        $path = rtrim(str_replace('\\', '/', $path), '/');

        return $path === $root || strpos($path, $root . '/') === 0;
    }

    private function quarantineDirectory(string $threatId): string
    {
        return $this->storage->baseDir() . '/quarantine/' . preg_replace('/[^a-z0-9_-]/i', '-', $threatId);
    }

    private function metadataPath(string $threatId): string
    {
        return $this->storage->sensitiveFile($this->quarantineDirectory($threatId) . '/metadata.json');
    }

    /**
     * @return array<string,mixed>|null
     */
    private function metadata(string $threatId): ?array
    {
        $path = $this->metadataPath($threatId);
        $decoded = $this->readJson($path);

        if (empty($decoded) || !$this->verifyMetadataSignature($decoded)) {
            return null;
        }

        return $decoded;
    }

    /**
     * @param array<string,mixed> $metadata
     * @return array<string,mixed>
     */
    private function appendQuarantineHistory(array $metadata, string $event, int $userId, string $message): array
    {
        $history = isset($metadata['history']) && is_array($metadata['history']) ? $metadata['history'] : [];
        $history[] = [
            'event' => $event,
            'at' => gmdate('c'),
            'by' => $userId,
            'message' => $message,
        ];
        $metadata['history'] = $history;
        $metadata['last_event'] = $event;
        $metadata['last_event_at'] = gmdate('c');

        return $metadata;
    }

    /**
     * @param array<string,mixed> $metadata
     */
    private function recordQuarantineEvent(string $threatId, array $metadata, string $event, int $userId, string $message): void
    {
        $metadata['status'] = $event;
        $metadata = $this->appendQuarantineHistory($metadata, $event, $userId, $message);
        $this->writeMetadata($this->quarantineDirectory($threatId), $metadata);
    }

    public function recordProtectedQuarantineRestore(string $threatId, string $path, string $restoreId, int $userId): void
    {
        $metadata = $this->metadata($threatId);
        if (($metadata['restore_id'] ?? '') === $restoreId && ($metadata['original_path'] ?? '') === $path
            && ($metadata['status'] ?? '') !== 'restored') {
            $metadata['restored_at'] = gmdate('c');
            $metadata['restored_by'] = $userId;
            $this->recordQuarantineEvent($threatId, $metadata, 'restored', $userId, $this->text('Quarantined file and its scanner finding were restored.'));
            $this->reopenRelatedIssues($metadata, $userId);
        }
    }

    /** The finding that holds the quarantined file: this one, or the finding it was quarantined with. */
    private function quarantineOwner(string $threatId): string
    {
        $own = $this->metadata($threatId);
        $owner = $threatId;
        $latest = $own && ($own['status'] ?? '') !== 'restored' ? (string) ($own['quarantined_at'] ?? '') : '';
        $root = $this->storage->baseDir() . '/quarantine/';
        foreach (array_merge(glob($root . '*/metadata.json') ?: [], glob($root . '*/*-metadata.json') ?: []) as $file) {
            $metadata = $this->readJson($file);
            if (in_array($threatId, (array) ($metadata['related_threat_ids'] ?? []), true) && ($metadata['status'] ?? '') !== 'restored'
                && (string) ($metadata['quarantined_at'] ?? '') > $latest && $this->verifyMetadataSignature($metadata)) {
                $owner = (string) ($metadata['threat_id'] ?? '');
                $latest = (string) $metadata['quarantined_at'];
            }
        }

        return $owner;
    }

    /** @param array<string,mixed> $metadata */
    private function reopenRelatedIssues(array $metadata, int $userId): void
    {
        foreach ((array) ($metadata['related_threat_ids'] ?? []) as $threatId) {
            $issue = $this->repository->issueByThreatId((string) $threatId);
            if (($issue['status'] ?? '') === 'quarantined') {
                $this->repository->markIssueStatus((string) $threatId, 'active', $userId);
            }
        }
    }

    /**
     * @param array<string,mixed> $metadata
     */
    private function quarantinedFileMatchesMetadata(array $metadata, string $source): bool
    {
        $expectedHash = strtolower(trim((string) ($metadata['sha256'] ?? '')));
        if ($expectedHash === '' || !preg_match('/^[a-f0-9]{64}$/', $expectedHash)) {
            return false;
        }

        $actualHash = is_file($source) ? hash_file('sha256', $source) : false;
        if (!is_string($actualHash) || $actualHash === '') {
            return false;
        }

        return hash_equals($expectedHash, strtolower($actualHash));
    }

    /**
     * @return array<string,mixed>
     */
    private function readJson(string $path): array
    {
        if (!is_file($path)) {
            return [];
        }

        $contents = file_get_contents($path);
        if (!is_string($contents)) {
            return [];
        }

        $decoded = \ShieldX\Support\Json::decodeArray($contents);

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param array<string,mixed> $metadata
     * @return array<string,mixed>
     */
    private function formatQuarantineHistoryItem(array $metadata, string $file): array
    {
        $history = isset($metadata['history']) && is_array($metadata['history']) ? array_values(array_filter($metadata['history'], 'is_array')) : [];
        $last = !empty($history) ? (array) $history[count($history) - 1] : [];
        $lastAt = (string) ($last['at'] ?? ($metadata['restored_at'] ?? ($metadata['quarantined_at'] ?? '')));

        return [
            'threat_id' => (string) ($metadata['threat_id'] ?? basename(dirname($file))),
            'rule_id' => (string) ($metadata['rule_id'] ?? ''),
            'type' => (string) ($metadata['type'] ?? ''),
            'severity' => (string) ($metadata['severity'] ?? ''),
            'status' => (string) ($metadata['status'] ?? (!empty($metadata['restored_at']) ? 'restored' : 'quarantined')),
            'original_path' => (string) ($metadata['original_path'] ?? ''),
            'quarantined_path' => (string) ($metadata['quarantined_path'] ?? ''),
            'sha256' => (string) ($metadata['sha256'] ?? ''),
            'size' => (int) ($metadata['size'] ?? 0),
            'quarantined_at' => (string) ($metadata['quarantined_at'] ?? ''),
            'restored_at' => (string) ($metadata['restored_at'] ?? ''),
            'last_event' => (string) ($last['event'] ?? ($metadata['last_event'] ?? 'quarantined')),
            'last_event_at' => $lastAt,
            'last_message' => (string) ($last['message'] ?? ''),
            'history' => $history,
        ];
    }

    /**
     * @param array<string,mixed> $metadata
     */
    private function writeMetadata(string $directory, array $metadata): void
    {
        $metadata['signature'] = [
            'alg' => 'hmac-sha256',
            'value' => $this->signMetadata($metadata),
        ];
        $json = wp_json_encode($metadata, JSON_PRETTY_PRINT);
        if (is_string($json)) {
            $path = $this->storage->sensitiveFile($directory . '/metadata.json', true);
            if ($path === '' || file_put_contents($path, $json . "\n", LOCK_EX) === false) {
                throw new \RuntimeException('Quarantine metadata could not be saved.');
            }
        }
    }

    /**
     * @param array<string,mixed> $metadata
     */
    private function signMetadata(array $metadata, ?string $folder = null): string
    {
        unset($metadata['signature']);
        $this->sortRecursive($metadata);
        $json = wp_json_encode($metadata, JSON_UNESCAPED_SLASHES);

        return is_string($json) ? hash_hmac('sha256', $json, $this->metadataSignatureKey($folder)) : '';
    }

    /**
     * @param array<string,mixed> $metadata
     */
    private function verifyMetadataSignature(array $metadata): bool
    {
        $signature = isset($metadata['signature']) && is_array($metadata['signature'])
            ? $metadata['signature']
            : [];
        $value = (string) ($signature['value'] ?? '');

        if ($value === '' || hash_equals($this->signMetadata($metadata), $value)) {
            return $value !== '';
        }
        foreach ($this->storage->earlierFolders((string) ($metadata['quarantined_at'] ?? '')) as $folder) {
            if (hash_equals($this->signMetadata($metadata, $folder), $value)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function sortRecursive(array &$payload): void
    {
        ksort($payload);
        foreach ($payload as &$value) {
            if (is_array($value)) {
                $this->sortRecursive($value);
            }
        }
        unset($value);
    }

    private function metadataSignatureKey(?string $folder = null): string
    {
        $salt = function_exists('wp_salt') ? (string) wp_salt('auth') : '';

        return hash('sha256', $salt . '|shieldx-quarantine|' . ($folder ?? $this->storage->baseDir()), true);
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

    private function pathIsWritable(string $path): bool
    {
        if (function_exists('wp_is_writable')) {
            return wp_is_writable($path);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Unit tests can run without WordPress; production uses wp_is_writable() above.
        return is_writable($path);
    }

    private function moveFile(string $source, string $target): bool
    {
        $permissions = is_file($source) ? (fileperms($source) & 0777) : null;

        if (rename($source, $target)) {
            return true;
        }

        if (copy($source, $target)) {
            if (is_int($permissions)) {
                $this->filesystem->chmod($target, $permissions, $this->rootDir);
            }

            if (unlink($source)) {
                return true;
            }

            unlink($target);
            return false;
        }

        return false;
    }
}
