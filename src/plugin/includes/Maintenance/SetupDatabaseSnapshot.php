<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/**
 * Database primitives for a setup-only restore point.
 *
 * Option values are opaque bytes and must be stored in an authenticated,
 * private restore-point artifact by the caller.
 */
final class SetupDatabaseSnapshot
{
    private const OPTIONS = [
        'shieldx_login_security_settings',
        'shieldx_human_challenge_settings',
        'shieldx_waf_settings',
        'shieldx_rate_limit_settings',
        'shieldx_hardening_settings',
        'shieldx_lockdown_settings',
        'shieldx_scan_settings',
        'shieldx_log_rotation_settings',
        'shieldx_user_profiler_settings',
        'shieldx_setup_mode_state',
    ];

    /** @var object */
    private $db;

    /** @param object $db */
    public function __construct($db)
    {
        if (!is_object($db) || !isset($db->prefix, $db->options)) {
            throw new \InvalidArgumentException('The WordPress database is unavailable.');
        }
        $this->db = $db;
    }

    public static function fromWordPress(): self
    {
        global $wpdb;
        return new self($wpdb);
    }

    /** @return array<int,string> */
    public static function optionNames(): array
    {
        return self::OPTIONS;
    }

    /** @return array<string,array{value:string,autoload:string}|null> */
    public function captureOptions(array $names = self::OPTIONS): array
    {
        $allowed = array_unique(array_merge(self::OPTIONS, SettingsImportBackup::OPTIONS));
        if (array_diff($names, $allowed) !== []) {
            throw new \InvalidArgumentException('The setup settings snapshot has an invalid scope.');
        }

        return $this->readOptions(false, array_values(array_intersect($allowed, $names)));
    }

    /**
     * Restore only the setup-managed option rows when they still match their
     * recorded post-setup values. Other WordPress options are never modified.
     *
     * @param array<string,array{value:string,autoload:string}|null> $before
     * @param array<string,array{value:string,autoload:string}|null> $expectedCurrent
     */
    public function restoreOptions(array $before, array $expectedCurrent): void
    {
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            throw new \RuntimeException('Setup option restoration is unavailable until it has an ownership-aware targeted restore.');
        }
        $before = $this->validateOptions($before);
        $expectedCurrent = $this->validateOptions($expectedCurrent);
        if (array_keys($before) !== array_keys($expectedCurrent)) {
            throw new \InvalidArgumentException('The setup settings snapshots describe different scopes.');
        }
        $this->restoreRows(array_keys($before), static function (array $current) use ($before, $expectedCurrent): array {
            if ($current !== $expectedCurrent) {
                throw new \RuntimeException('Setup settings changed after the restore point; review them before restoring.');
            }
            return $before;
        }, true);
    }

    /** Review and restore the exact fields together under the affected row locks. */
    public function restoreScopedOptions(array $scopes, bool $preflight = false): void
    {
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            throw new \RuntimeException('Setup option restoration is unavailable until it has an ownership-aware targeted restore.');
        }
        if (array_diff(array_keys($scopes), self::OPTIONS) !== []) {
            throw new \InvalidArgumentException('The setup settings backup has an invalid scope.');
        }
        $names = array_values(array_intersect(self::OPTIONS, array_keys($scopes)));
        $project = static function (array $current) use ($scopes): array {
            $previous = [];
            foreach ($current as $name => $row) {
                $scope = $scopes[$name];
                $restored = SetupOptionDiff::restore($row, $scope);
                if ($restored !== null && $name === \ShieldX\Security\RateLimitSettings::OPTION_NAME) {
                    $paths = [];
                    foreach ($scope['fields'] as $field) {
                        $path = array_slice($field['path'], 1);
                        if ($path === []) {
                            $paths = null;
                            break;
                        }
                        if ($path[0] !== \ShieldX\Security\RateLimitSettings::TARGETED_FIELD_REVISIONS) {
                            $paths[] = $path;
                        }
                    }
                    $bytes = base64_decode($restored['value'], true);
                    if (!is_string($bytes)) {
                        throw new \RuntimeException('The setup rate settings failed validation.');
                    }
                    $restored['value'] = base64_encode(\ShieldX\Security\RateLimitRecoveryMetadata::stripFromSerialized($bytes, $paths));
                }
                $previous[$name] = $restored;
            }
            return $previous;
        };
        if ($preflight) {
            $project($this->readOptions(false, $names));
            return;
        }
        $this->restoreRows($names, $project);
    }

    private function restoreRows(array $names, callable $project, bool $stripRateMetadata = false): void
    {
        $this->withLockedOptions($names, function (array $current) use ($project, $stripRateMetadata): void {
            $before = $project($current);
            $table = $this->identifier((string) $this->db->options);
            foreach ($before as $name => $row) {
                if ($row === $current[$name]) {
                    continue;
                }
                if ($row === null) {
                    $this->query($this->db->prepare("DELETE FROM {$table} WHERE option_name = %s", $name));
                } else {
                    $value = base64_decode($row['value'], true);
                    if (!is_string($value)) {
                        throw new \RuntimeException('The setup option snapshot is invalid.');
                    }
                    if ($stripRateMetadata && $name === \ShieldX\Security\RateLimitSettings::OPTION_NAME) {
                        $value = \ShieldX\Security\RateLimitRecoveryMetadata::stripFromSerialized($value);
                    }
                    $this->query($this->db->prepare(
                        "INSERT INTO {$table} (option_name, option_value, autoload) VALUES (%s, %s, %s) ON DUPLICATE KEY UPDATE option_value = VALUES(option_value), autoload = VALUES(autoload)",
                        $name,
                        $value,
                        $row['autoload']
                    ));
                }
            }
        });
    }

    /** Commit the settings part of a mixed change as one transaction. */
    public function withLockedOptions(array $names, callable $operation): void
    {
        if ($names === []) {
            return;
        }
        if (array_diff($names, self::OPTIONS, SettingsImportBackup::OPTIONS) !== []) {
            throw new \InvalidArgumentException('The coordinated settings scope is invalid.');
        }
        $this->requireInnoDb((string) $this->db->options);
        $this->query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        $this->query('START TRANSACTION');
        try {
            $operation($this->readOptions(true, $names));
            $this->query('COMMIT');
        } catch (\Throwable $error) {
            $this->db->query('ROLLBACK');
            throw $error;
        } finally {
            \ShieldX\Core\RequestCache::clear();
            if (function_exists('wp_cache_delete')) {
                foreach ($names as $name) {
                    wp_cache_delete($name, 'options');
                }
                wp_cache_delete('alloptions', 'options');
                wp_cache_delete('notoptions', 'options');
            }
        }
    }

    /**
     * Create private, deterministic staging tables before setup changes.
     * Both must be retained until the staged data is exported and verified.
     *
     * @return array{stage:string,marker:string,status:string}
     */
    public function prepareEventStage(string $restoreId): array
    {
        [$stage, $marker, $live] = $this->stageNames($restoreId);
        $replacement = $this->replacementStageName($restoreId);
        $journal = 'sxsetup_q_' . substr($stage, strlen('sxsetup_e_'));
        if ($this->tableExists($stage) || $this->tableExists($marker) || $this->tableExists($replacement) || $this->tableExists($journal)) {
            return $this->eventStageStatus($restoreId);
        }
        $hasEvents = $this->tableExists($live);
        if ($hasEvents) {
            $this->requireInnoDb($live);
            $this->requireEventSchema($live);
            (new SetupEventMirror($this->db, $restoreId))->validate();
        }
        $markerSql = $this->identifier($marker);
        try {
            $this->createMarkerTable($markerSql);
            $this->query($this->db->prepare("INSERT INTO {$markerSql} (restore_id, state, event_count, event_strategy) VALUES (%s, %s, 0, %s)", $restoreId, $hasEvents ? 'installing' : 'prepared_empty', 'mirror_ids'));
            if ($hasEvents) {
                $this->query('CREATE TABLE ' . $this->identifier($stage) . ' LIKE ' . $this->identifier($live));
                $this->requireInnoDb($stage);
                $this->query('CREATE TABLE ' . $this->identifier($journal) . ' (seq bigint unsigned NOT NULL AUTO_INCREMENT, event_id bigint unsigned NOT NULL, PRIMARY KEY(seq)) ENGINE=InnoDB');
            }
        } catch (\Throwable $error) {
            // Do not drop either table here: a lost acknowledgement can mean
            // a statement committed, and recovery must inspect both tables.
            throw $error;
        }
        return ['stage' => $hasEvents ? $stage : '', 'marker' => $marker, 'status' => $hasEvents ? 'installing' : 'prepared_empty'];
    }

    public function eventStageName(string $restoreId): string
    {
        return $this->stageNames($restoreId)[0];
    }

    /** @return array{status:string} */
    public function mirrorEventStageBatch(string $restoreId, int $limit = 250): array
    {
        $state = $this->eventStageStatus($restoreId);
        if (in_array($state['status'], ['prepared_empty', 'captured_empty', 'prepared_swap'], true)) {
            return ['status' => 'completed'];
        }
        return (new SetupEventMirror($this->db, $restoreId))->batch($limit);
    }

    public function abortEventMirror(string $restoreId): void
    {
        [, $marker] = $this->stageNames($restoreId);
        if (!$this->tableExists($marker)) {
            return;
        }
        $state = $this->eventStageStatus($restoreId);
        if (in_array($state['status'], ['prepared_empty', 'captured_empty', 'prepared', 'prepared_swap'], true)) {
            return;
        }
        if ($state['status'] !== 'abort_clean') {
            (new SetupEventMirror($this->db, $restoreId))->abort();
        }
        $this->deleteEventStage($restoreId);
    }

    /** The caller must hold the site-wide setup lock. */
    public function stopEventMirrorForDeactivation(string $restoreId): void
    {
        [, $marker] = $this->stageNames($restoreId);
        if (!$this->tableExists($marker)) {
            return;
        }
        $state = $this->eventStageStatus($restoreId);
        if (empty($state['mirror']) || in_array($state['status'], ['prepared_empty', 'captured_empty', 'abort_clean'], true)) {
            return;
        }
        $mirror = new SetupEventMirror($this->db, $restoreId);
        if (in_array($state['status'], ['installing', 'mirroring', 'draining', 'ready', 'invalid', 'aborted'], true)) {
            $mirror->abort();
        } elseif (in_array($state['status'], ['cutover', 'counting', 'captured', 'releasing', 'released'], true)) {
            $mirror->cleanupOwnedTriggers();
        } else {
            throw new \RuntimeException('The visitor-event mirror needs administrator review.');
        }
    }

    /** @return array<string,mixed> */
    public function eventArchiveVerificationStatus(string $restoreId, string $backupId): array
    {
        [, $marker] = $this->stageNames($restoreId);
        $this->requireInnoDb($marker);
        $row = $this->db->get_row($this->db->prepare(
            'SELECT state,event_count,verify_backup_id,verify_page,verify_rows,verify_done,verify_identity FROM ' . $this->identifier($marker) . ' WHERE restore_id=%s',
            $restoreId
        ), ARRAY_A);
        $this->checkRead();
        if (!is_array($row) || !in_array((string) ($row['state'] ?? ''), ['captured', 'releasing', 'released'], true)
            || ((string) ($row['verify_backup_id'] ?? '') !== '' && (string) $row['verify_backup_id'] !== $backupId)) {
            throw new \RuntimeException('The visitor event archive verification state is invalid.');
        }
        return ['status' => !empty($row['verify_done']) ? 'completed' : 'running', 'page' => (int) $row['verify_page'], 'rows' => (int) $row['verify_rows'], 'event_count' => (int) $row['event_count'], 'identity' => (string) $row['verify_identity']];
    }

    /** @return array<string,mixed> */
    public function recordVerifiedEventPage(string $restoreId, string $backupId, int $page, int $rows, bool $last, string $identity): array
    {
        [, $marker] = $this->stageNames($restoreId);
        if ($page < 0 || $rows < 0 || $rows > 1000
            || preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $backupId) !== 1
            || preg_match('/^[a-f0-9]{64}$/', $identity) !== 1) {
            throw new \InvalidArgumentException('The visitor event archive verification cursor is invalid.');
        }
        $markerSql = $this->identifier($marker);
        $this->query('START TRANSACTION');
        try {
            $state = $this->db->get_row($this->db->prepare(
                "SELECT state,event_count,verify_backup_id,verify_page,verify_rows,verify_done,verify_identity FROM {$markerSql} WHERE restore_id=%s FOR UPDATE",
                $restoreId
            ), ARRAY_A);
            $this->checkRead();
            if (!is_array($state) || !in_array((string) ($state['state'] ?? ''), ['captured', 'releasing', 'released'], true)
                || (!empty($state['verify_backup_id']) && (string) $state['verify_backup_id'] !== $backupId)
                || (!empty($state['verify_identity']) && !hash_equals((string) $state['verify_identity'], $identity))
                || (int) $state['verify_page'] !== $page || !empty($state['verify_done'])) {
                throw new \RuntimeException('The visitor event verification cursor changed.');
            }
            $count = (int) $state['verify_rows'] + $rows;
            $expected = (int) $state['event_count'];
            if ($count > $expected || ($last && $count !== $expected)) {
                throw new \RuntimeException('The visitor event verification count is invalid.');
            }
            $updated = $this->query($this->db->prepare(
                "UPDATE {$markerSql} SET verify_backup_id=%s,verify_page=%d,verify_rows=%d,verify_done=%d,verify_identity=%s WHERE restore_id=%s AND verify_page=%d AND verify_done=0",
                $backupId, $page + 1, $count, $last ? 1 : 0, $identity, $restoreId, $page
            ));
            if ($updated !== 1) {
                throw new \RuntimeException('The visitor event verification checkpoint could not be saved.');
            }
            $this->query('COMMIT');
        } catch (\Throwable $error) {
            $this->db->query('ROLLBACK');
            throw $error;
        }
        return $this->eventArchiveVerificationStatus($restoreId, $backupId);
    }

    /**
     * Release the local original stage only after its archive was verified.
     * The marker stays so a later scoped restore can rehydrate from archive.
     */
    public function deleteOriginalEventStageAfterVerified(string $restoreId, string $backupId, int $expectedCount, string $identity): void
    {
        [$stage, $marker] = $this->stageNames($restoreId);
        $state = $this->eventArchiveVerificationStatus($restoreId, $backupId);
        if (($state['status'] ?? '') !== 'completed' || (int) ($state['event_count'] ?? -1) !== $expectedCount
            || (int) ($state['rows'] ?? -1) !== $expectedCount
            || preg_match('/^[a-f0-9]{64}$/', $identity) !== 1
            || !hash_equals((string) ($state['identity'] ?? ''), $identity)) {
            throw new \RuntimeException('The visitor event archive has not been fully verified.');
        }
        $stageState = $this->eventStageStatus($restoreId);
        if (!empty($stageState['mirror'])) {
            (new SetupEventMirror($this->db, $restoreId))->cleanupOwnedTriggers();
        }
        $markerSql = $this->identifier($marker);
        $this->query($this->db->prepare(
            "UPDATE {$markerSql} SET state=%s WHERE restore_id=%s AND state IN (%s,%s)",
            'releasing', $restoreId, 'captured', 'releasing'
        ));
        if ($this->tableExists($stage)) {
            $this->requireInnoDb($stage);
            $this->query('DROP TABLE ' . $this->identifier($stage));
        }
        $journal = 'sxsetup_q_' . substr($stage, strlen('sxsetup_e_'));
        if ($this->tableExists($journal)) {
            $this->requireInnoDb($journal);
            $this->query('DROP TABLE ' . $this->identifier($journal));
        }
        $this->query($this->db->prepare(
            "UPDATE {$markerSql} SET state=%s WHERE restore_id=%s AND state=%s",
            'released', $restoreId, 'releasing'
        ));
    }

    /**
     * Remove a completed stage only when its owning restore point is deleted.
     * A pending or rehydrating stage can contain the sole recoverable copy.
     */
    public function deleteEventStage(string $restoreId, bool $keepMapping = false): void
    {
        [$stage, $marker] = $this->stageNames($restoreId);
        $rehydrated = $this->rehydratedStageName($restoreId);
        $pages = $this->rehydratedPagesName($restoreId);
        $replacement = $this->replacementStageName($restoreId);
        $journal = 'sxsetup_q_' . substr($stage, strlen('sxsetup_e_'));
        $map = 'sxsetup_i_' . substr($stage, strlen('sxsetup_e_'));
        $hasMarker = $this->tableExists($marker);
        $hasStage = $this->tableExists($stage);
        if (!$hasMarker) {
            if ($hasStage || $this->tableExists($rehydrated) || $this->tableExists($pages) || $this->tableExists($map) || $this->tableExists($replacement) || $this->tableExists($journal)) {
                throw new \RuntimeException('An unowned visitor event stage requires manual review.');
            }
            return;
        }
        $this->requireInnoDb($marker);
        $row = $this->db->get_row($this->db->prepare(
            'SELECT * FROM ' . $this->identifier($marker) . ' WHERE restore_id=%s',
            $restoreId
        ), ARRAY_A);
        $this->checkRead();
        if (!is_array($row) || !in_array((string) ($row['state'] ?? ''), ['captured', 'captured_empty', 'releasing', 'released', 'abort_clean'], true)) {
            throw new \RuntimeException('The visitor event stage is still needed by an unfinished operation.');
        }
        if (($row['event_strategy'] ?? '') === 'mirror_ids' && !in_array(($row['state'] ?? ''), ['captured_empty', 'abort_clean'], true)) {
            (new SetupEventMirror($this->db, $restoreId))->cleanupOwnedTriggers();
        }
        if ($this->tableExists($replacement)) {
            $this->requireEmptyEventReplacement($replacement);
        }
        if ($hasStage) {
            $this->query('DROP TABLE ' . $this->identifier($stage));
        }
        if ($this->tableExists($rehydrated)) {
            $this->query('DROP TABLE ' . $this->identifier($rehydrated));
        }
        if ($this->tableExists($pages)) {
            $this->query('DROP TABLE ' . $this->identifier($pages));
        }
        if ($this->tableExists($replacement)) {
            $this->query('DROP TABLE ' . $this->identifier($replacement));
        }
        if ($this->tableExists($journal)) {
            $this->query('DROP TABLE ' . $this->identifier($journal));
        }
        if ($this->tableExists($map)) {
            if ($keepMapping) {
                $this->query($this->db->prepare(
                    'UPDATE ' . $this->identifier($marker) . " SET state='released',backup_id='',rehydrate_state='',page_cursor=0,rows_imported=0,merge_page=0,merge_cursor=0,merge_rows=0,merge_done=0 WHERE restore_id=%s",
                    $restoreId
                ));
                return;
            }
            $this->query('DROP TABLE ' . $this->identifier($map));
        }
        $this->query('DROP TABLE ' . $this->identifier($marker));
    }

    /**
     * Remove stages owned by this site's prefix during an explicit data purge.
     * A marker must contain an ID whose derived name exactly matches the
     * table before any related data is dropped.
     *
     * @return int Number of owned stage groups removed.
     */
    public function purgeOwnedEventStages(): int
    {
        $pattern = method_exists($this->db, 'esc_like') ? $this->db->esc_like('sxsetup_m_') . '%' : 'sxsetup\\_m\\_%';
        $names = $this->db->get_col($this->db->prepare('SHOW TABLES LIKE %s', $pattern), 0);
        $this->checkRead();
        if (!is_array($names)) {
            throw new \RuntimeException('Private setup stage ownership could not be inspected.');
        }
        $ownedGroups = [];
        foreach ($names as $name) {
            $name = (string) $name;
            if (preg_match('/^sxsetup_m_[a-f0-9]{32}$/D', $name) !== 1) {
                continue;
            }
            $this->requireInnoDb($name);
            $rows = $this->db->get_results('SELECT * FROM ' . $this->identifier($name) . ' LIMIT 2', ARRAY_A);
            $this->checkRead();
            if (!is_array($rows) || count($rows) > 1) {
                throw new \RuntimeException('A private setup stage marker is invalid.');
            }
            if ($rows === []) {
                // Interrupted table initialization cannot contain event rows.
                // Its owner cannot be established, so do not remove it.
                continue;
            }
            $restoreId = (string) ($rows[0]['restore_id'] ?? '');
            try {
                [$stage, $marker] = $this->stageNames($restoreId);
            } catch (\Throwable $error) {
                throw new \RuntimeException('A private setup stage marker has an invalid owner.');
            }
            if (!hash_equals($marker, $name)) {
                // It belongs to another WordPress site sharing this database.
                continue;
            }
            $state = (string) ($rows[0]['state'] ?? '');
            if (!in_array($state, ['prepared', 'prepared_swap', 'prepared_empty', 'captured', 'captured_empty', 'releasing', 'released'], true)) {
                throw new \RuntimeException('A private setup stage is in an uncertain state.');
            }
            if (($rows[0]['event_strategy'] ?? '') === 'mirror_ids' && $state !== 'captured_empty') {
                (new SetupEventMirror($this->db, $restoreId))->cleanupOwnedTriggers();
            }
            if ($state === 'prepared_swap') {
                $this->assertEventStageUnchanged($restoreId);
            }
            if ($state === 'prepared' && $this->tableExists($stage)) {
                $count = $this->db->get_var('SELECT 1 FROM ' . $this->identifier($stage) . ' LIMIT 1');
                $this->checkRead();
                if ($count !== null) {
                    throw new \RuntimeException('An unfinished setup stage contains events and requires review.');
                }
            }
            $replacement = $this->replacementStageName($restoreId);
            if ($this->tableExists($replacement)) {
                $this->requireEmptyEventReplacement($replacement);
            }
            $ownedGroups[] = [$stage, $replacement, 'sxsetup_q_' . substr($stage, strlen('sxsetup_e_')), $this->rehydratedStageName($restoreId), $this->rehydratedPagesName($restoreId), 'sxsetup_i_' . substr($stage, strlen('sxsetup_e_')), $marker];
        }
        $removed = 0;
        foreach ($ownedGroups as $group) {
            foreach ($group as $owned) {
                if ($this->tableExists($owned)) {
                    $this->query('DROP TABLE ' . $this->identifier($owned));
                }
            }
            $removed++;
        }
        return $removed;
    }

    /**
     * Start or resume rehydration of a verified archive. A captured local
     * stage is never overwritten. The archive identity remains durable so a
     * different restore point or archive cannot resume the job.
     *
     * @return array<string,mixed>
     */
    public function prepareEventRehydration(string $restoreId, string $backupId, int $expectedCount): array
    {
        [$originalStage, $marker, $live] = $this->stageNames($restoreId);
        $stage = $this->rehydratedStageName($restoreId);
        $pages = $this->rehydratedPagesName($restoreId);
        if (preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $backupId) !== 1 || $expectedCount < 0) {
            throw new \InvalidArgumentException('The setup event archive identity is invalid.');
        }
        $this->requireInnoDb($live);
        $this->requireEventSchema($live);
        $markerSql = $this->identifier($marker);
        $stageSql = $this->identifier($stage);
        $hasMarker = $this->tableExists($marker);
        $hasStage = $this->tableExists($stage);
        if (!$hasMarker && ($hasStage || $this->tableExists($originalStage) || $this->tableExists($pages))) {
            throw new \RuntimeException('An unowned setup event stage already exists.');
        }
        if (!$hasMarker) {
            $this->createMarkerTable($markerSql);
            $this->query($this->db->prepare(
                "INSERT INTO {$markerSql} (restore_id,state,event_count,backup_id,page_cursor,rows_imported,rehydrate_state) VALUES (%s,%s,%d,%s,0,0,%s)",
                $restoreId, 'released', $expectedCount, $backupId, 'running'
            ));
        } else {
            $this->requireInnoDb($marker);
            $row = $this->db->get_row($this->db->prepare("SELECT state,event_count,backup_id,page_cursor,rows_imported,rehydrate_state FROM {$markerSql} WHERE restore_id=%s", $restoreId), ARRAY_A);
            $this->checkRead();
            if (!is_array($row) || !in_array((string) ($row['state'] ?? ''), ['captured', 'releasing', 'released'], true)
                || (int) ($row['event_count'] ?? -1) !== $expectedCount) {
                throw new \RuntimeException('The setup event stage does not match the authenticated archive.');
            }
            $rehydrateState = (string) ($row['rehydrate_state'] ?? '');
            if ($rehydrateState === 'verified' && $hasStage && $this->tableExists($pages) && (string) ($row['backup_id'] ?? '') === $backupId) {
                $this->requireInnoDb($stage);
                if ((int) ($row['rows_imported'] ?? -1) !== $expectedCount) {
                    throw new \RuntimeException('The local visitor event stage is incomplete.');
                }
                return ['status' => 'captured', 'stage' => $stage, 'page' => 0, 'rows' => $expectedCount];
            }
            if ($rehydrateState === '' && !$hasStage && !$this->tableExists($pages)) {
                $this->query($this->db->prepare(
                    "UPDATE {$markerSql} SET rehydrate_state=%s,backup_id=%s,page_cursor=0,rows_imported=0 WHERE restore_id=%s AND state IN (%s,%s,%s) AND rehydrate_state=%s",
                    'running', $backupId, $restoreId, 'captured', 'releasing', 'released', ''
                ));
            } elseif ($rehydrateState !== 'running' || (string) ($row['backup_id'] ?? '') !== $backupId) {
                throw new \RuntimeException('The setup event stage cannot be resumed with this archive.');
            }
        }
        if (!$hasStage) {
            $this->query("CREATE TABLE {$stageSql} LIKE " . $this->identifier($live));
        }
        if (!$this->tableExists($pages)) {
            $this->query('CREATE TABLE ' . $this->identifier($pages) . " (page_index bigint unsigned NOT NULL, first_id bigint unsigned NOT NULL, last_id bigint unsigned NOT NULL, row_count int unsigned NOT NULL, digest char(64) NOT NULL, PRIMARY KEY(page_index)) ENGINE=InnoDB");
        }
        $this->requireInnoDb($stage);
        $this->requireInnoDb($pages);
        return $this->eventRehydrationStatus($restoreId, $backupId);
    }

    /** @return array<string,mixed> */
    public function eventRehydrationStatus(string $restoreId, string $backupId): array
    {
        [, $marker] = $this->stageNames($restoreId);
        $stage = $this->rehydratedStageName($restoreId);
        $row = $this->db->get_row($this->db->prepare(
            'SELECT state,event_count,backup_id,page_cursor,rows_imported,rehydrate_state FROM ' . $this->identifier($marker) . ' WHERE restore_id=%s',
            $restoreId
        ), ARRAY_A);
        $this->checkRead();
        if (!is_array($row) || !in_array((string) ($row['state'] ?? ''), ['captured', 'releasing', 'released'], true)
            || !in_array((string) ($row['rehydrate_state'] ?? ''), ['running', 'verified'], true)
            || (string) ($row['backup_id'] ?? '') !== $backupId) {
            throw new \RuntimeException('The setup event rehydration state is invalid.');
        }
        return ['status' => $row['rehydrate_state'] === 'verified' ? 'captured' : 'rehydrating', 'stage' => $stage, 'page' => (int) $row['page_cursor'], 'rows' => (int) $row['rows_imported'], 'event_count' => (int) $row['event_count']];
    }

    /**
     * Commit a bounded, authenticated archive page and its cursor atomically.
     * @param array<int,array<string,mixed>> $rows
     * @return array<string,mixed>
     */
    public function importEventPage(string $restoreId, string $backupId, int $page, array $rows, bool $last, ?callable $inserter = null): array
    {
        [, $marker] = $this->stageNames($restoreId);
        $stage = $this->rehydratedStageName($restoreId);
        $pages = $this->rehydratedPagesName($restoreId);
        if ($page < 0 || count($rows) > 1000) {
            throw new \InvalidArgumentException('The setup event archive page is invalid.');
        }
        $markerSql = $this->identifier($marker);
        $this->query('START TRANSACTION');
        try {
            $state = $this->db->get_row($this->db->prepare(
                "SELECT state,event_count,backup_id,page_cursor,rows_imported,rehydrate_state FROM {$markerSql} WHERE restore_id=%s FOR UPDATE",
                $restoreId
            ), ARRAY_A);
            $this->checkRead();
            if (!is_array($state) || !in_array((string) ($state['state'] ?? ''), ['captured', 'releasing', 'released'], true) || ($state['rehydrate_state'] ?? '') !== 'running'
                || (string) ($state['backup_id'] ?? '') !== $backupId) {
                throw new \RuntimeException('The setup event rehydration state changed.');
            }
            if ((int) $state['page_cursor'] !== $page) {
                throw new \RuntimeException('The setup event archive page cursor changed.');
            }
            foreach ($rows as $row) {
                if (!is_array($row) || !isset($row['id'])) {
                    throw new \RuntimeException('A saved visitor event could not be imported.');
                }
            }
            $first = $rows === [] ? '0' : (string) $rows[0]['id'];
            $lastId = $rows === [] ? '0' : (string) $rows[count($rows) - 1]['id'];
            if (preg_match('/^[0-9]+$/D', $first) !== 1 || preg_match('/^[0-9]+$/D', $lastId) !== 1) {
                throw new \RuntimeException('The visitor event archive page identifiers are invalid.');
            }
            if ($rows === [] && ((int) $state['event_count'] !== 0 || $page !== 0 || !$last)) {
                throw new \RuntimeException('An unexpected empty visitor event page was found.');
            }
            if ($page > 0) {
                $previous = $this->db->get_var($this->db->prepare(
                    'SELECT last_id FROM ' . $this->identifier($pages) . ' WHERE page_index=%d', $page - 1
                ));
                $this->checkRead();
                if ($previous === null || $this->compareIds($first, (string) $previous) <= 0) {
                    throw new \RuntimeException('Visitor event archive pages are not strictly ordered.');
                }
            }
            if ($inserter !== null) {
                if ((int) $inserter($stage, $rows) !== count($rows)) {
                    throw new \RuntimeException('The visitor event archive page was not imported completely.');
                }
            } else {
                foreach ($rows as $row) {
                    if ($this->db->insert($stage, $row) === false) {
                        throw new \RuntimeException('A saved visitor event could not be imported.');
                    }
                }
            }
            $count = (int) $state['rows_imported'] + count($rows);
            $expected = (int) $state['event_count'];
            if ($count > $expected || ($last && $count !== $expected)) {
                throw new \RuntimeException('The visitor event archive count does not match its manifest.');
            }
            $this->query($this->db->prepare(
                'INSERT INTO ' . $this->identifier($pages) . ' (page_index,first_id,last_id,row_count,digest) VALUES (%d,%s,%s,%d,%s)',
                $page, $first, $lastId, count($rows), $this->eventPageDigest($restoreId, $backupId, $page, $rows)
            ));
            $updated = $this->query($this->db->prepare(
                "UPDATE {$markerSql} SET rehydrate_state=%s,page_cursor=%d,rows_imported=%d WHERE restore_id=%s AND state IN (%s,%s,%s) AND page_cursor=%d",
                $last ? 'verified' : 'running', $page + 1, $count, $restoreId, 'captured', 'releasing', 'released', $page
            ));
            if ($updated !== 1) {
                throw new \RuntimeException('The setup event page checkpoint could not be saved.');
            }
            $this->query('COMMIT');
        } catch (\Throwable $error) {
            $this->db->query('ROLLBACK');
            throw $error;
        }
        return $this->eventRehydrationStatus($restoreId, $backupId);
    }

    /**
     * Remove temporary plaintext copies after a completed event merge.
     * The caller must hold the site-wide setup/restore operation lock.
     */
    public function cleanupCompletedEventRehydration(string $restoreId, string $backupId): void
    {
        [, $marker] = $this->stageNames($restoreId);
        $stage = $this->rehydratedStageName($restoreId);
        $pages = $this->rehydratedPagesName($restoreId);
        $this->requireInnoDb($marker);
        $markerSql = $this->identifier($marker);
        $row = $this->db->get_row($this->db->prepare(
            "SELECT state,backup_id,rehydrate_state,merge_done FROM {$markerSql} WHERE restore_id=%s",
            $restoreId
        ), ARRAY_A);
        $this->checkRead();
        if (!is_array($row) || !in_array((string) ($row['state'] ?? ''), ['captured', 'releasing', 'released'], true)) {
            throw new \RuntimeException('The setup event cleanup marker is invalid.');
        }
        if (($row['rehydrate_state'] ?? '') === '' && !$this->tableExists($stage) && !$this->tableExists($pages)) {
            return;
        }
        if ((string) ($row['backup_id'] ?? '') !== $backupId || (int) ($row['merge_done'] ?? 0) !== 1
            || !in_array((string) ($row['rehydrate_state'] ?? ''), ['verified', 'cleaning'], true)) {
            throw new \RuntimeException('The setup event restore is not ready for cleanup.');
        }
        if ($row['rehydrate_state'] === 'verified') {
            $updated = $this->query($this->db->prepare(
                "UPDATE {$markerSql} SET rehydrate_state=%s WHERE restore_id=%s AND backup_id=%s AND rehydrate_state=%s AND merge_done=1",
                'cleaning', $restoreId, $backupId, 'verified'
            ));
            if ($updated !== 1) {
                throw new \RuntimeException('The setup event cleanup could not be recorded.');
            }
        }
        foreach ([$stage, $pages] as $table) {
            if ($this->tableExists($table)) {
                $this->query('DROP TABLE ' . $this->identifier($table));
            }
        }
        $updated = $this->query($this->db->prepare(
            "UPDATE {$markerSql} SET rehydrate_state='',backup_id='',page_cursor=0,rows_imported=0,merge_page=0,merge_cursor=0,merge_rows=0,merge_done=0 WHERE restore_id=%s AND backup_id=%s AND rehydrate_state=%s AND merge_done=1",
            $restoreId, $backupId, 'cleaning'
        ));
        if ($updated !== 1) {
            throw new \RuntimeException('The setup event cleanup checkpoint could not be saved.');
        }
    }

    /** @return array{stage:string,marker:string,status:string,event_count?:int} */
    public function eventStageStatus(string $restoreId): array
    {
        [$stage, $marker, $live] = $this->stageNames($restoreId);
        $replacement = $this->replacementStageName($restoreId);
        if (!$this->tableExists($marker)) {
            throw new \RuntimeException('The setup event staging tables are incomplete; review them before retrying.');
        }
        $this->requireInnoDb($marker);
        $row = $this->db->get_row($this->db->prepare(
            'SELECT * FROM ' . $this->identifier($marker) . ' WHERE restore_id = %s',
            $restoreId
        ), ARRAY_A);
        if (!is_array($row) || !in_array((string) ($row['state'] ?? ''), ['prepared', 'prepared_swap', 'installing', 'mirroring', 'draining', 'ready', 'cutover', 'invalid', 'aborted', 'abort_clean', 'counting', 'captured', 'prepared_empty', 'captured_empty', 'releasing', 'released'], true)) {
            throw new \RuntimeException('The setup event staging marker is invalid.');
        }
        if ($row['state'] === 'prepared_swap') {
            $hasStage = $this->tableExists($stage);
            $hasReplacement = $this->tableExists($replacement);
            if ($hasStage && !$hasReplacement && $this->tableExists($live)) {
                $this->query($this->db->prepare(
                    'UPDATE ' . $this->identifier($marker) . ' SET state=%s WHERE restore_id=%s AND state=%s',
                    'counting', $restoreId, 'prepared_swap'
                ));
                $row['state'] = 'counting';
            } elseif ($hasStage || !$hasReplacement || !$this->tableExists($live)) {
                throw new \RuntimeException('The visitor-event table swap is incomplete and needs administrator review.');
            }
        }
        $empty = in_array((string) $row['state'], ['prepared_empty', 'captured_empty'], true);
        $released = in_array((string) $row['state'], ['releasing', 'released', 'abort_clean'], true);
        $preparedSwap = $row['state'] === 'prepared_swap';
        if ($empty ? $this->tableExists($stage) : (!$released && !$preparedSwap && !$this->tableExists($stage))) {
            throw new \RuntimeException('The setup event staging tables are incomplete; review them before retrying.');
        }
        if (!$empty && !$released && !$preparedSwap) {
            $this->requireInnoDb($stage);
        }
        $strategy = (string) ($row['event_strategy'] ?? 'preserve_ids');
        return ['stage' => $empty ? '' : $stage, 'marker' => $marker, 'status' => (string) $row['state'], 'event_count' => (int) $row['event_count'], 'strategy' => $strategy === 'mirror_ids' ? 'remap_ids' : $strategy, 'mirror' => $strategy === 'mirror_ids'];
    }

    /** Confirm the atomic visitor cutover never committed for this point. */
    public function assertEventStageUnchanged(string $restoreId): void
    {
        $state = $this->eventStageStatus($restoreId);
        if (!in_array($state['status'], ['prepared', 'prepared_swap', 'prepared_empty'], true) || $state['event_count'] !== 0) {
            throw new \RuntimeException('The visitor-event cutover cannot be classified as unchanged.');
        }
        if ($state['status'] === 'prepared') {
            $count = $this->db->get_var('SELECT id FROM ' . $this->identifier((string) $state['stage']) . ' LIMIT 1');
            $this->checkRead();
            if ($count !== null) {
                throw new \RuntimeException('The unfinished visitor-event stage contains data and needs review.');
            }
        }
        if ($state['status'] === 'prepared_swap') {
            $row = $this->db->get_var('SELECT id FROM ' . $this->identifier($this->replacementStageName($restoreId)) . ' LIMIT 1');
            $this->checkRead();
            if ($row !== null) {
                throw new \RuntimeException('The unused visitor-event replacement contains data and needs review.');
            }
        }
    }

    /** Seal an uncommitted cutover as an empty snapshot without deleting live events. */
    public function sealUnchangedEventStage(string $restoreId): void
    {
        $this->assertEventStageUnchanged($restoreId);
        [, $marker] = $this->stageNames($restoreId);
        $markerSql = $this->identifier($marker);
        $this->query('START TRANSACTION');
        try {
            $row = $this->db->get_row($this->db->prepare(
                "SELECT state,event_count FROM {$markerSql} WHERE restore_id=%s FOR UPDATE",
                $restoreId
            ), ARRAY_A);
            $this->checkRead();
            if (!is_array($row) || !in_array((string) ($row['state'] ?? ''), ['prepared', 'prepared_swap', 'prepared_empty'], true)
                || (int) ($row['event_count'] ?? -1) !== 0) {
                throw new \RuntimeException('The visitor-event cutover changed during recovery.');
            }
            $this->assertEventStageUnchanged($restoreId);
            $newState = in_array($row['state'], ['prepared_empty', 'prepared_swap'], true) ? 'captured_empty' : 'captured';
            $updated = $this->query($this->db->prepare(
                "UPDATE {$markerSql} SET state=%s WHERE restore_id=%s AND state=%s",
                $newState,
                $restoreId,
                $row['state']
            ));
            if ((int) $updated !== 1) {
                throw new \RuntimeException('The unchanged visitor-event state could not be saved.');
            }
            $this->query('COMMIT');
        } catch (\Throwable $error) {
            $this->db->query('ROLLBACK');
            throw $error;
        }
    }

    /** Atomically replace the live history with the prepared empty table. */
    public function captureAndPurgeEvents(string $restoreId): array
    {
        [$stage, $marker, $live] = $this->stageNames($restoreId);
        $replacement = $this->replacementStageName($restoreId);
        $status = $this->eventStageStatus($restoreId);
        if (in_array($status['status'], ['counting', 'captured', 'captured_empty', 'releasing', 'released'], true)) {
            return $status;
        }
        if ($status['status'] === 'prepared_empty') {
            if ($this->tableExists($live)) {
                throw new \RuntimeException('The visitor event table appeared after setup backup started; retry the restore point.');
            }
            $updated = $this->query($this->db->prepare(
                'UPDATE ' . $this->identifier($marker) . ' SET state=%s WHERE restore_id=%s AND state=%s',
                'captured_empty', $restoreId, 'prepared_empty'
            ));
            if ($updated !== 1) {
                throw new \RuntimeException('The empty visitor event snapshot could not be recorded.');
            }
            return $this->eventStageStatus($restoreId);
        }
        if ($status['status'] === 'ready') {
            (new SetupEventMirror($this->db, $restoreId))->cutover();
            return $this->eventStageStatus($restoreId);
        }
        if ($status['status'] !== 'prepared_swap') {
            throw new \RuntimeException('This older unfinished visitor-event backup requires administrator review.');
        }
        $this->requireInnoDb($live);
        $this->requireInnoDb($replacement);
        $this->requireEventSchema($live);
        $this->requireAtomicEventSwap($live);
        $schemas = [];
        foreach ([$live, $replacement] as $table) {
            $definition = $this->db->get_row('SHOW CREATE TABLE ' . $this->identifier($table), ARRAY_A);
            $this->checkRead();
            if (!is_array($definition) || !is_string($definition['Create Table'] ?? null)) {
                throw new \RuntimeException('The visitor-event table schema could not be checked.');
            }
            $schema = str_replace($this->identifier($table), '`event_table`', $definition['Create Table']);
            $schemas[] = preg_replace('/ AUTO_INCREMENT=[0-9]+/', '', $schema);
        }
        if ($schemas[0] !== $schemas[1]) {
            throw new \RuntimeException('The visitor-event table schema changed; restart the restore point.');
        }
        $oldTimeout = $this->db->get_var('SELECT @@SESSION.lock_wait_timeout');
        $this->checkRead();
        if (!is_numeric($oldTimeout)) {
            throw new \RuntimeException('The database metadata lock timeout could not be checked.');
        }
        $this->query('SET SESSION lock_wait_timeout=5');
        try {
            // Both names change in one crash-atomic DDL operation. Metadata
            // locks serialize concurrent readers and writers at the boundary.
            $this->query('RENAME TABLE ' . $this->identifier($live) . ' TO ' . $this->identifier($stage)
                . ', ' . $this->identifier($replacement) . ' TO ' . $this->identifier($live));
        } finally {
            $this->db->query('SET SESSION lock_wait_timeout=' . (int) $oldTimeout);
        }
        return $this->eventStageStatus($restoreId);
    }

    /** Count the immutable stage in durable primary-key pages. */
    public function countEventStageBatch(string $restoreId, int $limit = 1000): array
    {
        [$stage, $marker] = $this->stageNames($restoreId);
        $status = $this->eventStageStatus($restoreId);
        if (!empty($status['mirror']) && $status['status'] !== 'captured_empty') {
            (new SetupEventMirror($this->db, $restoreId))->cleanupOwnedTriggers();
        }
        if (in_array($status['status'], ['captured', 'captured_empty'], true)) {
            return ['status' => 'completed', 'event_count' => (int) $status['event_count']];
        }
        if ($status['status'] !== 'counting') {
            throw new \RuntimeException('The visitor-event snapshot is not ready to count.');
        }
        $limit = max(1, min(1000, $limit));
        $markerSql = $this->identifier($marker);
        $stageSql = $this->identifier($stage);
        $this->query('START TRANSACTION');
        try {
            $row = $this->db->get_row($this->db->prepare(
                "SELECT state,event_count,count_cursor FROM {$markerSql} WHERE restore_id=%s FOR UPDATE", $restoreId
            ), ARRAY_A);
            $this->checkRead();
            if (!is_array($row) || ($row['state'] ?? '') !== 'counting'
                || preg_match('/^[0-9]+$/D', (string) ($row['count_cursor'] ?? '')) !== 1) {
                throw new \RuntimeException('The visitor-event count checkpoint is invalid.');
            }
            $cursor = (string) $row['count_cursor'];
            if ($cursor === '0' && (int) $row['event_count'] === 0) {
                $zero = $this->db->get_var("SELECT id FROM {$stageSql} WHERE id=0 LIMIT 1");
                $this->checkRead();
                if ($zero !== null) {
                    throw new \RuntimeException('The visitor-event snapshot contains an unsupported zero identifier and requires review.');
                }
            }
            $rows = $this->db->get_results($this->db->prepare(
                "SELECT id FROM {$stageSql} WHERE id > CAST(%s AS UNSIGNED) ORDER BY id LIMIT %d", $cursor, $limit
            ), ARRAY_A);
            $this->checkRead();
            if (!is_array($rows)) {
                throw new \RuntimeException('The visitor-event count page could not be read.');
            }
            $done = count($rows) < $limit;
            if ($rows !== []) {
                $cursor = (string) $rows[count($rows) - 1]['id'];
                if (preg_match('/^[1-9][0-9]*$/D', $cursor) !== 1) {
                    throw new \RuntimeException('The visitor-event count cursor is invalid.');
                }
            }
            $count = (int) $row['event_count'] + count($rows);
            $updated = $this->query($this->db->prepare(
                "UPDATE {$markerSql} SET state=%s,event_count=%d,count_cursor=%s WHERE restore_id=%s AND state=%s",
                $done ? 'captured' : 'counting', $count, $cursor, $restoreId, 'counting'
            ));
            if ($updated !== 1) {
                throw new \RuntimeException('The visitor-event count checkpoint could not be saved.');
            }
            $this->query('COMMIT');
        } catch (\Throwable $error) {
            $this->db->query('ROLLBACK');
            throw $error;
        }
        return ['status' => $done ? 'completed' : 'running', 'event_count' => $count];
    }

    /**
     * Check one authenticated visitor-event page for conflicts without writes.
     * The caller persists the returned page cursor between requests.
     *
     * @return array{status:string,page:int}
     */
    public function preflightEventStageBatch(string $restoreId, string $backupId, int $expectedCount, int $page, bool $remapIds = false): array
    {
        if ($remapIds) {
            $this->validateEventSwapSupport();
        }
        [, $marker, $live] = $this->stageNames($restoreId);
        $stage = $this->rehydratedStageName($restoreId);
        $pages = $this->rehydratedPagesName($restoreId);
        if ($page < 0 || $expectedCount < 0 || preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $backupId) !== 1) {
            throw new \InvalidArgumentException('The visitor event preflight is invalid.');
        }
        foreach ([$marker, $stage, $pages, $live] as $table) {
            if (!$this->tableExists($table)) {
                throw new \RuntimeException('The authenticated visitor event snapshot is unavailable.');
            }
            $this->requireInnoDb($table);
        }
        $state = $this->db->get_row($this->db->prepare(
            'SELECT state,event_count,backup_id,page_cursor,rows_imported,rehydrate_state FROM ' . $this->identifier($marker) . ' WHERE restore_id=%s',
            $restoreId
        ), ARRAY_A);
        $this->checkRead();
        if (!is_array($state) || !in_array((string) ($state['state'] ?? ''), ['captured', 'releasing', 'released'], true)
            || ($state['rehydrate_state'] ?? '') !== 'verified' || (string) ($state['backup_id'] ?? '') !== $backupId
            || (int) ($state['event_count'] ?? -1) !== $expectedCount || (int) ($state['rows_imported'] ?? -1) !== $expectedCount
            || $page > (int) ($state['page_cursor'] ?? -1)) {
            throw new \RuntimeException('The authenticated visitor event snapshot is incomplete.');
        }
        if ($page === (int) $state['page_cursor']) {
            return ['status' => 'completed', 'page' => $page];
        }
        $descriptor = $this->db->get_row($this->db->prepare(
            'SELECT first_id,last_id,row_count,digest FROM ' . $this->identifier($pages) . ' WHERE page_index=%d', $page
        ), ARRAY_A);
        $this->checkRead();
        if (!is_array($descriptor) || (int) ($descriptor['row_count'] ?? -1) < 0
            || (int) $descriptor['row_count'] > 1000 || preg_match('/^[a-f0-9]{64}$/', (string) ($descriptor['digest'] ?? '')) !== 1
            || preg_match('/^[0-9]+$/D', (string) ($descriptor['first_id'] ?? '')) !== 1
            || preg_match('/^[0-9]+$/D', (string) ($descriptor['last_id'] ?? '')) !== 1) {
            throw new \RuntimeException('The visitor event preflight page is invalid.');
        }
        $stageSql = $this->identifier($stage);
        $liveSql = $this->identifier($live);
        $range = $this->db->prepare('saved.id >= CAST(%s AS UNSIGNED) AND saved.id <= CAST(%s AS UNSIGNED)',
            (string) $descriptor['first_id'], (string) $descriptor['last_id']);
        $rows = $this->db->get_results($this->db->prepare(
            "SELECT * FROM {$stageSql} WHERE id >= CAST(%s AS UNSIGNED) AND id <= CAST(%s AS UNSIGNED) ORDER BY id LIMIT 1001",
            (string) $descriptor['first_id'], (string) $descriptor['last_id']
        ), ARRAY_A);
        $this->checkRead();
        if (!is_array($rows) || count($rows) !== (int) $descriptor['row_count']
            || !hash_equals((string) $descriptor['digest'], $this->eventPageDigest($restoreId, $backupId, $page, $rows))) {
            throw new \RuntimeException('The visitor event preflight page failed integrity verification.');
        }
        if ($remapIds) {
            $remap = new SetupEventIdRemap($this->db, $restoreId);
            $remap->prepare();
            $remap->verifyExisting($rows);
            return ['status' => 'running', 'page' => $page + 1];
        }
        $columns = $this->db->get_col("SHOW COLUMNS FROM {$liveSql}", 0);
        $this->checkRead();
        if (!is_array($columns) || !in_array('id', $columns, true) || $columns === []) {
            throw new \RuntimeException('The visitor event schema could not be verified.');
        }
        $comparisons = [];
        foreach ($columns as $column) {
            $column = $this->identifier((string) $column);
            $comparisons[] = "NOT (live.{$column} <=> saved.{$column})";
        }
        $conflicts = $this->db->get_var("SELECT COUNT(*) FROM {$stageSql} saved INNER JOIN {$liveSql} live ON live.id = saved.id WHERE {$range} AND (" . implode(' OR ', $comparisons) . ')');
        $this->checkRead();
        if ((int) $conflicts !== 0) {
            throw new \RuntimeException('A newer visitor event conflicts with the saved history. No setup changes were restored.');
        }
        return ['status' => 'running', 'page' => $page + 1];
    }

    /**
     * Merge a bounded page of captured events without deleting newer events.
     * A durable cursor commits in the same transaction as each inserted page.
     *
     * @return array<string,mixed>
     */
    public function restoreEventStageBatch(string $restoreId, int $batchRows = 250, bool $remapIds = false): array
    {
        if ($remapIds) {
            $this->validateEventSwapSupport();
        }
        [, $marker, $live] = $this->stageNames($restoreId);
        $stage = $this->rehydratedStageName($restoreId);
        $pages = $this->rehydratedPagesName($restoreId);
        $this->requireInnoDb($marker);
        $initial = $this->db->get_row($this->db->prepare(
            'SELECT state,rehydrate_state FROM ' . $this->identifier($marker) . ' WHERE restore_id=%s', $restoreId
        ), ARRAY_A);
        $this->checkRead();
        if (is_array($initial) && ($initial['state'] ?? '') === 'captured_empty') {
            return ['status' => 'completed', 'rows' => 0, 'cursor' => '0'];
        }
        if (!is_array($initial) || !in_array((string) ($initial['state'] ?? ''), ['captured', 'releasing', 'released'], true)
            || ($initial['rehydrate_state'] ?? '') !== 'verified' || !$this->tableExists($stage) || !$this->tableExists($pages)) {
            throw new \RuntimeException('The authenticated visitor event snapshot has not been rehydrated.');
        }
        $this->requireInnoDb($stage);
        $this->requireInnoDb($pages);
        $this->requireInnoDb($live);
        $remap = null;
        if ($remapIds) {
            $remap = new SetupEventIdRemap($this->db, $restoreId);
            $remap->prepare();
        }
        $liveSql = $this->identifier($live);
        $stageSql = $this->identifier($stage);
        $markerSql = $this->identifier($marker);
        $pagesSql = $this->identifier($pages);
        $columns = $this->db->get_col("SHOW COLUMNS FROM {$liveSql}", 0);
        $this->checkRead();
        if (!is_array($columns) || !in_array('id', $columns, true) || $columns === []) {
            throw new \RuntimeException('The visitor event schema could not be verified.');
        }
        $comparisons = [];
        foreach ($columns as $column) {
            $column = $this->identifier((string) $column);
            $comparisons[] = "NOT (live.{$column} <=> saved.{$column})";
        }
        $this->query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        $this->query('START TRANSACTION');
        try {
            $state = $this->db->get_row($this->db->prepare(
                "SELECT state,event_count,backup_id,page_cursor,merge_page,merge_cursor,merge_rows,merge_done FROM {$markerSql} WHERE restore_id=%s FOR UPDATE",
                $restoreId
            ), ARRAY_A);
            $this->checkRead();
            if (!is_array($state) || !in_array((string) ($state['state'] ?? ''), ['captured', 'releasing', 'released'], true)) {
                throw new \RuntimeException('The visitor event snapshot is unavailable.');
            }
            if ((int) ($state['merge_done'] ?? 0) === 1) {
                $this->query('COMMIT');
                return ['status' => 'completed', 'rows' => (int) $state['merge_rows'], 'cursor' => (string) $state['merge_cursor']];
            }
            $cursor = (string) ($state['merge_cursor'] ?? '0');
            if (preg_match('/^[0-9]+$/D', $cursor) !== 1) {
                throw new \RuntimeException('The visitor event restore cursor is invalid.');
            }
            $page = (int) ($state['merge_page'] ?? 0);
            if ($page >= (int) ($state['page_cursor'] ?? 0)) {
                if ((int) $state['merge_rows'] !== (int) $state['event_count']) {
                    throw new \RuntimeException('The saved visitor event count is incomplete.');
                }
                $this->query($this->db->prepare("UPDATE {$markerSql} SET merge_done=1 WHERE restore_id=%s", $restoreId));
                $this->query('COMMIT');
                return ['status' => 'completed', 'rows' => (int) $state['merge_rows'], 'cursor' => $cursor];
            }
            $descriptor = $this->db->get_row($this->db->prepare(
                "SELECT first_id,last_id,row_count,digest FROM {$pagesSql} WHERE page_index=%d FOR UPDATE", $page
            ), ARRAY_A);
            $this->checkRead();
            if (!is_array($descriptor) || (int) ($descriptor['row_count'] ?? -1) < 0
                || (int) $descriptor['row_count'] > 1000 || preg_match('/^[a-f0-9]{64}$/', (string) ($descriptor['digest'] ?? '')) !== 1) {
                throw new \RuntimeException('The authenticated visitor event page is invalid.');
            }
            $pageRows = $this->db->get_results($this->db->prepare(
                "SELECT * FROM {$stageSql} WHERE id >= CAST(%s AS UNSIGNED) AND id <= CAST(%s AS UNSIGNED) ORDER BY id LIMIT 1001 FOR UPDATE",
                (string) $descriptor['first_id'], (string) $descriptor['last_id']
            ), ARRAY_A);
            $this->checkRead();
            if (!is_array($pageRows) || count($pageRows) !== (int) $descriptor['row_count']
                || !hash_equals((string) $descriptor['digest'], $this->eventPageDigest($restoreId, (string) $state['backup_id'], $page, $pageRows))) {
                throw new \RuntimeException('The visitor event restore page failed integrity verification.');
            }
            $remaining = array_values(array_filter($pageRows, function (array $row) use ($cursor): bool {
                return $this->compareIds((string) $row['id'], $cursor) > 0;
            }));
            if ($remaining === []) {
                $this->query($this->db->prepare("UPDATE {$markerSql} SET merge_page=%d WHERE restore_id=%s", $page + 1, $restoreId));
                $this->query('COMMIT');
                return ['status' => 'running', 'rows' => (int) $state['merge_rows'], 'cursor' => $cursor];
            }
            $selected = array_slice($remaining, 0, max(1, min($remapIds ? 25 : 1000, $batchRows)));
            $end = (string) $selected[count($selected) - 1]['id'];
            $range = $this->db->prepare('saved.id > CAST(%s AS UNSIGNED) AND saved.id <= CAST(%s AS UNSIGNED)', $cursor, $end);
            if ($remap instanceof SetupEventIdRemap) {
                $remap->merge($selected);
            } else {
                $conflicts = $this->db->get_var("SELECT COUNT(*) FROM {$stageSql} saved INNER JOIN {$liveSql} live ON live.id = saved.id WHERE {$range} AND (" . implode(' OR ', $comparisons) . ')');
                $this->checkRead();
                if ((int) $conflicts !== 0) {
                    throw new \RuntimeException('A newer visitor event has the same identifier as a saved event. Earlier batches may already have been restored; review before retrying.');
                }
                $this->query("INSERT INTO {$liveSql} SELECT saved.* FROM {$stageSql} saved LEFT JOIN {$liveSql} live ON live.id = saved.id WHERE {$range} AND live.id IS NULL");
            }
            $count = (int) $state['merge_rows'] + count($selected);
            if ($count > (int) $state['event_count']) {
                throw new \RuntimeException('The saved visitor event count is invalid.');
            }
            $this->query($this->db->prepare(
                "UPDATE {$markerSql} SET merge_cursor=%s,merge_rows=%d,merge_page=%d WHERE restore_id=%s",
                $end, $count, count($selected) === count($remaining) ? $page + 1 : $page, $restoreId
            ));
            $this->query('COMMIT');
        } catch (\Throwable $error) {
            $this->db->query('ROLLBACK');
            throw $error;
        }
        return ['status' => 'running', 'rows' => $count, 'cursor' => $end];
    }

    /** @return array<string,array{value:string,autoload:string}|null> */
    private function readOptions(bool $forUpdate, array $names): array
    {
        if ($names === []) {
            return [];
        }
        $table = $this->identifier((string) $this->db->options);
        $placeholders = implode(', ', array_fill(0, count($names), '%s'));
        $sql = $this->db->prepare("SELECT option_name, option_value, autoload FROM {$table} WHERE option_name IN ({$placeholders})" . ($forUpdate ? ' FOR UPDATE' : ''), ...$names);
        $rows = $this->db->get_results($sql, ARRAY_A);
        $this->checkRead();
        if (!is_array($rows)) {
            throw new \RuntimeException('Setup settings could not be read.');
        }
        $snapshot = array_fill_keys($names, null);
        foreach ($rows as $row) {
            if (!is_array($row) || !is_string($row['option_name'] ?? null)) {
                throw new \RuntimeException('The setup settings snapshot is invalid.');
            }
            $name = $row['option_name'];
            if (!array_key_exists($name, $snapshot)) {
                foreach ($names as $expected) {
                    // Resolve aliases using the option column's collation, including its padding rules.
                    if (count($names) > 1) {
                        $lookup = $this->db->prepare("SELECT option_name FROM {$table} WHERE option_name = %s", $expected);
                        $matched = $this->db->get_var($lookup);
                        $this->checkRead();
                        if ($matched !== $name) {
                            continue;
                        }
                    }
                    $conflict = \ShieldX\Security\RateLimitOptionConflict::between($expected, $name);
                    throw $conflict;
                }
                throw new \RuntimeException('The setup settings snapshot is invalid.');
            }
            if (!is_string($row['option_value'] ?? null) || !is_string($row['autoload'] ?? null)) {
                throw new \RuntimeException('The setup settings snapshot is invalid.');
            }
            $snapshot[$name] = ['value' => base64_encode($row['option_value']), 'autoload' => $row['autoload']];
        }
        return $snapshot;
    }

    /** @param array<string,mixed> $values @return array<string,array{value:string,autoload:string}|null> */
    private function validateOptions(array $values): array
    {
        if (array_diff(array_keys($values), self::OPTIONS) !== []) {
            throw new \InvalidArgumentException('The setup settings snapshot has an invalid scope.');
        }
        $result = [];
        foreach (array_intersect(self::OPTIONS, array_keys($values)) as $name) {
            $row = $values[$name];
            if ($row !== null && (!is_array($row) || !isset($row['value'], $row['autoload'])
                || !is_string($row['value']) || base64_decode($row['value'], true) === false
                || !is_string($row['autoload']) || strlen($row['autoload']) > 20)) {
                throw new \InvalidArgumentException('The setup settings snapshot contains an invalid row.');
            }
            $result[$name] = $row === null ? null : ['value' => $row['value'], 'autoload' => $row['autoload']];
        }
        return $result;
    }

    /** @return array{string,string,string} */
    private function stageNames(string $restoreId): array
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) !== 1) {
            throw new \InvalidArgumentException('The restore point identifier is invalid.');
        }
        $prefix = (string) $this->db->prefix;
        // Deliberately do not use the WordPress table prefix: ordinary full
        // backups must not discover an in-progress private setup snapshot.
        $suffix = substr(hash('sha256', $prefix . ':' . $restoreId), 0, 32);
        $stage = 'sxsetup_e_' . $suffix;
        $marker = 'sxsetup_m_' . $suffix;
        $live = $prefix . 'shieldx_user_events';
        foreach ([$stage, $marker, $live, (string) $this->db->options] as $table) {
            $this->identifier($table);
        }
        return [$stage, $marker, $live];
    }

    private function rehydratedStageName(string $restoreId): string
    {
        return 'sxsetup_r_' . substr($this->stageNames($restoreId)[0], strlen('sxsetup_e_'));
    }

    private function replacementStageName(string $restoreId): string
    {
        return 'sxsetup_n_' . substr($this->stageNames($restoreId)[0], strlen('sxsetup_e_'));
    }

    private function requireEmptyEventReplacement(string $table): void
    {
        $this->requireInnoDb($table);
        $row = $this->db->get_var('SELECT id FROM ' . $this->identifier($table) . ' LIMIT 1');
        $this->checkRead();
        if ($row !== null) {
            throw new \RuntimeException('The unused visitor-event replacement contains data and needs review.');
        }
    }

    private function rehydratedPagesName(string $restoreId): string
    {
        return 'sxsetup_p_' . substr($this->stageNames($restoreId)[0], strlen('sxsetup_e_'));
    }

    /** @param array<int,array<string,mixed>> $rows */
    private function eventPageDigest(string $restoreId, string $backupId, int $page, array $rows): string
    {
        $key = function_exists('wp_salt') ? (string) wp_salt('auth') : '';
        if ($key === '') {
            throw new \RuntimeException('The visitor event integrity key is unavailable.');
        }
        $canonical = [];
        $previous = '0';
        foreach ($rows as $row) {
            if (!is_array($row) || !isset($row['id'])) {
                throw new \RuntimeException('A saved visitor event is invalid.');
            }
            $id = (string) $row['id'];
            if (preg_match('/^[0-9]+$/D', $id) !== 1 || $this->compareIds($id, $previous) <= 0) {
                throw new \RuntimeException('Saved visitor event identifiers are not strictly ordered.');
            }
            $previous = $id;
            ksort($row);
            foreach ($row as $column => $value) {
                if (!is_string($column) || (!is_scalar($value) && $value !== null)) {
                    throw new \RuntimeException('A saved visitor event contains an invalid value.');
                }
                $row[$column] = $value === null ? null : (string) $value;
            }
            $canonical[] = $row;
        }
        return hash_hmac('sha256', serialize([$restoreId, $backupId, $page, $canonical]), $key);
    }

    private function compareIds(string $left, string $right): int
    {
        $left = ltrim($left, '0');
        $right = ltrim($right, '0');
        $left = $left === '' ? '0' : $left;
        $right = $right === '' ? '0' : $right;
        return strlen($left) === strlen($right) ? strcmp($left, $right) : (strlen($left) <=> strlen($right));
    }

    private function identifier(string $value): string
    {
        if ($value === '' || strlen($value) > 64 || preg_match('/^[A-Za-z0-9_$]+$/D', $value) !== 1) {
            throw new \RuntimeException('The database table name is unsafe.');
        }
        return '`' . $value . '`';
    }

    private function tableExists(string $table): bool
    {
        $escaped = method_exists($this->db, 'esc_like') ? $this->db->esc_like($table) : addcslashes($table, '_%\\');
        $found = $this->db->get_var($this->db->prepare('SHOW TABLES LIKE %s', $escaped));
        $this->checkRead();
        return (string) $found === $table;
    }

    private function requireInnoDb(string $table): void
    {
        $row = $this->db->get_row($this->db->prepare('SHOW TABLE STATUS WHERE Name = %s', $table), ARRAY_A);
        $this->checkRead();
        if (!is_array($row) || strcasecmp((string) ($row['Engine'] ?? ''), 'InnoDB') !== 0) {
            throw new \RuntimeException('Setup restore points require transactional InnoDB tables.');
        }
    }

    private function createMarkerTable(string $table): void
    {
        $this->query("CREATE TABLE {$table} (restore_id varchar(96) NOT NULL, state varchar(16) NOT NULL, event_count bigint unsigned NOT NULL DEFAULT 0, count_cursor varchar(20) NOT NULL DEFAULT '0', event_strategy varchar(16) NOT NULL DEFAULT 'preserve_ids', remap_initialized tinyint unsigned NOT NULL DEFAULT 0, remap_high_water bigint unsigned NOT NULL DEFAULT 0, remap_auth char(64) NOT NULL DEFAULT '', backup_id varchar(96) NOT NULL DEFAULT '', rehydrate_state varchar(16) NOT NULL DEFAULT '', page_cursor bigint unsigned NOT NULL DEFAULT 0, rows_imported bigint unsigned NOT NULL DEFAULT 0, merge_page bigint unsigned NOT NULL DEFAULT 0, merge_cursor bigint unsigned NOT NULL DEFAULT 0, merge_rows bigint unsigned NOT NULL DEFAULT 0, merge_done tinyint unsigned NOT NULL DEFAULT 0, verify_backup_id varchar(96) NOT NULL DEFAULT '', verify_page bigint unsigned NOT NULL DEFAULT 0, verify_rows bigint unsigned NOT NULL DEFAULT 0, verify_done tinyint unsigned NOT NULL DEFAULT 0, verify_identity char(64) NOT NULL DEFAULT '', PRIMARY KEY (restore_id)) ENGINE=InnoDB");
    }

    public function validateEventSwapSupport(): void
    {
        $table = (string) $this->db->prefix . 'shieldx_user_events';
        if (!$this->tableExists($table)) {
            return;
        }
        $this->requireInnoDb($table);
        $this->requireEventSchema($table);
        SetupEventMirror::validateLive($this->db, $table);
    }

    private function requireAtomicEventSwap(string $table): void
    {
        $version = (string) $this->db->get_var('SELECT VERSION()');
        $this->checkRead();
        $maria = stripos($version, 'mariadb') !== false;
        if ($maria) {
            if (preg_match('/(?:^|[^0-9])(10\\.[0-9]+\\.[0-9]+|1[1-9]\\.[0-9]+\\.[0-9]+)(?:[^0-9]|$)/', $version, $match) !== 1
                || version_compare($match[1], '10.6.1', '<')) {
                throw new \RuntimeException('This database does not support crash-safe visitor-event snapshots.');
            }
        } elseif (preg_match('/^([0-9]+\\.[0-9]+\\.[0-9]+)/', $version, $match) !== 1
            || version_compare($match[1], '8.0.0', '<')) {
            throw new \RuntimeException('This database does not support crash-safe visitor-event snapshots.');
        }
        $database = (string) $this->db->get_var('SELECT DATABASE()');
        $this->checkRead();
        $grants = $this->db->get_col('SHOW GRANTS FOR CURRENT_USER()', 0);
        $this->checkRead();
        if ($database === '' || !is_array($grants)) {
            throw new \RuntimeException('Database permissions could not be verified for the visitor-event restore point.');
        }
        $globalSelect = false;
        $databasePrivileges = [];
        foreach ($grants as $grant) {
            $grant = (string) $grant;
            if (stripos($grant, 'REVOKE ') === 0) {
                throw new \RuntimeException('Database permissions include partial revocations and cannot be verified safely.');
            }
            if (preg_match('/^GRANT (.+?) ON (.+?) TO /i', $grant, $parts) !== 1) {
                continue;
            }
            $scope = str_replace('`', '', (string) $parts[2]);
            $privileges = array_map('trim', explode(',', strtoupper((string) $parts[1])));
            $all = in_array('ALL PRIVILEGES', $privileges, true) || in_array('ALL', $privileges, true);
            if ($scope === '*.*' && ($all || in_array('SELECT', $privileges, true))) {
                $globalSelect = true;
            }
            if ($scope === '*.*' || strcasecmp($scope, $database . '.*') === 0) {
                if ($all) {
                    $databasePrivileges['ALL'] = true;
                }
                foreach ($privileges as $privilege) {
                    $databasePrivileges[$privilege] = true;
                }
            }
        }
        $required = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'CREATE', 'DROP', 'ALTER', 'INDEX', 'TRIGGER'];
        if (!$globalSelect || (!isset($databasePrivileges['ALL']) && array_diff($required, array_keys($databasePrivileges)) !== [])) {
            throw new \RuntimeException('This database account cannot safely inspect visitor-event dependencies. Global SELECT and database-wide SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, and TRIGGER permissions are required; use a full restore point or ask the database administrator.');
        }
        $triggers = $this->db->get_var($this->db->prepare(
            'SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE=%s', $table
        ));
        $this->checkRead();
        $foreignKeys = $this->db->get_var($this->db->prepare(
            'SELECT COUNT(*) FROM information_schema.KEY_COLUMN_USAGE WHERE REFERENCED_TABLE_NAME IS NOT NULL AND ((TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s) OR (REFERENCED_TABLE_SCHEMA=DATABASE() AND REFERENCED_TABLE_NAME=%s))', $table, $table
        ));
        $this->checkRead();
        if ((int) $triggers !== 0 || (int) $foreignKeys !== 0) {
            throw new \RuntimeException('Visitor-event tables with triggers or foreign keys cannot be safely captured.');
        }
    }

    private function requireEventSchema(string $table): void
    {
        $name = $this->identifier($table);
        $column = $this->db->get_row("SHOW COLUMNS FROM {$name} LIKE 'id'", ARRAY_A);
        $this->checkRead();
        $indexes = $this->db->get_results("SHOW INDEX FROM {$name} WHERE Key_name = 'PRIMARY'", ARRAY_A);
        $this->checkRead();
        if (!is_array($column) || stripos((string) ($column['Extra'] ?? ''), 'auto_increment') === false
            || !is_array($indexes) || count($indexes) !== 1 || (string) ($indexes[0]['Column_name'] ?? '') !== 'id') {
            throw new \RuntimeException('The visitor event table does not have the required primary key.');
        }
    }

    /** @return int */
    private function query(string $sql): int
    {
        $result = $this->db->query($sql);
        if ($result === false) {
            throw new \RuntimeException('A setup database operation failed; no unsafe retry was attempted.');
        }
        return (int) $result;
    }

    private function checkRead(): void
    {
        if (!empty($this->db->last_error)) {
            throw new \RuntimeException('A setup database read failed.');
        }
    }
}
