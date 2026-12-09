<?php

declare(strict_types=1);

// Run against a disposable MySQL container, never an existing site database.
define('ABSPATH', dirname(__DIR__, 2) . '/');
define('ARRAY_A', 'ARRAY_A');
require dirname(__DIR__) . '/bootstrap.php';

mysqli_report(MYSQLI_REPORT_OFF);

final class SetupScopedIntegrationDb
{
    public $prefix = 'sxint_';
    public $options = 'sxint_options';
    public $last_error = '';
    public $connection;
    public $failDelete = false;
    public $loseCommitAcknowledgement = false;
    public $loseRenameAcknowledgement = false;
    public $afterRangeLock;

    public function __construct(string $user = 'root', string $password = 'temporary')
    {
        $this->connection = new mysqli('127.0.0.1', $user, $password, 'shieldx_scope', 3306);
        if ($this->connection->connect_errno) {
            throw new RuntimeException('Disposable MySQL connection failed.');
        }
    }

    public function prepare(string $sql, ...$args): string
    {
        foreach ($args as $arg) {
            $replacement = is_int($arg) ? (string) $arg : "'" . $this->connection->real_escape_string((string) $arg) . "'";
            $sql = preg_replace('/%[sd]/', str_replace(['\\', '$'], ['\\\\', '\\$'], $replacement), $sql, 1);
        }
        return $sql;
    }

    public function esc_like(string $value): string
    {
        return addcslashes($value, '_%\\');
    }

    public function query(string $sql)
    {
        if ($this->failDelete && strpos($sql, 'RENAME TABLE `sxint_shieldx_user_events`') === 0) {
            $this->last_error = 'Injected failure';
            return false;
        }
        $result = $this->connection->query($sql);
        $this->last_error = $this->connection->error;
        if (strpos($sql, 'RENAME TABLE `sxint_shieldx_user_events`') === 0 && $result !== false && $this->loseRenameAcknowledgement) {
            $this->loseRenameAcknowledgement = false;
            $this->last_error = 'Injected lost rename acknowledgement';
            return false;
        }
        if ($sql === 'COMMIT' && $result !== false && $this->loseCommitAcknowledgement) {
            $this->loseCommitAcknowledgement = false;
            $this->last_error = 'Injected lost commit acknowledgement';
            return false;
        }
        if ($result === false) {
            return false;
        }
        if ($result instanceof mysqli_result) {
            $count = $result->num_rows;
            $result->free();
            return $count;
        }
        return max(0, $this->connection->affected_rows);
    }

    public function get_results(string $sql, $output = ARRAY_A)
    {
        $result = $this->connection->query($sql);
        $this->last_error = $this->connection->error;
        if ($result === false) {
            return null;
        }
        $rows = $result->fetch_all(MYSQLI_ASSOC);
        $result->free();
        if ($this->afterRangeLock !== null && strpos($sql, ' FOR UPDATE') !== false
            && strpos($sql, 'sxint_shieldx_user_events') !== false) {
            $callback = $this->afterRangeLock;
            $this->afterRangeLock = null;
            $callback();
        }
        return $rows;
    }

    public function get_row(string $sql, $output = ARRAY_A)
    {
        $rows = $this->get_results($sql, $output);
        return is_array($rows) ? ($rows[0] ?? null) : null;
    }

    public function get_var(string $sql)
    {
        $row = $this->get_row($sql);
        return is_array($row) ? reset($row) : null;
    }

    public function get_col(string $sql, int $column = 0)
    {
        $rows = $this->get_results($sql);
        return is_array($rows) ? array_map(static function (array $row) use ($column) {
            return array_values($row)[$column] ?? null;
        }, $rows) : null;
    }
}

function scopedAssert(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

/** Model a restore point prepared by version 2.0.200 before this upgrade. */
function scopedPrepareLegacy(\ShieldX\Maintenance\SetupDatabaseSnapshot $snapshot, SetupScopedIntegrationDb $db, string $id): array
{
    $state = $snapshot->prepareEventStage($id);
    if (($state['status'] ?? '') === 'prepared_empty') {
        return $state;
    }
    $stage = (string) $state['stage'];
    $suffix = substr($stage, strlen('sxsetup_e_'));
    $replacement = 'sxsetup_n_' . $suffix;
    $journal = 'sxsetup_q_' . $suffix;
    scopedAssert($db->query('DROP TABLE `' . $journal . '`') !== false, 'Could not prepare the legacy fixture.');
    scopedAssert($db->query('RENAME TABLE `' . $stage . '` TO `' . $replacement . '`') !== false, 'Could not prepare the legacy replacement.');
    scopedAssert($db->query($db->prepare('UPDATE `' . $state['marker'] . '` SET state=%s,event_strategy=%s WHERE restore_id=%s', 'prepared_swap', 'remap_ids', $id)) === 1, 'Could not prepare the legacy marker.');
    return $state;
}

$db = new SetupScopedIntegrationDb();
$db->query('CREATE TABLE sxint_options (option_id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY, option_name varchar(191) NOT NULL UNIQUE, option_value longtext NOT NULL, autoload varchar(20) NOT NULL) ENGINE=InnoDB');
$db->query('CREATE TABLE sxint_shieldx_user_events (id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY, visitor_id varchar(64) NOT NULL, uri varchar(255) NOT NULL) ENGINE=InnoDB');
$db->query("INSERT INTO sxint_options (option_name, option_value, autoload) VALUES ('shieldx_waf_settings', 'before', 'no'), ('shieldx_lockdown_settings', 'lock-before', 'no'), ('unrelated', 'keep', 'yes')");
$snapshot = new \ShieldX\Maintenance\SetupDatabaseSnapshot($db);
$guardId = 'restore-20261121-110000-' . str_repeat('9', 32);
$db->query("CREATE USER 'sxint_limited'@'%' IDENTIFIED BY 'temporary'");
$db->query("GRANT SELECT,INSERT,UPDATE,DELETE,CREATE,DROP,ALTER,INDEX ON shieldx_scope.* TO 'sxint_limited'@'%'");
$limitedDb = new SetupScopedIntegrationDb('sxint_limited', 'temporary');
$limitedSnapshot = new \ShieldX\Maintenance\SetupDatabaseSnapshot($limitedDb);
$db->query("CREATE TRIGGER sxint_event_guard BEFORE INSERT ON sxint_shieldx_user_events FOR EACH ROW SET NEW.uri=NEW.uri");
try {
    $limitedSnapshot->validateEventSwapSupport();
    throw new RuntimeException('An account that cannot see a trigger was accepted.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'permissions') !== false, $error->getMessage());
}
try {
    $snapshot->prepareEventStage($guardId);
    throw new RuntimeException('A visitor table trigger was accepted.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'triggers') !== false, $error->getMessage());
}
$db->query('DROP TRIGGER sxint_event_guard');
$db->query('CREATE TABLE sxint_event_child (event_id bigint unsigned NOT NULL, FOREIGN KEY (event_id) REFERENCES sxint_shieldx_user_events(id)) ENGINE=InnoDB');
scopedPrepareLegacy($snapshot, $db, $guardId);
try {
    $snapshot->captureAndPurgeEvents($guardId);
    throw new RuntimeException('An incoming visitor-event foreign key was accepted.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'triggers or foreign keys') !== false, $error->getMessage());
}
$snapshot->sealUnchangedEventStage($guardId);
$snapshot->deleteEventStage($guardId);
$db->query('DROP TABLE sxint_event_child');
$db->query('CREATE DATABASE sxint_foreign_scope');
$db->query('CREATE TABLE sxint_foreign_scope.event_child (event_id bigint unsigned NOT NULL, FOREIGN KEY (event_id) REFERENCES shieldx_scope.sxint_shieldx_user_events(id)) ENGINE=InnoDB');
try {
    $limitedSnapshot->validateEventSwapSupport();
    throw new RuntimeException('An account that cannot see a cross-schema foreign key was accepted.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'permissions') !== false, $error->getMessage());
}
scopedPrepareLegacy($snapshot, $db, $guardId);
try {
    $snapshot->captureAndPurgeEvents($guardId);
    throw new RuntimeException('A cross-schema visitor-event foreign key was accepted.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'triggers or foreign keys') !== false, $error->getMessage());
}
$snapshot->sealUnchangedEventStage($guardId);
$snapshot->deleteEventStage($guardId);
$db->query('DROP DATABASE sxint_foreign_scope');
$db->query("DROP USER 'sxint_limited'@'%'");
$db->query('CREATE TABLE sxint_event_parent (visitor_id varchar(64) NOT NULL PRIMARY KEY) ENGINE=InnoDB');
$db->query('ALTER TABLE sxint_shieldx_user_events ADD CONSTRAINT sxint_event_parent_fk FOREIGN KEY (visitor_id) REFERENCES sxint_event_parent(visitor_id)');
try {
    $snapshot->prepareEventStage($guardId);
    throw new RuntimeException('An outgoing visitor-event foreign key was accepted.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'foreign keys') !== false, $error->getMessage());
}
$db->query('ALTER TABLE sxint_shieldx_user_events DROP FOREIGN KEY sxint_event_parent_fk');
$db->query('DROP TABLE sxint_event_parent');
$before = $snapshot->captureOptions();
$db->query("UPDATE sxint_options SET option_value='after' WHERE option_name='shieldx_waf_settings'");
$db->query("UPDATE sxint_options SET option_value='lock-after' WHERE option_name='shieldx_lockdown_settings'");
$after = $snapshot->captureOptions();
$db->query("UPDATE sxint_options SET option_value='new unrelated' WHERE option_name='unrelated'");
$snapshot->restoreOptions($before, $after);
scopedAssert($db->get_var("SELECT option_value FROM sxint_options WHERE option_name='shieldx_waf_settings'") === 'before', 'The scoped option was not restored.');
scopedAssert($db->get_var("SELECT option_value FROM sxint_options WHERE option_name='shieldx_lockdown_settings'") === 'lock-before', 'The scoped lockdown option was not restored.');
scopedAssert($db->get_var("SELECT option_value FROM sxint_options WHERE option_name='unrelated'") === 'new unrelated', 'An unrelated option was overwritten.');
$db->query("UPDATE sxint_options SET option_value='newer' WHERE option_name='shieldx_waf_settings'");
try {
    $snapshot->restoreOptions($before, $after);
    throw new RuntimeException('A conflicting setup option was accepted.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'changed after') !== false, $error->getMessage());
}

$id = 'restore-20261121-120000-' . str_repeat('a', 32);
$db->query("INSERT INTO sxint_shieldx_user_events (visitor_id,uri) VALUES ('old','/old')");
$stage = scopedPrepareLegacy($snapshot, $db, $id);
scopedAssert(strpos($stage['stage'], 'sxsetup_e_') === 0, 'The stage uses an unsafe table scope.');
$captured = $snapshot->captureAndPurgeEvents($id);
while ($snapshot->countEventStageBatch($id)['status'] === 'running') {}
$captured = $snapshot->eventStageStatus($id);
$db->query("INSERT INTO sxint_shieldx_user_events (id,visitor_id,uri) VALUES (500,'late','/late')");
scopedAssert($captured['event_count'] === 1, 'The stage did not capture the prior event.');
scopedAssert((int) $db->get_var('SELECT COUNT(*) FROM sxint_shieldx_user_events') === 1, 'The post-cutover event was deleted.');
$GLOBALS['wpdb'] = $db;
$storage = new \ShieldX\Storage\FileStorage(sys_get_temp_dir() . '/shieldx-scope-integration-' . bin2hex(random_bytes(8)));
$backups = new \ShieldX\Maintenance\DatabaseBackupManager($db, $storage);
$job = $backups->startProgressiveSetupEventBackup($id);
scopedAssert(!empty($job['backup_id']) && ($job['status'] ?? '') === 'running', 'The setup event archive did not start.');
$backupId = $job['backup_id'];
for ($batch = 0; $batch < 25 && ($job['status'] ?? '') === 'running'; $batch++) {
    $job = $backups->runProgressiveBackupBatch($backupId, 25, 2);
}
scopedAssert(($job['status'] ?? '') === 'completed', 'The scoped event archive did not finish.');
$archive = $backups->backupById($backupId, false);
scopedAssert(is_array($archive) && ($archive['setup_restore_id'] ?? '') === $id, 'The archive is not bound to its restore point.');
scopedAssert(count($archive['tables'] ?? []) === 1 && ($archive['tables'][0]['name'] ?? '') === $captured['stage'], 'The archive includes an unexpected table.');
scopedAssert(empty($backups->restore($backupId, null, false, false)['ok']), 'The ordinary database restore accepted a scoped backup.');
foreach ($backups->recent(50) as $listed) {
    scopedAssert(($listed['backup_id'] ?? '') !== $backupId, 'A private setup event archive appeared in ordinary backup listings.');
}
$metadata = preg_replace('/\.zip$/', '.meta.json', (string) $archive['_path']);
scopedAssert(is_string($metadata) && is_file($metadata) && unlink($metadata), 'The scoped metadata fixture could not be removed.');
foreach ($backups->recent(50) as $listed) {
    scopedAssert(($listed['backup_id'] ?? '') !== $backupId, 'A scoped archive with a missing sidecar appeared in ordinary listings.');
}
$snapshot->captureAndPurgeEvents($id);
scopedAssert((int) $db->get_var('SELECT COUNT(*) FROM sxint_shieldx_user_events') === 1, 'A retry purged a newer event.');
$db->query("UPDATE `" . $captured['stage'] . "` SET visitor_id='tampered'");
$rehydrated = $backups->rehydrateSetupEventBackupBatch($backupId, $id, 1);
scopedAssert(($rehydrated['status'] ?? '') === 'completed', 'The signed event archive was not rehydrated.');
$restoreTable = 'sxsetup_r_' . substr($captured['stage'], strlen('sxsetup_e_'));
$savedId = (int) $db->get_var('SELECT id FROM `' . $restoreTable . '` LIMIT 1');
scopedAssert($savedId > 0, 'The preflight fixture has no saved event identifier.');
$db->query("INSERT INTO sxint_shieldx_user_events (id,visitor_id,uri) VALUES ({$savedId},'conflicting-new-event','/conflict')");
try {
    $snapshot->preflightEventStageBatch($id, $backupId, 1, 0);
    throw new RuntimeException('A conflicting visitor event passed preflight.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'conflicts with the saved history') !== false, $error->getMessage());
}
scopedAssert((int) $db->get_var("SELECT COUNT(*) FROM sxint_shieldx_user_events WHERE visitor_id='conflicting-new-event'") === 1, 'Preflight changed live visitor events.');
$db->query("DELETE FROM sxint_shieldx_user_events WHERE id={$savedId} AND visitor_id='conflicting-new-event'");
$preflight = $snapshot->preflightEventStageBatch($id, $backupId, 1, 0);
scopedAssert(($preflight['status'] ?? '') === 'running' && ($preflight['page'] ?? -1) === 1, 'Preflight did not checkpoint its first authenticated page.');
scopedAssert(($snapshot->preflightEventStageBatch($id, $backupId, 1, 1)['status'] ?? '') === 'completed', 'Preflight did not complete.');
try {
    $snapshot->cleanupCompletedEventRehydration($id, $backupId);
    throw new RuntimeException('Cleanup accepted an incomplete merge.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'not ready') !== false, $error->getMessage());
}
$db->query("UPDATE `" . $restoreTable . "` SET visitor_id='tampered-after-import'");
try {
    $snapshot->preflightEventStageBatch($id, $backupId, 1, 0);
    throw new RuntimeException('A tampered rehydrated event passed preflight.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'integrity') !== false, $error->getMessage());
}
try {
    $snapshot->restoreEventStageBatch($id, 1);
    throw new RuntimeException('A tampered rehydrated event was accepted.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'integrity') !== false, $error->getMessage());
}
scopedAssert((int) $db->get_var('SELECT COUNT(*) FROM sxint_shieldx_user_events') === 1, 'A tampered page changed live visitor events.');
$db->query("UPDATE `" . $restoreTable . "` SET visitor_id='old'");
$result = $snapshot->restoreEventStageBatch($id, 1);
scopedAssert($result['status'] === 'running', 'The event restore did not checkpoint its first page.');
$result = $snapshot->restoreEventStageBatch($id, 1);
scopedAssert($result['status'] === 'completed', 'The event restore did not finish.');
$snapshot->restoreEventStageBatch($id, 1);
scopedAssert((int) $db->get_var('SELECT COUNT(*) FROM sxint_shieldx_user_events') === 2, 'Restore did not safely merge the saved and newer events.');
scopedAssert($db->get_var("SELECT visitor_id FROM sxint_shieldx_user_events WHERE uri='/old'") === 'old', 'Restore trusted a tampered original staging table.');
// Simulate a crash after the first DDL operation, then finish cleanup twice.
$db->query("UPDATE `" . $captured['marker'] . "` SET rehydrate_state='cleaning'");
$db->query('DROP TABLE `' . $restoreTable . '`');
$snapshot->cleanupCompletedEventRehydration($id, $backupId);
$snapshot->cleanupCompletedEventRehydration($id, $backupId);
scopedAssert(!$db->get_var("SHOW TABLES LIKE '" . $db->esc_like($restoreTable) . "'"), 'Temporary restored events remained after cleanup.');
$rehydratedAgain = $backups->rehydrateSetupEventBackupBatch($backupId, $id, 1);
scopedAssert(($rehydratedAgain['status'] ?? '') === 'completed', 'A later restore could not rehydrate the same archive.');
$snapshot->restoreEventStageBatch($id, 1);
scopedAssert(($snapshot->restoreEventStageBatch($id, 1)['status'] ?? '') === 'completed', 'A later event merge did not finish.');
$snapshot->cleanupCompletedEventRehydration($id, $backupId);

$failedId = 'restore-20261121-120001-' . str_repeat('b', 32);
$failedStage = scopedPrepareLegacy($snapshot, $db, $failedId);
$db->failDelete = true;
try {
    $snapshot->captureAndPurgeEvents($failedId);
    throw new RuntimeException('An injected purge failure was accepted.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'failed') !== false, $error->getMessage());
}
$db->failDelete = false;
scopedAssert((int) $db->get_var('SELECT COUNT(*) FROM sxint_shieldx_user_events') === 2, 'Failed cutover lost live events.');
scopedAssert(!$db->get_var("SHOW TABLES LIKE '" . $db->esc_like($failedStage['stage']) . "'"), 'Failed cutover committed staged rows.');
scopedAssert($snapshot->eventStageStatus($failedId)['status'] === 'prepared_swap', 'Failed cutover committed its marker.');
$snapshot->sealUnchangedEventStage($failedId);

$db->query('DELETE FROM sxint_shieldx_user_events');
for ($i = 0; $i < 300; $i++) {
    $db->query($db->prepare('INSERT INTO sxint_shieldx_user_events (visitor_id,uri) VALUES (%s,%s)', 'bulk-' . $i, '/bulk'));
}
$archiveId = 'restore-20261121-120004-' . str_repeat('e', 32);
scopedPrepareLegacy($snapshot, $db, $archiveId);
$archiveStage = $snapshot->captureAndPurgeEvents($archiveId);
while ($snapshot->countEventStageBatch($archiveId)['status'] === 'running') {}
$archiveJob = $backups->startProgressiveSetupEventBackup($archiveId);
$archiveBackupId = (string) ($archiveJob['backup_id'] ?? '');
for ($batch = 0; $batch < 25 && ($archiveJob['status'] ?? '') === 'running'; $batch++) {
    $archiveJob = $backups->runProgressiveBackupBatch($archiveBackupId, 250, 2);
}
scopedAssert(($archiveJob['status'] ?? '') === 'completed', 'The multi-page event archive did not finish.');
scopedAssert(!empty($backups->inspectSetupEventBackup($archiveBackupId, $archiveId, 300)['ok']), 'The scoped event archive did not verify.');
scopedAssert(empty($backups->inspectSetupEventBackup($archiveBackupId, $id, 300)['ok']), 'An archive was accepted for the wrong restore point.');
$db->query('DROP TABLE `' . $archiveStage['stage'] . '`');
$db->loseCommitAcknowledgement = true;
$reload = $backups->rehydrateSetupEventBackupBatch($archiveBackupId, $archiveId, 300);
scopedAssert(($reload['status'] ?? '') === 'failed', 'The lost import acknowledgement was not reported.');
$importState = $snapshot->eventRehydrationStatus($archiveId, $archiveBackupId);
scopedAssert($importState['page'] === 1 && $importState['rows'] === 250, 'The first rehydration page was not durably checkpointed.');
$reload = $backups->rehydrateSetupEventBackupBatch($archiveBackupId, $archiveId, 300);
scopedAssert(($reload['status'] ?? '') === 'completed' && ($reload['rows'] ?? 0) === 300, 'The second rehydration page did not complete.');
$db->query("INSERT INTO sxint_shieldx_user_events (visitor_id,uri) VALUES ('after-rehydrate','/after')");
$db->loseCommitAcknowledgement = true;
try {
    $snapshot->restoreEventStageBatch($archiveId, 100);
    throw new RuntimeException('A lost merge acknowledgement was accepted.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'failed') !== false, $error->getMessage());
}
for ($batch = 0; $batch < 10; $batch++) {
    $merged = $snapshot->restoreEventStageBatch($archiveId, 100);
    if (($merged['status'] ?? '') === 'completed') {
        break;
    }
}
scopedAssert(($merged['status'] ?? '') === 'completed', 'Bounded event restore did not complete.');
scopedAssert((int) $db->get_var('SELECT COUNT(*) FROM sxint_shieldx_user_events') === 301, 'Bounded event restore lost saved or newer events.');

$db->query('DELETE FROM sxint_shieldx_user_events');
$db->query("INSERT INTO sxint_shieldx_user_events (visitor_id,uri) VALUES ('v2','/v2')");
for ($i = 0; $i < 16; $i++) {
    $db->query("INSERT INTO sxint_shieldx_user_events (visitor_id,uri) SELECT CONCAT(visitor_id,'x'),uri FROM sxint_shieldx_user_events");
}
$v2Count = (int) $db->get_var('SELECT COUNT(*) FROM sxint_shieldx_user_events');
$v2Id = 'restore-20261121-120007-' . str_repeat('2', 32);
scopedPrepareLegacy($snapshot, $db, $v2Id);
$v2Stage = $snapshot->captureAndPurgeEvents($v2Id);
while ($snapshot->countEventStageBatch($v2Id)['status'] === 'running') {}
$v2Job = $backups->startProgressiveSetupEventBackup($v2Id);
$v2BackupId = (string) ($v2Job['backup_id'] ?? '');
for ($batch = 0; $batch < 100 && ($v2Job['status'] ?? '') === 'running'; $batch++) {
    $v2Job = $backups->runProgressiveBackupBatch($v2BackupId, 25, 2);
}
scopedAssert(($v2Job['status'] ?? '') === 'completed', 'The part-based event archive did not finish.');
$v2Archive = $backups->backupById($v2BackupId, false);
scopedAssert(($v2Archive['format'] ?? '') === 'shieldx-db-json-v2', 'The test did not create a part-based archive.');
try {
    $backups->releaseVerifiedSetupEventStage($v2BackupId, $v2Id, $v2Count);
    throw new RuntimeException('An unverified event archive was accepted for stage cleanup.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'verified') !== false, $error->getMessage());
}
$archivePath = (string) $v2Archive['_path'];
$archiveCopy = sys_get_temp_dir() . '/shieldx-scope-original-' . bin2hex(random_bytes(8)) . '.zip';
scopedAssert(copy($archivePath, $archiveCopy), 'Could not preserve the test archive.');
$zip = new ZipArchive();
scopedAssert($zip->open($archivePath) === true, 'Could not open the test archive.');
$firstPage = (string) $v2Archive['tables'][0]['pages'][0]['path'];
$rawPage = $zip->getFromName($firstPage);
scopedAssert(is_string($rawPage) && $rawPage !== '', 'Could not read the test page.');
$rawPage[0] = $rawPage[0] === '[' ? '{' : '[';
$zip->addFromString($firstPage, $rawPage);
$zip->close();
$badVerification = $backups->verifySetupEventBackupBatch($v2BackupId, $v2Id, $v2Count);
scopedAssert(($badVerification['status'] ?? '') === 'failed', 'A tampered archive page was accepted.');
scopedAssert(copy($archiveCopy, $archivePath), 'Could not restore the test archive.');
unlink($archiveCopy);
$firstVerification = $backups->verifySetupEventBackupBatch($v2BackupId, $v2Id, $v2Count);
scopedAssert(($firstVerification['status'] ?? '') === 'running', 'The archive verification did not checkpoint its first page.');
$movedArchive = $archivePath . '.moved';
scopedAssert(rename($archivePath, $movedArchive) && copy($movedArchive, $archivePath), 'Could not replace the test archive.');
$changedIdentity = $backups->verifySetupEventBackupBatch($v2BackupId, $v2Id, $v2Count);
scopedAssert(($changedIdentity['status'] ?? '') === 'failed', 'An archive replaced between verification pages was accepted.');
scopedAssert(unlink($archivePath) && rename($movedArchive, $archivePath), 'Could not restore the original archive identity.');
for ($batch = 0; $batch < 100; $batch++) {
    $verification = $backups->verifySetupEventBackupBatch($v2BackupId, $v2Id, $v2Count);
    if (($verification['status'] ?? '') !== 'running') {
        break;
    }
}
scopedAssert(($verification['status'] ?? '') === 'completed' && ($verification['rows'] ?? 0) === $v2Count, 'Bounded event archive verification failed.');
$backups->releaseVerifiedSetupEventStage($v2BackupId, $v2Id, $v2Count);
scopedAssert(!$db->get_var("SHOW TABLES LIKE '" . $db->esc_like($v2Stage['stage']) . "'"), 'Verified original stage was not removed.');
scopedAssert($snapshot->eventStageStatus($v2Id)['status'] === 'released', 'Released stage did not retain its durable marker.');
$backups->releaseVerifiedSetupEventStage($v2BackupId, $v2Id, $v2Count);
for ($batch = 0; $batch < 100; $batch++) {
    $v2Reload = $backups->rehydrateSetupEventBackupBatch($v2BackupId, $v2Id, $v2Count);
    if (($v2Reload['status'] ?? '') !== 'running') {
        break;
    }
}
scopedAssert(($v2Reload['status'] ?? '') === 'completed' && ($v2Reload['rows'] ?? 0) === $v2Count, 'Part-based event archive rehydration failed.');
for ($batch = 0; $batch < 100; $batch++) {
    $v2Merge = $snapshot->restoreEventStageBatch($v2Id, 1000);
    if (($v2Merge['status'] ?? '') === 'completed') {
        break;
    }
}
scopedAssert(($v2Merge['status'] ?? '') === 'completed', 'Part-based event restore did not complete.');
scopedAssert((int) $db->get_var('SELECT COUNT(*) FROM sxint_shieldx_user_events') === $v2Count, 'Part-based restore lost saved events.');
$snapshot->cleanupCompletedEventRehydration($v2Id, $v2BackupId);
scopedAssert($snapshot->eventStageStatus($v2Id)['status'] === 'released', 'Temporary cleanup damaged the released original marker.');

$lockId = 'restore-20261121-120005-' . str_repeat('f', 32);
scopedPrepareLegacy($snapshot, $db, $lockId);
$locker = new mysqli('127.0.0.1', 'root', 'temporary', 'shieldx_scope', 3306);
$locker->query('START TRANSACTION');
$locker->query('SELECT id FROM sxint_shieldx_user_events ORDER BY id DESC LIMIT 1 FOR UPDATE');
$db->query('SET SESSION innodb_lock_wait_timeout=1');
$oldMetadataTimeout = $db->get_var('SELECT @@SESSION.lock_wait_timeout');
try {
    $snapshot->captureAndPurgeEvents($lockId);
    throw new RuntimeException('A timed-out cutover was accepted.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'failed') !== false, $error->getMessage());
}
$locker->query('ROLLBACK');
$locker->close();
scopedAssert($db->get_var('SELECT @@SESSION.lock_wait_timeout') === $oldMetadataTimeout, 'The metadata lock timeout was not restored.');
scopedAssert((int) $db->get_var('SELECT COUNT(*) FROM sxint_shieldx_user_events') === $v2Count, 'Lock timeout deleted live events.');
scopedAssert($snapshot->eventStageStatus($lockId)['status'] === 'prepared_swap', 'Lock timeout marked an incomplete snapshot captured.');
$snapshot->sealUnchangedEventStage($lockId);

$commitId = 'restore-20261121-120003-' . str_repeat('d', 32);
scopedPrepareLegacy($snapshot, $db, $commitId);
$db->loseRenameAcknowledgement = true;
try {
    $snapshot->captureAndPurgeEvents($commitId);
    throw new RuntimeException('A lost rename acknowledgement was accepted.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'failed') !== false, $error->getMessage());
}
scopedAssert($snapshot->eventStageStatus($commitId)['status'] === 'counting', 'Committed cutover was not recoverable from its table names.');
while ($snapshot->countEventStageBatch($commitId)['status'] === 'running') {}
$db->query("INSERT INTO sxint_shieldx_user_events (visitor_id,uri) VALUES ('after-uncertain','/after')");
$snapshot->captureAndPurgeEvents($commitId);
scopedAssert((int) $db->get_var('SELECT COUNT(*) FROM sxint_shieldx_user_events') === 1, 'Recovery after lost commit deleted a newer event.');

$db->query('DROP TABLE sxint_shieldx_user_events');
$emptyId = 'restore-20261121-120002-' . str_repeat('c', 32);
scopedAssert($snapshot->prepareEventStage($emptyId)['status'] === 'prepared_empty', 'Missing event table was not recorded.');
scopedAssert($snapshot->captureAndPurgeEvents($emptyId)['status'] === 'captured_empty', 'Missing event table did not produce a complete empty stage.');

scopedAssert(!$backups->deleteSetupEventBackup($backupId, $archiveId, 1), 'A scoped archive could be deleted using a different restore ID.');
scopedAssert(is_file((string) $archive['_path']), 'A mismatched delete removed the scoped archive.');
$snapshot->deleteEventStage($id);
scopedAssert($backups->deleteSetupEventBackup($backupId, $id, 1), 'The owning scoped archive could not be deleted.');
scopedAssert(!is_file((string) $archive['_path']), 'The scoped archive remained after deletion.');
scopedAssert(!$db->get_var("SHOW TABLES LIKE '" . $db->esc_like($captured['stage']) . "'"), 'The original scoped event stage remained after deletion.');
scopedAssert(!$db->get_var("SHOW TABLES LIKE '" . $db->esc_like($restoreTable) . "'"), 'The rehydrated event stage remained after deletion.');

$db->query('CREATE TABLE sxint_shieldx_user_events (id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY, visitor_id varchar(64) NOT NULL, uri varchar(255) NOT NULL) ENGINE=MyISAM');
$nonTransactionalId = 'restore-20261121-120006-' . str_repeat('1', 32);
try {
    $snapshot->prepareEventStage($nonTransactionalId);
    throw new RuntimeException('A nontransactional event table was accepted.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'InnoDB') !== false, $error->getMessage());
}

$otherDb = new SetupScopedIntegrationDb();
$otherDb->prefix = 'foreign_';
$otherDb->options = 'foreign_options';
$otherDb->query('CREATE TABLE foreign_shieldx_user_events (id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY, visitor_id varchar(64) NOT NULL, uri varchar(255) NOT NULL) ENGINE=InnoDB');
$otherSnapshot = new \ShieldX\Maintenance\SetupDatabaseSnapshot($otherDb);
$otherId = 'restore-20261121-120008-' . str_repeat('3', 32);
$otherStage = scopedPrepareLegacy($otherSnapshot, $otherDb, $otherId);
$badMarker = 'sxsetup_m_' . str_repeat('4', 32);
$db->query('CREATE TABLE `' . $badMarker . '` (restore_id varchar(96), state varchar(16)) ENGINE=InnoDB');
$db->query("INSERT INTO `" . $badMarker . "` VALUES ('invalid','captured')");
try {
    $snapshot->purgeOwnedEventStages();
    throw new RuntimeException('A malformed private stage marker was accepted.');
} catch (RuntimeException $error) {
    scopedAssert(strpos($error->getMessage(), 'invalid') !== false, $error->getMessage());
}
$db->query('DROP TABLE `' . $badMarker . '`');
scopedAssert($snapshot->purgeOwnedEventStages() > 0, 'Owned private stage groups were not purged.');
scopedAssert((string) $db->get_var("SHOW TABLES LIKE '" . $db->esc_like($otherStage['marker']) . "'") === $otherStage['marker'], 'A different site\'s private stage was removed.');
$otherReplacement = 'sxsetup_n_' . substr($otherStage['stage'], strlen('sxsetup_e_'));
scopedAssert((string) $db->get_var("SHOW TABLES LIKE '" . $db->esc_like($otherReplacement) . "'") === $otherReplacement, 'A different site\'s replacement table was removed.');

echo "Scoped database integration checks passed.\n";
