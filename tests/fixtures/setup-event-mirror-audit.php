<?php

declare(strict_types=1);

// Run only against a disposable MySQL or MariaDB server.
define('ABSPATH', dirname(__DIR__, 2) . '/');
define('ARRAY_A', 'ARRAY_A');
require dirname(__DIR__) . '/bootstrap.php';

mysqli_report(MYSQLI_REPORT_OFF);

final class SetupEventMirrorAuditDb
{
    public $prefix;
    public $options;
    public $last_error = '';
    public $connection;
    public $beforeQuery;
    public $afterQuery;

    public function __construct(string $user, string $password, string $prefix)
    {
        $this->prefix = $prefix;
        $this->options = $prefix . 'options';
        $this->connection = new mysqli('127.0.0.1', $user, $password, 'shieldx_scope', 3306);
        if ($this->connection->connect_errno) {
            throw new RuntimeException('Disposable database connection failed.');
        }
    }

    public function prepare(string $sql, ...$args): string
    {
        foreach ($args as $arg) {
            $value = is_int($arg) ? (string) $arg : "'" . $this->connection->real_escape_string((string) $arg) . "'";
            $sql = preg_replace('/%[sd]/', str_replace(['\\', '$'], ['\\\\', '\\$'], $value), $sql, 1);
        }
        return $sql;
    }

    public function esc_like(string $value): string
    {
        return addcslashes($value, '_%\\');
    }

    public function query(string $sql)
    {
        if (is_callable($this->beforeQuery) && ($this->beforeQuery)($sql)) {
            $this->last_error = 'Injected failure before query';
            return false;
        }
        $result = $this->connection->query($sql);
        $this->last_error = $this->connection->error;
        if ($result === false) {
            return false;
        }
        if (is_callable($this->afterQuery) && ($this->afterQuery)($sql)) {
            $this->last_error = 'Injected lost query acknowledgement';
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

function mirrorAuditAssert(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function mirrorAuditQuery(SetupEventMirrorAuditDb $db, string $sql): void
{
    if ($db->query($sql) === false) {
        throw new RuntimeException('Audit query failed: ' . $db->last_error);
    }
}

/** @return array{0:SetupEventMirrorAuditDb,1:SetupEventMirrorAuditDb,2:string} */
function mirrorAuditConnections(): array
{
    $suffix = bin2hex(random_bytes(5));
    $prefix = 'sxm' . $suffix . '_';
    $user = 'sxm' . $suffix;
    $root = new SetupEventMirrorAuditDb('root', 'temporary', $prefix);
    mirrorAuditQuery($root, "CREATE USER '{$user}'@'%' IDENTIFIED BY 'temporary'");
    mirrorAuditQuery($root, "GRANT ALL PRIVILEGES ON shieldx_scope.* TO '{$user}'@'%'");
    $db = new SetupEventMirrorAuditDb($user, 'temporary', $prefix);
    return [$root, $db, $suffix];
}

function mirrorAuditNewId(): string
{
    return 'restore-20261122-120000-' . bin2hex(random_bytes(16));
}

function mirrorAuditLive(SetupEventMirrorAuditDb $db): string
{
    $table = $db->prefix . 'shieldx_user_events';
    mirrorAuditQuery($db, "CREATE TABLE `{$table}` (id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY, visitor_id varchar(64) NOT NULL, uri varchar(255) NOT NULL) ENGINE=InnoDB");
    mirrorAuditQuery($db, "INSERT INTO `{$table}` (visitor_id,uri) VALUES ('first','/a'),('second','/b'),('third','/c')");
    return $table;
}

/** @return array{0:\ShieldX\Maintenance\SetupDatabaseSnapshot,1:string,2:string} */
function mirrorAuditPrepare(SetupEventMirrorAuditDb $db): array
{
    $snapshot = new \ShieldX\Maintenance\SetupDatabaseSnapshot($db);
    $id = mirrorAuditNewId();
    $snapshot->prepareEventStage($id);
    $state = $snapshot->eventStageStatus($id);
    return [$snapshot, $id, (string) $state['stage']];
}

function mirrorAuditFinish(\ShieldX\Maintenance\SetupDatabaseSnapshot $snapshot, string $id): void
{
    for ($step = 0; $step < 100; $step++) {
        $result = $snapshot->mirrorEventStageBatch($id, 2);
        if (($result['status'] ?? '') === 'completed') {
            return;
        }
    }
    throw new RuntimeException('Visitor event mirror never became ready.');
}

/** @return array{0:SetupEventMirrorAuditDb,1:SetupEventMirrorAuditDb,2:\ShieldX\Maintenance\SetupDatabaseSnapshot,3:string,4:string,5:string,6:string} */
function mirrorAuditCase(): array
{
    [$root, $db, $suffix] = mirrorAuditConnections();
    $live = mirrorAuditLive($db);
    [$snapshot, $id, $stage] = mirrorAuditPrepare($db);
    return [$root, $db, $snapshot, $id, $live, $stage, $suffix];
}

function mirrorAuditExpectFailure(callable $action, string $message): void
{
    try {
        $action();
    } catch (Throwable $error) {
        return;
    }
    throw new RuntimeException($message);
}

// The caller must supply a disposable database server; these variables and
// users are deliberately changed only inside that server.
[$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
$isLogged = (string) $root->get_var('SELECT @@GLOBAL.log_bin') === '1';
if ($isLogged) {
    mirrorAuditQuery($root, 'SET GLOBAL log_bin_trust_function_creators=0');
    mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
        $snapshot->mirrorEventStageBatch($id, 2);
    }, 'A schema-only user unexpectedly created a trigger under restrictive binary logging.');
    mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}`") === 3, 'Trigger permission failure changed the live events.');
}
mirrorAuditQuery($root, 'SET GLOBAL log_bin_trust_function_creators=1');

// A schema-scoped user, with no global SELECT, captures current rows while
// INSERT, DELETE, privacy-style UPDATE, and primary-key UPDATE are mirrored.
[$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
$snapshot->mirrorEventStageBatch($id, 2);
mirrorAuditQuery($db, "UPDATE `{$live}` SET uri='/anonymized' WHERE id=1");
mirrorAuditQuery($db, "DELETE FROM `{$live}` WHERE id=2");
mirrorAuditQuery($db, "UPDATE `{$live}` SET id=12 WHERE id=3");
mirrorAuditQuery($db, "INSERT INTO `{$live}` (id,visitor_id,uri) VALUES (9,'later','/new')");
mirrorAuditFinish($snapshot, $id);
$current = $db->get_results("SELECT * FROM `{$live}` ORDER BY id", ARRAY_A);
$copy = $db->get_results("SELECT * FROM `{$stage}` ORDER BY id", ARRAY_A);
mirrorAuditAssert($current === $copy, 'The mirror differs from current live events.');
$snapshot->captureAndPurgeEvents($id);
mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}`") === 0, 'Cutover did not remove the live events.');
mirrorAuditAssert($db->get_results("SELECT * FROM `{$stage}` ORDER BY id", ARRAY_A) === $current, 'Cutover did not retain the mirror.');

// A transaction with an older REPEATABLE READ snapshot must not see the old
// marker state when a new visitor is inserted after mirroring becomes ready.
[$root, $db, $snapshot, $id, $live, $stage, $suffix] = mirrorAuditCase();
$anchor = $db->prefix . 'anchor';
mirrorAuditQuery($db, "CREATE TABLE `{$anchor}` (id int NOT NULL PRIMARY KEY) ENGINE=InnoDB");
mirrorAuditQuery($db, "INSERT INTO `{$anchor}` VALUES (1)");
$old = new SetupEventMirrorAuditDb('sxm' . $suffix, 'temporary', $db->prefix);
mirrorAuditQuery($old, 'SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
mirrorAuditQuery($old, 'START TRANSACTION WITH CONSISTENT SNAPSHOT');
$old->get_var("SELECT COUNT(*) FROM `{$anchor}`");
mirrorAuditFinish($snapshot, $id);
mirrorAuditQuery($old, "INSERT INTO `{$live}` (id,visitor_id,uri) VALUES (30,'old-transaction','/later')");
mirrorAuditQuery($old, 'COMMIT');
mirrorAuditFinish($snapshot, $id);
mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$stage}` WHERE id=30") === 1, 'An old transaction snapshot bypassed the active mirror.');

// An open source transaction does not prevent worker progress; its journal
// entry must still be replayed after it commits and before cutoff.
[$root, $db, $snapshot, $id, $live, $stage, $suffix] = mirrorAuditCase();
mirrorAuditFinish($snapshot, $id);
$writer = new SetupEventMirrorAuditDb('sxm' . $suffix, 'temporary', $db->prefix);
mirrorAuditQuery($writer, 'START TRANSACTION');
mirrorAuditQuery($writer, "UPDATE `{$live}` SET uri='/late-commit' WHERE id=1");
mirrorAuditQuery($db, 'SET SESSION innodb_lock_wait_timeout=2');
$start = microtime(true);
$snapshot->mirrorEventStageBatch($id, 2);
mirrorAuditAssert(microtime(true) - $start < 4.0, 'An open source transaction blocked the worker.');
mirrorAuditAssert((int) $db->get_var('SELECT @@SESSION.innodb_lock_wait_timeout') === 2, 'The worker did not restore the caller lock timeout.');
mirrorAuditQuery($writer, 'COMMIT');
mirrorAuditFinish($snapshot, $id);
mirrorAuditAssert((string) $db->get_var("SELECT uri FROM `{$stage}` WHERE id=1") === '/late-commit', 'The journal missed a late source commit.');

// AUTO_INCREMENT order is not commit order: a later sequence may be visible
// while the earlier source transaction is still open.
[$root, $db, $snapshot, $id, $live, $stage, $suffix] = mirrorAuditCase();
mirrorAuditFinish($snapshot, $id);
$journal = 'sxsetup_q_' . substr($stage, strlen('sxsetup_e_'));
$firstWriter = new SetupEventMirrorAuditDb('sxm' . $suffix, 'temporary', $db->prefix);
$secondWriter = new SetupEventMirrorAuditDb('sxm' . $suffix, 'temporary', $db->prefix);
mirrorAuditQuery($firstWriter, 'START TRANSACTION');
mirrorAuditQuery($firstWriter, "UPDATE `{$live}` SET uri='/first-late' WHERE id=1");
$markerForTrace = (string) $snapshot->eventStageStatus($id)['marker'];
$stateForTrace = (string) $firstWriter->get_var("SELECT state FROM `{$markerForTrace}` LIMIT 1");
$journalForTrace = (int) $firstWriter->get_var("SELECT COUNT(*) FROM `{$journal}`");
mirrorAuditAssert($stateForTrace === 'ready' && $journalForTrace === 1, 'First writer changed marker to ' . $stateForTrace . ' and journal count ' . $journalForTrace);
mirrorAuditQuery($secondWriter, 'START TRANSACTION');
mirrorAuditQuery($secondWriter, 'SET SESSION innodb_lock_wait_timeout=2');
mirrorAuditQuery($secondWriter, "UPDATE `{$live}` SET uri='/second-early' WHERE id=3");
mirrorAuditQuery($secondWriter, 'COMMIT');
mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$journal}`") === 1, 'The fixture did not produce inverted journal commit order.');
mirrorAuditQuery($firstWriter, 'COMMIT');
mirrorAuditFinish($snapshot, $id);
mirrorAuditAssert((string) $db->get_var("SELECT uri FROM `{$stage}` WHERE id=1") === '/first-late', 'The earlier allocated journal entry was skipped.');
mirrorAuditAssert((string) $db->get_var("SELECT uri FROM `{$stage}` WHERE id=3") === '/second-early', 'The later committed journal entry was skipped.');

// A matching column list is insufficient if column types drift after setup.
[$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
mirrorAuditFinish($snapshot, $id);
mirrorAuditQuery($db, "ALTER TABLE `{$live}` MODIFY uri varchar(300) NOT NULL");
mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
    $snapshot->captureAndPurgeEvents($id);
}, 'A changed live column type was accepted at cutover.');
mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}`") === 3, 'Schema drift removed live events.');
$snapshot->abortEventMirror($id);
mirrorAuditQuery($db, "INSERT INTO `{$live}` (visitor_id,uri) VALUES ('after-drift-abort','/ok')");

// If an outside actor renames the live table, its triggers follow it. Cleanup
// must keep their marker rather than treating the old table name as proof.
[$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
mirrorAuditFinish($snapshot, $id);
$moved = $live . '_moved';
mirrorAuditQuery($db, "RENAME TABLE `{$live}` TO `{$moved}`");
mirrorAuditQuery($db, "CREATE TABLE `{$live}` LIKE `{$moved}`");
mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
    $snapshot->abortEventMirror($id);
}, 'A moved owned trigger was accepted as safely removable.');
mirrorAuditAssert(($snapshot->eventStageStatus($id)['status'] ?? '') === 'aborted', 'The moved trigger marker was not retained inert.');
mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
    $snapshot->deleteEventStage($id);
}, 'A stage with moved triggers was deleted.');
mirrorAuditQuery($db, "INSERT INTO `{$moved}` (visitor_id,uri) VALUES ('after-rename','/ok')");

// A hidden inbound FK must stop TRUNCATE even if the caller disabled checks.
[$root, $db, $snapshot, $id, $live, $stage, $suffix] = mirrorAuditCase();
mirrorAuditFinish($snapshot, $id);
$hidden = 'sxm_hidden_' . $suffix;
mirrorAuditQuery($root, "CREATE DATABASE `{$hidden}`");
mirrorAuditQuery($root, "CREATE TABLE `{$hidden}`.child (id bigint unsigned NOT NULL PRIMARY KEY, event_id bigint unsigned NOT NULL, FOREIGN KEY (event_id) REFERENCES shieldx_scope.`{$live}`(id) ON DELETE CASCADE) ENGINE=InnoDB");
mirrorAuditQuery($root, "INSERT INTO `{$hidden}`.child VALUES (1,1)");
mirrorAuditQuery($db, 'SET SESSION foreign_key_checks=0');
mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
    $snapshot->captureAndPurgeEvents($id);
}, 'A hidden foreign key was not protected.');
mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}`") === 3, 'Hidden FK cutover removed live events.');
mirrorAuditAssert((int) $root->get_var("SELECT COUNT(*) FROM `{$hidden}`.child") === 1, 'Hidden FK cutover changed child rows.');
mirrorAuditAssert((string) $db->get_var('SELECT @@SESSION.foreign_key_checks') === '0', 'The caller foreign-key setting was not restored.');

// An unrelated trigger added after the mirror starts must block cutover.
[$root, $db, $snapshot, $id, $live, $stage, $suffix] = mirrorAuditCase();
mirrorAuditFinish($snapshot, $id);
$rogue = 'sxm_external_' . $suffix;
mirrorAuditQuery($db, "CREATE TRIGGER `{$rogue}` AFTER INSERT ON `{$live}` FOR EACH ROW SET @sxm_audit=1");
mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
    $snapshot->captureAndPurgeEvents($id);
}, 'A new unrelated event trigger was ignored.');
mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}`") === 3, 'A trigger-ownership failure removed events.');

// TRUNCATE can permit self-referencing foreign keys, but restored event IDs
// are remapped, so these schemas must be refused before mirror installation.
[$root, $db, $suffix] = mirrorAuditConnections();
$live = $db->prefix . 'shieldx_user_events';
mirrorAuditQuery($db, "CREATE TABLE `{$live}` (id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY, parent_id bigint unsigned NULL, visitor_id varchar(64) NOT NULL, uri varchar(255) NOT NULL, FOREIGN KEY (parent_id) REFERENCES `{$live}`(id)) ENGINE=InnoDB");
mirrorAuditQuery($db, "INSERT INTO `{$live}` (id,parent_id,visitor_id,uri) VALUES (1,NULL,'first','/a'),(2,1,'second','/b')");
$snapshot = new \ShieldX\Maintenance\SetupDatabaseSnapshot($db);
$id = mirrorAuditNewId();
mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
    $snapshot->prepareEventStage($id);
}, 'A self-referencing event schema was accepted.');
mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}`") === 2, 'Self-FK validation changed live events.');

[$root, $db, $suffix] = mirrorAuditConnections();
$live = $db->prefix . 'shieldx_user_events';
mirrorAuditQuery($db, "CREATE TABLE `{$live}` (id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY, visitor_id varchar(64) NOT NULL UNIQUE, uri varchar(255) NOT NULL) ENGINE=InnoDB");
mirrorAuditQuery($db, "INSERT INTO `{$live}` (visitor_id,uri) VALUES ('first','/a')");
$snapshot = new \ShieldX\Maintenance\SetupDatabaseSnapshot($db);
$id = mirrorAuditNewId();
mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
    $snapshot->prepareEventStage($id);
}, 'A non-primary unique event index was accepted.');
mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}`") === 1, 'Unique-index validation changed live events.');

// Lost acknowledgements before/after TRUNCATE remain uncertain and do not
// repeat the destructive statement on a retry.
foreach ([false, true] as $lostAfter) {
    [$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
    mirrorAuditFinish($snapshot, $id);
    $inject = static function (string $sql): bool { return strpos($sql, 'TRUNCATE TABLE ') === 0; };
    if ($lostAfter) {
        $db->afterQuery = $inject;
    } else {
        $db->beforeQuery = $inject;
    }
    mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
        $snapshot->captureAndPurgeEvents($id);
    }, 'An interrupted truncate did not stop cutover.');
    $db->beforeQuery = $db->afterQuery = null;
    mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$stage}`") === 3, 'An interrupted cutover lost its staged events.');
    mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}`") === ($lostAfter ? 0 : 3), 'Unexpected live events after the injected cutover.');
    mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
        $snapshot->captureAndPurgeEvents($id);
    }, 'An uncertain cutover was automatically replayed.');
}

// Lifecycle cleanup must leave live writes healthy even if dropping owned
// triggers fails once. The retained inert marker permits a later retry.
[$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
mirrorAuditFinish($snapshot, $id);
$db->beforeQuery = static function (string $sql): bool { return strpos($sql, 'DROP TRIGGER ') === 0; };
mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
    $snapshot->abortEventMirror($id);
}, 'A failed trigger cleanup was not reported.');
$db->beforeQuery = null;
$beforeRetry = $snapshot->eventStageStatus($id);
mirrorAuditAssert(in_array(($beforeRetry['status'] ?? ''), ['aborted', 'abort_clean'], true), 'Mirror was not stopped before cleanup.');
mirrorAuditQuery($db, "INSERT INTO `{$live}` (visitor_id,uri) VALUES ('after-abort','/ok')");
$snapshot->abortEventMirror($id);
mirrorAuditAssert($db->get_var($db->prepare('SHOW TABLES LIKE %s', $db->esc_like((string) $beforeRetry['marker']))) === null, 'Trigger cleanup could not be retried.');
mirrorAuditQuery($db, "INSERT INTO `{$live}` (visitor_id,uri) VALUES ('after-cleanup','/ok')");
mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
    $snapshot->mirrorEventStageBatch($id, 2);
}, 'An aborted mirror resumed automatically.');

// Deactivation/abort must not wait indefinitely on a source transaction
// holding the mirror marker, and must restore the caller's session timeout.
[$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
mirrorAuditFinish($snapshot, $id);
$marker = (string) $snapshot->eventStageStatus($id)['marker'];
mirrorAuditQuery($root, 'START TRANSACTION');
$root->get_row($root->prepare("SELECT state FROM `{$marker}` WHERE restore_id=%s FOR UPDATE", $id), ARRAY_A);
mirrorAuditQuery($db, 'SET SESSION innodb_lock_wait_timeout=2');
$started = microtime(true);
mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
    $snapshot->abortEventMirror($id);
}, 'Abort ignored a held marker lock.');
mirrorAuditAssert(microtime(true) - $started < 10.0, 'Abort did not bound the marker lock wait.');
mirrorAuditAssert((int) $db->get_var('SELECT @@SESSION.innodb_lock_wait_timeout') === 2, 'Abort did not restore the session timeout.');
mirrorAuditQuery($root, 'ROLLBACK');
$snapshot->abortEventMirror($id);

// A rejected stage write stops the worker while preserving the source write.
[$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
mirrorAuditFinish($snapshot, $id);
mirrorAuditQuery($db, "ALTER TABLE `{$stage}` ADD CHECK (uri <> '/reject')");
mirrorAuditQuery($db, "INSERT INTO `{$live}` (visitor_id,uri) VALUES ('source-survives','/reject')");
mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}` WHERE visitor_id='source-survives'") === 1, 'A stage failure lost the source write.');
mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
    $snapshot->mirrorEventStageBatch($id, 2);
}, 'The worker accepted a failed stage write.');
mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
    $snapshot->captureAndPurgeEvents($id);
}, 'An invalidated mirror reached cutover.');

// Locking a stage row must not block an unrelated live source UPDATE.
[$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
mirrorAuditFinish($snapshot, $id);
mirrorAuditQuery($root, 'START TRANSACTION');
$root->get_row("SELECT id FROM `{$stage}` WHERE id=1 FOR UPDATE", ARRAY_A);
mirrorAuditQuery($db, 'SET SESSION innodb_lock_wait_timeout=1');
$sourceResult = $db->query("UPDATE `{$live}` SET uri='/lock-failure-survived' WHERE id=1");
$sourceError = $db->last_error;
mirrorAuditQuery($root, 'ROLLBACK');
mirrorAuditAssert($sourceResult !== false, 'A stage lock failure rejected the source update: ' . $sourceError . '; state=' . (string) ($snapshot->eventStageStatus($id)['status'] ?? ''));
mirrorAuditAssert((string) $db->get_var("SELECT uri FROM `{$live}` WHERE id=1") === '/lock-failure-survived', 'A stage lock failure lost the source update.');
mirrorAuditFinish($snapshot, $id);
mirrorAuditAssert((string) $db->get_var("SELECT uri FROM `{$stage}` WHERE id=1") === '/lock-failure-survived', 'The journal did not replay the source update.');

// A rejected journal append must durably invalidate the mirror and leave the
// source statement committed, rather than silently omitting a dirty ID.
[$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
mirrorAuditFinish($snapshot, $id);
$journal = 'sxsetup_q_' . substr($stage, strlen('sxsetup_e_'));
mirrorAuditQuery($db, "ALTER TABLE `{$journal}` ADD CHECK (event_id <> 12345)");
mirrorAuditQuery($db, "INSERT INTO `{$live}` (id,visitor_id,uri) VALUES (12345,'journal-failure','/journal-failure')");
mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}` WHERE id=12345") === 1, 'A journal append error lost the source write.');
mirrorAuditAssert(($snapshot->eventStageStatus($id)['status'] ?? '') === 'invalid', 'A journal append error did not invalidate the backup.');

// An externally locked marker must not block healthy journal appends.
[$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
mirrorAuditFinish($snapshot, $id);
$marker = (string) $snapshot->eventStageStatus($id)['marker'];
mirrorAuditQuery($db, "ALTER TABLE `{$stage}` ADD CHECK (uri <> '/reject')");
mirrorAuditQuery($root, 'START TRANSACTION');
$root->get_row($root->prepare("SELECT state FROM `{$marker}` WHERE restore_id=%s FOR UPDATE", $id), ARRAY_A);
mirrorAuditQuery($db, 'SET SESSION innodb_lock_wait_timeout=1');
mirrorAuditQuery($db, "INSERT INTO `{$live}` (visitor_id,uri) VALUES ('marker-blocked','/reject')");
mirrorAuditQuery($root, 'ROLLBACK');
mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}` WHERE visitor_id='marker-blocked'") === 1, 'A marker lock blocked a healthy source write.');

// A crash after the cutover checkpoint but during trigger removal must not
// allow cleanup to strand triggers that reference a deleted marker table.
foreach ([1, 2] as $failAt) {
    [$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
    mirrorAuditFinish($snapshot, $id);
    $dropCount = 0;
    $db->beforeQuery = static function (string $sql) use (&$dropCount, $failAt): bool {
        if (strpos($sql, 'DROP TRIGGER ') !== 0) {
            return false;
        }
        return ++$dropCount === $failAt;
    };
    mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
        $snapshot->captureAndPurgeEvents($id);
    }, 'Interrupted trigger cleanup was not detected.');
    $db->beforeQuery = null;
    mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}`") === 3, 'Interrupted trigger removal unexpectedly changed live events.');
    mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$stage}`") === 3, 'The saved events disappeared after interrupted trigger cleanup.');
    mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
        $snapshot->deleteEventStage($id);
    }, 'An uncertain cutover stage was deleted.');
    $snapshot->stopEventMirrorForDeactivation($id);
    mirrorAuditQuery($db, "INSERT INTO `{$live}` (visitor_id,uri) VALUES ('after-cleanup','/ok')");
}

// Keep one visitor arriving between every worker request. The final locked
// tail must finish instead of requiring the site to become fully idle.
[$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
$ready = false;
for ($step = 0; $step < 30; $step++) {
    $progress = $snapshot->mirrorEventStageBatch($id, 2);
    mirrorAuditQuery($db, "INSERT INTO `{$live}` (visitor_id,uri) VALUES ('traffic-{$step}','/traffic')");
    if (($progress['status'] ?? '') === 'completed') {
        $ready = true;
        break;
    }
}
mirrorAuditAssert($ready, 'Steady low-rate traffic starved the setup job.');
$latest = $db->get_results("SELECT * FROM `{$live}` ORDER BY id", ARRAY_A);
$snapshot->captureAndPurgeEvents($id);
mirrorAuditAssert($db->get_results("SELECT * FROM `{$stage}` ORDER BY id", ARRAY_A) === $latest, 'The final tail missed a live event.');

// A tail larger than the cap must postpone destructive cutover and leave
// every event live until background replay reduces the backlog.
[$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
mirrorAuditFinish($snapshot, $id);
$values = [];
for ($i = 0; $i < 251; $i++) {
    $values[] = "('cap-{$i}','/traffic')";
}
mirrorAuditQuery($db, "INSERT INTO `{$live}` (visitor_id,uri) VALUES " . implode(',', $values));
mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
    $snapshot->captureAndPurgeEvents($id);
}, 'An oversized final journal tail was processed without yielding.');
mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}`") === 254, 'An oversized journal tail removed live events.');
for ($step = 0; $step < 10; $step++) {
    if (($snapshot->mirrorEventStageBatch($id, 250)['status'] ?? '') === 'completed') {
        break;
    }
}
$latest = $db->get_results("SELECT * FROM `{$live}` ORDER BY id", ARRAY_A);
$snapshot->captureAndPurgeEvents($id);
mirrorAuditAssert($db->get_results("SELECT * FROM `{$stage}` ORDER BY id", ARRAY_A) === $latest, 'Backlog replay lost events.');

// Failure at each tail-write boundary leaves live events intact and can be
// safely replayed; deleting the journal entry is the final replay operation.
foreach (['before-stage-insert', 'before-journal-delete', 'after-journal-delete'] as $failure) {
    [$root, $db, $snapshot, $id, $live, $stage] = mirrorAuditCase();
    mirrorAuditFinish($snapshot, $id);
    mirrorAuditQuery($db, "UPDATE `{$live}` SET uri='/tail-updated' WHERE id=1");
    $journal = 'sxsetup_q_' . substr($stage, strlen('sxsetup_e_'));
    $failed = false;
    $inject = static function (string $sql) use (&$failed, $failure, $stage, $journal): bool {
        if ($failed) {
            return false;
        }
        $target = $failure === 'before-stage-insert' ? 'INSERT INTO `' . $stage . '`' : 'DELETE FROM `' . $journal . '`';
        if (strpos($sql, $target) !== 0) {
            return false;
        }
        $failed = true;
        return true;
    };
    if ($failure === 'after-journal-delete') {
        $db->afterQuery = $inject;
    } else {
        $db->beforeQuery = $inject;
    }
    mirrorAuditExpectFailure(static function () use ($snapshot, $id): void {
        $snapshot->captureAndPurgeEvents($id);
    }, 'A simulated tail failure was not reported.');
    $db->beforeQuery = $db->afterQuery = null;
    mirrorAuditAssert($failed, 'The requested tail-write failure was not exercised.');
    mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}`") === 3, 'An interrupted tail removed live events.');
    if ($failure !== 'after-journal-delete') {
        mirrorAuditAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$journal}`") === 1, 'A failed tail discarded its journal before completing stage writes.');
    }
    mirrorAuditFinish($snapshot, $id);
    $latest = $db->get_results("SELECT * FROM `{$live}` ORDER BY id", ARRAY_A);
    $snapshot->captureAndPurgeEvents($id);
    mirrorAuditAssert($db->get_results("SELECT * FROM `{$stage}` ORDER BY id", ARRAY_A) === $latest, 'An interrupted tail was not replayed safely.');
}

echo "Visitor event mirror audit checks passed.\n";
