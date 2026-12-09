<?php
declare(strict_types=1);

// Disposable localhost database only.
define('ABSPATH', dirname(__DIR__, 2) . '/');
define('ARRAY_A', 'ARRAY_A');
require dirname(__DIR__) . '/bootstrap.php';
mysqli_report(MYSQLI_REPORT_OFF);

final class SetupMirrorSmokeDb
{
    public $prefix = 'sxmirror_';
    public $options = 'sxmirror_options';
    public $last_error = '';
    public $connection;

    public function __construct()
    {
        $this->connection = new mysqli('127.0.0.1', 'limited', 'temporary', 'sx_scope', 3306);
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
    public function esc_like(string $value): string { return addcslashes($value, '_%\\'); }
    public function query(string $sql)
    {
        $result = $this->connection->query($sql);
        $this->last_error = $this->connection->error;
        if ($result instanceof mysqli_result) { $result->free(); return 0; }
        return $result === false ? false : max(0, $this->connection->affected_rows);
    }
    public function get_results(string $sql, $output = ARRAY_A)
    {
        $result = $this->connection->query($sql);
        $this->last_error = $this->connection->error;
        if ($result === false) { return null; }
        $rows = $result->fetch_all(MYSQLI_ASSOC);
        $result->free();
        return $rows;
    }
    public function get_row(string $sql, $output = ARRAY_A) { return ($this->get_results($sql, $output) ?: [])[0] ?? null; }
    public function get_var(string $sql) { $row = $this->get_row($sql); return is_array($row) ? reset($row) : null; }
    public function get_col(string $sql, int $column = 0)
    {
        $rows = $this->get_results($sql);
        return is_array($rows) ? array_map(static function (array $row) use ($column) { return array_values($row)[$column] ?? null; }, $rows) : null;
    }
}

$db = new SetupMirrorSmokeDb();
$db->query('CREATE TABLE sxmirror_options (option_id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY) ENGINE=InnoDB');
$db->query('CREATE TABLE sxmirror_shieldx_user_events (id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY, content varchar(100) NOT NULL) ENGINE=InnoDB');
$db->query("INSERT INTO sxmirror_shieldx_user_events (content) VALUES ('before'),('second'),('third')");
$snapshot = new \ShieldX\Maintenance\SetupDatabaseSnapshot($db);
$id = 'restore-20261122-123456-' . str_repeat('a', 32);
$snapshot->prepareEventStage($id);
while ($snapshot->mirrorEventStageBatch($id, 2)['status'] !== 'completed') {}
$db->query("UPDATE sxmirror_shieldx_user_events SET content='updated' WHERE id=1");
$db->query("INSERT INTO sxmirror_shieldx_user_events (content) VALUES ('after')");
$db->query('DELETE FROM sxmirror_shieldx_user_events WHERE id=2');
$snapshot->captureAndPurgeEvents($id);
while ($snapshot->countEventStageBatch($id, 2)['status'] !== 'completed') {}
$state = $snapshot->eventStageStatus($id);
if ($state['status'] !== 'captured' || $state['event_count'] !== 3 || (int) $db->get_var('SELECT COUNT(*) FROM sxmirror_shieldx_user_events') !== 0) {
    throw new RuntimeException('Visitor event mirror snapshot did not match live data.');
}
$content = $db->get_col('SELECT content FROM `' . $state['stage'] . '` ORDER BY content');
if ($content !== ['after', 'third', 'updated']) {
    throw new RuntimeException('The visitor-event journal did not replay the latest changes.');
}
echo "Visitor event mirror smoke passed.\n";
