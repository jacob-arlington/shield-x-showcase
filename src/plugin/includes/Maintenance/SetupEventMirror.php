<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Mirrors visitor events while their setup snapshot is copied in pages. */
final class SetupEventMirror
{
    /** @var object */
    private $db;
    /** @var string */
    private $id;
    /** @var string */
    private $live;
    /** @var string */
    private $stage;
    /** @var string */
    private $marker;
    /** @var string */
    private $journal;

    public function __construct($db, string $id)
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) {
            throw new \InvalidArgumentException('The setup restore point identity is invalid.');
        }
        $this->db = $db;
        $this->id = $id;
        $suffix = substr(hash('sha256', (string) $db->prefix . ':' . $id), 0, 32);
        $this->live = (string) $db->prefix . 'shieldx_user_events';
        $this->stage = 'sxsetup_e_' . $suffix;
        $this->marker = 'sxsetup_m_' . $suffix;
        $this->journal = 'sxsetup_q_' . $suffix;
        foreach ([$this->live, $this->stage, $this->marker, $this->journal] as $name) {
            $this->identifier($name);
        }
    }

    public function validate(): void
    {
        self::validateLive($this->db, $this->live);
    }

    public static function validateLive($db, string $table): void
    {
        if (preg_match('/^[A-Za-z0-9_$]{1,64}$/D', $table) !== 1) {
            throw new \RuntimeException('The visitor-event table name is invalid.');
        }
        $version = (string) $db->get_var('SELECT VERSION()');
        if (stripos($version, 'mariadb') !== false) {
            if (preg_match('/(?:^|[^0-9])(10\.[0-9]+\.[0-9]+|1[1-9]\.[0-9]+\.[0-9]+)(?:[^0-9]|$)/', $version, $match) !== 1 || version_compare($match[1], '10.6.1', '<')) {
                throw new \RuntimeException('This database version does not support crash-safe visitor-event deletion.');
            }
        } elseif (preg_match('/^([0-9]+\.[0-9]+\.[0-9]+)/', $version, $match) !== 1 || version_compare($match[1], '8.0.0', '<')) {
            throw new \RuntimeException('This database version does not support crash-safe visitor-event deletion.');
        }
        self::requirePrivileges($db);
        $triggers = $db->get_var($db->prepare('SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND EVENT_OBJECT_TABLE=%s', $table));
        if (!empty($db->last_error) || !is_numeric($triggers) || (int) $triggers !== 0) {
            throw new \RuntimeException('The visitor-event table has triggers that cannot be safely preserved during setup.');
        }
        $foreignKeys = $db->get_var($db->prepare('SELECT COUNT(*) FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s AND REFERENCED_TABLE_NAME IS NOT NULL', $table));
        if (!empty($db->last_error) || !is_numeric($foreignKeys) || (int) $foreignKeys !== 0) {
            throw new \RuntimeException('The visitor-event table has foreign keys that cannot be safely preserved during setup.');
        }
        $unique = $db->get_results('SHOW INDEX FROM `' . $table . "` WHERE Non_unique=0 AND Key_name <> 'PRIMARY'", ARRAY_A);
        if (!empty($db->last_error) || !is_array($unique) || $unique !== []) {
            throw new \RuntimeException('Custom unique visitor-event indexes are not supported by the setup backup.');
        }
    }

    private static function requirePrivileges($db): void
    {
        $database = (string) $db->get_var('SELECT DATABASE()');
        $grants = $db->get_col('SHOW GRANTS FOR CURRENT_USER()', 0);
        if (!empty($db->last_error) || $database === '' || !is_array($grants)) {
            throw new \RuntimeException('The database permissions for the visitor-event backup could not be checked.');
        }
        $privileges = [];
        foreach ($grants as $grant) {
            $grant = (string) $grant;
            if (stripos($grant, 'REVOKE ') === 0) {
                throw new \RuntimeException('Database permission restrictions prevent a safe visitor-event backup.');
            }
            if (preg_match('/^GRANT (.+?) ON (.+?) TO /i', $grant, $parts) !== 1) {
                continue;
            }
            $scope = str_replace('`', '', (string) $parts[2]);
            if ($scope !== '*.*' && strcasecmp($scope, $database . '.*') !== 0) {
                continue;
            }
            foreach (array_map('trim', explode(',', strtoupper((string) $parts[1]))) as $privilege) {
                $privileges[$privilege] = true;
            }
        }
        $required = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'CREATE', 'DROP', 'TRIGGER', 'LOCK TABLES'];
        if (!isset($privileges['ALL PRIVILEGES']) && !isset($privileges['ALL']) && array_diff($required, array_keys($privileges)) !== []) {
            throw new \RuntimeException('The database account needs visitor-event backup permissions on this database, including TRIGGER and LOCK TABLES. Ask the database administrator or create a full backup separately.');
        }
    }

    /** @return array{status:string} */
    public function batch(int $limit): array
    {
        $timeout = $this->db->get_var('SELECT @@SESSION.innodb_lock_wait_timeout');
        $this->checkRead();
        if (!is_numeric($timeout)) {
            throw new \RuntimeException('The database lock timeout could not be checked.');
        }
        $this->query('SET SESSION innodb_lock_wait_timeout=5');
        try {
            return $this->runBatch($limit);
        } finally {
            $this->db->query('SET SESSION innodb_lock_wait_timeout=' . (int) $timeout);
        }
    }

    /** @return array{status:string} */
    private function runBatch(int $limit): array
    {
        $state = $this->state();
        if ($state === 'installing') {
            $this->install();
            return ['status' => 'running'];
        }
        if (in_array($state, ['draining', 'ready'], true)) {
            return $this->drain($limit, $state);
        }
        if ($state !== 'mirroring') {
            throw new \RuntimeException('The visitor-event backup needs review before it can continue.');
        }
        $limit = max(1, min(1000, $limit));
        $marker = $this->identifier($this->marker);
        $live = $this->identifier($this->live);
        $cursor = (string) $this->db->get_var($this->db->prepare("SELECT count_cursor FROM {$marker} WHERE restore_id=%s AND state='mirroring'", $this->id));
        $this->checkRead();
        if (preg_match('/^[0-9]+$/D', $cursor) !== 1) {
            throw new \RuntimeException('The visitor-event copy cursor is invalid.');
        }
        $this->query('SET TRANSACTION ISOLATION LEVEL READ COMMITTED');
        $this->query('START TRANSACTION');
        try {
            $rows = $this->db->get_results($this->db->prepare("SELECT * FROM {$live} WHERE id > CAST(%s AS UNSIGNED) ORDER BY id LIMIT %d", $cursor, $limit), ARRAY_A);
            $this->checkRead();
            if (!is_array($rows)) {
                throw new \RuntimeException('The visitor-event copy page could not be read.');
            }
            if ($cursor === '0') {
                $zero = $this->db->get_var("SELECT id FROM {$live} WHERE id=0 LIMIT 1");
                $this->checkRead();
                if ($zero !== null) {
                    throw new \RuntimeException('Visitor events contain an unsupported zero identifier.');
                }
            }
            if ($rows !== []) {
                $end = (string) $rows[count($rows) - 1]['id'];
                if (preg_match('/^[1-9][0-9]*$/D', $end) !== 1) {
                    throw new \RuntimeException('The visitor-event copy cursor is invalid.');
                }
                $this->upsertRows($rows);
                $cursor = $end;
            }
            $done = count($rows) < $limit;
            $updated = $this->query($this->db->prepare("UPDATE {$marker} SET state=%s,count_cursor=%s WHERE restore_id=%s AND state='mirroring'", $done ? 'draining' : 'mirroring', $cursor, $this->id));
            if ($updated !== 1) {
                throw new \RuntimeException('The visitor-event copy was interrupted or invalidated.');
            }
            $this->query('COMMIT');
        } catch (\Throwable $error) {
            $this->db->query('ROLLBACK');
            throw $error;
        }
        return ['status' => 'running'];
    }

    /** @return array{status:string} */
    private function drain(int $limit, string $state): array
    {
        $limit = max(1, min(1000, $limit));
        $journal = $this->identifier($this->journal);
        $stage = $this->identifier($this->stage);
        $live = $this->identifier($this->live);
        $marker = $this->identifier($this->marker);
        $pending = $this->db->get_results($this->db->prepare("SELECT seq,event_id FROM {$journal} ORDER BY seq LIMIT %d", $limit), ARRAY_A);
        $this->checkRead();
        if (!is_array($pending)) {
            throw new \RuntimeException('The visitor-event change journal could not be read.');
        }
        [$ids, $sequences] = $this->journalValues($pending);
        $this->query('SET TRANSACTION ISOLATION LEVEL READ COMMITTED');
        $this->query('START TRANSACTION');
        try {
            if ($pending !== []) {
                $idList = implode(',', array_values($ids));
                $this->query("DELETE FROM {$stage} WHERE id IN ({$idList})");
                $rows = $this->db->get_results("SELECT * FROM {$live} WHERE id IN ({$idList}) ORDER BY id", ARRAY_A);
                $this->checkRead();
                if (!is_array($rows)) {
                    throw new \RuntimeException('The changed visitor events could not be read.');
                }
                $this->upsertRows($rows);
                $this->query("DELETE FROM {$journal} WHERE seq IN (" . implode(',', $sequences) . ')');
            }
            $current = $this->db->get_var($this->db->prepare("SELECT state FROM {$marker} WHERE restore_id=%s FOR UPDATE", $this->id));
            $this->checkRead();
            if (!in_array((string) $current, ['draining', 'ready'], true)) {
                throw new \RuntimeException('The visitor-event copy was interrupted or invalidated.');
            }
            $next = count($pending) < $limit ? 'ready' : 'draining';
            if ($next !== $current && $this->query($this->db->prepare("UPDATE {$marker} SET state=%s WHERE restore_id=%s AND state=%s", $next, $this->id, $current)) !== 1) {
                throw new \RuntimeException('The visitor-event change checkpoint could not be saved.');
            }
            $this->query('COMMIT');
        } catch (\Throwable $error) {
            $this->db->query('ROLLBACK');
            throw $error;
        }
        return ['status' => count($pending) < $limit ? 'completed' : 'running'];
    }

    /** @param array<int,array<string,mixed>> $pending @return array{0:array<string,string>,1:array<int,string>} */
    private function journalValues(array $pending): array
    {
        $ids = [];
        $sequences = [];
        foreach ($pending as $entry) {
            $id = (string) ($entry['event_id'] ?? '');
            $seq = (string) ($entry['seq'] ?? '');
            if (preg_match('/^[1-9][0-9]*$/D', $id) !== 1 || preg_match('/^[1-9][0-9]*$/D', $seq) !== 1) {
                throw new \RuntimeException('The visitor-event change journal contains an invalid identifier.');
            }
            $ids[$id] = $this->db->prepare('CAST(%s AS UNSIGNED)', $id);
            $sequences[] = $this->db->prepare('CAST(%s AS UNSIGNED)', $seq);
        }
        return [$ids, $sequences];
    }

    /** @param array<int,array<string,mixed>> $rows */
    private function upsertRows(array $rows): void
    {
        if ($rows === []) {
            return;
        }
        $columns = $this->columns();
        $names = array_map([$this, 'identifier'], $columns);
        $values = [];
        foreach ($rows as $row) {
            $fields = [];
            foreach ($columns as $column) {
                if (!array_key_exists($column, $row) || (!is_scalar($row[$column]) && $row[$column] !== null)) {
                    throw new \RuntimeException('A visitor-event row cannot be copied safely.');
                }
                $fields[] = $row[$column] === null ? 'NULL' : $this->db->prepare('%s', (string) $row[$column]);
            }
            $values[] = '(' . implode(',', $fields) . ')';
        }
        $updates = [];
        foreach ($names as $name) {
            $updates[] = "{$name}=VALUES({$name})";
        }
        $this->query('INSERT INTO ' . $this->identifier($this->stage) . ' (' . implode(',', $names) . ') VALUES ' . implode(',', $values) . ' ON DUPLICATE KEY UPDATE ' . implode(',', $updates));
    }

    private function install(): void
    {
        self::requirePrivileges($this->db);
        $this->withLocks(function (): void {
            if ($this->state() !== 'installing') {
                throw new \RuntimeException('The visitor-event mirror state changed.');
            }
            $this->columns();
            $definitions = $this->definitions();
            $this->removeOwnedTriggers($definitions, false);
            $existing = $this->triggers();
            if ($existing !== []) {
                throw new \RuntimeException('The visitor-event table has triggers that cannot be safely preserved during setup.');
            }
            $first = $this->db->get_var('SELECT id FROM ' . $this->identifier($this->stage) . ' LIMIT 1');
            $this->checkRead();
            if ($first !== null) {
                throw new \RuntimeException('The unfinished visitor-event stage requires administrator review.');
            }
            foreach ($definitions as $definition) {
                $created = $this->db->query($definition['sql']);
                if ($created === false) {
                    throw new \RuntimeException('The database could not create the temporary visitor-event mirror triggers. Ask the database administrator or create a full backup separately.');
                }
            }
            $this->requireOwnedTriggers($definitions);
            if ($this->query($this->db->prepare('UPDATE ' . $this->identifier($this->marker) . " SET state='mirroring' WHERE restore_id=%s AND state='installing'", $this->id)) !== 1) {
                throw new \RuntimeException('The visitor-event mirror could not be started.');
            }
        });
    }

    public function cutover(): void
    {
        self::requirePrivileges($this->db);
        $this->withLocks(function (): void {
            if ($this->state() !== 'ready') {
                throw new \RuntimeException('The visitor-event mirror is not ready.');
            }
            $this->columns();
            $definitions = $this->definitions();
            $this->requireOwnedTriggers($definitions);
            $pending = $this->db->get_results('SELECT seq,event_id FROM ' . $this->identifier($this->journal) . ' ORDER BY seq LIMIT 251', ARRAY_A);
            $this->checkRead();
            if (!is_array($pending)) {
                throw new \RuntimeException('The visitor-event change journal could not be read.');
            }
            if (count($pending) > 250) {
                if ($this->query($this->db->prepare('UPDATE ' . $this->identifier($this->marker) . " SET state='draining' WHERE restore_id=%s AND state='ready'", $this->id)) !== 1) {
                    throw new \RuntimeException('The visitor-event change checkpoint could not be saved.');
                }
                throw new SetupEventMirrorPending('Visitor events changed during backup; copying the latest changes.');
            }
            if ($pending !== []) {
                [$ids, $sequences] = $this->journalValues($pending);
                $marker = $this->identifier($this->marker);
                if ($this->query($this->db->prepare("UPDATE {$marker} SET state='draining' WHERE restore_id=%s AND state='ready'", $this->id)) !== 1) {
                    throw new \RuntimeException('The visitor-event change checkpoint could not be saved.');
                }
                $idList = implode(',', array_values($ids));
                $this->query('DELETE FROM ' . $this->identifier($this->stage) . " WHERE id IN ({$idList})");
                $rows = $this->db->get_results('SELECT * FROM ' . $this->identifier($this->live) . " WHERE id IN ({$idList}) ORDER BY id", ARRAY_A);
                $this->checkRead();
                if (!is_array($rows)) {
                    throw new \RuntimeException('The changed visitor events could not be read.');
                }
                $this->upsertRows($rows);
                if ($this->query('DELETE FROM ' . $this->identifier($this->journal) . ' WHERE seq IN (' . implode(',', $sequences) . ')') !== count($sequences)) {
                    throw new \RuntimeException('The visitor-event change checkpoint could not be saved.');
                }
                if ($this->query($this->db->prepare("UPDATE {$marker} SET state='ready' WHERE restore_id=%s AND state='draining'", $this->id)) !== 1) {
                    throw new \RuntimeException('The visitor-event change checkpoint could not be saved.');
                }
            }
            $remaining = $this->db->get_var('SELECT seq FROM ' . $this->identifier($this->journal) . ' LIMIT 1');
            $this->checkRead();
            if ($remaining !== null) {
                throw new \RuntimeException('The visitor-event change journal is not empty.');
            }
            $zero = $this->db->get_var('SELECT id FROM ' . $this->identifier($this->live) . ' WHERE id=0 LIMIT 1');
            $this->checkRead();
            if ($zero !== null) {
                throw new \RuntimeException('Visitor events contain an unsupported zero identifier.');
            }
            $oldForeignKeys = $this->db->get_var('SELECT @@SESSION.foreign_key_checks');
            $this->checkRead();
            if ((string) $oldForeignKeys !== '0' && (string) $oldForeignKeys !== '1') {
                throw new \RuntimeException('Database foreign-key protection could not be verified.');
            }
            $this->query('SET SESSION foreign_key_checks=1');
            try {
                if ((string) $this->db->get_var('SELECT @@SESSION.foreign_key_checks') !== '1') {
                    throw new \RuntimeException('Database foreign-key protection could not be enabled.');
                }
                $marker = $this->identifier($this->marker);
                if ($this->query($this->db->prepare("UPDATE {$marker} SET state='cutover' WHERE restore_id=%s AND state='ready'", $this->id)) !== 1) {
                    throw new \RuntimeException('The visitor-event cutover could not be recorded.');
                }
                $this->removeOwnedTriggers($definitions, true);
                $this->query('TRUNCATE TABLE ' . $this->identifier($this->live));
                if ($this->query($this->db->prepare("UPDATE {$marker} SET state='counting',count_cursor='0',event_count=0 WHERE restore_id=%s AND state='cutover'", $this->id)) !== 1) {
                    throw new \RuntimeException('The visitor-event cutover needs administrator review.');
                }
            } finally {
                $this->db->query('SET SESSION foreign_key_checks=' . (int) $oldForeignKeys);
            }
        });
    }

    public function abort(): void
    {
        $timeout = $this->db->get_var('SELECT @@SESSION.innodb_lock_wait_timeout');
        $this->checkRead();
        if (!is_numeric($timeout)) {
            throw new \RuntimeException('The database lock timeout could not be checked.');
        }
        $this->query('SET SESSION innodb_lock_wait_timeout=5');
        try {
            $this->abortWithTimeout();
        } finally {
            $this->db->query('SET SESSION innodb_lock_wait_timeout=' . (int) $timeout);
        }
    }

    private function abortWithTimeout(): void
    {
        self::requirePrivileges($this->db);
        if (!in_array($this->state(), ['installing', 'mirroring', 'draining', 'ready', 'invalid', 'aborted'], true)) {
            throw new \RuntimeException('The visitor-event cutover needs administrator review.');
        }
        $this->query($this->db->prepare('UPDATE ' . $this->identifier($this->marker) . " SET state='aborted' WHERE restore_id=%s AND state IN ('installing','mirroring','draining','ready','invalid','aborted')", $this->id));
        $this->withLocks(function (): void {
            if ($this->state() !== 'aborted') {
                throw new \RuntimeException('The visitor-event cutover needs administrator review.');
            }
            $definitions = $this->definitions();
            $this->removeOwnedTriggers($definitions, false);
            $this->query($this->db->prepare('UPDATE ' . $this->identifier($this->marker) . " SET state='abort_clean' WHERE restore_id=%s AND state='aborted'", $this->id));
        });
    }

    public function cleanupOwnedTriggers(): void
    {
        self::requirePrivileges($this->db);
        $triggers = $this->triggers();
        $suffix = substr($this->stage, strlen('sxsetup_e_'));
        $owned = ['sxsetup_ti_' . $suffix, 'sxsetup_tu_' . $suffix, 'sxsetup_td_' . $suffix];
        if (array_intersect($owned, array_keys($triggers)) === []) {
            return;
        }
        $this->withLocks(function (): void {
            if (!in_array($this->state(), ['cutover', 'counting', 'captured', 'releasing', 'released'], true)) {
                throw new \RuntimeException('The visitor-event mirror cannot be cleaned before its cutover is resolved.');
            }
            $this->removeOwnedTriggers($this->definitions(), false);
        });
    }

    /** @return array<int,string> */
    private function columns(): array
    {
        $result = [];
        $schemas = [];
        foreach ([$this->live, $this->stage] as $table) {
            $definition = $this->db->get_row('SHOW CREATE TABLE ' . $this->identifier($table), ARRAY_A);
            $this->checkRead();
            if (!is_array($definition) || !is_string($definition['Create Table'] ?? null)) {
                throw new \RuntimeException('The visitor-event schema could not be checked.');
            }
            $schema = str_replace($this->identifier($table), '`event_table`', $definition['Create Table']);
            $schemas[] = preg_replace('/ AUTO_INCREMENT=[0-9]+/', '', $schema);
            $rows = $this->db->get_results('SHOW COLUMNS FROM ' . $this->identifier($table), ARRAY_A);
            $this->checkRead();
            if (!is_array($rows) || $rows === []) {
                throw new \RuntimeException('The visitor-event schema could not be checked.');
            }
            $columns = [];
            foreach ($rows as $row) {
                $name = (string) ($row['Field'] ?? '');
                $this->identifier($name);
                if (stripos((string) ($row['Extra'] ?? ''), 'GENERATED') !== false) {
                    throw new \RuntimeException('Generated visitor-event columns are not supported by the setup backup.');
                }
                $columns[] = $name;
            }
            $result[] = $columns;
        }
        if ($result[0] !== $result[1] || $schemas[0] !== $schemas[1] || !in_array('id', $result[0], true)) {
            throw new \RuntimeException('The visitor-event schema changed during setup backup.');
        }
        return $result[0];
    }

    /** @return array<string,array{sql:string,body:string,event:string}> */
    private function definitions(): array
    {
        $marker = $this->identifier($this->marker);
        $journal = $this->identifier($this->journal);
        $id = $this->db->prepare('%s', $this->id);
        $active = "state IN ('mirroring','draining','ready')";
        $handler = "DECLARE CONTINUE HANDLER FOR SQLEXCEPTION UPDATE {$marker} SET state='invalid' WHERE restore_id={$id} AND {$active};";
        $invalid = "UPDATE {$marker} SET state='invalid' WHERE restore_id={$id} AND {$active};";
        $appendNew = "INSERT INTO {$journal} (event_id) VALUES (NEW.id);";
        $appendOld = "INSERT INTO {$journal} (event_id) VALUES (OLD.id);";
        $actions = [
            'INSERT' => "IF NEW.id=0 THEN {$invalid} ELSE {$appendNew} END IF;",
            'UPDATE' => "IF NEW.id=0 THEN {$invalid} ELSE IF NOT (OLD.id <=> NEW.id) THEN {$appendOld} END IF; {$appendNew} END IF;",
            'DELETE' => $appendOld,
        ];
        $suffix = substr($this->stage, strlen('sxsetup_e_'));
        $result = [];
        foreach ($actions as $event => $action) {
            $name = 'sxsetup_t' . strtolower($event[0]) . '_' . $suffix;
            $body = "BEGIN {$handler} {$action} END";
            $result[$name] = [
                'sql' => 'CREATE TRIGGER ' . $this->identifier($name) . ' AFTER ' . $event . ' ON ' . $this->identifier($this->live) . ' FOR EACH ROW ' . $body,
                'body' => $body,
                'event' => $event,
            ];
        }
        return $result;
    }

    /** @return array<string,array<string,mixed>> */
    private function triggers(): array
    {
        $suffix = substr($this->stage, strlen('sxsetup_e_'));
        $rows = $this->db->get_results($this->db->prepare(
            'SELECT TRIGGER_NAME,EVENT_OBJECT_TABLE,EVENT_MANIPULATION,ACTION_TIMING,ACTION_STATEMENT FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() AND (EVENT_OBJECT_TABLE=%s OR TRIGGER_NAME IN (%s,%s,%s))',
            $this->live, 'sxsetup_ti_' . $suffix, 'sxsetup_tu_' . $suffix, 'sxsetup_td_' . $suffix
        ), ARRAY_A);
        $this->checkRead();
        if (!is_array($rows)) {
            throw new \RuntimeException('The visitor-event triggers could not be inspected.');
        }
        $result = [];
        foreach ($rows as $row) {
            $result[(string) ($row['TRIGGER_NAME'] ?? '')] = $row;
        }
        return $result;
    }

    /** @param array<string,array{sql:string,body:string,event:string}> $definitions */
    private function requireOwnedTriggers(array $definitions): void
    {
        $triggers = $this->triggers();
        if (count($triggers) !== count($definitions)) {
            throw new \RuntimeException('The visitor-event mirror triggers changed; administrator review is required.');
        }
        foreach ($definitions as $name => $definition) {
            if (!isset($triggers[$name]) || !$this->matchesTrigger($triggers[$name], $definition)) {
                throw new \RuntimeException('The visitor-event mirror trigger could not be verified.');
            }
        }
    }

    /** @param array<string,array{sql:string,body:string,event:string}> $definitions */
    private function removeOwnedTriggers(array $definitions, bool $requireAll): void
    {
        $triggers = $this->triggers();
        foreach ($definitions as $name => $definition) {
            if (!isset($triggers[$name])) {
                if ($requireAll) {
                    throw new \RuntimeException('The visitor-event mirror trigger is missing.');
                }
                continue;
            }
            if (!$this->matchesTrigger($triggers[$name], $definition)) {
                throw new \RuntimeException('An unrecognized visitor-event trigger needs administrator review.');
            }
            $this->query('DROP TRIGGER ' . $this->identifier($name));
        }
    }

    /** @param array<string,mixed> $row @param array{sql:string,body:string,event:string} $definition */
    private function matchesTrigger(array $row, array $definition): bool
    {
        $actual = preg_replace('/\s+/', ' ', trim((string) ($row['ACTION_STATEMENT'] ?? '')));
        $expected = preg_replace('/\s+/', ' ', trim($definition['body']));
        return strtoupper((string) ($row['EVENT_MANIPULATION'] ?? '')) === $definition['event']
            && strtoupper((string) ($row['ACTION_TIMING'] ?? '')) === 'AFTER'
            && (string) ($row['EVENT_OBJECT_TABLE'] ?? '') === $this->live
            && is_string($actual) && is_string($expected) && hash_equals($expected, $actual);
    }

    private function state(): string
    {
        $state = $this->db->get_var($this->db->prepare('SELECT state FROM ' . $this->identifier($this->marker) . ' WHERE restore_id=%s', $this->id));
        $this->checkRead();
        if (!is_string($state) || $state === '') {
            throw new \RuntimeException('The visitor-event mirror marker is unavailable.');
        }
        return $state;
    }

    private function withLocks(callable $callback): void
    {
        $metadata = $this->db->get_var('SELECT @@SESSION.lock_wait_timeout');
        $row = $this->db->get_var('SELECT @@SESSION.innodb_lock_wait_timeout');
        $auto = $this->db->get_var('SELECT @@SESSION.autocommit');
        $this->checkRead();
        if (!is_numeric($metadata) || !is_numeric($row) || (string) $auto !== '1') {
            throw new \RuntimeException('The database cannot safely lock the visitor-event snapshot.');
        }
        $this->query('SET SESSION lock_wait_timeout=5');
        $this->query('SET SESSION innodb_lock_wait_timeout=5');
        $locked = false;
        try {
            $this->query('LOCK TABLES ' . $this->identifier($this->live) . ' WRITE, ' . $this->identifier($this->stage) . ' WRITE, ' . $this->identifier($this->marker) . ' WRITE, ' . $this->identifier($this->journal) . ' WRITE');
            $locked = true;
            $callback();
        } finally {
            if ($locked) {
                $this->db->query('UNLOCK TABLES');
            }
            $this->db->query('SET SESSION lock_wait_timeout=' . (int) $metadata);
            $this->db->query('SET SESSION innodb_lock_wait_timeout=' . (int) $row);
        }
    }

    private function identifier(string $name): string
    {
        if (preg_match('/^[A-Za-z0-9_$]{1,64}$/D', $name) !== 1) {
            throw new \RuntimeException('The visitor-event table name is invalid.');
        }
        return '`' . $name . '`';
    }

    private function query(string $sql): int
    {
        $result = $this->db->query($sql);
        if ($result === false) {
            throw new \RuntimeException('A visitor-event backup database operation failed; administrator review may be required.');
        }
        return (int) $result;
    }

    private function checkRead(): void
    {
        if (!empty($this->db->last_error)) {
            throw new \RuntimeException('A visitor-event backup database read failed.');
        }
    }
}
