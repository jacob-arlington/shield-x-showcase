<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

use ShieldX\Maintenance\TargetedWriteConnection;

defined('ABSPATH') || exit;

/** Row locks keep a repair and its finding changes in the same transaction. */
final class TargetedDatabaseRepair
{
    private const MAX_CONTENT_BYTES = 2097152;
    public const ADMIN_FLAG_KEY = 'shieldx_admin_review_flag';
    private const TARGETS = [
        'sanitize_post' => ['posts', 'ID', ['post_content', 'post_excerpt'], ['database_post_script', 'database_post_redirect']],
        'sanitize_postmeta' => ['postmeta', 'meta_id', ['meta_value'], ['database_postmeta_code', 'database_postmeta_script', 'database_postmeta_redirect']],
        'sanitize_comment' => ['comments', 'comment_ID', ['comment_content', 'comment_author_url'], ['database_comment_script', 'database_comment_redirect']],
        'sanitize_option' => ['options', 'option_name', ['option_value'], ['database_code_injection', 'database_injected_script', 'database_widget_script', 'database_redirect']],
        'delete_cron_hook' => ['cron', 'option_name', ['option_value'], ['database_cron_hook']],
        'flag_admin' => ['users', 'ID', [], ['database_unknown_admin', 'database_suspicious_admin']],
    ];

    private $db;
    private $findings;
    private $tables;

    public function __construct($db)
    {
        if (get_class($db) !== 'wpdb') {
            throw new \RuntimeException('The database drop-in cannot provide an isolated repair transaction.');
        }
        $this->tables = ['posts' => (string) $db->posts, 'postmeta' => (string) $db->postmeta, 'comments' => (string) $db->comments,
            'options' => (string) $db->options, 'cron' => (string) $db->options, 'users' => (string) $db->users, 'usermeta' => (string) $db->usermeta];
        $this->findings = $this->identifier((string) $db->prefix . 'shieldx_threats');
    }

    public static function supports(string $action): bool
    {
        return isset(self::TARGETS[$action]);
    }

    public static function protectsFinding(string $action, string $type): bool
    {
        return in_array($type, self::TARGETS[$action][3], true);
    }

    public function transaction(string $action, callable $operation)
    {
        if (!defined('DB_USER') || !defined('DB_PASSWORD') || !defined('DB_NAME') || !defined('DB_HOST')
            || stripos((string) DB_HOST, 'p:') === 0) {
            throw new \RuntimeException('A dedicated database repair connection is unavailable.');
        }
        $this->db = new TargetedWriteConnection((string) DB_USER, (string) DB_PASSWORD, (string) DB_NAME, (string) DB_HOST);
        $this->db->suppress_errors(true);
        $started = false;
        try {
            $this->db->claimPristine();
            if ($this->db->query('SET SESSION innodb_lock_wait_timeout = 5') === false) {
                throw new \RuntimeException('The repair connection could not bound its row lock wait.');
            }
            [$kind] = self::TARGETS[$action];
            $tables = [$this->tables[$kind], $this->findings];
            if ($action === 'flag_admin') {
                $tables[] = $this->tables['usermeta'];
            }
            foreach ($tables as $table) {
                $row = $this->db->get_row($this->db->prepare('SHOW TABLE STATUS WHERE Name = %s', $this->identifier($table)), ARRAY_A);
                if (!is_array($row) || strcasecmp((string) ($row['Engine'] ?? ''), 'InnoDB') !== 0) {
                    throw new \RuntimeException('The protected rows require transactional tables.');
                }
            }
            // A new review flag needs a stable absence check until the insert commits.
            if ($action === 'flag_admin' && $this->db->query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ') === false) {
                throw new \RuntimeException('The review flag transaction could not lock the metadata slot.');
            }
            if ($this->db->query('START TRANSACTION') === false) {
                throw new \RuntimeException('Could not start the targeted repair transaction.');
            }
            $started = true;
            $result = $operation();
            if ($this->db->hasFailedQuery() || $this->db->query('COMMIT') === false) {
                throw new \RuntimeException('Could not confirm the targeted repair transaction.');
            }
            return $result;
        } catch (\Throwable $error) {
            if ($started) {
                $this->db->query('ROLLBACK');
            }
            throw $error;
        } finally {
            $this->db->close();
        }
    }

    public function readLocked(string $action, array $target): array
    {
        [$kind, $key, $columns] = self::TARGETS[$action];
        $option = $key === 'option_name';
        $id = $kind === 'cron' ? 'cron' : $target['id'];
        if ($target['kind'] !== $kind || ($option ? ($id === '' || strlen($id) > 764)
            : ((int) $id < 1 || (string) (int) $id !== $id))) {
            throw new \RuntimeException('The reviewed database row is invalid.');
        }
        $table = $this->identifier($this->tables[$kind]);
        // The storage names and columns are restricted to the fixed repair definitions.
        $names = implode(', ', array_merge($option ? [$key, 'option_id', 'autoload'] : [$key], $columns));
        $sizes = array_map(static function (string $column): string { return "COALESCE(OCTET_LENGTH({$column}), 0)"; }, $columns);
        $bytes = $sizes === [] ? '0' : implode(' + ', $sizes);
        $where = $option ? 'option_name = %s AND BINARY option_name = BINARY %s' : "{$key} = %d";
        $args = $option ? [$id, $id, self::MAX_CONTENT_BYTES] : [(int) $id, self::MAX_CONTENT_BYTES];
        $row = $this->db->get_row($this->db->prepare(
            "SELECT {$names} FROM `{$table}` WHERE {$where} AND ({$bytes}) <= %d LIMIT 1 FOR UPDATE",
            ...$args
        ), ARRAY_A);
        if (!is_array($row) || (string) ($row[$key] ?? '') !== $id || !empty($this->db->last_error)) {
            throw new \RuntimeException('The reviewed database row could not be read within the repair size limit.');
        }
        if ($action === 'flag_admin') {
            $row['flag'] = $this->readFlagLocked((int) $id);
        }
        return $row;
    }

    private function readFlagLocked(int $userId): ?array
    {
        $table = $this->identifier($this->tables['usermeta']);
        $rows = $this->db->get_results($this->db->prepare(
            "SELECT umeta_id, CASE WHEN OCTET_LENGTH(meta_value) <= %d THEN meta_value END AS meta_value,
             OCTET_LENGTH(meta_value) AS bytes FROM `{$table}` WHERE user_id = %d AND meta_key = %s
             AND BINARY meta_key = BINARY %s LIMIT 2 FOR UPDATE",
            self::MAX_CONTENT_BYTES,
            $userId,
            self::ADMIN_FLAG_KEY,
            self::ADMIN_FLAG_KEY
        ), ARRAY_A);
        if (!is_array($rows) || count($rows) > 1 || !empty($this->db->last_error)
            || (int) ($rows[0]['bytes'] ?? 0) > self::MAX_CONTENT_BYTES) {
            throw new \RuntimeException('The existing administrator review flags require manual review.');
        }
        if ($rows !== []) {
            unset($rows[0]['bytes']);
        }
        return $rows[0] ?? null;
    }

    public function writeFlag(array $target, ?array $current, ?array $previous, string $intended, bool $restore, bool $preflight = false): void
    {
        $table = $this->tables['usermeta'];
        $userId = (int) $target['id'];
        if ($restore) {
            if ($current === null || $current['meta_value'] !== $intended
                || ($previous !== null && $previous['umeta_id'] !== $current['umeta_id'])) {
                throw new \RuntimeException('The administrator review flag changed after the backup.');
            }
            if ($preflight) {
                return;
            }
        }

        if ($restore && $previous === null) {
            $changed = $this->db->delete($table, ['umeta_id' => $current['umeta_id']], ['%d']);
        } elseif ($current === null) {
            // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value,WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Insert one repair row. Both metadata fields are assigned values.
            $changed = $this->db->insert($table, ['user_id' => $userId, 'meta_key' => self::ADMIN_FLAG_KEY, 'meta_value' => $intended], ['%d', '%s', '%s']);
        } else {
            $value = $restore ? $previous['meta_value'] : $intended;
            // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Update exactly one metadata row by primary key. The metadata value is the assigned payload.
            $changed = $this->db->update($table, ['meta_value' => $value], ['umeta_id' => $current['umeta_id']], ['%s'], ['%d']);
        }
        $stored = $this->readFlagLocked($userId);
        if ($changed !== 1 || ($restore ? $stored !== $previous : $stored === null || $stored['meta_value'] !== $intended)) {
            throw new \RuntimeException('The administrator review flag could not be written exactly.');
        }
    }

    public function findingsLocked(string $action, string $path): array
    {
        $types = self::TARGETS[$action][3];
        $placeholders = implode(', ', array_fill(0, count($types), '%s'));
        $rows = $this->db->get_results($this->db->prepare(
            "SELECT threat_id, status, resolved_at FROM `{$this->findings}`
             WHERE affected_path = %s AND BINARY affected_path = BINARY %s AND source = 'scanner' AND status = 'active'
             AND type IN ({$placeholders}) ORDER BY threat_id LIMIT 257 FOR UPDATE",
            ...array_merge([$path, $path], $types)
        ), ARRAY_A);
        if (!is_array($rows) || count($rows) > 256 || !empty($this->db->last_error)) {
            throw new \RuntimeException('The reviewed findings could not be locked in one repair.');
        }
        $now = current_time('mysql', true);
        $changes = [];
        foreach ($rows as $row) {
            $id = (string) $row['threat_id'];
            $changes[$id] = [
                'before' => ['status' => $row['status'], 'resolved_at' => $row['resolved_at']],
                'after' => ['status' => 'resolved', 'resolved_at' => $now],
            ];
        }
        return $changes;
    }

    /** Compare the actual row identity under WordPress's option-name collation. */
    public function matchesNamedOption(string $name, array $row): bool
    {
        $table = $this->identifier($this->tables['options']);
        $id = $this->db->get_var($this->db->prepare("SELECT option_id FROM `{$table}` WHERE option_name = %s LIMIT 1", $name));
        if (!empty($this->db->last_error)) {
            throw new \RuntimeException('The protected option name could not be checked.');
        }
        return $id !== null && (string) $id === (string) $row['option_id'];
    }

    public function write(string $action, array $target, array $expected, array $next, array $findings, array $row, bool $restore = false, bool $preflight = false, ?callable $checkpoint = null): void
    {
        [$kind, $key, $columns] = self::TARGETS[$action];
        $from = $restore ? 'after' : 'before';
        $to = $restore ? 'before' : 'after';
        if ($next === [] || array_keys($next) !== array_keys($expected) || array_diff(array_keys($next), $columns) !== []
            || array_intersect_key($row, $expected) !== $expected) {
            throw new \RuntimeException('A protected database field changed after the backup.');
        }
        foreach ($findings as $id => $finding) {
            $live = $this->db->get_row($this->db->prepare(
                "SELECT status, resolved_at FROM `{$this->findings}` WHERE threat_id = %s AND BINARY affected_path = BINARY %s
                 AND source = 'scanner' LIMIT 1 FOR UPDATE",
                (string) $id,
                $target['path']
            ), ARRAY_A);
            if ($live !== $finding[$from] || !empty($this->db->last_error)) {
                throw new \RuntimeException('A protected scanner finding changed after the backup.');
            }
        }
        if ($preflight) {
            return;
        }
        if ($checkpoint !== null) {
            $checkpoint();
        }
        $idColumn = $key === 'option_name' ? 'option_id' : $key;
        $identity = [$idColumn => $row[$idColumn]];
        if ($this->db->update($this->tables[$kind], $next, $identity) !== 1) {
            throw new \RuntimeException('The protected database row could not be updated.');
        }
        foreach ($findings as $id => $finding) {
            if ($this->db->update($this->findings, $finding[$to], ['threat_id' => (string) $id]) !== 1) {
                throw new \RuntimeException('The protected scanner finding could not be updated.');
            }
        }
        $stored = $this->readLocked($action, $target);
        if (array_intersect_key($stored, $next) !== $next || $stored[$idColumn] !== $identity[$idColumn]) {
            throw new \RuntimeException('The database did not store the protected fields exactly.');
        }
    }

    private function identifier(string $name): string
    {
        if (preg_match('/^[a-zA-Z0-9_]{1,64}$/D', $name) !== 1) {
            throw new \RuntimeException('The database repair table is invalid.');
        }
        return $name;
    }
}
