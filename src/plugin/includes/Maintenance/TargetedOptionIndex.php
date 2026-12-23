<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Bounded, authenticated index of encrypted option receipt identifiers. */
final class TargetedOptionIndex
{
    private const PREFIX = 'shieldx_targeted_option_';
    private $wpdb;
    private $table;
    private $key;
    private $site;

    public function __construct($wpdb, string $key, string $site)
    {
        $table = is_object($wpdb) && is_string($wpdb->options ?? null) ? $wpdb->options : '';
        if ($key === '' || preg_match('/^[a-f0-9]{64}$/D', $site) !== 1 || preg_match('/^[a-zA-Z0-9_$-]+$/D', $table) !== 1
            || !method_exists($wpdb, 'prepare') || !method_exists($wpdb, 'get_results') || !method_exists($wpdb, 'query')) {
            throw new \RuntimeException('The targeted settings index is unavailable.');
        }
        $this->wpdb = $wpdb;
        $this->table = $table;
        $this->key = $key;
        $this->site = $site;
    }

    public function register(string $id): void
    {
        $name = $this->name($id);
        if ($this->contains($id)) { return; }
        $wpdb = $this->wpdb;
        $query = $wpdb->prepare('INSERT INTO %i (option_name, option_value, autoload) VALUES (%s, %s, %s)', $this->table, $name, $this->signature($id), 'no');
        $ok = ScopedDatabaseQuery::run($wpdb, $query, static function () use ($wpdb, $query) {
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- wpdb prepared the exact index insert before opening its query scope.
            return $wpdb->query($query);
        });
        if ($ok !== 1 && !$this->contains($id)) { throw new \RuntimeException('The targeted settings receipt could not be indexed.'); }
        if (function_exists('wp_cache_delete')) { wp_cache_delete($name, 'options'); wp_cache_delete('notoptions', 'options'); }
    }

    /** @return array<int,string> */
    public function page(?string $before, int $limit): array
    {
        $limit = max(1, min(100, $limit));
        $lower = self::PREFIX . 'target-';
        $upper = $before === null ? self::PREFIX . 'target.' : $this->name($before);
        $wpdb = $this->wpdb;
        $rows = $this->read($wpdb->prepare(
            'SELECT option_name, LEFT(option_value, 65) AS option_value FROM %i WHERE option_name >= %s AND option_name < %s ORDER BY option_name DESC LIMIT %d',
            $this->table, $lower, $upper, $limit
        ));
        if (!is_array($rows) || !empty($this->wpdb->last_error)) { throw new \RuntimeException('The targeted settings index could not be read.'); }
        $ids = [];
        foreach ($rows as $row) {
            $name = is_array($row) && is_string($row['option_name'] ?? null) ? $row['option_name'] : '';
            $id = strpos($name, self::PREFIX) === 0 ? substr($name, strlen(self::PREFIX)) : '';
            if ($name !== $this->name($id) || !is_string($row['option_value'] ?? null) || !hash_equals($this->signature($id), $row['option_value'])) {
                throw new \RuntimeException('The targeted settings index failed authentication.');
            }
            $ids[] = $id;
        }
        return $ids;
    }

    private function contains(string $id): bool
    {
        $name = $this->name($id);
        $wpdb = $this->wpdb;
        $rows = $this->read($wpdb->prepare(
            'SELECT option_name, LEFT(option_value, 65) AS option_value FROM %i WHERE option_name = %s LIMIT 1', $this->table, $name
        ));
        if (!is_array($rows) || !empty($this->wpdb->last_error)) { throw new \RuntimeException('The targeted settings index could not be read.'); }
        if ($rows === []) { return false; }
        $row = $rows[0];
        if (!is_array($row) || ($row['option_name'] ?? '') !== $name || !is_string($row['option_value'] ?? null)
            || !hash_equals($this->signature($id), $row['option_value'])) { throw new \RuntimeException('The targeted settings index failed authentication.'); }
        return true;
    }

    private function read($query): ?array
    {
        $wpdb = $this->wpdb;
        return ScopedDatabaseQuery::run($wpdb, $query, static function () use ($wpdb, $query) {
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Both index readers pass their wpdb-prepared statement to this scope.
            return $wpdb->get_results($query, defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A');
        });
    }

    private function name(string $id): string
    {
        if (preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) { throw new \InvalidArgumentException('The targeted settings receipt ID is invalid.'); }
        return self::PREFIX . $id;
    }

    private function signature(string $id): string
    {
        return hash_hmac('sha256', 'shieldx-targeted-option-index-v1|' . $this->site . '|' . $id, $this->key);
    }
}
