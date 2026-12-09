<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Bounded index of encrypted file receipts; file contents stay in private storage. */
final class TargetedFileCatalog
{
    private const PREFIX = 'shieldx_targeted_file_';
    private $wpdb;
    private $table;
    private $key;
    private $site;

    public function __construct($wpdb, string $key, string $site)
    {
        $table = is_object($wpdb) && is_string($wpdb->options ?? null) ? $wpdb->options : '';
        if ($key === '' || preg_match('/^[a-f0-9]{64}$/D', $site) !== 1 || preg_match('/^[a-zA-Z0-9_$-]+$/D', $table) !== 1
            || !method_exists($wpdb, 'prepare') || !method_exists($wpdb, 'get_results') || !method_exists($wpdb, 'insert')) {
            throw new \RuntimeException('The targeted file catalog is unavailable.');
        }
        $this->wpdb = $wpdb;
        $this->table = $table;
        $this->key = $key;
        $this->site = $site;
    }

    public static function fromWordPress(): self
    {
        global $wpdb;
        return new self($wpdb, (string) wp_salt('auth'), TargetedOptionJournal::fromWordPress()->siteIdentity());
    }

    /** Register before a reviewed file can be changed. Repeating an identical registration is safe. */
    public function register(string $id): void
    {
        $name = $this->name($id);
        $existing = $this->lookup($id);
        if ($existing) { return; }
        $ok = $this->wpdb->insert($this->table, ['option_name' => $name, 'option_value' => $this->signature($id), 'autoload' => 'no'], ['%s', '%s', '%s']);
        if ($ok !== 1 && !$this->lookup($id)) { throw new \RuntimeException('The targeted file receipt could not be indexed.'); }
        if (function_exists('wp_cache_delete')) { wp_cache_delete($name, 'options'); wp_cache_delete('notoptions', 'options'); }
    }

    public function requireRegistered(string $id): void
    {
        if (!$this->lookup($id)) { throw new \RuntimeException('The targeted file receipt is not indexed.'); }
    }

    /** @return array{items:array<int,array<string,mixed>>,next_cursor:string} */
    public function page(TargetedFileSnapshot $snapshots, string $before = '', int $limit = 20): array
    {
        $limit = max(1, min(50, $limit));
        $lower = self::PREFIX . 'file-';
        $upper = $before === '' ? self::PREFIX . 'file.' : $this->name($before);
        $wpdb = $this->wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Page the live indexed receipt range in bounded batches with a capped value length.
        $rows = $wpdb->get_results($wpdb->prepare(
            'SELECT option_name, LEFT(option_value, 65) AS option_value FROM %i WHERE option_name >= %s AND option_name < %s ORDER BY option_name DESC LIMIT %d',
            $this->table, $lower, $upper, $limit + 1
        ), defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A');
        if (!is_array($rows) || !empty($this->wpdb->last_error)) { throw new \RuntimeException('The targeted file catalog could not be read.'); }
        $more = count($rows) > $limit;
        $items = [];
        foreach (array_slice($rows, 0, $limit) as $row) {
            $name = is_array($row) && is_string($row['option_name'] ?? null) ? $row['option_name'] : '';
            $id = strpos($name, self::PREFIX) === 0 ? substr($name, strlen(self::PREFIX)) : '';
            if ($name !== $this->name($id) || !is_string($row['option_value'] ?? null) || !hash_equals($this->signature($id), $row['option_value'])) {
                throw new \RuntimeException('The targeted file catalog failed authentication.');
            }
            try {
                $receipt = $snapshots->inspect($id);
                $items[] = ['id' => $id, 'path' => (string) $receipt['relative'], 'status' => (string) $receipt['status'],
                    'restore_status' => (string) (($receipt['restore_owner_status'] ?? '') ?: $receipt['restore_status']),
                    'operation_status' => (string) ($receipt['operation_status'] ?? '')];
            } catch (\Throwable $error) {
                $items[] = ['id' => $id, 'path' => '', 'status' => 'unavailable', 'restore_status' => '', 'operation_status' => ''];
            }
        }
        $last = $items === [] ? '' : $items[count($items) - 1]['id'];
        return ['items' => $items, 'next_cursor' => $more ? $last : ''];
    }

    private function lookup(string $id): bool
    {
        $name = $this->name($id);
        $wpdb = $this->wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Authenticate the current receipt by unique option name with a bounded read before using it.
        $rows = $wpdb->get_results($wpdb->prepare(
            'SELECT option_name, LEFT(option_value, 65) AS option_value FROM %i WHERE option_name = %s LIMIT 1', $this->table, $name
        ), defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A');
        if (!is_array($rows) || !empty($this->wpdb->last_error)) { throw new \RuntimeException('The targeted file catalog could not be read.'); }
        if ($rows === []) { return false; }
        $row = $rows[0];
        if (!is_array($row) || ($row['option_name'] ?? '') !== $name || !is_string($row['option_value'] ?? null)
            || !hash_equals($this->signature($id), $row['option_value'])) { throw new \RuntimeException('The targeted file catalog failed authentication.'); }
        return true;
    }

    private function name(string $id): string
    {
        if (preg_match('/^file-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) { throw new \InvalidArgumentException('The targeted file receipt ID is invalid.'); }
        return self::PREFIX . $id;
    }

    private function signature(string $id): string
    {
        return hash_hmac('sha256', 'shieldx-targeted-file-index-v1|' . $this->site . '|' . $id, $this->key);
    }
}
