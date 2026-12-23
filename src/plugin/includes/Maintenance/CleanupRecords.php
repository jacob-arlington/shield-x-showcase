<?php
namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Deliberately has no operation accepting an arbitrary table, column or SQL statement. */
final class CleanupRecords
{
    private $inventory;
    private $db;
    private $policy;
    private $checked = false;

    public function __construct(CleanupInventory $inventory, array $policy)
    {
        global $wpdb;
        $this->inventory = $inventory;
        $this->policy = $policy;
        $this->db = $wpdb;
    }

    private static function revision(array $item): bool
    {
        return in_array($item['group'], ['wordpress','elementor'], true);
    }

    private function authorize(array $item): void
    {
        if (is_multisite() || !current_user_can('manage_options') ||
            ($item['parent'] && !current_user_can('edit_post', $item['parent'])) ||
            (in_array($item['group'], ['spam','trash'], true) && !current_user_can('moderate_comments'))) {
            throw new \RuntimeException('permission');
        }
    }

    private function fresh(array $item): bool
    {
        $type = self::revision($item) ? 'revisions' : ($item['group'] === 'transients' ? 'transients' : 'comments');
        $current = $this->inventory->page($type, $item['id'], $this->policy, time(), true)[0] ?? [];
        return $current && !$current['reason'] && $current['group'] === $item['group'] &&
            $current['parent'] === $item['parent'] && hash_equals($item['hash'], $current['hash']);
    }

    private function raw(array $item, bool $lock = false): array
    {
        $db = $this->db;
        $suffix = $lock ? ' FOR UPDATE' : '';
        if (self::revision($item)) {
            $row = $this->inventory->rows("SELECT * FROM $db->posts WHERE ID=%d$suffix", [$item['id']]);
            $meta = $this->inventory->rows("SELECT * FROM $db->postmeta WHERE post_id=%d ORDER BY meta_id$suffix", [$item['id']]);
        } else {
            $row = $this->inventory->rows("SELECT * FROM $db->comments WHERE comment_ID=%d$suffix", [$item['id']]);
            $meta = $this->inventory->rows("SELECT * FROM $db->commentmeta WHERE comment_id=%d ORDER BY meta_id$suffix", [$item['id']]);
        }
        return [$row[0] ?? [], $meta];
    }

    public function capture(array $item): ?array
    {
        $this->authorize($item);
        if ($item['group'] === 'transients') {
            return [$item, null];
        }
        if (!$this->fresh($item)) {
            return null;
        }
        if ($item['bytes'] > 8388608) {
            throw new \RuntimeException('oversize');
        }
        $data = $this->raw($item);
        if (!$data[0] || !$this->fresh($item)) {
            return null;
        }
        // Base64 keeps invalid UTF-8 and PHP-serialized meta byte exact without deserializing it.
        foreach ($data[0] as &$value) {
            $value = $value === null ? null : base64_encode($value);
        }
        unset($value);
        foreach ($data[1] as &$row) {
            $row = self::transformMeta($row, true);
        }
        return [$item, $data];
    }

    private static function decode(array $data): array
    {
        foreach ($data[0] as &$value) {
            $value = $value === null ? null : base64_decode($value, true);
        }
        unset($value);
        foreach ($data[1] as &$row) {
            $row = self::transformMeta($row, false);
        }
        return $data;
    }

    private static function transformMeta(array $row, bool $encode): array
    {
        foreach ($row as $key => $value) {
            if ($value !== null && $key === 'meta_value') {
                $row[$key] = $encode ? base64_encode($value) : base64_decode($value, true);
            }
        }
        return $row;
    }

    private function execute(string $sql): int
    {
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery -- transaction control only
        $result = $this->db->query($sql);
        if ($result === false) {
            throw new \RuntimeException('database');
        }
        return (int) $result;
    }

    private function verifyEngine(): void
    {
        if ($this->checked) {
            return;
        }
        $db = $this->db;
        $tables = [$db->posts, $db->postmeta, $db->comments, $db->commentmeta, $db->options, $db->term_relationships];
        $engines = $this->inventory->rows("SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()
            AND TABLE_NAME IN (%s,%s,%s,%s,%s,%s) AND ENGINE='InnoDB'", $tables);
        if (count($engines) !== count($tables) || get_class($db) !== 'wpdb') {
            throw new \RuntimeException('engine');
        }
        $this->checked = true;
    }

    /** One packet is entirely transients. Lock and verify both rows of every pair. */
    public function removePairs(array $batch, CleanupCommit $receipt): array
    {
        $db = $this->db;
        $ids = [];
        foreach ($batch as [$item]) {
            $this->authorize($item);
            if ($item['group'] !== 'transients') {
                throw new \RuntimeException('archive');
            }
            $ids[] = $item['id'];
        }
        if (wp_using_ext_object_cache()) {
            return array_fill_keys(array_keys($batch), 'cache');
        }
        $this->verifyEngine();
        $this->execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        $this->execute('START TRANSACTION');
        try {
            $pairs = $remove = $names = $offsets = $results = [];
            $locked = array_column($this->inventory->transients($pairs, $ids, time()), 'hash', 'id');
            foreach ($batch as $offset => [$item]) {
                $id = $item['id'];
                if (!isset($locked[$id]) || !hash_equals($item['hash'], $locked[$id])) {
                    $results[$offset] = 'changed';
                    continue;
                }
                [$valueId,$timeoutName,$valueName] = $pairs[$id];
                array_push($remove, $id, $valueId);
                array_push($names, $timeoutName, $valueName);
                $offsets[] = $offset;
                $results[$offset] = 'completed';
            }
            if ($remove) {
                $slots = implode(',', array_fill(0, count($remove), '%d'));
                // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- Only integer placeholders for locked option IDs.
                $deleted = $this->execute($db->prepare("DELETE FROM $db->options WHERE option_id IN ($slots)", $remove));
                if ($deleted !== count($remove)) {
                    throw new \RuntimeException('database');
                }
                $receipt->mark($offsets);
            }
            $this->execute('COMMIT');
        } catch (\Throwable $error) {
            $this->execute('ROLLBACK');
            throw $error;
        }
        foreach ($names as $name) {
            wp_cache_delete($name, 'options');
        }
        if ($names) {
            wp_cache_delete('alloptions', 'options');
        }
        return $results;
    }

    public function apply(array $record, bool $restore, CleanupCommit $receipt, int $offset): string
    {
        [$item, $data] = $record;
        $this->authorize($item);
        $this->verifyEngine();
        if ($data !== null) {
            $data = self::decode($data);
        }
        // SET TRANSACTION fails inside an existing transaction, before START could implicitly commit it.
        $this->execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
        $this->execute('START TRANSACTION');
        try {
            $result = $this->change($item, $data, $restore);
            if ($result === 'completed') {
                $receipt->mark([$offset]);
            }
            $this->execute($result === 'completed' ? 'COMMIT' : 'ROLLBACK');
            return $result;
        } catch (\Throwable $e) {
            $this->execute('ROLLBACK');
            throw $e;
        } finally {
            if (self::revision($item)) {
                clean_post_cache($item['id']);
                wp_cache_delete($item['id'], 'posts');
                wp_cache_delete($item['id'], 'post_meta');
            } elseif ($item['parent']) {
                clean_comment_cache($item['id']);
                wp_cache_delete($item['id'], 'comment_meta');
            }
        }
    }

    /** A prior commit is authoritative. Never replay it against an ID reused since then. */
    public function reconcile(array $record, bool $restore): string
    {
        [$item, $data] = $record;
        if ($data === null) {
            $db = $this->db;
            return $this->inventory->rows("SELECT option_id FROM $db->options WHERE option_id=%d", [$item['id']])
                ? 'conflict' : 'completed';
        }
        if (!$restore) {
            return $this->raw($item) === [[], []] ? 'completed' : 'conflict';
        }
        return $this->raw($item) === self::decode($data) ? 'completed' : 'conflict';
    }

    private function change(array $item, array $data, bool $restore): string
    {
        $db = $this->db;
        $rev = self::revision($item);
        $id = $item['id'];
        $parent = $this->inventory->rows("SELECT ID FROM $db->posts WHERE ID=%d AND SHA2(guid,256)=%s AND post_type IN ('post','page')
            AND post_status NOT IN ('trash','auto-draft') FOR UPDATE", [$item['parent'], $item['identity']]);
        if (!$parent) {
            return 'parent';
        }
        $actual = $this->raw($item, true);
        if ($restore) {
            if ($actual !== [[], []]) {
                return $actual === $data ? 'already' : 'conflict';
            }
            if (!$rev && $data[0]['comment_parent'] &&
                !$this->inventory->rows("SELECT comment_ID FROM $db->comments WHERE comment_ID=%d AND comment_post_ID=%d FOR UPDATE",
                    [$data[0]['comment_parent'], $item['parent']])) {
                return 'parent';
            }
            $meta = $rev ? $db->postmeta : $db->commentmeta;
            foreach ($data[1] as $row) {
                if ($this->inventory->rows("SELECT meta_id FROM $meta WHERE meta_id=%d FOR UPDATE", [$row['meta_id']])) {
                    return 'conflict';
                }
            }
            // Exact identifiers, timestamps, nulls and serialized values must survive restoration.
            if (!$db->insert($rev ? $db->posts : $db->comments, $data[0])) {
                throw new \RuntimeException('database');
            }
            foreach ($data[1] as $row) {
                if (!$db->insert($meta, $row)) {
                    throw new \RuntimeException('database');
                }
            }
            $expected = $data;
        } else {
            if ($actual !== $data || !$this->fresh($item)) {
                return 'changed';
            }
            if ($rev) {
                if ($this->inventory->rows("SELECT ID FROM $db->posts WHERE post_parent=%d FOR UPDATE", [$id]) ||
                    $this->inventory->rows("SELECT comment_ID FROM $db->comments WHERE comment_post_ID=%d FOR UPDATE", [$id]) ||
                    $this->inventory->rows("SELECT object_id FROM $db->term_relationships WHERE object_id=%d FOR UPDATE", [$id])) {
                    return 'relationships';
                }
                wp_cache_delete($id, 'posts');
                if (wp_is_post_autosave($id) || !wp_delete_post_revision($id)) {
                    throw new \RuntimeException('delete');
                }
            } else {
                if ($this->inventory->rows("SELECT comment_ID FROM $db->comments WHERE comment_parent=%d FOR UPDATE", [$id])) {
                    return 'relationships';
                }
                wp_cache_delete($id, 'comment');
                if (!wp_delete_comment($id, true)) {
                    throw new \RuntimeException('delete');
                }
            }
            $expected = [[], []];
        }
        if ($this->raw($item, true) !== $expected) {
            throw new \RuntimeException('verification');
        }
        return 'completed';
    }
}
