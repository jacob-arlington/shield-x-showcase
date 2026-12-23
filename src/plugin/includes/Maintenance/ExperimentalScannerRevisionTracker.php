<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Security\RateLimitOptionStore;

/** Sparse per-field revisions for cooperative scanner writers; not a rollout gate. */
final class ExperimentalScannerRevisionTracker
{
    private $revisions;
    private $fence;

    public function __construct(ExperimentalScannerRowTransaction $revisions, TargetedMutationFence $fence)
    {
        $this->revisions = $revisions;
        $this->fence = $fence;
    }

    /** Register only selected fields while holding the row lock and the captured recovery fence. */
    public function registerAndRead(TargetedWriteConnection $db, string $table, string $id, array $columns, array $captureFence, ?callable $quarantine = null): array
    {
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        try {
            return $guard(function () use ($db, $table, $id, $columns, $captureFence): array {
                return $this->fence->withGuard($captureFence, function () use ($db, $table, $id, $columns): array {
                    $names = $this->names($table, $id, $columns);
                    $options = $this->tables($db, $table);
                    $this->begin($db);
                    try {
                        $row = $this->lockedRow($db, $table, $id);
                        $selected = [];
                        foreach ($names as $column => $name) {
                            if ($column === '__exists') { continue; }
                            if (!array_key_exists($column, $row)) { throw new \RuntimeException('A tracked scanner field is unavailable.'); }
                            $selected[$column] = $row[$column];
                        }
                        if ($selected !== []) { TargetedRowDiff::capture($row, $selected); }
                        $versions = [];
                        foreach ($names as $column => $name) {
                            if ($db->query($db->prepare("INSERT IGNORE INTO `{$options}` (option_name, option_value, autoload) VALUES (%s, '0', 'no')", $name)) === false) {
                                throw new \RuntimeException('The scanner revision could not be registered.');
                            }
                            $versions[$column] = $this->lockedVersion($db, $options, $name, true);
                        }
                        $this->commit($db);
                        return ['row' => $row, 'versions' => $versions];
                    } catch (\Throwable $error) { $db->query('ROLLBACK'); throw $error; }
                });
            });
        } finally { $db->close(); }
    }

    /** Apply one exact row update and advance only already-registered changed fields. */
    public function updateExisting(TargetedWriteConnection $db, string $table, string $id, array $expected, array $intended): array
    {
        try {
            if ($expected === [] || array_diff_key($expected, $intended) !== [] || array_diff_key($intended, $expected) !== []
                || array_key_exists('id', $intended) || array_key_exists('__exists', $intended)) {
                throw new \InvalidArgumentException('The observed scanner update scope is invalid.');
            }
            $names = $this->names($table, $id, array_keys($intended));
            $options = $this->tables($db, $table);
            $this->begin($db);
            try {
                $row = $this->lockedRow($db, $table, $id);
                foreach ($expected as $column => $value) {
                    if (!array_key_exists($column, $row) || $row[$column] !== $value) {
                        throw new \RuntimeException('A scanner field changed before the update.');
                    }
                }
                $changes = TargetedRowDiff::capture($row, $intended);
                if ($changes === []) {
                    $this->commit($db);
                    return ['status' => 'unchanged'];
                }
                $versions = [];
                foreach ($names as $column => $name) {
                    if (isset($changes[$column])) { $versions[$column] = $this->lockedVersion($db, $options, $name, false); }
                }
                $sets = [];
                $values = [];
                foreach ($changes as $column => $change) {
                    $sets[] = '`' . $column . '` = ' . ($change['after'] === null ? 'NULL' : '%s');
                    if ($change['after'] !== null) { $values[] = $change['after']; }
                }
                $values[] = $id;
                if ($db->query($db->prepare("UPDATE `{$table}` SET " . implode(', ', $sets) . ' WHERE id = %s', $values)) !== 1) {
                    throw new \RuntimeException('The observed scanner update could not be written.');
                }
                $updated = $this->lockedRow($db, $table, $id);
                foreach ($changes as $column => $change) {
                    if (!array_key_exists($column, $updated) || $updated[$column] !== $change['after']) {
                        throw new \RuntimeException('The observed scanner update changed unexpectedly.');
                    }
                    $version = $versions[$column];
                    if ($version !== null && $db->query($db->prepare("UPDATE `{$options}` SET option_value = %s WHERE option_name = %s AND option_value = %s",
                        (string) ($version + 1), $names[$column], (string) $version)) !== 1) {
                        throw new \RuntimeException('The observed scanner revision could not advance.');
                    }
                }
                $this->commit($db);
                return ['status' => 'updated', 'fields' => array_keys($changes)];
            } catch (\Throwable $error) { $db->query('ROLLBACK'); throw $error; }
        } finally { $db->close(); }
    }

    private function names(string $table, string $id, array $columns): array
    {
        if ($columns === [] || count($columns) > 64 || array_values($columns) !== $columns) {
            throw new \InvalidArgumentException('The tracked scanner fields are invalid.');
        }
        $names = [];
        foreach ($columns as $column) {
            if (!is_string($column) || $column === 'id' || isset($names[$column])) {
                throw new \InvalidArgumentException('The tracked scanner fields are invalid.');
            }
            $names[$column] = $this->revisions->versionName($table, ['id' => $id], $column);
        }
        ksort($names);
        return $names;
    }

    private function tables(TargetedWriteConnection $db, string $table): string
    {
        global $wpdb;
        if (!is_object($wpdb) || !is_string($wpdb->options ?? null)) { throw new \RuntimeException('Scanner revision storage is unavailable.'); }
        $options = $wpdb->options;
        foreach ([$table, $options] as $name) {
            if (preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/D', $name) !== 1) { throw new \RuntimeException('The scanner table is invalid.'); }
        }
        GuardedCacheInvalidationSql::requireSafeQueryHooks();
        $db->claimPristine();
        $primary = RateLimitOptionStore::sessionIdentity();
        $dedicated = RateLimitOptionStore::dedicatedSessionIdentity($db);
        if (!GuardedWriteJob::primaryMatches(['host' => $primary['host'], 'server_uuid' => $primary['server_uuid'], 'port' => $primary['port'],
            'account' => $primary['account'], 'database' => $primary['database']], $dedicated)
            || $primary['id'] === $dedicated['id']) {
            throw new \RuntimeException('The scanner revision writer does not match the WordPress database.');
        }
        foreach ([$table, $options] as $name) {
            $status = $db->get_row($db->prepare('SHOW TABLE STATUS WHERE Name = %s', $name), ARRAY_A);
            if (!is_array($status) || strtolower((string) ($status['Engine'] ?? '')) !== 'innodb') {
                throw new \RuntimeException('Scanner revision tables must be transactional.');
            }
        }
        return $options;
    }

    private function begin(TargetedWriteConnection $db): void
    {
        if ($db->query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ') === false || $db->query('START TRANSACTION') === false) {
            throw new \RuntimeException('The scanner revision transaction could not start.');
        }
    }

    private function commit(TargetedWriteConnection $db): void
    {
        if ($db->query('COMMIT') === false) { throw new \RuntimeException('The scanner revision transaction outcome is uncertain.'); }
    }

    private function lockedRow(TargetedWriteConnection $db, string $table, string $id): array
    {
        $row = $db->get_row($db->prepare("SELECT * FROM `{$table}` WHERE id = %s FOR UPDATE", $id), ARRAY_A);
        if (!is_array($row) || (string) ($row['id'] ?? '') !== $id) { throw new \RuntimeException('The scanner row is unavailable.'); }
        return $row;
    }

    private function lockedVersion(TargetedWriteConnection $db, string $options, string $name, bool $required): ?int
    {
        $raw = $db->get_var($db->prepare("SELECT option_value FROM `{$options}` WHERE option_name = %s FOR UPDATE", $name));
        if ($raw === null && !$required && !$db->hasFailedQuery()) { return null; }
        if (!is_string($raw) || preg_match('/^(0|[1-9][0-9]*)$/D', $raw) !== 1
            || (string) (int) $raw !== $raw || (int) $raw >= PHP_INT_MAX) {
            throw new \RuntimeException('The scanner revision is invalid or unavailable.');
        }
        return (int) $raw;
    }
}
