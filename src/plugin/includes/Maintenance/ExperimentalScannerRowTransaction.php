<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Security\RateLimitOptionStore;

/** Dedicated, non-reconnecting transaction for one scanner row. */
final class ExperimentalScannerRowTransaction
{
    private $journal;
    private $fence;
    private $prefix;
    private $key;

    public function __construct(ExperimentalScannerRowJournal $journal, TargetedMutationFence $fence, string $prefix, string $key)
    {
        if (preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,40}$/D', $prefix) !== 1 || $key === '') {
            throw new \InvalidArgumentException('The scanner transaction scope is invalid.');
        }
        $this->journal = $journal;
        $this->fence = $fence;
        $this->prefix = $prefix;
        $this->key = $key;
    }

    public function versionName(string $table, array $identity, string $column): string
    {
        if (!in_array($table, [$this->prefix . 'shieldx_files', $this->prefix . 'shieldx_threats'], true)
            || count($identity) !== 1 || !is_string($identity['id'] ?? null) || preg_match('/^[1-9][0-9]*$/D', $identity['id']) !== 1
            || preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/D', $column) !== 1) {
            throw new \InvalidArgumentException('The scanner revision identity is invalid.');
        }
        return '_shieldx_scanner_rev_' . hash_hmac('sha256', serialize([$table, $identity, $column]), $this->key);
    }

    /** Capture an inverse receipt before changing any scanner field during restore. */
    public function prepareInverse(string $originalId, string $originalToken, array $current, array $currentVersions, string $newJobId): string
    {
        if (!$this->journal->hasCommittedWriter($originalId, $originalToken)) {
            throw new \RuntimeException('The original scanner transaction is not committed.');
        }
        $record = $this->journal->read($originalId);
        $captureFence = $this->fence->current();
        if ($record['capture_fence'] !== $captureFence) {
            throw new \RuntimeException('A broader mutation invalidated the scanner receipt.');
        }
        $updates = $this->journal->previewRestoreColumns($originalId, $current, $currentVersions);
        return $this->journal->prepare($record['table'], $record['key'], $current, $updates, $currentVersions, $newJobId, $captureFence);
    }

    /** Capture the inverse of a committed row creation or deletion before restoring it. */
    public function prepareExistenceInverse(string $originalId, string $originalToken, ?array $current, array $currentVersions, string $newJobId): string
    {
        if (!$this->journal->hasCommittedWriter($originalId, $originalToken)) {
            throw new \RuntimeException('The original scanner transaction is not committed.');
        }
        $record = $this->journal->read($originalId);
        $captureFence = $this->fence->current();
        if ($record['capture_fence'] !== $captureFence) {
            throw new \RuntimeException('A broader mutation invalidated the scanner receipt.');
        }
        $inverse = $this->journal->previewExistenceRestore($originalId, $current, $currentVersions);
        $after = $inverse['operation'] === 'insert' ? $inverse['row'] : null;
        return $this->journal->prepareExistenceChange($record['table'], $record['key'], $current, $after, $currentVersions, $newJobId, $captureFence);
    }

    /** All child receipts must be durable before the first writer is bound. */
    public function prepareParent(string $jobId, string $ownerToken, array $fence, array $children, ?callable $quarantine = null): void
    {
        $this->journal->prepareParent($jobId, $ownerToken, $fence, $children, $this->fence, $quarantine);
    }

    /** The durable owner and writer binding must already exist before this call. */
    public function commit(string $id, string $ownerToken, TargetedWriteConnection $db, ?callable $quarantine = null): array
    {
        try {
            $record = $this->journal->read($id);
            $binding = $this->journal->readWriter($id, $ownerToken);
            $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
            return $guard(function () use ($id, $ownerToken, $db, $record, $binding): array {
                if ($this->journal->hasParent($binding['job_id'])) { throw new \RuntimeException('A parent-owned scanner child cannot commit independently.'); }
                $this->fence->beginGuardedWrite($binding['fence'], $binding['job_id'], $ownerToken);
                $result = $this->fence->withGuardedOwner($binding['fence'], $binding['job_id'], $ownerToken,
                    function () use ($id, $ownerToken, $db, $record, $binding): array {
                        if ($this->journal->hasParent($binding['job_id'])) { throw new \RuntimeException('A parent-owned scanner child cannot commit independently.'); }
                        return $this->commitBoundWriter($id, $ownerToken, $db, $record, $binding);
                    });
                $this->fence->finishLongMutation($binding['job_id'], $ownerToken, function () use ($id, $ownerToken): bool {
                    return $this->journal->hasCommittedWriter($id, $ownerToken);
                });
                return $result;
            });
        } finally { $db->close(); }
    }

    /** Commit one bound child while retaining an already-active parent lease. */
    public function commitUnderOwnedLease(string $id, string $ownerToken, TargetedWriteConnection $db, ?callable $quarantine = null): array
    {
        try {
            $record = $this->journal->read($id);
            $binding = $this->journal->readWriter($id, $ownerToken);
            $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
            return $guard(function () use ($id, $ownerToken, $db, $record, $binding): array {
                return $this->fence->withGuardedOwner($binding['fence'], $binding['job_id'], $ownerToken,
                    function () use ($id, $ownerToken, $db, $record, $binding): array {
                        $this->journal->assertParentChild($binding['job_id'], $ownerToken, $id, $binding['fence']);
                        return $this->commitBoundWriter($id, $ownerToken, $db, $record, $binding);
                    });
            });
        } finally { $db->close(); }
    }

    private function commitBoundWriter(string $id, string $ownerToken, TargetedWriteConnection $db, array $record, array $binding): array
    {
        try {
            GuardedCacheInvalidationSql::requireSafeQueryHooks();
            $db->claimPristine();
            $primary = RateLimitOptionStore::sessionIdentity();
            $dedicated = RateLimitOptionStore::dedicatedSessionIdentity($db);
            if ($dedicated !== $binding['session'] || !GuardedWriteJob::primaryMatches([
                'host' => $primary['host'], 'server_uuid' => $primary['server_uuid'], 'port' => $primary['port'],
                'account' => $primary['account'], 'database' => $primary['database'],
            ], $dedicated) || $primary['id'] === $dedicated['id']) {
                throw new \RuntimeException('The scanner writer session changed.');
            }
            $this->writeTransaction($db, $record, $binding);
        } finally { $db->close(); }
        $this->journal->sealCommittedWriter($id, $ownerToken);
        return ['status' => 'committed', 'receipt_id' => $id];
    }

    /** Reconcile only a proven commit; a missing marker remains uncertain. */
    public function reconcileCommitted(string $id, string $ownerToken, ?callable $quarantine = null): array
    {
        $binding = $this->journal->readWriter($id, $ownerToken);
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($id, $ownerToken, $binding): array {
            if ($this->journal->hasParent($binding['job_id'])) { throw new \RuntimeException('A parent-owned scanner child cannot reconcile independently.'); }
            $this->fence->beginGuardedWrite($binding['fence'], $binding['job_id'], $ownerToken);
            $this->fence->withGuardedOwner($binding['fence'], $binding['job_id'], $ownerToken, function () use ($id, $ownerToken, $binding): void {
                if ($this->journal->hasParent($binding['job_id'])) { throw new \RuntimeException('A parent-owned scanner child cannot reconcile independently.'); }
                $this->journal->sealCommittedWriter($id, $ownerToken);
            });
            $this->fence->finishLongMutation($binding['job_id'], $ownerToken, function () use ($id, $ownerToken): bool {
                return $this->journal->hasCommittedWriter($id, $ownerToken);
            });
            return ['status' => 'committed', 'receipt_id' => $id];
        });
    }

    /** Reconcile a committed child without releasing its parent's durable lease. */
    public function reconcileUnderOwnedLease(string $id, string $ownerToken, ?callable $quarantine = null): array
    {
        $binding = $this->journal->readWriter($id, $ownerToken);
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($id, $ownerToken, $binding): array {
            $this->fence->withGuardedOwner($binding['fence'], $binding['job_id'], $ownerToken, function () use ($id, $ownerToken, $binding): void {
                $this->journal->assertParentChild($binding['job_id'], $ownerToken, $id, $binding['fence']);
                $this->journal->sealCommittedWriter($id, $ownerToken);
            });
            return ['status' => 'committed', 'receipt_id' => $id];
        });
    }

    /** Release only after all authenticated child commit seals are present. */
    public function finishParent(string $jobId, string $ownerToken, ?callable $quarantine = null): array
    {
        $guard = $quarantine ?: [TargetedMutationFence::class, 'withRecoveryQuarantine'];
        return $guard(function () use ($jobId, $ownerToken): array {
            return $this->fence->finishLongMutation($jobId, $ownerToken, function () use ($jobId, $ownerToken): bool {
                return $this->journal->parentCommitted($jobId, $ownerToken);
            });
        });
    }

    private function writeTransaction(TargetedWriteConnection $db, array $record, array $binding): void
    {
        global $wpdb;
        $table = (string) ($record['table'] ?? '');
        $identity = $record['key'] ?? null;
        $changes = $record['changes'] ?? null;
        $versions = $record['before_versions'] ?? null;
        $existence = $record['existence'] ?? null;
        $isExistence = is_array($existence) && array_key_exists('before', $existence) && array_key_exists('after', $existence)
            && (($existence['before'] === null) !== ($existence['after'] === null));
        if (!is_object($wpdb) || !is_string($wpdb->options ?? null) || !is_array($identity) || !is_array($changes)
            || !is_array($versions) || count($changes) > 64 || ($isExistence ? $changes !== [] : $changes === [])
            || (isset($record['existence']) && !$isExistence)) {
            throw new \RuntimeException('The scanner transaction scope is unsupported.');
        }
        $options = (string) $wpdb->options;
        foreach ([$table, $options] as $name) {
            if (preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/D', $name) !== 1) { throw new \RuntimeException('The scanner table is invalid.'); }
            $status = $db->get_row($db->prepare('SHOW TABLE STATUS WHERE Name = %s', $name), ARRAY_A);
            if (!is_array($status) || strtolower((string) ($status['Engine'] ?? '')) !== 'innodb') {
                throw new \RuntimeException('Scanner transaction tables must be transactional.');
            }
        }
        if ($isExistence) {
            $idColumn = $db->get_row("SHOW COLUMNS FROM `{$table}` LIKE 'id'", ARRAY_A);
            if (!is_array($idColumn) || stripos((string) ($idColumn['Extra'] ?? ''), 'auto_increment') !== false) {
                throw new \RuntimeException('Scanner row creation and deletion require verified sequence handling.');
            }
        }
        $names = [];
        foreach ($versions as $column => $_) { $names[$column] = $this->versionName($table, $identity, (string) $column); }
        ksort($names);
        if ($db->query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ') === false || $db->query('START TRANSACTION') === false) {
            throw new \RuntimeException('The scanner transaction could not start.');
        }
        try {
            $row = $db->get_row($db->prepare("SELECT * FROM `{$table}` WHERE id = %s FOR UPDATE", $identity['id']), ARRAY_A);
            if ($isExistence) {
                if (is_array($row)) { ksort($row); } else { $row = null; }
                if ($row !== $existence['before']) { throw new \RuntimeException('The scanner row changed before the write.'); }
            } elseif (!is_array($row) || (string) ($row['id'] ?? '') !== $identity['id']) {
                throw new \RuntimeException('The scanner row changed.');
            }
            foreach ($names as $column => $name) {
                if (!$isExistence && (!array_key_exists($column, $row) || $row[$column] !== $changes[$column]['before'])) {
                    throw new \RuntimeException('A scanner field changed before the write.');
                }
                if ($db->query($db->prepare("INSERT IGNORE INTO `{$options}` (option_name, option_value, autoload) VALUES (%s, '0', 'no')", $name)) === false) {
                    throw new \RuntimeException('The scanner revision could not be initialized.');
                }
                $current = $db->get_var($db->prepare("SELECT option_value FROM `{$options}` WHERE option_name = %s FOR UPDATE", $name));
                if (!is_string($current) || $current !== (string) $versions[$column]) { throw new \RuntimeException('The scanner field revision changed.'); }
            }
            if ($isExistence && $existence['after'] === null) {
                if ($db->query($db->prepare("DELETE FROM `{$table}` WHERE id = %s", $identity['id'])) !== 1) {
                    throw new \RuntimeException('The scanner row could not be deleted.');
                }
            } elseif ($isExistence) {
                $columns = [];
                $placeholders = [];
                $values = [];
                foreach ($existence['after'] as $column => $value) {
                    $columns[] = '`' . $column . '`';
                    $placeholders[] = $value === null ? 'NULL' : '%s';
                    if ($value !== null) { $values[] = $value; }
                }
                if ($db->query($db->prepare("INSERT INTO `{$table}` (" . implode(', ', $columns) . ') VALUES (' . implode(', ', $placeholders) . ')', $values)) !== 1) {
                    throw new \RuntimeException('The scanner row could not be inserted.');
                }
                $inserted = $db->get_row($db->prepare("SELECT * FROM `{$table}` WHERE id = %s FOR UPDATE", $identity['id']), ARRAY_A);
                if (is_array($inserted)) { ksort($inserted); }
                if ($inserted !== $existence['after']) { throw new \RuntimeException('The inserted scanner row differs from its receipt.'); }
            } else {
                $sets = [];
                $values = [];
                foreach ($changes as $column => $change) {
                    $sets[] = '`' . $column . '` = ' . ($change['after'] === null ? 'NULL' : '%s');
                    if ($change['after'] !== null) { $values[] = $change['after']; }
                }
                $values[] = $identity['id'];
                if ($db->query($db->prepare("UPDATE `{$table}` SET " . implode(', ', $sets) . ' WHERE id = %s', $values)) !== 1) {
                    throw new \RuntimeException('The scanner row could not be updated.');
                }
                $updated = $db->get_row($db->prepare("SELECT * FROM `{$table}` WHERE id = %s FOR UPDATE", $identity['id']), ARRAY_A);
                foreach ($changes as $column => $change) {
                    if (!is_array($updated) || !array_key_exists($column, $updated) || $updated[$column] !== $change['after']) {
                        throw new \RuntimeException('The updated scanner row differs from its receipt.');
                    }
                }
            }
            foreach ($names as $column => $name) {
                if ($db->query($db->prepare("UPDATE `{$options}` SET option_value = %s WHERE option_name = %s AND option_value = %s",
                    (string) ($versions[$column] + 1), $name, (string) $versions[$column])) !== 1) {
                    throw new \RuntimeException('The scanner revision could not be advanced.');
                }
            }
            $marker = $binding['marker'];
            if ($db->query($db->prepare("INSERT INTO `{$options}` (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
                $marker['name'], $marker['value'])) !== 1 || $db->query('COMMIT') === false) {
                throw new \RuntimeException('The scanner transaction outcome is uncertain.');
            }
        } catch (\Throwable $error) {
            $db->query('ROLLBACK');
            throw $error;
        }
    }
}
