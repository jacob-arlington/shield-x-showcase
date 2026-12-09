<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/**
 * Pure, bounded column projection for a single existing database row.
 *
 * This does not read, write, lock, encrypt, or authorize a database operation.
 * Equality alone does not prove provenance or detect an intervening ABA write.
 * A caller must supply its own transactional provenance and lock through commit.
 */
final class TargetedRowDiff
{
    private const MAX_COLUMNS = 64;
    private const MAX_VALUE_BYTES = 1048576;

    /**
     * @param array<string,string|null> $current
     * @param array<string,string|null> $intended Explicit column updates.
     * @return array<string,array{before:string|null,after:string|null}>
     */
    public static function capture(array $current, array $intended): array
    {
        self::validateColumns($intended);
        $changes = [];
        foreach ($intended as $column => $after) {
            if (!array_key_exists($column, $current)) {
                throw new \RuntimeException('A selected database column is unavailable.');
            }
            self::validateValue($current[$column]);
            if ($current[$column] !== $after) {
                $changes[$column] = ['before' => $current[$column], 'after' => $after];
            }
        }
        return $changes;
    }

    /**
     * Calculate only the explicit columns to restore. Call with the row locked.
     * @param array<string,string|null> $current
     * @param array<string,array{before:string|null,after:string|null}> $changes
     * @return array<string,string|null>
     */
    public static function restoreColumns(array $current, array $changes): array
    {
        if ($changes === [] || count($changes) > self::MAX_COLUMNS) {
            throw new \RuntimeException('The database backup scope is empty or too large.');
        }
        $updates = [];
        foreach ($changes as $column => $change) {
            self::validateName($column);
            if (!is_array($change) || count($change) !== 2 || !array_key_exists('before', $change)
                || !array_key_exists('after', $change) || !array_key_exists($column, $current)) {
                throw new \RuntimeException('The database backup scope is invalid.');
            }
            self::validateValue($change['before']);
            self::validateValue($change['after']);
            self::validateValue($current[$column]);
            if ($change['before'] === $change['after'] || $current[$column] !== $change['after']) {
                throw new \RuntimeException('A selected database column changed since this backup.');
            }
            $updates[$column] = $change['before'];
        }
        return $updates;
    }

    /** @param array<string,mixed> $columns */
    private static function validateColumns(array $columns): void
    {
        if ($columns === [] || count($columns) > self::MAX_COLUMNS) {
            throw new \InvalidArgumentException('An explicit, bounded database column scope is required.');
        }
        foreach ($columns as $column => $value) {
            self::validateName($column);
            self::validateValue($value);
        }
    }

    /** @param mixed $name */
    private static function validateName($name): void
    {
        if (!is_string($name) || preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/D', $name) !== 1) {
            throw new \InvalidArgumentException('The database column name is unsupported.');
        }
    }

    /** @param mixed $value */
    private static function validateValue($value): void
    {
        if ($value !== null && (!is_string($value) || strlen($value) > self::MAX_VALUE_BYTES)) {
            throw new \InvalidArgumentException('The database column value is unsupported or too large.');
        }
    }
}
