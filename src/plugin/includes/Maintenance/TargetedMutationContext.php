<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** In-request ownership for a single durable, exact-intent guarded write. */
final class TargetedMutationContext
{
    private static $active;

    /**
     * The journal, job and intended bytes must be authenticated before entering.
     * This never releases the durable lease; only independent terminal proof may.
     * @param array<string,mixed> $job @param array<string,mixed> $receipt @param array<string,mixed> $expected
     * @return mixed
     */
    public static function withOwner(TargetedMutationFence $fence, array $job, array $receipt, string $table,
        array $expected, string $desiredRaw, string $key, callable $write, callable $operation)
    {
        GuardedWriteJob::assertRateBinding($job, $receipt, $table, $expected, $desiredRaw, $key);
        return self::enter($fence, $job, $expected, $desiredRaw, $write, $operation);
    }

    /** @param array<string,mixed> $job @param array<string,mixed> $expected @return mixed */
    public static function withUnbackedOwner(TargetedMutationFence $fence, array $job, string $table,
        array $expected, string $desiredRaw, string $key, callable $write, callable $operation)
    {
        GuardedWriteJob::assertUnbackedBinding($job, $table, $expected, $desiredRaw, $key);
        return self::enter($fence, $job, $expected, $desiredRaw, $write, $operation);
    }

    /** @param array<string,mixed> $job @param array<string,mixed> $expected @return mixed */
    private static function enter(TargetedMutationFence $fence, array $job, array $expected, string $desiredRaw, callable $write, callable $operation)
    {
        if (!is_string($job['token'] ?? null) || !is_array($job['fence'] ?? null)) {
            throw new \RuntimeException('The guarded mutation owner is unavailable.');
        }
        if (self::$active !== null) {
            if (self::$active['id'] !== $job['id'] || !hash_equals(self::$active['token'], $job['token'])
                || self::$active['expected'] !== $expected || self::$active['desired'] !== $desiredRaw) {
                throw new \RuntimeException('Another guarded mutation owns this request.');
            }
            return $operation();
        }
        $fence->beginGuardedWrite($job['fence'], $job['id'], $job['token']);
        self::$active = ['id' => $job['id'], 'token' => $job['token'], 'expected' => $expected,
            'desired' => $desiredRaw, 'write' => $write, 'used' => false];
        try {
            return $operation();
        } finally {
            self::$active = null;
        }
    }

    /** @param array<string,mixed> $expected @param array<string,mixed> $desired */
    public static function writeRate(array $expected, array $desired): bool
    {
        if (self::$active === null || self::$active['used'] || ($desired['exists'] ?? null) !== true
            || !is_array($desired['value'] ?? null) || self::$active['expected'] !== $expected
            || serialize($desired['value']) !== self::$active['desired']) {
            throw new \RuntimeException('This rate-settings write has no matching guarded owner.');
        }
        // Mark used before calling the writer: an uncertain outcome is never retried.
        self::$active['used'] = true;
        return (self::$active['write'])() === true;
    }
}
