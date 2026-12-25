<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/**
 * Remembers the result of the last complete backup check, only to show a status on a page.
 * The check reads every saved file, which takes many seconds for a large site. A restore never uses this memory.
 */
final class RecoveryStatusMemory
{
    public const OPTION = 'shieldx_recovery_status_memory';
    private const READY_SECONDS = 12 * 3600;
    /** A failed check can have a temporary reason. */
    private const FAILED_SECONDS = 600;
    private const MAX_RECORDS = 40;

    /**
     * @param string $state Describes what was checked. Another state needs a new check.
     * @param callable():bool $check
     */
    public static function remember(string $key, string $state, callable $check): bool
    {
        $record = self::records()[hash('sha256', $key)] ?? null;
        $age = time() - (int) ($record['time'] ?? 0);
        if (is_array($record) && $state !== '' && ($record['state'] ?? '') === hash('sha256', $state)
            && $age >= 0 && $age < (!empty($record['ready']) ? self::READY_SECONDS : self::FAILED_SECONDS)) {
            return !empty($record['ready']);
        }
        $ready = $check();
        self::store($key, $state, $ready);

        return $ready;
    }

    /** Save the result of a complete check that ran for another reason, for example the hourly Pulse check. */
    public static function store(string $key, string $state, bool $ready): void
    {
        if ($state === '' || !function_exists('update_option')) {
            return;
        }
        $records = self::records();
        $id = hash('sha256', $key);
        unset($records[$id]);
        $records[$id] = ['state' => hash('sha256', $state), 'ready' => $ready, 'time' => time()];
        update_option(self::OPTION, array_slice($records, -self::MAX_RECORDS, null, true), false);
    }

    /** @return array<string,mixed> */
    private static function records(): array
    {
        $records = function_exists('get_option') ? get_option(self::OPTION, []) : [];

        return is_array($records) ? $records : [];
    }
}
