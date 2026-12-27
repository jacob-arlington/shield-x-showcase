<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Database\SetupLock;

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
    /** An expired result can still be shown while a new check runs, but not forever. */
    private const SHOW_SECONDS = 7 * 86400;
    /** After so many checks that the server stopped, a point counts as not ready until a check finishes. */
    private const MAX_ATTEMPTS = 3;

    /** @var array<string,array{0:string,1:callable():bool}> */
    private static $queue = [];
    /** @var bool */
    private static $registered = false;

    /**
     * @param string $state Describes what was checked. Another state needs a new check.
     * @param callable():bool $check
     */
    public static function remember(string $key, string $state, callable $check): bool
    {
        $known = self::known($key, $state);
        if ($known !== null) {
            return $known;
        }
        $ready = $check();
        self::store($key, $state, $ready);

        return $ready;
    }

    /**
     * Status for a page that must not wait. It returns the last known result, or null while there is none.
     * The check runs once, after the response was sent. A server that cannot do that lets one request wait.
     *
     * @param callable():bool $check
     */
    public static function status(string $key, string $state, callable $check): ?bool
    {
        if ($state === '') {
            return false;
        }
        $known = self::known($key, $state, self::SHOW_SECONDS);
        if ($known === null && self::interrupted($key, $state) >= self::MAX_ATTEMPTS) {
            // This server always stops the check. Do not say for days that it still runs.
            $known = false;
        }
        if (self::known($key, $state) !== null || self::startedRecently($key, $state)) {
            return $known;
        }
        if (!self::canFinishResponse()) {
            return self::checkOnce($key, $state, $check) ?? $known;
        }
        self::$queue[$key] = [$state, $check];
        if (!self::$registered) {
            self::$registered = true;
            // The object cache is still open here, and all other output is finished.
            add_action('shutdown', [self::class, 'runQueue'], PHP_INT_MAX);
        }

        return $known;
    }

    /** @internal Runs at the end of the request. */
    public static function runQueue(): void
    {
        $queue = self::$queue;
        self::$queue = [];
        if ($queue === []) {
            return;
        }
        ignore_user_abort(true);
        // An open session of another plugin would block the next page of this user.
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
        wp_ob_end_flush_all();
        if (function_exists('fastcgi_finish_request')) {
            fastcgi_finish_request();
        } elseif (function_exists('litespeed_finish_request')) {
            litespeed_finish_request();
        }
        $limit = (int) ini_get('max_execution_time');
        if ($limit > 0 && $limit < 300 && function_exists('set_time_limit')) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- The complete check of a large backup runs after the response and can need more than the default time.
            set_time_limit(300);
        }
        foreach ($queue as $key => [$state, $check]) {
            self::checkOnce((string) $key, $state, $check);
        }
    }

    /**
     * Run a check unless another request runs one. The database releases the lock when a request dies.
     *
     * @param callable():bool $check
     */
    public static function checkOnce(string $key, string $state, callable $check): ?bool
    {
        global $wpdb;
        $lock = '';
        if (is_object($wpdb) && isset($wpdb->options) && is_callable([$wpdb, 'get_var'])) {
            $lock = str_replace('shieldx_setup_', 'shieldx_check_', SetupLock::name($wpdb));
            $locked = SetupLock::acquire($wpdb, $lock);
            if ($locked === false) {
                return null;
            }
            $lock = $locked ? $lock : '';
        }
        try {
            // Another request can have finished since this one read the option.
            self::forgetCached();
            $known = self::known($key, $state);
            if ($known !== null) {
                return $known;
            }
            if (self::startedRecently($key, $state)) {
                return null;
            }
            $record = self::records()[hash('sha256', $key)] ?? null;
            $record = is_array($record) && ($record['state'] ?? '') === hash('sha256', $state) ? $record : ['state' => hash('sha256', $state)];
            $started = time();
            self::write($key, ['started' => $started, 'attempts' => (int) ($record['attempts'] ?? 0) + 1] + $record);
            $ready = $check();
            self::forgetCached();
            $record = self::records()[hash('sha256', $key)] ?? null;
            if (is_array($record) && isset($record['ready']) && (int) ($record['time'] ?? 0) >= $started) {
                // A complete check for another reason finished meanwhile. Its result is newer.
                return self::known($key, $state);
            }
            self::store($key, $state, $ready);

            return $ready;
        } finally {
            if ($lock !== '') {
                SetupLock::release($wpdb, $lock);
            }
        }
    }

    /** The remembered result for this state. Null when there is none or when it is too old. */
    private static function known(string $key, string $state, int $seconds = 0): ?bool
    {
        $record = self::records()[hash('sha256', $key)] ?? null;
        if (!is_array($record) || !isset($record['ready']) || $state === '' || ($record['state'] ?? '') !== hash('sha256', $state)) {
            return null;
        }
        $ready = !empty($record['ready']);
        $age = time() - (int) ($record['time'] ?? 0);

        return $age >= 0 && $age < ($seconds > 0 ? $seconds : ($ready ? self::READY_SECONDS : self::FAILED_SECONDS)) ? $ready : null;
    }

    /** A check that still runs, or one that the server stopped. Do not start the next one with every page. */
    private static function startedRecently(string $key, string $state): bool
    {
        $record = self::records()[hash('sha256', $key)] ?? null;
        $age = time() - (int) ($record['started'] ?? 0);

        return is_array($record) && ($record['state'] ?? '') === hash('sha256', $state) && $age >= 0
            && $age < (self::interrupted($key, $state) >= self::MAX_ATTEMPTS ? self::READY_SECONDS : self::FAILED_SECONDS);
    }

    /** Checks of this state that started and never finished. */
    private static function interrupted(string $key, string $state): int
    {
        $record = self::records()[hash('sha256', $key)] ?? null;

        return is_array($record) && ($record['state'] ?? '') === hash('sha256', $state)
            && time() - (int) ($record['started'] ?? 0) >= self::FAILED_SECONDS ? (int) ($record['attempts'] ?? 0) : 0;
    }

    /** Read the option from the database again. Another request can have changed it during a long check. */
    private static function forgetCached(): void
    {
        if (function_exists('wp_cache_delete')) {
            wp_cache_delete(self::OPTION, 'options');
            wp_cache_delete('notoptions', 'options');
        }
    }

    private static function canFinishResponse(): bool
    {
        return function_exists('fastcgi_finish_request') || function_exists('litespeed_finish_request');
    }

    /** Save the result of a complete check that ran for another reason, for example the hourly Pulse check. */
    public static function store(string $key, string $state, bool $ready): void
    {
        if ($state !== '') {
            self::write($key, ['state' => hash('sha256', $state), 'ready' => $ready, 'time' => time()]);
        }
    }

    /** @param array<string,mixed> $record */
    private static function write(string $key, array $record): void
    {
        if (!function_exists('update_option')) {
            return;
        }
        self::forgetCached();
        $records = self::records();
        $id = hash('sha256', $key);
        unset($records[$id]);
        $records[$id] = $record;
        update_option(self::OPTION, array_slice($records, -self::MAX_RECORDS, null, true), false);
    }

    /** @return array<string,mixed> */
    private static function records(): array
    {
        $records = function_exists('get_option') ? get_option(self::OPTION, []) : [];

        return is_array($records) ? $records : [];
    }
}
