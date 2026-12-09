<?php

declare(strict_types=1);

namespace ShieldXPulse;

use ShieldX\Core\AddonRegistry;
use ShieldX\Storage\FileStorage;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.file_system_operations_is_writable,WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Pulse owns a private module storage directory and needs recursive runtime-state cleanup with host filesystem fallbacks.

final class PulseRepository
{
    private const CACHE_GROUP = 'shieldx_pulse';
    private const STATE_CACHE_TTL_SECONDS = 30;

    /** @var string */
    private $baseDir;

    /** @var FileStorage */
    private $storage;

    /** @var array<string,mixed>|null */
    private $cachedState;

    /** @var int */
    private $deferredWriteDepth = 0;

    /** @var array<string,mixed>|null */
    private $deferredState;

    public function __construct(string $baseDir, ?FileStorage $storage = null)
    {
        $this->storage = $storage ?? new FileStorage($baseDir);
        $this->baseDir = rtrim($baseDir, '/\\');
    }

    public static function fromWordPress(): self
    {
        $storage = FileStorage::fromWordPress();
        $path = AddonRegistry::fromWordPress()->privateStoragePath(PulsePlugin::ID, $storage);
        if ($path === '') {
            $path = rtrim($storage->baseDir(), '/\\') . '/addons/' . PulsePlugin::ID;
        }

        return new self($path, $storage);
    }

    public function baseDir(): string
    {
        return $this->baseDir;
    }

    public function ensure(): bool
    {
        if ($this->baseDir === '') {
            return false;
        }

        if (!is_dir($this->baseDir)) {
            $created = function_exists('wp_mkdir_p') ? wp_mkdir_p($this->baseDir) : mkdir($this->baseDir, 0755, true);
            if (!$created) {
                return false;
            }
        }

        foreach (['index.php', '.htaccess'] as $file) {
            $path = $this->baseDir . '/' . $file;
            if (!file_exists($path)) {
                file_put_contents($path, $file === '.htaccess' ? "Require all denied\nDeny from all\n" : "<?php\n// Silence is golden.\n");
            }
        }

        return is_writable($this->baseDir);
    }

    /**
     * @return array<string,mixed>
     */
    public function readState(): array
    {
        if ($this->cachedState !== null) {
            return $this->cachedState;
        }

        $file = $this->stateFile();
        $cacheKey = $this->stateCacheKey($file);
        $cached = $this->cachedStateFor($cacheKey);
        if (is_array($cached)) {
            $this->cachedState = array_replace_recursive(self::emptyState(), $cached);

            return $this->cachedState;
        }

        if ($file === '' || !is_readable($file)) {
            $this->cachedState = self::emptyState();
            $this->rememberState($cacheKey, $this->cachedState);

            return $this->cachedState;
        }

        $decoded = json_decode((string) file_get_contents($file), true);
        if (!is_array($decoded)) {
            $this->cachedState = self::emptyState();
            $this->rememberState($cacheKey, $this->cachedState);

            return $this->cachedState;
        }

        $this->cachedState = array_replace_recursive(self::emptyState(), $decoded);
        $this->rememberState($cacheKey, $this->cachedState);

        return $this->cachedState;
    }

    /**
     * @param array<string,mixed> $state
     */
    public function saveState(array $state): bool
    {
        if (!$this->ensure()) {
            return false;
        }

        $state['updated_at'] = gmdate('c');
        if (isset($state['events']) && is_array($state['events'])) {
            $state['events'] = array_slice($state['events'], -50);
        }

        if ($this->deferredWriteDepth > 0) {
            $this->deferredState = $state;
            $this->cachedState = array_replace_recursive(self::emptyState(), $state);

            return true;
        }

        return $this->writeState($state);
    }

    public function beginDeferredWrites(): void
    {
        $this->deferredWriteDepth++;
    }

    public function flushDeferredWrites(): bool
    {
        if ($this->deferredWriteDepth <= 0) {
            return true;
        }

        $this->deferredWriteDepth--;
        if ($this->deferredWriteDepth > 0 || $this->deferredState === null) {
            return true;
        }

        $state = $this->deferredState;
        $this->deferredState = null;

        return $this->writeState($state);
    }

    /**
     * @param array<string,mixed> $state
     */
    private function writeState(array $state): bool
    {
        $json = wp_json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if (!is_string($json)) {
            return false;
        }

        $saved = $this->writeStateJson($json . "\n");
        if ($saved) {
            clearstatcache(true, $this->stateFile());
            $this->cachedState = array_replace_recursive(self::emptyState(), $state);
            $this->rememberState($this->stateCacheKey($this->stateFile()), $this->cachedState);
        }

        return $saved;
    }

    /**
     * @param array<string,mixed> $state
     * @param array<int,string> $branches
     * @param array<int,string> $anomalyPrefixes
     */
    public function saveStateBranches(array $state, array $branches, array $anomalyPrefixes = [], bool $includeRunStatus = false): bool
    {
        $latest = $this->readState();
        if ($includeRunStatus) {
            $latest['last_run_at'] = (string) ($state['last_run_at'] ?? $latest['last_run_at'] ?? '');
            $latest['last_status'] = (string) ($state['last_status'] ?? $latest['last_status'] ?? '');
        }

        foreach ($branches as $branch) {
            if (array_key_exists($branch, $state)) {
                $latest[$branch] = $state[$branch];
            }
        }

        if ($anomalyPrefixes !== []) {
            if (!isset($latest['anomalies']) || !is_array($latest['anomalies'])) {
                $latest['anomalies'] = [];
            }

            $stateAnomalies = isset($state['anomalies']) && is_array($state['anomalies']) ? $state['anomalies'] : [];
            foreach (array_keys($latest['anomalies']) as $key) {
                $keyString = (string) $key;
                if ($this->matchesAnyPrefix($keyString, $anomalyPrefixes) && !array_key_exists($keyString, $stateAnomalies)) {
                    unset($latest['anomalies'][$keyString]);
                }
            }

            foreach ($stateAnomalies as $key => $anomaly) {
                $keyString = (string) $key;
                if ($this->matchesAnyPrefix($keyString, $anomalyPrefixes) && is_array($anomaly)) {
                    $latest['anomalies'][$keyString] = $anomaly;
                }
            }
        }

        return $this->saveState($latest);
    }

    /**
     * @param array<string,mixed> $sample
     */
    public function recordTrafficSample(array $sample): void
    {
        $state = $this->readState();
        $hour = gmdate('Y-m-d H:00', (int) ($sample['time'] ?? time()));
        if (!isset($state['traffic']['hours']) || !is_array($state['traffic']['hours'])) {
            $state['traffic']['hours'] = [];
        }

        if (!isset($state['traffic']['hours'][$hour]) || !is_array($state['traffic']['hours'][$hour])) {
            $state['traffic']['hours'][$hour] = [
                'total' => 0,
                'login' => 0,
                'admin' => 0,
                'not_found' => 0,
                'waf_near_miss' => 0,
                'status' => [],
                'ua' => [],
                'referrer_hosts' => [],
                'countries' => [],
            ];
        }

        $bucket = $state['traffic']['hours'][$hour];
        $weight = max(1, min(100, (int) ($sample['sample_weight'] ?? 1)));
        $bucket['total'] = (int) ($bucket['total'] ?? 0) + $weight;
        foreach (['login', 'admin', 'not_found', 'waf_near_miss'] as $flag) {
            if (!empty($sample[$flag])) {
                $bucket[$flag] = (int) ($bucket[$flag] ?? 0) + 1;
            }
        }

        $this->incrementCounter($bucket, 'status', (string) ($sample['status'] ?? '0'), $weight);
        $this->incrementCounter($bucket, 'ua', (string) ($sample['ua_family'] ?? 'other'), $weight);
        $this->incrementCounter($bucket, 'referrer_hosts', (string) ($sample['referrer_host'] ?? 'direct'), $weight);
        $this->incrementCounter($bucket, 'countries', (string) ($sample['country'] ?? 'unknown'), $weight);

        $state['traffic']['hours'][$hour] = $bucket;
        $state['traffic']['hours'] = array_slice((array) $state['traffic']['hours'], -96, null, true);
        $this->saveStateBranches($state, ['traffic'], ['traffic:']);
    }

    /**
     * @param array<string,mixed> $sample
     */
    public function recordMailSample(array $sample): void
    {
        $state = $this->readState();
        $hour = gmdate('Y-m-d H:00', (int) ($sample['time'] ?? time()));
        if (!isset($state['mail']['hours']) || !is_array($state['mail']['hours'])) {
            $state['mail']['hours'] = [];
        }

        if (!isset($state['mail']['hours'][$hour]) || !is_array($state['mail']['hours'][$hour])) {
            $state['mail']['hours'][$hour] = [
                'attempted' => 0,
                'succeeded' => 0,
                'failed' => 0,
                'preempted' => 0,
                'errors' => [],
            ];
        }

        $bucket = $state['mail']['hours'][$hour];
        foreach (['attempted', 'succeeded', 'failed', 'preempted'] as $field) {
            $bucket[$field] = (int) ($bucket[$field] ?? 0) + max(0, (int) ($sample[$field] ?? 0));
        }

        $errorCode = isset($sample['error_code']) ? (string) $sample['error_code'] : '';
        if ($errorCode !== '') {
            $this->incrementCounter($bucket, 'errors', $errorCode);
        }

        $state['mail']['hours'][$hour] = $bucket;
        $state['mail']['hours'] = array_slice((array) $state['mail']['hours'], -168, null, true);
        $this->saveStateBranches($state, ['mail'], ['mail:']);
    }

    public function recordCronHeartbeat(int $timestamp): void
    {
        $state = $this->readState();
        if (!isset($state['cron']) || !is_array($state['cron'])) {
            $state['cron'] = [];
        }

        $state['cron']['last_heartbeat_at'] = gmdate('c', $timestamp);
        $state['cron']['last_heartbeat_source'] = 'wp-cron';
        $this->saveStateBranches($state, ['cron'], ['cron:']);
    }

    /**
     * @return array<string,mixed>
     */
    public function summary(): array
    {
        $state = $this->readState();
        $settings = PulseSettings::fromWordPress();
        $open = 0;
        foreach ((array) ($state['anomalies'] ?? []) as $anomaly) {
            if (is_array($anomaly) && (string) ($anomaly['status'] ?? '') === 'open') {
                $open++;
            }
        }
        $website = $this->websiteSummary($state);
        $mail = $this->mailSummary($state);
        $cron = $this->cronSummary($state, $settings);
        $earlyWaf = $this->earlyWafSummary($state);

        return [
            'enabled' => $settings->enabled(),
            'open_anomalies' => $open,
            'last_run_at' => (string) ($state['last_run_at'] ?? ''),
            'last_status' => (string) ($state['last_status'] ?? 'never_run'),
            'website_checks' => $website['checks'],
            'monitored_urls' => $website['urls'],
            'mail_attempts_24h' => $mail['attempts_24h'],
            'mail_failures_24h' => $mail['failures_24h'],
            'cron_status' => $cron['status'],
            'cron_last_heartbeat_at' => $cron['last_heartbeat_at'],
            'cron_seconds_since_heartbeat' => $cron['seconds_since_heartbeat'],
            'cron_missed_after_seconds' => $cron['missed_after_seconds'],
            'early_waf_status' => $earlyWaf['status'],
            'early_waf_last_heartbeat_at' => $earlyWaf['last_heartbeat_at'],
            'early_waf_seconds_since_heartbeat' => $earlyWaf['seconds_since_heartbeat'],
            'early_waf_missed_after_seconds' => $earlyWaf['missed_after_seconds'],
            'storage_path' => $this->baseDir,
        ];
    }

    public function trustCurrentBaselines(): bool
    {
        $state = $this->readState();
        foreach ((array) ($state['website']['urls'] ?? []) as $key => $record) {
            if (!is_array($record) || empty($record['last_sample']) || !is_array($record['last_sample'])) {
                continue;
            }

            $state['website']['urls'][$key]['baseline'] = $record['last_sample'];
            unset($state['website']['urls'][$key]['pending']);
        }

        $websiteTypes = ['website_down', 'website_slow', 'content_changed', 'redirect_changed'];
        foreach ((array) ($state['anomalies'] ?? []) as $key => $anomaly) {
            if (
                is_array($anomaly)
                && (string) ($anomaly['source'] ?? '') === 'website'
                && in_array((string) ($anomaly['type'] ?? ''), $websiteTypes, true)
            ) {
                unset($state['anomalies'][$key]);
            }
        }

        if (!isset($state['traffic']) || !is_array($state['traffic'])) {
            $state['traffic'] = [];
        }
        $state['traffic']['pending'] = [];
        $state['traffic']['baseline_started_hour'] = gmdate('Y-m-d H:00', time() - 3600);
        foreach ((array) ($state['anomalies'] ?? []) as $key => $anomaly) {
            if (is_array($anomaly) && (string) ($anomaly['source'] ?? '') === 'traffic') {
                unset($state['anomalies'][$key]);
            }
        }

        return $this->saveState($state);
    }

    public function ignoreOpenAnomaly(string $anomalyId, int $userId = 0): bool
    {
        $anomalyId = trim($anomalyId);
        if ($anomalyId === '' || strlen($anomalyId) > 255) {
            return false;
        }

        $state = $this->readState();
        $anomalies = isset($state['anomalies']) && is_array($state['anomalies']) ? $state['anomalies'] : [];
        $anomaly = $anomalies[$anomalyId] ?? null;
        if (!is_array($anomaly) || (string) ($anomaly['status'] ?? '') !== 'open') {
            return false;
        }

        $anomaly['status'] = 'ignored';
        $anomaly['ignored_at'] = gmdate('c');
        $anomaly['ignored_by'] = max(0, $userId);
        $anomaly['updated_at'] = gmdate('c');
        $state['anomalies'][$anomalyId] = $anomaly;

        return $this->saveState($state);
    }

    public function remove(): void
    {
        if ($this->baseDir === '' || strpos(str_replace('\\', '/', $this->baseDir), '/addons/' . PulsePlugin::ID) === false) {
            return;
        }

        $this->removePath($this->baseDir);
    }

    /**
     * @return array<string,mixed>
     */
    public static function emptyState(): array
    {
        return [
            'version' => SHIELDX_PULSE_VERSION,
            'last_run_at' => '',
            'last_status' => 'never_run',
            'website' => ['urls' => []],
            'traffic' => ['hours' => [], 'pending' => [], 'baseline_started_hour' => ''],
            'mail' => ['hours' => [], 'pending' => []],
            'cron' => ['last_heartbeat_at' => '', 'monitor_started_at' => '', 'pending' => []],
            'recovery' => ['early_waf' => []],
            'anomalies' => [],
            'events' => [],
            'updated_at' => '',
        ];
    }

    /**
     * @param array<string,mixed> $state
     * @return array{checks:int,urls:int}
     */
    private function websiteSummary(array $state): array
    {
        $website = isset($state['website']) && is_array($state['website']) ? $state['website'] : [];
        $records = isset($website['urls']) && is_array($website['urls']) ? $website['urls'] : [];
        $checks = isset($website['total_checks']) ? max(0, (int) $website['total_checks']) : 0;

        if ($checks <= 0) {
            foreach ($records as $record) {
                if (is_array($record) && isset($record['history']) && is_array($record['history'])) {
                    $checks += count($record['history']);
                }
            }
        }

        return [
            'checks' => $checks,
            'urls' => count($records),
        ];
    }

    /**
     * @param array<string,mixed> $state
     * @return array{attempts_24h:int,failures_24h:int}
     */
    private function mailSummary(array $state): array
    {
        $mail = isset($state['mail']) && is_array($state['mail']) ? $state['mail'] : [];
        $hours = isset($mail['hours']) && is_array($mail['hours']) ? $mail['hours'] : [];
        $cutoff = time() - 86400;
        $attempts = 0;
        $failures = 0;

        foreach ($hours as $hour => $bucket) {
            if (!is_array($bucket)) {
                continue;
            }

            $timestamp = strtotime((string) $hour . ' UTC');
            if (!$timestamp || $timestamp < $cutoff) {
                continue;
            }

            $attempts += (int) ($bucket['attempted'] ?? 0);
            $failures += (int) ($bucket['failed'] ?? 0);
        }

        return [
            'attempts_24h' => $attempts,
            'failures_24h' => $failures,
        ];
    }

    /**
     * @param array<string,mixed> $state
     * @return array{status:string,last_heartbeat_at:string,seconds_since_heartbeat:int,missed_after_seconds:int}
     */
    private function cronSummary(array $state, PulseSettings $settings): array
    {
        $missedAfter = $settings->cronMissedAfterSeconds();
        if (!$settings->cronEnabled()) {
            return [
                'status' => 'disabled',
                'last_heartbeat_at' => '',
                'seconds_since_heartbeat' => 0,
                'missed_after_seconds' => $missedAfter,
            ];
        }

        $cron = isset($state['cron']) && is_array($state['cron']) ? $state['cron'] : [];
        $lastHeartbeat = (string) ($cron['last_heartbeat_at'] ?? '');
        $lastTimestamp = $lastHeartbeat !== '' ? strtotime($lastHeartbeat) : false;
        if (!$lastTimestamp) {
            return [
                'status' => 'watching',
                'last_heartbeat_at' => '',
                'seconds_since_heartbeat' => 0,
                'missed_after_seconds' => $missedAfter,
            ];
        }

        $age = max(0, time() - (int) $lastTimestamp);

        return [
            'status' => $age > $missedAfter ? 'pending_visit' : 'healthy',
            'last_heartbeat_at' => $lastHeartbeat,
            'seconds_since_heartbeat' => $age,
            'missed_after_seconds' => $missedAfter,
        ];
    }

    /**
     * @param array<string,mixed> $state
     * @return array{status:string,last_heartbeat_at:string,seconds_since_heartbeat:int,missed_after_seconds:int}
     */
    private function earlyWafSummary(array $state): array
    {
        $recovery = isset($state['recovery']) && is_array($state['recovery']) ? $state['recovery'] : [];
        $earlyWaf = isset($recovery['early_waf']) && is_array($recovery['early_waf']) ? $recovery['early_waf'] : [];
        if ($earlyWaf === []) {
            return [
                'status' => 'not_installed',
                'last_heartbeat_at' => '',
                'seconds_since_heartbeat' => 0,
                'missed_after_seconds' => 300,
            ];
        }

        $lastHeartbeat = (string) ($earlyWaf['last_heartbeat_at'] ?? '');
        $lastTimestamp = $lastHeartbeat !== '' ? strtotime($lastHeartbeat) : false;
        $threshold = max(300, (int) ($earlyWaf['threshold'] ?? 300));
        $age = max(0, (int) ($earlyWaf['seconds_since_heartbeat'] ?? 0));
        if ($lastTimestamp) {
            $age = max($age, time() - (int) $lastTimestamp);
        }

        $status = (string) ($earlyWaf['status'] ?? 'watching');
        if (!empty($earlyWaf['active']) && $lastTimestamp && $age > $threshold) {
            $status = 'heartbeat_stale';
        }

        return [
            'status' => $status !== '' ? $status : 'watching',
            'last_heartbeat_at' => $lastHeartbeat,
            'seconds_since_heartbeat' => $age,
            'missed_after_seconds' => $threshold,
        ];
    }

    private function stateFile(bool $forWrite = false): string
    {
        return $this->baseDir !== '' ? $this->storage->sensitiveFile($this->baseDir . '/pulse-state.json', $forWrite) : '';
    }

    private function stateCacheKey(string $file): string
    {
        $path = $file !== '' ? $file : $this->baseDir . '/pulse-state.json';
        $path = str_replace('\\', '/', $path);
        $version = 'missing';
        if ($file !== '' && is_file($file)) {
            clearstatcache(true, $file);
            $mtime = @filemtime($file);
            $size = @filesize($file);
            $version = (string) ($mtime !== false ? $mtime : 0) . ':' . (string) ($size !== false ? $size : 0);
        }

        return 'state_' . md5($path . '|' . $version);
    }

    /**
     * @return array<string,mixed>|null
     */
    private function cachedStateFor(string $cacheKey): ?array
    {
        if ($cacheKey === '' || !function_exists('wp_cache_get')) {
            return null;
        }

        $cached = wp_cache_get($cacheKey, self::CACHE_GROUP);

        return is_array($cached) ? $cached : null;
    }

    /**
     * @param array<string,mixed> $state
     */
    private function rememberState(string $cacheKey, array $state): void
    {
        if ($cacheKey !== '' && function_exists('wp_cache_set')) {
            wp_cache_set($cacheKey, $state, self::CACHE_GROUP, self::STATE_CACHE_TTL_SECONDS);
        }
    }

    private function writeStateJson(string $json): bool
    {
        $file = $this->stateFile(true);
        if ($file === '') {
            return false;
        }

        $written = @file_put_contents($file, $json, LOCK_EX);
        if ($written !== false) {
            return true;
        }

        $directory = dirname($file);
        if (!is_file($file) || !is_writable($directory)) {
            return false;
        }

        @unlink($file);

        return @file_put_contents($file, $json, LOCK_EX) !== false;
    }

    /**
     * @param array<int,string> $prefixes
     */
    private function matchesAnyPrefix(string $key, array $prefixes): bool
    {
        foreach ($prefixes as $prefix) {
            if ($prefix !== '' && strpos($key, $prefix) === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $bucket
     */
    private function incrementCounter(array &$bucket, string $group, string $key, int $amount = 1): void
    {
        $key = $key !== '' ? substr($key, 0, 80) : 'unknown';
        if (!isset($bucket[$group]) || !is_array($bucket[$group])) {
            $bucket[$group] = [];
        }

        $bucket[$group][$key] = (int) ($bucket[$group][$key] ?? 0) + max(1, $amount);
    }

    private function removePath(string $path): void
    {
        if (!file_exists($path)) {
            return;
        }

        if (is_file($path) || is_link($path)) {
            unlink($path);
            return;
        }

        $items = scandir($path);
        if (!is_array($items)) {
            return;
        }

        foreach ($items as $item) {
            if ($item !== '.' && $item !== '..') {
                $this->removePath($path . DIRECTORY_SEPARATOR . $item);
            }
        }

        rmdir($path);
    }
}
