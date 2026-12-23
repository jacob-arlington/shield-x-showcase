<?php

declare(strict_types=1);

namespace ShieldX\Security;

use ShieldX\Maintenance\ExperimentalGuardedRateFactory;
use ShieldX\Maintenance\ExperimentalGuardedRateChange;

defined('ABSPATH') || exit;

/** Scoped rate-only planning for experimental Hardening and settings import. */
final class ExperimentalGuardedRateService
{
    /**
     * @param array<string,mixed> $baseline Normalized settings observed by the caller.
     * @param array<string,mixed> $proposed Requested normalized settings.
     * @return array<string,mixed>
     */
    public static function apply(array $baseline, array $proposed, bool $automaticBackup, bool $remoteRequired,
        string $reason = 'pre_hardening_rate_save', ?ExperimentalGuardedRateChange $coordinator = null): array
    {
        $plan = self::plan($baseline, $proposed);
        $current = $plan['current'];
        $raw = $plan['raw'];
        $targets = $plan['targets'];
        if ($targets === []) { return ['status' => 'unchanged', 'restore_id' => '', 'warning' => '']; }
        if ($automaticBackup && $remoteRequired) {
            throw new \RuntimeException('The required remote guarded backup is not yet available.');
        }
        $coordinator = $coordinator ?: ExperimentalGuardedRateFactory::change();
        if (!$automaticBackup) {
            $updated = self::desired($raw, $targets, null);
            $prepared = $coordinator->prepareUnbacked($current, serialize($updated));
            if (($prepared['status'] ?? '') === 'unchanged') { return $prepared; }
            return $coordinator->commitUnbacked($prepared['job_id'], $current, serialize($updated));
        }
        $desiredRaw = '';
        $prepared = $coordinator->prepare($reason, $targets, $current,
            static function (string $id) use ($raw, $targets, &$desiredRaw): string {
                return $desiredRaw = serialize(self::desired($raw, $targets, $id));
            });
        return $coordinator->commit($prepared['restore_id'], $current, $desiredRaw, false);
    }

    /** Persist an initiator-bound remote receipt without writing the option. */
    public static function prepareRemote(array $baseline, array $proposed, int $initiatorUserId,
        string $reason = 'pre_hardening_rate_save', ?ExperimentalGuardedRateChange $coordinator = null): array
    {
        if ($initiatorUserId < 1) { throw new \InvalidArgumentException('The remote rate-save initiator is invalid.'); }
        $plan = self::plan($baseline, $proposed);
        if ($plan['targets'] === []) { return ['status' => 'unchanged', 'restore_id' => '', 'job_id' => '']; }
        $coordinator = $coordinator ?: ExperimentalGuardedRateFactory::change();
        return $coordinator->prepare($reason, $plan['targets'], $plan['current'],
            static function (string $id) use ($plan): string { return serialize(self::desired($plan['raw'], $plan['targets'], $id)); },
            $initiatorUserId);
    }

    /** @return array{current:array<string,mixed>,raw:array<string,mixed>,targets:array<int,array<string,mixed>>} */
    private static function plan(array $baseline, array $proposed): array
    {
        $baseline = (new RateLimitSettings($baseline))->all();
        $proposed = (new RateLimitSettings($proposed))->all();
        $current = RateLimitOptionStore::read();
        $raw = $current['exists'] ? $current['value'] : [];
        if (!is_array($raw) || (new RateLimitSettings($raw))->all() !== $baseline) {
            throw new \RuntimeException('Rate settings changed before the scoped save. Reload and try again.');
        }
        $paths = [];
        self::changed($baseline, $proposed, [], $paths);
        $targets = [];
        $requestId = bin2hex(random_bytes(16));
        foreach ($paths as $path) {
            $targets[] = ['option' => RateLimitSettings::OPTION_NAME, 'path' => $path,
                'before' => self::field($raw, $path), 'after' => self::field($proposed, $path),
                'option_before_exists' => $current['exists'], 'missing_parents' => self::missingParents($raw, $path),
                'request_id' => $requestId];
        }
        return ['current' => $current, 'raw' => $raw, 'targets' => $targets];
    }

    /** @param mixed $before @param mixed $after @param array<int,string> $path @param array<int,array<int,string>> $paths */
    private static function changed($before, $after, array $path, array &$paths): void
    {
        if (is_array($before) && is_array($after)) {
            foreach (array_unique(array_merge(array_keys($before), array_keys($after))) as $key) {
                if (!is_string($key)) { throw new \RuntimeException('A rate setting has an unsupported field.'); }
                $next = array_merge($path, [$key]);
                if (!array_key_exists($key, $before) || !array_key_exists($key, $after)) {
                    $paths[] = $next;
                } else {
                    self::changed($before[$key], $after[$key], $next, $paths);
                }
            }
        } elseif ($before !== $after) {
            if ($path === []) { throw new \RuntimeException('The rate settings scope is invalid.'); }
            $paths[] = $path;
        }
    }

    /** @param array<string,mixed> $data @param array<int,string> $path @return array<string,mixed> */
    private static function field(array $data, array $path): array
    {
        $value = $data;
        foreach ($path as $key) {
            if (!is_array($value) || !array_key_exists($key, $value)) { return ['exists' => false]; }
            $value = $value[$key];
        }
        return ['exists' => true, 'value' => $value];
    }

    /** @param array<string,mixed> $data @param array<int,string> $path @return array<int,array<int,string>> */
    private static function missingParents(array $data, array $path): array
    {
        $missing = [];
        for ($i = 1; $i < count($path); $i++) {
            $parent = array_slice($path, 0, $i);
            $value = self::field($data, $parent);
            if (!$value['exists']) { $missing[] = $parent; }
            elseif (!is_array($value['value'])) { throw new \RuntimeException('A rate setting parent is invalid.'); }
        }
        return $missing;
    }

    /** @param array<string,mixed> $raw @param array<int,array<string,mixed>> $targets @return array<string,mixed> */
    private static function desired(array $raw, array $targets, ?string $receiptId): array
    {
        $markers = $raw[RateLimitSettings::TARGETED_FIELD_REVISIONS] ?? [];
        if (!is_array($markers)) { throw new \RuntimeException('The rate revision metadata is invalid.'); }
        foreach ($targets as $target) {
            self::setField($raw, $target['path'], $target['after']);
            $key = RateLimitSettings::targetedFieldKey($target['path']);
            if ($receiptId === null) { unset($markers[$key]); }
            else { $markers[$key] = $receiptId; }
        }
        if ($markers === []) { unset($raw[RateLimitSettings::TARGETED_FIELD_REVISIONS]); }
        else { $raw[RateLimitSettings::TARGETED_FIELD_REVISIONS] = $markers; }
        return $raw;
    }

    /** @param array<string,mixed> $data @param array<int,string> $path @param array<string,mixed> $state */
    private static function setField(array &$data, array $path, array $state): void
    {
        $key = array_shift($path);
        if ($path === []) {
            if ($state['exists']) { $data[$key] = $state['value']; }
            else { unset($data[$key]); }
            return;
        }
        if (!array_key_exists($key, $data)) {
            if (!$state['exists']) { return; }
            $data[$key] = [];
        }
        if (!is_array($data[$key])) { throw new \RuntimeException('A rate setting parent is invalid.'); }
        self::setField($data[$key], $path, $state);
    }
}
