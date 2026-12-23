<?php

declare(strict_types=1);

namespace ShieldX\Core;

use ShieldX\Maintenance\ExperimentalGuardedRateChange;
use ShieldX\Maintenance\ExperimentalGuardedRateRestore;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Security\RateLimitOptionStore;
use ShieldX\Security\RateLimitSettings;

defined('ABSPATH') || exit;

/** Experimental setup component; callers must block every unsupported profile change. */
final class ExperimentalSetupRateWriter
{
    private const FIELDS = [
        'request_rate_enabled', 'request_rate_mode', 'request_limit', 'request_window_seconds',
        'burst_limit', 'burst_window_seconds', 'login_protection_enabled', 'login_failure_limit',
        'login_window_seconds', 'login_lockout_seconds',
    ];
    private const ENDPOINT_FIELDS = ['enabled', 'mode', 'limit', 'window_seconds', 'burst_limit', 'burst_window_seconds'];

    private $setup;
    private $rates;
    private $change;
    private $restore;

    public function __construct(SetupScopeJournal $setup, TargetedOptionJournal $rates,
        ExperimentalGuardedRateChange $change, ExperimentalGuardedRateRestore $restore)
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true) {
            throw new \RuntimeException('The experimental setup rate writer is unavailable.');
        }
        $this->setup = $setup;
        $this->rates = $rates;
        $this->change = $change;
        $this->restore = $restore;
    }

    /** Persist changed rate fields before committing the verified guarded write. */
    public function apply(string $setupId, array $updates, bool $remoteRequired = false): array
    {
        return $this->setup->withTargetedOperationLock($setupId, function () use ($setupId, $updates, $remoteRequired): array {
            return $this->applyLocked($setupId, $updates, $remoteRequired);
        });
    }

    private function applyLocked(string $setupId, array $updates, bool $remoteRequired): array
    {
        foreach ($updates as $name => $value) {
            if ($name === 'endpoint_profiles' && is_array($value)) {
                foreach ($value as $profile => $fields) {
                    if (!is_string($profile) || !in_array($profile, RateLimitSettings::ENDPOINT_PROFILES, true) || !is_array($fields)) {
                        throw new \InvalidArgumentException('This setup rate profile is unsupported.');
                    }
                    foreach ($fields as $field => $item) {
                        if (!is_string($field) || !in_array($field, self::ENDPOINT_FIELDS, true)
                            || (!is_bool($item) && !is_int($item) && !is_string($item))) {
                            throw new \InvalidArgumentException('This setup rate profile field is unsupported.');
                        }
                    }
                }
                continue;
            }
            if (!is_string($name) || !in_array($name, self::FIELDS, true) || (!is_bool($value) && !is_int($value) && !is_string($value))) {
                throw new \InvalidArgumentException('This setup rate field is unsupported.');
            }
        }
        $expected = RateLimitOptionStore::read();
        if (!is_bool($expected['exists'] ?? null) || ($expected['exists'] && !is_array($expected['value'] ?? null))) {
            throw new \RuntimeException('Setup rate settings cannot be read safely.');
        }
        $beforeExists = $expected['exists'];
        $before = $beforeExists ? $expected['value'] : [];
        $after = $before;
        foreach ($updates as $name => $value) {
            if ($name !== 'endpoint_profiles') {
                $after[$name] = $value;
                continue;
            }
            if (isset($after[$name]) && !is_array($after[$name])) {
                throw new \RuntimeException('Existing setup rate profiles cannot be safely updated.');
            }
            foreach ($value as $profile => $fields) {
                if (isset($after[$name][$profile]) && !is_array($after[$name][$profile])) {
                    throw new \RuntimeException('An existing setup rate profile is invalid.');
                }
                foreach ($fields as $field => $item) {
                    $after[$name][$profile][$field] = $item;
                }
            }
        }
        $beforeNormalized = (new RateLimitSettings($before))->all();
        $normalized = (new RateLimitSettings($after))->all();
        foreach ($updates as $name => $value) {
            if ($name === 'endpoint_profiles') {
                foreach ($value as $profile => $fields) {
                    foreach ($fields as $field => $item) {
                        if (($normalized[$name][$profile][$field] ?? null) !== $item) {
                            throw new \InvalidArgumentException('The setup rate profile field value is invalid.');
                        }
                    }
                }
                continue;
            }
            if (($normalized[$name] ?? null) !== $value) {
                throw new \InvalidArgumentException('The setup rate field value is invalid.');
            }
        }
        foreach (self::FIELDS as $name) {
            if (!array_key_exists($name, $updates) && ($beforeNormalized[$name] ?? null) !== ($normalized[$name] ?? null)) {
                throw new \RuntimeException('The setup rate change also affects an unselected field.');
            }
        }
        if ($before === $after) {
            return ['status' => 'unchanged', 'restore_id' => ''];
        }
        if (!$this->setup->beginTargetedOption($setupId, RateLimitSettings::OPTION_NAME, $beforeExists ? $before : null, $after)) {
            throw new \RuntimeException('The setup rate journal did not record its changes.');
        }
        $targets = [];
        $requestId = bin2hex(random_bytes(16));
        foreach ($this->component($setupId)['fields'] as $field) {
            $path = $field['path'] ?? null;
            if (!is_array($path) || count($path) < 2 || count($path) > 4 || $path[0] !== 'option'
                || !is_string($path[1]) || !array_key_exists($path[1], $updates)) {
                throw new \RuntimeException('The setup rate journal contains an unsupported field.');
            }
            foreach ($path as $key) {
                if (!is_string($key)) { throw new \RuntimeException('The setup rate field path is invalid.'); }
            }
            $parents = [];
            foreach ($field['missing_parents'] as $parent) {
                if (($parent[0] ?? '') !== 'option' || count($parent) < 2) {
                    throw new \RuntimeException('The setup rate parent scope is invalid.');
                }
                $parents[] = array_slice($parent, 1);
            }
            $targets[] = ['option' => RateLimitSettings::OPTION_NAME, 'path' => array_slice($path, 1),
                'before' => $field['before'], 'after' => $field['after'], 'option_before_exists' => $beforeExists,
                'missing_parents' => $parents, 'request_id' => $requestId];
        }
        $desired = '';
        $prepared = $this->change->prepare('setup_rate_fields', $targets, $expected,
            static function (string $receiptId) use ($after, $targets, &$desired): string {
                $value = $after;
                $markers = $value[RateLimitSettings::TARGETED_FIELD_REVISIONS] ?? [];
                if (!is_array($markers)) {
                    throw new \RuntimeException('Rate field revision markers are invalid.');
                }
                foreach ($targets as $target) {
                    $markers[RateLimitSettings::targetedFieldKey($target['path'])] = $receiptId;
                }
                $value[RateLimitSettings::TARGETED_FIELD_REVISIONS] = $markers;
                return $desired = serialize($value);
            });
        $receiptId = (string) ($prepared['restore_id'] ?? '');
        $this->assertBinding($setupId, $receiptId, 'prepared', false);
        $this->setup->bindTargetedOptionReceipt($setupId, RateLimitSettings::OPTION_NAME, $receiptId);
        $result = $this->change->commit($receiptId, $expected, $desired, $remoteRequired);
        if (($result['status'] ?? '') !== 'sealed') {
            throw new \RuntimeException('The setup rate write was not committed.');
        }
        $this->confirm($setupId, $receiptId);
        return $result;
    }

    /** Resolve a crash only through the guarded coordinator's independent commit proof. */
    public function reconcile(string $setupId): array
    {
        return $this->setup->withTargetedOperationLock($setupId, function () use ($setupId): array {
            return $this->reconcileLocked($setupId);
        });
    }

    private function reconcileLocked(string $setupId): array
    {
        $component = $this->component($setupId);
        $receiptId = (string) ($component['receipt_id'] ?? '');
        $receipt = $this->rates->read($receiptId);
        $result = ($receipt['status'] ?? '') === 'sealed'
            ? ['status' => 'sealed', 'restore_id' => $receiptId]
            : $this->change->reconcile($receiptId);
        if (($result['status'] ?? '') !== 'sealed') {
            throw new \RuntimeException('The interrupted setup rate write did not commit.');
        }
        $this->confirm($setupId, $receiptId);
        return $result;
    }

    /** Resume a durable intent only if the current raw option still matches its original digest. */
    public function resumePrepared(string $setupId, bool $remoteRequired = false): array
    {
        return $this->setup->withTargetedOperationLock($setupId, function () use ($setupId, $remoteRequired): array {
            return $this->resumePreparedLocked($setupId, $remoteRequired);
        });
    }

    private function resumePreparedLocked(string $setupId, bool $remoteRequired): array
    {
        $component = $this->component($setupId);
        $receiptId = (string) ($component['receipt_id'] ?? '');
        $this->assertBinding($setupId, $receiptId, 'prepared', true);
        $receipt = $this->rates->read($receiptId);
        $expected = RateLimitOptionStore::read();
        if (!is_bool($expected['exists'] ?? null) || ($expected['exists'] && !is_array($expected['value'] ?? null))) {
            throw new \RuntimeException('The setup rate state cannot be safely resumed.');
        }
        $desired = $expected['exists'] ? $expected['value'] : [];
        $markers = $desired[RateLimitSettings::TARGETED_FIELD_REVISIONS] ?? [];
        if (!is_array($markers)) {
            throw new \RuntimeException('Rate field revision markers are invalid.');
        }
        foreach ($receipt['targets'] as $target) {
            if (($target['option_before_exists'] ?? null) !== $expected['exists']
                || $this->field($desired, $target['path']) !== $target['before']
                || ($target['after']['exists'] ?? null) !== true) {
                throw new \RuntimeException('Setup rate settings changed before the prepared write.');
            }
            $node =& $desired;
            foreach (array_slice($target['path'], 0, -1) as $key) {
                if (!array_key_exists($key, $node)) { $node[$key] = []; }
                if (!is_array($node[$key])) { throw new \RuntimeException('A setup rate field parent changed.'); }
                $node =& $node[$key];
            }
            $last = $target['path'][count($target['path']) - 1];
            $node[$last] = $target['after']['value'];
            unset($node);
            $markers[RateLimitSettings::targetedFieldKey($target['path'])] = $receiptId;
        }
        $desired[RateLimitSettings::TARGETED_FIELD_REVISIONS] = $markers;
        $result = $this->change->commit($receiptId, $expected, serialize($desired), $remoteRequired);
        if (($result['status'] ?? '') !== 'sealed') {
            throw new \RuntimeException('The prepared setup rate write did not commit.');
        }
        $this->confirm($setupId, $receiptId);
        return $result;
    }

    /** Restore via the rate coordinator, which verifies revision markers and commits atomically. */
    public function restore(string $setupId): array
    {
        return $this->setup->withTargetedOperationLock($setupId, function () use ($setupId): array {
            return $this->restoreLocked($setupId);
        });
    }

    private function restoreLocked(string $setupId): array
    {
        $component = $this->component($setupId);
        $receiptId = (string) ($component['receipt_id'] ?? '');
        $this->assertBinding($setupId, $receiptId, 'sealed', true);
        $current = RateLimitOptionStore::read();
        if (($current['exists'] ?? null) !== true || !is_array($current['value'] ?? null)) {
            throw new \RuntimeException('The current setup rate option is unavailable.');
        }
        $this->setup->targetedOptionRestore($setupId, RateLimitSettings::OPTION_NAME, $current['value'],
            function () use ($setupId, $receiptId): bool { $this->assertBinding($setupId, $receiptId, 'sealed', true); return true; });
        $prepared = $this->restore->prepare($receiptId, $current);
        return $this->restore->commit($receiptId, $current, $prepared['desired_raw']);
    }

    private function confirm(string $setupId, string $receiptId): void
    {
        $this->assertBinding($setupId, $receiptId, 'sealed', true);
        $current = RateLimitOptionStore::read();
        if (($current['exists'] ?? null) !== true || !is_array($current['value'] ?? null)) {
            throw new \RuntimeException('The committed setup rate option is unavailable.');
        }
        $markers = $current['value'][RateLimitSettings::TARGETED_FIELD_REVISIONS] ?? null;
        $receipt = $this->rates->read($receiptId);
        foreach ($receipt['targets'] as $target) {
            if (!is_array($markers) || ($markers[RateLimitSettings::targetedFieldKey($target['path'])] ?? null) !== $receiptId) {
                throw new \RuntimeException('The committed setup rate revisions cannot be verified.');
            }
        }
        $this->setup->confirmTargetedOption($setupId, RateLimitSettings::OPTION_NAME, $current['value'],
            function () use ($setupId, $receiptId): bool { $this->assertBinding($setupId, $receiptId, 'sealed', true); return true; });
    }

    private function component(string $setupId): array
    {
        $journal = $this->setup->read($setupId);
        $component = is_array($journal) ? ($journal['components']['option.' . RateLimitSettings::OPTION_NAME] ?? null) : null;
        if (!is_array($component) || !is_array($component['fields'] ?? null)) {
            throw new \RuntimeException('The setup rate component is unavailable.');
        }
        return $component;
    }

    private function field(array $data, array $path): array
    {
        $node = $data;
        foreach ($path as $key) {
            if (!is_string($key) || !is_array($node) || !array_key_exists($key, $node)) {
                return ['exists' => false];
            }
            $node = $node[$key];
        }
        return ['exists' => true, 'value' => $node];
    }

    private function assertBinding(string $setupId, string $receiptId, string $status, bool $bound): void
    {
        $component = $this->component($setupId);
        $receipt = $this->rates->read($receiptId);
        if (($receipt['status'] ?? '') !== $status || ($bound && ($component['receipt_id'] ?? '') !== $receiptId)
            || ($component['option_after_exists'] ?? null) !== true
            || !is_array($receipt['targets'] ?? null) || count($component['fields']) !== count($receipt['targets'])) {
            throw new \RuntimeException('The setup rate receipt binding is invalid.');
        }
        foreach ($component['fields'] as $index => $field) {
            $target = $receipt['targets'][$index] ?? null;
            if (!is_array($target) || ($target['option'] ?? '') !== RateLimitSettings::OPTION_NAME
                || ($field['path'] ?? null) !== array_merge(['option'], (array) ($target['path'] ?? []))
                || ($field['before'] ?? null) !== ($target['before'] ?? null) || ($field['after'] ?? null) !== ($target['after'] ?? null)
                || ($target['option_before_exists'] ?? null) !== ($component['option_before_exists'] ?? null)
                || ($field['missing_parents'] ?? null) !== array_map(static function (array $parent): array { return array_merge(['option'], $parent); }, (array) ($target['missing_parents'] ?? []))) {
                throw new \RuntimeException('The setup rate receipt scope does not match.');
            }
        }
    }
}
