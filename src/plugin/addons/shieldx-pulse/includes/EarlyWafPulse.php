<?php

declare(strict_types=1);

namespace ShieldXPulse;

defined('ABSPATH') || exit;

final class EarlyWafPulse
{
    /** @var callable|null */
    private $statusProvider;

    public function __construct(?callable $statusProvider = null)
    {
        $this->statusProvider = $statusProvider;
    }

    /**
     * @return array<string,mixed>
     */
    public function sync(PulseSettings $settings, PulseRepository $repository): array
    {
        $status = $this->recoveryStatus();
        if ($status === []) {
            $this->saveUnavailable($repository);

            return ['status' => 'unavailable', 'synced' => false];
        }

        if (empty($status['early_waf_installed'])) {
            $this->saveStatus($settings, $repository, $status, 'not_installed');

            return ['status' => 'not_installed', 'synced' => true];
        }

        $snapshot = $this->saveStatus($settings, $repository, $status);

        return [
            'status' => (string) ($snapshot['status'] ?? 'watching'),
            'synced' => true,
            'last_heartbeat_at' => (string) ($snapshot['last_heartbeat_at'] ?? ''),
            'seconds_since_heartbeat' => (int) ($snapshot['seconds_since_heartbeat'] ?? 0),
            'threshold' => (int) ($snapshot['threshold'] ?? 300),
        ];
    }

    /**
     * @param callable(string,string,array<string,mixed>):void $notify
     * @return array<string,mixed>
     */
    public function analyze(PulseSettings $settings, PulseRepository $repository, callable $notify): array
    {
        $sync = $this->sync($settings, $repository);
        $status = (string) ($sync['status'] ?? 'unavailable');

        if ($status === 'unavailable') {
            return ['status' => 'unavailable', 'opened' => 0];
        }

        if ($status === 'not_installed') {
            return ['status' => 'not_installed', 'opened' => 0];
        }

        $state = $repository->readState();
        $earlyWaf = isset($state['recovery']['early_waf']) && is_array($state['recovery']['early_waf']) ? $state['recovery']['early_waf'] : [];
        $lastHeartbeat = (string) ($earlyWaf['last_heartbeat_at'] ?? '');
        $age = (int) ($earlyWaf['seconds_since_heartbeat'] ?? 0);
        $threshold = max(300, (int) ($earlyWaf['threshold'] ?? 300));
        $active = !empty($earlyWaf['active']);
        $configured = (string) ($earlyWaf['configured_value'] ?? '');

        if ($status === 'healthy') {
            $this->recover($state, $notify, $lastHeartbeat, $age, $threshold);
            $repository->saveStateBranches($state, ['recovery'], ['recovery:']);

            return [
                'status' => 'healthy',
                'opened' => 0,
                'last_heartbeat_at' => $lastHeartbeat,
                'seconds_since_heartbeat' => $age,
                'threshold' => $threshold,
            ];
        }

        $anomalyKey = 'recovery:early_waf_heartbeat';
        $alreadyOpen = $this->isOpen($state, $anomalyKey);
        $type = !$active ? 'early_waf_inactive' : ($lastHeartbeat !== '' ? 'early_waf_heartbeat_stale' : 'early_waf_heartbeat_missing');
        $message = !$active
            ? 'Early WAF helper is installed but PHP is not prepending it'
            : ($lastHeartbeat !== '' ? 'Early WAF heartbeat is stale' : 'Early WAF helper has not produced a heartbeat');

        $state['anomalies'][$anomalyKey] = [
            'status' => 'open',
            'type' => $type,
            'source' => 'recovery',
            'severity' => 'warning',
            'message' => $message,
            'opened_at' => (string) ($state['anomalies'][$anomalyKey]['opened_at'] ?? gmdate('c')),
            'updated_at' => gmdate('c'),
            'last_heartbeat_at' => $lastHeartbeat,
            'seconds_since_heartbeat' => $age,
            'threshold' => $threshold,
            'configured_value' => $configured,
        ];
        $repository->saveStateBranches($state, ['recovery'], ['recovery:']);

        if (!$alreadyOpen) {
            $notify('warning', 'pulse.early_waf_anomaly', [
                'type' => $type,
                'last_heartbeat_at' => $lastHeartbeat,
                'seconds_since_heartbeat' => $age,
                'threshold' => $threshold,
            ]);
        }

        return [
            'status' => $type,
            'opened' => $alreadyOpen ? 0 : 1,
            'last_heartbeat_at' => $lastHeartbeat,
            'seconds_since_heartbeat' => $age,
            'threshold' => $threshold,
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private function recoveryStatus(): array
    {
        if ($this->statusProvider !== null) {
            $status = call_user_func($this->statusProvider);

            return is_array($status) ? $status : [];
        }

        if (!class_exists('\\ShieldXRecovery\\RecoveryInstaller')) {
            return [];
        }

        $status = \ShieldXRecovery\RecoveryInstaller::fromWordPress()->status();

        return is_array($status) ? $status : [];
    }

    /**
     * @param array<string,mixed> $state
     * @param callable(string,string,array<string,mixed>):void $notify
     */
    private function recover(array &$state, callable $notify, string $lastHeartbeat, int $age, int $threshold): void
    {
        $anomalyKey = 'recovery:early_waf_heartbeat';
        if (!$this->isOpen($state, $anomalyKey)) {
            return;
        }

        $state['anomalies'][$anomalyKey]['status'] = 'recovered';
        $state['anomalies'][$anomalyKey]['recovered_at'] = gmdate('c');
        $state['anomalies'][$anomalyKey]['updated_at'] = gmdate('c');
        $notify('info', 'pulse.early_waf_recovered', [
            'type' => 'early_waf_heartbeat',
            'last_heartbeat_at' => $lastHeartbeat,
            'seconds_since_heartbeat' => $age,
            'threshold' => $threshold,
        ]);
    }

    /**
     * @param array<string,mixed> $state
     */
    private function isOpen(array $state, string $anomalyKey): bool
    {
        return isset($state['anomalies'][$anomalyKey])
            && is_array($state['anomalies'][$anomalyKey])
            && (string) ($state['anomalies'][$anomalyKey]['status'] ?? '') === 'open';
    }

    /**
     * @param array<string,mixed> $status
     * @return array<string,mixed>
     */
    private function saveStatus(PulseSettings $settings, PulseRepository $repository, array $status, string $forcedStatus = ''): array
    {
        $threshold = max(300, $settings->cronExpectedIntervalSeconds() + 300);
        $lastHeartbeat = (string) ($status['early_waf_last_heartbeat_at'] ?? '');
        $heartbeatAt = $lastHeartbeat !== '' ? strtotime($lastHeartbeat) : false;
        $age = $heartbeatAt ? max(0, time() - (int) $heartbeatAt) : 0;
        $active = !empty($status['early_waf_active']);
        $healthy = $active && $heartbeatAt && $age <= $threshold;
        $snapshotStatus = $forcedStatus !== '' ? $forcedStatus : ($healthy ? 'healthy' : ($active ? 'heartbeat_missing' : 'inactive'));

        $snapshot = [
            'installed' => !empty($status['early_waf_installed']),
            'active' => $active,
            'configured_value' => (string) ($status['early_waf_configured_value'] ?? ''),
            'last_heartbeat_at' => $lastHeartbeat,
            'seconds_since_heartbeat' => $age,
            'threshold' => $threshold,
            'last_path' => (string) ($status['early_waf_last_heartbeat_path'] ?? ''),
            'status' => $snapshotStatus,
        ];

        $state = $repository->readState();
        if (!isset($state['recovery']) || !is_array($state['recovery'])) {
            $state['recovery'] = [];
        }

        $state['recovery']['early_waf'] = $snapshot;
        $repository->saveStateBranches($state, ['recovery'], ['recovery:']);

        return $snapshot;
    }

    private function saveUnavailable(PulseRepository $repository): void
    {
        $state = $repository->readState();
        if (!isset($state['recovery']) || !is_array($state['recovery'])) {
            $state['recovery'] = [];
        }

        $state['recovery']['early_waf'] = [
            'installed' => false,
            'active' => false,
            'configured_value' => '',
            'last_heartbeat_at' => '',
            'seconds_since_heartbeat' => 0,
            'threshold' => 300,
            'last_path' => '',
            'status' => 'unavailable',
        ];
        $repository->saveStateBranches($state, ['recovery'], ['recovery:']);
    }
}
