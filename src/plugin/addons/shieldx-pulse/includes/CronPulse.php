<?php

declare(strict_types=1);

namespace ShieldXPulse;

defined('ABSPATH') || exit;

final class CronPulse
{
    public function recordHeartbeat(PulseSettings $settings, PulseRepository $repository): void
    {
        if (!$settings->enabled() || !$settings->cronEnabled()) {
            return;
        }

        $repository->recordCronHeartbeat(time());
    }

    /**
     * @param callable(string,string,array<string,mixed>):void $notify
     * @return array<string,mixed>
     */
    public function analyze(PulseSettings $settings, PulseRepository $repository, callable $notify): array
    {
        if (!$settings->cronEnabled()) {
            return ['status' => 'disabled', 'opened' => 0];
        }

        $state = $repository->readState();
        if (!isset($state['cron']) || !is_array($state['cron'])) {
            $state['cron'] = [];
        }

        $now = time();
        $threshold = $settings->cronMissedAfterSeconds();
        $lastHeartbeat = (string) ($state['cron']['last_heartbeat_at'] ?? '');
        $lastHeartbeatAt = $lastHeartbeat !== '' ? strtotime($lastHeartbeat) : false;
        $monitorStartedAt = (string) ($state['cron']['monitor_started_at'] ?? '');
        if ($monitorStartedAt === '') {
            $monitorStartedAt = gmdate('c', $now);
            $state['cron']['monitor_started_at'] = $monitorStartedAt;
        }

        $referenceAt = $lastHeartbeatAt ?: strtotime($monitorStartedAt);
        if (!$referenceAt) {
            $referenceAt = $now;
        }

        $age = max(0, $now - (int) $referenceAt);
        if ($age <= $threshold) {
            $state['cron']['last_status'] = $lastHeartbeatAt ? 'healthy' : 'watching';
            $this->recover($state, $notify, $lastHeartbeat, $age, $threshold);
            $repository->saveStateBranches($state, ['cron'], ['cron:']);

            return [
                'status' => $lastHeartbeatAt ? 'completed' : 'watching',
                'opened' => 0,
                'seconds_since_heartbeat' => $age,
                'threshold' => $threshold,
            ];
        }

        $anomalyKey = 'cron:wp_cron_pending_visit';
        $alreadyOpen = $this->isOpen($state, $anomalyKey);
        $state['cron']['last_status'] = 'pending_visit';
        $state['anomalies'][$anomalyKey] = [
            'status' => 'open',
            'type' => 'cron_pending_visit',
            'source' => 'cron',
            'severity' => 'info',
            'message' => 'WordPress cron is waiting for traffic to run pending work',
            'opened_at' => (string) ($state['anomalies'][$anomalyKey]['opened_at'] ?? gmdate('c', $now)),
            'updated_at' => gmdate('c', $now),
            'last_heartbeat_at' => $lastHeartbeat,
            'seconds_since_heartbeat' => $age,
            'threshold' => $threshold,
        ];
        $repository->saveStateBranches($state, ['cron'], ['cron:']);

        if (!$alreadyOpen) {
            $notify('warning', 'pulse.cron_anomaly', [
                'type' => 'cron_pending_visit',
                'last_heartbeat_at' => $lastHeartbeat,
                'seconds_since_heartbeat' => $age,
                'threshold' => $threshold,
            ]);
        }

        return [
            'status' => 'completed',
            'opened' => $alreadyOpen ? 0 : 1,
            'seconds_since_heartbeat' => $age,
            'threshold' => $threshold,
        ];
    }

    /**
     * @param array<string,mixed> $state
     * @param callable(string,string,array<string,mixed>):void $notify
     */
    private function recover(array &$state, callable $notify, string $lastHeartbeat, int $age, int $threshold): void
    {
        $anomalyKey = 'cron:wp_cron_pending_visit';
        if (!$this->isOpen($state, $anomalyKey)) {
            return;
        }

        $state['anomalies'][$anomalyKey]['status'] = 'recovered';
        $state['anomalies'][$anomalyKey]['recovered_at'] = gmdate('c');
        $state['anomalies'][$anomalyKey]['updated_at'] = gmdate('c');
        $notify('info', 'pulse.cron_recovered', [
            'type' => 'cron_pending_visit',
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
}
