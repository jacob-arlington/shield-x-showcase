<?php

declare(strict_types=1);

namespace ShieldXPulse;

defined('ABSPATH') || exit;

final class MailPulse
{
    /** @var int */
    private static $pendingAttempts = 0;

    /**
     * @param mixed $mail
     */
    public function recordAttempt(PulseSettings $settings, PulseRepository $repository, $mail)
    {
        unset($repository);
        if (!$settings->enabled() || !$settings->mailEnabled()) {
            return $mail;
        }

        self::$pendingAttempts++;

        return $mail;
    }

    /**
     * @param mixed $preempt
     * @param mixed $mail
     * @return mixed
     */
    public function recordPreemptedMail(PulseSettings $settings, PulseRepository $repository, $preempt, $mail)
    {
        unset($mail);
        if (!is_bool($preempt)) {
            return $preempt;
        }

        $attempted = $this->consumePendingAttempt();
        if (!$settings->enabled() || !$settings->mailEnabled()) {
            return $preempt;
        }

        $repository->recordMailSample([
            'time' => time(),
            'attempted' => $attempted,
            'succeeded' => $preempt ? 1 : 0,
            'failed' => $preempt ? 0 : 1,
            'preempted' => 1,
        ]);

        return $preempt;
    }

    /**
     * @param mixed $mail
     */
    public function recordSuccess(PulseSettings $settings, PulseRepository $repository, $mail): void
    {
        $attempted = $this->consumePendingAttempt();
        unset($mail);
        if (!$settings->enabled() || !$settings->mailEnabled()) {
            return;
        }

        $repository->recordMailSample([
            'time' => time(),
            'attempted' => $attempted,
            'succeeded' => 1,
        ]);
    }

    /**
     * @param mixed $error
     */
    public function recordFailure(PulseSettings $settings, PulseRepository $repository, $error): void
    {
        $attempted = $this->consumePendingAttempt();
        if (!$settings->enabled() || !$settings->mailEnabled()) {
            return;
        }

        $code = '';
        if (is_object($error) && method_exists($error, 'get_error_code')) {
            $code = (string) $error->get_error_code();
        }

        $repository->recordMailSample([
            'time' => time(),
            'attempted' => $attempted,
            'failed' => 1,
            'error_code' => $this->sanitizeCounterKey($code !== '' ? $code : 'wp_mail_failed'),
        ]);
    }

    public function flushPendingAttempts(PulseSettings $settings, PulseRepository $repository): void
    {
        $attempted = self::$pendingAttempts;
        self::$pendingAttempts = 0;
        if ($attempted <= 0 || !$settings->enabled() || !$settings->mailEnabled()) {
            return;
        }

        $repository->recordMailSample([
            'time' => time(),
            'attempted' => $attempted,
        ]);
    }

    /**
     * @param callable(string,string,array<string,mixed>):void $notify
     * @return array<string,mixed>
     */
    public function analyze(PulseSettings $settings, PulseRepository $repository, callable $notify): array
    {
        if (!$settings->mailEnabled()) {
            return ['status' => 'disabled', 'opened' => 0];
        }

        $state = $repository->readState();
        $hours = isset($state['mail']['hours']) && is_array($state['mail']['hours']) ? $state['mail']['hours'] : [];
        $currentHour = gmdate('Y-m-d H:00', time() - 3600);
        if (!isset($hours[$currentHour]) || !is_array($hours[$currentHour])) {
            return ['status' => 'no_completed_hour', 'opened' => 0];
        }

        $bucket = $hours[$currentHour];
        $previous = $this->previousBuckets($hours, $currentHour);
        $opened = 0;
        $opened += $this->analyzeDeliveryFailure($settings, $state, $bucket, $currentHour, $notify);
        $opened += $this->analyzeVolumeSurge($settings, $state, $bucket, $previous, $currentHour, $notify);
        $repository->saveStateBranches($state, ['mail'], ['mail:']);

        return ['status' => 'completed', 'opened' => $opened];
    }

    /**
     * @param array<string,mixed> $state
     * @param array<string,mixed> $bucket
     * @param callable(string,string,array<string,mixed>):void $notify
     */
    private function analyzeDeliveryFailure(PulseSettings $settings, array &$state, array $bucket, string $hour, callable $notify): int
    {
        $attempts = (int) ($bucket['attempted'] ?? 0);
        $failures = (int) ($bucket['failed'] ?? 0);
        $successes = (int) ($bucket['succeeded'] ?? 0);
        $rate = $attempts > 0 ? (int) floor(($failures / max(1, $attempts)) * 100) : 0;
        $threshold = $settings->mailFailureRatePercent();
        $anomalyKey = 'mail:delivery_failure';
        $abnormal = $failures > 0 && ($successes === 0 || $rate >= $threshold);

        if (!$abnormal) {
            $this->recover($state, $anomalyKey, 'mail_delivery_failure', $hour, $notify);
            return 0;
        }

        $alreadyOpen = $this->isOpen($state, $anomalyKey);
        $state['anomalies'][$anomalyKey] = [
            'status' => 'open',
            'type' => 'mail_delivery_failure',
            'source' => 'mail',
            'severity' => $successes === 0 ? 'critical' : 'warning',
            'message' => $successes === 0 ? 'WordPress mail is not sending' : 'WordPress mail failures increased',
            'opened_at' => (string) ($state['anomalies'][$anomalyKey]['opened_at'] ?? gmdate('c')),
            'updated_at' => gmdate('c'),
            'hour' => $hour,
            'attempted' => $attempts,
            'succeeded' => $successes,
            'failed' => $failures,
            'failure_rate' => $rate,
            'threshold' => $threshold,
        ];

        if ($alreadyOpen) {
            return 0;
        }

        $notify($successes === 0 ? 'critical' : 'warning', 'pulse.mail_anomaly', [
            'type' => 'mail_delivery_failure',
            'hour' => $hour,
            'attempted' => $attempts,
            'succeeded' => $successes,
            'failed' => $failures,
            'failure_rate' => $rate,
            'threshold' => $threshold,
        ]);

        return 1;
    }

    /**
     * @param array<string,mixed> $state
     * @param array<string,mixed> $bucket
     * @param array<int,array<string,mixed>> $previous
     * @param callable(string,string,array<string,mixed>):void $notify
     */
    private function analyzeVolumeSurge(PulseSettings $settings, array &$state, array $bucket, array $previous, string $hour, callable $notify): int
    {
        $attempts = (int) ($bucket['attempted'] ?? 0);
        $baseline = max(1, $this->median($previous, 'attempted'));
        $threshold = max($settings->mailSurgeMinAttempts(), (int) ceil($baseline * $settings->mailSurgeMultiplier()));
        $anomalyKey = 'mail:volume_surge';

        if ($attempts < $threshold) {
            unset($state['mail']['pending']['volume_surge']);
            $this->recover($state, $anomalyKey, 'mail_volume_surge', $hour, $notify);
            return 0;
        }

        $pending = isset($state['mail']['pending']['volume_surge']) && is_array($state['mail']['pending']['volume_surge'])
            ? $state['mail']['pending']['volume_surge']
            : ['count' => 0];
        $pending['count'] = (int) ($pending['count'] ?? 0) + 1;
        $pending['updated_at'] = gmdate('c');
        $state['mail']['pending']['volume_surge'] = $pending;
        if ((int) $pending['count'] < 2) {
            return 0;
        }

        $alreadyOpen = $this->isOpen($state, $anomalyKey);
        $state['anomalies'][$anomalyKey] = [
            'status' => 'open',
            'type' => 'mail_volume_surge',
            'source' => 'mail',
            'severity' => 'warning',
            'message' => 'WordPress sent unusually many emails',
            'opened_at' => (string) ($state['anomalies'][$anomalyKey]['opened_at'] ?? gmdate('c')),
            'updated_at' => gmdate('c'),
            'hour' => $hour,
            'value' => $attempts,
            'baseline' => $baseline,
            'threshold' => $threshold,
        ];

        if ($alreadyOpen) {
            return 0;
        }

        $notify('warning', 'pulse.mail_anomaly', [
            'type' => 'mail_volume_surge',
            'hour' => $hour,
            'value' => $attempts,
            'baseline' => $baseline,
            'threshold' => $threshold,
        ]);

        return 1;
    }

    /**
     * @param array<string,mixed> $state
     * @param callable(string,string,array<string,mixed>):void $notify
     */
    private function recover(array &$state, string $anomalyKey, string $type, string $hour, callable $notify): void
    {
        if (!$this->isOpen($state, $anomalyKey)) {
            return;
        }

        $state['anomalies'][$anomalyKey]['status'] = 'recovered';
        $state['anomalies'][$anomalyKey]['recovered_at'] = gmdate('c');
        $state['anomalies'][$anomalyKey]['updated_at'] = gmdate('c');
        $notify('info', 'pulse.mail_recovered', ['type' => $type, 'hour' => $hour]);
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
     * @param array<string,mixed> $hours
     * @return array<int,array<string,mixed>>
     */
    private function previousBuckets(array $hours, string $currentHour): array
    {
        $previous = [];
        foreach ($hours as $hour => $bucket) {
            if ((string) $hour >= $currentHour || !is_array($bucket)) {
                continue;
            }

            $previous[] = $bucket;
        }

        return array_slice($previous, -72);
    }

    /**
     * @param array<int,array<string,mixed>> $buckets
     */
    private function median(array $buckets, string $field): int
    {
        $values = [];
        foreach ($buckets as $bucket) {
            $values[] = (int) ($bucket[$field] ?? 0);
        }

        sort($values);
        $count = count($values);
        if ($count === 0) {
            return 1;
        }

        return (int) $values[(int) floor(($count - 1) / 2)];
    }

    private function sanitizeCounterKey(string $key): string
    {
        $key = strtolower(preg_replace('/[^a-z0-9_.-]/i', '', $key) ?: '');

        return $key !== '' ? substr($key, 0, 80) : 'unknown';
    }

    private function consumePendingAttempt(): int
    {
        if (self::$pendingAttempts <= 0) {
            return 0;
        }

        self::$pendingAttempts--;

        return 1;
    }
}
