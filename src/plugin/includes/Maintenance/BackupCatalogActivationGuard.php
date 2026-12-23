<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Verifies a short-lived host attestation while its independently held lease is active. */
final class BackupCatalogActivationGuard
{
    private $provider;
    private $hostKey;
    private $scope;
    private $deployment;

    public function __construct(BackupCatalogDrainProvider $provider, string $hostKey, string $scope, string $deployment)
    {
        if (strlen($hostKey) < 32 || preg_match('/^[a-f0-9]{64}$/D', $scope) !== 1
            || preg_match('/^[a-f0-9]{64}$/D', $deployment) !== 1) {
            throw new \InvalidArgumentException('The host activation verification configuration is invalid.');
        }
        $this->provider = $provider;
        $this->hostKey = $hostKey;
        $this->scope = $scope;
        $this->deployment = $deployment;
    }

    /** @return mixed */
    public function withVerifiedDrain(string $scope, string $deployment, callable $operation)
    {
        if (!hash_equals($this->scope, $scope) || !hash_equals($this->deployment, $deployment)) {
            throw new \RuntimeException('The host writer-drain proof belongs to another site or deployment.');
        }
        $calls = 0;
        $completed = false;
        $result = null;
        $this->provider->withWriterDrain(function (BackupCatalogDrainLease $lease) use ($operation, &$calls, &$completed, &$result) {
            $calls++;
            if ($calls !== 1) { throw new \RuntimeException('The host writer-drain provider invoked activation more than once.'); }
            $lease->assertHeld();
            $proof = $lease->attestation();
            $now = time();
            if (count($proof) !== 8 || ($proof['format'] ?? '') !== 'shieldx-catalog-drain-v1'
                || ($proof['scope'] ?? '') !== $this->scope || ($proof['deployment'] ?? '') !== $this->deployment
                || !is_string($proof['barrier'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $proof['barrier']) !== 1
                || !is_string($proof['nonce'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $proof['nonce']) !== 1
                || !is_int($proof['issued_at'] ?? null) || !is_int($proof['expires_at'] ?? null)
                || $proof['issued_at'] > $now + 5 || $proof['expires_at'] <= $now
                || $proof['expires_at'] - $proof['issued_at'] > 120 || $proof['expires_at'] <= $proof['issued_at']
                || !is_string($proof['hmac'] ?? null) || !hash_equals($this->sign($proof), $proof['hmac'])) {
                throw new \RuntimeException('The host writer-drain attestation could not be verified.');
            }
            $lease->assertHeld();
            $result = $operation();
            $lease->assertHeld();
            if (time() >= $proof['expires_at']) { throw new \RuntimeException('The host writer-drain attestation expired during activation.'); }
            $completed = true;
            return $result;
        });
        if ($calls !== 1 || !$completed) { throw new \RuntimeException('The host writer-drain operation did not complete.'); }
        return $result;
    }

    /** @param array<string,mixed> $proof */
    private function sign(array $proof): string
    {
        $parts = [$proof['format'] ?? '', $proof['scope'] ?? '', $proof['deployment'] ?? '', $proof['barrier'] ?? '',
            $proof['nonce'] ?? '', $proof['issued_at'] ?? '', $proof['expires_at'] ?? ''];
        return hash_hmac('sha256', implode("\0", $parts), $this->hostKey);
    }
}
