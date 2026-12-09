<?php

declare(strict_types=1);

// Isolated tests only: this deliberately does not prove a real host drain.
use ShieldX\Maintenance\BackupCatalogActivationGuard;
use ShieldX\Maintenance\BackupCatalogDrainLease;
use ShieldX\Maintenance\BackupCatalogDrainProvider;
use ShieldX\Maintenance\ExperimentalBackupCatalog;

if (!defined('SHIELDX_V3_DEPLOYMENT_FINGERPRINT')) { define('SHIELDX_V3_DEPLOYMENT_FINGERPRINT', hash('sha256', 'fixture-deployment')); }

function shieldx_fixture_catalog_drain(ExperimentalBackupCatalog $catalog, array $overrides = []): BackupCatalogActivationGuard
{
    $identity = $catalog->activationIdentity();
    $key = 'fixture-only-host-attestation-key-123456789';
    $proof = ['format' => 'shieldx-catalog-drain-v1', 'scope' => $identity['scope'], 'deployment' => $identity['deployment'],
        'barrier' => str_repeat('a', 64), 'nonce' => str_repeat('b', 64), 'issued_at' => time(), 'expires_at' => time() + 60];
    $proof = array_replace($proof, $overrides);
    $parts = [$proof['format'], $proof['scope'], $proof['deployment'], $proof['barrier'], $proof['nonce'], $proof['issued_at'], $proof['expires_at']];
    $proof['hmac'] = hash_hmac('sha256', implode("\0", $parts), $key);
    $lease = new class($proof) implements BackupCatalogDrainLease {
        private $proof;
        public function __construct(array $proof) { $this->proof = $proof; }
        public function attestation(): array { return $this->proof; }
        public function assertHeld(): void {}
    };
    $provider = new class($lease) implements BackupCatalogDrainProvider {
        private $lease;
        public function __construct(BackupCatalogDrainLease $lease) { $this->lease = $lease; }
        public function withWriterDrain(callable $operation) { return $operation($this->lease); }
    };
    return new BackupCatalogActivationGuard($provider, $key, $identity['scope'], $identity['deployment']);
}
