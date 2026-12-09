<?php

declare(strict_types=1);

namespace ShieldXRecoveryRuntime;

/** Private, durable interlock shared by isolated recovery and targeted changes. */
final class TargetedQuarantine
{
    private const FORMAT = 'shieldx-recovery-quarantine-v1';
    private $vault;
    private $secret;

    public function __construct(string $vault, string $secret, string $documentRoot = '', string $wordpressRoot = '')
    {
        $real = realpath($vault);
        if ($documentRoot === '' && isset($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT'])) {
            $documentRoot = $_SERVER['DOCUMENT_ROOT'];
        }
        if ($wordpressRoot === '' && defined('ABSPATH')) {
            $wordpressRoot = (string) constant('ABSPATH');
        }
        $documentRoot = $documentRoot !== '' ? realpath($documentRoot) : false;
        $wordpressRoot = $wordpressRoot !== '' ? realpath($wordpressRoot) : false;
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync') || !is_string($real)
            || !is_dir($real) || is_link($vault) || !is_string($documentRoot) || !is_dir($documentRoot)
            || !is_string($wordpressRoot) || !is_dir($wordpressRoot)
            || preg_match('/^[a-f0-9]{64}$/D', $secret) !== 1) {
            throw new \RuntimeException('Recovery quarantine is unavailable.');
        }
        $this->vault = rtrim(str_replace('\\', '/', $real), '/');
        $documentRoot = rtrim(str_replace('\\', '/', $documentRoot), '/');
        if ($documentRoot === '' || $this->vault === $documentRoot || strpos($this->vault . '/', $documentRoot . '/') === 0) {
            throw new \RuntimeException('Recovery quarantine must be outside the served document root.');
        }
        $wordpressRoot = rtrim(str_replace('\\', '/', $wordpressRoot), '/');
        if ($wordpressRoot === '' || $this->vault === $wordpressRoot || strpos($this->vault . '/', $wordpressRoot . '/') === 0) {
            throw new \RuntimeException('Recovery quarantine must be outside the WordPress root.');
        }
        $this->secret = $secret;
    }

    /** Explicit first-time initialization. A missing initialized state is never recreated. */
    public function initialize(): void
    {
        $this->locked(function (): void {
            $marker = $this->vault . '/.targeted-quarantine-initialized';
            $state = $this->vault . '/targeted-quarantine.json';
            if (file_exists($marker) || is_link($marker) || file_exists($state) || is_link($state)) {
                throw new \RuntimeException('Recovery quarantine was already initialized or is damaged.');
            }
            $this->syncPath(dirname($this->vault));
            $this->writeExclusive($marker, self::FORMAT . "\n");
            $this->writeState(['format' => self::FORMAT, 'lineage' => bin2hex(random_bytes(32)), 'active' => null]);
        });
    }

    /** Missing halves of an initialized guard are never treated as fresh storage. */
    public function initializationStatus(): string
    {
        return $this->locked(function (): string {
            $marker = $this->vault . '/.targeted-quarantine-initialized';
            $state = $this->vault . '/targeted-quarantine.json';
            $hasMarker = file_exists($marker) || is_link($marker);
            $hasState = file_exists($state) || is_link($state);
            if (!$hasMarker && !$hasState) {
                return 'uninitialized';
            }
            if (!$hasMarker || !$hasState) {
                throw new \RuntimeException('Recovery quarantine is partially initialized and requires review.');
            }
            $this->readState();
            return 'initialized';
        });
    }

    /** Hold the common lock until the protected mutation and its commit end. */
    public function withAllowed(callable $operation)
    {
        return $this->locked(function () use ($operation) {
            $state = $this->readState();
            if ($state['active'] !== null) {
                throw new \RuntimeException('Recovery quarantine is active; targeted changes require review.');
            }
            if ($this->recoveryMarkers() !== []) {
                throw new \RuntimeException('A Recovery job requires targeted restore point review.');
            }
            return $operation();
        });
    }

    /** Persist before any recovery mutation; never clear this automatically. */
    public function latch(string $jobId): void
    {
        if (preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $jobId) !== 1) {
            throw new \InvalidArgumentException('Recovery quarantine job identity is invalid.');
        }
        $this->locked(function () use ($jobId): void {
            $state = $this->readState();
            if ($state['active'] !== null && $state['active'] !== $jobId) {
                throw new \RuntimeException('Another recovery quarantine remains active.');
            }
            if ($state['active'] === null) {
                $state['active'] = $jobId;
                $this->writeState($state);
            }
        });
    }

    /** Latch before a broad mutation and retain the latch until verified reset. */
    public function withBroadMutation(string $jobId, callable $operation)
    {
        if (preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $jobId) !== 1) {
            throw new \InvalidArgumentException('Recovery quarantine job identity is invalid.');
        }
        return $this->locked(function () use ($jobId, $operation) {
            $state = $this->readState();
            if (($state['active'] !== null && $state['active'] !== $jobId) || $this->recoveryMarkers() !== []) {
                throw new \RuntimeException('Recovery quarantine is active; a broad mutation cannot start.');
            }
            if ($state['active'] === null) {
                $state['active'] = $jobId;
                $this->writeState($state);
            }
            return $operation();
        });
    }

    /** Hold the vault lock for emergency preparation even if quarantine state is corrupt. */
    public function withEmergencyPreparation(callable $operation)
    {
        return $this->locked($operation);
    }

    /** The verifier must prove all pre-reset receipts are invalid and all writes terminal. */
    public function reset(callable $verifyInvalidated): void
    {
        $this->locked(function () use ($verifyInvalidated): void {
            $state = $this->readState();
            $markers = $this->recoveryMarkers();
            if (($state['active'] === null && $markers === []) || $verifyInvalidated() !== true) {
                throw new \RuntimeException('Recovery quarantine cannot yet be reset.');
            }
            foreach ($markers as $marker) {
                if (is_link($marker) || !@unlink($marker)) {
                    throw new \RuntimeException('Recovery quarantine markers could not be cleared.');
                }
                $this->syncPath(dirname($marker));
            }
            $state['lineage'] = bin2hex(random_bytes(32));
            $state['active'] = null;
            $this->writeState($state);
        });
    }

    private function locked(callable $operation)
    {
        $path = $this->vault . '/.targeted-quarantine.lock';
        if (is_link($path) || !($handle = @fopen($path, 'c+b'))) {
            throw new \RuntimeException('Recovery quarantine lock is unavailable.');
        }
        try {
            if (!flock($handle, LOCK_EX | LOCK_NB)) {
                throw new \RuntimeException('Recovery quarantine is busy.');
            }
            $opened = fstat($handle);
            clearstatcache(true, $path);
            $linked = @lstat($path);
            if (is_link($path) || !is_array($opened) || !is_array($linked)
                || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']) {
                throw new \RuntimeException('Recovery quarantine lock changed.');
            }
            return $operation();
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    private function readState(): array
    {
        $marker = $this->vault . '/.targeted-quarantine-initialized';
        $path = $this->vault . '/targeted-quarantine.json';
        if (is_link($marker) || !is_file($marker) || @file_get_contents($marker) !== self::FORMAT . "\n"
            || is_link($path) || !is_file($path) || filesize($path) > 4096) {
            throw new \RuntimeException('Recovery quarantine state is missing or damaged.');
        }
        $bytes = file_get_contents($path);
        $data = is_string($bytes) ? json_decode($bytes, true) : null;
        if (!is_array($data) || !is_array($data['state'] ?? null) || !is_string($data['hmac'] ?? null)) {
            throw new \RuntimeException('Recovery quarantine state is invalid.');
        }
        $state = $data['state'];
        $encoded = json_encode($state, JSON_UNESCAPED_SLASHES);
        if (!is_string($encoded) || !hash_equals(hash_hmac('sha256', $encoded, $this->secret), $data['hmac'])
            || ($state['format'] ?? '') !== self::FORMAT || !is_string($state['lineage'] ?? null)
            || preg_match('/^[a-f0-9]{64}$/D', $state['lineage']) !== 1 || !array_key_exists('active', $state)
            || ($state['active'] !== null && (!is_string($state['active'])
                || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $state['active']) !== 1))) {
            throw new \RuntimeException('Recovery quarantine authentication failed.');
        }
        return $state;
    }

    private function writeState(array $state): void
    {
        $encoded = json_encode($state, JSON_UNESCAPED_SLASHES);
        if (!is_string($encoded)) {
            throw new \RuntimeException('Recovery quarantine cannot be encoded.');
        }
        $document = json_encode(['state' => $state, 'hmac' => hash_hmac('sha256', $encoded, $this->secret)], JSON_UNESCAPED_SLASHES);
        $temp = $this->vault . '/.targeted-quarantine-' . bin2hex(random_bytes(16));
        $this->writeExclusive($temp, (string) $document);
        $path = $this->vault . '/targeted-quarantine.json';
        if (is_link($path) || !@rename($temp, $path)) {
            @unlink($temp);
            throw new \RuntimeException('Recovery quarantine cannot be committed.');
        }
        $this->syncDirectory();
    }

    private function writeExclusive(string $path, string $bytes): void
    {
        $handle = @fopen($path, 'x+b');
        if (!$handle) {
            throw new \RuntimeException('Recovery quarantine cannot be created.');
        }
        try {
            if (!@chmod($path, 0600) || fwrite($handle, $bytes) !== strlen($bytes) || !fflush($handle) || !fsync($handle)) {
                throw new \RuntimeException('Recovery quarantine cannot be synchronized.');
            }
        } finally {
            fclose($handle);
        }
        $this->syncDirectory();
    }

    private function syncDirectory(): void
    {
        $this->syncPath($this->vault);
    }

    /** @return array<int,string> */
    private function recoveryMarkers(): array
    {
        $jobs = $this->vault . '/jobs';
        if (!file_exists($jobs)) {
            return [];
        }
        if (is_link($jobs) || !is_dir($jobs) || !is_readable($jobs)) {
            throw new \RuntimeException('Recovery jobs cannot be inspected.');
        }
        $entries = @scandir($jobs);
        if (!is_array($entries)) {
            throw new \RuntimeException('Recovery jobs cannot be inspected.');
        }
        $markers = [];
        foreach ($entries as $entry) {
            if (preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $entry) !== 1) {
                continue;
            }
            $directory = $jobs . '/' . $entry;
            if (is_link($directory) || !is_dir($directory) || !is_readable($directory)) {
                throw new \RuntimeException('A Recovery job cannot be inspected.');
            }
            $marker = $directory . '/targeted-quarantine-required';
            if (file_exists($marker) || is_link($marker)) {
                $markers[] = $marker;
            }
        }
        return $markers;
    }

    private function syncPath(string $path): void
    {
        $handle = @fopen($path, 'r');
        if (!$handle) {
            throw new \RuntimeException('Recovery vault cannot be synchronized.');
        }
        try {
            if (!fsync($handle)) {
                throw new \RuntimeException('Recovery vault cannot be synchronized.');
            }
        } finally {
            fclose($handle);
        }
    }
}
