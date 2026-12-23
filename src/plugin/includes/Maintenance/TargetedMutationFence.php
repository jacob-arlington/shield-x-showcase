<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- The durable mutation fence coordinates concurrent writers through local advisory locks, private modes, and synced atomic replacement.

use ShieldX\Storage\FileStorage;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\PrivateStoragePath;

/**
 * A private, durable fence for cooperating targeted-option writers.
 *
 * The fence directory must be excluded from all database and site-file restores.
 * This cannot detect an external rollback of the fence itself or uncoordinated SQL.
 * The lock inode must not be removed or replaced, and all protected writers must
 * hold this lock until their database transaction has committed. A durable long
 * mutation lease prevents cooperating writers between separate requests.
 */
final class TargetedMutationFence
{
    private const FORMAT = 'shieldx-targeted-mutation-fence-v1';
    private const MAX_BYTES = 4096;

    /** @var bool Request-local proof that the broad Recovery lock is currently held. */
    private static $broadRecoveryOwned = false;
    /** @var bool */
    private static $emergencyPreparationOwned = false;

    /** @var FileStorage */
    private $storage;
    /** @var string */
    private $scope;
    /** @var string */
    private $key;
    /** @var string */
    private $siteRoot;
    /** @var string */
    private $documentRoot;

    public function __construct(FileStorage $storage, string $siteRoot, string $siteScope, string $key, string $documentRoot = '')
    {
        $resolved = realpath($siteRoot);
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync') || !CryptoBox::isAvailable()
            || !is_string($resolved) || !is_dir($resolved) || is_link($siteRoot)
            || $siteScope === '' || strlen($siteScope) > 1024 || $key === '') {
            throw new \RuntimeException('A durable targeted mutation fence is unavailable.');
        }
        $this->siteRoot = rtrim(str_replace('\\', '/', $resolved), '/');
        if ($this->siteRoot === '') {
            throw new \RuntimeException('A durable targeted mutation fence is unavailable.');
        }
        $this->storage = $storage;
        $served = $documentRoot === '' ? '' : realpath($documentRoot);
        if ($documentRoot !== '' && (!is_string($served) || !is_dir($served) || $served === '/')) {
            throw new \RuntimeException('The served document root cannot be verified.');
        }
        $this->documentRoot = is_string($served) ? rtrim(str_replace('\\', '/', $served), '/') : '';
        $this->key = $key;
        $this->scope = hash_hmac('sha256', self::FORMAT . "\0" . $this->siteRoot . "\0" . $siteScope, $key);
    }

    /** The caller must explicitly initialize an unused fence; never reset a missing fence automatically. */
    public static function fromWordPress(): self
    {
        global $wpdb;
        if (!defined('DB_NAME') || !is_object($wpdb) || !is_string($wpdb->options ?? null)
            || $wpdb->options === '' || !function_exists('wp_salt') || !function_exists('get_current_blog_id')) {
            throw new \RuntimeException('A durable targeted mutation fence is unavailable.');
        }
        $scope = serialize([(string) constant('DB_NAME'), $wpdb->options, (int) get_current_blog_id()]);
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- The host directory is verified with realpath on the next line.
        $documentRoot = isset($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT']) ? $_SERVER['DOCUMENT_ROOT'] : '';
        if ($documentRoot === '' || !is_string(realpath($documentRoot))) {
            throw new \RuntimeException('The served document root cannot be verified.');
        }
        return new self(FileStorage::fromWordPress(), ABSPATH, $scope, (string) wp_salt('auth'), $documentRoot);
    }

    /** Hold the independent Recovery-vault quarantine lock through a guarded operation. */
    public static function withRecoveryQuarantine(callable $operation)
    {
        return self::recoveryQuarantine()->withAllowed($operation);
    }

    /** A broad restore retains its quarantine until independently verified reset. */
    public static function withRecoveryBroadMutation(callable $operation, string $jobId = '')
    {
        if (self::$broadRecoveryOwned) {
            throw new \RuntimeException('A nested broad Recovery operation is not supported.');
        }
        if ($jobId === '') {
            $jobId = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
        }
        return self::recoveryQuarantine()->withBroadMutation($jobId, static function () use ($operation) {
            self::$broadRecoveryOwned = true;
            try { return $operation(); }
            finally { self::$broadRecoveryOwned = false; }
        });
    }

    /** Require the currently-held broad guard without acquiring it recursively. */
    public static function requireRecoveryBroadMutation(): void
    {
        if (!self::$broadRecoveryOwned) {
            throw new \RuntimeException('The owned broad Recovery quarantine is required.');
        }
    }

    /** An emergency caller may continue even if durable quarantine cannot be established. */
    public static function withEmergencyPreparation(callable $operation): array
    {
        if (self::$broadRecoveryOwned || self::$emergencyPreparationOwned) {
            throw new \RuntimeException('A nested Recovery preparation is not supported.');
        }
        $warning = '';
        try { $jobId = 'job-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16)); }
        catch (\Throwable $error) { $jobId = ''; }
        try {
            if ($jobId === '') { throw new \RuntimeException('A recovery preparation identity is unavailable.'); }
            self::writeEmergencyPreparationMarker($jobId);
        } catch (\Throwable $error) {
            $warning = 'Recovery preparation protection could not be synchronized. Targeted restore points require manual review.';
        }
        try {
            $guard = self::recoveryQuarantine();
            if ($jobId === '') { throw new \RuntimeException('A recovery preparation identity is unavailable.'); }
            $guard->latch($jobId);
        } catch (\Throwable $error) {
            $guard = null;
            $warning = 'Recovery preparation could not confirm its quarantine. An in-flight change may still be running; review targeted restore points.';
        }
        $invoked = false;
        $invoke = static function () use (&$invoked, $operation) {
            $invoked = true;
            self::$emergencyPreparationOwned = true;
            try { return $operation(); }
            finally { self::$emergencyPreparationOwned = false; }
        };
        try {
            if ($guard === null) { throw new \RuntimeException('The Recovery quarantine is unavailable.'); }
            $value = $guard->withEmergencyPreparation($invoke);
        } catch (\Throwable $error) {
            if ($invoked) { throw $error; }
            $warning = 'Recovery preparation could not coordinate with an active or unavailable quarantine. An in-flight change may still be running; review targeted restore points.';
            $value = $invoke();
        }
        return ['result' => $value, 'warning' => $warning];
    }

    /** Require either an owned ordinary broad guard or explicit emergency preparation. */
    public static function requireRecoveryPreparation(): void
    {
        if (!self::$broadRecoveryOwned && !self::$emergencyPreparationOwned) {
            throw new \RuntimeException('An owned Recovery preparation context is required.');
        }
    }

    /** True only while the current request is executing the emergency callback. */
    public static function inEmergencyPreparation(): bool
    {
        return self::$emergencyPreparationOwned;
    }

    private static function writeEmergencyPreparationMarker(string $jobId): void
    {
        if (!class_exists('ShieldXRecovery\\RecoveryRepository') || !defined('ABSPATH') || !function_exists('fsync')) {
            throw new \RuntimeException('The Recovery preparation marker is unavailable.');
        }
        $vault = \ShieldXRecovery\RecoveryRepository::fromWordPress()->vaultDir();
        PrivateStoragePath::assertOutsideServedRoot($vault);
        if (is_link($vault) || !is_dir($vault)) { throw new \RuntimeException('The Recovery vault is unavailable.'); }
        $jobs = rtrim($vault, '/\\') . '/jobs';
        if (is_link($jobs) || (!is_dir($jobs) && !@mkdir($jobs, 0700))) {
            throw new \RuntimeException('The Recovery jobs directory is unavailable.');
        }
        $job = $jobs . '/' . $jobId;
        if (!@mkdir($job, 0700) || is_link($job)) { throw new \RuntimeException('The Recovery preparation marker directory is unavailable.'); }
        $path = $job . '/targeted-quarantine-required';
        $handle = @fopen($path, 'x+b');
        if (!is_resource($handle)) { throw new \RuntimeException('The Recovery preparation marker is unavailable.'); }
        try {
            $contents = "targeted-recovery-preparation-review-required\n";
            if (!@chmod($path, 0600) || fwrite($handle, $contents) !== strlen($contents) || !fflush($handle) || !fsync($handle)) {
                throw new \RuntimeException('The Recovery preparation marker could not be synchronized.');
            }
        } finally { fclose($handle); }
        foreach ([$job, $jobs, $vault] as $directory) {
            $dir = @fopen($directory, 'r');
            if (!is_resource($dir)) { throw new \RuntimeException('The Recovery preparation directory is unavailable.'); }
            try { if (!fsync($dir)) { throw new \RuntimeException('The Recovery preparation directory could not be synchronized.'); } }
            finally { fclose($dir); }
        }
    }

    private static function recoveryQuarantine(): \ShieldXRecoveryRuntime\TargetedQuarantine
    {
        if (!defined('SHIELDX_RECOVERY_DIR') || !class_exists('ShieldXRecovery\\RecoveryRepository')) {
            throw new \RuntimeException('Recovery quarantine is unavailable; targeted changes are disabled.');
        }
        $template = rtrim((string) constant('SHIELDX_RECOVERY_DIR'), '/\\') . '/templates/bin/targeted-quarantine.php.tpl';
        if (!is_file($template) || is_link($template)) {
            throw new \RuntimeException('Recovery quarantine is unavailable; targeted changes are disabled.');
        }
        require_once $template;
        $repository = \ShieldXRecovery\RecoveryRepository::fromWordPress();
        return new \ShieldXRecoveryRuntime\TargetedQuarantine($repository->vaultDir(), $repository->secret());
    }

    /** Explicit initialization uses a fresh lineage, never an old epoch. @return array{lineage:string,epoch:int} */
    public function initialize(): array
    {
        return $this->locked(true, function (string $root): array {
            $path = $this->statePath($root);
            $marker = $this->markerPath($root);
            if (file_exists($path) || is_link($path) || file_exists($marker) || is_link($marker)) {
                throw new \RuntimeException('The targeted mutation fence already exists.');
            }
            $base = realpath($this->storage->baseDir());
            if (!is_string($base)) {
                throw new \RuntimeException('The targeted mutation fence storage root is unavailable.');
            }
            $this->syncDirectory(dirname($root));
            $this->syncDirectory($base);
            $this->syncDirectory(dirname($base));
            $this->createMarker($root);
            $state = ['format' => self::FORMAT, 'scope' => $this->scope, 'lineage' => bin2hex(random_bytes(32)), 'epoch' => 1, 'active' => null, 'emergency' => null];
            $this->persist($root, $state);
            return $this->publicState($state);
        });
    }

    /** Distinguish unused storage from an authenticated existing fence; partial state fails closed. */
    public function initializationStatus(): string
    {
        return $this->locked(true, function (string $root): string {
            $path = $this->statePath($root);
            $marker = $this->markerPath($root);
            $hasState = file_exists($path) || is_link($path);
            $hasMarker = file_exists($marker) || is_link($marker);
            if (!$hasState && !$hasMarker) {
                return 'uninitialized';
            }
            if (!$hasState || !$hasMarker) {
                throw new \RuntimeException('The targeted mutation fence is partially initialized and requires review.');
            }
            $this->read($root);
            return 'initialized';
        });
    }

    /** Administrator entry point; never resets either storage anchor. */
    public static function initializeFromWordPress(): array
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true
            || !function_exists('current_user_can') || !current_user_can('manage_options')) {
            throw new \RuntimeException('Targeted storage initialization is not authorized.');
        }
        $quarantine = self::recoveryQuarantine();
        if ($quarantine->initializationStatus() === 'uninitialized') {
            $quarantine->initialize();
        }
        return $quarantine->withAllowed(static function (): array {
            $fence = self::fromWordPress();
            if ($fence->initializationStatus() === 'initialized') {
                $fence->current();
                return ['status' => 'already_initialized'];
            }
            $fence->initialize();
            return ['status' => 'initialized'];
        });
    }

    /** @return array{lineage:string,epoch:int} */
    public function current(): array
    {
        return $this->locked(false, function (string $root): array {
            $state = $this->read($root);
            $this->requireAvailable($state);
            return $this->publicState($state);
        });
    }

    /** Read authenticated state without clearing or bypassing an active lease. */
    public function snapshot(): array
    {
        return $this->locked(false, function (string $root): array {
            $state = $this->read($root);
            $active = $state['active'];
            return $this->publicState($state) + [
                'active_kind' => is_array($active) ? $active['kind'] : '',
                'active_job_id' => is_array($active) ? $active['job_id'] : '',
                'emergency_active' => ($state['emergency'] ?? null) !== null,
            ];
        });
    }

    /** Verify the exact durable guarded owner while holding the common lock. */
    public function withGuardedOwner(array $expected, string $jobId, string $token, callable $operation)
    {
        if (!is_string($expected['lineage'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $expected['lineage']) !== 1
            || !is_int($expected['epoch'] ?? null) || $expected['epoch'] < 1
            || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $jobId) !== 1
            || preg_match('/^[a-f0-9]{64}$/D', $token) !== 1) {
            throw new \InvalidArgumentException('The guarded owner identity is invalid.');
        }
        return $this->locked(false, function (string $root) use ($expected, $jobId, $token, $operation) {
            $state = $this->read($root);
            $active = $state['active'];
            if (($state['emergency'] ?? null) !== null || !is_array($active) || $active['kind'] !== 'guarded'
                || $active['job_id'] !== $jobId || !hash_equals($active['token_hash'], hash_hmac('sha256', $token, $this->key))
                || !hash_equals($state['lineage'], $expected['lineage']) || $state['epoch'] !== $expected['epoch']) {
                throw new \RuntimeException('The guarded owner cannot be verified.');
            }
            return $operation();
        });
    }

    /**
     * Advance before a broad mutation and hold the common lock while it runs.
     * A failed or interrupted callback still invalidates the earlier lineage epoch.
     *
     * @param callable(array{lineage:string,epoch:int}):mixed $mutation
     * @return mixed
     */
    public function withMutation(callable $mutation)
    {
        return $this->locked(false, function (string $root) use ($mutation) {
            $state = $this->read($root);
            $this->requireAvailable($state);
            if ($state['epoch'] >= PHP_INT_MAX) {
                throw new \RuntimeException('The targeted mutation fence cannot advance further.');
            }
            $state['epoch']++;
            $this->persist($root, $state);
            return $mutation($this->publicState($state));
        });
    }

    /**
     * Run a targeted change/restore only while its exact captured fence remains current.
     * Callers must keep every protected database write inside the callback.
     *
     * @param array{lineage:string,epoch:int} $expected
     * @param callable():mixed $operation
     * @return mixed
     */
    public function withGuard(array $expected, callable $operation)
    {
        if (!is_string($expected['lineage'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $expected['lineage']) !== 1
            || !is_int($expected['epoch'] ?? null) || $expected['epoch'] < 1) {
            throw new \InvalidArgumentException('The expected targeted mutation fence is invalid.');
        }
        return $this->locked(false, function (string $root) use ($expected, $operation) {
            $state = $this->read($root);
            $this->requireAvailable($state);
            $current = $this->publicState($state);
            if (!hash_equals($current['lineage'], $expected['lineage']) || $current['epoch'] !== $expected['epoch']) {
                throw new \RuntimeException('The targeted backup was invalidated by a broader mutation.');
            }
            return $operation();
        });
    }

    /**
     * The caller must durably store the randomly generated token in its private,
     * authenticated job before beginning. A crash leaves the fence closed.
     * @return array{lineage:string,epoch:int}
     */
    public function beginLongMutation(string $jobId, string $token): array
    {
        if (preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $jobId) !== 1
            || preg_match('/^[a-f0-9]{64}$/D', $token) !== 1) {
            throw new \InvalidArgumentException('The mutation job identifier or lease token is invalid.');
        }
        return $this->locked(false, function (string $root) use ($jobId, $token): array {
            $state = $this->read($root);
            if (($state['emergency'] ?? null) !== null) {
                throw new \RuntimeException('Emergency recovery is active or requires verification.');
            }
            $tokenHash = hash_hmac('sha256', $token, $this->key);
            if (is_array($state['active']) && $state['active']['kind'] === 'long' && $state['active']['job_id'] === $jobId
                && hash_equals($state['active']['token_hash'], $tokenHash)) {
                return $this->publicState($state);
            }
            $this->requireAvailable($state);
            if ($state['epoch'] >= PHP_INT_MAX) {
                throw new \RuntimeException('The targeted mutation fence cannot advance further.');
            }
            $state['epoch']++;
            $state['active'] = ['kind' => 'long', 'job_id' => $jobId, 'token_hash' => $tokenHash];
            $this->persist($root, $state);
            return $this->publicState($state);
        });
    }

    /**
     * Invalidate old receipts while retaining any uncertain in-flight lease.
     * The caller must first persist the token in its independent recovery job.
     * This marker does not stop a database write already in flight.
     * @return array{lineage:string,epoch:int}
     */
    public function beginEmergencyMutation(string $jobId, string $token): array
    {
        if (preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $jobId) !== 1
            || preg_match('/^[a-f0-9]{64}$/D', $token) !== 1) {
            throw new \InvalidArgumentException('The emergency mutation identity is invalid.');
        }
        return $this->locked(false, function (string $root) use ($jobId, $token): array {
            $state = $this->read($root);
            $tokenHash = hash_hmac('sha256', $token, $this->key);
            $emergency = $state['emergency'] ?? null;
            if (is_array($emergency)) {
                if ($emergency['job_id'] === $jobId && hash_equals($emergency['token_hash'], $tokenHash)) {
                    return $this->publicState($state);
                }
                throw new \RuntimeException('Another emergency recovery is active or requires verification.');
            }
            if ($state['epoch'] >= PHP_INT_MAX) {
                throw new \RuntimeException('The targeted mutation fence cannot advance further.');
            }
            $state['epoch']++;
            $state['emergency'] = ['job_id' => $jobId, 'token_hash' => $tokenHash];
            $this->persist($root, $state);
            return $this->publicState($state);
        });
    }

    /** Clear only after verifying that the independent recovery job is terminal. */
    public function finishEmergencyMutation(string $jobId, string $token, callable $verifyTerminal): array
    {
        return $this->locked(false, function (string $root) use ($jobId, $token, $verifyTerminal): array {
            $state = $this->read($root);
            $emergency = $state['emergency'] ?? null;
            if (!is_array($emergency) || $emergency['job_id'] !== $jobId
                || !hash_equals($emergency['token_hash'], hash_hmac('sha256', $token, $this->key))) {
                throw new \RuntimeException('The emergency mutation lease could not be verified.');
            }
            if ($verifyTerminal() !== true) {
                throw new \RuntimeException('Emergency recovery has not reached a verified terminal state.');
            }
            $state['emergency'] = null;
            $this->persist($root, $state);
            return $this->publicState($state);
        });
    }

    /**
     * Persist a pending targeted write before SQL is sent, without advancing the
     * receipt epoch. Finish only after proving that SQL is terminal and no
     * in-flight writer can commit later. The caller persists the token first.
     * @param array{lineage:string,epoch:int} $expected
     * @return array{lineage:string,epoch:int}
     */
    public function beginGuardedWrite(array $expected, string $jobId, string $token): array
    {
        if (!is_string($expected['lineage'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $expected['lineage']) !== 1
            || !is_int($expected['epoch'] ?? null) || $expected['epoch'] < 1
            || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $jobId) !== 1
            || preg_match('/^[a-f0-9]{64}$/D', $token) !== 1) {
            throw new \InvalidArgumentException('The guarded write identity is invalid.');
        }
        return $this->locked(false, function (string $root) use ($expected, $jobId, $token): array {
            $state = $this->read($root);
            if (($state['emergency'] ?? null) !== null) {
                throw new \RuntimeException('Emergency recovery is active or requires verification.');
            }
            $current = $this->publicState($state);
            if (!hash_equals($current['lineage'], $expected['lineage']) || $current['epoch'] !== $expected['epoch']) {
                throw new \RuntimeException('The targeted backup was invalidated by a broader mutation.');
            }
            $tokenHash = hash_hmac('sha256', $token, $this->key);
            if (is_array($state['active']) && $state['active']['kind'] === 'guarded' && $state['active']['job_id'] === $jobId
                && hash_equals($state['active']['token_hash'], $tokenHash)) {
                return $current;
            }
            $this->requireAvailable($state);
            $state['active'] = ['kind' => 'guarded', 'job_id' => $jobId, 'token_hash' => $tokenHash];
            $this->persist($root, $state);
            return $current;
        });
    }

    /** Clear only after a trusted verifier confirms all mutation and rollback writes have ended. */
    public function finishLongMutation(string $jobId, string $token, callable $verifyTerminal): array
    {
        return $this->locked(false, function (string $root) use ($jobId, $token, $verifyTerminal): array {
            $state = $this->read($root);
            $active = $state['active'];
            if (!is_array($active) || $active['job_id'] !== $jobId
                || !hash_equals($active['token_hash'], hash_hmac('sha256', $token, $this->key))) {
                throw new \RuntimeException('The active targeted mutation lease could not be verified.');
            }
            if ($verifyTerminal() !== true) {
                throw new \RuntimeException('The mutation job has not reached a verified terminal state.');
            }
            $state['active'] = null;
            $this->persist($root, $state);
            return $this->publicState($state);
        });
    }

    /** @param array<string,mixed> $state */
    private function requireAvailable(array $state): void
    {
        if ($state['active'] !== null || ($state['emergency'] ?? null) !== null) {
            throw new \RuntimeException('A broader mutation is active or requires recovery; targeted changes are unavailable.');
        }
    }

    /** @param callable(string):mixed $callback @return mixed */
    private function locked(bool $createRoot, callable $callback)
    {
        $root = $this->root($createRoot);
        $path = $root . '/' . $this->scope . '.lock';
        if (is_link($path)) {
            throw new \RuntimeException('The targeted mutation fence lock is unsafe.');
        }
        $lock = @fopen($path, 'c');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) { fclose($lock); }
            throw new \RuntimeException('The targeted mutation fence is busy or unavailable.');
        }
        try {
            clearstatcache(true, $path);
            $opened = fstat($lock);
            $linked = @lstat($path);
            if (is_link($path) || !is_array($opened) || !is_array($linked)
                || (int) $opened['dev'] !== (int) $linked['dev'] || (int) $opened['ino'] !== (int) $linked['ino']) {
                throw new \RuntimeException('The targeted mutation fence lock changed unexpectedly.');
            }
            return $callback($root);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private function root(bool $create): string
    {
        $base = $this->storage->baseDir();
        $parent = $base . '/restore-points';
        $root = $parent . '/targeted-fences';
        $realBase = realpath($base);
        $realParent = realpath($parent);
        if (!is_string($realBase) || !is_string($realParent) || is_link($base) || is_link($parent) || is_link($root)
            || !is_dir($realParent) || !$this->storage->isManagedStorageRoot()) {
            throw new \RuntimeException('Private targeted fence storage is unavailable.');
        }
        $realParent = rtrim(str_replace('\\', '/', $realParent), '/');
        if ($realParent === $this->siteRoot || strpos($realParent . '/', $this->siteRoot . '/') === 0) {
            throw new \RuntimeException('The targeted mutation fence must be outside the restorable site root.');
        }
        if ($this->documentRoot !== '' && ($realParent === $this->documentRoot || strpos($realParent . '/', $this->documentRoot . '/') === 0)) {
            throw new \RuntimeException('The targeted mutation fence must be outside the served document root.');
        }
        if (!is_dir($root)) {
            if (!$create || (!@mkdir($root, 0700) && !is_dir($root))) {
                throw new \RuntimeException('The targeted mutation fence is missing.');
            }
            $this->syncDirectory($realParent);
        }
        $realRoot = realpath($root);
        $stat = is_string($realRoot) && !is_link($root) ? @stat($realRoot) : false;
        if (!is_string($realRoot) || !is_array($stat) || ((int) $stat['mode'] & 0077) !== 0
            || rtrim(str_replace('\\', '/', dirname($realRoot)), '/') !== $realParent) {
            throw new \RuntimeException('The targeted mutation fence directory is unsafe.');
        }
        return str_replace('\\', '/', $realRoot);
    }

    /** @return array{format:string,scope:string,lineage:string,epoch:int} */
    private function read(string $root): array
    {
        $marker = $this->markerPath($root);
        if (is_link($marker) || !is_file($marker) || @file_get_contents($marker) !== $this->markerContents()) {
            throw new \RuntimeException('The targeted mutation fence initialization marker is missing or invalid.');
        }
        $path = $this->statePath($root);
        clearstatcache(true, $path);
        $size = !is_link($path) && is_file($path) ? filesize($path) : false;
        if (!is_int($size) || $size < 1 || $size > self::MAX_BYTES) {
            throw new \RuntimeException('The targeted mutation fence is missing or corrupt.');
        }
        $bytes = file_get_contents($path);
        $plain = is_string($bytes) ? CryptoBox::reveal($bytes, $this->key, $this->context()) : '';
        $state = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        if (!is_array($state) || ($state['format'] ?? '') !== self::FORMAT || ($state['scope'] ?? '') !== $this->scope
            || !is_string($state['lineage'] ?? null) || preg_match('/^[a-f0-9]{64}$/D', $state['lineage']) !== 1
            || !is_int($state['epoch'] ?? null) || $state['epoch'] < 1 || !array_key_exists('active', $state)
            || ($state['active'] !== null && (!is_array($state['active'])
                || !in_array($state['active']['kind'] ?? null, ['long', 'guarded'], true)
                || !is_string($state['active']['job_id'] ?? null)
                || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $state['active']['job_id']) !== 1
                || !is_string($state['active']['token_hash'] ?? null)
                || preg_match('/^[a-f0-9]{64}$/D', $state['active']['token_hash']) !== 1))
            || (isset($state['emergency']) && (!is_array($state['emergency'])
                || !is_string($state['emergency']['job_id'] ?? null)
                || preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $state['emergency']['job_id']) !== 1
                || !is_string($state['emergency']['token_hash'] ?? null)
                || preg_match('/^[a-f0-9]{64}$/D', $state['emergency']['token_hash']) !== 1))) {
            throw new \RuntimeException('The targeted mutation fence failed authentication.');
        }
        return $state;
    }

    /** @param array{format:string,scope:string,lineage:string,epoch:int} $state */
    private function persist(string $root, array $state): void
    {
        $ciphertext = CryptoBox::protect(serialize($state), $this->key, $this->context());
        if ($ciphertext === '' || strlen($ciphertext) > self::MAX_BYTES) {
            throw new \RuntimeException('The targeted mutation fence could not be encrypted.');
        }
        $temp = $root . '/.fence-' . bin2hex(random_bytes(16)) . '.tmp';
        $handle = @fopen($temp, 'x+b');
        if (!$handle) {
            throw new \RuntimeException('The targeted mutation fence could not be created.');
        }
        try {
            if (!@chmod($temp, 0600) || fwrite($handle, $ciphertext) !== strlen($ciphertext) || !fflush($handle) || !fsync($handle)) {
                throw new \RuntimeException('The targeted mutation fence could not be persisted.');
            }
        } catch (\Throwable $error) {
            fclose($handle);
            @unlink($temp);
            throw $error;
        }
        fclose($handle);
        $destination = $this->statePath($root);
        if (is_link($destination) || !@rename($temp, $destination)) {
            @unlink($temp);
            throw new \RuntimeException('The targeted mutation fence could not be committed.');
        }
        $this->syncDirectory($root);
    }

    private function syncDirectory(string $directory): void
    {
        $handle = @fopen($directory, 'r');
        if (!$handle) {
            throw new \RuntimeException('The targeted mutation fence directory cannot be synchronized.');
        }
        try {
            if (!@fsync($handle)) {
                throw new \RuntimeException('The targeted mutation fence directory cannot be synchronized.');
            }
        } finally {
            fclose($handle);
        }
    }

    private function statePath(string $root): string
    {
        return $root . '/' . $this->scope . '.fence';
    }

    private function markerPath(string $root): string
    {
        return $root . '/' . $this->scope . '.initialized';
    }

    private function markerContents(): string
    {
        return hash_hmac('sha256', 'targeted-fence-initialized/' . $this->scope, $this->key) . "\n";
    }

    private function createMarker(string $root): void
    {
        $path = $this->markerPath($root);
        $handle = @fopen($path, 'x+b');
        if (!$handle) {
            throw new \RuntimeException('The targeted mutation fence initialization marker cannot be created.');
        }
        try {
            $marker = $this->markerContents();
            if (!@chmod($path, 0600) || fwrite($handle, $marker) !== strlen($marker) || !fflush($handle) || !fsync($handle)) {
                throw new \RuntimeException('The targeted mutation fence initialization marker cannot be synchronized.');
            }
        } finally {
            fclose($handle);
        }
        $this->syncDirectory($root);
    }

    private function context(): string
    {
        return 'targeted-fence/' . $this->scope;
    }

    /** @param array<string,mixed> $state @return array{lineage:string,epoch:int} */
    private function publicState(array $state): array
    {
        return ['lineage' => $state['lineage'], 'epoch' => $state['epoch']];
    }
}
