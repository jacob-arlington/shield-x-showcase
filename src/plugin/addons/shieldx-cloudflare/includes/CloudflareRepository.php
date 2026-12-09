<?php

declare(strict_types=1);

namespace ShieldXCloudflare;

use ShieldX\Core\AddonRegistry;
use ShieldX\Storage\FileStorage;
use ShieldX\Support\CryptoBox;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_file_get_contents,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- The Cloudflare extension owns this private add-on state directory.
final class CloudflareRepository
{
    /** @var string */
    private $baseDir;

    /** @var FileStorage */
    private $storage;

    /** @var array<string,mixed>|null */
    private $state;

    public function __construct(string $baseDir, ?FileStorage $storage = null)
    {
        $this->storage = $storage ?? new FileStorage($baseDir);
        $this->baseDir = rtrim($baseDir, '/\\');
    }

    public static function fromWordPress(): self
    {
        $storage = FileStorage::fromWordPress();
        $path = AddonRegistry::fromWordPress()->privateStoragePath(CloudflarePlugin::ID, $storage);
        if ($path === '') {
            $path = rtrim($storage->baseDir(), '/\\') . '/addons/' . CloudflarePlugin::ID;
        }

        return new self($path, $storage);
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
        foreach (['index.php' => "<?php\n// Silence is golden.\n", '.htaccess' => "Require all denied\nDeny from all\n"] as $file => $contents) {
            $path = $this->baseDir . '/' . $file;
            if (!file_exists($path)) {
                file_put_contents($path, $contents, LOCK_EX);
            }
        }

        return is_writable($this->baseDir);
    }

    /**
     * @param array<string,mixed> $audit
     */
    public function saveAudit(array $audit): bool
    {
        $state = $this->state();
        $state['audit'] = $audit;
        $state['last_audit_at'] = gmdate('c');

        return $this->saveState($state);
    }

    /**
     * @return array<string,mixed>
     */
    public function latestAudit(): array
    {
        $state = $this->state();

        return isset($state['audit']) && is_array($state['audit']) ? $state['audit'] : [];
    }

    /**
     * @param array<string,mixed> $preview
     */
    public function savePreview(array $preview): bool
    {
        $state = $this->state();
        $state['preview'] = $preview;

        return $this->saveState($state);
    }

    /**
     * @return array<string,mixed>
     */
    public function latestPreview(): array
    {
        $state = $this->state();

        return isset($state['preview']) && is_array($state['preview']) ? $state['preview'] : [];
    }

    /**
     * @param array<string,mixed> $snapshot
     * @return array{ok:bool,id:string,message:string}
     */
    public function createSnapshot(array $snapshot): array
    {
        if (!$this->ensure() || !CloudflareSettings::secretStorageReady()) {
            return ['ok' => false, 'id' => '', 'message' => 'Encrypted Cloudflare snapshot storage is unavailable.'];
        }
        $id = 'cf-snapshot-' . bin2hex(random_bytes(12));
        $snapshot['id'] = $id;
        $snapshot['created_at'] = gmdate('c');
        $snapshot['status'] = 'prepared';
        $json = wp_json_encode($snapshot);
        $encrypted = is_string($json) ? CryptoBox::protect($json, $this->encryptionKey(), self::snapshotContext($id)) : '';
        $path = $this->snapshotPath($id, true);
        if ($encrypted === '' || $path === '' || file_put_contents($path, $encrypted . "\n", LOCK_EX) === false) {
            return ['ok' => false, 'id' => '', 'message' => 'SHIELD-X could not save the encrypted Cloudflare rollback snapshot.'];
        }

        $state = $this->state();
        $state['snapshots'][] = [
            'id' => $id,
            'created_at' => (string) $snapshot['created_at'],
            'status' => 'prepared',
            'zone_id' => (string) ($snapshot['zone_id'] ?? ''),
            'summary' => (string) ($snapshot['summary'] ?? 'Cloudflare change set'),
        ];
        $state['snapshots'] = array_slice((array) $state['snapshots'], -20);
        $this->saveState($state);

        return ['ok' => true, 'id' => $id, 'message' => ''];
    }

    /**
     * @return array<string,mixed>
     */
    public function snapshot(string $id): array
    {
        if (preg_match('/^cf-snapshot-[a-f0-9]{24}$/', $id) !== 1) {
            return [];
        }
        $path = $this->snapshotPath($id);
        if (!is_readable($path)) {
            return [];
        }
        $encrypted = trim((string) file_get_contents($path));
        $plain = CryptoBox::reveal($encrypted, $this->encryptionKey(), self::snapshotContext($id));
        $decoded = $plain !== '' ? json_decode($plain, true) : [];

        if (is_array($decoded) && $decoded !== [] && CryptoBox::isV2($encrypted)) {
            $migrated = CryptoBox::protect($plain, $this->encryptionKey(), self::snapshotContext($id));
            if ($migrated !== '') {
                file_put_contents($path, $migrated . "\n", LOCK_EX);
            }
        }

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param array<string,mixed> $snapshot
     */
    public function saveSnapshot(array $snapshot): bool
    {
        $id = (string) ($snapshot['id'] ?? '');
        if (preg_match('/^cf-snapshot-[a-f0-9]{24}$/', $id) !== 1 || !CloudflareSettings::secretStorageReady()) {
            return false;
        }
        $json = wp_json_encode($snapshot);
        $encrypted = is_string($json) ? CryptoBox::protect($json, $this->encryptionKey(), self::snapshotContext($id)) : '';
        $path = $this->snapshotPath($id, true);
        if ($encrypted === '' || $path === '' || file_put_contents($path, $encrypted . "\n", LOCK_EX) === false) {
            return false;
        }
        $state = $this->state();
        foreach ((array) $state['snapshots'] as $index => $item) {
            if (is_array($item) && (string) ($item['id'] ?? '') === $id) {
                $state['snapshots'][$index]['status'] = (string) ($snapshot['status'] ?? 'unknown');
                $state['snapshots'][$index]['updated_at'] = gmdate('c');
            }
        }

        return $this->saveState($state);
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function snapshots(): array
    {
        $state = $this->state();
        $snapshots = array_reverse(isset($state['snapshots']) && is_array($state['snapshots']) ? $state['snapshots'] : []);
        foreach ($snapshots as $index => $snapshot) {
            if (!is_array($snapshot)) {
                continue;
            }
            $detail = $this->snapshot((string) ($snapshot['id'] ?? ''));
            $failure = self::snapshotFailureDetail($detail === [] ? $snapshot : $detail);
            if ($failure !== '') {
                $snapshots[$index]['failure'] = $failure;
            }
        }

        return $snapshots;
    }

    public function snapshotFailure(string $id): string
    {
        return self::snapshotFailureDetail($this->snapshot($id));
    }

    public function remove(): void
    {
        if ($this->baseDir === '' || strpos(str_replace('\\', '/', $this->baseDir), '/addons/' . CloudflarePlugin::ID) === false) {
            return;
        }
        $this->removePath($this->baseDir);
    }

    private static function snapshotContext(string $id): string
    {
        return 'shieldx:cloudflare:snapshot:' . $id;
    }

    /**
     * @return array<string,mixed>
     */
    private function state(): array
    {
        if ($this->state !== null) {
            return $this->state;
        }
        $file = $this->baseDir !== '' ? $this->storage->sensitiveFile($this->baseDir . '/cloudflare-state.json') : '';
        if ($file === '' || !is_readable($file)) {
            $this->state = ['version' => SHIELDX_CLOUDFLARE_VERSION, 'audit' => [], 'preview' => [], 'snapshots' => []];

            return $this->state;
        }
        $decoded = json_decode((string) file_get_contents($file), true);
        $this->state = is_array($decoded) ? array_merge(['version' => SHIELDX_CLOUDFLARE_VERSION, 'audit' => [], 'preview' => [], 'snapshots' => []], $decoded) : ['version' => SHIELDX_CLOUDFLARE_VERSION, 'audit' => [], 'preview' => [], 'snapshots' => []];

        return $this->state;
    }

    /**
     * @param array<string,mixed> $state
     */
    private function saveState(array $state): bool
    {
        if (!$this->ensure()) {
            return false;
        }
        $state['updated_at'] = gmdate('c');
        $json = wp_json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        $file = $this->storage->sensitiveFile($this->baseDir . '/cloudflare-state.json', true);
        if ($file === '' || !is_string($json) || file_put_contents($file, $json . "\n", LOCK_EX) === false) {
            return false;
        }
        $this->state = $state;

        return true;
    }

    private function snapshotPath(string $id, bool $forWrite = false): string
    {
        return $this->storage->sensitiveFile($this->baseDir . '/' . $id . '.json', $forWrite);
    }

    private static function failureDetail(string $failure): string
    {
        $failure = trim(strip_tags($failure));
        $failure = preg_replace('/\s+/', ' ', $failure) ?: '';
        $failure = preg_replace('/\bbearer\s+\S+/i', 'Bearer [redacted]', $failure) ?: '';

        return function_exists('mb_substr') ? (string) mb_substr($failure, 0, 240) : substr($failure, 0, 240);
    }

    /**
     * @param array<string,mixed> $snapshot
     */
    private static function snapshotFailureDetail(array $snapshot): string
    {
        $applyFailure = self::failureDetail((string) ($snapshot['failure'] ?? ''));
        foreach ((array) ($snapshot['operations'] ?? []) as $operation) {
            if (!is_array($operation) || (string) ($operation['rollback'] ?? '') !== 'failed') {
                continue;
            }
            $rollbackFailure = self::failureDetail((string) ($operation['rollback_message'] ?? 'Cloudflare rollback failed.'));
            if ($rollbackFailure !== '') {
                return 'Rollback: ' . $rollbackFailure . ($applyFailure !== '' ? ' Previous apply failure: ' . $applyFailure : '');
            }
        }

        return $applyFailure;
    }

    private function encryptionKey(): string
    {
        return function_exists('wp_salt') ? (string) wp_salt('secure_auth') : '';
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
        if (is_array($items)) {
            foreach ($items as $item) {
                if ($item !== '.' && $item !== '..') {
                    $this->removePath($path . DIRECTORY_SEPARATOR . $item);
                }
            }
        }
        rmdir($path);
    }
}
