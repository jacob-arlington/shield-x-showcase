<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Support\Json;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- The private authenticated catalog uses a local lock, explicit file modes, and durable same-directory replacement.

/** Append-only, authenticated one-entry pages, coordinated by the archive pin lock. */
final class ExperimentalBackupCatalog implements BackupInventoryCursorProvider
{
    private $storage;
    private $pins;
    private $key;
    private $documentRoot;

    public function __construct(FileStorage $storage, ArchivePinRegistry $pins, string $key, string $documentRoot = '')
    {
        if ($key === '' || !CryptoBox::isAvailable() || !function_exists('fsync')) { throw new \RuntimeException('The v3 backup catalog is unavailable.'); }
        $this->storage = $storage;
        $this->pins = $pins;
        $this->key = $key;
        $this->documentRoot = $documentRoot;
    }

    public static function enabled(): bool
    {
        return defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true
            && defined('SHIELDX_EXPERIMENTAL_V3_BACKUP_CATALOG') && SHIELDX_EXPERIMENTAL_V3_BACKUP_CATALOG === true;
    }

    /** Register before publishing a new backup or reference; missing catalog fails closed. */
    public static function register(FileStorage $storage, string $kind, string $id, string $scope = ''): void
    {
        if (!self::enabled()) { return; }
        $key = function_exists('wp_salt') ? (string) wp_salt('auth') : '';
        $pins = new ArchivePinRegistry($storage, $key);
        $catalog = new self($storage, $pins, $key);
        $pins->withExclusiveLock(static function () use ($catalog, $kind, $id, $scope): void { $catalog->append($kind, $id, $scope); });
    }

    public static function requireRegistered(FileStorage $storage, string $kind, string $id): void
    {
        if (!self::enabled()) { return; }
        $key = function_exists('wp_salt') ? (string) wp_salt('auth') : '';
        $pins = new ArchivePinRegistry($storage, $key);
        $catalog = new self($storage, $pins, $key);
        $pins->withExclusiveLock(static function () use ($catalog, $kind, $id): void {
            if (!$catalog->contains($kind, $id)) { throw new \RuntimeException('An unindexed earlier backup job cannot publish during v3 cleanup.'); }
        });
    }

    /** Explicit activation; caller must establish that pre-catalog jobs cannot publish references. */
    public function initialize(string $nonce, ?BackupCatalogActivationGuard $guard = null): void
    {
        if (!function_exists('current_user_can') || !current_user_can('manage_options') || !function_exists('wp_verify_nonce')
            || !wp_verify_nonce($nonce, 'shieldx_initialize_v3_backup_catalog')) {
            throw new \RuntimeException('Administrator authorization is required to initialize the backup catalog.');
        }
        if (!$guard) { throw new \RuntimeException('A verified host writer-drain provider is required before catalog activation.'); }
        $identity = $this->activationIdentity();
        $guard->withVerifiedDrain($identity['scope'], $identity['deployment'], function (): void {
            $this->pins->withExclusiveLock(function (): void {
                $base = $this->base();
                $dir = $base . '/v3-backup-index';
                $marker = $base . '/.v3-backup-index-initialized';
                if (is_link($dir) || is_link($marker)) { throw new \RuntimeException('The backup catalog path is invalid.'); }
                $anchor = $this->readAnchor();
                if (($anchor !== null) !== file_exists($marker)) {
                    throw new \RuntimeException('A missing backup catalog or anchor requires review.');
                }
                if (file_exists($marker)) {
                    $state = $this->state(false);
                    if (!file_exists($dir . '/activation') && $state['count'] !== 0) {
                        throw new \RuntimeException('The backup catalog activation record is missing.');
                    }
                    return;
                }
                if (file_exists($dir)) { throw new \RuntimeException('A partial backup catalog requires review.'); }
                $initial = ['format' => 3, 'epoch' => bin2hex(random_bytes(32)), 'count' => 0];
                $this->writeAnchor($initial, true);
                $handle = @fopen($marker, 'xb');
                if (!is_resource($handle)) { throw new \RuntimeException('Cannot record backup catalog initialization.'); }
                try {
                    if (!@chmod($marker, 0600) || fwrite($handle, 'shieldx-v3-catalog') !== 18 || !fflush($handle) || !fsync($handle)) {
                        throw new \RuntimeException('Cannot synchronize backup catalog initialization.');
                    }
                } finally { fclose($handle); }
                $this->syncDirectory($base);
                if (!@mkdir($dir, 0700) || is_link($dir)) { throw new \RuntimeException('Cannot initialize backup catalog.'); }
                $this->syncDirectory($base);
                $this->write($dir . '/state', 'state', $initial);
            });
        });
        // This certificate is published only after the host reports successful
        // drain and its lease has been checked again.
        $this->pins->withExclusiveLock(function () use ($identity): void {
            $state = $this->state(false);
            $path = $this->directory() . '/activation';
            $activation = ['epoch' => $state['epoch'], 'scope' => $identity['scope'], 'deployment' => $identity['deployment']];
            if (file_exists($path)) {
                if ($this->read($path, 'activation') !== $activation) { throw new \RuntimeException('The backup catalog activation record conflicts.'); }
            } else {
                $this->write($path, 'activation', $activation);
            }
        });
    }

    /** The host signs these exact site/storage and writer-code fingerprints. @return array{scope:string,deployment:string} */
    public function activationIdentity(): array
    {
        $base = realpath($this->base());
        if (!is_string($base)) { throw new \RuntimeException('The catalog activation scope is unavailable.'); }
        $deployment = defined('SHIELDX_V3_DEPLOYMENT_FINGERPRINT') ? (string) SHIELDX_V3_DEPLOYMENT_FINGERPRINT : '';
        if (preg_match('/^[a-f0-9]{64}$/D', $deployment) !== 1) {
            throw new \RuntimeException('The host-verified deployment fingerprint is unavailable.');
        }
        $scope = [str_replace('\\', '/', $base), defined('DB_NAME') ? (string) DB_NAME : '',
            function_exists('get_current_blog_id') ? (int) get_current_blog_id() : 0];
        return ['scope' => hash_hmac('sha256', serialize($scope), $this->key),
            'deployment' => $deployment];
    }

    /** Caller holds the same registry lock used by backup consumers and cleanup. */
    public function append(string $kind, string $id, string $scope = ''): void
    {
        $this->pins->requireExclusiveLock();
        $this->validateEntry($kind, $id);
        if (($kind === 'database' && !in_array($scope, ['all', 'selected'], true)) || ($kind === 'restore' && $scope !== '')) {
            throw new \InvalidArgumentException('The backup catalog scope is invalid.');
        }
        $state = $this->state();
        $dir = $this->directory();
        $indexPath = $dir . '/id-' . hash('sha256', $kind . "\0" . $id);
        if (file_exists($indexPath)) {
            $index = $this->read($indexPath, 'id:' . hash('sha256', $kind . "\0" . $id));
            if (($index['kind'] ?? '') !== $kind || ($index['id'] ?? '') !== $id || ($index['scope'] ?? null) !== $scope
                || !is_int($index['sequence'] ?? null)) {
                throw new \RuntimeException('The backup catalog ID index is invalid.');
            }
            if ($index['sequence'] < $state['count']) { return; }
        }
        $sequence = $state['count'];
        $entry = ['sequence' => $sequence, 'kind' => $kind, 'id' => $id, 'scope' => $scope];
        $page = $dir . '/page-' . $sequence;
        if (file_exists($page)) {
            if ($this->read($page, 'page:' . $sequence) !== $entry) {
                throw new \RuntimeException('An interrupted catalog registration requires recovery.');
            }
        } else {
            $this->write($page, 'page:' . $sequence, $entry);
        }
        if (!file_exists($indexPath)) { $this->write($indexPath, 'id:' . hash('sha256', $kind . "\0" . $id), $entry); }
        $state['count']++;
        $this->write($dir . '/state', 'state', $state);
        $this->writeAnchor($state, false);
    }

    public function isFullDatabase(string $id): bool
    {
        if (!$this->contains('database', $id)) { return false; }
        $entry = $this->read($this->directory() . '/id-' . hash('sha256', "database\0" . $id),
            'id:' . hash('sha256', "database\0" . $id));
        return ($entry['scope'] ?? '') === 'all';
    }

    public function contains(string $kind, string $id): bool
    {
        $this->pins->requireExclusiveLock();
        $this->validateEntry($kind, $id);
        $state = $this->state();
        $path = $this->directory() . '/id-' . hash('sha256', $kind . "\0" . $id);
        if (!file_exists($path)) { return false; }
        $entry = $this->read($path, 'id:' . hash('sha256', $kind . "\0" . $id));
        return ($entry['kind'] ?? '') === $kind && ($entry['id'] ?? '') === $id
            && is_int($entry['sequence'] ?? null) && $entry['sequence'] >= 0 && $entry['sequence'] < $state['count']
            && $entry === $this->read($this->directory() . '/page-' . $entry['sequence'], 'page:' . $entry['sequence']);
    }

    public function begin(): array
    {
        $this->pins->requireExclusiveLock();
        $state = $this->state();
        return ['identity' => $state['epoch'] . ':' . $state['count'], 'cursor' => '0'];
    }

    public function assertCurrent(string $identity): void
    {
        $this->pins->requireExclusiveLock();
        $state = $this->state();
        if ($identity !== $state['epoch'] . ':' . $state['count']) { throw new \RuntimeException('The backup catalog changed during inventory.'); }
    }

    public function next(string $identity, string $cursor): array
    {
        $this->assertCurrent($identity);
        $state = $this->state();
        if (!preg_match('/^(0|[1-9][0-9]{0,14})$/D', $cursor) || (int) $cursor > $state['count']) {
            throw new \RuntimeException('The backup catalog cursor is invalid.');
        }
        $i = (int) $cursor;
        if ($i === $state['count']) { return ['done' => true, 'cursor' => $cursor]; }
        $entry = $this->read($this->directory() . '/page-' . $i, 'page:' . $i);
        $this->validateEntry((string) ($entry['kind'] ?? ''), (string) ($entry['id'] ?? ''));
        if (($entry['sequence'] ?? null) !== $i || !$this->contains($entry['kind'], $entry['id'])) {
            throw new \RuntimeException('The backup catalog page is invalid.');
        }
        return $entry['kind'] === 'restore' ? ['done' => false, 'cursor' => (string) ($i + 1), 'restore_id' => $entry['id']]
            : ['done' => false, 'cursor' => (string) ($i + 1), 'skip' => true];
    }

    private function validateEntry(string $kind, string $id): void
    {
        $prefix = $kind === 'restore' ? 'restore' : ($kind === 'database' ? 'db' : '');
        if ($prefix === '' || preg_match('/^' . $prefix . '-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) {
            throw new \InvalidArgumentException('The backup catalog entry is invalid.');
        }
    }

    private function base(): string
    {
        $base = $this->storage->baseDir();
        PrivateStoragePath::assertOutsideServedRoot($base, $this->documentRoot);
        if (defined('ABSPATH')) { PrivateStoragePath::assertOutsideServedRoot($base, (string) ABSPATH); }
        if (is_link($base) || !is_dir($base)) { throw new \RuntimeException('Private catalog storage is unavailable.'); }
        return $base;
    }

    private function directory(): string
    {
        $base = $this->base();
        $dir = $base . '/v3-backup-index';
        $marker = $base . '/.v3-backup-index-initialized';
        if (is_link($dir) || !is_dir($dir) || is_link($marker) || !is_file($marker)
            || file_get_contents($marker) !== 'shieldx-v3-catalog') {
            throw new \RuntimeException('The initialized backup catalog is unavailable.');
        }
        return $dir;
    }

    private function state(bool $requireActivated = true): array
    {
        $this->pins->requireExclusiveLock();
        $state = $this->read($this->directory() . '/state', 'state');
        if (($state['format'] ?? null) !== 3 || !is_string($state['epoch'] ?? null)
            || preg_match('/^[a-f0-9]{64}$/D', $state['epoch']) !== 1 || !is_int($state['count'] ?? null) || $state['count'] < 0) {
            throw new \RuntimeException('The backup catalog state is invalid.');
        }
        if ($this->readAnchor() !== $this->anchorFor($state)) {
            throw new \RuntimeException('The backup catalog anchor is missing or inconsistent.');
        }
        if ($requireActivated) {
            $identity = $this->activationIdentity();
            $activation = $this->read($this->directory() . '/activation', 'activation');
            if ($activation !== ['epoch' => $state['epoch'], 'scope' => $identity['scope'], 'deployment' => $identity['deployment']]) {
                throw new \RuntimeException('The backup catalog activation record is invalid.');
            }
        }
        return $state;
    }

    private function anchorName(): string
    {
        $base = realpath($this->storage->baseDir());
        if (!is_string($base)) { throw new \RuntimeException('The backup catalog anchor is unavailable.'); }
        return '_shieldx_v3_catalog_anchor_' . substr(hash_hmac('sha256', str_replace('\\', '/', $base), $this->key), 0, 32);
    }

    private function anchorFor(array $state): array
    {
        $value = ['format' => 3, 'epoch' => $state['epoch'], 'count' => $state['count']];
        $value['hmac'] = hash_hmac('sha256', 'shieldx-v3-catalog-anchor:' . $value['epoch'] . ':' . $value['count'], $this->key);
        return $value;
    }

    private function readAnchor(): ?array
    {
        if (!function_exists('get_option')) { throw new \RuntimeException('The backup catalog anchor is unavailable.'); }
        $value = get_option($this->anchorName(), null);
        if ($value === null) { return null; }
        if (!is_array($value)) { throw new \RuntimeException('The backup catalog anchor is invalid.'); }
        return $value;
    }

    private function writeAnchor(array $state, bool $create): void
    {
        if (!function_exists('add_option') || !function_exists('update_option') || !function_exists('get_option')) {
            throw new \RuntimeException('The backup catalog anchor is unavailable.');
        }
        $name = $this->anchorName();
        $value = $this->anchorFor($state);
        $written = $create ? add_option($name, $value, '', 'no') : update_option($name, $value, false);
        if (!$written || get_option($name, null) !== $value) {
            throw new \RuntimeException('The backup catalog anchor could not be synchronized.');
        }
    }

    private function write(string $path, string $context, array $data): void
    {
        $raw = wp_json_encode($data);
        $sealed = is_string($raw) ? CryptoBox::protect($raw, $this->key, 'backup-catalog-v3/' . $context) : '';
        if ($sealed === '') { throw new \RuntimeException('Cannot authenticate backup catalog.'); }
        $tmp = $path . '.tmp-' . bin2hex(random_bytes(8));
        $file = @fopen($tmp, 'xb');
        if (!is_resource($file)) { throw new \RuntimeException('Cannot write backup catalog.'); }
        try {
            if (!@chmod($tmp, 0600) || fwrite($file, $sealed) !== strlen($sealed) || !fflush($file) || !fsync($file)) {
                throw new \RuntimeException('Cannot synchronize backup catalog.');
            }
        } finally { fclose($file); }
        if (!@rename($tmp, $path)) { @unlink($tmp); throw new \RuntimeException('Cannot publish backup catalog.'); }
        $this->syncDirectory(dirname($path));
    }

    private function read(string $path, string $context): array
    {
        $size = !is_link($path) && is_file($path) ? @filesize($path) : false;
        if (!is_int($size) || $size < 1 || $size > 8192) { throw new \RuntimeException('The backup catalog page is missing.'); }
        $raw = file_get_contents($path, false, null, 0, 8193);
        $plain = is_string($raw) && strlen($raw) === $size ? CryptoBox::reveal($raw, $this->key, 'backup-catalog-v3/' . $context) : '';
        $value = Json::decodeArrayRaw($plain, 8192);
        if (!is_array($value)) { throw new \RuntimeException('The backup catalog page failed authentication.'); }
        return $value;
    }

    private function syncDirectory(string $path): void
    {
        $handle = @fopen($path, 'r');
        if (!is_resource($handle)) { throw new \RuntimeException('Cannot synchronize backup catalog directory.'); }
        try { if (!@fsync($handle)) { throw new \RuntimeException('Cannot synchronize backup catalog directory.'); } }
        finally { fclose($handle); }
    }
}
