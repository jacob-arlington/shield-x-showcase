<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Support\CryptoBox;
use ShieldX\Support\Json;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Support\PortableDigest;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Private update capture locks and atomically checkpoints local recovery receipts.

/** Capture-only prototype. It never authorizes an updater or publishes files. */
final class ExperimentalUpdateCapture
{
    private $root;
    private $key;
    private $site;
    private $provider;
    private $snapshots;

    /** $directory must be an existing private directory, never a served directory. */
    public function __construct(string $directory, string $key, UpdateCursorProvider $provider, TargetedFileSnapshot $snapshots, string $documentRoot, string $site)
    {
        PrivateStoragePath::assertOutsideServedRoot($directory, $documentRoot);
        $real = realpath($directory);
        if (!is_string($real) || is_link($directory) || $key === '' || preg_match('/^[a-f0-9]{64}$/D', $site) !== 1
            || !CryptoBox::isAvailable() || !function_exists('fsync')) {
            throw new \RuntimeException('Private update capture storage is unavailable.');
        }
        if (defined('ABSPATH')) {
            PrivateStoragePath::assertOutsideServedRoot($directory, (string) ABSPATH);
        }
        $this->root = $real;
        $this->key = $key;
        $this->site = $site;
        $this->provider = $provider;
        $this->snapshots = $snapshots;
    }

    /** Scope is one explicit plugin or theme directory relative to the snapshot root. */
    public function start(string $scope): array
    {
        $this->assertPath($scope);
        if (!preg_match('~^wp-content/(plugins|themes)/[^/]+$~D', $scope)) {
            throw new \InvalidArgumentException('Only an explicitly named plugin or theme directory is supported.');
        }
        $initial = $this->provider->begin($scope);
        $this->assertToken($initial['identity'] ?? null);
        if ($initial['identity'] === '') {
            throw new \RuntimeException('The update provider identity cannot be empty.');
        }
        $this->assertToken($initial['cursor'] ?? null);
        $this->provider->assertCurrent($scope, $initial['identity']);
        $id = 'update-' . bin2hex(random_bytes(16));
        $dir = $this->root . '/' . $id;
        if (!@mkdir($dir, 0700) || is_link($dir)) {
            throw new \RuntimeException('Cannot create the update capture.');
        }
        $this->syncDirectory($this->root);
        $state = ['format' => 1, 'id' => $id, 'scope' => $scope, 'identity' => $initial['identity'],
            'cursor' => $initial['cursor'], 'count' => 0, 'chain' => str_repeat('0', 64),
            'phase' => 'enumerate', 'current' => null];
        $cursorHash = hash('sha256', $initial['cursor']);
        $this->write($dir . '/cursor-' . $cursorHash, $id . ':cursor:' . $cursorHash,
            ['cursor' => $initial['cursor'], 'origin' => true]);
        $this->write($dir . '/state', $id . ':state', $state);
        return $this->summary($state);
    }

    /** Performs at most one cursor or one bounded snapshot/readback step. */
    public function step(string $id): array
    {
        if (!preg_match('/^update-[a-f0-9]{32}$/D', $id)) {
            throw new \InvalidArgumentException('Invalid update capture ID.');
        }
        $dir = $this->root . '/' . $id;
        if (is_link($dir) || !is_dir($dir)) {
            throw new \RuntimeException('Update capture is unavailable.');
        }
        $lock = @fopen($dir . '/lock', 'c');
        if (!is_resource($lock) || !flock($lock, LOCK_EX)) {
            throw new \RuntimeException('Update capture is busy.');
        }
        try {
            $state = $this->read($dir . '/state', $id . ':state');
            if (($state['id'] ?? '') !== $id || ($state['format'] ?? null) !== 1) {
                throw new \RuntimeException('Update capture state is invalid.');
            }
            $this->provider->assertCurrent($state['scope'], $state['identity']);
            if (in_array($state['phase'], ['complete', 'preflight_complete'], true)) {
                return $this->summary($state);
            }
            if ($state['phase'] === 'preflight') {
                $this->preflightStep($state);
            } elseif ($state['phase'] === 'enumerate') {
                $next = $this->provider->next($state['scope'], $state['identity'], $state['cursor']);
                if (!is_bool($next['done'] ?? null)) {
                    throw new \RuntimeException('The update cursor returned an invalid result.');
                }
                $this->assertToken($next['cursor'] ?? null);
                if ($next['done']) {
                    if (isset($next['path']) || isset($next['intent'])) {
                        throw new \RuntimeException('The update cursor returned an invalid terminal result.');
                    }
                    $state['phase'] = 'complete';
                } else {
                    $path = $next['path'] ?? null;
                    if (!is_string($path)) {
                        throw new \RuntimeException('The update cursor omitted a path.');
                    }
                    $this->assertPath($path);
                    $intent = $next['intent'] ?? null;
                    $this->assertIntent($intent);
                    if (strpos($path, $state['scope'] . '/') !== 0 || $next['cursor'] === $state['cursor']) {
                        throw new \RuntimeException('The update cursor returned an out-of-scope path or did not advance.');
                    }
                    if (file_exists($dir . '/entry-' . hash('sha256', $path))) {
                        throw new \RuntimeException('The update cursor repeated a path.');
                    }
                    $cursorHash = hash('sha256', $next['cursor']);
                    $cursorPath = $dir . '/cursor-' . $cursorHash;
                    $cursorContext = $id . ':cursor:' . $cursorHash;
                    $cursorRecord = ['cursor' => $next['cursor'], 'from' => $state['cursor'], 'path' => $path, 'intent' => $intent];
                    if (file_exists($cursorPath) || is_link($cursorPath)) {
                        if ($this->read($cursorPath, $cursorContext) !== $cursorRecord) {
                            throw new \RuntimeException('The update cursor repeated an earlier checkpoint.');
                        }
                    } else {
                        $this->write($cursorPath, $cursorContext, $cursorRecord);
                    }
                    $state['current'] = ['path' => $path, 'next' => $next['cursor'], 'intent' => $intent, 'snapshot' => ''];
                    $state['phase'] = 'start';
                }
            } elseif ($state['phase'] === 'start') {
                // An interruption between start and recording its ID can leave an
                // orphan snapshot; it cannot authorize a change or omit a file.
                $snapshot = $this->snapshots->start($state['current']['path']);
                $state['current']['snapshot'] = $snapshot['id'];
                $state['phase'] = 'capture';
            } elseif ($state['phase'] === 'capture') {
                $snapshot = $this->snapshots->inspect($state['current']['snapshot']);
                if ($snapshot['status'] !== 'ready') {
                    $this->snapshots->step($snapshot['id']);
                } else {
                    if ($snapshot['backup_verification_status'] === '') {
                        $this->snapshots->beginBackupVerification($snapshot['id']);
                    }
                    $state['phase'] = 'verify';
                }
            } elseif ($state['phase'] === 'verify') {
                $verified = $this->snapshots->stepBackupVerification($state['current']['snapshot']);
                if ($verified['status'] === 'verified') {
                    // Pin before publishing an entry; interrupted retries are idempotent.
                    $this->snapshots->pinUpdateManifest($state['current']['snapshot'], $id);
                    $snapshot = $this->snapshots->inspect($state['current']['snapshot']);
                    if ($snapshot['relative'] !== $state['current']['path'] || $snapshot['backup_verification_status'] !== 'verified'
                        || !in_array($id, $snapshot['manifest_pins'] ?? [], true)) {
                        throw new \RuntimeException('The update file backup does not match its manifest.');
                    }
                    $intent = $state['current']['intent'];
                    $this->assertIntent($intent);
                    if (empty($snapshot['before']['exists']) && $intent['exists'] === false) {
                        throw new \RuntimeException('The update cursor included a file with no before or intended state.');
                    }
                    if ($snapshot['intent'] === null) {
                        $this->snapshots->bindIntent($snapshot['id'], $intent);
                    } elseif ($snapshot['intent'] !== $intent) {
                        throw new \RuntimeException('The update file intent conflicts with its durable backup.');
                    }
                    $entry = ['path' => $snapshot['relative'], 'snapshot' => $snapshot['id'],
                        'before' => $snapshot['before'], 'intent' => $intent, 'sha256' => $snapshot['sha256'], 'index' => $state['count'],
                        'previous_digest' => $state['chain']];
                    $path = $dir . '/entry-' . hash('sha256', $snapshot['relative']);
                    if (file_exists($path)) {
                        if ($this->read($path, $id . ':entry:' . hash('sha256', $snapshot['relative'])) !== $entry) {
                            throw new \RuntimeException('The update manifest entry conflicts with its durable state.');
                        }
                    } else {
                        $this->write($path, $id . ':entry:' . hash('sha256', $snapshot['relative']), $entry);
                    }
                    $page = $dir . '/page-' . $state['count'];
                    $pageContext = $id . ':page:' . $state['count'];
                    if (file_exists($page)) {
                        if ($this->read($page, $pageContext) !== $entry) {
                            throw new \RuntimeException('The update manifest page conflicts with its durable state.');
                        }
                    } else {
                        $this->write($page, $pageContext, $entry);
                    }
                    $state['chain'] = self::advanceChain($state['chain'], $entry);
                    $state['count']++;
                    $state['cursor'] = $state['current']['next'];
                    $state['current'] = null;
                    $state['phase'] = 'enumerate';
                }
            } else {
                throw new \RuntimeException('The update capture phase is invalid.');
            }
            $this->write($dir . '/state', $id . ':state', $state);
            return $this->summary($state);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** Begin a bounded authenticated manifest and encrypted chunk readback. */
    public function beginPreflight(string $id): array
    {
        if (!preg_match('/^update-[a-f0-9]{32}$/D', $id)) {
            throw new \InvalidArgumentException('Invalid update capture ID.');
        }
        $dir = $this->root . '/' . $id;
        if (is_link($dir) || !is_dir($dir)) { throw new \RuntimeException('Update capture is unavailable.'); }
        $lock = @fopen($dir . '/lock', 'c');
        if (!is_resource($lock) || !flock($lock, LOCK_EX)) { throw new \RuntimeException('Update capture is busy.'); }
        try {
            $state = $this->read($dir . '/state', $id . ':state');
            if (($state['id'] ?? '') !== $id || ($state['phase'] ?? '') !== 'complete') {
                throw new \RuntimeException('Only a complete update capture can be checked.');
            }
            $this->provider->assertCurrent($state['scope'], $state['identity']);
            $state['phase'] = 'preflight';
            $state['preflight'] = ['index' => 0, 'chunk' => 0, 'offset' => 0,
                'digest' => PortableDigest::create('sha256'), 'chain' => str_repeat('0', 64)];
            $this->write($dir . '/state', $id . ':state', $state);
            return $this->summary($state);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** Confirm retirement of a capture-only manifest; backup data is never deleted. */
    public function beginRetirement(string $id, string $nonce, string $confirmation): array
    {
        $this->authorizeRetirement($id, $nonce);
        if ($confirmation !== 'RETIRE') {
            throw new \RuntimeException('Confirm retirement by entering RETIRE.');
        }
        return $this->withManifestLock($id, function (string $dir, array $state) use ($id): array {
            if (($state['phase'] ?? '') !== 'preflight_complete') {
                throw new \RuntimeException('Only a verified capture-only manifest can be retired.');
            }
            $state['phase'] = 'retiring';
            $state['retirement'] = ['user_id' => (int) get_current_user_id(), 'index' => 0, 'chain' => str_repeat('0', 64)];
            $this->write($dir . '/state', $id . ':state', $state);
            return $this->summary($state);
        });
    }

    /** Remove at most one manifest reference; no snapshot or backup is deleted. */
    public function stepRetirement(string $id, string $nonce): array
    {
        $this->authorizeRetirement($id, $nonce);
        return $this->withManifestLock($id, function (string $dir, array $state) use ($id): array {
            $retirement = $state['retirement'] ?? null;
            if (($state['phase'] ?? '') !== 'retiring' || !is_array($retirement)
                || ($retirement['user_id'] ?? 0) !== (int) get_current_user_id()) {
                throw new \RuntimeException('The manifest retirement owner or state is invalid.');
            }
            if ($retirement['index'] === $state['count']) {
                if (!hash_equals($state['chain'], $retirement['chain'])) {
                    throw new \RuntimeException('The retired manifest digest does not match.');
                }
                $state['phase'] = 'retired';
            } else {
                $entry = $this->entry($id, $retirement['index']);
                if (!hash_equals($retirement['chain'], $entry['previous_digest'])) {
                    throw new \RuntimeException('The retiring manifest chain does not match.');
                }
                $this->snapshots->retireUpdateManifestPin($entry['snapshot'], $id,
                    static function (string $manifest, string $snapshot) use ($id, $entry, $state, $retirement): bool {
                        return $manifest === $id && $snapshot === $entry['snapshot']
                            && $state['phase'] === 'retiring' && $entry['index'] === $retirement['index'];
                    });
                $state['retirement']['chain'] = self::advanceChain($retirement['chain'], $entry);
                $state['retirement']['index']++;
            }
            $this->write($dir . '/state', $id . ':state', $state);
            return $this->summary($state);
        });
    }

    private function authorizeRetirement(string $id, string $nonce): void
    {
        if (!preg_match('/^update-[a-f0-9]{32}$/D', $id) || !function_exists('current_user_can')
            || !current_user_can('manage_options') || !function_exists('get_current_user_id') || get_current_user_id() <= 0
            || !function_exists('wp_verify_nonce') || !wp_verify_nonce($nonce, 'shieldx_retire_update_manifest_' . $id)) {
            throw new \RuntimeException('Administrator authorization for manifest retirement is required.');
        }
    }

    private function withManifestLock(string $id, callable $operation): array
    {
        $dir = $this->root . '/' . $id;
        if (is_link($dir) || !is_dir($dir)) { throw new \RuntimeException('Update capture is unavailable.'); }
        $lock = @fopen($dir . '/lock', 'c');
        if (!is_resource($lock) || !flock($lock, LOCK_EX)) { throw new \RuntimeException('Update capture is busy.'); }
        try {
            $state = $this->read($dir . '/state', $id . ':state');
            if (($state['id'] ?? '') !== $id || ($state['format'] ?? null) !== 1) {
                throw new \RuntimeException('Update capture state is invalid.');
            }
            return $operation($dir, $state);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** Verifies one encrypted chunk or advances one missing/complete file. */
    private function preflightStep(array &$state): void
    {
        $check = $state['preflight'];
        if ($check['index'] === $state['count']) {
            if (!hash_equals($state['chain'], $check['chain'])) {
                throw new \RuntimeException('The update manifest digest does not match.');
            }
            $state['phase'] = 'preflight_complete';
            return;
        }
        $entry = $this->entry($state['id'], $check['index']);
        if (!hash_equals($check['chain'], $entry['previous_digest'])) {
            throw new \RuntimeException('The update manifest chain does not match.');
        }
        $snapshot = $this->snapshots->inspect($entry['snapshot']);
        if ($snapshot['status'] !== 'ready' || $snapshot['backup_verification_status'] !== 'verified'
            || $snapshot['relative'] !== $entry['path'] || $snapshot['before'] !== $entry['before']
            || $snapshot['intent'] !== ($entry['intent'] ?? null) || $snapshot['sha256'] !== $entry['sha256']
            || !in_array($state['id'], $snapshot['manifest_pins'] ?? [], true)) {
            throw new \RuntimeException('The update snapshot is missing or inconsistent.');
        }
        if ($check['chunk'] < $snapshot['chunks']) {
            $data = $this->snapshots->readChunk($snapshot['id'], $check['chunk']);
            $check['digest'] = PortableDigest::update($check['digest'], $data);
            $check['offset'] += strlen($data);
            $check['chunk']++;
        }
        if ($check['chunk'] === $snapshot['chunks']) {
            $exists = !empty($snapshot['before']['exists']);
            if (($exists && ($check['offset'] !== $snapshot['before']['size']
                    || !hash_equals($snapshot['sha256'], PortableDigest::finish($check['digest']))))
                || (!$exists && ($check['offset'] !== 0 || $snapshot['sha256'] !== ''))) {
                throw new \RuntimeException('The update snapshot failed readback.');
            }
            if (($check['target_verification'] ?? '') === '') {
                $this->snapshots->beginUpdateTargetVerification($snapshot['id'], $state['id']);
                $check['target_verification'] = 'verifying';
                $state['preflight'] = $check;
                return;
            }
            if ($check['target_verification'] !== 'verifying') {
                throw new \RuntimeException('The update target verification state is invalid.');
            }
            $target = $this->snapshots->stepUpdateTargetVerification($snapshot['id'], $state['id']);
            if (($target['status'] ?? '') !== 'verified') {
                $state['preflight'] = $check;
                return;
            }
            $check = ['index' => $check['index'] + 1, 'chunk' => 0, 'offset' => 0,
                'digest' => PortableDigest::create('sha256'),
                'chain' => self::advanceChain($check['chain'], $entry)];
        }
        $state['preflight'] = $check;
    }

    /** Read one authenticated manifest entry without scanning the directory. */
    public function entry(string $id, int $index): array
    {
        if (!preg_match('/^update-[a-f0-9]{32}$/D', $id) || $index < 0) {
            throw new \InvalidArgumentException('Invalid update manifest position.');
        }
        $dir = $this->root . '/' . $id;
        if (is_link($dir) || !is_dir($dir)) {
            throw new \RuntimeException('Update capture is unavailable.');
        }
        $state = $this->read($dir . '/state', $id . ':state');
        if (($state['id'] ?? '') !== $id || !is_int($state['count'] ?? null) || $index >= $state['count']) {
            throw new \RuntimeException('Update manifest position is unavailable.');
        }
        $entry = $this->read($dir . '/page-' . $index, $id . ':page:' . $index);
        if (($entry['index'] ?? null) !== $index) {
            throw new \RuntimeException('Update manifest position is invalid.');
        }
        return $entry;
    }

    private function summary(array $state): array
    {
        return ['id' => $state['id'], 'phase' => $state['phase'], 'count' => $state['count'],
            'manifest_digest' => $state['chain'], 'safe_to_apply' => false];
    }

    private function assertPath(string $path): void
    {
        if ($path === '' || strlen($path) > 1024 || strpos($path, '\\') !== false
            || !preg_match('~^[^/\x00-\x1f]+(?:/[^/\x00-\x1f]+)*$~D', $path)
            || preg_match('~(?:^|/)\.{1,2}(?:/|$)~', $path)) {
            throw new \InvalidArgumentException('Invalid update capture path.');
        }
    }

    private function assertToken($token): void
    {
        if (!is_string($token) || strlen($token) > 2048 || preg_match('/[\x00-\x1f]/', $token)) {
            throw new \RuntimeException('The update cursor token is invalid.');
        }
    }

    private function assertIntent($intent): void
    {
        if (!is_array($intent)) { throw new \RuntimeException('The update file intent is missing.'); }
        if (($intent['exists'] ?? null) === false && count($intent) === 1) { return; }
        if (($intent['exists'] ?? null) !== true || count($intent) !== 5 || !is_string($intent['sha256'] ?? null)
            || preg_match('/^[a-f0-9]{64}$/D', $intent['sha256']) !== 1 || !is_int($intent['mode'] ?? null)
            || ($intent['mode'] & 0170000) !== 0100000 || !is_int($intent['uid'] ?? null) || $intent['uid'] < 0
            || !is_int($intent['gid'] ?? null) || $intent['gid'] < 0) {
            throw new \RuntimeException('The update file intent is invalid.');
        }
    }

    private static function advanceChain(string $chain, array $entry): string
    {
        $encoded = wp_json_encode($entry);
        if (!is_string($encoded)) { throw new \RuntimeException('The update capture entry could not be encoded.'); }
        return hash('sha256', $chain . $encoded);
    }

    private function write(string $path, string $context, array $value): void
    {
        $json = wp_json_encode($value, JSON_UNESCAPED_SLASHES);
        $sealed = is_string($json) ? CryptoBox::protect($json, $this->key, $this->cryptoContext($context)) : '';
        if ($sealed === '') {
            throw new \RuntimeException('Update capture authentication is unavailable.');
        }
        $tmp = $path . '.tmp-' . bin2hex(random_bytes(8));
        $handle = @fopen($tmp, 'xb');
        if (!is_resource($handle)) {
            throw new \RuntimeException('Cannot write update capture.');
        }
        try {
            if (fwrite($handle, $sealed) !== strlen($sealed) || !fflush($handle) || (function_exists('fsync') && !fsync($handle))) {
                throw new \RuntimeException('Cannot synchronize update capture.');
            }
        } finally {
            fclose($handle);
        }
        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            throw new \RuntimeException('Cannot publish update capture.');
        }
        $this->syncDirectory(dirname($path));
    }

    private function read(string $path, string $context): array
    {
        if (is_link($path) || !is_file($path) || filesize($path) > 65536) {
            throw new \RuntimeException('The update capture is missing or invalid.');
        }
        $raw = file_get_contents($path);
        $plain = is_string($raw) ? CryptoBox::reveal($raw, $this->key, $this->cryptoContext($context)) : '';
        $value = Json::decodeArrayRaw($plain);
        if (!is_array($value)) {
            throw new \RuntimeException('The update capture failed authentication.');
        }
        return $value;
    }

    private function cryptoContext(string $context): string
    {
        return 'update-capture/' . hash_hmac('sha256', $this->site . '|' . $context, $this->key);
    }

    private function syncDirectory(string $path): void
    {
        $handle = @fopen($path, 'r');
        if (!is_resource($handle)) {
            throw new \RuntimeException('Cannot synchronize the update capture directory.');
        }
        try {
            if (function_exists('fsync') && !@fsync($handle)) {
                throw new \RuntimeException('Cannot synchronize the update capture directory.');
            }
        } finally {
            fclose($handle);
        }
    }
}
