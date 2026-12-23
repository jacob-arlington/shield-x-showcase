<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\Hardening;
use ShieldX\Storage\FileStorage;
use ShieldX\Support\PrivateStoragePath;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- The signed config cleanup journal needs exclusive host locks, private file creation, and same-directory atomic replacement.

/** Recover exact removed lines using hashes of their neighboring lines. */
final class ConfigCleanupBackup
{
    public const COMPONENT = 'file.config_cleanup';
    public const MAX_BYTES = 2097152;
    public const BOOTSTRAP_CONSTANTS = ['DB_NAME', 'DB_USER', 'DB_PASSWORD', 'DB_HOST', 'ABSPATH', 'AUTH_KEY', 'SECURE_AUTH_KEY',
        'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT', 'WP_HOME', 'WP_SITEURL'];
    private const MAX_LINES = 32768;

    public static function save(string $path, array $lines, array $selected, string $next, int $userId): array
    {
        $expected = implode('', $lines);
        $policy = RestorePointSettings::fromWordPress();
        self::validatePhp($next, $expected);
        $storage = self::stagingDirectory();
        $lock = self::lock($storage);
        try {
            $current = self::read();
            if ($current['path'] !== str_replace('\\', '/', $path) || $current['contents'] !== $expected) {
                throw new \RuntimeException('wp-config.php changed after the cleanup preview.');
            }
            self::requireAtomicStaging($storage, $current);
            $backup = null;
            if ($policy->enabled()) {
                $before = self::state($current) + ['patches' => self::removedLines($lines, $selected)];
                if (self::insertRemovedLines($next, $before['patches']) !== $expected) {
                    throw new \RuntimeException('The selected lines cannot be restored unambiguously.');
                }
                $after = self::state(array_replace($current, ['contents' => $next]));
                $mode = RestorePointManager::CONFIG_CLEANUP;
                if (BackupStorageSettings::fromWordPress()->usesGoogle()) {
                    return ['backup_job_id' => RemoteSettingsSave::queueFileChange($mode, $before, $after, $userId)];
                }
                $backup = ScopedChangeBackup::prepareSingleHostFile($mode, self::COMPONENT, $before, $after, $userId);
            }
            self::write($storage, $current, $next);
            if ($backup !== null) {
                SetupScopeJournal::fromWordPress()->complete($backup['id'], self::COMPONENT, $after);
                ScopedChangeBackup::seal($backup['id']);
            }
            return ['restore_id' => $backup['id'] ?? '', 'protected' => $backup !== null];
        } finally {
            fclose($lock);
        }
    }

    /** Apply only the selected removals from a verified backup. */
    public static function applyPrepared(array $before, array $after, callable $checkpoint): void
    {
        $storage = self::stagingDirectory();
        $lock = self::lock($storage);
        try {
            $current = self::read();
            if (self::state($current) !== array_diff_key($before, ['patches' => true])) {
                throw new \RuntimeException('wp-config.php changed while its backup was pending.');
            }
            $next = $current['contents'];
            foreach (array_reverse($before['patches']) as $patch) {
                $offset = $patch['offset'] ?? null;
                $removed = base64_decode($patch['removed'], true);
                if (!is_int($offset) || $offset < 0 || !is_string($removed) || $removed === ''
                    || substr($next, $offset, strlen($removed)) !== $removed) {
                    throw new \RuntimeException('The selected configuration lines no longer match their backup.');
                }
                $next = substr_replace($next, '', $offset, strlen($removed));
            }
            if (self::state(array_replace($current, ['contents' => $next])) !== $after) {
                throw new \RuntimeException('The resulting configuration does not match the saved cleanup.');
            }
            self::validatePhp($next, $current['contents']);
            self::requireAtomicStaging($storage, $current);
            $checkpoint();
            self::write($storage, $current, $next);
        } finally {
            fclose($lock);
        }
    }

    public static function observe(array $before, ?array $after): array
    {
        $current = self::state(self::read());
        if ($current === array_diff_key($before, ['patches' => true])) {
            return $before;
        }
        if ($current === $after) {
            return $after;
        }
        throw new \RuntimeException('wp-config.php differs from both states in the cleanup backup.');
    }

    public static function restore(array $before, array $after, bool $preflight): void
    {
        $storage = self::stagingDirectory();
        $lock = self::lock($storage);
        try {
            $current = self::read();
            if (self::state($current)['path_hash'] !== $after['path_hash'] || $before['path_hash'] !== $after['path_hash']) {
                throw new \RuntimeException('The WordPress configuration path changed after cleanup.');
            }
            $next = self::insertRemovedLines($current['contents'], $before['patches']);
            self::validatePhp($next, $current['contents']);
            if (!$preflight) {
                self::requireAtomicStaging($storage, $current);
                self::write($storage, $current, $next);
            }
        } finally {
            fclose($lock);
        }
    }

    private static function removedLines(array $lines, array $selected): array
    {
        $patches = [];
        $count = count($lines);
        $offset = 0;
        for ($index = 0; $index < $count; $index++) {
            if (!isset($selected[$index + 1])) {
                $offset += strlen($lines[$index]);
                continue;
            }
            $left = isset($lines[$index - 1]) ? hash('sha256', $lines[$index - 1]) : null;
            $removed = $lines[$index];
            while (isset($selected[$index + 2])) {
                $removed .= $lines[++$index];
            }
            $right = isset($lines[$index + 1]) ? hash('sha256', $lines[$index + 1]) : null;
            $patches[] = ['left' => $left, 'right' => $right, 'removed' => base64_encode($removed), 'offset' => $offset];
            $offset += strlen($removed);
        }
        return $patches;
    }

    private static function insertRemovedLines(string $contents, array $patches): string
    {
        $lines = self::splitLines($contents);
        if (!is_array($lines) || $patches === []) {
            throw new \RuntimeException('The saved configuration cleanup is invalid.');
        }
        $positions = [];
        $offset = 0;
        $left = null;
        $count = count($lines);
        for ($index = 0; $index <= $count; $index++) {
            $right = $index === $count ? null : hash('sha256', $lines[$index]);
            $key = ($left ?? '-') . ':' . ($right ?? '-');
            $positions[$key] = array_key_exists($key, $positions) ? null : $offset;
            $offset += $index === $count ? 0 : strlen($lines[$index]);
            $left = $right;
        }
        $insertions = [];
        foreach ($patches as $patch) {
            $position = $positions[($patch['left'] ?? '-') . ':' . ($patch['right'] ?? '-')] ?? null;
            $removed = base64_decode($patch['removed'], true);
            if (!is_int($position) || isset($insertions[$position]) || !is_string($removed) || $removed === '') {
                throw new \RuntimeException('A saved configuration line conflicts with later edits.');
            }
            $insertions[$position] = $removed;
        }
        krsort($insertions, SORT_NUMERIC);
        foreach ($insertions as $position => $removed) {
            $contents = substr_replace($contents, $removed, $position, 0);
        }
        return $contents;
    }

    public static function splitLines(string $contents): ?array
    {
        if (strlen($contents) > self::MAX_BYTES || substr_count($contents, "\n") > self::MAX_LINES) {
            return null;
        }
        $lines = preg_split('/(?<=\n)/', $contents, -1, PREG_SPLIT_NO_EMPTY);
        return is_array($lines) ? $lines : null;
    }

    private static function state(array $file): array
    {
        return ['path_hash' => hash('sha256', $file['path']), 'sha256' => hash('sha256', $file['contents'])];
    }

    private static function read(): array
    {
        $target = Hardening::setupFileTargets()['config']['path'];
        clearstatcache(true, $target);
        $path = realpath($target);
        $stat = @lstat($target);
        if (!is_string($path) || !is_array($stat) || is_link($target) || !is_file($target)
            || $stat['nlink'] !== 1 || $stat['size'] > self::MAX_BYTES) {
            throw new \RuntimeException('The active wp-config.php is unavailable or too large for guided cleanup.');
        }
        // Read only the bounded active configuration and retain unrelated bytes in memory.
        $contents = file_get_contents($path, false, null, 0, self::MAX_BYTES + 1);
        if (!is_string($contents) || strlen($contents) !== $stat['size']) {
            throw new \RuntimeException('The active wp-config.php could not be read exactly.');
        }
        return ['path' => str_replace('\\', '/', $path), 'contents' => $contents,
            'identity' => array_intersect_key($stat, array_flip(['dev', 'ino', 'mode', 'uid', 'gid']))];
    }

    private static function validatePhp(string $contents, string $previous = ''): void
    {
        if (strlen($contents) > self::MAX_BYTES || !function_exists('token_get_all') || !defined('TOKEN_PARSE')
            || preg_match('/^(?:\xEF\xBB\xBF)?<\?php\s/i', $contents) !== 1) {
            throw new \RuntimeException('The proposed configuration cannot be checked.');
        }
        $tokens = token_get_all($contents, TOKEN_PARSE);
        foreach ($tokens as $token) {
            if (is_array($token) && $token[0] === T_INLINE_HTML
                && trim(preg_replace('/^\xEF\xBB\xBF/', '', $token[1]) ?? $token[1]) !== '') {
                throw new \RuntimeException('The proposed configuration contains output outside PHP.');
            }
        }
        if ($previous !== '' && self::bootstrapSignatures($tokens) !== self::bootstrapSignatures(token_get_all($previous, TOKEN_PARSE))) {
            throw new \RuntimeException('The proposed cleanup changes protected WordPress configuration values.');
        }
    }

    private static function bootstrapSignatures(array $tokens): array
    {
        $code = [];
        foreach ($tokens as $token) {
            if (!is_array($token) || !in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                $code[] = is_array($token) ? $token[1] : $token;
            }
        }
        $result = [];
        $count = count($code);
        for ($index = 0; $index < $count; $index++) {
            $next = $code[$index + 1] ?? '';
            if ($code[$index] === '$table_prefix' && $next === '=') {
                $end = $index + 2;
                while ($end < $count && $code[$end] !== ';') {
                    $end++;
                }
            } elseif (strcasecmp(ltrim($code[$index], '\\'), 'define') === 0 && $next === '('
                && in_array(strtoupper(trim($code[$index + 2] ?? '', '\'"')), self::BOOTSTRAP_CONSTANTS, true)) {
                $depth = 1;
                $end = $index + 2;
                while ($end < $count && $depth !== 0) {
                    $depth += (int) ($code[$end] === '(') - (int) ($code[$end] === ')');
                    $end++;
                }
            } else {
                continue;
            }
            $result[] = hash('sha256', serialize(array_slice($code, $index, $end - $index)));
        }
        return $result;
    }

    private static function stagingDirectory(): string
    {
        $storage = FileStorage::fromWordPress();
        // A missing folder is created empty first. The check still runs before any data is written.
        $storage->ensure();
        PrivateStoragePath::assertOutsideServedRoot($storage->baseDir());
        $directory = $storage->baseDir() . '/config-cleanup-stage';
        if (!is_dir($directory) && !@mkdir($directory, 0700) && !is_dir($directory)) {
            throw new \RuntimeException('The private configuration staging directory could not be created.');
        }
        clearstatcache(true, $directory);
        $permissions = fileperms($directory);
        if (is_link($directory) || !is_int($permissions) || ($permissions & 0077) !== 0) {
            throw new \RuntimeException('The configuration staging directory is not private.');
        }
        return $directory;
    }

    /** @return resource */
    private static function lock(string $storage)
    {
        $path = $storage . '/config-cleanup.lock';
        $lock = is_link($path) ? false : @fopen($path, 'c+b');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            throw new \RuntimeException('Another guided configuration operation is running.');
        }
        return $lock;
    }

    private static function write(string $storage, array $current, string $contents): void
    {
        $identity = $current['identity'];
        $temporary = $storage . '/config-stage-' . bin2hex(random_bytes(16));
        $handle = @fopen($temporary, 'x+b');
        if ($handle === false) {
            throw new \RuntimeException('The private configuration stage could not be created.');
        }
        try {
            $mode = $identity['mode'] & 07777;
            if (!chmod($temporary, 0600) || fwrite($handle, $contents) !== strlen($contents) || !fflush($handle)
                || (function_exists('fsync') && !fsync($handle)) || !chmod($temporary, $mode)) {
                throw new \RuntimeException('The private configuration stage could not be written completely.');
            }
            $staged = fstat($handle);
            if (!is_array($staged) || $staged['uid'] !== $identity['uid'] || $staged['gid'] !== $identity['gid']
                || $staged['mode'] !== $identity['mode'] || !rewind($handle) || stream_get_contents($handle) !== $contents) {
                throw new \RuntimeException('The new configuration or its permissions could not be verified.');
            }
            if (self::read() !== $current || !rename($temporary, $current['path'])) {
                throw new \RuntimeException('The active configuration changed or could not be replaced atomically.');
            }
            if (function_exists('opcache_invalidate')) {
                @opcache_invalidate($current['path'], true);
            }
            $published = self::read();
            if ($published['contents'] !== $contents || $published['identity'] !== array_intersect_key($staged, $identity)) {
                throw new \RuntimeException('The new configuration could not be verified after publication.');
            }
        } finally {
            fclose($handle);
            if (is_file($temporary)) {
                unlink($temporary);
            }
        }
    }

    private static function requireAtomicStaging(string $storage, array $current): void
    {
        $stat = @stat($storage);
        if (!is_array($stat) || $stat['dev'] !== $current['identity']['dev']) {
            throw new \RuntimeException('Private staging must be on the configuration filesystem.');
        }
        // PHP may fall back to copy on a cross-mount rename even when device IDs match.
        // Test the mount boundary with an empty file before staging configuration bytes.
        $name = '.shieldx-config-check-' . bin2hex(random_bytes(16));
        $source = $storage . '/' . $name;
        $target = dirname($current['path']) . '/' . $name;
        $handle = @fopen($source, 'x+b');
        if ($handle === false) {
            throw new \RuntimeException('The private configuration filesystem check could not be prepared.');
        }
        fclose($handle);
        try {
            if (!@link($source, $target)) {
                throw new \RuntimeException('Private configuration staging cannot be published atomically on this mount.');
            }
            if (!unlink($target)) {
                throw new \RuntimeException('The empty configuration filesystem check could not be removed.');
            }
        } finally {
            unlink($source);
        }
    }
}
