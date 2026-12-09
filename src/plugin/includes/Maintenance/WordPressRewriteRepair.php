<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\Hardening;
use ShieldX\Storage\FilesystemAdapter;
use ShieldX\Support\WordPressPaths;

defined('ABSPATH') || exit;

/** Repair and restore the WordPress-managed rewrite block in root .htaccess. */
final class WordPressRewriteRepair
{
    public const COMPONENT = 'file.wordpress_rewrite';
    private const SEPARATOR = "\n\n";

    public static function save(string $block, int $userId): array
    {
        if ($block === '' || self::block($block)[0] !== $block) {
            throw new \RuntimeException('The proposed WordPress rewrite block is invalid.');
        }
        $current = self::read();
        $before = self::state($current);
        $after = ['path_hash' => $before['path_hash'], 'exists' => true, 'block' => base64_encode($block)];
        if ($before === $after) {
            return ['changed' => false, 'restore_id' => '', 'protected' => false];
        }

        $policy = RestorePointSettings::fromWordPress();
        $mode = RestorePointManager::WORDPRESS_REWRITE;
        if ($policy->enabled() && BackupStorageSettings::fromWordPress()->usesGoogle()) {
            return ['backup_job_id' => RemoteSettingsSave::queueFileChange($mode, $before, $after, $userId)];
        }
        $next = self::project($current, $after, false);
        Hardening::verifyWordPressRewriteRules($block);
        if (self::read() !== $current) {
            throw new \RuntimeException('Root .htaccess changed during the rewrite sandbox check.');
        }
        $backup = $policy->enabled()
            ? ScopedChangeBackup::prepareSingleHostFile($mode, self::COMPONENT, $before, $after, $userId)
            : null;
        self::writeAndVerify($current, $next, $after);
        if ($backup !== null) {
            SetupScopeJournal::fromWordPress()->complete($backup['id'], self::COMPONENT, $after);
            ScopedChangeBackup::seal($backup['id']);
        }
        return ['changed' => true, 'restore_id' => $backup['id'] ?? '', 'protected' => $backup !== null];
    }

    public static function applyPrepared(array $before, array $after, callable $checkpoint): void
    {
        $current = self::read();
        if (self::state($current) !== $before || $before['path_hash'] !== $after['path_hash']) {
            throw new \RuntimeException('The WordPress rewrite block changed while its backup was pending.');
        }
        $next = self::project($current, $after, false);
        $block = base64_decode($after['block'], true);
        if (!is_string($block) || $block === '') {
            throw new \RuntimeException('The saved rewrite repair is invalid.');
        }
        Hardening::verifyWordPressRewriteRules($block);
        $checkpoint();
        self::writeAndVerify($current, $next, $after);
    }

    private static function writeAndVerify(array $current, ?string $next, array $after): void
    {
        self::write($current, $next);
        if (self::capture() !== $after) {
            throw new \RuntimeException('The WordPress rewrite block could not be verified.');
        }
    }

    public static function capture(): array
    {
        return self::state(self::read());
    }

    /** The restore worker supplies only authenticated before and intended states. */
    public static function restore(array $before, array $after, bool $preflight): void
    {
        $current = self::read();
        if ($before['path_hash'] !== $after['path_hash'] || self::state($current) !== $after) {
            throw new \RuntimeException('The WordPress rewrite block changed after the backup.');
        }
        $next = self::project($current, $before, true);
        $oldBlock = base64_decode($before['block'], true);
        if (!is_string($oldBlock)) {
            throw new \RuntimeException('The saved rewrite block is invalid.');
        }
        if ($preflight) {
            Hardening::verifyWordPressRewriteRules($oldBlock);
            return;
        }
        self::write($current, $next);
    }

    private static function project(array $file, array $desired, bool $restore): ?string
    {
        $contents = $file['contents'] ?? '';
        $block = base64_decode($desired['block'], true);
        if (!is_string($block) || ($block !== '' && self::block($block)[0] !== $block)) {
            throw new \RuntimeException('The saved WordPress rewrite block is invalid.');
        }
        [$existing, $position] = self::block($contents);
        if ($existing === '') {
            return $block . self::SEPARATOR . $contents;
        }
        $length = strlen($existing);
        if ($restore && $block === '' && substr($contents, $position + $length, strlen(self::SEPARATOR)) === self::SEPARATOR) {
            $length += strlen(self::SEPARATOR);
        }
        $result = substr_replace($contents, $block, $position, $length);
        return !$desired['exists'] && $result === '' ? null : $result;
    }

    /** @return array{0:string,1:int} */
    private static function block(string $contents): array
    {
        $starts = preg_match_all('/^# BEGIN WordPress[ \t]*\r?$/m', $contents, $start, PREG_OFFSET_CAPTURE);
        $ends = preg_match_all('/^# END WordPress[ \t]*\r?$/m', $contents, $end, PREG_OFFSET_CAPTURE);
        if ($starts === 0 && $ends === 0) {
            return ['', 0];
        }
        if ($starts !== 1 || $ends !== 1 || $start[0][0][1] >= $end[0][0][1]) {
            throw new \RuntimeException('Root .htaccess contains ambiguous WordPress rewrite markers.');
        }
        $position = $start[0][0][1];
        $length = $end[0][0][1] + strlen(rtrim($end[0][0][0], "\r")) - $position;
        if ($length > 65536) {
            throw new \RuntimeException('The WordPress rewrite block is too large for this repair.');
        }
        return [substr($contents, $position, $length), $position];
    }

    private static function state(array $file): array
    {
        return ['path_hash' => hash('sha256', $file['path']), 'exists' => $file['contents'] !== null,
            'block' => base64_encode(self::block($file['contents'] ?? '')[0])];
    }

    private static function read(): array
    {
        $root = realpath(WordPressPaths::root());
        if (!is_string($root) || !is_dir($root)) {
            throw new \RuntimeException('The WordPress rewrite file cannot be resolved.');
        }
        $path = rtrim(str_replace('\\', '/', $root), '/') . '/.htaccess';
        clearstatcache(true, $path);
        if (!is_link($path) && !file_exists($path)) {
            return ['path' => $path, 'contents' => null, 'identity' => null];
        }
        $stat = @lstat($path);
        if (!is_array($stat) || is_link($path) || !is_file($path) || (int) $stat['nlink'] !== 1 || $stat['size'] > 2097152) {
            throw new \RuntimeException('Root .htaccess is unavailable or exceeds the repair size limit.');
        }
        $contents = file_get_contents($path, false, null, 0, 2097153);
        if (!is_string($contents) || strlen($contents) !== $stat['size']) {
            throw new \RuntimeException('Root .htaccess could not be read exactly.');
        }
        return ['path' => $path, 'contents' => $contents, 'identity' => array_intersect_key($stat, array_flip(['dev', 'ino', 'mode', 'uid', 'gid']))];
    }

    private static function write(array $current, ?string $contents): void
    {
        if (self::read() !== $current) {
            throw new \RuntimeException('Root .htaccess changed while the rewrite operation was prepared.');
        }
        $filesystem = FilesystemAdapter::fromWordPress();
        $result = $contents === null
            ? $filesystem->delete($current['path'])
            : $filesystem->putContents($current['path'], $contents, ($current['identity']['mode'] ?? 0644) & 07777);
        $written = self::read();
        if (empty($result['ok']) || $written['contents'] !== $contents
            || ($current['identity'] !== null && $contents !== null && $written['identity'] !== $current['identity'])) {
            throw new \RuntimeException('The WordPress rewrite write could not be verified.');
        }
    }
}
