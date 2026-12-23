<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/**
 * For hosts where all SHIELD-X archive writers honor durable pins. This checks
 * file identity and the signed root manifest on each call; it cannot detect
 * arbitrary uncoordinated same-identity edits to already verified data pages.
 */
final class CooperativeBackupSurvivor implements BackupSurvivorImmutability
{
    public function measure(string $path): string
    {
        $name = basename($path);
        if (!class_exists('ZipArchive') || is_link($path) || !is_file($path)
            || preg_match('/^(?:[a-f0-9]{32}-)?(db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32})\.zip$/D', $name, $match) !== 1) {
            throw new \RuntimeException('The cooperative survivor is unavailable.');
        }
        clearstatcache(true, $path);
        $before = @stat($path);
        $zip = new \ZipArchive();
        if (!is_array($before) || $zip->open($path) !== true) { throw new \RuntimeException('The cooperative survivor cannot be opened.'); }
        try {
            $entry = $zip->statName($match[1] . '.json');
            if (!is_array($entry) || (int) ($entry['size'] ?? 0) < 1 || (int) $entry['size'] > 8388608) {
                throw new \RuntimeException('The cooperative survivor manifest is missing or oversized.');
            }
            $manifest = $zip->getFromName($match[1] . '.json');
            if (!is_string($manifest) || strlen($manifest) !== (int) $entry['size']) {
                throw new \RuntimeException('The cooperative survivor manifest could not be read.');
            }
        } finally { $zip->close(); }
        clearstatcache(true, $path);
        $after = @stat($path);
        $identity = static function (array $stat): array {
            return [(int) $stat['dev'], (int) $stat['ino'], (int) $stat['size'], (int) $stat['mtime'], (int) $stat['ctime']];
        };
        if (!is_array($after) || $identity($before) !== $identity($after)) {
            throw new \RuntimeException('The cooperative survivor changed during inspection.');
        }
        return 'sha256:' . hash('sha256', serialize([$identity($after), hash('sha256', $manifest)]));
    }
}
