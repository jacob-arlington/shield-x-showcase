<?php

declare(strict_types=1);

// The interlock below is a fixture stub. SQL and archive handling use the real plugin and disposable database.
namespace ShieldX\Maintenance {
    final class TargetedMutationFence
    {
        public static $interrupt = false;
        public static function withRecoveryBroadMutation(callable $operation): array
        {
            if (self::$interrupt) { throw new \RuntimeException('fixture interruption'); }
            return $operation();
        }
        public static function fromWordPress(): self { return new self(); }
        public function withMutation(callable $operation): array { return $operation(); }
    }
}

namespace {
    $directory = '/tmp/shieldx-db-pin-smoke-' . bin2hex(random_bytes(8));
    define('SHIELDX_STORAGE_DIR', $directory);
    $_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
    require '/var/www/html/wp-load.php';
    define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);

    if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') {
        throw new \RuntimeException('Only the disposable fixture database is allowed.');
    }
    $storage = \ShieldX\Storage\FileStorage::fromWordPress();
    $storage->ensure();
    $manager = new \ShieldX\Maintenance\DatabaseBackupManager($wpdb, $storage);
    $table = 'wp_pin_smoke_' . bin2hex(random_bytes(8));
    $successId = 'db-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $interruptedId = 'db-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $checks = 0;
    $assert = static function (bool $ok, string $message) use (&$checks): void {
        $checks++;
        if (!$ok) { throw new \RuntimeException($message); }
    };
    try {
        if ($wpdb->query("CREATE TABLE `{$table}` (id INT PRIMARY KEY, value VARCHAR(32)) ENGINE=InnoDB") === false
            || $wpdb->query("INSERT INTO `{$table}` VALUES (1, 'current')") === false) {
            throw new \RuntimeException('The isolated test table could not be created.');
        }
        $dir = $manager->backupDirectory();
        if (!is_dir($dir) && !mkdir($dir, 0700, true)) { throw new \RuntimeException('Could not create fixture archive directory.'); }
        $sign = new \ReflectionMethod($manager, 'signPayload');
        $sign->setAccessible(true);
        foreach ([$successId, $interruptedId] as $id) {
            $payload = ['backup_id' => $id, 'format' => 'shieldx-db-json-v1', 'tables' => [
                ['name' => $table, 'rows' => [['id' => 1, 'value' => 'restored']]],
            ]];
            $payload['signature'] = ['alg' => 'hmac-sha256', 'value' => $sign->invoke($manager, $payload)];
            $zip = new \ZipArchive();
            if ($zip->open($dir . '/' . $id . '.zip', \ZipArchive::CREATE) !== true
                || !$zip->addFromString($id . '.json', wp_json_encode($payload, JSON_UNESCAPED_SLASHES)) || !$zip->close()) {
                throw new \RuntimeException('Could not create the signed fixture archive.');
            }
        }
        \ShieldX\Maintenance\TargetedMutationFence::$interrupt = true;
        $failed = $manager->restore($interruptedId, [$table], false, false);
        $assert(empty($failed['ok']) && !empty($failed['archive_pin_retained']), 'An interrupted restore did not retain its archive pin: ' . wp_json_encode($failed));
        $assert($wpdb->get_var("SELECT value FROM `{$table}` WHERE id=1") === 'current', 'An interrupted restore changed the fixture table.');
        \ShieldX\Maintenance\TargetedMutationFence::$interrupt = false;
        $downloadOwner = \ShieldX\Maintenance\DatabaseDownloadPin::operationId($successId);
        (new \ShieldX\Maintenance\ArchivePinRegistry($storage, wp_salt('auth')))->withExclusiveLock(
            static function (\ShieldX\Maintenance\ArchivePinRegistry $pins) use ($successId, $downloadOwner): void {
                $pins->pin($successId, $downloadOwner, 'remote_restore');
            }
        );
        $done = $manager->restore($successId, [$table], false, false);
        $assert(!empty($done['ok']), 'The fixture database restore did not succeed: ' . (string) ($done['message'] ?? ''));
        $assert($wpdb->get_var("SELECT value FROM `{$table}` WHERE id=1") === 'restored', 'The fixture row was not restored.');
        $ids = (new \ShieldX\Maintenance\ArchivePinRegistry($storage, wp_salt('auth')))->withExclusiveLock(
            static function (\ShieldX\Maintenance\ArchivePinRegistry $registry): array { return $registry->pinnedArchiveIds(); }
        );
        $assert(in_array($interruptedId, $ids, true), 'The interrupted restore pin was lost.');
        $assert(!in_array($successId, $ids, true), 'The successful restore pin was not released.');
        echo 'PASS: ' . $checks . " checks; Recovery fence is fixture-stubbed.\n";
    } finally {
        $wpdb->query("DROP TABLE IF EXISTS `{$table}`");
        $storage->remove();
    }
}
