<?php

declare(strict_types=1);

// Only run inside the separately named disposable Docker project.
if (getenv('SHIELDX_DB_PIN_REAL_FIXTURE') !== 'yes') { throw new RuntimeException('Disposable fixture opt-in required.'); }
define('SHIELDX_STORAGE_DIR', '/var/www/shield-x-pin-test-storage');
if (!is_dir(SHIELDX_STORAGE_DIR) && !mkdir(SHIELDX_STORAGE_DIR, 0700, true)) { throw new RuntimeException('Private fixture storage unavailable.'); }
define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';
if (DB_NAME !== 'shieldx_cas_verify' || get_option('siteurl') !== 'http://127.0.0.1:18097') {
    throw new RuntimeException('Only the disposable pin test site is allowed.');
}
define('SHIELDX_RECOVERY_DIR', WP_CONTENT_DIR . '/plugins/xerotact-shield-x-security/addons/shieldx-recovery/');
require_once SHIELDX_RECOVERY_DIR . 'includes/RecoveryInstaller.php';
require_once SHIELDX_RECOVERY_DIR . 'includes/RecoveryRepository.php';
wp_set_current_user(1);
$storage = \ShieldX\Storage\FileStorage::fromWordPress();
$storage->ensure();
$manager = new \ShieldX\Maintenance\DatabaseBackupManager($wpdb, $storage);
$registry = new \ShieldX\Maintenance\ArchivePinRegistry($storage, wp_salt('auth'));
$receiptFile = '/tmp/shieldx-real-pin-receipt.json';
$mode = $argv[1] ?? '';
if ($mode === 'prepare') {
    $repo = \ShieldXRecovery\RecoveryRepository::fromWordPress();
    if (!$repo->ensure()) { throw new RuntimeException('The disposable recovery vault could not be initialized.'); }
    \ShieldX\Maintenance\TargetedMutationFence::initializeFromWordPress();
    $table = 'wp_pin_real_' . bin2hex(random_bytes(8));
    $backupId = 'db-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    if ($wpdb->query("CREATE TABLE `{$table}` (id INT PRIMARY KEY, value VARCHAR(32)) ENGINE=InnoDB") === false
        || $wpdb->query("INSERT INTO `{$table}` VALUES (1, 'current')") === false) {
        throw new RuntimeException('The isolated pin test table could not be created.');
    }
    $dir = $manager->backupDirectory();
    if (!is_dir($dir) && !mkdir($dir, 0700, true)) { throw new RuntimeException('The fixture archive directory is unavailable.'); }
    $payload = ['backup_id' => $backupId, 'format' => 'shieldx-db-json-v1', 'tables' => [
        ['name' => $table, 'rows' => [['id' => 1, 'value' => 'restored']]],
    ]];
    $sign = new ReflectionMethod($manager, 'signPayload');
    $sign->setAccessible(true);
    $payload['signature'] = ['alg' => 'hmac-sha256', 'value' => $sign->invoke($manager, $payload)];
    $zip = new ZipArchive();
    if ($zip->open($dir . '/' . $backupId . '.zip', ZipArchive::CREATE) !== true
        || !$zip->addFromString($backupId . '.json', wp_json_encode($payload, JSON_UNESCAPED_SLASHES)) || !$zip->close()) {
        throw new RuntimeException('The signed fixture archive could not be created.');
    }
    if (($argv[2] ?? '') === 'sleep') {
        $trigger = 'pin_sleep_' . bin2hex(random_bytes(8));
        if ($wpdb->query("CREATE TRIGGER `{$trigger}` BEFORE INSERT ON `{$table}` FOR EACH ROW DO SLEEP(30)") === false) {
            throw new RuntimeException('The interrupted restore trigger could not be created.');
        }
    }
    file_put_contents($receiptFile, json_encode(['table' => $table, 'backup_id' => $backupId]), LOCK_EX);
    echo "PASS: disposable real interlock prepared\n";
    exit;
}
$receipt = is_file($receiptFile) ? json_decode((string) file_get_contents($receiptFile), true) : null;
if (!is_array($receipt) || preg_match('/^wp_pin_real_[a-f0-9]{16}$/D', (string) ($receipt['table'] ?? '')) !== 1
    || preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', (string) ($receipt['backup_id'] ?? '')) !== 1) {
    throw new RuntimeException('The disposable fixture receipt is invalid.');
}
if ($mode === 'run') {
    file_put_contents('/tmp/shieldx-real-pin.pid', (string) getmypid(), LOCK_EX);
    $result = $manager->restore($receipt['backup_id'], [$receipt['table']], false, false);
    echo json_encode($result) . "\n";
    exit;
}
if ($mode === 'inspect') {
    $pins = $registry->withExclusiveLock(static function (\ShieldX\Maintenance\ArchivePinRegistry $pins): array { return $pins->pinnedArchiveIds(); });
    $value = $wpdb->get_var('SELECT value FROM `' . $receipt['table'] . '` WHERE id=1');
    echo json_encode(['pinned' => in_array($receipt['backup_id'], $pins, true), 'value' => $value]) . "\n";
    exit;
}
throw new RuntimeException('The disposable fixture mode is invalid.');
