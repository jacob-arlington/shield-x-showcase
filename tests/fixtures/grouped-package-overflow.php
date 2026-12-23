<?php

declare(strict_types=1);

use ShieldX\Maintenance\NativePackageCapture;
use ShieldX\Maintenance\NativePackageRestore;
use ShieldX\Maintenance\NativeUpdateBackupPending;
use ShieldX\Maintenance\PackageUpdateBackup;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScopedLocalFile;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Support\PortableDigest;

// Run inside an initialized, disposable WordPress installation.
if (!defined('DB_NAME') || DB_NAME !== 'shieldx_budget') {
    throw new RuntimeException('Disposable package budget database required.');
}
require_once __DIR__ . '/native-plugin-zip-fallback.php';
wp_set_current_user(1);
require_once ABSPATH . 'wp-admin/includes/file.php';
WP_Filesystem();
update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true]);
$slug = 'backup-budget-' . bin2hex(random_bytes(5));
$installed = WP_PLUGIN_DIR . '/' . $slug;
$work = WP_CONTENT_DIR . '/upgrade/' . $slug;
$source = $work . '/' . $slug;
wp_mkdir_p($installed);
wp_mkdir_p($source);
$old = "<?php\n/* Plugin Name: Budget fixture */\n";
$new = $old . "// Updated\n";
file_put_contents($installed . '/main.php', $old);
file_put_contents($source . '/main.php', $new);
$hashes = [];
$large = getenv('SHIELDX_TEST_LARGE_FILE') === '1';
$sizes = $large ? ['asset.bin' => 112] : ['first.bin' => 6, 'second.bin' => 6];
foreach ($sizes as $name => $mib) {
    for ($i = 0; $i < $mib; $i++) {
        file_put_contents($installed . '/' . $name, random_bytes(1024 * 1024), FILE_APPEND);
        if ($large) {
            file_put_contents($work . '/incoming.bin', random_bytes(1024 * 1024), FILE_APPEND);
        }
    }
    $hashes[$name] = hash_file('sha256', $installed . '/' . $name);
}
if ($large) {
    copy($work . '/incoming.bin', $source . '/asset.bin');
}
$prepare = static function () use ($source, $work, $slug, $installed): array {
    return PackageUpdateBackup::prepare($source, $work, 'plugin', $slug . '/main.php', WP_PLUGIN_DIR, $installed, true);
};
$startCapture = microtime(true);
try {
    $prepare();
    throw new RuntimeException('Update proceeded before the large backup completed.');
} catch (NativeUpdateBackupPending $pending) {
    $capture = NativePackageCapture::fromWordPress();
    for ($i = 0; $i < 600 && $capture->status($pending->captureId)['status'] === 'running'; $i++) {
        NativePackageCapture::run($pending->captureId, true);
    }
    $status = $capture->status($pending->captureId);
    if ($status['status'] !== 'completed') {
        throw new RuntimeException('Capture did not finish: ' . $status['last_error']);
    }
}
printf("Capture and backup verification: %.2f s\n", microtime(true) - $startCapture);
// WordPress extracts the offered package again on retry.
wp_mkdir_p($source);
file_put_contents($source . '/main.php', $new);
if ($large) {
    copy($work . '/incoming.bin', $source . '/asset.bin');
}
$startRetry = microtime(true);
$point = $prepare();
printf("Retry authorization: %.2f s\n", microtime(true) - $startRetry);
if (empty($point['stream']) || file_get_contents($installed . '/main.php') !== $old) {
    throw new RuntimeException('Update retry did not use the completed backup.');
}
foreach ($hashes as $name => $hash) {
    if (hash_file('sha256', $installed . '/' . $name) !== $hash) {
        throw new RuntimeException('The installed files changed during backup.');
    }
    if ($large) {
        copy($source . '/' . $name, $installed . '/' . $name);
    } else {
        unlink($installed . '/' . $name);
    }
}
copy($source . '/main.php', $installed . '/main.php');
$startFinish = microtime(true);
PackageUpdateBackup::finish($point);
printf("Post-install verification: %.2f s\n", microtime(true) - $startFinish);
fclose($point['lock']);
fclose($point['target_lock']);
$startRestore = microtime(true);
$restore = new SetupScopeRestore();
$state = $restore->start($point['id'], 'local', 1);
if (getenv('SHIELDX_TEST_RESTORE_REPLAY') === '1') {
    $interrupt = static function ($option, $oldValue, $newValue): void {
        $stage = $newValue['package_cursor']['stage'] ?? [];
        if ($option === SetupScopeRestore::OPTION && ($newValue['status'] ?? '') === 'running'
            && ($stage['phase'] ?? '') === 'build' && $stage['size'] > 1048576) {
            throw new RuntimeException('Fixture interruption before staged writes.');
        }
    };
    add_action('updated_option', $interrupt, 10, 3);
    try {
        while ($state['status'] === 'running') {
            $state = $restore->step();
        }
    } finally {
        remove_action('updated_option', $interrupt);
    }
    if ($state['status'] !== 'paused' || ($state['package_cursor']['stage']['phase'] ?? '') !== 'build') {
        throw new RuntimeException('The restore did not pause at its durable build checkpoint.');
    }
    $cursor = $state['package_cursor'];
    $worker = NativePackageRestore::fromWordPress();
    // Resume the previous release's rolling digest from one durable staged chunk.
    $entry = $capture->record($point['stream']['job_id'], $cursor['index']);
    $snapshots = new \ShieldX\Maintenance\TargetedFileSnapshot(\ShieldX\Storage\FileStorage::fromWordPress(), ABSPATH, wp_salt('auth'));
    $first = $snapshots->readChunk($entry['snapshot'], 0);
    $file = ScopedLocalFile::stagingDirectory() . '/restore-package-' . $point['id'] . '/' . $cursor['stage']['name'];
    file_put_contents($file, $first);
    $cursor['stage']['block'] = 1;
    $cursor['stage']['offset'] = strlen($first);
    $cursor['stage']['inode'] = fileinode($file);
    $cursor['stage']['digest'] = PortableDigest::update(PortableDigest::create('sha256'), $first);
    do {
        $cursor = $worker->step($point['id'], $point['stream'], $cursor);
    } while ($cursor['stage']['phase'] === 'build');
    $handle = fopen($file, 'r+b');
    $byte = fread($handle, 1);
    rewind($handle);
    fwrite($handle, $byte ^ "\xff");
    fclose($handle);
    try {
        do {
            $cursor = $worker->step($point['id'], $point['stream'], $cursor);
        } while ($cursor['stage']['phase'] === 'readback');
        throw new RuntimeException('Damaged staging file passed verification.');
    } catch (RuntimeException $error) {
        if (!in_array($error->getMessage(), ['The assembled previous file failed verification.', 'The private package restore file cannot be verified.'], true)) {
            throw $error;
        }
    }
    $state = (new SetupScopeRestore())->resume();
}
for ($i = 0; $i < 2000 && $state['status'] === 'running'; $i++) {
    $state = $restore->step();
}
printf("Restore: %.2f s\n", microtime(true) - $startRestore);
if ($state['status'] !== 'completed' || file_get_contents($installed . '/main.php') !== $old) {
    throw new RuntimeException('Package restore failed: ' . ($state['last_error'] ?? $state['status']));
}
foreach ($hashes as $name => $hash) {
    if (hash_file('sha256', $installed . '/' . $name) !== $hash) {
        throw new RuntimeException('Restored file digest differs.');
    }
}
printf("PASS: %d MiB backup, protected update retry and byte-verified restore. Peak PHP allocation: %d MiB.\n",
    array_sum($sizes), memory_get_peak_usage(true) / 1048576);
