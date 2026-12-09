<?php

declare(strict_types=1);

if (getenv('SHIELDX_DB_PIN_REAL_FIXTURE') !== 'yes') { throw new RuntimeException('Disposable fixture opt-in required.'); }
define('SHIELDX_STORAGE_DIR', '/var/www/shield-x-pin-test-storage');
define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';
if (DB_NAME !== 'shieldx_cas_verify' || get_option('siteurl') !== 'http://127.0.0.1:18097') {
    throw new RuntimeException('Only the disposable pin test site is allowed.');
}
define('SHIELDX_RECOVERY_DIR', WP_CONTENT_DIR . '/plugins/xerotact-shield-x-security/addons/shieldx-recovery/');
require_once SHIELDX_RECOVERY_DIR . 'includes/RecoveryInstaller.php';
require_once SHIELDX_RECOVERY_DIR . 'includes/RecoveryRepository.php';
$repo = \ShieldXRecovery\RecoveryRepository::fromWordPress();
$vault = $repo->vaultDir();
$mode = $argv[1] ?? '';
$lock = null;
$moved = '';
$originalState = null;
if ($mode === 'active') {
    $lock = fopen($vault . '/.targeted-quarantine.lock', 'c+b');
    if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) { throw new RuntimeException('Could not hold the fixture writer lock.'); }
} elseif ($mode === 'corrupt') {
    file_put_contents($vault . '/targeted-quarantine.json', 'corrupt', LOCK_EX);
} elseif ($mode === 'unavailable') {
    $moved = $vault . '/jobs-fixture-held';
    $originalState = file_get_contents($vault . '/targeted-quarantine.json');
    if (!is_string($originalState) || file_exists($moved) || !rename($vault . '/jobs', $moved)
        || !symlink('/dev/null', $vault . '/jobs') || file_put_contents($vault . '/targeted-quarantine.json', 'corrupt', LOCK_EX) === false) {
        throw new RuntimeException('Could not isolate the fixture protections.');
    }
} elseif ($mode !== 'available') {
    throw new RuntimeException('Fixture mode is invalid.');
}
try {
    $called = false;
    $outcome = \ShieldX\Maintenance\TargetedMutationFence::withEmergencyPreparation(static function () use (&$called): string {
        \ShieldX\Maintenance\TargetedMutationFence::requireRecoveryPreparation();
        $called = true;
        return 'emergency-continued';
    });
    if (!$called || $outcome['result'] !== 'emergency-continued') { throw new RuntimeException('Emergency preparation did not continue.'); }
    if (in_array($mode, ['active', 'corrupt', 'unavailable'], true) && $outcome['warning'] === '') {
        throw new RuntimeException('The emergency warning was missing.');
    }
    if ($mode !== 'unavailable' && (glob($vault . '/jobs/job-*/targeted-quarantine-required') ?: []) === []) {
        throw new RuntimeException('The durable emergency review marker is missing.');
    }
    if (\ShieldX\Maintenance\ExperimentalGuardedRateReadiness::ready() || \ShieldX\Admin\ReviewedFileEditAjax::ready()) {
        throw new RuntimeException('A public targeted writer is enabled while emergency protection is uncertain.');
    }
    try {
        \ShieldX\Maintenance\TargetedMutationFence::requireRecoveryPreparation();
        throw new RuntimeException('The emergency context leaked after its callback.');
    } catch (\RuntimeException $error) {
        if (strpos($error->getMessage(), 'context is required') === false) { throw $error; }
    }
    echo json_encode(['mode' => $mode, 'continued' => true, 'warning' => $outcome['warning'], 'public_writers_ready' => false]) . "\n";
} finally {
    if (is_resource($lock)) { flock($lock, LOCK_UN); fclose($lock); }
    if ($moved !== '') {
        unlink($vault . '/jobs');
        if (!rename($moved, $vault . '/jobs') || file_put_contents($vault . '/targeted-quarantine.json', $originalState, LOCK_EX) === false) {
            throw new RuntimeException('Could not return the disposable fixture protections.');
        }
    }
}
