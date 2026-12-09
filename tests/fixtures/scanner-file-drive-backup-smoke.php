<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
$_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
require $fixture . '/public/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once __DIR__ . '/native-update-fake-drive.php';

use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\ConfigCleanupBackup;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ReviewedFileBackup;
use ShieldX\Maintenance\ScopedChangeBackup;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Maintenance\WordPressRewriteRepair;
use ShieldX\Scanner\ScannerRemediation;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('Disposable scanner file staging is required.');
}

$assert = static function (bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
};
$storage = getenv('SHIELDX_SCANNER_STORAGE_MODE') ?: 'local';
$driveMode = in_array($storage, ['google', 'both'], true);
$config = ABSPATH . 'wp-config.php';
$rewrite = ABSPATH . '.htaccess';
$configOriginal = file_get_contents($config);
$rewriteOriginal = is_file($rewrite) ? file_get_contents($rewrite) : null;
$opts = [];
foreach ([BackupStorageSettings::OPTION_NAME, RestorePointSettings::OPTION_NAME, GoogleDriveSettings::OPTION_NAME, SetupScopeRestore::OPTION, 'cron', 'permalink_structure'] as $name) {
    $opts[$name] = get_option($name, null);
}
$manager = RestorePointManager::fromWordPress();
$pointFiles = static function () use ($manager): array {
    return glob($manager->restoreDirectory() . '/restore-*/manifest.json') ?: [];
};
$archiveDirectory = DatabaseBackupManager::fromWordPress()->backupDirectory();
$dbBackups = glob($archiveDirectory . '/db-*.zip') ?: [];
$probes = 0;
$sandboxPass = true;
add_filter('pre_http_request', static function ($previous, array $args, string $url) use (&$probes, &$sandboxPass) {
    if (preg_match('~^http://127[.]0[.]0[.]1:18098/(shieldx-config-check-[a-f0-9]{24})/$~D', $url, $matches) === 1) {
        $probes++;
        if ($sandboxPass && getenv('SHIELDX_USE_APACHE_PROBE') === '1') {
            return wp_remote_get('http://127.0.0.1/' . $matches[1] . '/', ['redirection' => 0, 'timeout' => 5]);
        }
        $body = file_get_contents(ABSPATH . $matches[1] . '/index.php');
        return ['response' => ['code' => $sandboxPass ? 200 : 500], 'body' => $sandboxPass ? $body : '', 'headers' => []];
    }
    if (getenv('SHIELDX_USE_APACHE_PROBE') === '1' && preg_match('~^http://127[.]0[.]0[.]1/shieldx-config-check-[a-f0-9]{24}/$~D', $url) === 1) {
        return $previous;
    }
    return new WP_Error('offline_fixture', 'Only simulated Drive and the sandbox are allowed.');
}, 10, 3);

try {
    wp_set_current_user(1);
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => $storage], false);
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    delete_option(SetupScopeRestore::OPTION);
    update_option('permalink_structure', '/%postname%/');
    $GLOBALS['wp_rewrite']->init();
    RequestCache::clear();
    if ($driveMode) {
        $google = GoogleDriveSettings::fromWordPress();
        $assert($google->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not seed simulated Drive credentials.');
        $google->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
        $google->clearAccessTokenCache();
        $drive = new ShieldXNativeUpdateFakeDrive();
        add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
    }
    $worker = static function (string $id, bool $stopBeforeApply = false): array {
        wp_set_current_user(0);
        try {
            for ($step = 0; $step < 80; $step++) {
                $current = RemoteSettingsSave::status($id, 1);
                if ($current['status'] !== 'running' || ($stopBeforeApply && $current['phase'] === 'apply')) {
                    return $current;
                }
                RemoteSettingsSave::run($id);
            }
        } finally {
            wp_set_current_user(1);
        }
        throw new RuntimeException('The backup worker did not reach the requested checkpoint.');
    };
    $restore = static function (string $id) use ($driveMode): array {
        $job = new SetupScopeRestore();
        $state = $job->start($id, $driveMode ? 'google' : 'local', 1);
        for ($step = 0; $step < 80 && $state['status'] === 'running'; $step++) {
            $state = $job->step();
        }
        return $state;
    };
    $checkPoint = static function (string $id, string $mode, string $component) use ($manager, $driveMode, $storage, $assert): void {
        $local = $manager->completedSetupManifest($id);
        if ($driveMode) {
            $remote = BackupStorageManager::fromWordPress();
            $manifest = $remote->scopedSetupRemoteSummary($id);
            $assert(($manifest['scope_mode'] ?? '') === $mode && count($remote->verifiedNativeUpdateObjects($id)) === 2,
                'The scoped remote backup is missing.');
        } else {
            $manifest = $local;
        }
        $assert(($local !== []) === ($storage !== 'google') && ($manifest['scope_file_targets'] ?? []) === [$component]
            && empty($manifest['scope_option_fields']) && empty($manifest['include_database']), 'The backup has unexpected scope or storage.');
    };
    $scan = ScannerRemediation::fromWordPress();
    $cleanup = static function () use ($scan): array {
        $review = $scan->previewProtectedConfigCleanup('wp-config.php');
        $selected = array_values(array_column(array_filter($review['candidates'], static function (array $candidate): bool {
            return strpos($candidate['snippet'], 'fixture-cleanup-') !== false;
        }), 'line'));
        if (count($selected) !== 2) {
            throw new RuntimeException('Did not find the two fixture cleanup lines.');
        }
        $action = 'shieldx_cleanup_config_file';
        return $scan->cleanupProtectedConfig('wp-config.php', $selected, 1, $action, wp_create_nonce($action), $review['config_hash']);
    };
    $noise = '// fixture-unrelated-config-setting';
    $fixtureConfig = "<?php\n// base64_decode('fixture-cleanup-one');\n" . $noise . "\n// base64_decode('fixture-cleanup-two');"
        . substr($configOriginal, strlen('<?php'));
    file_put_contents($config, $fixtureConfig);
    if ($driveMode) {
        $drive->checksumFailure = true;
        $result = $cleanup();
        $id = $result['backup_job_id'] ?? '';
        $assert($id !== '' && empty($manager->deleteById($id)['ok']), 'Backup cleanup could delete a running required point.');
        $assert($worker($id)['status'] === 'failed' && file_get_contents($config) === $fixtureConfig,
            'A bad Drive checksum failed to stop the configuration cleanup.');
        $assert(!empty($manager->deleteById($id)['ok']) && !is_dir($manager->restoreDirectory() . '/' . $id),
            'Explicit cleanup could not delete the failed point for a change that never started.');
        $drive->checksumFailure = false;
        $result = $cleanup();
        $id = $result['backup_job_id'];
        $assert($worker($id, true)['phase'] === 'apply', 'The conflicting cleanup did not upload.');
        file_put_contents($config, $fixtureConfig . "\n// fixture concurrent config edit\n");
        $assert($worker($id)['status'] === 'failed' && strpos(file_get_contents($config), 'fixture-cleanup-one') !== false,
            'A concurrent configuration change was overwritten.');
        file_put_contents($config, $fixtureConfig);
    }
    $result = $cleanup();
    $assert(!empty($result['ok']), 'Could not submit the guided cleanup.');
    $id = $result['backup_job_id'] ?? $result['restore_id'];
    if ($driveMode) {
        $assert(file_get_contents($config) === $fixtureConfig && $worker($id, true)['phase'] === 'apply'
            && file_get_contents($config) === $fixtureConfig, 'Configuration changed before Drive verification.');
        $assert(BackupStorageManager::fromWordPress()->scopedSetupRemoteSummary($id)['scope_status'] === 'prepared',
            'Backup offered the uploaded point before its operation committed.');
        $component = SetupScopeJournal::fromWordPress()->read($id)['components'][ConfigCleanupBackup::COMPONENT];
        $assert(count($component['before']['patches']) === 2 && !isset($component['before']['contents'])
            && strpos(serialize($component), $noise) === false, 'Unrelated configuration was captured.');
        try {
            ScopedChangeBackup::verify($id, RestorePointManager::CONFIG_CLEANUP);
            throw new LogicException('Pending remote backup is available for local verification.');
        } catch (RuntimeException $error) {
            $assert(strpos($error->getMessage(), 'queued change has not started') !== false, 'The local verification failed for an unexpected reason.');
        }
        $state = $worker($id);
        $assert($state['status'] === 'completed', 'Guided cleanup did not apply. ' . ($state['last_error'] ?? ''));
    }
    $assert(strpos(file_get_contents($config), 'fixture-cleanup-') === false && $probes === 0, 'Guided cleanup did not remove only its selected lines.');
    $checkPoint($id, RestorePointManager::CONFIG_CLEANUP, ConfigCleanupBackup::COMPONENT);
    $conflicting = str_replace($noise, '// edited cleanup anchor', file_get_contents($config));
    file_put_contents($config, $conflicting);
    $assert($restore($id)['status'] === 'failed' && file_get_contents($config) === $conflicting, 'A conflicting cleanup restore changed the configuration.');
    $clean = preg_replace("/^\/\/ base64_decode\('fixture-cleanup-.*\n/m", '', $fixtureConfig);
    $later = "\n// fixture later unrelated configuration edit\n";
    file_put_contents($config, $clean . $later);
    $assert($restore($id)['status'] === 'completed' && file_get_contents($config) === $fixtureConfig . $later,
        'The cleanup restore lost an unrelated later edit.');
    file_put_contents($config, $configOriginal);

    if (is_file($rewrite)) {
        unlink($rewrite);
    }
    $repair = static function () use ($scan): array {
        $action = 'shieldx_repair_htaccess';
        return $scan->repairHtaccess(1, $action, wp_create_nonce($action));
    };
    if ($driveMode) {
        $sandboxPass = false;
        $result = $repair();
        $id = $result['backup_job_id'] ?? '';
        $assert($id !== '' && $worker($id)['status'] === 'failed' && !is_file($rewrite),
            'The required rewrite sandbox failure did not stop the queued write.');
        $assert(BackupStorageManager::fromWordPress()->scopedSetupRemoteSummary($id)['scope_status'] === 'prepared'
            && $restore($id)['status'] === 'failed' && !is_file($rewrite), 'Restore could reuse the uploaded point from the cancelled rewrite.');
        $sandboxPass = true;
    }
    $result = $repair();
    $assert(!empty($result['ok']), 'Could not submit the WordPress rewrite repair. ' . ($result['message'] ?? ''));
    $id = $result['backup_job_id'] ?? $result['restore_id'];
    if ($driveMode) {
        $preProbe = $probes;
        $assert($worker($id, true)['phase'] === 'apply' && !is_file($rewrite) && $probes === $preProbe,
            'Rewrite probed or wrote the root file before the backup was verified.');
        $state = $worker($id);
        $assert($state['status'] === 'completed' && $probes > $preProbe, 'Rewrite failed after the verified upload. ' . ($state['last_error'] ?? ''));
    }
    $assert(is_file($rewrite), 'Rewrite did not create the missing .htaccess file.');
    $checkPoint($id, RestorePointManager::WORDPRESS_REWRITE, WordPressRewriteRepair::COMPONENT);
    $points = $pointFiles();
    $noop = $repair();
    $assert(!empty($noop['ok']) && empty($noop['restore_id']) && empty($noop['backup_job_id']) && $pointFiles() === $points,
        'Unchanged rewrite rules created another backup.');
    $assert($restore($id)['status'] === 'completed' && !is_file($rewrite), 'Restore did not remove the previously missing rewrite file.');

    $relative = 'wp-content/plugins/scanner-file-smoke/selected.txt';
    $editTarget = ABSPATH . $relative;
    mkdir(dirname($editTarget), 0700);
    $neighbor = dirname($editTarget) . '/unrelated.txt';
    $past = str_repeat("Previous reviewed file text.\n", 16000);
    $next = str_repeat("Approved reviewed file text.\n", 16000);
    file_put_contents($editTarget, $past);
    chmod($editTarget, 0640);
    file_put_contents($neighbor, 'Unchanged file');
    $edit = static function (string $replacement) use ($scan, $relative, $past): array {
        $action = 'shieldx_save_compared_plugin_file';
        return $scan->replaceCurrentTextFile($relative, hash('sha256', $past), $replacement, 1, $action, wp_create_nonce($action));
    };
    $points = $pointFiles();
    $unchanged = $edit($past);
    $assert(!empty($unchanged['ok']) && $pointFiles() === $points, 'An unchanged reviewed file created a backup.');
    $result = $edit($next);
    $assert(!empty($result['ok']), 'Could not submit the reviewed edit. ' . ($result['message'] ?? ''));
    $id = $result['backup_job_id'] ?? $result['restore_id'];
    if ($driveMode) {
        $assert($worker($id, true)['phase'] === 'apply' && file_get_contents($editTarget) === $past,
            'The reviewed edit wrote before the multi-step Drive upload was verified.');
        $prepared = $manager->nativeUpdateRemoteManifest($id, RestorePointManager::REVIEWED_FILE_EDIT);
        $assert($prepared['scope_receipt']['size'] > 262144, 'The reviewed edit fixture did not exercise a multi-step upload.');
        $state = $worker($id);
        $assert($state['status'] === 'completed', 'The approved reviewed edit did not apply. ' . ($state['last_error'] ?? ''));
        foreach ($drive->objects as $object) {
            foreach ([$past, $next] as $contents) {
                $sample = substr($contents, 0, 30);
                $assert(strpos($object['bytes'], $sample) === false && strpos($object['bytes'], base64_encode($sample)) === false,
                    'A remote object exposed the reviewed file contents.');
            }
        }
    }
    $assert(file_get_contents($editTarget) === $next && (fileperms($editTarget) & 0777) === 0640
        && file_get_contents($neighbor) === 'Unchanged file', 'The reviewed edit changed data outside the selected file content.');
    $checkPoint($id, RestorePointManager::REVIEWED_FILE_EDIT, ReviewedFileBackup::COMPONENT);
    $assert(($manager->details($id)['scope_reviewed_file'] ?? '') === $relative, 'Backup did not show the affected reviewed file.');
    file_put_contents($editTarget, 'Later edit to the same file');
    $assert($restore($id)['status'] === 'failed' && file_get_contents($editTarget) === 'Later edit to the same file',
        'The reviewed-file restore overwrote a conflicting edit.');
    file_put_contents($editTarget, $next);
    chmod($editTarget, 0644);
    $assert($restore($id)['status'] === 'completed' && file_get_contents($editTarget) === $past
        && (fileperms($editTarget) & 0777) === 0644, 'The reviewed file restore changed later permissions or failed to restore content.');
    $assert((glob($archiveDirectory . '/db-*.zip') ?: []) === $dbBackups && file_get_contents($config) === $configOriginal,
        'A file operation changed an unrelated target or exported the database.');
    echo 'Verified backups for configuration cleanup, WordPress rewrite repair, and reviewed file edits with ' . $storage . ", including conflict checks and selective restore.\n";
} finally {
    if (isset($editTarget)) {
        foreach ([$editTarget, $neighbor] as $file) {
            if (is_file($file)) {
                unlink($file);
            }
        }
        rmdir(dirname($editTarget));
    }
    file_put_contents($config, $configOriginal);
    if ($rewriteOriginal !== null) {
        file_put_contents($rewrite, $rewriteOriginal);
    } elseif (is_file($rewrite)) {
        unlink($rewrite);
    }
    if (isset($google)) {
        $google->clearAccessTokenCache();
    }
    foreach ($opts as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value);
        }
    }
}
