<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-translation-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
require_once __DIR__ . '/native-update-fake-drive.php';

use ShieldX\Admin\AdminPage;
use ShieldX\Core\Plugin;
use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\NativePackageCapture;
use ShieldX\Maintenance\NativePackageRestore;
use ShieldX\Maintenance\NativeUpdateRemoteBackup;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Maintenance\SetupRestorePointUpload;
use ShieldX\Maintenance\TranslationUpdateBackup;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private' || WP_LANG_DIR !== ABSPATH . 'wp-content/languages') {
    throw new RuntimeException('Disposable translation-update fixture required.');
}
wp_set_current_user(1);
add_filter('pre_http_request', static function () { return new WP_Error('fixture_offline', 'The translation fixture uses local packages.'); });
$assert = static function (bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
$plugin = 'fixture-' . bin2hex(random_bytes(5));
$locale = 'es_ES';
$base = $plugin . '-' . $locale;
$destination = WP_LANG_DIR . '/plugins';
$old = [$base . '.mo' => 'Old translation sample', $base . '-old.json' => '{"old":true}'];
$next = [$base . '.mo' => 'New translation sample', $base . '.po' => 'Translation text', $base . '-new.json' => '{"new":true}'];
$unrelated = $plugin . '-de_DE.mo';
$manager = RestorePointManager::fromWordPress();
$database = DatabaseBackupManager::fromWordPress();
$archives = glob($database->backupDirectory() . '/db-*.zip') ?: [];
$keys = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, GoogleDriveSettings::OPTION_NAME, SetupScopeRestore::OPTION, 'shieldx_update_coordination'];
$saved = [];
foreach ($keys as $key) {
    $saved[$key] = get_option($key, null);
}
$schedule = wp_next_scheduled(SetupScopeRestore::HOOK);
$points = static function () use ($manager): array {
    return glob($manager->restoreDirectory() . '/restore-*/manifest.json') ?: [];
};
$upgrade = static function (string $type, string $slug, array $files) use ($locale, $assert): array {
    $package = SHIELDX_STORAGE_DIR . '/' . $slug . '-' . bin2hex(random_bytes(4)) . '.zip';
    $zip = new ZipArchive();
    $assert($zip->open($package, ZipArchive::CREATE | ZipArchive::EXCL) === true, 'Could not create the fixture language pack.');
    foreach ($files as $name => $bytes) {
        $assert($zip->addFromString($name, $bytes), 'Could not add a translation file to the fixture.');
    }
    $zip->close();
    $upgrader = new Language_Pack_Upgrader(new Automatic_Upgrader_Skin());
    try {
        $result = $upgrader->bulk_upgrade([(object) ['type' => $type, 'slug' => $slug,
            'language' => $locale, 'version' => '1.0', 'package' => $package]], ['clear_update_cache' => false]);
        return [$upgrader->skin->result ?? $result];
    } finally {
        if (is_file($package)) {
            unlink($package);
        }
    }
};
$undo = static function (string $id, string $source = 'local'): array {
    $job = new SetupScopeRestore();
    $status = $job->start($id, $source, 1);
    for ($step = 0; $step < 300 && $status['status'] === 'running'; $step++) {
        $status = $job->step();
    }
    return $status;
};
$set = static function (bool $enabled, string $mode): void {
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => $enabled, 'include_database' => true], false);
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => $mode], false);
    RequestCache::clear();
};
$theme = 'fixture-theme-' . bin2hex(random_bytes(5));
$newTheme = WP_LANG_DIR . '/themes/' . $theme . '-' . $locale . '.l10n.php';
try {
    foreach ($old + [$unrelated => 'Another language'] as $name => $bytes) {
        $assert(file_put_contents($destination . '/' . $name, $bytes) === strlen($bytes), 'Could not seed installed translations.');
    }
    $initial = $points();
    $set(true, 'google');
    $blocked = $upgrade('plugin', $plugin, $next);
    $created = array_values(array_diff($points(), $initial));
    $assert(is_array($blocked[0]) && count($created) === 1 && file_get_contents($destination . '/' . $base . '.mo') === $next[$base . '.mo'],
        is_wp_error($blocked[0]) ? $blocked[0]->get_error_message() : 'An unavailable Drive stopped an update that had a complete local backup.');
    $assert($undo(basename(dirname($created[0])))['status'] === 'completed'
        && file_get_contents($destination . '/' . $base . '.mo') === $old[$base . '.mo'], 'The local backup of an update without Drive could not be restored.');
    $initial = $points();
    $set(true, 'local');
    $rejected = $upgrade('plugin', $plugin, $next + ['unsupported.txt' => 'Unsupported fixture extension']);
    $assert(is_wp_error($rejected[0]) && $rejected[0]->get_error_code() === 'shieldx_translation_backup_failed'
        && $points() === $initial && is_file($destination . '/' . $base . '-old.json'), 'An unsupported package cleared installed files.');
    $restoreDirectory = $manager->restoreDirectory();
    if (!is_dir($restoreDirectory)) {
        mkdir($restoreDirectory, 0700);
    }
    $assert(chmod($restoreDirectory, 0500), 'Could not simulate unavailable local backup storage.');
    try {
        $blocked = $upgrade('plugin', $plugin, $next);
        $assert(is_wp_error($blocked[0]) && $blocked[0]->get_error_code() === 'shieldx_translation_backup_failed'
            && $points() === $initial && is_file($destination . '/' . $base . '-old.json'),
            'Local backup write failure cleared installed translations.');
    } finally {
        chmod($restoreDirectory, 0700);
    }

    $updated = $upgrade('plugin', $plugin, $next);
    $created = array_values(array_diff($points(), $initial));
    $assert(is_array($updated[0]) && count($created) === 1 && !is_file($destination . '/' . $base . '-old.json')
        && file_get_contents($destination . '/' . $base . '.mo') === $next[$base . '.mo'],
        is_wp_error($updated[0]) ? $updated[0]->get_error_message() : 'The native update did not complete with its targeted backup.');
    $id = basename(dirname($created[0]));
    $point = $manager->verifiedSetupRestorePoint($id, 'local');
    $receipt = SetupScopeJournal::fromWordPress()->read($id)['components'][TranslationUpdateBackup::COMPONENT];
    $files = array_keys($old + $next);
    sort($files, SORT_STRING);
    $assert($point['scope_translation'] === ['pack' => 'plugin/' . $base, 'files' => $files] && $point['include_database'] === false
        && $receipt['before']['files'][$base . '.po'] === null && $receipt['intent']['files'][$base . '-old.json'] === null,
        'The backup did not exactly describe the package writes and old file removals.');
    $render = new ReflectionMethod(AdminPage::class, 'renderSetupScopeDetails');
    $render->setAccessible(true);
    ob_start();
    try {
        $render->invoke(new AdminPage(Plugin::instance()), $manager->details($id), false);
        $html = ob_get_contents();
    } finally {
        ob_end_clean();
    }
    $assert(strpos($html, 'Undo language-pack update') !== false && strpos($html, $base . '-old.json') !== false,
        'Backup did not list the affected translations and undo action.');

    file_put_contents($destination . '/' . $base . '.mo', 'Conflicting later edit');
    $assert($undo($id)['status'] === 'failed' && is_file($destination . '/' . $base . '.po'), 'A conflict caused a partial translation undo.');
    file_put_contents($destination . '/' . $base . '.mo', $next[$base . '.mo']);
    file_put_contents($destination . '/' . $unrelated, 'Later unrelated language edit');
    $status = $undo($id);
    $assert($status['status'] === 'completed' && file_get_contents($destination . '/' . $base . '.mo') === $old[$base . '.mo']
        && file_get_contents($destination . '/' . $base . '-old.json') === $old[$base . '-old.json']
        && !is_file($destination . '/' . $base . '.po') && !is_file($destination . '/' . $base . '-new.json')
        && file_get_contents($destination . '/' . $unrelated) === 'Later unrelated language edit',
        (string) ($status['message'] ?? 'Targeted translation undo failed.'));

    $initial = $points();
    $failAfterClear = static function ($removed): WP_Error {
        return new WP_Error('fixture_copy_aborted', 'The fixture stopped the updater after clearing the old language files.');
    };
    $armFailure = static function ($reply) use ($failAfterClear) {
        add_filter('upgrader_clear_destination', $failAfterClear, PHP_INT_MAX);
        return $reply;
    };
    add_filter('upgrader_pre_download', $armFailure, 20);
    try {
        $aborted = $upgrade('plugin', $plugin, $next);
    } finally {
        remove_filter('upgrader_pre_download', $armFailure, 20);
        remove_filter('upgrader_clear_destination', $failAfterClear, PHP_INT_MAX);
    }
    $created = array_values(array_diff($points(), $initial));
    $assert(is_wp_error($aborted[0]) && $aborted[0]->get_error_code() === 'fixture_copy_aborted' && count($created) === 1
        && !is_file($destination . '/' . $base . '.mo'), 'Could not exercise a known partial native update.');
    $partialId = basename(dirname($created[0]));
    $partial = SetupScopeJournal::fromWordPress()->read($partialId)['components'][TranslationUpdateBackup::COMPONENT];
    $assert($manager->verifiedSetupRestorePoint($partialId, 'local')['scope_status'] === 'sealed'
        && get_option('shieldx_update_coordination')['restore_status'] === 'interrupted'
        && $partial['planned_files'][$base . '.mo'] === hash('sha256', $next[$base . '.mo'])
        && $partial['intent']['files'][$base . '.mo'] === null && $undo($partialId)['status'] === 'completed'
        && file_get_contents($destination . '/' . $base . '.mo') === $old[$base . '.mo'],
        'The prepared backup did not support undo of a verified partial update.');

    $initial = $points();
    $themeResult = $upgrade('theme', $theme, [basename($newTheme) => "<?php return [];\n"]);
    $created = array_values(array_diff($points(), $initial));
    $assert(is_array($themeResult[0]) && count($created) === 1 && is_file($newTheme),
        is_wp_error($themeResult[0]) ? $themeResult[0]->get_error_message() : 'A new translation destination could not be protected.');
    $themeUndo = $undo(basename(dirname($created[0])));
    $assert($themeUndo['status'] === 'completed' && !is_file($newTheme),
        'Undo did not remove the language file created by the update. ' . ($themeUndo['message'] ?? ''));

    $set(false, 'local');
    $initial = $points();
    $unprotected = $upgrade('plugin', $plugin, $next);
    $status = get_option('shieldx_update_coordination');
    $assert(is_array($unprotected[0]) && $points() === $initial && ($status['restore_status'] ?? '') === 'disabled'
        && (glob($database->backupDirectory() . '/db-*.zip') ?: []) === $archives, 'The native updater did not honor backup opt-out or exported the database.');
    $set(true, 'both');
    $googleSettings = GoogleDriveSettings::fromWordPress();
    $assert($googleSettings->saveOAuthCredentials('synthetic-translation-client', 'synthetic-secret'), 'Could not initialize offline Drive fixture.');
    $googleSettings->saveConnected('synthetic-translation-refresh', 'fixture@example.test', 'fixture-root');
    $drive = new ShieldXNativeUpdateFakeDrive();
    $upload = static function (string $id) use ($assert): void {
        foreach (_get_cron_array() as $events) {
            foreach ($events[NativeUpdateRemoteBackup::HOOK] ?? [] as $event) {
                $args = ($event['args'][0] ?? '') === $id ? $event['args'] : ($args ?? []);
            }
        }
        $assert(!empty($args), 'The language-pack backup was not queued for Drive.');
        for ($i = 0; $i < 300 && ($when = wp_next_scheduled(NativeUpdateRemoteBackup::HOOK, $args)) !== false; $i++) {
            wp_unschedule_event($when, NativeUpdateRemoteBackup::HOOK, $args);
            do_action_ref_array(NativeUpdateRemoteBackup::HOOK, $args);
        }
        $status = SetupRestorePointUpload::fromWordPress($args[1])->nativeUpdateStatus($id);
        $assert(($status['status'] ?? '') === 'completed' && get_option($args[2], false) === false,
            'The queued language-pack upload did not finish. ' . ($status['message'] ?? ''));
    };
    add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
    $initial = $points();
    $remote = $upgrade('plugin', $plugin, [$base . '.mo' => 'Cloud-protected translation', $base . '.po' => 'Translation text']);
    $newPoints = array_values(array_diff($points(), $initial));
    $assert(is_array($remote[0]) && count($newPoints) === 1 && $drive->verified === [],
        is_wp_error($remote[0]) ? $remote[0]->get_error_message() : 'The language pack waited for Drive.');
    $remoteId = basename(dirname($newPoints[0]));
    $upload($remoteId);
    $assert(array_values(array_unique($drive->verified)) === ['manifest.json', 'setup-scope.receipt'], 'The language pack had no verified remote scope.');
    $assert(count(BackupStorageManager::fromWordPress()->scopedSetupDownloadPlan($remoteId)) === 2 && $undo($remoteId, 'google')['status'] === 'completed'
        && file_get_contents($destination . '/' . $base . '.mo') === $next[$base . '.mo']
        && file_get_contents($destination . '/' . $unrelated) === 'Later unrelated language edit',
        'Drive language-pack undo failed or changed an unrelated locale.');
    echo "PASS native WordPress translation updates, scoped local and Drive undo, interruptions, conflicts, backup failures and opt-out.\n";

    $largeOld = str_repeat('Original language-pack data. ', 87000);
    $largeNew = str_repeat('Updated language-pack data. ', 100000);
    $largeName = $base . '.mo';
    $largeOldHash = hash('sha256', $largeOld);
    $languagePackage = [$largeName => $largeNew, $base . '.po' => 'Translation source text'];
    foreach (['local', 'google'] as $mode) {
        $set(true, $mode);
        $assert(file_put_contents($destination . '/' . $largeName, $largeOld) === strlen($largeOld), 'Could not seed the large language file.');
        [$queued] = $upgrade('plugin', $plugin, $languagePackage);
        $jobId = (string) (get_option('shieldx_update_coordination', [])['capture_id'] ?? '');
        $assert(is_wp_error($queued) && $queued->get_error_code() === 'shieldx_update_backup_pending' && $jobId !== '', 'The large language pack did not queue. '
            . (is_wp_error($queued) ? $queued->get_error_message() : ''));
        $capture = NativePackageCapture::fromWordPress();
        for ($i = 0; $i < 160 && ($capture->status($jobId)['status'] ?? '') === 'running'; $i++) {
            $assert(hash_file('sha256', $destination . '/' . $largeName) === $largeOldHash, 'The large language pack changed while its capture was pending.');
            NativePackageCapture::run($jobId);
        }
        $captureState = $capture->status($jobId);
        $assert(($captureState['status'] ?? '') === 'completed', 'The large language pack capture failed. ' . ($captureState['message'] ?? ''));
        $largeId = NativePackageRestore::publish($jobId);
        [$installed] = $upgrade('plugin', $plugin, $languagePackage);
        $assert(is_array($installed) && hash_file('sha256', $destination . '/' . $largeName) === hash('sha256', $largeNew),
            is_wp_error($installed) ? $installed->get_error_message() : 'The approved large language pack was not installed.');
        if ($mode === 'google') {
            $upload($largeId);
        }
        $state = $undo($largeId, $mode);
        $assert($state['status'] === 'completed' && hash_file('sha256', $destination . '/' . $largeName) === $largeOldHash
            && file_get_contents($destination . '/' . $unrelated) === 'Later unrelated language edit',
            'The streamed language-pack restore failed. ' . $state['message']);
        printf("PASS bounded capture, installation, and undo of a large language pack using %s storage.\n", $mode);
    }
} finally {
    if (isset($drive)) {
        $googleSettings->clearAccessTokenCache();
        remove_filter('pre_http_request', [$drive, 'respond'], 99);
    }
    foreach (array_keys($old + $next + [$unrelated => '']) as $name) {
        if (is_file($destination . '/' . $name)) {
            unlink($destination . '/' . $name);
        }
    }
    if (is_file($newTheme)) {
        unlink($newTheme);
    }
    foreach ($saved as $key => $value) {
        if ($value === null) {
            delete_option($key);
        } else {
            update_option($key, $value);
        }
    }
    if ($schedule === false) {
        wp_clear_scheduled_hook(SetupScopeRestore::HOOK);
    }
}
