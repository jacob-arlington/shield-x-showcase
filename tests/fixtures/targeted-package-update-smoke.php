<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
require_once __DIR__ . '/native-update-fake-drive.php';

use ShieldX\Admin\AdminPage;
use ShieldX\Core\Plugin;
use ShieldX\Core\RequestCache;
use ShieldX\Core\UpdateCoordinator;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\NativePackageArchive;
use ShieldX\Maintenance\NativePackageCapture;
use ShieldX\Maintenance\NativePackageRestore;
use ShieldX\Maintenance\NativeUpdateRemoteBackup;
use ShieldX\Maintenance\PackageUpdateBackup;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScopedChangeBackup;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Maintenance\SetupRestorePointUpload;
use ShieldX\Maintenance\TargetedFileSnapshot;
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\ResumableJobStore;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private' || WP_PLUGIN_DIR !== ABSPATH . 'wp-content/plugins') {
    throw new RuntimeException('Disposable plugin and theme update fixture required.');
}
require_once __DIR__ . '/native-plugin-zip-fallback.php';
wp_set_current_user(1);
add_filter('pre_http_request', static function () { return new WP_Error('fixture_offline', 'The package fixture uses local updates.'); });
$assert = static function (bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
$seed = static function (string $base, array $files) use ($assert): void {
    foreach ($files as $name => $bytes) {
        $path = $base . '/' . $name;
        $assert(wp_mkdir_p(dirname($path)) && file_put_contents($path, $bytes) === strlen($bytes), 'Could not seed original package files.');
    }
};
$manager = RestorePointManager::fromWordPress();
$database = DatabaseBackupManager::fromWordPress();
$archives = glob($database->backupDirectory() . '/db-*.zip') ?: [];
$points = static function () use ($manager): array {
    return glob($manager->restoreDirectory() . '/restore-*/manifest.json') ?: [];
};
$keys = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, GoogleDriveSettings::OPTION_NAME, SetupScopeRestore::OPTION, 'shieldx_update_coordination'];
$saved = [];
foreach ($keys as $key) {
    $saved[$key] = get_option($key, null);
}
$transients = ['update_plugins' => get_site_transient('update_plugins'), 'update_themes' => get_site_transient('update_themes')];
$schedule = wp_next_scheduled(SetupScopeRestore::HOOK);
$archive = static function (string $slug, array $files) use ($assert): string {
    $package = SHIELDX_STORAGE_DIR . '/' . $slug . '-' . bin2hex(random_bytes(4)) . '.zip';
    $zip = new ZipArchive();
    $assert($zip->open($package, ZipArchive::CREATE | ZipArchive::EXCL) === true, 'Could not create the local fixture package.');
    foreach ($files as $name => $bytes) {
        $assert($zip->addFromString($slug . '/' . $name, $bytes), 'Could not write a fixture package member.');
    }
    $zip->close();
    return $package;
};
$upgrade = static function (string $type, string $slug, ?string $item, array $files, bool $bulk = false, bool $overwrite = false) use ($archive): array {
    $package = $archive($slug, $files);
    if ($item !== null) {
        $offer = ['package' => $package, 'new_version' => '2.0'];
        $response = $type === 'plugin' ? (object) ($offer + ['plugin' => $item]) : $offer + ['theme' => $item];
        set_site_transient('update_' . $type . 's', (object) ['last_checked' => time(), 'response' => [$item => $response], 'translations' => []]);
    }
    $skin = new class extends Automatic_Upgrader_Skin {
        public $api;
        public $failure;

        public function error($errors)
        {
            $this->failure = $errors;
            parent::error($errors);
        }
    };
    $upgrader = $type === 'plugin' ? new Plugin_Upgrader($skin) : new Theme_Upgrader($skin);
    try {
        if ($item === null) {
            $result = $upgrader->install($package, ['clear_update_cache' => false, 'overwrite_package' => $overwrite]);
        } else {
            $result = $bulk ? $upgrader->bulk_upgrade([$item], ['clear_update_cache' => false])
                : $upgrader->upgrade($item, ['clear_update_cache' => false]);
        }
        $outcome = $skin->failure ?? $skin->result ?? $result;
        // These fixture requests run in one PHP process. Settle native temporary backups at each request boundary.
        foreach (['restore_temp_backup', 'delete_temp_backup'] as $callback) {
            $priority = has_action('shutdown', [$upgrader, $callback]);
            if ($priority !== false) {
                $upgrader->{$callback}();
                remove_action('shutdown', [$upgrader, $callback], $priority);
            }
        }
        return [$outcome, $upgrader];
    } finally {
        unlink($package);
    }
};
$set = static function (bool $enabled, string $mode): void {
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => $enabled, 'include_database' => true], false);
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => $mode], false);
    RequestCache::clear();
};
$undo = static function (string $id, string $source = 'local', int $maxSteps = 24): array {
    $job = new SetupScopeRestore();
    $status = $job->start($id, $source, 1);
    for ($step = 0; $step < $maxSteps && $status['status'] === 'running'; $step++) {
        $status = $job->step();
    }
    return $status;
};

$slug = 'shieldx-fixture-' . bin2hex(random_bytes(4));
$item = $slug . '/main.php';
$path = WP_PLUGIN_DIR . '/' . $slug;
$old = ['main.php' => "<?php\n/* Plugin Name: Fixture\nVersion: 1.0 */\n",
    'old/removed.bin' => "Fixture previous bytes\x00\xff", '.owned' => 'Owned dotfile'];
$next = ['main.php' => "<?php\n/* Plugin Name: Fixture\nVersion: 2.0 */\n",
    'new/added.txt' => 'New package member', '.owned' => 'Owned dotfile'];
$neighbor = WP_PLUGIN_DIR . '/' . $slug . '-other.php';
add_action('shutdown', static function () use ($assert, $neighbor): void {
    $assert(is_file(WP_PLUGIN_DIR . '/xerotact-shield-x-security/includes/Security/IncidentTimeline.php')
        && is_file($neighbor), 'Native rollback removed plugin files outside the update scope.');
}, PHP_INT_MAX);
try {
    $seed($path, $old);
    $seed(WP_PLUGIN_DIR, [basename($neighbor) => 'Unrelated plugin data']);
    $initial = $points();
    $getNewPoint = static function (array $before) use ($points, $assert): string {
        $created = array_values(array_diff($points(), $before));
        $assert(count($created) === 1, 'Exactly one new targeted restore point was expected.');
        return basename(dirname($created[0]));
    };
    $set(true, 'google');
    [$blocked] = $upgrade('plugin', $slug, $item, $next);
    $assert(is_wp_error($blocked) && $blocked->get_error_code() === 'shieldx_update_backup_failed' && $points() === $initial
        && file_get_contents($path . '/main.php') === $old['main.php'], 'A required remote backup failure allowed a plugin update.');

    $set(true, 'local');
    [$wrong] = $upgrade('plugin', $slug . '-renamed', $item, $next);
    $assert(is_wp_error($wrong) && $wrong->get_error_code() === 'shieldx_update_backup_failed' && $points() === $initial
        && is_file($path . '/old/removed.bin'), 'A package targeting a different directory was allowed.');

    $stale = WP_CONTENT_DIR . '/upgrade-temp-backup/plugins/' . $slug;
    $seed($stale, ['main.php' => 'Prior WordPress temporary backup']);
    try {
        [$staleResult] = $upgrade('plugin', $slug, $item, $next);
        $assert(is_wp_error($staleResult) && $staleResult->get_error_code() === 'shieldx_update_native_rollback_pending'
            && file_get_contents($path . '/main.php') === $old['main.php'] && $points() === $initial
            && file_get_contents($stale . '/main.php') === 'Prior WordPress temporary backup',
            'A retry with an unresolved WordPress rollback changed the package or its temporary backup.');
    } finally {
        unlink($stale . '/main.php');
        rmdir($stale);
    }

    // Exercise the fallback above the grouped backup's per-file ceiling.
    $largeOld = str_repeat('original file ', 610000);
    $largeNew = str_repeat('new package bytes ', 500000);
    $seed($path, ['large.bin' => $largeOld]);
    [$large] = $upgrade('plugin', $slug, $item, $next + ['large.bin' => $largeNew]);
    $captureId = (string) (get_option('shieldx_update_coordination', [])['capture_id'] ?? '');
    $capture = NativePackageCapture::fromWordPress();
    $captureJobs = new ResumableJobStore(FileStorage::fromWordPress());
    $assert(is_wp_error($large) && $large->get_error_code() === 'shieldx_update_backup_pending' && $points() === $initial
        && ($capture->status($captureId)['phase'] ?? '') === 'staging' && file_get_contents($path . '/large.bin') === $largeOld,
        is_wp_error($large) ? $large->get_error_message() : 'An uncaptured large target proceeded to the updater.');
    $knownCaptureBindings[$captureId] = $captureJobs->read('native-package', $captureId)['binding'];
    $tickCapture = static function (string $id) use ($assert): void {
        $when = wp_next_scheduled(NativePackageCapture::HOOK, [$id]);
        $assert(is_int($when) && wp_unschedule_event($when, NativePackageCapture::HOOK, [$id]), 'The large package capture stopped scheduling progress.');
        do_action(NativePackageCapture::HOOK, $id);
    };
    $ticks = 0;
    while (($capture->status($captureId)['status'] ?? '') === 'running' && $ticks < 30) {
        $tickCapture($captureId);
        $capture = NativePackageCapture::fromWordPress();
        $assert(file_get_contents($path . '/large.bin') === $largeOld, 'A package changed live files while its backup was still running.');
        $ticks++;
    }
    $captureStatus = $capture->status($captureId);
    $candidate = FileStorage::fromWordPress()->baseDir() . '/jobs-v2/native-package/' . hash('sha256', $captureId) . '/package';
    $assert(($captureStatus['status'] ?? '') === 'completed' && $ticks > 1 && $points() === $initial && !file_exists($candidate),
        (string) ($captureStatus['last_error'] ?: 'The exact file capture did not complete and discard its staging files.'));
    $entries = [];
    $chain = str_repeat('0', 64);
    for ($row = 0; $row < $captureStatus['items_completed']; $row++) {
        $entry = $capture->record($captureId, $row);
        $assert($entry['previous'] === $chain, 'The captured package manifest chain was broken.');
        $chain = hash('sha256', (string) wp_json_encode($entry, JSON_UNESCAPED_SLASHES));
        $entries[$entry['path']] = $entry;
    }
    $largeEntry = $entries[$slug . '/large.bin'];
    $snapshot = new TargetedFileSnapshot(FileStorage::fromWordPress(), ABSPATH, (string) wp_salt('auth'));
    $largeSnapshot = $snapshot->inspect($largeEntry['snapshot']);
    $assert($chain === $captureStatus['chain'] && !isset($entries[basename($neighbor)]) && $largeEntry['before_sha256'] === hash('sha256', $largeOld)
        && $largeEntry['intent_sha256'] === hash('sha256', $largeNew) && $largeSnapshot['backup_verification_status'] === 'verified'
        && $largeSnapshot['manifest_pins'] === [$captureId] && $entries[$slug . '/new/added.txt']['before'] === null
        && $entries[$slug . '/old/removed.bin']['intent'] === null, 'Resumable capture omitted a needed file or included unrelated files.');
    $largeFiles = $next + ['large.bin' => $largeNew];
    [$linked] = $upgrade('plugin', $slug, $item, $largeFiles);
    $streamId = $getNewPoint($initial);
    $streamScope = $manager->details($streamId)['scope_package_update'];
    $assert(is_array($linked) && UpdateCoordinator::status()['restore_status'] === 'created'
        && ($streamScope['stream']['job_id'] ?? '') === $captureId && in_array($slug . '/large.bin', $streamScope['files'], true)
        && NativePackageRestore::publish($captureId) === $streamId
        && file_get_contents($path . '/large.bin') === $largeNew,
        is_wp_error($linked) ? $linked->get_error_message() : 'The native retry did not install with the same verified restore point.');
    file_put_contents($path . '/large.bin', 'Later tracked edit');
    $assert($undo($streamId)['status'] === 'failed' && is_file($path . '/new/added.txt') && !is_file($path . '/old/removed.bin'),
        'The streamed restore did work before preflighting all conflicts.');
    $seed($path, ['large.bin' => $largeNew, 'new/later.txt' => 'Keep this untracked edit']);
    $chunkFile = $manager->restoreDirectory() . '/targeted-files/' . $largeEntry['snapshot'] . '/chunk-0.enc';
    $sealedChunk = file_get_contents($chunkFile);
    $assert(is_string($sealedChunk) && strlen($sealedChunk) > 0, 'The encrypted previous content fixture is unavailable.');
    file_put_contents($chunkFile, str_repeat('x', strlen($sealedChunk)));
    try {
        $assert($undo($streamId)['status'] === 'failed' && is_file($path . '/new/added.txt')
            && !is_file($path . '/old/removed.bin') && file_get_contents($path . '/main.php') === $next['main.php'],
            'Corrupt encrypted package contents were detected only after site writes.');
    } finally {
        file_put_contents($chunkFile, $sealedChunk);
    }

    $stopAtPublish = static function (string $option, $was, $state): void {
        $stage = $state['package_cursor']['stage'] ?? [];
        if ($option === SetupScopeRestore::OPTION && ($state['status'] ?? '') === 'running'
            && ($stage['phase'] ?? '') === 'publish' && ($stage['size'] ?? 0) > 2097152) {
            throw new RuntimeException('Fixture interruption at the large file publication checkpoint.');
        }
    };
    add_action('updated_option', $stopAtPublish, 10, 3);
    try {
        $interruptedRestore = $undo($streamId);
    } finally {
        remove_action('updated_option', $stopAtPublish, 10);
    }
    $checkpoint = $interruptedRestore['package_cursor'];
    $assert(($interruptedRestore['status'] ?? '') === 'paused' && ($checkpoint['stage']['phase'] ?? '') === 'publish'
        && file_get_contents($path . '/large.bin') === $largeNew && empty($manager->deleteById($streamId)['ok']),
        'Could not preserve the active backup at the durable large file publication checkpoint.');
    [$restoreBlocked] = $upgrade('plugin', $slug, $item, $old);
    $assert(is_wp_error($restoreBlocked) && $restoreBlocked->get_error_code() === 'shieldx_update_backup_failed'
        && strpos($restoreBlocked->get_error_message(), 'A restore for this package') !== false
        && file_get_contents($path . '/large.bin') === $largeNew,
        'The native installer could race with a paused restore for the same files.');
    $unrelatedSlug = $slug . '-during-restore';
    [$duringRestore] = $upgrade('plugin', $unrelatedSlug, null, $next);
    $assert(is_array($duringRestore) && is_file(WP_PLUGIN_DIR . '/' . $unrelatedSlug . '/main.php'),
        'A paused restore blocked an unrelated package.');
    NativePackageRestore::fromWordPress()->step($streamId, $streamScope['stream'], $checkpoint);
    $assert(file_get_contents($path . '/large.bin') === $largeOld, 'Could not simulate completed publication before saving its next checkpoint.');
    $resumeRestore = new SetupScopeRestore();
    $recovered = $resumeRestore->resume();
    for ($i = 0; $i < 35 && ($recovered['status'] ?? '') === 'running'; $i++) {
        $recovered = $resumeRestore->step();
    }
    $assert(($recovered['status'] ?? '') === 'completed' && file_get_contents($path . '/large.bin') === $largeOld
        && file_get_contents($path . '/old/removed.bin') === $old['old/removed.bin'] && !is_file($path . '/new/added.txt')
        && file_get_contents($path . '/new/later.txt') === 'Keep this untracked edit',
        (string) ($recovered['message'] ?? 'The streamed package could not be restored.'));
    unlink($path . '/new/later.txt');
    rmdir($path . '/new');
    unlink($path . '/large.bin');
    $initial = $points();

    $changedSlug = $slug . '-concurrent';
    $changedPath = WP_PLUGIN_DIR . '/' . $changedSlug;
    $seed($changedPath, $old + ['large.bin' => $largeOld]);
    [$concurrent] = $upgrade('plugin', $changedSlug, $changedSlug . '/main.php', $next);
    $changedId = (string) (get_option('shieldx_update_coordination', [])['capture_id'] ?? '');
    $assert(is_wp_error($concurrent) && $concurrent->get_error_code() === 'shieldx_update_backup_pending', 'Concurrent-change fixture did not start.');
    $knownCaptureBindings[$changedId] = $captureJobs->read('native-package', $changedId)['binding'];
    $tickCapture($changedId);
    $seed($changedPath, ['later.txt' => 'Concurrent file']);
    touch($changedPath, time() + 5);
    for ($i = 0; $i < 30 && ($capture->status($changedId)['status'] ?? '') === 'running'; $i++) {
        $tickCapture($changedId);
    }
    $assert(($capture->status($changedId)['status'] ?? '') === 'failed' && file_get_contents($changedPath . '/later.txt') === 'Concurrent file'
        && file_get_contents($changedPath . '/main.php') === $old['main.php'], 'A concurrent change did not invalidate the package capture.');

    $manySlug = $slug . '-many';
    $many = ['main.php' => $next['main.php']];
    for ($i = 0; $i < 800; $i++) {
        $many['assets/note-' . $i . '.txt'] = 'Package member ' . $i;
    }
    [$manyFiles] = $upgrade('plugin', $manySlug, null, $many);
    $manyId = (string) (get_option('shieldx_update_coordination', [])['capture_id'] ?? '');
    $assert(is_wp_error($manyFiles) && $manyFiles->get_error_code() === 'shieldx_update_backup_pending', 'A package exceeding the entry cap did not queue.');
    $knownCaptureBindings[$manyId] = $captureJobs->read('native-package', $manyId)['binding'];
    for ($i = 0; $i < 420 && ($capture->status($manyId)['status'] ?? '') === 'running'; $i++) {
        $tickCapture($manyId);
    }
    $manyStatus = $capture->status($manyId);
    $assert(($manyStatus['status'] ?? '') === 'completed' && $manyStatus['items_completed'] === count($many) + 2
        && !is_dir(WP_PLUGIN_DIR . '/' . $manySlug), (string) ($manyStatus['last_error'] ?: 'The large manifest capture was incomplete.'));
    $initial = $points();
    [$largeManifestLink] = $upgrade('plugin', $manySlug, null, $many);
    $manyPoint = $getNewPoint($initial);
    $assert(is_array($largeManifestLink) && is_file(WP_PLUGIN_DIR . '/' . $manySlug . '/assets/note-799.txt')
        && $manager->details($manyPoint)['scope_package_update']['stream']['entries'] === count($many) + 2,
        is_wp_error($largeManifestLink) ? $largeManifestLink->get_error_message() : 'The large install did not retain its complete backup manifest.');
    $longRestore = new SetupScopeRestore();
    $long = $longRestore->start($manyPoint, 'local', 1);
    $steps = 0;
    while (($long['status'] ?? '') === 'running' && $steps < 450) {
        $long = $longRestore->step();
        $steps++;
    }
    $assert(($long['status'] ?? '') === 'completed' && $steps > 30 && !is_dir(WP_PLUGIN_DIR . '/' . $manySlug) && is_file($neighbor),
        (string) ($long['message'] ?? 'The 800-file install did not restore in batches.'));

    $mismatchSlug = $slug . '-different';
    $mismatchPath = WP_PLUGIN_DIR . '/' . $mismatchSlug;
    $seed($mismatchPath, $old + ['large.bin' => $largeOld]);
    [$mismatchQueued] = $upgrade('plugin', $mismatchSlug, $mismatchSlug . '/main.php', $largeFiles);
    $mismatchId = (string) (get_option('shieldx_update_coordination', [])['capture_id'] ?? '');
    $assert(is_wp_error($mismatchQueued) && $mismatchQueued->get_error_code() === 'shieldx_update_backup_pending', 'Could not capture the candidate change fixture.');
    $knownCaptureBindings[$mismatchId] = $captureJobs->read('native-package', $mismatchId)['binding'];
    for ($i = 0; $i < 40 && ($capture->status($mismatchId)['status'] ?? '') === 'running'; $i++) {
        $tickCapture($mismatchId);
    }
    $different = $largeFiles;
    $different['large.bin'][0] = 'x';
    [$mismatch] = $upgrade('plugin', $mismatchSlug, $mismatchSlug . '/main.php', $different);
    $assert(is_wp_error($mismatch) && $mismatch->get_error_code() === 'shieldx_update_backup_failed'
        && strpos($mismatch->get_error_message(), 'differs from the captured') !== false
        && file_get_contents($mismatchPath . '/large.bin') === $largeOld && file_get_contents($mismatchPath . '/main.php') === $old['main.php'],
        'A different package with the same file sizes reused the verified capture.');
    $initial = $points();

    $link = $path . '/unsafe-link';
    $assert(symlink($neighbor, $link), 'Could not create the fixture link.');
    try {
        [$symlinkBlocked] = $upgrade('plugin', $slug, $item, $next);
        $assert(is_wp_error($symlinkBlocked) && $symlinkBlocked->get_error_code() === 'shieldx_update_backup_failed'
            && $points() === $initial && is_link($link) && is_file($neighbor), 'The updater accepted an unsafe installed file scope.');
    } finally {
        unlink($link);
    }
    $restoreDirectory = $manager->restoreDirectory();
    $assert(wp_mkdir_p($restoreDirectory) && chmod($restoreDirectory, 0500), 'Could not simulate a package backup write failure.');
    try {
        [$writeBlocked] = $upgrade('plugin', $slug, $item, $next);
        $assert(is_wp_error($writeBlocked) && $writeBlocked->get_error_code() === 'shieldx_update_backup_failed'
            && $points() === $initial && file_get_contents($path . '/main.php') === $old['main.php'], 'An unavailable local backup allowed an update.');
    } finally {
        chmod($restoreDirectory, 0700);
    }

    [$result] = $upgrade('plugin', $slug, $item, $next);
    $assert(is_array($result) && file_get_contents($path . '/main.php') === $next['main.php'] && !is_file($path . '/old/removed.bin'),
        is_wp_error($result) ? $result->get_error_message() : 'Native plugin update did not install the fixture package.');
    $id = $getNewPoint($initial);
    $point = $manager->verifiedSetupRestorePoint($id, 'local');
    $scope = $point['scope_package_update'];
    $receipt = SetupScopeJournal::fromWordPress()->read($id)['components'][PackageUpdateBackup::COMPONENT];
    $assert($point['include_database'] === false && $point['database_backup'] === null && $point['scope_status'] === 'sealed'
        && $scope['base'] === 'wp-content/plugins' && $scope['package'] === 'plugin/' . $item
        && $scope['files'] === [$slug . '/.owned', $slug . '/main.php', $slug . '/new/added.txt', $slug . '/old/removed.bin']
        && $receipt['before']['files'][$slug . '/new/added.txt'] === null
        && $receipt['before']['files'][$slug . '/old/removed.bin']['bytes'] === $old['old/removed.bin']
        && $receipt['intent']['files'][$slug . '/old/removed.bin'] === null
        && $receipt['intent']['files'][$slug . '/main.php'] === hash('sha256', $next['main.php'])
        && UpdateCoordinator::status()['restore_status'] === 'created', 'Native backup scope or its intended file hashes were incorrect.');
    $artifact = SetupScopeJournal::fromWordPress()->sealedArtifact($id);
    $assert(strpos(file_get_contents($artifact['path']), 'Fixture previous bytes') === false, 'Package backup contains plaintext file contents.');

    $render = new ReflectionMethod(AdminPage::class, 'renderSetupScopeDetails');
    ob_start();
    try {
        $render->invoke(new AdminPage(Plugin::instance()), $manager->details($id), false);
        $html = (string) ob_get_contents();
    } finally {
        ob_end_clean();
    }
    $assert(strpos($html, 'Undo plugin or theme update') !== false && strpos($html, 'Third-party database migrations') !== false
        && strpos($html, '/' . $slug . '/old/removed.bin') !== false, 'Backup details did not show the exact files and database coverage.');

    file_put_contents($path . '/main.php', 'Later conflicting file contents');
    $assert($undo($id)['status'] === 'failed' && is_file($path . '/new/added.txt') && !is_file($path . '/old/removed.bin'),
        'Undo changed files despite a conflict on a selected path.');
    $seed($path, ['main.php' => $next['main.php'], 'new/later.txt' => 'Untracked later file']);
    $result = $undo($id);
    $assert($result['status'] === 'completed' && file_get_contents($path . '/main.php') === $old['main.php']
        && file_get_contents($path . '/old/removed.bin') === $old['old/removed.bin'] && !is_file($path . '/new/added.txt')
        && file_get_contents($path . '/new/later.txt') === 'Untracked later file'
        && file_get_contents($neighbor) === 'Unrelated plugin data', (string) $result['message']);

    $theme = $slug . '-theme';
    $themeRoot = get_theme_root();
    $oldTheme = "/*\nTheme Name: Fixture theme\nVersion: 1.0\n*/\n";
    $newTheme = str_replace('1.0', '2.0', $oldTheme);
    $seed($themeRoot . '/' . $theme, ['style.css' => $oldTheme, 'index.php' => "<?php\n"]);
    $initial = $points();
    [$updatedTheme] = $upgrade('theme', $theme, $theme, ['style.css' => $newTheme, 'index.php' => "<?php\n"], true);
    $assert(is_array($updatedTheme) && file_get_contents($themeRoot . '/' . $theme . '/style.css') === $newTheme,
        is_wp_error($updatedTheme) ? $updatedTheme->get_error_message() : 'Theme bulk update failed.');
    $assert($undo($getNewPoint($initial))['status'] === 'completed'
        && file_get_contents($themeRoot . '/' . $theme . '/style.css') === $oldTheme, 'Theme update undo failed.');

    $singleSlug = $slug . '-standalone';
    $single = $singleSlug . '.php';
    $seed(WP_PLUGIN_DIR, [$single => $old['main.php']]);
    $initial = $points();
    [$updatedSingle] = $upgrade('plugin', $singleSlug, $single, [$single => $next['main.php']]);
    $assert(is_array($updatedSingle) && !is_file(WP_PLUGIN_DIR . '/' . $single),
        is_wp_error($updatedSingle) ? $updatedSingle->get_error_message() : 'Standalone plugin was not replaced by its package.');
    $assert($undo($getNewPoint($initial))['status'] === 'completed'
        && file_get_contents(WP_PLUGIN_DIR . '/' . $single) === $old['main.php']
        && !is_dir(WP_PLUGIN_DIR . '/' . $singleSlug), 'Standalone plugin undo did not restore the root file and remove its new directory.');

    $initial = $points();
    $abortCopy = static function (): WP_Error { return new WP_Error('fixture_copy_aborted', 'The fixture stopped before copying.'); };
    add_filter('upgrader_clear_destination', $abortCopy, PHP_INT_MAX);
    try {
        [$aborted] = $upgrade('plugin', $singleSlug, $single, [$single => $next['main.php']]);
    } finally {
        remove_filter('upgrader_clear_destination', $abortCopy, PHP_INT_MAX);
    }
    $interrupted = $getNewPoint($initial);
    $assert(is_wp_error($aborted) && $aborted->get_error_code() === 'fixture_copy_aborted'
        && UpdateCoordinator::status()['restore_status'] === 'verification_required' && !is_file(WP_PLUGIN_DIR . '/' . $single),
        'The interrupted native updater did not leave a pending protected point.');
    ScopedChangeBackup::verify($interrupted, RestorePointManager::PACKAGE_UPDATE);
    $assert($undo($interrupted)['status'] === 'completed' && file_get_contents(WP_PLUGIN_DIR . '/' . $single) === $old['main.php'],
        'Undo did not resolve a verified partial package write.');

    $freshSlug = $slug . '-fresh';
    $freshPath = WP_PLUGIN_DIR . '/' . $freshSlug;
    $initial = $points();
    [$installed] = $upgrade('plugin', $freshSlug, null, $next);
    $installId = $getNewPoint($initial);
    $installReceipt = SetupScopeJournal::fromWordPress()->read($installId)['components'][PackageUpdateBackup::COMPONENT];
    $assert(is_array($installed) && is_file($freshPath . '/main.php')
        && $installReceipt['before']['action'] === 'install'
        && !array_filter($installReceipt['before']['files']) && $installReceipt['before']['dirs'][$freshSlug] === false,
        'A fresh install did not record its exact previously absent targets.');
    $initial = $points();
    [$occupied] = $upgrade('plugin', $freshSlug, null, $old);
    $assert(is_wp_error($occupied) && $occupied->get_error_code() === 'folder_exists'
        && rtrim((string) $occupied->get_error_data('folder_exists'), '/') === $freshPath
        && $points() === $initial && file_get_contents($freshPath . '/main.php') === $next['main.php'],
        'An unapproved overwrite did not return the native approval result without changing files or creating a backup.');
    [$replaced] = $upgrade('plugin', $freshSlug, null, $old, false, true);
    $assert(is_array($replaced) && file_get_contents($freshPath . '/main.php') === $old['main.php']
        && $undo($getNewPoint($initial))['status'] === 'completed'
        && file_get_contents($freshPath . '/main.php') === $next['main.php'], 'ZIP overwrite did not support scoped undo.');
    $assert($undo($installId)['status'] === 'completed' && !is_dir($freshPath), 'Undo of a fresh install left package files.');

    $childSlug = $slug . '-child';
    $parentSlug = $slug . '-parent';
    $parentArchive = $archive($parentSlug, ['style.css' => $oldTheme, 'index.php' => "<?php\n"]);
    $parentOffer = static function ($response, string $action, object $args) use ($parentSlug, $parentArchive) {
        return $action === 'theme_information' && ($args->slug ?? '') === $parentSlug
            ? (object) ['name' => 'Fixture parent', 'version' => '1.0', 'download_link' => $parentArchive] : $response;
    };
    add_filter('themes_api', $parentOffer, 10, 3);
    try {
        $initial = $points();
        [$child] = $upgrade('theme', $childSlug, null, ['style.css' => "/*\nTheme Name: Fixture child\nTemplate: $parentSlug\n*/\n"]);
    } finally {
        remove_filter('themes_api', $parentOffer, 10);
        unlink($parentArchive);
    }
    $nested = [];
    foreach (array_diff($points(), $initial) as $file) {
        $nestedId = basename(dirname($file));
        $nested[$manager->verifiedSetupRestorePoint($nestedId, 'local')['scope_package_update']['package']] = $nestedId;
    }
    $assert(is_array($child) && is_file($themeRoot . '/' . $childSlug . '/style.css') && is_file($themeRoot . '/' . $parentSlug . '/style.css')
        && count($nested) === 2 && isset($nested['theme/' . $childSlug], $nested['theme/' . $parentSlug]),
        is_wp_error($child) ? $child->get_error_message() : 'A native nested parent-theme install was not scoped and verified.');
    $assert($undo($nested['theme/' . $childSlug])['status'] === 'completed' && !is_dir($themeRoot . '/' . $childSlug)
        && is_dir($themeRoot . '/' . $parentSlug) && $undo($nested['theme/' . $parentSlug])['status'] === 'completed'
        && !is_dir($themeRoot . '/' . $parentSlug), 'Nested theme install restore points affected each other.');

    $initial = $points();
    $set(false, 'local');
    [$skipped] = $upgrade('plugin', $slug, $item, $next);
    $assert(is_array($skipped) && $initial === $points() && UpdateCoordinator::status()['restore_status'] === 'disabled'
        && (glob($database->backupDirectory() . '/db-*.zip') ?: []) === $archives,
        is_wp_error($skipped) ? $skipped->get_error_message() : 'Native updater ignored backup opt-out or created a database archive.');

    $set(true, 'both');
    $googleSettings = GoogleDriveSettings::fromWordPress();
    $assert($googleSettings->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not initialize offline Drive fixture.');
    $googleSettings->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
    $drive = new ShieldXNativeUpdateFakeDrive();
    add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
    $remoteSlug = $slug . '-remote';
    $remoteItem = $remoteSlug . '/main.php';
    $remotePlugin = WP_PLUGIN_DIR . '/' . $remoteSlug;
    $seed($remotePlugin, $old);
    $drive->duringVerification = static function (string $artifact) use ($assert, $old, $remotePlugin, &$initial, $points, $manager): void {
        $assert(file_get_contents($remotePlugin . '/main.php') === $old['main.php'] && !is_file($remotePlugin . '/new/added.txt'),
            'WordPress wrote package files before the provider verified the backup.');
        if ($artifact === 'setup-scope.receipt') {
            $pending = array_values(array_diff($points(), $initial));
            $assert(count($pending) === 1 && empty($manager->deleteById(basename(dirname($pending[0])))['ok']) && is_file($pending[0]),
                'Cleanup could remove a restore point while its update backup was in use.');
        }
    };
    $drive->checksumFailure = true;
    $initial = $points();
    [$unverified] = $upgrade('plugin', $remoteSlug, $remoteItem, $next);
    $unverifiedId = $getNewPoint($initial);
    $assert(is_wp_error($unverified) && $unverified->get_error_code() === 'shieldx_update_backup_failed'
        && $drive->objects === [] && BackupStorageManager::fromWordPress()->scopedSetupRemoteSummary($unverifiedId) === []
        && file_get_contents($remotePlugin . '/main.php') === $old['main.php'], 'A remote checksum mismatch allowed the package write.');

    $drive->checksumFailure = false;
    $drive->verified = [];
    $initial = $points();
    [$remoteUpdate] = $upgrade('plugin', $remoteSlug, $remoteItem, $next);
    $remoteId = $getNewPoint($initial);
    $drive->duringVerification = null;
    $remotePlan = BackupStorageManager::fromWordPress()->scopedSetupDownloadPlan($remoteId);
    $localDir = $manager->restoreDirectory() . '/' . $remoteId;
    $assert(is_array($remoteUpdate) && array_column($remotePlan, 'name') === ['manifest.json', 'setup-scope.receipt']
        && $drive->verified === ['manifest.json', 'setup-scope.receipt'] && count($drive->objects) === 2
        && hash_file('sha256', $localDir . '/manifest.json') === $remotePlan[0]['hash']
        && hash_file('sha256', $localDir . '/setup-scope.receipt') === $remotePlan[1]['hash']
        && !is_dir($localDir . '/.pre-write-remote')
        && strpos($drive->objects[$remotePlan[1]['id']]['bytes'], 'Fixture previous bytes') === false,
        is_wp_error($remoteUpdate) ? $remoteUpdate->get_error_message() : 'Remote backup was incomplete, unverified, or leaked saved bytes.');
    $assert(rename($localDir, $localDir . '.fixture-held'), 'Could not exercise a Drive-only scoped restore.');
    $assert(($manager->details($remoteId)['scope_package_update']['package'] ?? '') === 'plugin/' . $remoteItem,
        'Backup lost its package scope when only the remote copy remained.');
    $drive->corruptDownload = true;
    $assert($undo($remoteId, 'google')['status'] === 'failed' && !is_dir($localDir)
        && file_get_contents($remotePlugin . '/main.php') === $next['main.php'], 'Corrupt remote bytes were accepted.');
    $drive->corruptDownload = false;
    $result = $undo($remoteId, 'google');
    $assert($result['status'] === 'completed' && file_get_contents($remotePlugin . '/main.php') === $old['main.php']
        && file_get_contents($remotePlugin . '/old/removed.bin') === $old['old/removed.bin'] && !is_file($remotePlugin . '/new/added.txt')
        && (glob($database->backupDirectory() . '/db-*.zip') ?: []) === $archives,
        (string) ($result['message'] ?? 'Drive-only package undo failed.'));
    $initial = $points();
    add_filter('upgrader_clear_destination', $abortCopy, PHP_INT_MAX);
    try {
        [$remoteInterrupted] = $upgrade('plugin', $singleSlug, $single, [$single => $next['main.php']]);
    } finally {
        remove_filter('upgrader_clear_destination', $abortCopy, PHP_INT_MAX);
    }
    $remoteInterruptedId = $getNewPoint($initial);
    $assert(is_wp_error($remoteInterrupted) && $remoteInterrupted->get_error_code() === 'fixture_copy_aborted'
        && count(BackupStorageManager::fromWordPress()->scopedSetupDownloadPlan($remoteInterruptedId)) === 2
        && ($manager->details($remoteInterruptedId)['scope_status'] ?? '') === 'prepared',
        'A known partial native update lost its prepared local point or its verified remote copy.');
    ScopedChangeBackup::verify($remoteInterruptedId, RestorePointManager::PACKAGE_UPDATE);
    $assert($undo($remoteInterruptedId)['status'] === 'completed' && file_get_contents(WP_PLUGIN_DIR . '/' . $single) === $old['main.php'],
        'A required remote backup prevented known-partial local recovery.');

    $largeSlug = $slug . '-streamed-drive';
    $largeItem = $largeSlug . '/main.php';
    $largeRoot = WP_PLUGIN_DIR . '/' . $largeSlug;
    $largePrior = str_repeat('Previous package bytes for the upload fixture.', 34500);
    $seed($largeRoot, $old + ['a.bin' => $largePrior, 'b.bin' => $largePrior, 'c.bin' => $largePrior]);
    $initial = $points();
    $drive->interruptAfterChunk = true;
    $drive->chunks = [];
    $drive->probes = 0;
    [$queued, $initialUpgrader] = $upgrade('plugin', $largeSlug, $largeItem, $next);
    $assert(is_wp_error($queued) && $queued->get_error_code() === 'shieldx_update_backup_pending' && $drive->chunks === []
        && file_get_contents($largeRoot . '/main.php') === $old['main.php'], 'A large remote transfer blocked or changed files in the updater request.');
    $initialUpgrader->restore_temp_backup();
    remove_action('shutdown', [$initialUpgrader, 'restore_temp_backup'], 10);
    $largeId = $getNewPoint($initial);
    try {
        ScopedChangeBackup::verify($largeId, RestorePointManager::PACKAGE_UPDATE);
        throw new RuntimeException('A queued backup could be sealed before the update started.');
    } catch (RuntimeException $waiting) {
        $assert(strpos($waiting->getMessage(), 'waiting for the update') !== false
            && UpdateCoordinator::status()['restore_id'] === $largeId, 'Verification did not protect the queued backup.');
    }
    $args = [];
    foreach (_get_cron_array() as $events) {
        foreach ($events[NativeUpdateRemoteBackup::HOOK] ?? [] as $event) {
            if (($event['args'][0] ?? '') === $largeId) {
                $args = $event['args'];
            }
        }
    }
    $assert($args !== [], 'The large backup did not schedule its worker.');
    $tick = static function () use ($args, $assert): void {
        $when = wp_next_scheduled(NativeUpdateRemoteBackup::HOOK, $args);
        $assert(is_int($when) && wp_unschedule_event($when, NativeUpdateRemoteBackup::HOOK, $args), 'The worker stopped scheduling progress.');
        do_action_ref_array(NativeUpdateRemoteBackup::HOOK, $args);
    };
    $readJob = static function () use ($largeId): array {
        return SetupRestorePointUpload::fromWordPress(RestorePointManager::PACKAGE_UPDATE)->nativeUpdateStatus($largeId);
    };
    try {
        for ($i = 0; $i < 75 && !$drive->interrupted; $i++) {
            $tick();
        }
        $checkpoint = $readJob();
        $assert($drive->interrupted && ($checkpoint['status'] ?? '') === 'paused' && ($checkpoint['phase'] ?? '') === 'probe'
            && is_file($largeRoot . '/a.bin'), 'The worker did not retain its checkpoint after a lost acknowledgement.');
        [$stillPending, $resumeUpgrader] = $upgrade('plugin', $largeSlug, $largeItem, $next);
        $resumeUpgrader->restore_temp_backup();
        remove_action('shutdown', [$resumeUpgrader, 'restore_temp_backup'], 10);
        $assert(is_wp_error($stillPending) && $stillPending->get_error_code() === 'shieldx_update_backup_pending'
            && $getNewPoint($initial) === $largeId, 'Retrying a paused upload replaced its checkpoint or applied the update.');
        for ($i = 0; $i < 75 && ($readJob()['status'] ?? '') !== 'completed'; $i++) {
            $tick();
            $assert(is_file($largeRoot . '/a.bin'), 'WordPress changed a package file before its Drive backup was verified.');
        }
        $hashes = BackupStorageManager::fromWordPress()->scopedSetupDownloadPlan($largeId);
        $payloadChunks = array_values(array_filter($drive->chunks, static function (array $chunk): bool { return $chunk[0] === 'setup-scope.receipt'; }));
        $assert(($readJob()['status'] ?? '') === 'completed' && count($payloadChunks) === 2 && $drive->probes > 0
            && $payloadChunks[0][1] === 0 && $payloadChunks[1][1] === $payloadChunks[0][2]
            && $payloadChunks[0][2] + $payloadChunks[1][2] === $hashes[1]['size'],
            'A resumed Drive upload repeated bytes or failed to verify the complete encrypted backup.');
        $uploadedChunks = $drive->chunks;
        $drive->checksumFailure = true;
        [$changedRemote, $remoteCheckUpgrader] = $upgrade('plugin', $largeSlug, $largeItem, $next);
        $remoteCheckUpgrader->restore_temp_backup();
        remove_action('shutdown', [$remoteCheckUpgrader, 'restore_temp_backup'], 10);
        $assert(is_wp_error($changedRemote) && $changedRemote->get_error_code() === 'shieldx_update_backup_failed'
            && is_file($largeRoot . '/a.bin') && $uploadedChunks === $drive->chunks
            && (get_option($args[2], [])['id'] ?? '') === $largeId, 'Retry trusted a changed remote object or threw away resumable backup progress.');
        $drive->checksumFailure = false;
        [$largeUpdated] = $upgrade('plugin', $largeSlug, $largeItem, $next);
        $assert(is_array($largeUpdated) && !is_file($largeRoot . '/a.bin') && $uploadedChunks === $drive->chunks
            && $getNewPoint($initial) === $largeId && get_option($args[2], false) === false,
            is_wp_error($largeUpdated) ? $largeUpdated->get_error_message() : 'The native retry did not reuse its exact verified backup.');
        $assert($undo($largeId)['status'] === 'completed' && hash_file('sha256', $largeRoot . '/a.bin') === hash('sha256', $largePrior),
            'The large encrypted backup could not restore the affected files.');
    } finally {
        wp_clear_scheduled_hook(NativeUpdateRemoteBackup::HOOK, $args);
        delete_option($args[2]);
    }

    $archiveSlug = $slug . '-archive-drive';
    $archiveItem = $archiveSlug . '/main.php';
    $archiveRoot = WP_PLUGIN_DIR . '/' . $archiveSlug;
    $seed($archiveRoot, $old + ['a.bin' => $largeOld, 'b.bin' => $largeOld]);
    $initial = $points();
    $drive->interrupted = false;
    $drive->chunks = [];
    $drive->probes = 0;
    [$archiveRequest] = $upgrade('plugin', $archiveSlug, $archiveItem, $next);
    $archiveCapture = (string) (UpdateCoordinator::status()['capture_id'] ?? '');
    $assert(is_wp_error($archiveRequest) && $archiveRequest->get_error_code() === 'shieldx_update_backup_pending'
        && $archiveCapture !== '' && $drive->chunks === [], 'A streamed Drive backup did not start with a bounded local capture.');
    $knownCaptureBindings[$archiveCapture] = $captureJobs->read('native-package', $archiveCapture)['binding'];
    for ($i = 0; $i < 80 && ($capture->status($archiveCapture)['status'] ?? '') === 'running'; $i++) {
        $tickCapture($archiveCapture);
    }
    $archiveId = $getNewPoint($initial);
    $assert(NativePackageRestore::linkedPoint($archiveCapture) === $archiveId && $drive->chunks === [],
        'Local capture did not initiate remote backup without writes or another updater request.');
    $archiveArgs = [];
    foreach (_get_cron_array() as $events) {
        foreach ($events[NativeUpdateRemoteBackup::HOOK] ?? [] as $event) {
            if (($event['args'][0] ?? '') === $archiveId) {
                $archiveArgs = $event['args'];
            }
        }
    }
    $assert($archiveArgs !== [], 'The encrypted package archive worker was not queued.');
    [$archivePending] = $upgrade('plugin', $archiveSlug, $archiveItem, $next);
    $assert(is_wp_error($archivePending) && $archivePending->get_error_code() === 'shieldx_update_backup_pending' && $drive->chunks === [],
        is_wp_error($archivePending) ? $archivePending->get_error_message() : 'The local capture let the update bypass its Drive requirement.');
    $archiveTick = static function () use ($archiveArgs, $assert): void {
        $when = wp_next_scheduled(NativeUpdateRemoteBackup::HOOK, $archiveArgs);
        $assert(is_int($when) && wp_unschedule_event($when, NativeUpdateRemoteBackup::HOOK, $archiveArgs), 'The encrypted package archive worker stopped scheduling.');
        do_action_ref_array(NativeUpdateRemoteBackup::HOOK, $archiveArgs);
    };
    $archiveWorker = SetupRestorePointUpload::fromWordPress(RestorePointManager::PACKAGE_UPDATE);
    try {
        for ($i = 0; $i < 270 && !$drive->interrupted; $i++) {
            $archiveTick();
            $checkpoint = $archiveWorker->nativeUpdateStatus($archiveId);
            $assert(($checkpoint['status'] ?? '') === 'running' || $drive->interrupted,
                (string) ($checkpoint['message'] ?? 'The encrypted package archive could not be uploaded.'));
        }
        $assert($drive->interrupted && is_file($archiveRoot . '/a.bin'), 'Drive interruption did not leave the protected package in place.');
        [$archiveResuming] = $upgrade('plugin', $archiveSlug, $archiveItem, $next);
        $assert(is_wp_error($archiveResuming) && $archiveResuming->get_error_code() === 'shieldx_update_backup_pending', 'Retry bypassed the interrupted archive.');
        for ($i = 0; $i < 150 && ($archiveWorker->nativeUpdateStatus($archiveId)['status'] ?? '') !== 'completed'; $i++) {
            $archiveTick();
            $assert(is_file($archiveRoot . '/a.bin'), 'The native updater wrote before the remote archive finished.');
        }
        $archivePlan = BackupStorageManager::fromWordPress()->scopedSetupDownloadPlan($archiveId);
        $archiveChunks = array_values(array_filter($drive->chunks, static function (array $chunk): bool { return $chunk[0] === NativePackageArchive::FILE; }));
        $sentBytes = 0;
        foreach ($archiveChunks as $chunk) {
            $assert($chunk[1] === $sentBytes, 'The resumed archive retransmitted or skipped bytes.');
            $sentBytes += $chunk[2];
        }
        $assert(array_column($archivePlan, 'name') === ['manifest.json', 'setup-scope.receipt', NativePackageArchive::FILE]
            && count($archiveChunks) >= 2 && $drive->probes > 0 && $sentBytes === $archivePlan[2]['size']
            && strpos($drive->objects[$archivePlan[2]['id']]['bytes'], 'original file ') === false,
            'The resumed archive uploaded duplicate bytes, included unrelated objects, or exposed plaintext.');
        $drive->checksumFailureName = NativePackageArchive::FILE;
        $drive->checksumFailure = true;
        [$archiveChanged] = $upgrade('plugin', $archiveSlug, $archiveItem, $next);
        $assert(is_wp_error($archiveChanged) && $archiveChanged->get_error_code() === 'shieldx_update_backup_failed' && is_file($archiveRoot . '/a.bin'),
            'WordPress trusted a changed remote package archive.');
        $drive->checksumFailure = false;
        [$archiveInstalled] = $upgrade('plugin', $archiveSlug, $archiveItem, $next);
        $assert(is_array($archiveInstalled) && !file_exists($archiveRoot . '/a.bin') && $getNewPoint($initial) === $archiveId,
            is_wp_error($archiveInstalled) ? $archiveInstalled->get_error_message() : 'WordPress did not reuse the verified archive.');
        $archivePoint = $manager->restoreDirectory() . '/' . $archiveId;
        $capturePath = FileStorage::fromWordPress()->baseDir() . '/jobs-v2/native-package/' . hash('sha256', $archiveCapture);
        $reference = $capture->reference($archiveCapture);
        for ($i = 0; $i < $reference['entries']; $i++) {
            $file = $capture->record($archiveCapture, $i)['snapshot'] ?? '';
            if ($file !== '') {
                $directory = $manager->restoreDirectory() . '/targeted-files/' . $file;
                $assert(rename($directory, $directory . '.fixture-held'), 'Could not simulate missing local package chunks.');
            }
        }
        $assert(rename($archivePoint, $archivePoint . '.fixture-held') && rename($capturePath, $capturePath . '.fixture-held'),
            'Could not simulate missing local restore point and package capture.');
        $drive->corruptDownload = true;
        $drive->corruptDownloadName = NativePackageArchive::FILE;
        $failedArchive = $undo($archiveId, 'google', 300);
        $assert($failedArchive['status'] === 'failed' && !is_dir($archivePoint) && !is_dir($capturePath)
            && !file_exists($archiveRoot . '/a.bin') && file_get_contents($archiveRoot . '/main.php') === $next['main.php'],
            'The corrupted archive was not safely rejected. ' . $failedArchive['status'] . ' ' . $failedArchive['message']);
        $drive->corruptDownload = false;
        $archiveRestore = new SetupScopeRestore();
        $outcome = $archiveRestore->start($archiveId, 'google', 1);
        for ($i = 0; $i < 300 && $outcome['status'] === 'running'; $i++) {
            $outcome = $archiveRestore->step();
        }
        $assert($outcome['status'] === 'completed' && hash_file('sha256', $archiveRoot . '/a.bin') === hash('sha256', $largeOld)
            && hash_file('sha256', $archiveRoot . '/b.bin') === hash('sha256', $largeOld) && is_file($neighbor)
            && (glob($database->backupDirectory() . '/db-*.zip') ?: []) === $archives,
            (string) ($outcome['message'] ?? 'Could not restore from a Drive archive with no local capture.'));
    } finally {
        wp_clear_scheduled_hook(NativeUpdateRemoteBackup::HOOK, $archiveArgs);
        delete_option($archiveArgs[2]);
    }

    $failureSlug = $slug . '-archive-failure';
    $failureItem = $failureSlug . '/main.php';
    $failureRoot = WP_PLUGIN_DIR . '/' . $failureSlug;
    $seed($failureRoot, $old + ['a.bin' => $largeOld]);
    [$failureStart] = $upgrade('plugin', $failureSlug, $failureItem, $next);
    $failureCapture = (string) (UpdateCoordinator::status()['capture_id'] ?? '');
    $assert(is_wp_error($failureStart) && $failureStart->get_error_code() === 'shieldx_update_backup_pending' && $failureCapture !== '',
        'Could not initiate the failed archive fixture.');
    $knownCaptureBindings[$failureCapture] = $captureJobs->read('native-package', $failureCapture)['binding'];
    for ($i = 0; $i < 80 && ($capture->status($failureCapture)['status'] ?? '') === 'running'; $i++) {
        $tickCapture($failureCapture);
    }
    $failureId = NativePackageRestore::linkedPoint($failureCapture);
    $failureReference = $capture->reference($failureCapture);
    for ($i = 0; $i < $failureReference['entries']; $i++) {
        $record = $capture->record($failureCapture, $i);
        if ($record['path'] === $failureSlug . '/a.bin') {
            $chunk = $manager->restoreDirectory() . '/targeted-files/' . $record['snapshot'] . '/chunk-0.enc';
            $assert(is_file($chunk) && file_put_contents($chunk, 'Corrupt encrypted bytes') !== false, 'Could not damage the staged chunk.');
        }
    }
    for ($i = 0; $i < 10; $i++) {
        $status = $archiveWorker->stepNativeUpdate($failureId);
        if (($status['status'] ?? '') !== 'running') {
            break;
        }
    }
    [$failureBlocked] = $upgrade('plugin', $failureSlug, $failureItem, $next);
    [$failureRetried] = $upgrade('plugin', $failureSlug, $failureItem, $next);
    $newCapture = (string) (UpdateCoordinator::status()['capture_id'] ?? '');
    $assert(($status['status'] ?? '') === 'failed' && is_wp_error($failureBlocked) && $failureBlocked->get_error_code() === 'shieldx_update_backup_failed'
        && is_wp_error($failureRetried) && $failureRetried->get_error_code() === 'shieldx_update_backup_pending'
        && $newCapture !== '' && $newCapture !== $failureCapture
        && hash_file('sha256', $failureRoot . '/a.bin') === hash('sha256', $largeOld),
        'A corrupt archive chunk did not stop the update and permit a fresh backup on retry.');
    $knownCaptureBindings[$newCapture] = $captureJobs->read('native-package', $newCapture)['binding'];
    echo "PASS native WordPress updates, fresh install, ZIP overwrite and parent-theme install, with encrypted scopes, undo, conflict rejection and fail-closed backups.\n";
    echo "PASS resumable local capture of a large file and an 800-file package, including verified encrypted chunks and concurrent change rejection.\n";
    echo "PASS scoped streamed restore, preflight conflict rejection, and recovery when file publication preceded its checkpoint.\n";
    echo "PASS offline Google Drive checksum verification before change and file-only recovery with no local point.\n";
    echo "PASS a multi-request Drive upload resumed after a lost acknowledgement and gated the native update retry.\n";
    echo "PASS large package archive upload and Drive-only restore with no local point, capture, or encrypted chunks.\n";
    echo "PASS failed archive chunk verification leaves the package unchanged and allows a fresh backup on retry.\n";
} finally {
    foreach ($knownCaptureBindings ?? [] as $queuedId => $binding) {
        if (get_option($binding, '') === $queuedId) {
            delete_option($binding);
        }
        wp_clear_scheduled_hook(NativePackageCapture::HOOK, [$queuedId]);
        delete_option('shieldx_native_package_point_' . $queuedId);
    }
    if (isset($drive)) {
        $googleSettings->clearAccessTokenCache();
        remove_filter('pre_http_request', [$drive, 'respond'], 99);
    }
    foreach ($saved as $key => $value) {
        if ($value === null) {
            delete_option($key);
        } else {
            update_option($key, $value);
        }
    }
    foreach ($transients as $name => $value) {
        if ($value === false) {
            delete_site_transient($name);
        } else {
            set_site_transient($name, $value);
        }
    }
    if ($schedule === false) {
        wp_clear_scheduled_hook(SetupScopeRestore::HOOK);
    }
}
