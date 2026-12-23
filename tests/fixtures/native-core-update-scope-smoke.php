<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';

use ShieldX\Maintenance\NativeCoreUpdateFiles;
use ShieldX\Maintenance\NativeCoreUpdateScope;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\NativePackageCapture;
use ShieldX\Maintenance\NativePackageRestore;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\ResumableJobStore;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('Disposable WordPress core fixture required.');
}
$assert = static function (bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
$assert(WP_Filesystem(), 'Could not connect the native direct updater filesystem.');
$base = SHIELDX_STORAGE_DIR . '/core-scope';
$candidate = $base . '/wordpress';
$live = $base . '/installed';
$seed = static function (string $root, array $files) use ($assert): void {
    foreach ($files as $relative => $bytes) {
        $path = $root . '/' . $relative;
        $assert(wp_mkdir_p(dirname($path)) && file_put_contents($path, $bytes) !== false, 'Could not write core fixture bytes.');
    }
};
$updater = (string) file_get_contents(ABSPATH . 'wp-admin/includes/update-core.php');
$version = (string) file_get_contents(ABSPATH . 'wp-includes/version.php');
$seed($candidate, [
    'wp-admin/includes/update-core.php' => $updater,
    'wp-includes/version.php' => $version,
    'index.php' => '<?php',
    'readme.html' => 'Official package root document',
    'wp-content/languages/fixture.mo' => 'Language file',
    'wp-content/themes/twentytwentyfour/style.css' => 'Candidate bundled theme',
    'wp-content/themes/twentytwentyfour/genericons/example.html' => '<title>Genericons</title>',
    'wp-content/uploads/ignored.bin' => 'Non-updater content',
]);
$seed($live, [
    'wp-config.php' => 'Keep local configuration',
    '.htaccess' => 'Keep local rules',
    'wp-content/uploads/other.bin' => 'Keep uploaded media',
    'wp-content/plugins/other/main.php' => 'Keep a third-party plugin',
    'wp-content/plugins/other/match/example.html' => str_repeat('X', 65531) . '<title>Genericons</title>',
    'wp-content/plugins/other/false/example.html' => 'Ordinary example',
    'wp-content/plugins/other/.hidden/example.html' => '<title>Genericons</title>',
    'wp-content/plugins/other/node_modules/example.html' => '<title>Genericons</title>',
    'wp-includes/Requests/Exception/Transport/before.php' => 'Removed core content',
]);
$layout = ['plugins' => 'wp-content/plugins', 'themes' => 'wp-content/themes', 'content' => 'wp-content',
    'languages' => 'wp-includes/languages', 'theme_scan' => ['wp-content/themes'], 'skip_bundled' => false];
$summary = NativeCoreUpdateScope::plan($candidate, $live, '6.0', $layout);
$copied = array_column($summary['copy'], 'target');
$assert($summary['version'] === $GLOBALS['wp_version'] && $copied === [
    'index.php', 'readme.html', 'wp-admin', 'wp-content/languages', 'wp-content/themes/twentytwentyfour', 'wp-includes',
] && in_array('wp-includes/Requests/Exception', $summary['remove'], true)
    && !in_array('wp-includes/Requests/Exception/Transport/', $summary['remove'], true)
    && $summary['genericons'] === ['wp-content/plugins', 'wp-content/themes'],
    'The real updater metadata did not produce the expected core overlay and obsolete-path scope.');

$enumerator = new NativeCoreUpdateFiles($candidate, $live, $summary);
$cursor = [];
$affected = [];
for ($steps = 0; $steps < 3500 && ($cursor['phase'] ?? '') !== 'completed'; $steps++) {
    $next = $enumerator->step($cursor);
    $cursor = $next['cursor'];
    if ($next['path'] !== null) {
        $item = $next['path'];
        $assert(!isset($affected[$item['target']]), 'A selected core path appeared more than once.');
        $affected[$item['target']] = $item;
    }
    if ($steps % 25 === 0) {
        $cursor = json_decode((string) wp_json_encode($cursor), true);
        $enumerator = new NativeCoreUpdateFiles($candidate, $live, $summary);
    }
}
$assert(($cursor['phase'] ?? '') === 'completed'
    && ($affected['wp-admin/includes/update-core.php']['source'] ?? null) === 'wp-admin/includes/update-core.php'
    && ($affected['wp-includes/Requests/Exception/Transport/before.php'] ?? null) === [
        'target' => 'wp-includes/Requests/Exception/Transport/before.php', 'source' => null, 'kind' => 'file',
    ] && ($affected['wp-content/plugins/other/match/example.html'] ?? null) === [
        'target' => 'wp-content/plugins/other/match/example.html', 'source' => null, 'kind' => 'file',
    ] && ($affected['wp-content/themes/twentytwentyfour/genericons/example.html'] ?? null) === [
        'target' => 'wp-content/themes/twentytwentyfour/genericons/example.html', 'source' => null, 'kind' => 'file',
    ] && !isset($affected['wp-content/plugins/other/false/example.html']) && !isset($affected['wp-content/plugins/other/main.php'])
    && !isset($affected['wp-content/plugins/other/.hidden/example.html']) && !isset($affected['wp-content/plugins/other/node_modules/example.html'])
    && !isset($affected['.htaccess']) && !isset($affected['wp-config.php']) && !isset($affected['wp-content/uploads/ignored.bin']),
    'The bounded core updater enumeration missed affected files or selected unrelated files.');

$seed($live, ['wp-includes/languages/existing.mo' => 'Language root already established',
    'wp-content/themes/twentytwentyfour/style.css' => 'Preserve existing theme']);
$currentLocations = NativeCoreUpdateScope::plan($candidate, $live, '6.0', $layout);
$currentCopy = array_column($currentLocations['copy'], 'target');
$assert(in_array('wp-includes/languages', $currentCopy, true) && !in_array('wp-content/languages', $currentCopy, true)
    && !in_array('wp-content/themes/twentytwentyfour', $currentCopy, true), 'The planner ignored native language fallback or bundled file policy.');
$developerBuild = NativeCoreUpdateScope::plan($candidate, $live, '6.9-RC1', $layout);
$assert(in_array('wp-content/themes/twentytwentyfour', array_column($developerBuild['copy'], 'target'), true),
    'The plan missed a bundled theme overwritten by a development update.');
$layout['skip_bundled'] = true;
$assert(!in_array('wp-content/themes/twentytwentyfour', array_column(NativeCoreUpdateScope::plan($candidate, $live, '6.9-RC1', $layout)['copy'], 'target'), true),
    'The plan ignored CORE_UPGRADE_SKIP_NEW_BUNDLED behavior.');

$runtimePlan = NativeCoreUpdateScope::fromWordPress($candidate);
$assert($runtimePlan['version'] === $GLOBALS['wp_version'] && in_array('wp-admin', array_column($runtimePlan['copy'], 'target'), true),
    'The planner could not use the native WordPress filesystem layout.');

require_once ABSPATH . 'wp-admin/includes/update-core.php';
$modified = str_replace("\t// 2.0\n", "\t'wp-includes/shieldx-only-in-candidate.php',\n\t// 2.0\n", $updater);
$assert($updater !== $modified, 'Could not isolate metadata from the staged updater.');
$seed($candidate, ['wp-admin/includes/update-core.php' => $modified]);
$previousUpdater = NativeCoreUpdateScope::fromWordPress($candidate);
$assert(!in_array('wp-includes/shieldx-only-in-candidate.php', $previousUpdater['remove'], true)
    && in_array('wp-includes/shieldx-only-in-candidate.php', NativeCoreUpdateScope::plan($candidate, $live, '6.0', $layout)['remove'], true),
    'The running updater scope used a candidate declaration after WordPress had already loaded the installed updater.');

$mustStop = static function (callable $operation, string $expected) use ($assert): void {
    try {
        $operation();
    } catch (RuntimeException $error) {
        $assert(strpos($error->getMessage(), $expected) !== false, $error->getMessage());
        return;
    }
    throw new RuntimeException('An unsupported core package was accepted.');
};
$seed($candidate, ['.htaccess' => 'Unexpected rules in a package']);
$mustStop(static function () use ($candidate, $live, $layout): void {
    NativeCoreUpdateScope::plan($candidate, $live, '6.0', $layout);
}, 'outside the expected core');
unlink($candidate . '/.htaccess');

$seed($candidate, ['wp-includes/version.php' => '<?php $wp_version = "7.0" . "-unexpected";']);
$mustStop(static function () use ($candidate, $live, $layout): void {
    NativeCoreUpdateScope::plan($candidate, $live, '6.0', $layout);
}, 'not a supported literal');
$assert(file_get_contents($live . '/.htaccess') === 'Keep local rules' && file_get_contents($live . '/wp-config.php') === 'Keep local configuration'
    && file_get_contents($live . '/wp-content/uploads/other.bin') === 'Keep uploaded media', 'Core scope planning changed an unrelated file.');

echo "PASS WordPress core copy, legacy deletion and bundled-file scopes using native updater metadata.\n";
echo "PASS installed updater precedence, layout handling, and unsupported core scope rejection.\n";
echo "PASS resumable per-file enumeration for overlays, obsolete directories, and selected Genericons examples.\n";

$keys = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, SetupScopeRestore::OPTION];
$originalOptions = [];
foreach ($keys as $key) {
    $originalOptions[$key] = get_option($key, null);
}
$restoreEvent = wp_next_scheduled(SetupScopeRestore::HOOK);
$captureId = '';
try {
    wp_set_current_user(1);
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => 'local'], false);
    $nativeTree = $base . '/archive/wordpress';
    $newFile = 'wp-admin/shieldx-core-fixture-new.txt';
    $obsolete = 'wp-includes/Requests/Exception/Transport/shieldx-core-fixture-old.txt';
    $themeExample = 'wp-content/themes/shieldx-core-fixture/example.html';
    $beforeReadme = (string) file_get_contents(ABSPATH . 'readme.html');
    $afterReadme = 'Core package fixture documentation';
    $beforeRules = hash_file('sha256', ABSPATH . '.htaccess');
    $seed($nativeTree, [
        'wp-admin/includes/update-core.php' => $updater, 'wp-includes/version.php' => $version,
        'readme.html' => $afterReadme, $newFile => 'New core package member',
    ]);
    $seed(ABSPATH, [$obsolete => 'Previous obsolete core file', $themeExample => '<title>Genericons</title>']);
    $manager = RestorePointManager::fromWordPress();
    $capture = NativePackageCapture::fromWordPress();
    $offer = hash('sha256', 'disposable core fixture distribution');
    $request = $capture->queueCore($nativeTree, $offer);
    $captureId = $request['id'];
    $jobStore = new ResumableJobStore(FileStorage::fromWordPress());
    $binding = $jobStore->read('native-package', $captureId)['binding'];
    $assert($request['status'] === 'running' && !is_dir($nativeTree), 'The core update was not staged privately for resumable capture.');
    for ($tick = 0; $tick < 1500 && ($capture->status($captureId)['status'] ?? '') === 'running'; $tick++) {
        $when = wp_next_scheduled(NativePackageCapture::HOOK, [$captureId]);
        $assert(is_int($when) && wp_unschedule_event($when, NativePackageCapture::HOOK, [$captureId]), 'Core capture stopped scheduling work.');
        do_action(NativePackageCapture::HOOK, $captureId);
    }
    $captureStatus = $capture->status($captureId);
    $assert(($captureStatus['status'] ?? '') === 'completed' && $tick > 1
        && file_get_contents(ABSPATH . 'readme.html') === $beforeReadme && is_file(ABSPATH . $obsolete) && !is_file(ABSPATH . $newFile),
        ($captureStatus['last_error'] ?? '') ?: 'Core capture did not complete before any site writes.');
    $reference = $capture->reference($captureId);
    $records = [];
    for ($index = 0; $index < $reference['entries']; $index++) {
        $entry = $capture->record($captureId, $index);
        $records[$entry['path']] = $entry;
    }
    $assert(($reference['scope']['archive_sha256'] ?? '') === $offer && $reference['scope']['base'] === ''
        && ($records['readme.html']['before_sha256'] ?? null) === hash('sha256', $beforeReadme)
        && ($records['readme.html']['intent_sha256'] ?? null) === hash('sha256', $afterReadme)
        && $records[$newFile]['before'] === null && $records[$obsolete]['intent'] === null && $records[$themeExample]['intent'] === null
        && !isset($records['.htaccess']) && !isset($records['wp-config.php']), 'Core capture scope included or missed a specific file.');
    $id = NativePackageRestore::publish($captureId);
    $assert(($manager->details($id)['scope_package_update']['stream'] ?? null) === $reference, 'The core file restore point could not be verified.');

    // Apply the known fixture file changes inside this disposable WordPress clone.
    $seed(ABSPATH, ['readme.html' => $afterReadme, $newFile => 'New core package member']);
    unlink(ABSPATH . $obsolete);
    rmdir(dirname(ABSPATH . $obsolete));
    if (is_dir(dirname(ABSPATH . $obsolete, 2))) {
        rmdir(dirname(ABSPATH . $obsolete, 2));
    }
    unlink(ABSPATH . $themeExample);
    $restore = new SetupScopeRestore();
    $state = $restore->start($id, 'local', 1);
    for ($step = 0; $step < 100 && $state['status'] === 'running'; $step++) {
        $state = $restore->step();
    }
    $assert($state['status'] === 'completed' && file_get_contents(ABSPATH . 'readme.html') === $beforeReadme
        && file_get_contents(ABSPATH . $obsolete) === 'Previous obsolete core file'
        && file_get_contents(ABSPATH . $themeExample) === '<title>Genericons</title>' && !is_file(ABSPATH . $newFile)
        && hash_file('sha256', ABSPATH . '.htaccess') === $beforeRules,
        ($state['message'] ?? '') ?: 'The scoped core file restore failed.');
    echo "PASS encrypted core file capture and restore in batches, preserving adjacent settings and files.\n";
} finally {
    foreach ($originalOptions as $option => $value) {
        if ($value === null) {
            delete_option($option);
        } else {
            update_option($option, $value, false);
        }
    }
    if ($restoreEvent === false) {
        wp_clear_scheduled_hook(SetupScopeRestore::HOOK);
    }
    if ($captureId !== '') {
        wp_clear_scheduled_hook(NativePackageCapture::HOOK, [$captureId]);
        if (isset($binding) && get_option($binding, '') === $captureId) {
            delete_option($binding);
        }
        delete_option('shieldx_native_package_point_' . $captureId);
    }
}
