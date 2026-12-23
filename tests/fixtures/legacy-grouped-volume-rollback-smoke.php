<?php

declare(strict_types=1);

use ShieldX\Core\UpdateCoordinator;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\PackageUpdateBackup;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScopedLocalFile;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Storage\FileStorage;

if (!defined('WP_CLI') || !WP_CLI || wp_get_environment_type() !== 'local'
    || get_option('siteurl') !== 'http://localhost:18090' || !defined('DISABLE_WP_CRON') || !DISABLE_WP_CRON) {
    throw new RuntimeException('Run only in the disposable separate-volume WordPress fixture.');
}
$_SERVER['DOCUMENT_ROOT'] = rtrim(ABSPATH, '/');
wp_set_current_user(1);

$assert = static function (bool $valid, string $message): void {
    if (!$valid) {
        throw new RuntimeException($message);
    }
};
$slug = 'shieldx-legacy-volume-fixture';
$path = WP_PLUGIN_DIR . '/' . $slug;
$stageDirectory = ScopedLocalFile::stagingDirectory();
$root = FileStorage::fromWordPress()->baseDir();
$record = $root . '/legacy-volume-fixture.json';
$assert(ScopedLocalFile::canStageOnTargetVolume($stageDirectory, $root . '/.fixture', stat($stageDirectory))
    && !ScopedLocalFile::canStageOnTargetVolume($stageDirectory, WP_PLUGIN_DIR . '/.fixture', stat($stageDirectory)),
    'WordPress and backups must be on separate volumes.');

$old = [
    'main.php' => "<?php\n/* Plugin Name: Legacy Volume Fixture\nVersion: 1.0 */\n",
    'binary.bin' => str_repeat("\x00\xff", 3000000),
    'removed.bin' => str_repeat("\xe0\x10", 1600000),
];
$new = ['main.php' => str_replace('1.0', '2.0', $old['main.php']), 'binary.bin' => 'Replaced', 'added.txt' => 'Added'];
$mode = getenv('SHIELDX_LEGACY_VOLUME_TEST');
if ($mode === 'capture') {
    ini_set('memory_limit', '256M');
    require WP_CONTENT_DIR . '/shield-x-fixtures/native-plugin-zip-fallback.php';
    require_once ABSPATH . 'wp-admin/includes/admin.php';
    require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
    add_filter('pre_http_request', static function () { return new WP_Error('fixture_offline', 'Local packages only.'); });
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true], false);
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => 'local'], false);
    WP_Filesystem();
    $assert(!file_exists($record) && wp_mkdir_p($path), 'The fixture was already captured or its directory is unavailable.');
    foreach ($old as $name => $bytes) {
        $assert(file_put_contents($path . '/' . $name, $bytes) === strlen($bytes), 'Could not seed the original package.');
    }
    $zipPath = $root . '/legacy-volume-fixture.zip';
    $zip = new ZipArchive();
    $assert($zip->open($zipPath, ZipArchive::CREATE | ZipArchive::EXCL) === true, 'Could not create the fixture ZIP.');
    foreach ($new as $name => $bytes) {
        $assert($zip->addFromString($slug . '/' . $name, $bytes), 'Could not add the fixture file.');
    }
    $assert($zip->close(), 'Could not seal the fixture ZIP.');
    $item = $slug . '/main.php';
    set_site_transient('update_plugins', (object) ['last_checked' => time(), 'translations' => [], 'response' => [
        $item => (object) ['package' => $zipPath, 'new_version' => '2.0', 'plugin' => $item],
    ]]);
    $skin = new class extends Automatic_Upgrader_Skin {
        public $failure;

        public function error($errors)
        {
            $this->failure = $errors;
            parent::error($errors);
        }
    };
    $upgrader = new Plugin_Upgrader($skin);
    $result = $upgrader->upgrade($item, ['clear_update_cache' => false]);
    $result = $skin->failure ?? $skin->result ?? $result;
    $assert(is_array($result) && file_get_contents($path . '/main.php') === $new['main.php'],
        is_wp_error($result) ? $result->get_error_message() : 'The fixture update did not finish.');
    $id = UpdateCoordinator::status()['restore_id'];
    $journal = SetupScopeJournal::fromWordPress();
    $receipt = $journal->read($id)['components'][PackageUpdateBackup::COMPONENT];
    $assert(!empty($receipt['before']['blocks']) && !isset($receipt['before']['stream']),
        'The pre-fix build did not create a compressed grouped receipt.');
    $artifact = $journal->sealedArtifact($id);
    file_put_contents($record, wp_json_encode(['id' => $id, 'sha256' => hash_file('sha256', $artifact['path'])]));
    printf("Captured existing grouped restore point with %d compressed blocks.\n", count($receipt['before']['blocks']));
    return;
}

$fixture = json_decode(file_get_contents($record), true, 8, JSON_THROW_ON_ERROR);
$id = $fixture['id'];
$artifact = SetupScopeJournal::fromWordPress()->sealedArtifact($id);
$assert(hash_file('sha256', $artifact['path']) === $fixture['sha256'], 'The existing encrypted receipt changed before the restore.');
$job = new SetupScopeRestore();
if ($job->status()['status'] === 'uncertain') {
    $job->acknowledge();
}
$interrupted = ['before' => false, 'after' => false];
$interrupt = static function ($beforeState, array $state) use ($path, $assert, &$interrupted): void {
    $stage = $state['package_publication'] ?? [];
    if (empty($stage['volume_stamp'])) {
        return;
    }
    $phase = $stage['target'] === null ? 'after' : 'before';
    if ($interrupted[$phase]) {
        return;
    }
    $target = $path . '/' . basename($stage['path']);
    $temporary = dirname($target) . '/.ht-shieldx-restore-' . $stage['name'];
    $assert(is_file($temporary) && !is_readable($temporary), 'The staged package file must stay unreadable.');
    if ($phase === 'after') {
        $assert(!file_exists($target) && link($temporary, $target), 'Could not simulate publication before a worker interruption.');
    }
    $interrupted[$phase] = true;
    throw new RuntimeException('Simulated grouped publication interruption.');
};
if ($mode === 'restore') {
    add_action('update_option_' . SetupScopeRestore::OPTION, $interrupt, 10, 2);
}
$state = $job->start($id, 'local', 1);
for ($step = 0; $step < 30 && in_array($state['status'], ['running', 'paused'], true); ++$step) {
    if ($state['status'] === 'paused') {
        $assert($state['message'] === 'Simulated grouped publication interruption.', $state['message']);
        $state = $job->resume();
    } else {
        $state = $job->step();
    }
}
remove_action('update_option_' . SetupScopeRestore::OPTION, $interrupt, 10);
if ($mode === 'baseline') {
    $assert($state['status'] === 'uncertain' && $state['phase'] === 'files_applying' && !file_exists($path . '/added.txt')
        && file_get_contents($path . '/main.php') === $new['main.php'], 'The pre-fix build did not reproduce the partial grouped rollback.');
    echo "Pre-fix grouped rollback reproduced the cross-volume publication failure.\n";
    return;
}
$assert($mode === 'restore' && $state['status'] === 'completed', $state['message'] ?? 'The grouped rollback did not complete.');
$assert($interrupted['before'] && $interrupted['after'], 'Both destination-volume interruption checkpoints must be verified.');
foreach ($old as $name => $bytes) {
    $assert(hash_file('sha256', $path . '/' . $name) === hash('sha256', $bytes), 'Original package contents were not restored.');
}
$assert(!file_exists($path . '/added.txt') && glob($path . '/.ht-shieldx-restore-*') === []
    && hash_file('sha256', $artifact['path']) === $fixture['sha256'], 'Rollback left an extra file or rewrote the original receipt.');
echo "Restored the original package across volumes from the unchanged pre-fix grouped receipt.\n";
