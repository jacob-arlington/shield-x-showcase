<?php

declare(strict_types=1);

use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScheduledRestorePointRunner;
use ShieldX\Maintenance\ScheduledRestorePointSettings;

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require __DIR__ . '/native-update-fake-drive.php';

if (PHP_SAPI !== 'cli' || get_option('siteurl') !== 'http://127.0.0.1:18098'
    || DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME) {
    throw new RuntimeException('A disposable WordPress backup site is required.');
}
wp_set_current_user(1);
$assert = static function (bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
};
$options = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, GoogleDriveSettings::OPTION_NAME];
$saved = array_map('get_option', $options);
$progressOption = 'shieldx_scheduled_restore_point_progress';
$assert(get_option($progressOption, false) === false && RestorePointManager::fromWordPress()->scheduledCheckpoint() === [],
    'Another scheduled fixture restore point is active.');
$relative = 'wp-content/uploads/shieldx-scheduled-upload-fixture.txt';
$drive = new ShieldXNativeUpdateFakeDrive();
add_filter('pre_http_request', static function () { return new WP_Error('fixture_offline', 'Only simulated Drive is available.'); });
add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
try {
    update_option($options[0], ['enabled' => true, 'include_database' => false], false);
    update_option($options[1], ['mode' => 'both'], false);
    $google = GoogleDriveSettings::fromWordPress();
    $assert($google->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not configure the simulated provider.');
    $google->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
    $google->clearAccessTokenCache();
    RequestCache::clear();

    $assert(wp_mkdir_p(dirname(ABSPATH . $relative)) && file_put_contents(ABSPATH . $relative, "scheduled bytes\n") !== false,
        'Could not create the scheduled backup fixture.');
    $manager = RestorePointManager::fromWordPress();
    $started = $manager->startProgressiveCreate('scheduled_restore_point', [$relative], 1, false);
    $id = (string) ($started['restore_id'] ?? '');
    $assert($id !== '' && $started['status'] === 'running', 'Could not start the scheduled fixture.');
    update_option($progressOption, ['restore_id' => $id, 'forced' => true], false);
    $runner = new ScheduledRestorePointRunner($manager, new ScheduledRestorePointSettings(['enabled' => false]));
    for ($tick = 0; $tick < 20 && empty(get_option($progressOption)['upload']); ++$tick) {
        $status = $runner->run(false, true);
        $assert($status['status'] === 'running', 'A scheduled site backup ended before Drive transfer.');
    }
    $assert(!empty(get_option($progressOption)['upload']) && $drive->objects === [],
        'The local capture must finish before a separate upload invocation.');
    $assert(is_int(wp_next_scheduled(ScheduledRestorePointRunner::HOOK, [ScheduledRestorePointRunner::PROGRESS_CONTINUATION_ARG])),
        'The upload invocation was not scheduled.');
    $assert(!empty($manager->scheduledCheckpoint()['upload']), 'The scheduled upload has no local checkpoint.');
    ScheduledRestorePointRunner::clearScheduled();
    $assert(empty($manager->deleteById($id)['ok']), 'A timer handoff exposed a queued upload to deletion.');
    $status = $runner->run(false, true);
    $assert($status['status'] === 'completed', 'The verified scheduled upload failed: ' . ($status['error'] ?? ''));
    $assert($manager->scheduledCheckpoint() === [], 'The verified upload retained its local checkpoint.');
    $names = array_column($drive->objects, 'name');
    $usesZip = method_exists(ZipArchive::class, 'open');
    $assert($usesZip ? $names === [$id . '.zip'] : in_array('manifest.json', $names, true) && !in_array($id . '.zip', $names, true),
        'The small site backup must upload in a format supported by this host.');
    $assert(get_option($progressOption, false) === false, 'The completed upload did not clear the scheduled cursor.');
    echo $usesZip ? "Scheduled site backup published one verified ZIP after the local capture.\n"
        : "Scheduled site backup used verified multipart upload when PHP ZipArchive was unavailable.\n";
} finally {
    ScheduledRestorePointRunner::clearScheduled(true);
    if (is_file(ABSPATH . $relative)) {
        unlink(ABSPATH . $relative);
    }
    foreach ($options as $i => $option) {
        if ($saved[$i] === false) {
            delete_option($option);
        } else {
            update_option($option, $saved[$i], false);
        }
    }
}
