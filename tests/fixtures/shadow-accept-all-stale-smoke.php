<?php

declare(strict_types=1);

use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScannerTrustBackup;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Scanner\ScannerRemediation;

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';

if (PHP_SAPI !== 'cli' || wp_get_environment_type() !== 'local'
    || get_option('siteurl') !== getenv('SHIELDX_SHADOW_SMOKE_URL') || !getenv('SHIELDX_SHADOW_SMOKE_URL')) {
    throw new RuntimeException('A disposable WordPress site is required.');
}

$_SERVER['DOCUMENT_ROOT'] = rtrim(ABSPATH, '/');
wp_set_current_user(1);
$assert = static function (bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
$shadow = FileShadowCopyManager::fromWordPress();
$review = ScannerRemediation::fromWordPress();
$review->useShadowCopyManager($shadow);
$session = bin2hex(random_bytes(16));
$directory = 'wp-content/uploads/shadow-approval-' . $session . '/';
$files = [
    'changed before capture' => $directory . 'a.txt',
    'deleted before capture' => $directory . 'b.txt',
    'changed before apply' => $directory . 'c.txt',
    'unchanged since scan' => $directory . 'd.txt',
];
$previous = hash('sha256', 'trusted');
$reviewed = hash('sha256', 'reviewed');
$options = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME];
$original = array_map('get_option', $options);

try {
    $assert(wp_mkdir_p(ABSPATH . $directory), 'Could not create the fixture directory.');
    update_option($options[0], ['enabled' => true], false);
    update_option($options[1], ['mode' => 'local'], false);
    RequestCache::clear();
    foreach ($files as $path) {
        file_put_contents(ABSPATH . $path, 'trusted');
        $assert($shadow->ensureTrusted($path, ABSPATH . $path, $previous)['ok'], 'Could not seed the trusted shadow.');
        file_put_contents(ABSPATH . $path, 'reviewed');
        $assert($shadow->markChanged($path, ABSPATH . $path, $previous, $reviewed, ['scan_id' => $session])['ok'],
            'Could not seed the scan result.');
    }
    $items = $shadow->allChangedForScan($session);
    $assert(count($items) === 4, 'The scan should have four pending entries.');
    file_put_contents(ABSPATH . $files['changed before capture'], 'edited after scan');

    $action = 'shieldx_confirm_shadow_session';
    $result = $review->trustCurrentFiles(array_column($items, 'path'), 1, $action, wp_create_nonce($action),
        true, array_column($items, 'current_hash', 'path'), $session);
    $id = $result['backup_job_id'] ?? '';
    $assert($id !== '', 'Could not queue Accept all: ' . ($result['message'] ?? ''));
    unlink(ABSPATH . $files['deleted before capture']);
    RemoteSettingsSave::run($id);
    $status = RemoteSettingsSave::status($id, 1);
    $assert($status['status'] === 'running', 'The batch stopped during capture: ' . $status['last_error']);

    file_put_contents(ABSPATH . $files['changed before apply'], 'edited after backup');
    for ($step = 0; $step < 16 && $status['status'] === 'running'; ++$step) {
        RemoteSettingsSave::run($id);
        $status = RemoteSettingsSave::status($id, 1);
    }
    $assert($status['status'] === 'completed', 'The batch stopped during approval: ' . $status['last_error']);
    $assert($status['done_count'] === 1 && $status['failed_count'] === 3, 'Incorrect completed or skipped count.');
    $assert($status['review_results'][$files['changed before capture']] === 'outdated'
        && $status['review_results'][$files['deleted before capture']] === 'missing'
        && $status['review_results'][$files['changed before apply']] === 'changed_during_backup',
        'Capture and application results must identify the affected paths and causes.');
    $assert(RemoteSettingsSave::status($id, 0) === [], 'Another user could read the review.');
    try {
        RemoteSettingsSave::queueReviewRefresh(str_repeat('0', 32), 1, $id);
        throw new LogicException('A review from another session must not be used for a rescan.');
    } catch (RuntimeException $expected) {
        $assert(strpos($expected->getMessage(), 'completed shadow review') !== false, 'Unexpected session check failure.');
    }

    $completed = $files['unchanged since scan'];
    $expectedPending = array_values(array_diff($files, [$completed]));
    $pending = array_column(FileShadowCopyManager::fromWordPress()->allChangedForScan($session), 'path');
    sort($pending);
    sort($expectedPending);
    $assert($pending === $expectedPending, 'Only the files that changed again should remain pending.');
    foreach ($files as $path) {
        $actual = $shadow->withRestoreEntry($path, static function (?array $entry, string $copy): array {
            return ['hash' => hash_file('sha256', $copy)];
        });
        $assert($actual['hash'] === ($path === $completed ? $reviewed : $previous), 'The wrong trust content was written.');
    }
    $point = (string) $status['session_point'];
    $journal = SetupScopeJournal::fromWordPress()->read($point);
    $receipt = $journal['components'][ScannerTrustBackup::COMPONENT]['intent']['items'];
    $assert(count(array_filter($receipt, static function ($item): bool { return $item === true; })) === 1
        && in_array(null, $receipt, true), 'The restore point must only record the successful approval.');

    $restore = new SetupScopeRestore();
    $state = $restore->start($point, 'local', 1);
    for ($step = 0; $step < 16 && $state['status'] === 'running'; ++$step) {
        $state = $restore->step();
    }
    $assert($state['status'] === 'completed', 'Could not undo the bulk approval: ' . $state['message']);
    $assert(count(FileShadowCopyManager::fromWordPress()->allChangedForScan($session)) === 4,
        'The restore should return the accepted file to review.');
    $assert(count(RemoteSettingsSave::skippedShadowSessionItems($point)) === 1,
        'The saved job must identify items to skip when restoring a projected backup.');

    update_option($options[0], ['enabled' => false], false);
    RequestCache::clear();
    $shadow = FileShadowCopyManager::fromWordPress();
    $review->useShadowCopyManager($shadow);
    $changed = $files['changed before capture'];
    $withoutBackup = $review->trustCurrentFiles([$changed, $completed], 1, $action, wp_create_nonce($action),
        true, [$changed => $reviewed, $completed => $reviewed], $session);
    $assert($withoutBackup['confirmed_paths'] === [$completed] && $withoutBackup['failed_paths'] === [$changed]
        && $shadow->pendingItem($changed)['trusted_hash'] === $previous,
        'A stale file must stay pending even when approval backups are disabled.');
    $assert($withoutBackup['review_results'][$changed] === 'outdated', 'Unprotected review lost the cause.');
    $report = RemoteSettingsSave::saveReviewReport($session, 1, $withoutBackup);
    $rescan = RemoteSettingsSave::queueReviewRefresh($session, 1, $report);
    RemoteSettingsSave::run($rescan);
    $refresh = RemoteSettingsSave::status($rescan, 1);
    $assert($refresh['status'] === 'completed' && $refresh['review_results'] === [$changed => 'pending'],
        'A targeted refresh must ignore unrelated pending files.');
    $pending = array_column(FileShadowCopyManager::fromWordPress()->allChangedForScan($session), null, 'path');
    $assert($pending[$changed]['current_hash'] === hash('sha256', 'edited after scan')
        && $pending[$changed]['trusted_hash'] === $previous
        && $pending[$files['changed before apply']]['current_hash'] === $reviewed, 'Refresh changed trusted or unrelated data.');
    echo "Accept all skipped stale files with and without backups and restored only the approved change.\n";
} finally {
    foreach ($files as $path) {
        $shadow->withRestoreEntry($path, static function (?array $item, string $copy, callable $store): array {
            if (is_file($copy)) {
                unlink($copy);
            }
            $store(null);
            return [];
        });
        if (is_file(ABSPATH . $path)) {
            unlink(ABSPATH . $path);
        }
    }
    rmdir(ABSPATH . $directory);
    foreach ($options as $index => $option) {
        if ($original[$index] === false) {
            delete_option($option);
        } else {
            update_option($option, $original[$index]);
        }
    }
    RequestCache::clear();
}
