<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once __DIR__ . '/native-update-fake-drive.php';

use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\CoreFileRepairBackup;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\QuarantineBackup;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ReviewedFileBackup;
use ShieldX\Maintenance\ScopedFileStream;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Maintenance\ShadowRestoreBackup;
use ShieldX\Scanner\ScanRepository;
use ShieldX\Scanner\CoreFileVerifier;
use ShieldX\Scanner\ScannerRemediation;
use ShieldX\Storage\FileStorage;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private' || defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')) {
    throw new RuntimeException('Disposable quarantine staging is required.');
}

$assert = static function (bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
};
$mode = getenv('SHIELDX_SCANNER_STORAGE_MODE') ?: 'local';
if (!in_array($mode, ['local', 'google'], true)) {
    throw new RuntimeException('The storage fixture mode is invalid.');
}
add_filter('pre_http_request', static function () {
    return new WP_Error('offline_fixture', 'Only simulated Google Drive is allowed.');
}, 10);
wp_set_current_user(1);
$repo = ScanRepository::fromWordPress();
$remediation = ScannerRemediation::fromWordPress();
$manager = RestorePointManager::fromWordPress();
$table = $wpdb->prefix . 'shieldx_threats';
$threat = 'sx-' . bin2hex(random_bytes(12));
$bulkSmallThreat = 'sx-' . bin2hex(random_bytes(12));
$relative = 'wp-content/uploads/' . $threat . '.txt';
$path = ABSPATH . $relative;
$bulkSmall = 'wp-content/uploads/' . $bulkSmallThreat . '-bulk.txt';
$editRelative = 'wp-content/plugins/' . $threat . '/reviewed.txt';
$editPath = ABSPATH . $editRelative;
$coreRelative = 'wp-includes/' . $threat . '-core.php';
$corePath = ABSPATH . $coreRelative;
$largeOfficialRelative = 'wp-includes/' . $threat . '-large-official.js';
$largeOfficialPath = ABSPATH . $largeOfficialRelative;
$coreSource = SHIELDX_STORAGE_DIR . '/core-source-' . $threat;
$shadowPaths = [
    'restore' => 'wp-content/uploads/' . $threat . '-shadow-restore.txt',
    'trust' => 'wp-content/uploads/' . $threat . '-shadow-trust.txt',
];
$shadowLargeSources = [
    'restore' => 'wp-content/uploads/' . $threat . '-large-shadow-restore.txt',
    'trust' => 'wp-content/uploads/' . $threat . '-large-shadow-trust.txt',
];
wp_mkdir_p(dirname($path));
$data = str_repeat('Disposable large file backup chunk. ', 74611) . random_bytes(57);
$sha = hash('sha256', $data);
$mtime = time() - 36000;
$nonce = 'shieldx_quarantine_scan_issue';
$undo = 'shieldx_restore_quarantined_issue';
$policies = [BackupStorageSettings::OPTION_NAME, RestorePointSettings::OPTION_NAME, GoogleDriveSettings::OPTION_NAME, SetupScopeRestore::OPTION, 'cron'];
$original = [];
foreach ($policies as $name) {
    $original[$name] = get_option($name, null);
}
$archiveDir = DatabaseBackupManager::fromWordPress()->backupDirectory();
$databaseArchives = glob($archiveDir . '/db-*.zip') ?: [];
$rewrite = ABSPATH . '.htaccess';
$rewriteHash = is_file($rewrite) ? hash_file('sha256', $rewrite) : null;
try {
    $assert($wpdb->insert($table, [
        'threat_id' => $threat, 'source' => 'scanner', 'rule_id' => 'fixture', 'type' => 'fixture',
        'severity' => 'low', 'status' => 'active', 'description' => 'Disposable large file',
        'affected_path' => $relative, 'first_detected' => current_time('mysql', true), 'last_detected' => current_time('mysql', true),
    ]) === 1, 'Could not add the fixture finding.');
    $write = static function () use ($path, $data, $mtime, $assert): void {
        $assert(file_put_contents($path, $data) === strlen($data) && chmod($path, 0640) && touch($path, $mtime), 'Could not seed the file.');
    };
    $write();
    RequestCache::clear();
    update_option(BackupStorageSettings::OPTION_NAME, ['mode' => $mode], false);
    update_option(RestorePointSettings::OPTION_NAME, ['enabled' => true, 'include_database' => true], false);
    delete_option(SetupScopeRestore::OPTION);
    if ($mode === 'google') {
        $google = GoogleDriveSettings::fromWordPress();
        $assert($google->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not initialize simulated credentials.');
        $google->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
        $google->clearAccessTokenCache();
        $drive = new ShieldXNativeUpdateFakeDrive();
        add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
        $drive->checksumFailureName = ScopedFileStream::FILE;
        $drive->checksumFailure = true;
        $invalid = $remediation->quarantine($threat, 1, $nonce, wp_create_nonce($nonce), $sha);
        $assert(!empty($invalid['backup_job_id']), (string) $invalid['message']);
        for ($i = 0, $invalidId = $invalid['backup_job_id']; $i < 360 && RemoteSettingsSave::status($invalidId, 1)['status'] === 'running'; $i++) {
            RemoteSettingsSave::run($invalidId);
        }
        $assert(RemoteSettingsSave::status($invalidId, 1)['status'] === 'failed' && hash_file('sha256', $path) === $sha
            && $repo->issueByThreatId($threat)['status'] === 'active', 'A failed provider checksum allowed quarantine.');
        $drive->checksumFailure = false;
    } else {
        $failed = $remediation->quarantine($threat, 1, $nonce, wp_create_nonce($nonce), str_repeat('a', 64));
        $assert(!empty($failed['backup_job_id']), (string) $failed['message']);
        for ($i = 0, $id = $failed['backup_job_id']; $i < 30 && RemoteSettingsSave::status($id, 1)['status'] === 'running'; $i++) {
            RemoteSettingsSave::run($id);
        }
        $assert(RemoteSettingsSave::status($id, 1)['status'] === 'failed' && hash_file('sha256', $path) === $sha
            && !is_file(ScopedFileStream::capturePath($id)), 'A stale review modified the file or retained its rejected capture.');

        $interrupted = $remediation->quarantine($threat, 1, $nonce, wp_create_nonce($nonce), $sha);
        $assert(!empty($interrupted['backup_job_id']), (string) $interrupted['message']);
        $id = $interrupted['backup_job_id'];
        for ($i = 0; $i < 30 && RemoteSettingsSave::status($id, 1)['phase'] !== 'apply'; $i++) {
            RemoteSettingsSave::run($id);
        }
        $assert(RemoteSettingsSave::status($id, 1)['phase'] === 'apply', 'The fixture could not pause immediately before quarantine.');
        file_put_contents($path, 'concurrent edit', FILE_APPEND);
        RemoteSettingsSave::run($id);
        $assert(RemoteSettingsSave::status($id, 1)['status'] === 'failed' && $repo->issueByThreatId($threat)['status'] === 'active'
            && filesize($path) === strlen($data) + strlen('concurrent edit'), 'Quarantine removed a concurrently edited file.');
        $write();
    }
    $queued = $remediation->quarantine($threat, 1, $nonce, wp_create_nonce($nonce), $sha);
    $assert(!empty($queued['backup_job_id']), (string) $queued['message']);
    $id = $queued['backup_job_id'];
    $first = RemoteSettingsSave::status($id, 1);
    $assert($first['phase'] === 'capture_stream', 'The large file was not queued for capture.');
    $longest = 0.0;
    $copyPath = $manager->restoreDirectory() . '/' . $id;
    for ($i = 0; $i < 360; $i++) {
        $status = RemoteSettingsSave::status($id, 1);
        if ($status['status'] !== 'running') {
            break;
        }
        $assert(is_file($path) && $repo->issueByThreatId($threat)['status'] === 'active', 'Quarantine changed the file or record before completing its backup.');
        $start = microtime(true);
        wp_set_current_user(0);
        RemoteSettingsSave::run($id);
        wp_set_current_user(1);
        $longest = max($longest, microtime(true) - $start);
        if ($i === 0) {
            $active = RemoteSettingsSave::status($id, 1);
            $capture = ScopedFileStream::capturePath($id);
            $assert($active['stream_cursor']['plain']['bytes'] === 262144 && !file_exists($copyPath), 'The first request did not stop after one chunk.');
            file_put_contents($capture, 'simulated uncommitted tail', FILE_APPEND);
        }
    }
    $assert(($status['status'] ?? '') === 'completed', 'The quarantine worker ended in ' . ($status['phase'] ?? '') . '. ' . ($status['last_error'] ?? ''));
    $assert(!is_file($path) && $repo->issueByThreatId($threat)['status'] === 'quarantined'
        && !is_file(ScopedFileStream::capturePath($id)), 'Quarantine or capture cleanup did not finish.');
    if ($mode === 'google') {
        $remote = BackupStorageManager::fromWordPress();
        $summary = $remote->scopedSetupRemoteSummary($id);
        $objects = $remote->verifiedNativeUpdateObjects($id);
        $assert(!is_dir($copyPath) && array_column($objects, 'name') === ['manifest.json', 'setup-scope.receipt', ScopedFileStream::FILE]
            && $summary['scope_quarantine']['path'] === $relative && $summary['scope_quarantine']['finding'] === $threat,
            'Drive-only storage retained its cache or uploaded the wrong scope.');
    } else {
        $archive = $copyPath . '/' . ScopedFileStream::FILE;
        $manifest = $manager->verifiedSetupRestorePoint($id, 'local');
        $component = SetupScopeJournal::fromWordPress()->read($id)['components'][QuarantineBackup::COMPONENT];
        $assert(!$manifest['include_database'] && $component['before']['archive']['sha256'] === hash_file('sha256', $archive)
            && !isset($component['before']['bytes']) && filesize($copyPath . '/setup-scope.receipt') < 20480, 'The scope receipt embedded unrelated or unbounded data.');
        $assert(strpos((string) file_get_contents($archive, false, null, 0, 1000), 'Disposable large file backup chunk') === false, 'The archive exposes file plaintext.');
    }

    $assert(file_put_contents($path, 'conflict') === 8, 'Could not create a restore conflict.');
    $restore = static function () use ($assert, $remediation, $threat, $undo): array {
        $job = new SetupScopeRestore();
        $queued = $remediation->restore($threat, 1, $undo, wp_create_nonce($undo));
        $assert(!empty($queued['restore_job_id']), (string) $queued['message']);
        $state = $job->status();
        for ($i = 0; $i < 260 && $state['status'] === 'running'; $i++) {
            $state = $job->step();
        }
        return $state;
    };
    $rejected = $restore();
    $assert($rejected['status'] === 'failed' && file_get_contents($path) === 'conflict'
        && $repo->issueByThreatId($threat)['status'] === 'quarantined', 'A conflicting restore overwrote the selected path.');
    unlink($path);
    $restored = $restore();
    clearstatcache(true, $path);
    $assert($restored['status'] === 'completed', (string) $restored['message']);
    $assert(hash_file('sha256', $path) === $sha && (fileperms($path) & 0777) === 0640 && filemtime($path) === $mtime
        && $repo->issueByThreatId($threat)['status'] === 'active' && QuarantineBackup::wasRestored($id)
        && !is_file(ScopedFileStream::restorePath($id)), 'Restore did not publish the exact file and finding.');
    $assert((glob($archiveDir . '/db-*.zip') ?: []) === $databaseArchives
        && (is_file($rewrite) ? hash_file('sha256', $rewrite) : null) === $rewriteHash, 'Quarantine backed up the database or changed the rewrite file.');
    printf("Streamed quarantine %s passed for %d bytes. Longest backup step %.3fs.\n", $mode, strlen($data), $longest);

    wp_mkdir_p(dirname($editPath));
    $editBefore = str_repeat('Original approved file content.' . "\n", 85000);
    $editAfter = str_repeat('Replacement file content.' . "\n", 112000);
    $editHash = hash('sha256', $editBefore);
    $assert(file_put_contents($editPath, $editBefore) === strlen($editBefore) && chmod($editPath, 0640), 'Could not seed a reviewed file.');
    $editNonce = 'shieldx_save_compared_plugin_file';
    $queued = $remediation->replaceCurrentTextFile($editRelative, $editHash, $editAfter, 1, $editNonce, wp_create_nonce($editNonce));
    $assert(!empty($queued['backup_job_id']), (string) $queued['message']);
    $editId = $queued['backup_job_id'];
    for ($i = 0; $i < 360 && RemoteSettingsSave::status($editId, 1)['status'] === 'running'; $i++) {
        $assert(hash_file('sha256', $editPath) === $editHash, 'A reviewed edit wrote its replacement before the backup finished.');
        RemoteSettingsSave::run($editId);
    }
    $change = RemoteSettingsSave::status($editId, 1);
    $assert($change['status'] === 'completed', (string) ($change['last_error'] ?? 'The reviewed edit failed.'));
    $assert(hash_file('sha256', $editPath) === hash('sha256', $editAfter) && chmod($editPath, 0644), 'The reviewed replacement was not installed.');
    $job = new SetupScopeRestore();
    $state = $job->start($editId, $mode, 1);
    for ($i = 0; $i < 260 && $state['status'] === 'running'; $i++) {
        $state = $job->step();
    }
    clearstatcache(true, $editPath);
    $assert($state['status'] === 'completed', (string) $state['message']);
    $component = SetupScopeJournal::fromWordPress()->read($editId)['components'][ReviewedFileBackup::COMPONENT];
    $assert(hash_file('sha256', $editPath) === $editHash && (fileperms($editPath) & 0777) === 0644 && !isset($component['intent']['bytes'])
        && !is_file(ScopedFileStream::restorePath($editId)), 'A reviewed edit restore lost unrelated permissions or backed up the replacement payload.');
    printf("Streamed reviewed edit %s passed for %d bytes.\n", $mode, strlen($editBefore));

    $coreBefore = "<?php\n/* " . str_repeat('Original core fixture. ', 125000) . " */\n";
    $coreAfter = "<?php\n// Verified official core fixture.\n";
    $largeOfficial = "/* " . str_repeat('Verified large official file contents. ', 103000) . " */\n";
    $coreHash = hash('sha256', $coreBefore);
    $assert(file_put_contents($corePath, $coreBefore) === strlen($coreBefore) && chmod($corePath, 0640) && touch($corePath, $mtime),
        'Could not seed the covered core file.');
    wp_mkdir_p($coreSource . '/wp-includes');
    $assert(file_put_contents($coreSource . '/' . $coreRelative, $coreAfter) === strlen($coreAfter)
        && file_put_contents($coreSource . '/' . $largeOfficialRelative, $largeOfficial) === strlen($largeOfficial)
        && copy(ABSPATH . 'wp-includes/version.php', $coreSource . '/wp-includes/version.php'), 'Could not seed the approved core source.');
    $assert($wpdb->update($table, ['affected_path' => $coreRelative], ['threat_id' => $threat]) === 1, 'Could not bind the fixture finding to the repaired core path.');
    $repo->recordFileBaseline(['path' => $coreRelative, 'hash' => $coreHash, 'size' => strlen($coreBefore),
        'modified_at' => gmdate('Y-m-d H:i:s', $mtime), 'is_core' => true]);
    $verifier = new CoreFileVerifier(FileStorage::fromWordPress(), ABSPATH, $threat, '', $coreSource);
    $coreNonce = 'shieldx_restore_core_file';
    $queued = $verifier->replaceFile($coreRelative, $coreNonce, wp_create_nonce($coreNonce), 1);
    $assert(!empty($queued['backup_job_id']), 'The large core file did not queue its backup.');
    $coreId = $queued['backup_job_id'];
    for ($i = 0; $i < 360 && RemoteSettingsSave::status($coreId, 1)['status'] === 'running'; $i++) {
        $assert(hash_file('sha256', $corePath) === $coreHash && $repo->issueByThreatId($threat)['status'] === 'active',
            'Core repair changed its file or finding before verifying its backup.');
        RemoteSettingsSave::run($coreId);
    }
    $change = RemoteSettingsSave::status($coreId, 1);
    $assert($change['status'] === 'completed' && file_get_contents($corePath) === $coreAfter && $repo->issueByThreatId($threat)['status'] === 'resolved',
        'The large core repair failed. ' . ($change['last_error'] ?? ''));
    $assert(chmod($corePath, 0644) && $wpdb->update($table, ['description' => 'Unrelated later edit'], ['threat_id' => $threat]) === 1,
        'Could not apply the unrelated late updates.');
    $state = $job->start($coreId, $mode, 1);
    for ($i = 0; $i < 260 && $state['status'] === 'running'; $i++) {
        $state = $job->step();
    }
    clearstatcache(true, $corePath);
    $assert($state['status'] === 'completed', (string) $state['message']);
    $receipt = SetupScopeJournal::fromWordPress()->read($coreId)['components'][CoreFileRepairBackup::COMPONENT];
    $assert(hash_file('sha256', $corePath) === $coreHash && (fileperms($corePath) & 0777) === 0644 && filemtime($corePath) === $mtime
        && $repo->issueByThreatId($threat)['status'] === 'active' && $repo->issueByThreatId($threat)['description'] === 'Unrelated later edit'
        && array_keys($receipt['before']['rows']['findings']) === [$threat] && !isset($receipt['intent']['bytes']),
        'Core repair undo did not restore only the file and its selected scanner records.');
    printf("Streamed core repair %s passed for %d bytes.\n", $mode, strlen($coreBefore));

    $assert(!file_exists($largeOfficialPath), 'The official repair target must start absent.');
    $queued = $verifier->replaceFile($largeOfficialRelative, $coreNonce, wp_create_nonce($coreNonce), 1);
    $assert(!empty($queued['backup_job_id']), 'The large official source did not queue its backup.');
    $largeId = $queued['backup_job_id'];
    $sawSourceCapture = false;
    for ($i = 0; $i < 400 && RemoteSettingsSave::status($largeId, 1)['status'] === 'running'; $i++) {
        $assert(!file_exists($largeOfficialPath), 'The missing core file was published before its backup completed.');
        $sawSourceCapture = $sawSourceCapture || RemoteSettingsSave::status($largeId, 1)['phase'] === 'stage_source';
        RemoteSettingsSave::run($largeId);
    }
    $status = RemoteSettingsSave::status($largeId, 1);
    $assert($status['status'] === 'completed' && $sawSourceCapture && hash_file('sha256', $largeOfficialPath) === hash('sha256', $largeOfficial),
        'The large official replacement was not staged and published. ' . $status['last_error']);
    $state = $job->start($largeId, $mode, 1);
    for ($i = 0; $i < 260 && $state['status'] === 'running'; $i++) {
        $state = $job->step();
    }
    $assert($state['status'] === 'completed' && !file_exists($largeOfficialPath), 'Undo failed to remove the previously absent file. ' . $state['message']);
    printf("Verified the %s large official replacement and undo of its originally absent file.\n", $mode);

    $shadow = FileShadowCopyManager::fromWordPress();
    $short = "Reviewed text for the shadow operation.\n";
    $shortHash = hash('sha256', $short);
    foreach ($shadowPaths as $operation => $relativePath) {
        $live = ABSPATH . $relativePath;
        $shadowOriginal = $operation === 'trust' ? $editBefore : $short;
        $current = $operation === 'trust' ? $short : $editBefore;
        $assert(file_put_contents($live, $shadowOriginal) === strlen($shadowOriginal)
            && !empty($shadow->ensureTrusted($relativePath, $live, hash('sha256', $shadowOriginal))['ok'])
            && file_put_contents($live, $current) === strlen($current)
            && !empty($shadow->markChanged($relativePath, $live, hash('sha256', $shadowOriginal), hash('sha256', $current))['ok']),
            'Could not seed the shadow and index for ' . $operation);
        $readShadow = static function () use ($shadow, $relativePath): array {
            return $shadow->withRestoreEntry($relativePath, static function (?array $entry, string $privatePath): array {
                return [$entry, $privatePath];
            });
        };
        [$beforeIndex, $privatePath] = $readShadow();
        $planned = $operation === 'trust' ? $remediation->trustCurrentFile($relativePath, 1, 'shieldx_trust_scanner_file',
            wp_create_nonce('shieldx_trust_scanner_file'), $shortHash) : ShadowRestoreBackup::apply($relativePath, 1);
        $assert(!empty($planned['backup_job_id']), (string) ($planned['message'] ?? 'The shadow action did not queue.'));
        $shadowId = $planned['backup_job_id'];
        $target = $operation === 'trust' ? $privatePath : $live;
        for ($i = 0; $i < 360 && RemoteSettingsSave::status($shadowId, 1)['status'] === 'running'; $i++) {
            $assert(hash_file('sha256', $target) === $editHash && ($readShadow()[0]['status'] ?? null) === ($beforeIndex['status'] ?? null),
                'The shadow action changed its file or index before verifying the backup.');
            RemoteSettingsSave::run($shadowId);
        }
        $status = RemoteSettingsSave::status($shadowId, 1);
        $assert($status['status'] === 'completed' && hash_file('sha256', $target) === $shortHash, 'The large shadow action failed. ' . ($status['last_error'] ?? ''));
        $shadow->withRestoreEntry($relativePath, static function (?array $item, string $private, callable $store): array {
            $store($item + ['fixture_later_field' => true]);
            return [];
        });
        $state = $job->start($shadowId, $mode, 1);
        for ($i = 0; $i < 260 && $state['status'] === 'running'; $i++) {
            $state = $job->step();
        }
        $assert($state['status'] === 'completed', (string) $state['message']);
        $restoredIndex = $readShadow()[0];
        $assert(hash_file('sha256', $target) === $editHash && $restoredIndex['fixture_later_field']
            && $restoredIndex['status'] === $beforeIndex['status'] && $restoredIndex['trusted_hash'] === $beforeIndex['trusted_hash'],
            'The shadow undo lost the old file, the intended index fields, or an unrelated later edit.');
        printf("Streamed shadow %s %s passed for %d bytes.\n", $operation, $mode, strlen($editBefore));
    }

    foreach ($shadowLargeSources as $operation => $relativePath) {
        $live = ABSPATH . $relativePath;
        $assert(file_put_contents($live, $editBefore) === strlen($editBefore), 'Could not seed the approved large input.');
        if ($operation === 'restore') {
            $assert(!empty($shadow->ensureTrusted($relativePath, $live, $editHash)['ok'])
                && file_put_contents($live, $short) === strlen($short)
                && !empty($shadow->markChanged($relativePath, $live, $editHash, $shortHash)['ok']),
                'Could not seed the trusted large shadow source.');
        }
        $privatePath = $shadow->withRestoreEntry($relativePath, static function (?array $entry, string $private): array {
            return [$private];
        })[0];
        $target = $operation === 'trust' ? $privatePath : $live;
        $initialHash = $operation === 'trust' ? null : $shortHash;
        $planned = $operation === 'trust' ? $remediation->trustCurrentFile($relativePath, 1, 'shieldx_trust_scanner_file',
            wp_create_nonce('shieldx_trust_scanner_file'), $editHash) : ShadowRestoreBackup::apply($relativePath, 1);
        $assert(!empty($planned['backup_job_id']), (string) ($planned['message'] ?? 'The large input action did not queue.'));
        $shadowId = $planned['backup_job_id'];
        for ($i = 0; $i < 400 && RemoteSettingsSave::status($shadowId, 1)['status'] === 'running'; $i++) {
            $assert((is_file($target) ? hash_file('sha256', $target) : null) === $initialHash, 'A large input was published before backup verification.');
            RemoteSettingsSave::run($shadowId);
        }
        $status = RemoteSettingsSave::status($shadowId, 1);
        $assert($status['status'] === 'completed' && hash_file('sha256', $target) === $editHash,
            'The approved large shadow input failed. ' . ($status['last_error'] ?? ''));
        $state = $job->start($shadowId, $mode, 1);
        for ($i = 0; $i < 260 && $state['status'] === 'running'; $i++) {
            $state = $job->step();
        }
        $assert($state['status'] === 'completed' && (is_file($target) ? hash_file('sha256', $target) : null) === $initialHash,
            'Undo of the large shadow input failed. ' . $state['message']);
        printf("Verified the %s large input for shadow %s and its scoped undo.\n", $mode, $operation);
    }

    $trustNonce = 'shieldx_confirm_shadow_session';
    $batch = $remediation->trustCurrentFiles([$shadowPaths['trust']], 1, $trustNonce, wp_create_nonce($trustNonce));
    $assert(!empty($batch['backup_job_id']), (string) ($batch['message'] ?? 'The trust batch did not queue.'));
    $batchId = $batch['backup_job_id'];
    for ($i = 0; $i < 360 && RemoteSettingsSave::status($batchId, 1)['status'] === 'running'; $i++) {
        RemoteSettingsSave::run($batchId);
    }
    $batchStatus = RemoteSettingsSave::status($batchId, 1);
    $assert($batchStatus['status'] === 'completed' && $batchStatus['done_count'] === 1 && $batchStatus['failed_count'] === 0,
        'The trust batch did not wait for the streamed child backup. ' . $batchStatus['last_error']);

    $assert($wpdb->update($table, ['affected_path' => $relative], ['threat_id' => $threat]) === 1
        && file_put_contents(ABSPATH . $bulkSmall, $short) === strlen($short)
        && $wpdb->insert($table, [
            'threat_id' => $bulkSmallThreat, 'source' => 'scanner', 'rule_id' => 'fixture', 'type' => 'fixture', 'severity' => 'low',
            'status' => 'active', 'description' => 'Disposable small file', 'affected_path' => $bulkSmall,
            'first_detected' => current_time('mysql', true), 'last_detected' => current_time('mysql', true),
        ]) === 1, 'Could not seed both quarantine batch items.');
    $batchId = RemoteSettingsSave::queueQuarantineBatch([$repo->issueByThreatId($threat), $repo->issueByThreatId($bulkSmallThreat)], 1);
    $assert(is_file($path) && is_file(ABSPATH . $bulkSmall), 'Starting the batch made an immediate file change.');
    for ($i = 0; $i < 420 && RemoteSettingsSave::status($batchId, 1)['status'] === 'running'; $i++) {
        RemoteSettingsSave::run($batchId);
    }
    $batchStatus = RemoteSettingsSave::status($batchId, 1);
    $assert($batchStatus['status'] === 'completed' && $batchStatus['done_count'] === 2 && $batchStatus['failed_count'] === 0
        && !is_file($path) && !is_file(ABSPATH . $bulkSmall), 'The quarantine batch did not wait for both backups. ' . $batchStatus['last_error']);
    $assert((glob($archiveDir . '/db-*.zip') ?: []) === $databaseArchives
        && (is_file($rewrite) ? hash_file('sha256', $rewrite) : null) === $rewriteHash, 'A scanner workflow exported the database or changed root rules.');
    printf("Scoped trust and mixed-size quarantine batches passed with %s storage.\n", $mode);
} finally {
    if (is_file($path)) {
        unlink($path);
    }
    if (is_file($editPath)) {
        unlink($editPath);
        rmdir(dirname($editPath));
    }
    foreach ([$corePath, $largeOfficialPath, $coreSource . '/' . $coreRelative, $coreSource . '/' . $largeOfficialRelative, $coreSource . '/wp-includes/version.php'] as $file) {
        if (is_file($file)) {
            unlink($file);
        }
    }
    if (is_dir($coreSource . '/wp-includes')) {
        rmdir($coreSource . '/wp-includes');
        rmdir($coreSource);
    }
    $wpdb->delete($wpdb->prefix . 'shieldx_files', ['file_path' => $coreRelative]);
    $wpdb->delete($wpdb->prefix . 'shieldx_files', ['file_path' => $largeOfficialRelative]);
    foreach (array_merge($shadowPaths, array_values($shadowLargeSources)) as $relativePath) {
        if (is_file(ABSPATH . $relativePath)) {
            FileShadowCopyManager::fromWordPress()->withRestoreEntry($relativePath, static function (?array $item, string $shadow, callable $store): array {
                if (is_file($shadow)) {
                    unlink($shadow);
                }
                if ($item !== null) {
                    $store(null);
                }
                return [];
            });
            unlink(ABSPATH . $relativePath);
        }
        $wpdb->delete($wpdb->prefix . 'shieldx_files', ['file_path' => $relativePath]);
    }
    $wpdb->delete($table, ['threat_id' => $threat]);
    $wpdb->delete($table, ['threat_id' => $bulkSmallThreat]);
    if (is_file(ABSPATH . $bulkSmall)) {
        unlink(ABSPATH . $bulkSmall);
    }
    foreach ($original as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value, false);
        }
    }
}
