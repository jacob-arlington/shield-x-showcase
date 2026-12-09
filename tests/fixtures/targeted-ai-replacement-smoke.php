<?php

declare(strict_types=1);

define('WP_ADMIN', true);
$fixture = '/var/www/html/.shieldx-ai-replacement-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';

use ShieldX\Core\RequestCache;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ReviewedFileBackup;
use ShieldX\Maintenance\ScopedLocalFile;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Scanner\ScanRepository;
use ShieldXAI\AiPlugin;
use ShieldXAI\AiReviewRepository;
use ShieldXAI\AiSettings;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private' || defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')) {
    throw new RuntimeException('Disposable AI replacement fixture required.');
}
define('SHIELDX_AI_DIR', WP_PLUGIN_DIR . '/xerotact-shield-x-security/addons/shieldx-ai/');
define('SHIELDX_AI_VERSION', 'fixture');
spl_autoload_register(static function (string $class): void {
    if (strpos($class, 'ShieldXAI\\') === 0) {
        $file = SHIELDX_AI_DIR . 'includes/' . substr($class, strlen('ShieldXAI\\')) . '.php';
        if (is_file($file)) {
            require_once $file;
        }
    }
});
$ai = AiPlugin::instance();
$ai->boot();
wp_set_current_user(1);
$assert = static function (bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
$token = bin2hex(random_bytes(10));
$relative = 'wp-content/uploads/shieldx-ai-fixtures/review-' . $token . '.txt';
$selected = ABSPATH . $relative;
$other = ABSPATH . 'wp-content/uploads/shieldx-ai-fixtures/other-' . $token . '.txt';
$original = "Original file for the fixture.\n";
$candidate = "Approved replacement for the fixture.\n";
$threat = 'sx-' . $token;
$action = 'shieldx_ai_replace_scanned_file';
$expected = hash('sha256', $original);
$candidateHash = hash('sha256', $candidate);
$database = DatabaseBackupManager::fromWordPress();
$archives = glob($database->backupDirectory() . '/db-*.zip') ?: [];
$manager = RestorePointManager::fromWordPress();
$found = ScanRepository::fromWordPress();
$points = static function () use ($manager): array {
    return glob($manager->restoreDirectory() . '/restore-*/manifest.json') ?: [];
};
$undo = static function (string $id, string $source = 'local'): array {
    $workflow = new SetupScopeRestore();
    $progress = $workflow->start($id, $source, 1);
    for ($step = 0; $step < 80 && ($progress['status'] ?? '') === 'running'; $step++) {
        $progress = $workflow->step();
    }
    return $progress;
};
$submit = static function (array $override = []) use ($action, $threat, $expected, $candidateHash): array {
    $_POST = array_replace(['_wpnonce' => wp_create_nonce($action), 'threat_id' => $threat, 'expected_file_hash' => $expected,
        'candidate_hash' => $candidateHash, 'confirm_cleanup_replacement' => 'yes'], $override);
    $query = [];
    $redirected = new RuntimeException('Fixture caught the AI result redirect.');
    $hook = static function (string $location) use (&$query, $redirected): string {
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        throw $redirected;
    };
    add_filter('wp_redirect', $hook);
    try {
        do_action('admin_post_' . $action);
    } catch (RuntimeException $error) {
        if ($error !== $redirected) {
            throw $error;
        }
    } finally {
        remove_filter('wp_redirect', $hook);
    }
    return $query;
};
$optionNames = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME, SetupScopeRestore::OPTION, GoogleDriveSettings::OPTION_NAME, 'cron'];
$saved = [];
foreach ($optionNames as $name) {
    $saved[$name] = get_option($name, null);
}
$scheduled = wp_next_scheduled(SetupScopeRestore::HOOK);
try {
    update_option($optionNames[0], ['enabled' => true, 'include_database' => true], false);
    update_option($optionNames[1], ['mode' => 'local'], false);
    RequestCache::clear();
    $assert(file_put_contents($selected, $original) === strlen($original) && chmod($selected, 0640)
        && file_put_contents($other, $original) === strlen($original), 'Could not seed the fixture files.');
    $found->upsertIssue(['threat_id' => $threat, 'affected_path' => $relative, 'rule_id' => 'fixture-review',
        'description' => 'Disposable fixture finding', 'severity' => 'medium', 'type' => 'scanner']);
    $initialFinding = $found->issueByThreatId($threat);
    $assert(is_array($initialFinding) && $initialFinding['status'] === 'active'
        && AiReviewRepository::fromWordPress()->save(['threat_id' => $threat, 'relative_path' => $relative,
            'file_hash' => $expected, 'created_at' => gmdate('c'), 'task' => 'scanner_file_triage', 'model' => 'fixture',
            'result' => ['recommended_remediation' => 'replace_file', 'cleaned_file_content' => $candidate]]),
        'Could not seed the active finding and saved advisory.');
    $before = $points();
    $denied = new RuntimeException('Fixture caught the WordPress security denial.');
    $denyHandler = static function () use ($denied): callable {
        return static function () use ($denied): void {
            throw $denied;
        };
    };
    add_filter('wp_die_handler', $denyHandler);
    try {
        $submit(['_wpnonce' => 'invalid-fixture-nonce']);
        throw new RuntimeException('The invalid nonce reached the file replacement.');
    } catch (RuntimeException $error) {
        if ($error !== $denied) {
            throw $error;
        }
    } finally {
        remove_filter('wp_die_handler', $denyHandler);
    }
    $unconfirmed = $submit(['confirm_cleanup_replacement' => 'no']);
    $tampered = $submit(['candidate_hash' => str_repeat('0', 64)]);
    $assert(($unconfirmed['shieldx_ai'] ?? '') === 'cleanup_confirmation_required' && ($tampered['shieldx_ai'] ?? '') === 'cleanup_stale'
        && $points() === $before && file_get_contents($selected) === $original,
        'An unconfirmed or mismatched replacement changed the file.');
    file_put_contents($selected, 'Later edit');
    $stale = $submit();
    $assert(($stale['shieldx_ai'] ?? '') === 'cleanup_stale' && $points() === $before && file_get_contents($selected) === 'Later edit',
        'The replacement overwrote a later edit.');
    file_put_contents($selected, $original);
    $editing = ScopedLocalFile::lock(ScopedLocalFile::stagingDirectory(), $relative);
    try {
        $conflict = $submit();
        $assert(($conflict['shieldx_ai'] ?? '') === 'cleanup_write_failed' && $points() === $before && file_get_contents($selected) === $original,
            'The replacement raced an active reviewed file writer.');
    } finally {
        fclose($editing);
    }
    update_option($optionNames[1], ['mode' => 'google'], false);
    RequestCache::clear();
    $blocked = $submit();
    $assert(($blocked['shieldx_ai'] ?? '') === 'cleanup_write_failed' && $points() === $before && file_get_contents($selected) === $original,
        'The replacement proceeded despite failed required remote protection.');
    update_option($optionNames[1], ['mode' => 'local'], false);
    RequestCache::clear();
    $restoreDirectory = $manager->restoreDirectory();
    if (!is_dir($restoreDirectory)) {
        mkdir($restoreDirectory, 0700);
    }
    $assert(chmod($restoreDirectory, 0500), 'Could not simulate a local backup write failure.');
    try {
        $blocked = $submit();
        $assert(($blocked['shieldx_ai'] ?? '') === 'cleanup_write_failed' && $points() === $before && file_get_contents($selected) === $original,
            'The replacement proceeded without a durable local backup.');
    } finally {
        chmod($restoreDirectory, 0700);
    }
    $applied = $submit();
    $id = (string) ($applied['shieldx_ai_restore_id'] ?? '');
    $assert(($applied['shieldx_ai'] ?? '') === 'cleanup_applied' && $id !== '' && file_get_contents($selected) === $candidate
        && (fileperms($selected) & 0777) === 0640 && file_get_contents($other) === $original && count(array_diff($points(), $before)) === 1,
        'The admin action did not apply the exact replacement and targeted restore point.');
    $scope = $manager->verifiedSetupRestorePoint($id, 'local');
    $journal = SetupScopeJournal::fromWordPress()->read($id)['components'];
    $receipt = $journal[ReviewedFileBackup::COMPONENT];
    $assert($scope['scope_reviewed_file'] === $relative && $scope['include_database'] === false
        && array_keys($journal) === [ReviewedFileBackup::COMPONENT] && $receipt['before']['bytes'] === base64_encode($original)
        && $receipt['intent']['sha256'] === $candidateHash && $found->issueByThreatId($threat) === $initialFinding,
        'The backup scope or scanner state exceeded the approved file replacement.');
    $sealed = file_get_contents($manager->restoreDirectory() . '/' . $id . '/setup-scope.receipt');
    $assert(strpos($sealed, $original) === false && strpos($sealed, base64_encode($original)) === false,
        'The backup exposed the original file data in its journal.');
    $_GET['shieldx_ai_restore_id'] = $id;
    $notice = new ReflectionMethod(AiPlugin::class, 'renderNotice');
    $notice->setAccessible(true);
    ob_start();
    try {
        $notice->invoke($ai, 'cleanup_applied', AiSettings::fromWordPress());
        $html = ob_get_contents();
    } finally {
        ob_end_clean();
    }
    $assert(strpos($html, 'View file restore point') !== false && strpos($html, $id) !== false, 'The success notice lacks the protected undo link.');

    file_put_contents($selected, 'Later edit');
    $conflict = $undo($id);
    $assert($conflict['status'] === 'failed' && file_get_contents($selected) === 'Later edit', 'Undo overwrote a later edit.');
    file_put_contents($selected, $candidate);
    chmod($selected, 0644);
    $restored = $undo($id);
    $assert($restored['status'] === 'completed' && file_get_contents($selected) === $original && (fileperms($selected) & 0777) === 0644
        && file_get_contents($other) === $original, 'Undo did not restore only the approved file content.');

    $before = $points();
    update_option($optionNames[0], ['enabled' => false, 'include_database' => true], false);
    RequestCache::clear();
    $optedOut = $submit();
    $assert(($optedOut['shieldx_ai'] ?? '') === 'cleanup_applied_without_backup' && empty($optedOut['shieldx_ai_restore_id'])
        && $points() === $before && file_get_contents($selected) === $candidate
        && (glob($database->backupDirectory() . '/db-*.zip') ?: []) === $archives,
        'Backup opt-out did not report or honor the selected policy.');
    if (getenv('SHIELDX_AI_VERIFY_REMOTE') === '1') {
        require_once __DIR__ . '/native-update-fake-drive.php';
        add_filter('pre_http_request', static function () {
            return new WP_Error('offline_fixture', 'Only simulated Drive is allowed.');
        });
        $drive = new ShieldXNativeUpdateFakeDrive();
        add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
        $google = GoogleDriveSettings::fromWordPress();
        $assert($google->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not seed simulated Drive credentials.');
        $google->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
        $google->clearAccessTokenCache();
        update_option($optionNames[0], ['enabled' => true, 'include_database' => true], false);
        update_option($optionNames[1], ['mode' => 'google'], false);
        file_put_contents($selected, $original);
        RequestCache::clear();
        $queued = $submit();
        $remoteId = $queued['shieldx_rate_save'] ?? '';
        $assert($remoteId !== '' && ($queued['shieldx_ai_review'] ?? '') === $threat && file_get_contents($selected) === $original,
            'The AI action did not retain the review or wait for its required backup.');
        ob_start();
        try {
            \ShieldX\Admin\AdminPage::renderRemoteChangeJob(AiPlugin::PAGE, $remoteId, ['shieldx_ai_review' => $threat]);
            $progressHtml = ob_get_contents();
        } finally {
            ob_end_clean();
        }
        $assert(strpos($progressHtml, $remoteId) !== false && strpos($progressHtml, 'The write is pending.') !== false,
            'The approved AI action did not show its pending backup.');
        wp_set_current_user(0);
        try {
            for ($step = 0; $step < 80; $step++) {
                $state = RemoteSettingsSave::status($remoteId, 1);
                if ($state['status'] !== 'running') {
                    break;
                }
                $assert(file_get_contents($selected) === $original, 'The AI file changed while its backup was pending.');
                RemoteSettingsSave::run($remoteId);
            }
        } finally {
            wp_set_current_user(1);
        }
        $assert($state['status'] === 'completed' && file_get_contents($selected) === $candidate
            && $manager->completedSetupManifest($remoteId) === [] && $found->issueByThreatId($threat) === $initialFinding,
            'The approved Drive-only AI change was not applied precisely. ' . ($state['last_error'] ?? ''));
        $assert($undo($remoteId, 'google')['status'] === 'completed' && file_get_contents($selected) === $original
            && file_get_contents($other) === $original && (glob($database->backupDirectory() . '/db-*.zip') ?: []) === $archives,
            'Drive-only AI restore did not restore just the approved file.');
        echo "PASS AI approval waits for a verified Drive backup and supports selective Drive-only restoration.\n";
    }
    echo "PASS approved AI replacement, encrypted file-only undo, conflicts, required backup failure and opt-out.\n";
} finally {
    if (isset($google)) {
        $google->clearAccessTokenCache();
    }
    foreach ([$selected, $other] as $file) {
        if (is_file($file)) {
            unlink($file);
        }
    }
    $wpdb->delete($wpdb->prefix . 'shieldx_threats', ['threat_id' => $threat]);
    foreach ($saved as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value);
        }
    }
    if ($scheduled === false) {
        wp_clear_scheduled_hook(SetupScopeRestore::HOOK);
    }
}
