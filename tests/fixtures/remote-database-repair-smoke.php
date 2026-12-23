<?php

declare(strict_types=1);

define('WP_ADMIN', true);
define('WP_DISABLE_FATAL_ERROR_HANDLER', true);
$fixture = '/var/www/html/.shieldx-package-backup-fixture-20261202';
$_SERVER['DOCUMENT_ROOT'] = $fixture . '/public';
require $fixture . '/public/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once __DIR__ . '/native-update-fake-drive.php';

use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\SetupScopeRestore;
use ShieldX\Scanner\DatabaseRemediation;
use ShieldX\Scanner\DatabaseScanner;
use ShieldX\Scanner\ScanRepository;
use ShieldX\Scanner\TargetedDatabaseRepair;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== $fixture . '/shield-x-private') {
    throw new RuntimeException('Disposable database repair staging is required.');
}
add_filter('pre_http_request', static function () {
    return new WP_Error('fixture_offline', 'Only simulated Drive is available.');
});
wp_set_current_user(1);
$assert = static function (bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
};
$storage = getenv('SHIELDX_DB_REPAIR_STORAGE') ?: 'google';
$settings = [BackupStorageSettings::OPTION_NAME, RestorePointSettings::OPTION_NAME, GoogleDriveSettings::OPTION_NAME, SetupScopeRestore::OPTION, 'cron'];
$saved = [];
foreach ($settings as $name) {
    $saved[$name] = get_option($name, null);
}
$manager = RestorePointManager::fromWordPress();
$restoreFiles = static function () use ($manager): array {
    return glob($manager->restoreDirectory() . '/restore-*/manifest.json') ?: [];
};
$dir = DatabaseBackupManager::fromWordPress()->backupDirectory();
$dbArchives = glob($dir . '/db-*.zip') ?: [];
$siteFiles = [];
foreach (['wp-config.php', '.htaccess', 'wp-content/uploads/.htaccess'] as $file) {
    $siteFiles[$file] = is_file(ABSPATH . $file) ? hash_file('sha256', ABSPATH . $file) : null;
}
$suffix = bin2hex(random_bytes(6));
$autoloadName = 'cache_shieldx_db_autoload_' . $suffix;
$widgetName = 'widget_fixture_db_' . $suffix;
$scanner = DatabaseScanner::fromWordPress();
$repository = ScanRepository::fromWordPress();
$remediation = DatabaseRemediation::fromWordPress();
$findings = [];
$user = 0;

try {
    update_option($settings[0], ['mode' => $storage], false);
    update_option($settings[1], ['enabled' => true, 'include_database' => true], false);
    delete_option(SetupScopeRestore::OPTION);
    $google = GoogleDriveSettings::fromWordPress();
    $assert($google->saveOAuthCredentials('synthetic-client', 'synthetic-secret'), 'Could not seed simulated Drive credentials.');
    $google->saveConnected('synthetic-refresh', 'fixture@example.test', 'fixture-root');
    $google->clearAccessTokenCache();
    $drive = new ShieldXNativeUpdateFakeDrive();
    add_filter('pre_http_request', [$drive, 'respond'], 99, 3);
    $localAction = 'shieldx_remediate_db_issue';
    $submit = static function (string $id, string $action) use ($remediation, $localAction): array {
        return $remediation->remediate($id, $action, 1, $localAction, wp_create_nonce($localAction));
    };
    $run = static function (string $id, bool $stopAtApply = false): array {
        wp_set_current_user(0);
        try {
            for ($step = 0; $step < 100; $step++) {
                $state = RemoteSettingsSave::status($id, 1);
                if (($state['status'] ?? '') !== 'running' || ($stopAtApply && $state['phase'] === 'apply')) {
                    return $state;
                }
                RemoteSettingsSave::run($id);
            }
        } finally {
            wp_set_current_user(1);
        }
        throw new RuntimeException('The database backup worker did not reach its expected step.');
    };
    $queued = static function (string $threat, string $action) use ($submit, $assert): string {
        $response = $submit($threat, $action);
        $id = $response['backup_job_id'] ?? '';
        $assert(!empty($response['ok']) && $id !== '' && ($response['review_threat_id'] ?? '') === $threat,
            'Could not queue database repair. ' . ($response['message'] ?? ''));
        return $id;
    };
    $submitFromAdmin = static function (string $threat, string $action) use ($localAction, $assert): string {
        $previousPost = $_POST;
        $previousRequest = $_REQUEST;
        $_POST = $_REQUEST = ['_wpnonce' => wp_create_nonce($localAction), 'threat_id' => $threat, 'db_action' => $action];
        $query = [];
        $redirected = new RuntimeException('Fixture caught the admin redirect.');
        $filter = static function (string $location) use (&$query, $redirected): string {
            parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
            throw $redirected;
        };
        add_filter('wp_redirect', $filter);
        try {
            do_action('admin_post_' . $localAction);
        } catch (RuntimeException $error) {
            if ($error !== $redirected) {
                throw $error;
            }
        } finally {
            remove_filter('wp_redirect', $filter);
            $_POST = $previousPost;
            $_REQUEST = $previousRequest;
        }
        $assert(!empty($query['shieldx_rate_save']) && ($query['shieldx_db_review'] ?? '') === $threat
            && empty($query['shieldx_db_remediated']), 'The WordPress admin repair action did not report its pending backup.');
        return $query['shieldx_rate_save'];
    };
    $restore = static function (string $id, string $source = 'google'): array {
        $job = new SetupScopeRestore();
        $state = $job->start($id, $source, 1);
        for ($step = 0; $step < 100 && $state['status'] === 'running'; $step++) {
            $state = $job->step();
        }
        return $state;
    };
    $record = static function (array $finding) use ($repository, &$findings): string {
        $repository->upsertIssue($finding);
        $findings[] = $finding['threat_id'];
        return $finding['threat_id'];
    };
    $scope = static function (string $id, string $path, array $fields, array $changedFindings) use ($storage, $manager, $assert): void {
        $local = $manager->completedSetupManifest($id);
        $detail = $manager->details($id);
        $remote = BackupStorageManager::fromWordPress();
        $assert(is_array($detail) && $detail['scope_status'] === 'sealed' && $detail['scope_file_targets'] === []
            && $detail['scope_database_repair']['path'] === $path && $detail['scope_database_repair']['fields'] === $fields
            && $detail['scope_database_repair']['findings'] === $changedFindings
            && count($remote->verifiedNativeUpdateObjects($id)) === 2 && ($local !== []) === ($storage === 'both'),
            'Backup did not report exactly the affected database records and storage.');
    };

    $autoloadPath = 'db:options:' . $autoloadName;
    add_option($autoloadName, 'Original unchanged option value', '', 'yes');
    $aFinding = $record(['threat_id' => 'sx-' . bin2hex(random_bytes(10)), 'affected_path' => $autoloadPath, 'rule_id' => 'SX-DB-OPTION-001',
        'type' => 'database_autoload_option', 'description' => 'Disposable autoload finding', 'severity' => 'medium']);
    $autoload = static function () use ($wpdb, $autoloadName): string {
        return $wpdb->get_var($wpdb->prepare("SELECT autoload FROM {$wpdb->options} WHERE option_name = %s", $autoloadName));
    };
    $beforeAutoload = $autoload();
    $drive->checksumFailure = true;
    $failed = $queued($aFinding, 'disable_autoload');
    $assert($run($failed)['status'] === 'failed' && $autoload() === $beforeAutoload
        && $repository->issueByThreatId($aFinding)['status'] === 'active', 'A failed upload still let the autoload repair run.');
    $drive->checksumFailure = false;
    $id = $submitFromAdmin($aFinding, 'disable_autoload');
    $assert($run($id, true)['phase'] === 'apply' && $autoload() === $beforeAutoload
        && $repository->issueByThreatId($aFinding)['status'] === 'active', 'Autoload or its finding changed before the required upload completed.');
    update_option($autoloadName, 'Unrelated intervening value');
    $status = $run($id);
    $assert($status['status'] === 'completed' && $autoload() === 'no' && get_option($autoloadName) === 'Unrelated intervening value'
        && $repository->issueByThreatId($aFinding)['status'] === 'resolved', 'The verified autoload repair changed unexpected fields. ' . ($status['last_error'] ?? ''));
    $scope($id, $autoloadPath, ['autoload', 'finding.status', 'finding.resolved_at'], [$aFinding]);
    $assert($restore($id)['status'] === 'completed' && $autoload() === $beforeAutoload && get_option($autoloadName) === 'Unrelated intervening value'
        && $repository->issueByThreatId($aFinding)['status'] === 'active', 'The autoload undo lost unrelated changes.');
    $assert(($manager->completedSetupManifest($id) !== []) === ($storage === 'both'), 'Restore retained a temporary Drive-only database backup.');

    $text = '<iframe height="0"></iframe>' . str_repeat('Disposable backup fixture text. ', 14000);
    $widgetPath = 'db:options:' . $widgetName;
    $widget = ['html' => $text, 'title' => 'An unrelated label', 'layout' => 'grid'];
    add_option($widgetName, $widget, '', 'no');
    $wFinding = $record($scanner->inspectRepairContent('options', ['option_name' => $widgetName, 'option_value' => serialize($widget), 'autoload' => 'no'])[0]);
    $conflict = $queued($wFinding, 'sanitize_option');
    $assert($run($conflict, true)['phase'] === 'apply', 'Could not verify the backup for the conflict case.');
    update_option($widgetName, array_replace($widget, ['html' => 'Concurrent change']));
    $assert($run($conflict)['status'] === 'failed' && get_option($widgetName)['html'] === 'Concurrent change'
        && $repository->issueByThreatId($wFinding)['status'] === 'active', 'The queued repair ignored a conflicting field edit.');
    update_option($widgetName, $widget);
    $drive->interruptAfterFinalChunk = true;
    $id = $queued($wFinding, 'sanitize_option');
    $assert($run($id, true)['phase'] === 'apply' && get_option($widgetName) === $widget
        && $drive->interrupted
        && $manager->nativeUpdateRemoteManifest($id, RestorePointManager::DATABASE_REPAIR)['scope_receipt']['size'] > 262144,
        'Large database repair did not reach its verified backup boundary.');
    $journal = SetupScopeJournal::fromWordPress()->read($id);
    $receipt = $journal['components'][DatabaseRemediation::REMOTE_COMPONENT]['before'];
    $assert(!isset($receipt['plan']['before']) && array_column($receipt['plan']['option_fields'], 'path') === [['html']]
        && strpos(serialize($receipt), $widget['title']) === false, 'The backup included unrelated option fields.');
    update_option($widgetName, array_replace($widget, ['title' => 'Edited while uploading']));
    $status = $run($id);
    $after = get_option($widgetName);
    $assert($status['status'] === 'completed' && $after['title'] === 'Edited while uploading'
        && strpos($after['html'], '<iframe') === false && $repository->issueByThreatId($wFinding)['status'] === 'resolved',
        'The verified repair did not preserve the unrelated option field. ' . ($status['last_error'] ?? ''));
    $scope($id, $widgetPath, ['option_value.html', 'finding.status', 'finding.resolved_at'], [$wFinding]);
    update_option($widgetName, array_replace($after, ['html' => 'Conflict after repair']));
    $assert($restore($id)['status'] === 'failed' && get_option($widgetName)['html'] === 'Conflict after repair'
        && $repository->issueByThreatId($wFinding)['status'] === 'resolved', 'Restore did not reject a later affected field change.');
    update_option($widgetName, array_replace($after, ['layout' => 'list']));
    $restored = $restore($id, $storage === 'both' ? 'local' : 'google');
    $assert($restored['status'] === 'completed' && get_option($widgetName) === ['html' => $text, 'title' => 'Edited while uploading', 'layout' => 'list']
        && $repository->issueByThreatId($wFinding)['status'] === 'active', 'The scoped option undo lost unrelated edits. ' . ($restored['message'] ?? ''));
    update_option($settings[0], ['mode' => 'local'], false);
    $local = $submit($wFinding, 'sanitize_option');
    $localId = $local['backup_id'] ?? '';
    $assert(!empty($local['ok']) && $localId !== '' && empty($local['backup_job_id']) && strpos(get_option($widgetName)['html'], '<iframe') === false,
        'The existing local content repair stopped working.');
    $restoreAction = 'shieldx_restore_db_backup';
    $undone = $remediation->restoreBackup($localId, 1, $restoreAction, wp_create_nonce($restoreAction));
    $assert(!empty($undone['ok']) && get_option($widgetName) === ['html' => $text, 'title' => 'Edited while uploading', 'layout' => 'list'],
        'The shared restore logic changed the existing local backup workflow.');
    update_option($settings[0], ['mode' => $storage], false);
    foreach ($drive->objects as $object) {
        $assert(strpos($object['bytes'], substr($text, 0, 60)) === false
            && strpos($object['bytes'], base64_encode(substr($text, 0, 60))) === false, 'Drive received plaintext database fields.');
    }

    $hook = 'shieldx_fixture_cron_' . $suffix;
    $time = time() + 86400;
    $event = ['schedule' => false, 'args' => ['selected event']];
    $signature = md5(serialize($event['args']));
    $peer = ['schedule' => false, 'args' => ['unrelated event']];
    $peerSignature = md5(serialize($peer['args']));
    $cron = get_option('cron', ['version' => 2]);
    $cron[$time][$hook] = [$signature => $event, $peerSignature => $peer];
    update_option('cron', $cron);
    $cronPath = 'db:cron:' . $hook . ':' . $signature;
    $cFinding = $record(['threat_id' => 'sx-' . bin2hex(random_bytes(10)), 'affected_path' => $cronPath, 'rule_id' => 'SX-DB-CRON-001',
        'type' => 'database_cron_hook', 'description' => 'Disposable cron finding', 'severity' => 'medium']);
    $id = $queued($cFinding, 'delete_cron_hook');
    $assert($run($id, true)['phase'] === 'apply' && get_option('cron')[$time][$hook][$signature] === $event,
        'The selected cron event was removed before Drive verification.');
    $cron = get_option('cron');
    $cron[$time][$hook][$peerSignature]['interval'] = 600;
    update_option('cron', $cron);
    $status = $run($id);
    $assert($status['status'] === 'completed' && !isset(get_option('cron')[$time][$hook][$signature])
        && get_option('cron')[$time][$hook][$peerSignature]['interval'] === 600, 'The cron repair changed an unrelated event. ' . ($status['last_error'] ?? ''));
    $scope($id, $cronPath, ['cron.events', 'finding.status', 'finding.resolved_at'], [$cFinding]);
    $assert($restore($id)['status'] === 'completed' && get_option('cron')[$time][$hook][$signature] === $event
        && get_option('cron')[$time][$hook][$peerSignature]['interval'] === 600, 'The cron undo lost an unrelated event change.');

    $user = wp_insert_user(['user_login' => 'shieldx_db_fixture_' . $suffix, 'user_pass' => wp_generate_password(32), 'role' => 'subscriber']);
    $assert(is_int($user) && $user > 1, 'Could not create a disposable user.');
    $flag = TargetedDatabaseRepair::ADMIN_FLAG_KEY;
    $neighbor = '_shieldx_fixture_neighbor';
    update_user_meta($user, $neighbor, 'Original untouched metadata');
    $flagPath = 'db:users:' . $user;
    $fFinding = $record(['threat_id' => 'sx-' . bin2hex(random_bytes(10)), 'affected_path' => $flagPath, 'rule_id' => 'SX-DB-ADMIN-001',
        'type' => 'database_unknown_admin', 'description' => 'Disposable flag finding', 'severity' => 'medium']);
    $id = $queued($fFinding, 'flag_admin');
    $assert($run($id, true)['phase'] === 'apply' && !metadata_exists('user', $user, $flag),
        'The review flag appeared before backup verification.');
    $status = $run($id);
    $assert($status['status'] === 'completed' && get_user_meta($user, $flag, true)['threat_id'] === $fFinding
        && $repository->issueByThreatId($fFinding)['status'] === 'active', 'The flag repair changed the original scanner finding.');
    $scope($id, $flagPath, [$flag], []);
    update_user_meta($user, $neighbor, 'Later unrelated metadata');
    $assert($restore($id)['status'] === 'completed' && !metadata_exists('user', $user, $flag)
        && get_user_meta($user, $neighbor, true) === 'Later unrelated metadata', 'Undo did not remove only the newly created flag.');

    $count = $restoreFiles();
    update_option($settings[1], ['enabled' => false, 'include_database' => true], false);
    $unprotected = $submit($aFinding, 'disable_autoload');
    $assert(!empty($unprotected['ok']) && empty($unprotected['backup_job_id']) && $restoreFiles() === $count
        && strpos($unprotected['remediation_notice'], 'disabled') !== false, 'Database remediation did not honor automatic backup opt-out.');
    $assert((glob($dir . '/db-*.zip') ?: []) === $dbArchives, 'Database remediation exported the full database.');
    foreach ($siteFiles as $file => $hash) {
        $assert((is_file(ABSPATH . $file) ? hash_file('sha256', ABSPATH . $file) : null) === $hash, 'A database repair touched site files.');
    }
    echo 'Verified scoped database repairs for option fields, autoload, cron events, and review flags with ' . $storage . ".\n";
} finally {
    if (isset($google)) {
        $google->clearAccessTokenCache();
    }
    foreach ($findings as $id) {
        $wpdb->delete($wpdb->prefix . 'shieldx_threats', ['threat_id' => $id]);
    }
    foreach ([$widgetName, $autoloadName] as $name) {
        delete_option($name);
    }
    if (is_int($user) && $user > 1) {
        wp_delete_user($user);
    }
    foreach ($saved as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value);
        }
    }
}
