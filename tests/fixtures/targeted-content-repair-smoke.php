<?php

declare(strict_types=1);

define('WP_ADMIN', true);
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';

use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Scanner\DatabaseRemediation;
use ShieldX\Scanner\DatabaseScanner;
use ShieldX\Scanner\ScanRepository;
use ShieldX\Storage\FileStorage;
use ShieldX\Support\CryptoBox;

if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== 'http://127.0.0.1:18098' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== '/var/www/shield-x-db-repair-fixture') {
    throw new RuntimeException('The disposable database repair fixture is required.');
}

global $wpdb;
wp_set_current_user(1);
if (!current_user_can('manage_options')) {
    throw new RuntimeException('The fixture administrator is unavailable.');
}
$repairNonce = wp_create_nonce('shieldx_remediate_db_issue');
$restoreNonce = wp_create_nonce('shieldx_restore_db_backup');
$actions = ['posts' => 'sanitize_post', 'postmeta' => 'sanitize_postmeta', 'comments' => 'sanitize_comment'];
$columns = ['posts' => 'post_content', 'postmeta' => 'meta_value', 'comments' => 'comment_content'];
$keys = ['posts' => 'ID', 'postmeta' => 'meta_id', 'comments' => 'comment_ID'];
$script = '<iframe height="0"></iframe>';
$testValue = 'Disposable test content. ' . $script;
$service = DatabaseRemediation::fromWordPress();
$scanner = DatabaseScanner::fromWordPress();
$repository = ScanRepository::fromWordPress();
$manager = RestorePointManager::fromWordPress();
$assert = static function (bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
};
$settings = ['shieldx_restore_point_settings', 'shieldx_backup_storage_settings'];
$original = [];
foreach ($settings as $name) {
    $original[$name] = get_option($name, null);
}
$originalCron = get_option('cron', null);
$cronOriginalRow = $wpdb->get_row($wpdb->prepare("SELECT option_value, autoload FROM {$wpdb->options} WHERE option_name = %s", 'cron'), ARRAY_A);
$optionName = 'widget_shieldx_fixture_' . bin2hex(random_bytes(6));
$post = 0;
$comment = 0;
$user = 0;
$findingIds = [];
$backupIds = [];
try {
    update_option($settings[0], ['enabled' => true, 'include_database' => true], false);
    update_option($settings[1], ['mode' => 'local'], false);
    $baseline = $manager->recent(20);
    $post = wp_insert_post(['post_title' => 'Original fixture title', 'post_status' => 'draft', 'post_content' => $testValue]);
    $meta = add_post_meta($post, '_shieldx_targeted_repair_test', $testValue);
    $comment = wp_insert_comment(['comment_post_ID' => $post, 'comment_approved' => 0, 'comment_author' => 'Fixture', 'comment_content' => $testValue]);
    $assert($post > 0 && $meta > 0 && $comment > 0, 'Could not seed the disposable rows.');
    $targets = ['posts' => $post, 'postmeta' => $meta, 'comments' => $comment];
    $fetch = static function (string $kind) use ($wpdb, $targets, $keys): array {
        return $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->$kind} WHERE {$keys[$kind]} = %d", $targets[$kind]), ARRAY_A);
    };
    foreach ($targets as $kind => $rowId) {
        $before = $fetch($kind);
        $assert($before[$columns[$kind]] === $testValue, 'The fixture value did not reach the database.');
        $findings = $scanner->inspectRepairContent($kind, $before);
        $assert(count($findings) === 1, 'Expected a single fixture finding.');
        $id = $findings[0]['threat_id'];
        $findingIds[] = $id;
        $repository->upsertIssue($findings[0]);

        update_option($settings[1], ['mode' => 'google'], false);
        $failed = $service->remediate($id, $actions[$kind], 1, 'shieldx_remediate_db_issue', $repairNonce);
        $assert(!$failed['ok'] && $fetch($kind) === $before && $repository->issueByThreatId($id)['status'] === 'active', 'Unavailable remote backup allowed a write.');
        update_option($settings[1], ['mode' => 'local'], false);

        if ($kind === 'posts') {
            $transactionProbe = '_shieldx_test_uncommitted_' . bin2hex(random_bytes(8));
            $assert($wpdb->query('START TRANSACTION') !== false, 'Could not open the independent fixture transaction.');
            try {
                $assert($wpdb->insert($wpdb->options, ['option_name' => $transactionProbe, 'option_value' => 'uncommitted', 'autoload' => 'no']) === 1,
                    'Could not seed the independent transaction.');
                $saved = $service->remediate($id, $actions[$kind], 1, 'shieldx_remediate_db_issue', $repairNonce);
            } finally {
                $wpdb->query('ROLLBACK');
            }
            $assert($wpdb->get_var($wpdb->prepare("SELECT option_id FROM {$wpdb->options} WHERE option_name = %s", $transactionProbe)) === null,
                'The repair committed an unrelated transaction.');
        } else {
            $saved = $service->remediate($id, $actions[$kind], 1, 'shieldx_remediate_db_issue', $repairNonce);
        }
        $assert(!empty($saved['ok']) && !empty($saved['backup_id']), 'Repair failed for ' . $kind . '.');
        $backupIds[] = $saved['backup_id'];
        $after = $fetch($kind);
        $assert(strpos($after[$columns[$kind]], $script) === false && $repository->issueByThreatId($id)['status'] === 'resolved', 'The target row and finding did not change together.');
        $assert(array_diff_assoc($after, $before) === [$columns[$kind] => $after[$columns[$kind]]], 'The repair wrote unrelated fields.');
        $listed = array_column($service->recentBackups(20), null, 'backup_id')[$saved['backup_id']];
        $assert($listed['scope_fields'] === [$columns[$kind], 'finding.status', 'finding.resolved_at'] && $listed['scope_status'] === 'ready', 'Backup scope is inaccurate.');
        $encrypted = file_get_contents(FileStorage::fromWordPress()->baseDir() . '/db-backups/' . $saved['backup_id'] . '.json');
        $assert(strpos($encrypted, $testValue) === false, 'A database preimage was published as plaintext.');
        if ($kind === 'posts') {
            $lock = fopen(FileStorage::fromWordPress()->baseDir() . '/db-backups/' . $saved['backup_id'] . '.lock', 'c+b');
            $assert(is_resource($lock) && flock($lock, LOCK_EX | LOCK_NB), 'Could not hold the fixture backup lock.');
            try {
                $blocked = $service->restoreBackup($saved['backup_id'], 1, 'shieldx_restore_db_backup', $restoreNonce);
                $assert(!$blocked['ok'] && $fetch($kind) === $after, 'A competing restore bypassed the backup lock.');
            } finally {
                fclose($lock);
            }
        }

        $wpdb->update($wpdb->$kind, [$columns[$kind] => 'Later conflict'], [$keys[$kind] => $rowId]);
        $conflict = $service->restoreBackup($saved['backup_id'], 1, 'shieldx_restore_db_backup', $restoreNonce);
        $assert(!$conflict['ok'] && $fetch($kind)[$columns[$kind]] === 'Later conflict' && $repository->issueByThreatId($id)['status'] === 'resolved', 'A conflicting restore changed content or its finding.');
        $wpdb->update($wpdb->$kind, [$columns[$kind] => $after[$columns[$kind]]], [$keys[$kind] => $rowId]);
        if ($kind === 'posts') {
            $wpdb->update($wpdb->posts, ['post_title' => 'Later title', 'post_excerpt' => 'Later excerpt'], ['ID' => $rowId]);
        }
        if ($kind === 'comments') {
            $wpdb->update($wpdb->comments, ['comment_author_url' => 'https://example.test/later'], ['comment_ID' => $rowId]);
        }
        $withLater = $fetch($kind);
        $restored = $service->restoreBackup($saved['backup_id'], 1, 'shieldx_restore_db_backup', $restoreNonce);
        $assert($restored['ok'] && $fetch($kind) === array_replace($withLater, [$columns[$kind] => $testValue])
            && $repository->issueByThreatId($id)['status'] === 'active', 'Restore did not preserve the later edits and reopen its finding.');
    }

    $id = $findingIds[0];
    update_option($settings[0], ['enabled' => false], false);
    $unprotected = $service->remediate($id, 'sanitize_post', 1, 'shieldx_remediate_db_issue', $repairNonce);
    $assert($unprotected['ok'] && $unprotected['backup_id'] === '' && strpos($unprotected['remediation_notice'], 'disabled') !== false, 'The repair did not honor opt-out.');
    $after = $fetch('posts');
    update_option($settings[0], ['enabled' => true], false);
    update_option($settings[1], ['mode' => 'google'], false);
    $repository->markIssueStatus($id, 'active');
    $beforeNoop = $service->recentBackups(20);
    $noop = $service->remediate($id, 'sanitize_post', 1, 'shieldx_remediate_db_issue', $repairNonce);
    $assert($noop['ok'] && empty($noop['backup_id']) && $fetch('posts') === $after && $service->recentBackups(20) === $beforeNoop,
        'An unchanged repair required a backup or changed a record.');

    update_option($settings[1], ['mode' => 'local'], false);
    $sessions = WP_Session_Tokens::get_instance(1);
    $expires = time() + 300;
    $token = $sessions->create($expires);
    try {
        $_COOKIE[LOGGED_IN_COOKIE] = wp_generate_auth_cookie(1, $expires, 'logged_in', $token);
        $headers = ['Host' => '127.0.0.1:18098', 'Cookie' => AUTH_COOKIE . '=' . wp_generate_auth_cookie(1, $expires, 'auth', $token)
            . '; ' . LOGGED_IN_COOKIE . '=' . $_COOKIE[LOGGED_IN_COOKIE]];
        $result = wp_remote_post('http://127.0.0.1/wp-admin/admin-post.php', ['headers' => $headers, 'redirection' => 0, 'timeout' => 10,
            'body' => ['action' => 'shieldx_remediate_db_issue', '_wpnonce' => wp_create_nonce('shieldx_remediate_db_issue'),
                'threat_id' => $findingIds[2], 'db_action' => 'unknown_action']]);
        $assert(wp_remote_retrieve_response_code($result) === 302 && $manager->recent(20) === $baseline
            && count($service->recentBackups(20)) === count($backupIds), 'An invalid repair started a backup.');
        $result = wp_remote_post('http://127.0.0.1/wp-admin/admin-post.php', ['headers' => $headers, 'redirection' => 0, 'timeout' => 10,
            'body' => ['action' => 'shieldx_remediate_db_issue', '_wpnonce' => wp_create_nonce('shieldx_remediate_db_issue'),
                'threat_id' => $findingIds[2], 'db_action' => 'sanitize_comment']]);
        $location = wp_remote_retrieve_header($result, 'location');
        $assert(wp_remote_retrieve_response_code($result) === 302 && strpos($location, 'shieldx_db_remediated=1') !== false,
            'The WordPress admin repair request failed.');
        $created = array_values(array_diff(array_column($service->recentBackups(20), 'backup_id'), $backupIds));
        $backupIds = array_merge($backupIds, $created);
        $assert(count($created) === 1 && $manager->recent(20) === $baseline, 'The admin repair did not limit its backup to the selected row.');
        $result = wp_remote_post('http://127.0.0.1/wp-admin/admin-post.php', ['headers' => $headers, 'redirection' => 0, 'timeout' => 10,
            'body' => ['action' => 'shieldx_restore_db_backup', '_wpnonce' => wp_create_nonce('shieldx_restore_db_backup'), 'backup_id' => $created[0]]]);
        $location = wp_remote_retrieve_header($result, 'location');
        $assert(wp_remote_retrieve_response_code($result) === 302 && strpos($location, 'shieldx_db_restored=1') !== false
            && $fetch('comments')['comment_content'] === $testValue, 'The WordPress admin restore request failed.');
    } finally {
        unset($_COOKIE[LOGGED_IN_COOKIE]);
        $sessions->destroy($token);
    }

    $optionRow = static function (string $name) use ($wpdb): array {
        return $wpdb->get_row($wpdb->prepare("SELECT option_name, option_value, autoload FROM {$wpdb->options} WHERE option_name = %s", $name), ARRAY_A);
    };
    $decrypted = static function (string $id) use ($service): array {
        $metadata = json_decode(file_get_contents(FileStorage::fromWordPress()->baseDir() . '/db-backups/' . $id . '.json'), true);
        $key = new ReflectionMethod(DatabaseRemediation::class, 'repairBackupSignatureKey');
        $context = new ReflectionMethod(DatabaseRemediation::class, 'contentBackupContext');
        if (PHP_VERSION_ID < 80100) {
            $key->setAccessible(true);
            $context->setAccessible(true);
        }
        return unserialize(CryptoBox::reveal($metadata['scope'], $key->invoke($service), $context->invoke($service, $id)), ['allowed_classes' => false]);
    };
    $originalOption = ['widget' => ['html' => $testValue, 'label' => 'unrelated original label'], 'layout' => 'grid'];
    $assert(add_option($optionName, $originalOption, '', 'yes'), 'Could not create a disposable option.');
    $initialOptionRow = $optionRow($optionName);
    $findings = $scanner->inspectRepairContent('options', $initialOptionRow);
    $assert(count($findings) === 1, 'Expected a single disposable option finding.');
    $id = $findings[0]['threat_id'];
    $findingIds[] = $id;
    $repository->upsertIssue($findings[0]);
    $beforeWait = $service->recentBackups(20);
    $assert($wpdb->query('START TRANSACTION') !== false, 'Could not start the fixture row lock transaction.');
    try {
        $assert(is_array($wpdb->get_row($wpdb->prepare("SELECT option_id FROM {$wpdb->options} WHERE option_name = %s FOR UPDATE", $optionName), ARRAY_A)),
            'Could not hold the fixture option row.');
        $started = microtime(true);
        $failed = $service->remediate($id, 'sanitize_option', 1, 'shieldx_remediate_db_issue', $repairNonce);
        $assert(!$failed['ok'] && microtime(true) - $started < 10.0, 'A concurrent option edit did not produce a bounded repair failure.');
    } finally {
        $wpdb->query('ROLLBACK');
    }
    $assert($service->recentBackups(20) === $beforeWait && get_option($optionName) === $originalOption, 'A lock timeout started a backup or changed the option.');
    $saved = $service->remediate($id, 'sanitize_option', 1, 'shieldx_remediate_db_issue', $repairNonce);
    $assert($saved['ok'] && !empty($saved['backup_id']), 'Targeted option repair failed.');
    $backupIds[] = $saved['backup_id'];
    $scope = $decrypted($saved['backup_id']);
    $assert(!isset($scope['before']) && !isset($scope['after']) && array_column($scope['option_fields'], 'path') === [['widget', 'html']],
        'The option backup did not retain only the changed field.');
    $cleaned = get_option($optionName);
    $later = $cleaned;
    $later['widget']['label'] = 'later peer edit';
    $later['layout'] = 'later layout';
    $later['widget']['html'] = 'conflicting new content';
    update_option($optionName, $later);
    $failed = $service->restoreBackup($saved['backup_id'], 1, 'shieldx_restore_db_backup', $restoreNonce);
    $assert(!$failed['ok'] && get_option($optionName) === $later, 'Option restore overwrote a later edit to the same field.');
    $later['widget']['html'] = $cleaned['widget']['html'];
    update_option($optionName, $later);
    $restored = $service->restoreBackup($saved['backup_id'], 1, 'shieldx_restore_db_backup', $restoreNonce);
    $later['widget']['html'] = $testValue;
    $assert(!empty($restored['ok']), 'The option restore failed.');
    $assert(get_option($optionName) === $later, 'Option restore did not preserve unrelated fields.');
    $assert($optionRow($optionName)['autoload'] === $initialOptionRow['autoload'], 'Option restore changed autoload.');

    $cron = is_array($originalCron) ? $originalCron : ['version' => 2];
    $time = time() + 86400;
    $hook = 'shieldx_fixture_payload_' . bin2hex(random_bytes(6));
    $event = ['schedule' => false, 'args' => ['selected event']];
    $signature = md5(serialize($event['args']));
    $peer = ['schedule' => false, 'args' => ['unrelated event']];
    $peerSignature = md5(serialize($peer['args']));
    $cron[$time][$hook] = [$signature => $event, $peerSignature => $peer];
    $laterTime = $time + 60;
    $alternateKey = strtoupper($signature);
    $cron[$laterTime][$hook] = [$alternateKey => $event];
    update_option('cron', $cron);
    $eventPath = 'db:cron:' . $hook . ':' . $signature;
    $findings = array_column($scanner->inspectRepairContent('options', $optionRow('cron')), null, 'affected_path');
    $assert(isset($findings[$eventPath]), 'Expected the selected disposable cron-event finding.');
    $id = $findings[$eventPath]['threat_id'];
    $findingIds[] = $id;
    $repository->upsertIssue($findings[$eventPath]);
    $saved = $service->remediate($id, 'delete_cron_hook', 1, 'shieldx_remediate_db_issue', $repairNonce);
    $assert($saved['ok'] && !empty($saved['backup_id']), 'Targeted cron repair failed.');
    $backupIds[] = $saved['backup_id'];
    $scope = $decrypted($saved['backup_id']);
    $assert(!isset($scope['before']) && !isset($scope['after']) && $scope['cron_events'] === [
        ['time' => $time, 'key' => $signature, 'before' => $event, 'after' => ['exists' => false]],
        ['time' => $laterTime, 'key' => $alternateKey, 'before' => $event, 'after' => ['exists' => false]],
    ],
        'The cron backup captured entries outside the chosen event.');
    $later = get_option('cron');
    $assert($later[$time][$hook] === [$peerSignature => $peer] && !isset($later[$laterTime]), 'Cron repair removed an unrelated event.');
    $later[$time][$hook][$peerSignature]['interval'] = 600;
    $later[$laterTime]['shieldx_fixture_later'][$peerSignature] = $peer;
    $later[$laterTime][$hook][$signature] = ['schedule' => 'hourly', 'args' => $event['args'], 'interval' => 3600];
    update_option('cron', $later);
    $failed = $service->restoreBackup($saved['backup_id'], 1, 'shieldx_restore_db_backup', $restoreNonce);
    $assert(!$failed['ok'] && get_option('cron') === $later, 'Cron restore replaced an occupied event slot.');
    unset($later[$laterTime][$hook]);
    update_option('cron', $later);
    $restored = $service->restoreBackup($saved['backup_id'], 1, 'shieldx_restore_db_backup', $restoreNonce);
    $later[$time][$hook][$signature] = $event;
    $later[$laterTime][$hook][$alternateKey] = $event;
    uksort($later, 'strnatcasecmp');
    $assert($restored['ok'] && get_option('cron') === $later && $repository->issueByThreatId($id)['status'] === 'active',
        'Cron restore did not preserve the later scheduling changes.');

    $login = 'shieldx_fixture_' . bin2hex(random_bytes(6));
    $user = wp_insert_user(['user_login' => $login, 'user_pass' => wp_generate_password(32), 'role' => 'subscriber']);
    $assert(is_int($user) && $user > 1, 'Could not create a disposable WordPress user.');
    $flagKey = 'shieldx_admin_review_flag';
    update_user_meta($user, '_shieldx_fixture_neighbor', 'first value');
    $id = 'sx-' . substr(sha1('shieldx fixture user ' . $user), 0, 29);
    $findingIds[] = $id;
    $repository->upsertIssue(['threat_id' => $id, 'rule_id' => 'SX-DB-ADMIN-001', 'type' => 'database_unknown_admin', 'status' => 'active', 'source' => 'scanner',
        'severity' => 'high', 'affected_path' => 'db:users:' . $user, 'description' => 'Disposable review-flag fixture.']);
    $saved = $service->remediate($id, 'flag_admin', 1, 'shieldx_remediate_db_issue', $repairNonce);
    $assert($saved['ok'] && !empty($saved['backup_id']), 'Creating the review flag failed.');
    $backupIds[] = $saved['backup_id'];
    $scope = $decrypted($saved['backup_id']);
    $assert(array_key_exists('flag_before', $scope) && $scope['flag_before'] === null && $scope['findings'] === []
        && $repository->issueByThreatId($id)['status'] === 'active', 'The flag backup included unrelated scanner state.');
    $flag = get_user_meta($user, $flagKey, true);
    $assert(is_array($flag) && $flag['threat_id'] === $id, 'The review flag was not stored.');
    update_user_meta($user, '_shieldx_fixture_neighbor', 'later value');
    update_user_meta($user, $flagKey, ['reason' => 'later flag']);
    $failed = $service->restoreBackup($saved['backup_id'], 1, 'shieldx_restore_db_backup', $restoreNonce);
    $assert(!$failed['ok'] && get_user_meta($user, $flagKey, true) === ['reason' => 'later flag'], 'Restoring a flag erased a later flag.');
    update_user_meta($user, $flagKey, $flag);
    $restored = $service->restoreBackup($saved['backup_id'], 1, 'shieldx_restore_db_backup', $restoreNonce);
    $assert($restored['ok'] && !metadata_exists('user', $user, $flagKey) && get_user_meta($user, '_shieldx_fixture_neighbor', true) === 'later value',
        'Restoring a new flag did not remove only the flag.');
    $earlierFlag = ['reason' => 'existing flag', 'flagged_by' => 1];
    update_user_meta($user, $flagKey, $earlierFlag);
    $saved = $service->remediate($id, 'flag_admin', 1, 'shieldx_remediate_db_issue', $repairNonce);
    $assert($saved['ok'] && !empty($saved['backup_id']), 'Updating an existing review flag failed.');
    $backupIds[] = $saved['backup_id'];
    $restored = $service->restoreBackup($saved['backup_id'], 1, 'shieldx_restore_db_backup', $restoreNonce);
    $assert($restored['ok'] && get_user_meta($user, $flagKey, true) === $earlierFlag && $repository->issueByThreatId($id)['status'] === 'active',
        'Restoring an existing flag failed to preserve the prior record.');

    $assert($manager->recent(20) === $baseline, 'A broad restore point was created.');
    echo "PASS post, post metadata and comment repairs use encrypted changed-field backups, reject conflicts, restore scanner state, and preserve unrelated edits.\n";
    echo "PASS option and cron repairs capture the selected field or event and preserve later unrelated changes.\n";
    echo "PASS review-flag backups restore existing flags or remove newly created ones and preserve open findings.\n";
} finally {
    delete_option($optionName);
    foreach ($findingIds as $findingId) {
        $wpdb->delete($wpdb->prefix . 'shieldx_threats', ['threat_id' => $findingId]);
    }
    foreach ($backupIds as $backupId) {
        $base = FileStorage::fromWordPress()->baseDir() . '/db-backups/' . $backupId;
        foreach (['.json', '.meta.json', '.lock'] as $extension) {
            if (is_file($base . $extension)) {
                unlink($base . $extension);
            }
        }
    }
    if ($comment > 0) {
        wp_delete_comment($comment, true);
    }
    if ($post > 0) {
        wp_delete_post($post, true);
    }
    if (is_int($user) && $user > 1) {
        require_once ABSPATH . 'wp-admin/includes/user.php';
        wp_delete_user($user);
    }
    if ($cronOriginalRow === null) {
        delete_option('cron');
    } else {
        $wpdb->update($wpdb->options, $cronOriginalRow, ['option_name' => 'cron']);
        wp_cache_delete('cron', 'options');
        wp_cache_delete('alloptions', 'options');
        wp_cache_delete('notoptions', 'options');
    }
    foreach ($original as $name => $value) {
        if ($value === null) {
            delete_option($name);
        } else {
            update_option($name, $value, false);
        }
    }
}
