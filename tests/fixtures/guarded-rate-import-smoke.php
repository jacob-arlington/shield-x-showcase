<?php
declare(strict_types=1);
define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
require '/var/www/html/wp-load.php';
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';

use ShieldX\Core\RequestCache;
use ShieldX\Core\SettingsPortability;
use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\ExperimentalGuardedRateChange;
use ShieldX\Maintenance\GuardedWriteJob;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Security\ExperimentalGuardedRateService;
use ShieldX\Security\RateLimitOptionStore;
use ShieldX\Storage\FileStorage;

global $wpdb;
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This test requires the disposable fixture database.');
}
wp_set_current_user(1);
if (!current_user_can('manage_options')) { throw new RuntimeException('The disposable fixture administrator is unavailable.'); }
$nonce = wp_create_nonce('shieldx_import_settings');
$fixtureHome = (string) get_option('home');
$fixtureSiteUrl = (string) get_option('siteurl');
$original = $wpdb->options;
$table = 'wp_shieldx_import_' . bin2hex(random_bytes(8));
$tableSql = '`' . $table . '`';
$base = '/tmp/shieldx-rate-import-' . bin2hex(random_bytes(12));
$storage = new FileStorage($base);
$storage->ensure();
$key = 'fixture-rate-import-key';
$scope = 'disposable-rate-import';
$count = 0;
$assert = static function (bool $ok, string $message) use (&$count): void {
    $count++;
    if (!$ok) { throw new RuntimeException($message); }
};
$sign = new ReflectionMethod(SettingsPortability::class, 'signatureFor');
$sign->setAccessible(true);
$json = static function (array $settings) use ($sign): string {
    $payload = ['product' => 'SHIELD-X', 'type' => 'settings_export', 'settings' => $settings];
    $payload['signature'] = $sign->invoke(null, $payload);
    return (string) wp_json_encode($payload);
};
$clear = static function (string $name): void {
    RequestCache::forgetOption($name);
    wp_cache_delete($name, 'options');
    wp_cache_delete('alloptions', 'options');
    wp_cache_delete('notoptions', 'options');
};
try {
    if ($wpdb->query("CREATE TABLE {$tableSql} LIKE `{$original}`") === false) { throw new RuntimeException('Fixture table creation failed.'); }
    foreach (['home' => $fixtureHome, 'siteurl' => $fixtureSiteUrl] as $name => $value) {
        if ($wpdb->query($wpdb->prepare("INSERT INTO {$tableSql} (option_name,option_value,autoload) VALUES (%s,%s,'off')", $name, $value)) !== 1) {
            throw new RuntimeException('Could not seed the fixture site identity.');
        }
    }
    $wpdb->options = $table;
    $clear(RestorePointSettings::OPTION_NAME);
    $clear(BackupStorageSettings::OPTION_NAME);
    $fence = new TargetedMutationFence($storage, ABSPATH, $scope, $key, ABSPATH);
    $fence->initialize();
    $journal = new TargetedOptionJournal($storage, $key, static function (): bool { return false; }, static function (): string { return 'fixture-site'; });
    $jobs = new GuardedWriteJob($storage, ABSPATH, $scope, $key, ABSPATH);
    $pins = new ArchivePinRegistry($storage, $key);
    $coordinator = new ExperimentalGuardedRateChange($journal, $jobs, $fence, null, $pins, $table, $key,
        static function (): bool { return true; }, static function (callable $callback) { return $callback(); });
    $invocations = 0;
    $dependencies = ['ready' => static function (): bool { return true; },
        'apply' => static function (array $before, array $after, bool $auto, bool $remote, string $reason) use (&$invocations, $coordinator): array {
            $invocations++;
            return ExperimentalGuardedRateService::apply($before, $after, $auto, $remote, $reason, $coordinator);
        }];
    $incoming = ['rate_limit' => ['endpoint_profiles' => ['login_post' => ['enabled' => true]]]];
    $payload = $json($incoming);
    $gated = SettingsPortability::import($payload, 'merge', 'shieldx_import_settings', $nonce);
    $assert(empty($gated['ok']) && !RateLimitOptionStore::read()['exists'], 'The public import gate allowed a write.');
    $mixed = SettingsPortability::import($json($incoming + ['waf' => ['enabled' => true]]), 'merge', 'shieldx_import_settings', $nonce, $dependencies);
    $assert(empty($mixed['ok']) && $invocations === 0, 'A mixed import executed a partial module.');
    $bad = SettingsPortability::import(str_replace('settings_export', 'bad_export', $payload), 'merge', 'shieldx_import_settings', $nonce, $dependencies);
    $assert(empty($bad['ok']) && $invocations === 0, 'An invalid signed import reached the writer.');
    $wpdb->query($wpdb->prepare("INSERT INTO {$tableSql} (option_name,option_value,autoload) VALUES (%s,%s,'off')", RestorePointSettings::OPTION_NAME,
        serialize(['enabled' => true, 'include_database' => false])));
    $clear(RestorePointSettings::OPTION_NAME);
    $saved = SettingsPortability::import($payload, 'merge', 'shieldx_import_settings', $nonce, $dependencies);
    $assert(!empty($saved['ok']) && $saved['modules'] === ['rate_limit'], 'The guarded rate-only import failed.');
    $receiptList = $journal->catalog();
    $receipt = count($receiptList) === 1 ? $journal->read($receiptList[0]['restore_id']) : [];
    $assert(($receipt['status'] ?? '') === 'sealed' && count($receipt['targets'] ?? []) === 1
        && ($receipt['targets'][0]['path'] ?? null) === ['endpoint_profiles', 'login_post', 'enabled'], 'The import backup scope was not limited to the changed field.');
    $assert((RateLimitOptionStore::read()['value']['endpoint_profiles']['login_post']['enabled'] ?? null) === true, 'The imported rate field was not saved.');
    $wpdb->query($wpdb->prepare("UPDATE {$tableSql} SET option_value=%s WHERE option_name=%s", serialize(['enabled' => false]), RestorePointSettings::OPTION_NAME));
    $clear(RestorePointSettings::OPTION_NAME);
    $unbacked = SettingsPortability::import($json(['rate_limit' => ['request_limit' => 140]]), 'merge', 'shieldx_import_settings', $nonce, $dependencies);
    $assert(!empty($unbacked['ok']) && strpos($unbacked['message'], 'no automatic backup was made') !== false, 'The disabled-backup warning was missing.');
    $assert(count($journal->catalog()) === 1 && (RateLimitOptionStore::read()['value']['request_limit'] ?? null) === 140, 'The disabled-backup import created a receipt or failed to save.');
    $assert((RateLimitOptionStore::read()['value']['endpoint_profiles']['login_post']['enabled'] ?? null) === true, 'The merge import overwrote an unrelated endpoint field.');
    $same = SettingsPortability::import($json(['rate_limit' => ['request_limit' => 140]]), 'merge', 'shieldx_import_settings', $nonce, $dependencies);
    $assert(!empty($same['ok']) && strpos($same['message'], 'already match') !== false && strpos($same['message'], 'no automatic backup') === false, 'An unchanged import reported a backup warning.');
    $wpdb->query($wpdb->prepare("UPDATE {$tableSql} SET option_value=%s WHERE option_name=%s", serialize(['enabled' => true]), RestorePointSettings::OPTION_NAME));
    $wpdb->query($wpdb->prepare("INSERT INTO {$tableSql} (option_name,option_value,autoload) VALUES (%s,%s,'off')", BackupStorageSettings::OPTION_NAME, serialize(['mode' => 'google'])));
    $clear(RestorePointSettings::OPTION_NAME);
    $clear(BackupStorageSettings::OPTION_NAME);
    $beforeInvocations = $invocations;
    $remote = SettingsPortability::import($json(['rate_limit' => ['request_limit' => 141]]), 'merge', 'shieldx_import_settings', $nonce, $dependencies);
    $assert(empty($remote['ok']) && $invocations === $beforeInvocations && (RateLimitOptionStore::read()['value']['request_limit'] ?? null) === 140, 'An unsupported remote import changed settings.');
    $remoteCalls = 0;
    $remoteDeps = $dependencies + [
        'remote_ready' => static function (): bool { return true; },
        'prepare_remote' => static function (array $before, array $after, int $userId, string $reason) use (&$remoteCalls, $coordinator): array {
            $remoteCalls++;
            return ExperimentalGuardedRateService::prepareRemote($before, $after, $userId, $reason, $coordinator);
        },
    ];
    $same = SettingsPortability::import($json(['rate_limit' => ['request_limit' => 140]]), 'merge', 'shieldx_import_settings', $nonce, $remoteDeps);
    $assert(!empty($same['ok']) && empty($same['remote_restore_id']) && $remoteCalls === 0, 'An unchanged remote import started a transfer.');
    $remote = SettingsPortability::import($json(['rate_limit' => ['request_limit' => 141]]), 'merge', 'shieldx_import_settings', $nonce, $remoteDeps);
    $id = $remote['remote_restore_id'] ?? '';
    $assert(!empty($remote['ok']) && $remote['modules'] === [] && $id !== '' && $remoteCalls === 1
        && $invocations === $beforeInvocations, 'The import did not hand off to the resumable remote backup.');
    $pending = $journal->read($id);
    $assert($pending['status'] === 'prepared' && $pending['reason'] === 'pre_settings_import' && $pending['remote_owner'] === 1
        && count($pending['targets']) === 1 && $pending['targets'][0]['path'] === ['request_limit'], 'The remote import receipt has the wrong scope or owner.');
    $assert((RateLimitOptionStore::read()['value']['request_limit'] ?? null) === 140, 'A remote import changed settings before backup verification.');
    echo "PASS {$count} guarded rate import checks\n";
} finally {
    $wpdb->options = $original;
    $clear(RestorePointSettings::OPTION_NAME);
    $clear(BackupStorageSettings::OPTION_NAME);
    $wpdb->query("DROP TABLE IF EXISTS {$tableSql}");
    $storage->remove();
}
