<?php

declare(strict_types=1);

define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
require '/var/www/html/wp-load.php';
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';

use ShieldX\Core\ExperimentalSetupRateWriter;
use ShieldX\Core\SetupScopedWorkflow;
use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Maintenance\ExperimentalGuardedRateChange;
use ShieldX\Maintenance\ExperimentalGuardedRateRestore;
use ShieldX\Maintenance\GuardedWriteJob;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Maintenance\TargetedReceiptCatalog;
use ShieldX\Security\RateLimitOptionStore;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Storage\FileStorage;
use ShieldXRecoveryRuntime\TargetedQuarantine;

require_once WP_CONTENT_DIR . '/plugins/xerotact-shield-x-security/addons/shieldx-recovery/templates/bin/targeted-quarantine.php.tpl';
global $wpdb;
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This test requires the disposable fixture database.');
}
$base = '/tmp/shieldx-setup-component-' . bin2hex(random_bytes(8));
$storage = new FileStorage($base);
$storage->ensure();
mkdir($base . '/vault', 0700);
$setupId = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
mkdir($base . '/restore-points/' . $setupId, 0700);
$table = 'wp_setup_component_' . bin2hex(random_bytes(8));
$oldTable = $wpdb->options;
$count = 0;
$assert = static function (bool $condition, string $message) use (&$count): void {
    $count++;
    if (!$condition) { throw new RuntimeException($message); }
};
try {
    if ($wpdb->query("CREATE TABLE `{$table}` LIKE `{$oldTable}`") === false) {
        throw new RuntimeException('Fixture options table could not be created.');
    }
    $wpdb->options = $table;
    $initial = ['request_limit' => 120, 'request_window_seconds' => 60, 'unrelated' => 'before'];
    if ($wpdb->insert($table, ['option_name' => RateLimitSettings::OPTION_NAME, 'option_value' => serialize($initial), 'autoload' => 'off']) !== 1) {
        throw new RuntimeException('Fixture option could not be inserted.');
    }
    $key = 'setup-component-key';
    $fence = new TargetedMutationFence($storage, ABSPATH, 'setup-component', $key, ABSPATH);
    $fence->initialize();
    $setup = new SetupScopeJournal($storage, $key);
    $setup->createTargeted($setupId);
    $rates = new TargetedOptionJournal($storage, $key, static function (): bool { return false; }, static function (): string { return 'setup-fixture'; });
    $jobs = new GuardedWriteJob($storage, ABSPATH, 'setup-component', $key, ABSPATH);
    $pins = new ArchivePinRegistry($storage, $key);
    $catalog = new TargetedReceiptCatalog($storage, $key, $rates->siteIdentity());
    $quarantine = new TargetedQuarantine($base . '/vault', str_repeat('a', 64), ABSPATH, ABSPATH);
    $quarantine->initialize();
    $guard = static function (callable $operation) use ($quarantine) { return $quarantine->withAllowed($operation); };
    // The environment callback is a fixture stub; production has an additional fail-closed gate.
    $environment = static function (): bool { return true; };
    $change = new ExperimentalGuardedRateChange($rates, $jobs, $fence, $catalog, $pins, $table, $key, $environment, $guard);
    $restore = new ExperimentalGuardedRateRestore($rates, $jobs, $fence, $pins, $table, $key, $environment, $guard);
    $writer = new ExperimentalSetupRateWriter($setup, $rates, $change, $restore);
    $workflow = new SetupScopedWorkflow();
    $noop = $workflow->applyTargetedRateFields($writer, $setupId, ['request_limit' => 120]);
    $assert($noop['status'] === 'unchanged' && $setup->read($setupId)['components'] === [], 'No-change setup created a component.');
    $result = $workflow->applyTargetedRateFields($writer, $setupId, ['request_limit' => 121]);
    $assert($result['status'] === 'sealed' && RateLimitOptionStore::read()['value']['request_limit'] === 121, 'Setup did not commit the rate field.');
    $component = $setup->read($setupId)['components']['option.' . RateLimitSettings::OPTION_NAME];
    $assert(count($component['fields']) === 1 && $component['fields'][0]['path'] === ['option', 'request_limit'], 'The setup receipt includes unrelated fields.');
    $assert(($component['receipt_id'] ?? '') === $result['restore_id'], 'Setup receipt was not bound to the guarded commit.');
    $setup->seal($setupId);
    $current = RateLimitOptionStore::read()['value'];
    $current['unrelated'] = 'later';
    if ($wpdb->update($table, ['option_value' => serialize($current)], ['option_name' => RateLimitSettings::OPTION_NAME]) !== 1) {
        throw new RuntimeException('Could not stage the unrelated later setting.');
    }
    $restored = $workflow->restoreTargetedRateFields($writer, $setupId);
    $after = RateLimitOptionStore::read()['value'];
    $assert(($restored['status'] ?? '') === 'restored' && $after['request_limit'] === 120 && $after['unrelated'] === 'later', 'Setup restore did not preserve the unrelated later setting.');
    $secondId = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    mkdir($base . '/restore-points/' . $secondId, 0700);
    $setup->createTargeted($secondId);
    $updates = ['request_rate_enabled' => false, 'request_rate_mode' => 'log_only', 'request_limit' => 122,
        'request_window_seconds' => 70, 'burst_limit' => 30, 'burst_window_seconds' => 15,
        'login_protection_enabled' => false, 'login_failure_limit' => 6, 'login_window_seconds' => 600,
        'login_lockout_seconds' => 1200];
    $second = $workflow->applyTargetedRateFields($writer, $secondId, $updates);
    $assert(($second['status'] ?? '') === 'sealed' && count($setup->read($secondId)['components']['option.' . RateLimitSettings::OPTION_NAME]['fields']) === 10,
        'Setup did not capture all changed supported scalar rate fields.');
    $setup->seal($secondId);
    $secondRestore = $workflow->restoreTargetedRateFields($writer, $secondId);
    $afterSecond = RateLimitOptionStore::read()['value'];
    $assert(($secondRestore['status'] ?? '') === 'restored' && $afterSecond['request_limit'] === 120
        && $afterSecond['request_window_seconds'] === 60 && $afterSecond['unrelated'] === 'later'
        && !array_key_exists('burst_limit', $afterSecond), 'Multi-field setup restore did not recover the prior values.');
    $thirdId = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    mkdir($base . '/restore-points/' . $thirdId, 0700);
    $setup->createTargeted($thirdId);
    $workflow->applyTargetedRateFields($writer, $thirdId, ['request_limit' => 123]);
    $setup->seal($thirdId);
    $conflict = RateLimitOptionStore::read()['value'];
    $conflict['request_limit'] = 130;
    if ($wpdb->update($table, ['option_value' => serialize($conflict)], ['option_name' => RateLimitSettings::OPTION_NAME]) !== 1) {
        throw new RuntimeException('Could not stage the conflicting later setting.');
    }
    try {
        $workflow->restoreTargetedRateFields($writer, $thirdId);
        throw new RuntimeException('Conflicting setup restoration unexpectedly succeeded.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'changed') === false) { throw $error; }
    }
    $assert(RateLimitOptionStore::read()['value']['request_limit'] === 130, 'Conflicting setup restoration changed the option.');
    $wpdb->delete($table, ['option_name' => RateLimitSettings::OPTION_NAME]);
    $fourthId = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    mkdir($base . '/restore-points/' . $fourthId, 0700);
    $setup->createTargeted($fourthId);
    $nested = $workflow->applyTargetedRateFields($writer, $fourthId, ['endpoint_profiles' => [
        'login_post' => ['limit' => 45], 'search' => ['enabled' => true],
    ]]);
    $assert(($nested['status'] ?? '') === 'sealed' && count($setup->read($fourthId)['components']['option.' . RateLimitSettings::OPTION_NAME]['fields']) === 2,
        'Missing option and nested profiles were not captured at field scope.');
    $setup->seal($fourthId);
    $nestedCurrent = RateLimitOptionStore::read()['value'];
    $nestedCurrent['endpoint_profiles']['login_post']['burst_limit'] = 20;
    $wpdb->update($table, ['option_value' => serialize($nestedCurrent)], ['option_name' => RateLimitSettings::OPTION_NAME]);
    $workflow->restoreTargetedRateFields($writer, $fourthId);
    $nestedAfter = RateLimitOptionStore::read()['value'];
    $assert(($nestedAfter['endpoint_profiles']['login_post']['burst_limit'] ?? null) === 20
        && !isset($nestedAfter['endpoint_profiles']['login_post']['limit']) && !isset($nestedAfter['endpoint_profiles']['search']),
        'Nested restoration failed to preserve a later unrelated field.');
    $wpdb->delete($table, ['option_name' => RateLimitSettings::OPTION_NAME]);
    $fifthId = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    mkdir($base . '/restore-points/' . $fifthId, 0700);
    $setup->createTargeted($fifthId);
    $workflow->applyTargetedRateFields($writer, $fifthId, ['request_limit' => 125]);
    $setup->seal($fifthId);
    $workflow->restoreTargetedRateFields($writer, $fifthId);
    $assert(RateLimitOptionStore::read()['exists'] === false, 'A formerly missing option was not removed after restore.');
    $sixthId = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    mkdir($base . '/restore-points/' . $sixthId, 0700);
    $setup->createTargeted($sixthId);
    try {
        $workflow->applyTargetedRateFields($writer, $sixthId, ['login_window_seconds' => 1000]);
        throw new RuntimeException('An implicit unselected setting change unexpectedly succeeded.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'unselected field') === false) { throw $error; }
    }
    $assert(RateLimitOptionStore::read()['exists'] === false && $setup->read($sixthId)['components'] === [],
        'An unsupported indirect change mutated the option or created a component.');
    $seventhId = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    mkdir($base . '/restore-points/' . $seventhId, 0700);
    $setup->createTargeted($seventhId);
    $expected = RateLimitOptionStore::read();
    $setup->beginTargetedOption($seventhId, RateLimitSettings::OPTION_NAME, null, ['request_limit' => 126]);
    $target = ['option' => RateLimitSettings::OPTION_NAME, 'path' => ['request_limit'],
        'before' => ['exists' => false], 'after' => ['exists' => true, 'value' => 126],
        'option_before_exists' => false, 'missing_parents' => [], 'request_id' => bin2hex(random_bytes(16))];
    $raw = '';
    $staged = $change->prepare('setup_rate_fields', [$target], $expected, static function (string $id) use (&$raw): string {
        return $raw = serialize(['request_limit' => 126, RateLimitSettings::TARGETED_FIELD_REVISIONS => [
            RateLimitSettings::targetedFieldKey(['request_limit']) => $id,
        ]]);
    });
    $setup->bindTargetedOptionReceipt($seventhId, RateLimitSettings::OPTION_NAME, $staged['restore_id']);
    $change->commit($staged['restore_id'], $expected, $raw, false);
    $assert(($setup->read($seventhId)['components']['option.' . RateLimitSettings::OPTION_NAME]['status'] ?? '') === 'attempted',
        'The interruption fixture did not leave setup confirmation pending.');
    $reconciled = $writer->reconcile($seventhId);
    $assert(($reconciled['status'] ?? '') === 'sealed'
        && ($setup->read($seventhId)['components']['option.' . RateLimitSettings::OPTION_NAME]['status'] ?? '') === 'completed',
        'A committed interrupted setup write could not be reconciled.');
    $setup->seal($seventhId);
    $workflow->restoreTargetedRateFields($writer, $seventhId);
    $assert(RateLimitOptionStore::read()['exists'] === false, 'Reconciled setup restore did not remove the originally missing option.');
    $eighthId = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    mkdir($base . '/restore-points/' . $eighthId, 0700);
    $setup->createTargeted($eighthId);
    $expected = RateLimitOptionStore::read();
    $setup->beginTargetedOption($eighthId, RateLimitSettings::OPTION_NAME, null, ['request_limit' => 127]);
    $target['after']['value'] = 127;
    $staged = $change->prepare('setup_rate_fields', [$target], $expected, static function (string $id): string {
        return serialize(['request_limit' => 127, RateLimitSettings::TARGETED_FIELD_REVISIONS => [
            RateLimitSettings::targetedFieldKey(['request_limit']) => $id,
        ]]);
    });
    $setup->bindTargetedOptionReceipt($eighthId, RateLimitSettings::OPTION_NAME, $staged['restore_id']);
    $resumed = $writer->resumePrepared($eighthId);
    $assert(($resumed['status'] ?? '') === 'sealed' && RateLimitOptionStore::read()['value']['request_limit'] === 127,
        'A prepared setup rate change could not resume safely.');
    $setup->seal($eighthId);
    $workflow->restoreTargetedRateFields($writer, $eighthId);
    $assert(RateLimitOptionStore::read()['exists'] === false, 'Resumed setup restore did not remove the originally missing option.');
    $wpdb->insert($table, ['option_name' => RateLimitSettings::OPTION_NAME, 'option_value' => serialize(['request_limit' => 120, 'other' => 'before']), 'autoload' => 'off']);
    $ninthId = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    mkdir($base . '/restore-points/' . $ninthId, 0700);
    $setup->createTargeted($ninthId);
    $expected = RateLimitOptionStore::read();
    $setup->beginTargetedOption($ninthId, RateLimitSettings::OPTION_NAME, $expected['value'], ['request_limit' => 128, 'other' => 'before']);
    $target['before'] = ['exists' => true, 'value' => 120];
    $target['after']['value'] = 128;
    $target['option_before_exists'] = true;
    $staged = $change->prepare('setup_rate_fields', [$target], $expected, static function (string $id): string {
        return serialize(['request_limit' => 128, 'other' => 'before', RateLimitSettings::TARGETED_FIELD_REVISIONS => [
            RateLimitSettings::targetedFieldKey(['request_limit']) => $id,
        ]]);
    });
    $setup->bindTargetedOptionReceipt($ninthId, RateLimitSettings::OPTION_NAME, $staged['restore_id']);
    $wpdb->update($table, ['option_value' => serialize(['request_limit' => 120, 'other' => 'later'])], ['option_name' => RateLimitSettings::OPTION_NAME]);
    try {
        $writer->resumePrepared($ninthId);
        throw new RuntimeException('A stale prepared setup change unexpectedly resumed.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'binding') === false && strpos($error->getMessage(), 'match') === false) { throw $error; }
    }
    $current = RateLimitOptionStore::read()['value'];
    $assert($current['request_limit'] === 120 && $current['other'] === 'later', 'A stale setup resume overwrote a later unrelated change.');
    $tenthId = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    mkdir($base . '/restore-points/' . $tenthId, 0700);
    $setup->createTargeted($tenthId);
    $expected = RateLimitOptionStore::read();
    $nestedDesired = $expected['value'];
    $nestedDesired['endpoint_profiles'] = ['login_post' => ['limit' => 44]];
    $setup->beginTargetedOption($tenthId, RateLimitSettings::OPTION_NAME, $expected['value'], $nestedDesired);
    $target = ['option' => RateLimitSettings::OPTION_NAME, 'path' => ['endpoint_profiles', 'login_post', 'limit'],
        'before' => ['exists' => false], 'after' => ['exists' => true, 'value' => 44], 'option_before_exists' => true,
        'missing_parents' => [['endpoint_profiles'], ['endpoint_profiles', 'login_post']], 'request_id' => bin2hex(random_bytes(16))];
    $staged = $change->prepare('setup_rate_fields', [$target], $expected, static function (string $id) use ($nestedDesired): string {
        $nestedDesired[RateLimitSettings::TARGETED_FIELD_REVISIONS] = [
            RateLimitSettings::targetedFieldKey(['endpoint_profiles', 'login_post', 'limit']) => $id,
        ];
        return serialize($nestedDesired);
    });
    $setup->bindTargetedOptionReceipt($tenthId, RateLimitSettings::OPTION_NAME, $staged['restore_id']);
    $assert(($writer->resumePrepared($tenthId)['status'] ?? '') === 'sealed'
        && RateLimitOptionStore::read()['value']['endpoint_profiles']['login_post']['limit'] === 44,
        'A nested setup rate change could not resume.');
    $setup->seal($tenthId);
    $workflow->restoreTargetedRateFields($writer, $tenthId);
    $assert(!isset(RateLimitOptionStore::read()['value']['endpoint_profiles']), 'Nested prepared restore left newly created parents behind.');
    $profileId = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    mkdir($base . '/restore-points/' . $profileId, 0700);
    $setup->createTargeted($profileId);
    $profileBefore = RateLimitOptionStore::read()['value'];
    $profileResult = $workflow->applyTargetedRateProfile($writer, $profileId, \ShieldX\Core\SetupModeManager::MODE_NORMAL);
    $profileCurrent = RateLimitOptionStore::read()['value'];
    $assert(($profileResult['status'] ?? '') === 'sealed' && $profileCurrent['request_rate_mode'] === 'log_only'
        && $profileCurrent['request_limit'] === 120 && !isset($profileCurrent['endpoint_profiles']),
        'The actual normal profile did not capture only its intended rate settings.');
    $setup->seal($profileId);
    $workflow->restoreTargetedRateFields($writer, $profileId);
    $profileRestored = RateLimitOptionStore::read()['value'];
    unset($profileBefore[RateLimitSettings::TARGETED_FIELD_REVISIONS], $profileRestored[RateLimitSettings::TARGETED_FIELD_REVISIONS]);
    $assert($profileRestored === $profileBefore, 'The normal profile rate restore did not recover the prior option.');
    $unboundId = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    mkdir($base . '/restore-points/' . $unboundId, 0700);
    $setup->createTargeted($unboundId);
    $expected = RateLimitOptionStore::read();
    $intended = $expected['value'];
    $intended['request_limit'] = 129;
    $setup->beginTargetedOption($unboundId, RateLimitSettings::OPTION_NAME, $expected['value'], $intended);
    $unboundTarget = ['option' => RateLimitSettings::OPTION_NAME, 'path' => ['request_limit'],
        'before' => ['exists' => true, 'value' => $expected['value']['request_limit']],
        'after' => ['exists' => true, 'value' => 129], 'option_before_exists' => true,
        'missing_parents' => [], 'request_id' => bin2hex(random_bytes(16))];
    $orphan = $change->prepare('setup_rate_fields', [$unboundTarget], $expected, static function (string $receiptId) use ($intended): string {
        $intended[RateLimitSettings::TARGETED_FIELD_REVISIONS][RateLimitSettings::targetedFieldKey(['request_limit'])] = $receiptId;
        return serialize($intended);
    });
    $setup->abandonUnboundTargetedOption($unboundId, RateLimitSettings::OPTION_NAME);
    $assert($setup->read($unboundId)['components'] === [] && RateLimitOptionStore::read()['value'] === $expected['value']
        && $rates->read($orphan['restore_id'])['status'] === 'prepared',
        'Abandoning an unbound setup attempt changed the option or destroyed its prepared backup.');
    echo 'setup-rate-component checks=' . $count . "\n";
} finally {
    $wpdb->options = $oldTable;
    $wpdb->query("DROP TABLE IF EXISTS `{$table}`");
    $storage->remove();
}
