const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { chromium } = require('playwright');

const origin = 'http://127.0.0.1:18098';
const container = 'shieldxcas57verify20261201-wordpress-1';
const lockdownReapply = process.argv.includes('--lockdown-reapply');
const configFixture = process.argv.includes('--config-cleanup');
const stageRoot = configFixture ? '/var/www/html/.shieldx-config-backup-fixture-20261201/public' : '/var/www/html';
const privateRoot = configFixture ? '/var/www/html/.shieldx-config-backup-fixture-20261201/private' : '/var/www/shield-x-hardening-files-fixture';
const authScript = stageRoot + '/wp-content/shield-x-fixtures/browser-remote-auth.php';

function php(args, input) {
  return execFileSync('docker', ['exec', '-i', '--user', 'www-data', container, 'php', ...args], {
    encoding: 'utf8', input, timeout: 30000,
  });
}

function state(action) {
  return JSON.parse(php([], String.raw`<?php
define('WP_ADMIN', true);
$_SERVER['DOCUMENT_ROOT'] = '${stageRoot}';
$_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
require '${stageRoot}/wp-load.php';
if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== '${origin}' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== '${privateRoot}' || defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')) {
    throw new RuntimeException('Disposable file-backup fixture required.');
}
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Security\Hardening;
use ShieldX\Security\HardeningSettings;
use ShieldX\Security\LockdownSettings;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Security\WafSettings;

wp_set_current_user(1);
$action = '${action}';
$originals = '/tmp/shieldx-managed-file-test-originals';
$comment = '// Unrelated edit after the managed-file backup.';
$targets = Hardening::setupFileTargets();
$config = $targets['config']['path'];
$policies = ['shieldx_restore_point_settings', 'shieldx_backup_storage_settings', 'shieldx_hardening_htaccess_preflight', HardeningSettings::OPTION_NAME, RateLimitSettings::OPTION_NAME, WafSettings::OPTION_NAME, LockdownSettings::OPTION_NAME, 'permalink_structure'];
if ($action === 'cleanup') {
    if (!is_file($originals)) { echo '{}'; exit; }
    $snapshot = unserialize((string) file_get_contents($originals), ['allowed_classes' => false]);
    if (!is_array($snapshot) || array_diff(array_keys($snapshot['files']), array_column($targets, 'path')) !== []) {
        throw new RuntimeException('Fixture paths changed.');
    }
    if (is_file($originals . '.lockdown')) {
        $lockdown = \ShieldX\Security\Lockdown::fromWordPress();
        if ($lockdown->manifestExists() && empty($lockdown->revert(false)['ok'])) {
            throw new RuntimeException('Could not remove the disposable Lockdown manifest.');
        }
        unlink($originals . '.lockdown');
    }
    foreach ($snapshot['files'] as $path => $file) {
        if (is_link($path)) { throw new RuntimeException('Unexpected fixture symlink.'); }
        if ($file === null) { if (is_file($path)) { unlink($path); } }
        else {
            file_put_contents($path, $file['bytes']);
            chmod($path, $file['mode']);
        }
    }
    foreach ($snapshot['options'] as $name => $value) {
        if ($value === null) { delete_option($name); } else { update_option($name, $value, false); }
    }
    unlink($originals);
    echo '{}';
    exit;
}
if ($action === 'setup') {
    if (file_exists($originals)) { throw new RuntimeException('Fixture has an unfinished run.'); }
    $snapshot = ['files' => [], 'options' => []];
    foreach ($targets as $target) {
        $path = $target['path'];
        if (is_link($path)) { throw new RuntimeException('Unexpected fixture symlink.'); }
        $snapshot['files'][$path] = is_file($path) ? ['bytes' => file_get_contents($path), 'mode' => fileperms($path) & 07777] : null;
    }
    foreach ($policies as $name) { $snapshot['options'][$name] = get_option($name, null); }
    if (file_put_contents($originals, serialize($snapshot), LOCK_EX) === false || !chmod($originals, 0600)) { throw new RuntimeException('Fixture snapshot failed.'); }
    update_option($policies[0], ['enabled' => true, 'include_database' => true], false);
    update_option($policies[1], ['mode' => 'local'], false);
    \ShieldX\Storage\FileStorage::fromWordPress()->ensure();
    $settings = HardeningSettings::fromWordPress();
    $nonce = wp_create_nonce('shieldx_save_hardening_settings');
    $applied = Hardening::syncWebServerRules($settings, '', '', null, 'shieldx_save_hardening_settings', $nonce, null, ['root', 'data']);
    if (empty($applied['ok'])) { throw new RuntimeException('Could not align disposable web rules.'); }
    $drift = Hardening::syncFileEditConfig(!$settings->disableFileEdit(), '', 'shieldx_save_hardening_settings', $nonce);
    if (empty($drift['ok']) || array_column(Hardening::planFileWrites($settings, true, true, '', '', '', true)['files'], 'kind') !== ['config']) {
        throw new RuntimeException('Fixture must require only a managed configuration write.');
    }
}
if ($action === 'later') {
    $bytes = file_get_contents($config);
    $next = preg_replace('/^<\?php\b/', "<?php\n" . $comment, $bytes, 1, $n);
    if ($n !== 1 || !is_string($next) || file_put_contents($config, $next) !== strlen($next)) { throw new RuntimeException('Could not add a fixture edit.'); }
}
if ($action === 'require-remote') {
    update_option($policies[1], ['mode' => 'google'], false);
}
if ($action === 'local-backups') {
    update_option($policies[1], ['mode' => 'local'], false);
}
if ($action === 'opt-out') {
    update_option($policies[0], ['enabled' => false], false);
}
$oldRewrite = "# BEGIN WordPress\n# Original fixture rewrite block.\n# END WordPress";
$laterRewriteComment = "\n# Unrelated later root rule.\n";
$conflictRewriteComment = "\n# Later change inside the WordPress block.";
$rootFile = $targets['root']['path'];
if ($action === 'setup-wordpress-rewrite') {
    update_option($policies[0], ['enabled' => true, 'include_database' => true], false);
    update_option($policies[1], ['mode' => 'local'], false);
    update_option('permalink_structure', '/%postname%/');
    $originalRules = file_get_contents($rootFile);
    $rewritten = preg_replace('/^# BEGIN WordPress[ \t]*\r?$.*?^# END WordPress[ \t]*\r?$/ms', $oldRewrite, $originalRules, 1, $count);
    $next = $count === 0 ? $oldRewrite . "\n\n" . $originalRules : $rewritten;
    if (!is_string($next) || file_put_contents($rootFile, $next) !== strlen($next)) { throw new RuntimeException('Could not seed the rewrite fixture.'); }
}
if ($action === 'later-wordpress-rewrite') {
    if (file_put_contents($rootFile, $laterRewriteComment, FILE_APPEND) === false || !chmod($rootFile, 0600)) {
        throw new RuntimeException('Could not add an unrelated fixture edit.');
    }
}
if ($action === 'conflict-wordpress-rewrite' || $action === 'clear-wordpress-rewrite-conflict') {
    $current = file_get_contents($rootFile);
    $next = $action === 'conflict-wordpress-rewrite'
        ? str_replace('# BEGIN WordPress', '# BEGIN WordPress' . $conflictRewriteComment, $current)
        : str_replace($conflictRewriteComment, '', $current);
    if (file_put_contents($rootFile, $next) !== strlen($next)) { throw new RuntimeException('Could not edit the fixture rewrite block.'); }
}
if ($action === 'missing-wordpress-rewrite' && (!is_file($rootFile) || !unlink($rootFile))) {
    throw new RuntimeException('Could not prepare the missing rewrite fixture.');
}
if ($action === 'prepare-interrupted-wordpress-rewrite') {
    update_option($policies[0], ['enabled' => true, 'include_database' => true], false);
    $before = \ShieldX\Maintenance\WordPressRewriteRepair::capture();
    $after = array_replace($before, ['block' => base64_encode($oldRewrite)]);
    if ($before === $after) { throw new RuntimeException('The interrupted rewrite fixture must describe a change.'); }
    $prepared = \ShieldX\Maintenance\ScopedChangeBackup::prepareSingleHostFile(
        RestorePointManager::WORDPRESS_REWRITE, \ShieldX\Maintenance\WordPressRewriteRepair::COMPONENT, $before, $after, 1);
    echo wp_json_encode(['id' => $prepared['id']]);
    exit;
}
$configRemovedLine = "// Fixture reports base64_decode( as scanner evidence.\n";
$configRetainedLine = "// Fixture reports gzinflate( as separate scanner evidence.\n";
$configAnchor = '// Fixture after removed line anchor.';
$configConflict = '// Conflicting fixture anchor.';
$configLater = '// Later unrelated configuration edit.';
if ($action === 'seed-config-cleanup' || $action === 'later-config-cleanup') {
    $bytes = file_get_contents($config);
    $insert = $action === 'seed-config-cleanup'
        ? "// Fixture before removed line anchor.\n" . $configRemovedLine . $configAnchor . "\n" . $configRetainedLine
            . "// Fixture bootstrap DB_PASSWORD must stay despite base64_decode( evidence.\n"
        : $configLater . "\n";
    $next = preg_replace('/^<\?php\b\r?\n/', "<?php\n" . $insert, $bytes, 1, $count);
    if ($count !== 1 || !is_string($next) || file_put_contents($config, $next) !== strlen($next)
        || ($action === 'later-config-cleanup' && !chmod($config, 0640))) {
        throw new RuntimeException('Could not prepare the configuration cleanup fixture.');
    }
}
if ($action === 'conflict-config-cleanup' || $action === 'clear-config-cleanup-conflict') {
    $current = file_get_contents($config);
    $next = $action === 'conflict-config-cleanup' ? str_replace($configAnchor, $configConflict, $current)
        : str_replace($configConflict, $configAnchor, $current);
    if ($next === $current || file_put_contents($config, $next) !== strlen($next)) {
        throw new RuntimeException('Could not change the configuration restore anchor.');
    }
}
if ($action === 'validate-config-publication-safety') {
    $check = new ReflectionMethod(\ShieldX\Maintenance\ConfigCleanupBackup::class, 'validatePhp');
    $read = new ReflectionMethod(\ShieldX\Maintenance\ConfigCleanupBackup::class, 'read');
    $staging = new ReflectionMethod(\ShieldX\Maintenance\ConfigCleanupBackup::class, 'requireAtomicStaging');
    if (PHP_VERSION_ID < 80100) {
        foreach ([$check, $read, $staging] as $method) { $method->setAccessible(true); }
    }
    $check->invoke(null, '<?php $fixture = true;');
    $rejected = 0;
    foreach (['define("DB_PASSWORD", "fixture only");', '<?php ?>fixture output', '<?php if ('] as $invalid) {
        try { $check->invoke(null, $invalid); }
        catch (Throwable $error) { $rejected++; }
    }
    try {
        $check->invoke(null, '<?php define("DB_PASSWORD",);', '<?php define("DB_PASSWORD", "fixture only");');
    } catch (Throwable $error) {
        $rejected++;
    }
    $differentDeviceRejected = false;
    try { $staging->invoke(null, '/var/www/shield-x-hardening-files-fixture', $read->invoke(null)); }
    catch (RuntimeException $error) { $differentDeviceRejected = $error->getMessage() === 'Private staging must be on the configuration filesystem.'; }
    echo wp_json_encode(['rejected' => $rejected, 'differentDeviceRejected' => $differentDeviceRejected]);
    exit;
}
if ($action === 'disconnect-after-write') {
    update_option($policies[1], ['mode' => 'local'], false);
    $settings = HardeningSettings::fromWordPress();
    $planned = Hardening::planFileWrites($settings, true, true, '', '', '', true);
    if (array_column($planned['files'], 'kind') !== ['config']) { throw new RuntimeException('Unexpected interrupted fixture scope.'); }
    $prepared = \ShieldX\Maintenance\ScopedChangeBackup::prepare($planned['files'], 1);
    $nonce = wp_create_nonce('shieldx_save_hardening_settings');
    $record = static function (string $stage, string $path, string $kind, array $old, array $new) use ($prepared): void {
        if ($stage === 'begin') { $prepared['record']($stage, $path, $kind, $old, $new); }
    };
    $applied = Hardening::syncFileEditConfig($settings->disableFileEdit(), '', 'shieldx_save_hardening_settings', $nonce, $record);
    $protected = RestorePointManager::fromWordPress()->deleteById($prepared['id']);
    if (empty($applied['ok']) || !empty($protected['ok'])) { throw new RuntimeException('The interrupted file backup was not retained.'); }
    echo wp_json_encode(['id' => $prepared['id']]);
    exit;
}
if ($action === 'missing-uploads') {
    $settings = get_option(HardeningSettings::OPTION_NAME, []);
    $settings['data_php_execution_protection'] = true;
    update_option(HardeningSettings::OPTION_NAME, $settings, false);
    \ShieldX\Core\RequestCache::forgetOption(HardeningSettings::OPTION_NAME);
    $settings = HardeningSettings::fromWordPress();
    $applied = Hardening::syncWebServerRules($settings, '', '', null, 'shieldx_save_hardening_settings', wp_create_nonce('shieldx_save_hardening_settings'), null, ['root', 'data']);
    $path = $targets['uploads']['path'];
    if (empty($applied['ok']) || !is_file($path) || is_link($path) || !unlink($path)) {
        throw new RuntimeException('Could not prepare the missing uploads stub on the disposable site.');
    }
}
if ($action === 'later-uploads') {
    $path = $targets['uploads']['path'];
    $bytes = "\n# Later uploads configuration.\n";
    if (!is_file($path) || file_put_contents($path, $bytes, FILE_APPEND) !== strlen($bytes)) {
        throw new RuntimeException('Could not add an unrelated uploads edit.');
    }
}
if ($action === 'later-setting') {
    $settings = get_option(HardeningSettings::OPTION_NAME, []);
    $settings['block_author_scans'] = empty($settings['block_author_scans']);
    update_option(HardeningSettings::OPTION_NAME, $settings, false);
    \ShieldX\Core\RequestCache::forgetOption(HardeningSettings::OPTION_NAME);
}
if ($action === 'later-rate-field') {
    $rate = RateLimitSettings::fromWordPress();
    $values = $rate->all();
    $values['login_failure_limit'] = $values['login_failure_limit'] === 13 ? 14 : 13;
    $rate->save($values);
}
if ($action === 'setup-lockdown-policy') {
    $lockdown = LockdownSettings::fromWordPress();
    if ($lockdown->enabled() || \ShieldX\Security\Lockdown::fromWordPress($lockdown)->manifestExists()) {
        throw new RuntimeException('Disposable Lockdown policy tests require an inactive Lockdown.');
    }
    $lockdown->savePolicy(['allowlist' => ['wp-content/a', 'wp-content/b']]);
}
if ($action === 'empty-lockdown-activation') {
    $lockdown = \ShieldX\Security\Lockdown::fromWordPress();
    if ($lockdown->manifestExists() || file_put_contents($originals . '.lockdown', 'fixture') === false) {
        throw new RuntimeException('The disposable Lockdown state could not be reserved.');
    }
    $result = $lockdown->apply([
        'read_only_enabled' => false, 'no_exec_enabled' => false, 'disable_file_mods' => false,
        'directory_index_off' => false, 'allowlist' => [],
    ], true, 'shieldx_save_lockdown_settings', wp_create_nonce('shieldx_save_lockdown_settings'));
    if (empty($result['ok']) || !$lockdown->manifestExists()) {
        throw new RuntimeException('The disposable Lockdown manifest was not created.');
    }
    update_option($policies[0], ['enabled' => true, 'include_database' => true], false);
}
if ($action === 'later-lockdown-policy') {
    $lockdown = LockdownSettings::fromWordPress();
    $lockdown->savePolicy(['no_exec_enabled' => !$lockdown->policy()['no_exec_enabled']]);
}
if ($action === 'setup-lockdown-activation') {
    $lockdown = \ShieldX\Security\Lockdown::fromWordPress();
    if ($lockdown->manifestExists() || LockdownSettings::fromWordPress()->enabled()
        || file_put_contents($originals . '.lockdown', file_get_contents($targets['root']['path']), LOCK_EX) === false
        || !chmod($targets['root']['path'], 0600)) {
        throw new RuntimeException('An inactive Lockdown fixture is required.');
    }
    LockdownSettings::fromWordPress()->savePolicy([
        'read_only_enabled' => false, 'no_exec_enabled' => false,
        'disable_file_mods' => false, 'directory_index_off' => ${lockdownReapply ? 'true' : 'false'},
    ]);
}
$rootComment = "# Unrelated edit after Lockdown activation.\n";
if ($action === 'later-lockdown-activation') {
    if (file_put_contents($targets['root']['path'], $rootComment, FILE_APPEND | LOCK_EX) === false
        || !chmod($targets['root']['path'], 0640)) {
        throw new RuntimeException('Could not append the disposable rule.');
    }
    LockdownSettings::fromWordPress()->savePolicy(['allowlist' => ['wp-content/later']]);
}
if ($action === 'conflict-lockdown-activation' || $action === 'clear-lockdown-conflict') {
    $settings = LockdownSettings::fromWordPress();
    if (${lockdownReapply ? 'true' : 'false'}) {
        $settings->save(['last_action' => $action === 'clear-lockdown-conflict' ? 'enabled' : 'fixture_concurrent_edit']);
    } else {
        $settings->savePolicy(['directory_index_off' => $action === 'clear-lockdown-conflict']);
    }
}
if ($action === 'later-waf-import') {
    $settings = WafSettings::fromWordPress();
    $current = $settings->all();
    $current['anomaly_threshold_enabled'] = !$current['anomaly_threshold_enabled'];
    $settings->save($current['disabled_rules'], $current['plugin_whitelist'], $current);
}
if ($action === 'import-waf-payload' || $action === 'import-unchanged-waf-payload') {
    $minutes = WafSettings::fromWordPress()->temporaryRuleBlockMinutes();
    $desired = $action === 'import-unchanged-waf-payload' ? $minutes : ($minutes === 5 ? 9 : 5);
    $payload = ['product' => 'SHIELD-X', 'type' => 'settings_export', 'settings' => [
        'waf' => ['temporary_rule_block_minutes' => $desired],
    ]];
    $sign = new ReflectionMethod(\ShieldX\Core\SettingsPortability::class, 'signatureFor');
    if (PHP_VERSION_ID < 80100) { $sign->setAccessible(true); }
    $payload['signature'] = $sign->invoke(null, $payload);
    echo wp_json_encode($payload);
    exit;
}
if ($action === 'import-lockdown-payload') {
    $lockdown = LockdownSettings::fromWordPress();
    $payload = ['product' => 'SHIELD-X', 'type' => 'settings_export', 'settings' => [
        'lockdown' => ['policy' => ['allowlist' => ['wp-content/c']]],
    ]];
    $sign = new ReflectionMethod(\ShieldX\Core\SettingsPortability::class, 'signatureFor');
    if (PHP_VERSION_ID < 80100) { $sign->setAccessible(true); }
    $payload['signature'] = $sign->invoke(null, $payload);
    echo wp_json_encode($payload);
    exit;
}
if (in_array($action, ['import-hardening-payload', 'import-hardening-and-waf-payload', 'import-hardening-and-rate-payload'], true)) {
    $headers = HardeningSettings::fromWordPress()->responseHeaders();
    $payload = ['product' => 'SHIELD-X', 'type' => 'settings_export', 'settings' => [
        'hardening' => ['response_headers' => ['permissions_policy' => !$headers['permissions_policy']]],
    ]];
    if ($action === 'import-hardening-and-waf-payload') {
        $waf = WafSettings::fromWordPress()->all();
        $payload['settings']['waf'] = ['temporary_rule_block_minutes' => $waf['temporary_rule_block_minutes'] === 5 ? 9 : 5];
    }
    if ($action === 'import-hardening-and-rate-payload') {
        $payload['settings']['rate_limit'] = ['request_limit' => RateLimitSettings::fromWordPress()->all()['request_limit'] + 1];
    }
    $sign = new ReflectionMethod(\ShieldX\Core\SettingsPortability::class, 'signatureFor');
    if (PHP_VERSION_ID < 80100) { $sign->setAccessible(true); }
    $payload['signature'] = $sign->invoke(null, $payload);
    echo wp_json_encode($payload);
    exit;
}
if ($action === 'missing-setting') {
    $name = HardeningSettings::OPTION_NAME;
    $db = \ShieldX\Maintenance\SetupDatabaseSnapshot::fromWordPress();
    $backup = $db->captureOptions([$name]);
    $writer = \ShieldX\Maintenance\HardeningOptionChange::class;
    delete_option($name);
    try {
        $current = new HardeningSettings(['admin_gate_key' => 'fixture-unused-gate']);
        $desired = new HardeningSettings(['admin_gate_key' => 'fixture-unused-gate', 'generic_login_errors' => true]);
        $plan = $writer::plan($current, $desired);
        \ShieldX\Maintenance\ScopedOptionChange::apply($plan);
        $changed = \ShieldX\Maintenance\ScopedOptionChange::matches($name, $plan['scope'], 'after');
        \ShieldX\Maintenance\ScopedOptionChange::restore($name, $plan['scope']);
        echo wp_json_encode(['changed' => $changed, 'removed' => $db->captureOptions([$name])[$name] === null]);
    } finally {
        $db->restoreOptions($backup, $db->captureOptions([$name]));
    }
    exit;
}
$manager = RestorePointManager::fromWordPress();
$points = [];
$changes = [];
$lockdownPoints = [];
$activations = [];
$wafImports = [];
$rewriteRepairs = [];
$configCleanups = [];
foreach ($manager->recent(30) as $item) {
    if (!in_array(($item['reason'] ?? ''), ['pre_hardening_files', 'pre_hardening_changes', 'pre_lockdown_policy', 'pre_lockdown_activation', 'pre_waf_import', 'pre_wordpress_rewrite', 'pre_config_cleanup'], true)) { continue; }
    $id = $item['restore_id'];
    $manifest = $manager->completedLocalManifest($id);
    $journal = SetupScopeJournal::fromWordPress()->read($id);
    $itemScope = ['files' => array_values(array_filter(array_keys($journal['components']), static function ($key) { return strpos($key, 'file.') === 0; })),
        'db' => $manifest['include_database'] ?? null, 'ready' => ($manifest['scope_status'] ?? '') === 'sealed'];
    if (($item['reason'] ?? '') === 'pre_config_cleanup') {
        $component = $journal['components']['file.config_cleanup'] ?? [];
        $before = $component['before'] ?? [];
        $configCleanups[$id] = $itemScope + ['exactLines' => array_column($before['patches'] ?? [], 'removed') === [base64_encode($configRemovedLine)],
            'onlyScope' => array_keys($before) === ['path_hash', 'sha256', 'patches']];
        continue;
    }
    if (($item['reason'] ?? '') === 'pre_wordpress_rewrite') {
        $component = $journal['components']['file.wordpress_rewrite'];
        $before = $component['before'] ?? [];
        $rewriteRepairs[$id] = $itemScope + ['priorFile' => $before['exists'] ?? null,
            'exactBlock' => ($before['block'] ?? '') === base64_encode($oldRewrite)];
        continue;
    }
    if (($item['reason'] ?? '') === 'pre_waf_import') {
        $component = $journal['components']['option.' . WafSettings::OPTION_NAME];
        $wafImports[$id] = $itemScope + ['fields' => $manifest['scope_option_fields'] ?? [],
            'leafKeys' => array_column($component['before']['fields'] ?? [], 'path')];
        continue;
    }
    if (($item['reason'] ?? '') === 'pre_lockdown_activation') {
        $activations[$id] = $itemScope + ['counts' => $manifest['scope_lockdown_targets'] ?? [],
            'managed' => array_keys($journal['components']['lockdown']['intent']['manifest']['setup_restore']['blocks'] ?? [])];
        continue;
    }
    if (($item['reason'] ?? '') === 'pre_lockdown_policy') {
        $component = $journal['components']['option.' . LockdownSettings::OPTION_NAME];
        $lockdownPoints[$id] = $itemScope + ['fields' => $manifest['scope_option_fields'] ?? [],
            'leafKeys' => array_column($component['before']['fields'] ?? [], 'path')];
        continue;
    }
    if (($item['reason'] ?? '') === 'pre_hardening_changes') {
        $component = $journal['components']['option.' . HardeningSettings::OPTION_NAME];
        $changes[$id] = $itemScope + ['fields' => $manifest['scope_option_fields'] ?? [],
            'leafKeys' => array_column($component['before']['fields'] ?? [], 'path')];
    } else {
        $points[$id] = $itemScope;
    }
    if (isset($manifest['scope_rate_backup'])) {
        if (($item['reason'] ?? '') === 'pre_hardening_changes') {
            $changes[$id]['rate'] = $manifest['scope_rate_backup'];
        } else {
            $points[$id]['rate'] = $manifest['scope_rate_backup'];
        }
    }
}
$hashes = [];
foreach ($targets as $name => $target) {
    if ($name !== 'config') { $hashes[$name] = is_file($target['path']) ? hash_file('sha256', $target['path']) : null; }
}
$settings = HardeningSettings::fromWordPress()->all();
$rate = RateLimitSettings::fromWordPress()->all();
$configBytes = file_get_contents($config);
echo wp_json_encode(['points' => $points, 'changes' => $changes, 'hashes' => $hashes,
    'lockdownPoints' => $lockdownPoints, 'lockdownState' => LockdownSettings::fromWordPress()->all(),
    'activations' => $activations, 'lockdownActive' => \ShieldX\Security\Lockdown::fromWordPress()->manifestExists(),
    'rootMode' => is_file($targets['root']['path']) ? (fileperms($targets['root']['path']) & 07777) : null,
    'rootWithLaterEdit' => is_file($originals . '.lockdown')
        && file_get_contents($targets['root']['path']) === file_get_contents($originals . '.lockdown') . $rootComment,
    'config' => Hardening::captureSetupFileState()['config']['state'],
    'later' => strpos(file_get_contents($config), $comment) !== false,
    'uploadsLaterOnly' => isset($targets['uploads']) && is_file($targets['uploads']['path']) && trim(file_get_contents($targets['uploads']['path'])) === '# Later uploads configuration.',
    'archives' => count(glob(\ShieldX\Storage\FileStorage::fromWordPress()->baseDir() . '/db-backups/*')),
    'settings' => hash('sha256', serialize($settings)),
    'settingFields' => array_intersect_key($settings, array_fill_keys(['generic_login_errors', 'block_author_scans', 'disable_file_edit'], true)),
    'rateFields' => array_intersect_key($rate, array_fill_keys(['request_limit', 'request_rate_mode', 'login_failure_limit'], true)),
    'waf' => hash('sha256', serialize(get_option(WafSettings::OPTION_NAME))),
    'wafImports' => $wafImports, 'wafState' => array_intersect_key(WafSettings::fromWordPress()->all(),
        ['temporary_rule_block_minutes' => true, 'anomaly_threshold_enabled' => true]),
    'rewriteRepairs' => $rewriteRepairs, 'rewriteHasPriorBlock' => is_file($rootFile) && strpos(file_get_contents($rootFile), $oldRewrite) !== false,
    'rewriteHasLaterEdit' => is_file($rootFile) && strpos(file_get_contents($rootFile), $laterRewriteComment) !== false,
    'configCleanups' => $configCleanups, 'configDigest' => hash('sha256', $configBytes), 'configMode' => fileperms($config) & 07777,
    'configSelected' => strpos($configBytes, $configRemovedLine) !== false, 'configNeighbor' => strpos($configBytes, $configRetainedLine) !== false,
    'configLater' => strpos($configBytes, $configLater) !== false,
    'permissionsPolicy' => $settings['response_headers']['permissions_policy'],
]);
`));
}

(async () => {
  let auth;
  let browser;
  try {
    const before = state('setup');
    auth = JSON.parse(php([authScript]));
    browser = await chromium.launch();
    const page = await browser.newPage();
    await page.context().addCookies([
      { name: auth.auth_name, value: auth.auth_value, domain: '127.0.0.1', path: '/wp-admin', httpOnly: true },
      { name: auth.logged_name, value: auth.logged_value, domain: '127.0.0.1', path: '/', httpOnly: true },
    ]);
    page.on('dialog', (dialog) => dialog.accept());
    const sandbox = [];
    page.on('request', (request) => {
      if (new URL(request.url()).pathname.includes('shieldx-config-check-')) { sandbox.push(request); }
    });
    await page.goto(origin + '/wp-admin/admin.php?page=shield-x-hardening');
    const form = page.locator('[data-shieldx-hardening-form]');
    const submitRateAction = async (rateId, label, expected) => {
      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup');
      const row = page.locator('#shieldx-rate-backup-' + rateId);
      const action = row.getByRole('button', { name: label }).locator('..');
      await action.locator('[name="targeted_confirm"]').evaluate((input) => { input.checked = true; });
      await action.evaluate((element) => element.requestSubmit());
      await page.waitForURL(expected, { timeout: 15000 });
    };
    await form.locator('[name="reapply_hardening_files"]').evaluate((input) => { input.checked = true; });
    await form.evaluate((element) => element.requestSubmit());
    await page.waitForURL(/shieldx_saved=1/, { timeout: 15000 });
    const saved = state('check');
    const id = Object.keys(saved.points).find((candidate) => !Object.prototype.hasOwnProperty.call(before.points, candidate));
    assert.ok(id, 'The save must create a file restore point.');
    assert.deepEqual(saved.points[id], { files: ['file.config'], db: false, ready: true });
    assert.notDeepEqual(saved.config, before.config);
    assert.deepEqual(saved.hashes, before.hashes);
    assert.equal(saved.archives, before.archives);
    assert.equal(saved.settings, before.settings);
    assert.equal(sandbox.length, 0);

    state('later');
    await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup-restore&shieldx_restore_view=' + id);
    await page.getByRole('heading', { name: 'Hardening file restore point' }).waitFor({ state: 'attached' });
    const restore = page.getByRole('button', { name: 'Restore hardening files' });
    await restore.evaluate((button) => button.form.requestSubmit(button));
    await page.getByText('Managed hardening files restored.', { exact: true }).waitFor({ timeout: 30000 });
    const restored = state('check');
    assert.deepEqual(restored.config, before.config);
    assert.equal(restored.later, true);
    assert.equal(restored.settings, before.settings);
    assert.equal(restored.archives, before.archives);
    assert.deepEqual(restored.hashes, before.hashes);
    console.log('PASS managed-file save and restore protect only wp-config.php rules and preserve later edits');

    state('require-remote');
    await page.goto(origin + '/wp-admin/admin.php?page=shield-x-hardening');
    await form.locator('[name="reapply_hardening_files"]').evaluate((input) => { input.checked = true; });
    await form.evaluate((element) => element.requestSubmit());
    await page.waitForURL(/shieldx_hardening_error=1/, { timeout: 15000 });
    assert.deepEqual(state('check'), restored);
    console.log('PASS required remote file backup failure leaves files and restore points unchanged');

    const interrupted = state('disconnect-after-write');
    await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup-restore&shieldx_restore_view=' + interrupted.id);
    const verify = page.getByRole('button', { name: 'Verify file backup' });
    await verify.evaluate((button) => button.form.requestSubmit(button));
    await page.getByRole('button', { name: 'Restore hardening files' }).waitFor({ state: 'attached' });
    const verified = state('check');
    assert.deepEqual(verified.points[interrupted.id], { files: ['file.config'], db: false, ready: true });
    assert.deepEqual(verified.config, saved.config);
    assert.equal(verified.later, true);
    console.log('PASS interrupted file write keeps its backup and can be verified from Backup');

    if (process.argv.includes('--settings')) {
      const toggle = async (name) => {
        await page.goto(origin + '/wp-admin/admin.php?page=shield-x-hardening');
        await form.locator(`[name="${name}"]`).evaluate((input) => { input.checked = !input.checked; });
        await form.evaluate((element) => element.requestSubmit());
        await page.waitForURL(/shieldx_saved=1/, { timeout: 15000 });
      };
      const restoreChanges = async (id) => {
        await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup-restore&shieldx_restore_view=' + id);
        await page.getByRole('heading', { name: 'Hardening restore point' }).waitFor({ state: 'attached' });
        const action = page.getByRole('button', { name: 'Restore Hardening changes' });
        await action.evaluate((button) => button.form.requestSubmit(button));
        await page.getByText('Hardening changes restored.', { exact: true }).waitFor({ timeout: 30000 });
      };
      const stored = state('check');
      await toggle('generic_login_errors');
      const optionSaved = state('check');
      const optionId = Object.keys(optionSaved.changes).find((id) => !Object.hasOwn(stored.changes, id));
      assert.deepEqual(optionSaved.changes[optionId], { files: [], db: false, ready: true,
        fields: ['generic_login_errors'], leafKeys: [['generic_login_errors']] });
      assert.equal(optionSaved.settingFields.generic_login_errors, !stored.settingFields.generic_login_errors);
      assert.equal(optionSaved.archives, stored.archives);
      assert.deepEqual(optionSaved.hashes, stored.hashes);
      assert.deepEqual(optionSaved.config, stored.config);
      const later = state('later-setting');
      await restoreChanges(optionId);
      const optionRestored = state('check');
      assert.equal(optionRestored.settingFields.generic_login_errors, stored.settingFields.generic_login_errors);
      assert.equal(optionRestored.settingFields.block_author_scans, later.settingFields.block_author_scans);
      assert.equal(sandbox.length, 0);
      console.log('PASS targeted runtime setting save and restore preserves a later field in the same option');

      await toggle('disable_file_edit');
      const mixed = state('check');
      const mixedId = Object.keys(mixed.changes).find((id) => !Object.hasOwn(optionRestored.changes, id));
      assert.deepEqual(mixed.changes[mixedId], { files: ['file.config'], db: false, ready: true,
        fields: ['disable_file_edit'], leafKeys: [['disable_file_edit']] });
      assert.equal(mixed.settingFields.disable_file_edit, !optionRestored.settingFields.disable_file_edit);
      assert.notDeepEqual(mixed.config, optionRestored.config);
      assert.deepEqual(mixed.hashes, optionRestored.hashes);
      assert.equal(mixed.archives, optionRestored.archives);
      await restoreChanges(mixedId);
      const mixedRestored = state('check');
      assert.deepEqual(mixedRestored.settingFields, optionRestored.settingFields);
      assert.deepEqual(mixedRestored.config, optionRestored.config);
      assert.equal(mixedRestored.archives, optionRestored.archives);
      assert.equal(sandbox.length, 0);
      console.log('PASS one targeted restore point covers a Hardening field and the managed wp-config.php block');

      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup-restore&shieldx_restore_view=' + optionId);
      await page.getByRole('button', { name: 'Restore Hardening changes' })
        .evaluate((button) => button.form.requestSubmit(button));
      await page.getByText('A setup field changed after the backup.', { exact: true }).waitFor({ timeout: 30000 });
      assert.deepEqual(state('check'), mixedRestored);
      console.log('PASS a conflicting Hardening field restore leaves settings and files unchanged');

      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-hardening');
      const concurrent = state('later-setting');
      await form.locator('[name="generic_login_errors"]').evaluate((input) => { input.checked = !input.checked; });
      await form.evaluate((element) => element.submit());
      await page.waitForURL(/shieldx_hardening_error=1/, { timeout: 15000 });
      assert.deepEqual(state('check'), concurrent);
      console.log('PASS a stale Hardening form cannot overwrite a concurrent edit');

      assert.deepEqual(state('missing-setting'), { changed: true, removed: true });
      console.log('PASS restoring a previously absent Hardening option removes the row created by the save');
    }

    if (process.argv.includes('--mixed-rate')) {
      const baseline = state('check');
      assert.equal(baseline.rateFields.request_rate_mode, 'log_only');
      const submitMixed = async (expected) => {
        await page.goto(origin + '/wp-admin/admin.php?page=shield-x-hardening');
        await form.locator('[name="disable_file_edit"]').evaluate((input) => { input.checked = !input.checked; });
        await form.locator('[name="request_limit"]').evaluate((input, value) => { input.value = String(value); },
          baseline.rateFields.request_limit + 1);
        await form.evaluate((element) => element.requestSubmit());
        await page.waitForURL(expected, { timeout: 15000 });
      };
      state('require-remote');
      await submitMixed(/shieldx_hardening_error=1/);
      assert.deepEqual(state('check'), baseline);
      state('local-backups');
      console.log('PASS required backup failure stops all three targets in a mixed save');

      await submitMixed(/shieldx_targeted_status=prepared/);
      const saved = state('check');
      const id = Object.keys(saved.changes).find((id) => !Object.hasOwn(baseline.changes, id));
      const change = saved.changes[id];
      const rateId = change.rate.restore_id;
      assert.match(rateId, /^target-/);
      assert.deepEqual(change, { files: ['file.config'], db: false, ready: true, fields: ['disable_file_edit'],
        leafKeys: [['disable_file_edit']], rate: { restore_id: rateId, fields: ['request_limit'] } });
      assert.equal(saved.rateFields.request_limit, baseline.rateFields.request_limit + 1);
      assert.equal(saved.settingFields.disable_file_edit, !baseline.settingFields.disable_file_edit);
      assert.equal(saved.archives, baseline.archives);
      assert.deepEqual(saved.hashes, baseline.hashes);
      assert.notDeepEqual(saved.config, baseline.config);
      assert.equal(sandbox.length, 0);

      const later = state('later-rate-field');
      state('later-setting');
      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup-restore&shieldx_restore_view=' + id);
      await page.getByRole('link', { name: 'Open related rate-limit backup' }).waitFor({ state: 'attached' });
      await page.getByText(rateId, { exact: true }).waitFor({ state: 'attached' });
      await page.getByRole('button', { name: 'Restore Hardening changes' }).evaluate((button) => button.form.requestSubmit(button));
      await page.getByText('Hardening changes restored.', { exact: true }).waitFor({ timeout: 30000 });

      await submitRateAction(rateId, 'Verify pending change', /shieldx_targeted_status=sealed/);
      await submitRateAction(rateId, 'Restore settings', /shieldx_targeted_status=restoring/);
      await submitRateAction(rateId, 'Verify pending change', /shieldx_targeted_status=restored/);
      const recovered = state('check');
      assert.equal(recovered.rateFields.request_limit, baseline.rateFields.request_limit);
      assert.equal(recovered.rateFields.login_failure_limit, later.rateFields.login_failure_limit);
      assert.equal(recovered.settingFields.disable_file_edit, baseline.settingFields.disable_file_edit);
      assert.equal(recovered.settingFields.block_author_scans, !baseline.settingFields.block_author_scans);
      assert.deepEqual(recovered.config, baseline.config);
      assert.deepEqual(recovered.hashes, baseline.hashes);
      assert.equal(recovered.archives, baseline.archives);
      assert.equal(sandbox.length, 0);
      console.log('PASS mixed rate, Hardening option, and config save and linked restores preserve unrelated edits without a database export');
    }

    if (process.argv.includes('--import')) {
      const initial = state('check');
      const imports = async (action, url) => {
        await page.goto(origin + '/wp-admin/admin.php?page=shield-x-system');
        const form = page.locator('form').filter({ has: page.locator('[name="action"][value="shieldx_import_settings"]') });
        await form.locator('[name="settings_import_json"]')
          .evaluate((input, json) => { input.value = json; }, JSON.stringify(state(action)));
        await form.evaluate((element) => element.requestSubmit());
        await page.waitForURL(url, { timeout: 15000 });
      };
      state('require-remote');
      await imports('import-hardening-and-waf-payload', /shieldx_import_error=1/);
      assert.deepEqual(state('check'), initial);
      state('local-backups');
      console.log('PASS a required Hardening backup failure stops the entire import before its WAF settings are saved');

      await imports('import-hardening-payload', /shieldx_imported=1/);
      const saved = state('check');
      const id = Object.keys(saved.changes).find((id) => !Object.hasOwn(initial.changes, id));
      assert.deepEqual(saved.changes[id], { files: [], db: false, ready: true,
        fields: ['response_headers.permissions_policy'], leafKeys: [['response_headers', 'permissions_policy']] });
      assert.equal(saved.permissionsPolicy, !initial.permissionsPolicy);
      assert.deepEqual(saved.hashes, initial.hashes);
      assert.equal(saved.archives, initial.archives);
      assert.equal(sandbox.length, 0);
      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup-restore&shieldx_restore_view=' + id);
      await page.getByRole('button', { name: 'Restore Hardening changes' }).evaluate((button) => button.form.requestSubmit(button));
      await page.getByText('Hardening changes restored.', { exact: true }).waitFor({ timeout: 30000 });
      assert.equal(state('check').permissionsPolicy, initial.permissionsPolicy);
      console.log('PASS signed Hardening import and restore capture only the changed response header field');

      const beforeMixed = state('check');
      await imports('import-hardening-and-rate-payload', /shieldx_targeted_status=prepared/);
      const mixed = state('check');
      const mixedId = Object.keys(mixed.changes).find((id) => !Object.hasOwn(beforeMixed.changes, id));
      const scope = mixed.changes[mixedId];
      assert.deepEqual(scope.fields, ['response_headers.permissions_policy']);
      assert.deepEqual(scope.rate.fields, ['request_limit']);
      assert.deepEqual(scope.files, []);
      assert.equal(scope.db, false);
      assert.equal(mixed.archives, initial.archives);
      assert.equal(mixed.rateFields.request_limit, beforeMixed.rateFields.request_limit + 1);
      assert.equal(mixed.permissionsPolicy, !beforeMixed.permissionsPolicy);
      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup-restore&shieldx_restore_view=' + mixedId);
      await page.getByRole('button', { name: 'Restore Hardening changes' }).evaluate((button) => button.form.requestSubmit(button));
      await page.getByText('Hardening changes restored.', { exact: true }).waitFor({ timeout: 30000 });
      await submitRateAction(scope.rate.restore_id, 'Verify pending change', /shieldx_targeted_status=sealed/);
      await submitRateAction(scope.rate.restore_id, 'Restore settings', /shieldx_targeted_status=restoring/);
      await submitRateAction(scope.rate.restore_id, 'Verify pending change', /shieldx_targeted_status=restored/);
      const afterMixed = state('check');
      assert.equal(afterMixed.rateFields.request_limit, beforeMixed.rateFields.request_limit);
      assert.equal(afterMixed.permissionsPolicy, beforeMixed.permissionsPolicy);
      assert.deepEqual(afterMixed.hashes, beforeMixed.hashes);
      assert.equal(afterMixed.archives, beforeMixed.archives);
      assert.equal(sandbox.length, 0);
      console.log('PASS mixed signed settings import links sparse Hardening and rate backups and restores both without files or a database export');
    }

    if (process.argv.includes('--lockdown-policy')) {
      const baseline = state('setup-lockdown-policy');
      const openPolicy = async () => {
        await page.goto(origin + '/wp-admin/admin.php?page=shield-x-lockdown');
        return page.getByRole('button', { name: 'Save policy', exact: true });
      };
      const submit = async (button, expected) => {
        await button.evaluate((element) => element.form.requestSubmit(element));
        await page.waitForURL(expected, { timeout: 15000 });
      };
      const edit = async (expected) => {
        const button = await openPolicy();
        await page.locator('[name="lockdown_allowlist"]').evaluate((input) => { input.value = 'wp-content/a'; });
        await submit(button, expected);
      };
      const restorePolicy = async (id) => {
        await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup-restore&shieldx_restore_view=' + id);
        await page.getByRole('heading', { name: 'Lockdown policy restore point' }).waitFor({ state: 'attached' });
        await page.getByRole('button', { name: 'Restore Lockdown policy' })
          .evaluate((element) => element.form.requestSubmit(element));
        await page.getByText('Lockdown policy restored.', { exact: true }).waitFor({ timeout: 30000 });
      };
      await submit(await openPolicy(), /shieldx_saved=1/);
      assert.deepEqual(state('check'), baseline);
      state('require-remote');
      await edit(/shieldx_lockdown_error=1/);
      assert.deepEqual(state('check'), baseline);
      state('local-backups');
      await edit(/shieldx_saved=1/);
      const saved = state('check');
      const id = Object.keys(saved.lockdownPoints).find((point) => !Object.hasOwn(baseline.lockdownPoints, point));
      assert.deepEqual(saved.lockdownPoints[id], { files: [], db: false, ready: true,
        fields: ['policy.allowlist'], leafKeys: [['policy', 'allowlist']] });
      assert.deepEqual(saved.lockdownState.policy.allowlist, ['wp-content/a']);
      assert.equal(saved.archives, baseline.archives);
      assert.deepEqual(saved.hashes, baseline.hashes);
      const later = state('later-lockdown-policy');
      await restorePolicy(id);
      const restored = state('check');
      assert.deepEqual(restored.lockdownState.policy.allowlist, baseline.lockdownState.policy.allowlist);
      assert.equal(restored.lockdownState.policy.no_exec_enabled, later.lockdownState.policy.no_exec_enabled);
      assert.equal(restored.archives, baseline.archives);
      assert.deepEqual(restored.hashes, baseline.hashes);
      console.log('PASS Lockdown policy save and restore capture only the changed allowlist and preserve a later policy edit');

      const stale = await openPolicy();
      const concurrent = state('later-lockdown-policy');
      await submit(stale, /shieldx_lockdown_error=1/);
      assert.deepEqual(state('check'), concurrent);
      console.log('PASS a stale Lockdown policy form cannot overwrite the concurrent edit');

      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-system');
      const importForm = page.locator('form').filter({ has: page.locator('[name="action"][value="shieldx_import_settings"]') });
      await importForm.locator('[name="settings_import_json"]')
        .evaluate((input, json) => { input.value = json; }, JSON.stringify(state('import-lockdown-payload')));
      await importForm.evaluate((element) => element.requestSubmit());
      await page.waitForURL(/shieldx_imported=1/, { timeout: 15000 });
      const imported = state('check');
      const importId = Object.keys(imported.lockdownPoints).find((point) => !Object.hasOwn(concurrent.lockdownPoints, point));
      assert.deepEqual(imported.lockdownState.policy.allowlist, ['wp-content/c']);
      assert.deepEqual(imported.lockdownPoints[importId].fields, ['policy.allowlist', 'last_action']);
      await restorePolicy(importId);
      assert.deepEqual(state('check').lockdownState, concurrent.lockdownState);
      console.log('PASS signed Lockdown policy import replaces the allowlist and restores its affected fields');

      state('opt-out');
      await edit(/shieldx_lockdown_warning=1/);
      await page.getByText('Automatic restore points are disabled. No automatic backup was made.').waitFor({ state: 'attached' });
      const unprotected = state('check');
      assert.deepEqual(unprotected.lockdownPoints, imported.lockdownPoints);
      assert.equal(unprotected.archives, baseline.archives);
      assert.deepEqual(unprotected.hashes, baseline.hashes);
      assert.deepEqual(unprotected.config, baseline.config);
      assert.equal(sandbox.length, 0);
      console.log('PASS Lockdown policy backup failure and administrator opt-out are surfaced without unrelated backups');

      const activated = state('empty-lockdown-activation');
      assert.deepEqual(activated.hashes, baseline.hashes);
      assert.deepEqual(activated.config, baseline.config);
      const duplicate = await openPolicy();
      await duplicate.evaluate((element) => {
        element.value = 'enable';
        const confirmation = document.createElement('input');
        confirmation.type = 'hidden';
        confirmation.name = 'lockdown_confirm';
        confirmation.value = '1';
        element.form.append(confirmation);
      });
      await submit(duplicate, /shieldx_lockdown_error=1/);
      await page.getByText('Lockdown is already applied. Revert it before applying a new lockdown policy.').waitFor({ state: 'attached' });
      assert.deepEqual(state('check'), activated);
      console.log('PASS an already-applied Lockdown activation creates no backup');
    }

    if (lockdownReapply || process.argv.includes('--lockdown-activation')) {
      const baseline = state('setup-lockdown-activation');
      const enable = async (expected) => {
        await page.goto(origin + '/wp-admin/admin.php?page=shield-x-lockdown');
        const enableButton = page.getByRole('button', { name: 'Enable Lockdown', exact: true });
        const checked = await enableButton.evaluate((button, reapply) => {
          if (reapply) button.value = 'reapply';
          for (const name of ['lockdown_directory_index_off', 'lockdown_confirm']) {
            const input = button.form.elements.namedItem(name);
            if (input) input.checked = true;
          }
          return new FormData(button.form).has('lockdown_confirm');
        }, lockdownReapply);
        assert.equal(checked, true, 'The confirmation must be part of the Lockdown form');
        await enableButton.evaluate((button) => button.form.requestSubmit(button));
        await page.waitForURL(expected, { timeout: 15000 });
      };
      state('require-remote');
      await enable(/shieldx_lockdown_error=1/);
      assert.deepEqual(state('check'), baseline);
      state('local-backups');
      await enable(/shieldx_lockdown_applied=1|shieldx_lockdown_error=1/);
      assert.equal(new URL(page.url()).searchParams.get('shieldx_lockdown_applied'), '1',
        (await page.locator('.notice-error p, [role="alert"]').allTextContents()).map((message) => message.trim()).join('\n'));
      const saved = state('check');
      const id = Object.keys(saved.activations).find((point) => !Object.hasOwn(baseline.activations, point));
      assert.deepEqual(saved.activations[id], { files: [], db: false, ready: true,
        counts: { rules: 1, permissions: 0, manifest: true }, managed: ['/var/www/html/.htaccess'] });
      assert.equal(saved.lockdownActive, true);
      assert.notEqual(saved.hashes.root, baseline.hashes.root);
      assert.equal(saved.rootMode, baseline.rootMode);
      assert.deepEqual({ ...saved.hashes, root: baseline.hashes.root }, baseline.hashes);
      assert.deepEqual(saved.config, baseline.config);
      assert.equal(saved.archives, baseline.archives);
      const later = state('later-lockdown-activation');
      const restore = async () => {
        await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup-restore&shieldx_restore_view=' + id);
        await page.getByRole('heading', { name: 'Lockdown activation restore point' }).waitFor({ state: 'attached' });
        await page.getByRole('button', { name: 'Restore Lockdown activation' }).evaluate((button) => button.form.requestSubmit(button));
      };
      const conflicting = state('conflict-lockdown-activation');
      await restore();
      await page.getByText('A setup field changed after the backup.', { exact: true }).waitFor({ timeout: 30000 });
      assert.deepEqual(state('check'), conflicting);
      state('clear-lockdown-conflict');
      await restore();
      await page.getByText('Lockdown activation restored.', { exact: true }).waitFor({ timeout: 30000 });
      const restored = state('check');
      assert.equal(restored.lockdownActive, false);
      assert.equal(restored.rootWithLaterEdit, true);
      assert.equal(restored.rootMode, later.rootMode);
      assert.deepEqual(restored.lockdownState, { ...baseline.lockdownState,
        policy: { ...baseline.lockdownState.policy, allowlist: later.lockdownState.policy.allowlist } });
      assert.equal(restored.archives, baseline.archives);
      console.log('PASS Lockdown ' + (lockdownReapply ? 'reapply from an inactive state' : 'activation')
        + ' protects only affected settings and the root rule, preserves later edits, and stops if its required backup is unavailable');
    }

    if (process.argv.includes('--waf-import')) {
      const baseline = state('local-backups');
      const wafImport = async (payload, expected) => {
        await page.goto(origin + '/wp-admin/admin.php?page=shield-x-system');
        const importForm = page.locator('form').filter({ has: page.locator('[name="action"][value="shieldx_import_settings"]') });
        await importForm.locator('[name="settings_import_json"]')
          .evaluate((input, json) => { input.value = json; }, JSON.stringify(state(payload)));
        await importForm.evaluate((element) => element.requestSubmit());
        await page.waitForURL(expected, { timeout: 15000 });
      };
      state('require-remote');
      await wafImport('import-unchanged-waf-payload', /shieldx_imported=1/);
      await wafImport('import-waf-payload', /shieldx_import_error=1/);
      assert.deepEqual(state('check'), baseline);
      state('local-backups');
      await wafImport('import-waf-payload', /shieldx_imported=1/);
      const saved = state('check');
      const id = Object.keys(saved.wafImports).find((point) => !Object.hasOwn(baseline.wafImports, point));
      assert.deepEqual(saved.wafImports[id], { files: [], db: false, ready: true,
        fields: ['temporary_rule_block_minutes'], leafKeys: [['temporary_rule_block_minutes']] });
      assert.notEqual(saved.wafState.temporary_rule_block_minutes, baseline.wafState.temporary_rule_block_minutes);
      const later = state('later-waf-import');
      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup-restore&shieldx_restore_view=' + id);
      await page.getByRole('heading', { name: 'WAF import restore point' }).waitFor({ state: 'attached' });
      await page.getByRole('button', { name: 'Restore WAF settings' }).evaluate((button) => button.form.requestSubmit(button));
      await page.getByText('Imported WAF settings restored.', { exact: true }).waitFor({ timeout: 30000 });
      const restored = state('check');
      assert.equal(restored.wafState.temporary_rule_block_minutes, baseline.wafState.temporary_rule_block_minutes);
      assert.equal(restored.wafState.anomaly_threshold_enabled, later.wafState.anomaly_threshold_enabled);
      assert.equal(restored.archives, baseline.archives);
      assert.deepEqual(restored.hashes, baseline.hashes);
      assert.deepEqual(restored.config, baseline.config);
      state('opt-out');
      await wafImport('import-waf-payload', /shieldx_targeted_status=waf_import_unprotected/);
      await page.getByText('WAF settings were imported without an automatic backup because restore points are disabled.').waitFor({ state: 'attached' });
      assert.deepEqual(state('check').wafImports, restored.wafImports);
      console.log('PASS a WAF import backs up only changed WAF fields, preserves later edits, skips no-op and opt-out backups, and stops on required backup failure');
    }

    if (configFixture) {
      assert.deepEqual(state('validate-config-publication-safety'), { rejected: 4, differentDeviceRejected: true });
      state('local-backups');
      const seeded = state('seed-config-cleanup');
      const openCleanup = async () => {
        await page.goto(origin + '/wp-admin/admin.php?page=shield-x-scan&shieldx_protected_file=wp-config.php');
        const form = page.locator('form.shieldx-config-cleanup-form');
        const selected = form.getByText('Fixture reports base64_decode( as scanner evidence.', { exact: false });
        await selected.waitFor({ state: 'attached' });
        const protectedLine = form.locator('label').filter({ hasText: 'Fixture bootstrap DB_PASSWORD must stay' });
        assert.equal(await protectedLine.locator('input').isDisabled(), true);
        await form.locator('[name="cleanup_lines[]"]').evaluateAll((checkboxes) => {
          for (const checkbox of checkboxes) checkbox.checked = checkbox.closest('label').textContent.includes('Fixture reports base64_decode(');
        });
        return form;
      };
      const submitCleanup = async (form, expected) => {
        await form.evaluate((element) => element.requestSubmit());
        await page.waitForURL(expected, { timeout: 30000 });
        await page.waitForLoadState('domcontentloaded');
      };
      const restoreCleanup = async (id, message) => {
        await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup-restore&shieldx_restore_view=' + id);
        const restore = page.getByRole('button', { name: 'Restore removed configuration lines', exact: true });
        await restore.evaluate((button) => button.form.requestSubmit(button));
        await page.getByText(message, { exact: true }).waitFor({ timeout: 30000 });
      };
      const stale = await openCleanup();
      const changed = state('later-config-cleanup');
      await submitCleanup(stale, /shieldx_scan_action_error=1/);
      assert.deepEqual(state('check'), changed);
      state('require-remote');
      await submitCleanup(await openCleanup(), /shieldx_scan_action_error=1/);
      assert.deepEqual(state('check'), changed);
      state('local-backups');
      await submitCleanup(await openCleanup(), /shieldx_config_cleaned=1|shieldx_scan_action_error=1/);
      assert.equal(new URL(page.url()).searchParams.get('shieldx_config_cleaned'), '1',
        (await page.locator('.notice-error p, [role="alert"]').allTextContents()).join('\n'));
      const cleaned = state('check');
      const id = Object.keys(cleaned.configCleanups).find((point) => !Object.hasOwn(seeded.configCleanups, point));
      assert.deepEqual(cleaned.configCleanups[id], { files: ['file.config_cleanup'], db: false, ready: true, exactLines: true, onlyScope: true });
      assert.equal(cleaned.configSelected, false);
      assert.equal(cleaned.configNeighbor, true);
      assert.deepEqual(cleaned.hashes, changed.hashes);
      assert.equal(cleaned.archives, changed.archives);

      const later = state('later-config-cleanup');
      const conflict = state('conflict-config-cleanup');
      await restoreCleanup(id, 'A saved configuration line conflicts with later edits.');
      assert.deepEqual(state('check'), conflict);
      state('clear-config-cleanup-conflict');
      await restoreCleanup(id, 'Selected WordPress configuration lines restored.');
      const restored = state('check');
      assert.equal(restored.configSelected, true);
      assert.equal(restored.configNeighbor, true);
      assert.equal(restored.configLater, true);
      assert.equal(restored.configMode, later.configMode);
      assert.deepEqual(restored.hashes, changed.hashes);
      assert.equal(restored.archives, changed.archives);
      state('opt-out');
      await submitCleanup(await openCleanup(), /shieldx_targeted_status=config_cleanup_unprotected/);
      await page.getByText('Automatic restore points are disabled. No automatic backup was made.', { exact: false }).first().waitFor({ state: 'attached' });
      assert.deepEqual(state('check').configCleanups, restored.configCleanups);
      console.log('PASS guided configuration cleanup protects only selected lines, preserves later edits, rejects conflicts, and honors backup policy');
    }

    if (process.argv.includes('--rewrite-repair')) {
      const baseline = state('setup-wordpress-rewrite');
      const repair = async (expected) => {
        await page.goto(origin + '/wp-admin/admin.php?page=shield-x-scan&shieldx_protected_file=.htaccess');
        const button = page.getByRole('button', { name: 'Repair WordPress rewrite block', exact: true });
        await button.evaluate((element) => element.form.requestSubmit(element));
        await page.waitForURL(expected, { timeout: 30000 });
        await page.waitForLoadState('domcontentloaded');
      };
      const restore = async (id, message) => {
        await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup-restore&shieldx_restore_view=' + id);
        await page.getByRole('heading', { name: 'WordPress rewrite restore point' }).waitFor({ state: 'attached' });
        await page.getByRole('button', { name: 'Restore WordPress rewrite rules' }).evaluate((button) => button.form.requestSubmit(button));
        await page.getByText(message, { exact: true }).waitFor({ timeout: 30000 });
      };
      state('require-remote');
      await repair(/shieldx_scan_action_error=1/);
      assert.deepEqual(state('check'), baseline);
      state('local-backups');
      await repair(/shieldx_htaccess_repaired=1|shieldx_scan_action_error=1/);
      assert.equal(new URL(page.url()).searchParams.get('shieldx_htaccess_repaired'), '1',
        (await page.locator('.notice-error p, [role="alert"]').allTextContents()).join('\n'));
      const saved = state('check');
      const id = Object.keys(saved.rewriteRepairs).find((point) => !Object.hasOwn(baseline.rewriteRepairs, point));
      assert.deepEqual(saved.rewriteRepairs[id], { files: ['file.wordpress_rewrite'], db: false, ready: true, priorFile: true, exactBlock: true });
      assert.equal(saved.rewriteHasPriorBlock, false);
      assert.deepEqual(saved.config, baseline.config);
      assert.equal(saved.archives, baseline.archives);
      await repair(/shieldx_targeted_status=rewrite_repair_unchanged/);
      assert.deepEqual(state('check'), saved);
      const later = state('later-wordpress-rewrite');
      const conflicting = state('conflict-wordpress-rewrite');
      await restore(id, 'The WordPress rewrite block changed after the backup.');
      assert.deepEqual(state('check'), conflicting);
      state('clear-wordpress-rewrite-conflict');
      await restore(id, 'WordPress rewrite rules restored.');
      const restored = state('check');
      assert.equal(restored.rewriteHasPriorBlock, true);
      assert.equal(restored.rewriteHasLaterEdit, true);
      assert.equal(restored.rootMode, later.rootMode);
      assert.equal(restored.archives, baseline.archives);

      const missing = state('missing-wordpress-rewrite');
      assert.equal(missing.hashes.root, null);
      await repair(/shieldx_htaccess_repaired=1/);
      const created = state('check');
      const createdId = Object.keys(created.rewriteRepairs).find((point) => !Object.hasOwn(missing.rewriteRepairs, point));
      assert.equal(created.rewriteRepairs[createdId].priorFile, false);
      await restore(createdId, 'WordPress rewrite rules restored.');
      assert.equal(state('check').hashes.root, null);
      state('opt-out');
      await repair(/shieldx_targeted_status=rewrite_repair_unprotected/);
      await page.getByText('Automatic restore points are disabled. No automatic backup was made.', { exact: false }).first().waitFor({ state: 'attached' });
      assert.deepEqual(state('check').rewriteRepairs, created.rewriteRepairs);
      const interrupted = state('prepare-interrupted-wordpress-rewrite');
      const beforeVerification = state('check');
      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup-restore&shieldx_restore_view=' + interrupted.id);
      await page.getByRole('button', { name: 'Verify rewrite backup' }).evaluate((button) => button.form.requestSubmit(button));
      await page.getByText('The interrupted save left the protected scope unchanged.', { exact: true }).waitFor({ timeout: 30000 });
      const verified = state('check');
      assert.equal(verified.rewriteRepairs[interrupted.id].ready, true);
      assert.deepEqual(verified.hashes, beforeVerification.hashes);
      console.log('PASS rewrite repair captures only the WordPress block, preserves later edits, restores a newly created file, and surfaces backup policy');
    }

    if (process.argv.includes('--uploads')) {
      const missing = state('missing-uploads');
      assert.equal(missing.hashes.uploads, null);
      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-hardening');
      await form.locator('[name="reapply_hardening_files"]').evaluate((input) => { input.checked = true; });
      const preflight = page.waitForResponse((response) => (response.request().postData() || '').includes('shieldx_prepare_hardening_preflight'));
      await form.evaluate((element) => element.requestSubmit());
      const prepared = await (await preflight).json();
      assert.deepEqual(prepared.data.probes.map((probe) => probe.label), ['data']);
      await page.waitForURL(/shieldx_saved=1/, { timeout: 15000 });
      const uploaded = state('check');
      const uploadsId = Object.keys(uploaded.points).find((candidate) => !Object.prototype.hasOwnProperty.call(missing.points, candidate));
      assert.deepEqual(uploaded.points[uploadsId], { files: ['file.uploads'], db: false, ready: true });
      assert.equal(uploaded.hashes.root, missing.hashes.root);
      assert.equal(uploaded.archives, missing.archives);
      state('later-uploads');
      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup-restore&shieldx_restore_view=' + uploadsId);
      await restore.evaluate((button) => button.form.requestSubmit(button));
      await page.getByText('Managed hardening files restored.', { exact: true }).waitFor({ timeout: 30000 });
      const restoredUploads = state('check');
      assert.equal(restoredUploads.uploadsLaterOnly, true);
      assert.equal(restoredUploads.hashes.root, missing.hashes.root);
      assert.equal(restoredUploads.archives, missing.archives);
      console.log('PASS missing uploads file is backed up and restored without erasing later unrelated rules');
    }
  } finally {
    try { if (browser) { await browser.close(); } }
    finally {
      try { if (auth) { php([authScript, 'cleanup'], auth.token); } }
      finally { state('cleanup'); }
    }
  }
})().catch((error) => { console.error(error.message); process.exitCode = 1; });
