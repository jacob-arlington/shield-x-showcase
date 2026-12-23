const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { chromium } = require('playwright');

const container = 'shieldxcas57verify20261201-wordpress-1';
const origin = 'http://127.0.0.1:18098';
const storage = '/var/www/shield-x-autoload-fixture';
const muPlugin = '/var/www/html/wp-content/mu-plugins/shieldx-autoload-fixture.php';
const authScript = '/var/www/html/wp-content/shield-x-fixtures/browser-remote-auth.php';
const threatId = 'sx-' + 'f'.repeat(23) + '1';
const optionName = 'cache_shieldx_autoload_fixture';

function run(args, input) {
  return execFileSync('docker', ['exec', '-i', ...args], { encoding: 'utf8', input, timeout: 30000 });
}

function php(args, input) {
  return run(['--user', 'www-data', container, 'php', ...args], input);
}

function state(action) {
  return JSON.parse(php([], String.raw`<?php
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';
if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== '${origin}' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== '${storage}' || defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')) {
    throw new RuntimeException('Disposable database autoload fixture required.');
}
$name = '${optionName}';
$id = '${threatId}';
$table = $wpdb->prefix . 'shieldx_threats';
$policy = \ShieldX\Maintenance\RestorePointSettings::OPTION_NAME;
$locations = \ShieldX\Maintenance\BackupStorageSettings::OPTION_NAME;
$saved = '${storage}/fixture-options.json';
$action = '${action}';
if ($action === 'setup') {
    if (get_option($name, null) !== null || (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$table} WHERE threat_id=%s", $id)) !== 0) {
        throw new RuntimeException('Fixture resources already exist.');
    }
    $snapshot = [$policy => get_option($policy, null), $locations => get_option($locations, null)];
    if (file_put_contents($saved, wp_json_encode($snapshot)) === false || !chmod($saved, 0600)) {
        throw new RuntimeException('Could not snapshot the fixture settings.');
    }
    add_option($name, str_repeat('autoload-fixture-before/', 32768), '', true);
    \ShieldX\Scanner\ScanRepository::fromWordPress()->upsertIssue([
        'threat_id' => $id, 'rule_id' => 'SX-DB-OPTION-001', 'type' => 'database_autoload_option',
        'severity' => 'medium', 'description' => 'Disposable large autoload test option.', 'affected_path' => 'db:options:' . $name,
    ]);
    update_option($policy, ['enabled' => true, 'include_database' => true], false);
    update_option($locations, ['mode' => 'local'], false);
    \ShieldX\Storage\FileStorage::fromWordPress()->ensure();
} elseif ($action === 'cleanup') {
    if (is_file($saved)) {
        $snapshot = json_decode(file_get_contents($saved), true);
        foreach ($snapshot as $key => $value) {
            if ($value === null) { delete_option($key); }
            else { update_option($key, $value, false); }
        }
        $wpdb->delete($table, ['threat_id' => $id]);
        delete_option($name);
    }
    echo '{}';
    exit;
} elseif ($action === 'remote') {
    update_option($locations, ['mode' => 'google'], false);
} elseif ($action === 'local') {
    update_option($locations, ['mode' => 'local'], false);
} elseif ($action === 'opt-out') {
    update_option($policy, ['enabled' => false], false);
} elseif ($action === 'unrelated-and-conflict') {
    $wpdb->update($wpdb->options, ['option_value' => str_repeat('autoload-fixture-after/', 32768)], ['option_name' => $name]);
    $wpdb->update($table, ['status' => 'ignored'], ['threat_id' => $id]);
} elseif ($action === 'remove-conflict') {
    $wpdb->update($table, ['status' => 'resolved'], ['threat_id' => $id]);
}
$option = $wpdb->get_row($wpdb->prepare("SELECT autoload, option_value FROM {$wpdb->options} WHERE option_name = %s", $name), ARRAY_A);
$finding = $wpdb->get_row($wpdb->prepare("SELECT status, resolved_at FROM {$table} WHERE threat_id = %s", $id), ARRAY_A);
$backups = \ShieldX\Scanner\DatabaseRemediation::fromWordPress()->recentBackups(8);
$receipt = null;
if ($backups) {
    $latest = $backups[0];
    $raw = file_get_contents('${storage}/db-backups/' . $latest['backup_id'] . '.json');
    $document = json_decode($raw, true);
    $receipt = [
        'format' => $document['format'] ?? '', 'has_ciphertext' => !empty($document['scope']),
        'leaks_value' => strpos($raw, 'autoload-fixture-before') !== false || strpos($raw, 'option_value') !== false,
        'status' => $latest['scope_status'] ?? '', 'fields' => $latest['scope_fields'] ?? [],
    ];
}
echo wp_json_encode(['autoload' => $option['autoload'] ?? null, 'value' => hash('sha256', (string) ($option['option_value'] ?? '')),
    'finding' => $finding, 'receipt' => $receipt, 'backupCount' => count($backups),
    'fullArchives' => count(glob('${storage}/db-backups/*.zip') ?: []),
    'restorePoints' => count(glob('${storage}/restore-points/restore-*') ?: []),
]);
`));
}

(async () => {
  run([container, 'test', '!', '-e', muPlugin]);
  run([container, 'test', '!', '-e', storage]);
  run([container, 'install', '-d', '-m', '0700', '-o', 'www-data', storage]);
  let auth;
  let browser;
  try {
    run([container, 'tee', muPlugin], "<?php\ndefine('SHIELDX_STORAGE_DIR', '" + storage + "');\n");
    const initial = state('setup');
    assert.equal(initial.finding.status, 'active');
    assert.equal(initial.receipt, null);
    auth = JSON.parse(php([authScript]));
    browser = await chromium.launch({ headless: true });
    const page = await browser.newPage();
    await page.context().addCookies([
      { name: auth.auth_name, value: auth.auth_value, domain: '127.0.0.1', path: '/wp-admin', httpOnly: true },
      { name: auth.logged_name, value: auth.logged_value, domain: '127.0.0.1', path: '/', httpOnly: true },
    ]);
    const disable = async (result) => {
      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-scan&shieldx_db_review=' + threatId);
      await page.locator('.shieldx-db-review').getByRole('button', { name: 'Disable autoload' })
        .evaluate((button) => button.form.submit());
      await page.waitForURL(result, { timeout: 15000 });
    };
    const restore = async (result) => {
      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup');
      const item = page.locator('.shieldx-remediation-item--db').filter({ hasText: 'db:options:' + optionName });
      await item.locator('form').evaluate((element) => element.submit());
      await page.waitForURL(result, { timeout: 15000 });
    };

    state('remote');
    await disable(/shieldx_scan_action_error=1/);
    assert.deepEqual(state('check'), initial);
    state('local');
    const directory = storage + '/db-backups';
    run([container, 'chmod', '0555', directory]);
    try {
      await disable(/shieldx_scan_action_error=1/);
      assert.deepEqual(state('check'), initial);
    } finally {
      run([container, 'chmod', '0700', directory]);
    }
    await disable(/shieldx_db_remediated=1/);
    const applied = state('check');
    assert.equal(applied.autoload, 'no');
    assert.equal(applied.value, initial.value);
    assert.equal(applied.finding.status, 'resolved');
    assert.deepEqual(applied.receipt, { format: 'shieldx-db-autoload-v1', has_ciphertext: true, leaks_value: false,
      status: 'ready', fields: ['autoload', 'finding.status', 'finding.resolved_at'] });
    assert.equal(applied.fullArchives, 0);
    assert.equal(applied.restorePoints, 0);
    console.log('PASS database scanner autoload repair records only the changed option field and finding fields');

    const conflict = state('unrelated-and-conflict');
    await restore(/shieldx_scan_action_error=1/);
    assert.deepEqual(state('check'), conflict);
    state('remove-conflict');
    await restore(/shieldx_db_restored=1/);
    const restored = state('check');
    assert.equal(restored.autoload, initial.autoload);
    assert.equal(restored.value, conflict.value);
    assert.notEqual(restored.value, initial.value);
    assert.deepEqual(restored.finding, initial.finding);
    assert.equal(restored.receipt.status, 'restored');
    assert.equal(restored.fullArchives, 0);
    assert.equal(restored.restorePoints, 0);
    console.log('PASS restore rejects a conflicting scanner edit and preserves a later option value');

    state('opt-out');
    await disable(/shieldx_db_remediated=1/);
    await page.getByText('Autoload was disabled without an automatic backup because restore points were disabled.').waitFor();
    const optOut = state('check');
    assert.equal(optOut.autoload, 'no');
    assert.equal(optOut.backupCount, restored.backupCount);
    console.log('PASS autoload remediation honors the administrator opt-out and reports it');
  } finally {
    if (browser) { await browser.close(); }
    try { if (auth) { php([authScript, 'cleanup'], auth.token); } }
    finally {
      try { state('cleanup'); }
      finally {
        run([container, 'rm', '-f', muPlugin]);
        run([container, 'rm', '-rf', storage]);
      }
    }
  }
})().catch((error) => {
  process.stderr.write(error.stack + '\n');
  process.exitCode = 1;
});
