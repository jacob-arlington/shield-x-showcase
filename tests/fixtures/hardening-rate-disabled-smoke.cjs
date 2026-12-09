const { chromium } = require('playwright');
const { execFileSync } = require('child_process');

const container = 'shieldxcas57verify20261201-wordpress-1';
const origin = 'http://127.0.0.1:18098';
const fixture = '/var/www/html/wp-content/shield-x-fixtures/';

function php(args, input) {
  return execFileSync('docker', ['exec', '-i', '--user', 'www-data', container, 'php', ...args], {
    encoding: 'utf8', input, timeout: 30000
  });
}

function query(operation, input) {
  return JSON.parse(php([], String.raw`<?php
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';
if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== '${origin}' || defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')) {
    throw new RuntimeException('Disposable WordPress without experimental flags required.');
}
$names = [\ShieldX\Maintenance\RestorePointSettings::OPTION_NAME, \ShieldX\Security\RateLimitSettings::OPTION_NAME,
    \ShieldX\Maintenance\BackupStorageSettings::OPTION_NAME];
global $wpdb;
$rows = [];
foreach ($names as $name) {
    $rows[$name] = $wpdb->get_row($wpdb->prepare("SELECT option_value, autoload FROM {$wpdb->options} WHERE option_name = %s", $name), ARRAY_A);
}
$settings = \ShieldX\Security\RateLimitSettings::fromWordPress()->all();
if ($settings['request_rate_mode'] !== 'log_only') { throw new RuntimeException('Log-only fixture required.'); }
if ('${operation}' === 'edit-unrelated') {
    $settings['login_failure_limit'] = $settings['login_failure_limit'] === 19 ? 18 : 19;
    \ShieldX\Security\RateLimitSettings::fromWordPress()->save($settings);
}
if ('${operation}' === 'edit-same') {
    $settings['request_limit'] += 3;
    \ShieldX\Security\RateLimitSettings::fromWordPress()->save($settings);
}
if ('${operation}' === 'require-remote') {
    update_option($names[2], ['mode' => 'google'], false);
}
if ('${operation}' === 'rate-import-payload') {
    wp_set_current_user(1);
    $payload = ['product' => 'SHIELD-X', 'type' => 'settings_export', 'settings' => [
        'rate_limit' => ['request_limit' => $settings['request_limit'] + 1],
    ]];
    $sign = new ReflectionMethod(\ShieldX\Core\SettingsPortability::class, 'signatureFor');
    $sign->setAccessible(true);
    $payload['signature'] = $sign->invoke(null, $payload);
    echo wp_json_encode($payload);
    exit;
}
$hardening = \ShieldX\Security\HardeningSettings::OPTION_NAME;
if ('${operation}' === 'disable') {
    $policy = get_option($names[0], []);
    $policy['enabled'] = false;
    update_option($names[0], $policy, false);
}
if ('${operation}' === 'import-unchanged') {
    if (\ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->usesGoogle()) { throw new RuntimeException('Local-only backup fixture required.'); }
    $policy = get_option($names[0], []);
    $policy['enabled'] = true;
    update_option($names[0], $policy, false);
    wp_set_current_user(1);
    $payload = ['product' => 'SHIELD-X', 'type' => 'settings_export', 'settings' => [
        'hardening' => ['hide_wordpress_signature' => \ShieldX\Security\HardeningSettings::fromWordPress()->hideWordPressSignature()],
    ]];
    $sign = new ReflectionMethod(\ShieldX\Core\SettingsPortability::class, 'signatureFor');
    $sign->setAccessible(true);
    $payload['signature'] = $sign->invoke(null, $payload);
    $action = 'shieldx_import_settings';
    $result = \ShieldX\Core\SettingsPortability::import(wp_json_encode($payload), 'merge', $action, wp_create_nonce($action));
    if (empty($result['ok'])) { throw new RuntimeException($result['message'] ?? 'No-op settings import failed.'); }
}
if ('${operation}' === 'restore') {
    $originals = json_decode(base64_decode('${input || ''}', true), true, 512, JSON_THROW_ON_ERROR);
    foreach ($names as $name) {
        $original = $originals[$name];
        if ($original === null) { $wpdb->delete($wpdb->options, ['option_name' => $name]); }
        else { $wpdb->replace($wpdb->options, ['option_name' => $name] + $original); }
        wp_cache_delete($name, 'options');
    }
    wp_cache_delete('alloptions', 'options');
    wp_cache_delete('notoptions', 'options');
}
$paths = [ABSPATH . '.htaccess', ABSPATH . 'wp-config.php', WP_CONTENT_DIR . '/uploads/.htaccess'];
$snapshots = \ShieldX\Storage\FileStorage::fromWordPress()->baseDir();
echo wp_json_encode(['rows' => $rows, 'settings' => $settings,
    'hardening' => get_option($hardening),
    'files' => array_map(static function ($path) { return is_file($path) ? hash_file('sha256', $path) : null; }, $paths),
    'backups' => [glob($snapshots . '/restore-points/restore-*'), glob($snapshots . '/db-backups/*')],
    'targeted' => ${process.argv.includes('--targeted') ? String.raw`\ShieldX\Maintenance\TargetedOptionBackup::fromWordPress()->catalog(null, 50)` : '[]'},
]);
`));
}

(async () => {
  const baseline = query('disable');
  let browser;
  let auth;
  try {
    auth = JSON.parse(php([fixture + 'browser-remote-auth.php']));
    browser = await chromium.launch();
    const context = await browser.newContext();
    await context.addCookies([
      { name: auth.auth_name, value: auth.auth_value, domain: '127.0.0.1', path: '/wp-admin', httpOnly: true },
      { name: auth.logged_name, value: auth.logged_value, domain: '127.0.0.1', path: '/', httpOnly: true }
    ]);
    const page = await context.newPage();
    const probes = [];
    page.on('request', (request) => {
      if (/shieldx[^/]*(?:sandbox|probe)|(?:sandbox|probe)[^/]*shieldx/i.test(new URL(request.url()).pathname)) { probes.push(request); }
    });
    await page.goto(origin + '/wp-admin/admin.php?page=shield-x-hardening');
    await page.locator('[data-shieldx-hardening-preflight-ready="1"]').waitFor({ state: 'attached' });
    const rate = page.locator('[name="request_limit"]');
    if (!await rate.isVisible()) { await page.getByRole('heading', { name: 'Rate Limiting' }).click(); }
    await rate.fill(String(baseline.settings.request_limit + 1));
    await page.getByRole('button', { name: 'Save hardening settings' }).click();
    await page.getByText('Rate-limit settings were saved without an automatic backup because restore points are disabled.').waitFor({ timeout: 15000 });
    const saved = query('check');
    const expected = { ...baseline.settings, request_limit: baseline.settings.request_limit + 1 };
    if (probes.length || JSON.stringify(saved.settings) !== JSON.stringify(expected)
        || ['files', 'backups', 'hardening'].some((key) => JSON.stringify(saved[key]) !== JSON.stringify(baseline[key]))) {
      throw new Error('The rate-only save changed an unrelated setting, file or backup, or issued a browser probe.');
    }
    process.stdout.write('PASS rate-only save honors disabled automatic backups without a server-rule probe\n');
    const unchangedImport = query('import-unchanged');
    if (['settings', 'files', 'backups', 'hardening'].some((key) => JSON.stringify(unchangedImport[key]) !== JSON.stringify(saved[key]))) {
      throw new Error('An unchanged hardening import rewrote a setting or file, or created a backup.');
    }
    process.stdout.write('PASS unchanged Hardening import creates no backup with automatic backups enabled\n');

    await page.goto(origin + '/wp-admin/admin.php?page=shield-x-hardening');
    await page.locator('[data-shieldx-hardening-preflight-ready="1"]').waitFor({ state: 'attached' });
    const reapply = page.getByRole('checkbox', { name: 'Reapply server rules and the file editor restriction' });
    if (await reapply.isChecked()) { throw new Error('Reapplying files requires an explicit choice.'); }
    await page.locator('[data-shieldx-hardening-form]').evaluate((form) => form.requestSubmit());
    await page.waitForURL(/shieldx_saved=1/, { timeout: 15000 });
    const unchangedSave = query('check');
    if (probes.length || ['settings', 'files', 'backups', 'hardening'].some((key) => JSON.stringify(unchangedSave[key]) !== JSON.stringify(saved[key]))) {
      throw new Error('An unchanged Hardening save ran a probe, wrote a file, or created a backup.');
    }
    process.stdout.write('PASS unchanged Hardening save creates no backup with automatic backups enabled\n');

    if (process.argv.includes('--reapply')) {
      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-hardening');
      const form = page.locator('[data-shieldx-hardening-form]');
      await form.locator('[name="reapply_hardening_files"]').evaluate((input) => { input.checked = true; });
      await form.evaluate((element) => element.requestSubmit());
      await page.waitForURL(/shieldx_saved=1/, { timeout: 15000 });
      const reapplied = query('check');
      if (probes.length || ['settings', 'files', 'backups', 'hardening'].some((key) => JSON.stringify(reapplied[key]) !== JSON.stringify(unchangedSave[key]))) {
        throw new Error('Reapplying current rules ran a probe, wrote a file, or created a backup.');
      }
      process.stdout.write('PASS reapplying already-current file rules runs no probe and creates no backup\n');
    }

    if (process.argv.includes('--targeted')) {
      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-hardening');
      await page.locator('[data-shieldx-hardening-preflight-ready="1"]').waitFor({ state: 'attached' });
      if (process.argv.includes('--reapply')) {
        await page.locator('[name="reapply_hardening_files"]').evaluate((input) => { input.checked = true; });
      }
      const rate = page.locator('[name="request_limit"]');
      await rate.evaluate((input, limit) => {
        input.value = String(limit);
      }, saved.settings.request_limit + 1);
      const saveStarted = performance.now();
      await page.locator('[data-shieldx-hardening-form]').evaluate((form) => form.requestSubmit());
      await page.waitForURL(/shieldx_targeted_status=prepared/, { timeout: 15000 });
      const saveSeconds = (performance.now() - saveStarted) / 1000;
      const scoped = query('check');
      const id = scoped.targeted.find((receipt) => !unchangedSave.targeted.some((old) => old.restore_id === receipt.restore_id));
      if (!id || id.status !== 'prepared' || JSON.stringify(id.targets.map((field) => field.path)) !== JSON.stringify([['request_limit']])
          || scoped.settings.request_limit !== saved.settings.request_limit + 1
          || probes.length || ['files', 'backups', 'hardening'].some((key) => JSON.stringify(scoped[key]) !== JSON.stringify(saved[key]))) {
        throw new Error('A protected rate-only save did not produce exactly one field backup or altered unrelated state.');
      }

      const submitAction = async (receiptId, label, expectedUrl) => {
        await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup');
        const row = page.locator('.shieldx-restore-point-row').filter({ hasText: receiptId });
        const button = row.getByRole('button', { name: label });
        const form = button.locator('..');
        await form.locator('[name="targeted_confirm"]').evaluate((checkbox) => { checkbox.checked = true; });
        await form.evaluate((element) => element.requestSubmit());
        await page.waitForURL(expectedUrl, { timeout: 15000 });
      };
      await submitAction(id.restore_id, 'Verify pending change', /shieldx_targeted_status=sealed/);
      const later = query('edit-unrelated');
      await submitAction(id.restore_id, 'Restore settings', /shieldx_targeted_status=restoring/);
      await submitAction(id.restore_id, 'Verify pending change', /shieldx_targeted_status=restored/);
      const restored = query('check');
      if (restored.settings.request_limit !== saved.settings.request_limit || restored.settings.login_failure_limit !== later.settings.login_failure_limit) {
        throw new Error('Targeted restore did not preserve the later edit to a different rate field.');
      }
      process.stdout.write(`PASS protected rate save (${saveSeconds.toFixed(2)} s) and restore preserve a later edit in the same option\n`);

      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-system');
      const importForm = page.locator('form').filter({ has: page.locator('[name="action"][value="shieldx_import_settings"]') });
      await importForm.locator('[name="settings_import_json"]').evaluate((input, json) => {
        input.value = json;
      }, JSON.stringify(query('rate-import-payload')));
      await importForm.evaluate((form) => form.requestSubmit());
      await page.waitForURL(/shieldx_targeted_status=prepared/, { timeout: 15000 });
      const imported = query('check');
      const newReceipt = imported.targeted.find((receipt) => !restored.targeted.some((old) => old.restore_id === receipt.restore_id));
      if (!newReceipt || newReceipt.reason !== 'pre_settings_import'
          || imported.settings.request_limit !== restored.settings.request_limit + 1) {
        throw new Error('The rate-only import did not create its scoped backup.');
      }
      await submitAction(newReceipt.restore_id, 'Verify pending change', /shieldx_targeted_status=sealed/);
      const conflict = query('edit-same');
      await submitAction(newReceipt.restore_id, 'Restore settings', /shieldx_backup_error/);
      if (query('check').settings.request_limit !== conflict.settings.request_limit) {
        throw new Error('The restore overwrote a newer edit to the same field.');
      }
      process.stdout.write('PASS protected rate-only import and rejection of a conflicting restore\n');

      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-login-security');
      const loginSection = page.locator('form').filter({ has: page.locator('[name="shieldx_login_settings_section"][value="lockout"]') });
      await loginSection.locator('[name="login_failure_limit"]').evaluate((input, limit) => { input.value = String(limit); }, later.settings.login_failure_limit + 1);
      await loginSection.evaluate((form) => form.requestSubmit());
      await page.waitForURL(/shieldx_targeted_status=prepared/, { timeout: 15000 });
      const lockout = query('check');
      const loginBackup = lockout.targeted.find((receipt) => !imported.targeted.some((old) => old.restore_id === receipt.restore_id));
      if (!loginBackup || loginBackup.reason !== 'pre_login_lockout_save'
          || JSON.stringify(loginBackup.targets.map((field) => field.path)) !== JSON.stringify([['login_failure_limit']])) {
        throw new Error('The login lockout write did not protect only the changed field.');
      }
      process.stdout.write('PASS login lockout backs up only the changed lockout field\n');

      query('require-remote');
      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-hardening');
      const hardeningForm = page.locator('[data-shieldx-hardening-form]');
      await hardeningForm.locator('[name="request_limit"]').evaluate((input, limit) => { input.value = String(limit); }, conflict.settings.request_limit + 1);
      await hardeningForm.evaluate((form) => form.requestSubmit());
      await page.waitForURL(/shieldx_hardening_error=1/, { timeout: 15000 });
      const failed = query('check');
      if (probes.length || ['settings', 'files', 'backups', 'hardening', 'targeted'].some((key) => JSON.stringify(failed[key]) !== JSON.stringify(lockout[key]))) {
        throw new Error('An unavailable required remote backup changed site or backup state.');
      }
      process.stdout.write('PASS missing required remote backup stops the save without a probe or local fallback\n');
    }
  } finally {
    try { if (browser) { await browser.close(); } }
    finally {
      try { if (auth) { php([fixture + 'browser-remote-auth.php', 'cleanup'], auth.token); } }
      finally { query('restore', Buffer.from(JSON.stringify(baseline.rows)).toString('base64')); }
    }
  }
})().catch((error) => { process.stderr.write(String(error.stack || error) + '\n'); process.exitCode = 1; });
