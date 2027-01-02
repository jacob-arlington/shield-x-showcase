const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { chromium } = require('playwright');

const origin = 'http://127.0.0.1:18098';
const container = 'shieldxcas57verify20261201-wordpress-1';
const authScript = '/var/www/html/wp-content/shield-x-fixtures/browser-remote-auth.php';

function php(args, input) {
  return execFileSync('docker', ['exec', '-i', '--user', 'www-data', container, 'php', ...args], {
    encoding: 'utf8', input, timeout: 30000,
  });
}

function fixture(action, previous = {}, backupIds = []) {
  const args = Buffer.from(JSON.stringify({ action, previous, backupIds })).toString('base64');
  return JSON.parse(php([], String.raw`<?php
define('WP_ADMIN', true);
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';
if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== '${origin}' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== '/var/www/shield-x-hardening-files-fixture') {
    throw new RuntimeException('Disposable WordPress fixture required.');
}
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\RestorePointSettings;
$args = json_decode(base64_decode('${args}'), true);
$names = [RestorePointSettings::OPTION_NAME, BackupStorageSettings::OPTION_NAME];
$manager = DatabaseBackupManager::fromWordPress();
$previous = $args['previous'];
$table = $args['action'] === 'seed' ? $wpdb->prefix . 'sx_db_browser_' . bin2hex(random_bytes(6)) : $previous['table'];
if (preg_match('/^[a-zA-Z0-9_]+_sx_db_browser_[0-9a-f]{12}$/D', $table) !== 1) {
    throw new RuntimeException('Invalid disposable table name.');
}
if ($args['action'] === 'seed') {
    $previous = ['table' => $table, 'old' => array_map(static function ($name) { return get_option($name, null); }, $names)];
    try {
        update_option($names[0], ['enabled' => true, 'include_database' => true], false);
        update_option($names[1], ['mode' => 'local'], false);
        $wpdb->query('CREATE TABLE ' . $table . ' (id BIGINT UNSIGNED NOT NULL PRIMARY KEY, body VARCHAR(100) NOT NULL) ENGINE=InnoDB');
        $wpdb->insert($table, ['id' => 1, 'body' => 'Archived']);
        $source = $manager->create([$table], 0, false);
        $previous['source'] = $source['backup_id'] ?? '';
        if (empty($source['ok']) || $wpdb->update($table, ['body' => 'Before'], ['id' => 1]) !== 1) {
            throw new RuntimeException('Could not prepare the database browser fixture.');
        }
        echo wp_json_encode($previous);
        exit;
    } catch (Throwable $error) {
        $args['action'] = 'cleanup';
        $failure = $error;
    }
}
if ($args['action'] === 'cleanup') {
    $wpdb->query('DROP TABLE IF EXISTS ' . $table);
    $ids = array_merge($args['backupIds'], [$previous['source'] ?? '']);
    foreach (array_unique($ids) as $id) {
        if (preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) { continue; }
        $archive = $manager->backupById($id, false);
        if (is_array($archive) && array_column($archive['tables'], 'name') !== [$table]) { continue; }
        foreach (['.zip', '.meta.json'] as $suffix) {
            $path = $manager->backupDirectory() . '/' . $id . $suffix;
            if (is_file($path)) { unlink($path); }
        }
    }
    foreach ($names as $index => $name) {
        $value = $previous['old'][$index];
        if ($value === null) { delete_option($name); }
        else { update_option($name, $value); }
    }
    if (isset($failure)) { throw $failure; }
    echo '{}';
    exit;
}
echo wp_json_encode(['value' => $wpdb->get_var('SELECT body FROM ' . $table)]);
`));
}

(async () => {
  const previous = fixture('seed');
  const jobIds = new Set();
  let auth;
  let browser;
  try {
    auth = JSON.parse(php([authScript]));
    browser = await chromium.launch();
    const page = await browser.newPage();
    await page.context().addCookies([
      { name: auth.auth_name, value: auth.auth_value, domain: '127.0.0.1', path: '/wp-admin', httpOnly: true },
      { name: auth.logged_name, value: auth.logged_value, domain: '127.0.0.1', path: '/', httpOnly: true },
    ]);
    page.on('dialog', (dialog) => dialog.accept());
    let continueRequests = 0;
    page.on('request', (request) => {
      const search = new URLSearchParams(request.postData() || '');
      if (search.get('action') === 'shieldx_continue_backup') {
        continueRequests++;
        jobIds.add(search.get('backup_id'));
      }
    });
    await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup');
    const item = page.locator('.shieldx-remediation-item--db').filter({ hasText: previous.source });
    await item.locator('button[type="submit"]').filter({ hasText: 'Restore database' }).evaluate((button) => button.form.requestSubmit(button));
    await page.waitForURL(/shieldx_db_backup_restored=/, { timeout: 30000 });
    await page.getByText('Database backup restored: ' + previous.source + '.', { exact: true }).waitFor({ state: 'attached' });
    assert.equal(fixture('check', previous).value, 'Archived');
    assert.ok(continueRequests >= 2, 'Capture completion and guarded apply must use separate requests');
    assert.equal(jobIds.size, 1);
    const protectedRow = page.locator('.shieldx-remediation-item--db').filter({ hasText: [...jobIds][0] });
    await protectedRow.getByText('Encrypted database restore point', { exact: true }).waitFor({ state: 'attached' });
    await protectedRow.getByText(previous.table, { exact: true }).waitFor({ state: 'attached' });
    await protectedRow.locator('button[type="submit"]').filter({ hasText: 'Undo database restore' }).evaluate((button) => button.form.requestSubmit(button));
    await page.getByText('Database backup restored: ' + [...jobIds][0] + '.', { exact: true }).waitFor({ state: 'attached' });
    assert.equal(fixture('check', previous).value, 'Before');
    console.log('PASS Backup admin captured table data and applied the guarded restore in separate requests, displayed its scope, and undid the restore.');
  } finally {
    try { if (browser) await browser.close(); }
    finally {
      try { if (auth) php([authScript, 'cleanup'], auth.token); }
      finally { fixture('cleanup', previous, [...jobIds].filter(Boolean)); }
    }
  }
})().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
