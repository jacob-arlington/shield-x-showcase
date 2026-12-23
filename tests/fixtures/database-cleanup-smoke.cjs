const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { chromium } = require('playwright');

const container = 'shieldxcas57verify20261201-wordpress-1';
const origin = 'http://127.0.0.1:18098';
const storage = '/var/www/shield-x-cleanup-fixture';
const muPlugin = '/var/www/html/wp-content/mu-plugins/shieldx-cleanup-fixture.php';
const authScript = '/var/www/html/wp-content/shield-x-fixtures/browser-remote-auth.php';
const candidate = 'db-20200101-000000-' + 'a'.repeat(32);
const survivor = 'db-20200102-000000-' + 'b'.repeat(32);

function run(args, input) {
  return execFileSync('docker', ['exec', '-i', ...args], { encoding: 'utf8', input, timeout: 30000 });
}

function php(args, input) {
  return run(['--user', 'www-data', container, 'php', ...args], input);
}

function fixture(action) {
  return JSON.parse(php([], String.raw`<?php
define('WP_ADMIN', true);
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';
if (DB_NAME !== 'shieldx_cas_verify' || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME
    || get_option('siteurl') !== '${origin}' || !defined('SHIELDX_STORAGE_DIR')
    || SHIELDX_STORAGE_DIR !== '${storage}' || defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS')) {
    throw new RuntimeException('Disposable database cleanup fixture required.');
}
$storage = \ShieldX\Storage\FileStorage::fromWordPress();
$manager = \ShieldX\Maintenance\DatabaseBackupManager::fromWordPress();
$directory = $manager->backupDirectory();
if ('${action}' !== 'check') {
    $storage->ensure();
    $discover = new ReflectionMethod($manager, 'discoverTables');
    $sign = new ReflectionMethod($manager, 'signPayload');
    if (PHP_VERSION_ID < 80100) { $discover->setAccessible(true); $sign->setAccessible(true); }
    $tables = [];
    foreach ($discover->invoke($manager) as $table) {
        $tables[] = ['name' => $table, 'rows_exported' => 0, 'rows' => [], 'create_sql' => 'CREATE TABLE ' . $table . ' (id INT)'];
    }
    if (!$tables) { throw new RuntimeException('The disposable database is unavailable.'); }
    $id = '${action}' === 'candidate' ? '${candidate}' : '${survivor}';
    $payload = ['backup_id' => $id, 'format' => 'shieldx-db-json-v1', 'row_export_mode' => $id === '${survivor}' ? 'complete' : 'capped',
        'table_count' => count($tables), 'rows_exported' => 0, 'tables' => $tables];
    $payload['signature'] = ['alg' => 'hmac-sha256', 'value' => $sign->invoke($manager, $payload)];
    $zip = new ZipArchive();
    if ($zip->open($directory . '/' . $id . '.zip', ZipArchive::CREATE | ZipArchive::EXCL) !== true
        || !$zip->addFromString($id . '.json', wp_json_encode($payload)) || !$zip->close()) {
        throw new RuntimeException('Could not write the fixture archive.');
    }
}
echo wp_json_encode(array_map('basename', glob($directory . '/db-*.zip') ?: []));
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
    assert.deepEqual(fixture('candidate'), [candidate + '.zip']);
    auth = JSON.parse(php([authScript]));
    browser = await chromium.launch({ headless: true });
    const page = await browser.newPage();
    await page.context().addCookies([
      { name: auth.auth_name, value: auth.auth_value, domain: '127.0.0.1', path: '/wp-admin', httpOnly: true },
      { name: auth.logged_name, value: auth.logged_value, domain: '127.0.0.1', path: '/', httpOnly: true },
    ]);
    const form = page.locator('#shieldx-database-backups .shieldx-database-backup-cleanup-form');
    const open = async () => {
      await page.goto(origin + '/wp-admin/admin.php?page=shield-x-backup');
      await form.waitFor({ state: 'attached' });
    };
    const submit = async (confirmed) => {
      await form.evaluate((element, confirmation) => {
        element.querySelector('[name="delete_before_date"]').value = '2020-01-03';
        element.querySelector('[name="confirm_delete_database_backups"]').checked = confirmation;
        element.submit();
      }, confirmed);
    };
    await open();
    await submit(false);
    await page.waitForURL(/shieldx_backup_error=/);
    await page.getByText('Confirm permanent deletion before cleaning up database backups.').waitFor();
    assert.deepEqual(fixture('check'), [candidate + '.zip']);
    await open();
    await submit(true);
    await page.waitForURL(/shieldx_backup_error=/);
    await page.getByText('Keep a complete local database backup before cleaning up older backups.').waitFor();
    assert.deepEqual(fixture('check'), [candidate + '.zip']);
    assert.deepEqual(fixture('survivor'), [candidate + '.zip', survivor + '.zip']);
    await open();
    await submit(true);
    await page.waitForURL(/shieldx_db_backups_deleted=1/);
    assert.deepEqual(fixture('check'), [survivor + '.zip']);
    console.log('PASS database cleanup requires confirmation, retains a complete archive, and creates no database backup');
  } finally {
    if (browser) { await browser.close(); }
    try { if (auth) { php([authScript, 'cleanup'], auth.token); } }
    finally {
      run([container, 'rm', '-f', muPlugin]);
      run([container, 'rm', '-rf', storage]);
    }
  }
})().catch((error) => {
  process.stderr.write(error.stack + '\n');
  process.exitCode = 1;
});
