'use strict';
const { chromium } = require('playwright');
const { execFileSync } = require('child_process');
const container = 'shieldxreviewsame-wordpress-1';
const fixture = '/var/www/html/site/wp-content/shield-x-fixtures/reviewed-catalog-browser-state.php';
function php(mode, input) {
  return execFileSync('docker', ['exec', '-i', '--user', 'www-data', container, 'php', fixture, mode], { encoding: 'utf8', input, timeout: 30000 });
}
function state() { return JSON.parse(php('status')); }
(async () => {
  const before = state();
  const auth = JSON.parse(php('auth'));
  const browser = await chromium.launch({ headless: true });
  let page;
  try {
    const context = await browser.newContext();
    await context.addCookies([
      { name: auth.auth_name, value: auth.auth_value, domain: '127.0.0.1', path: '/wp-admin', httpOnly: true },
      { name: auth.logged_name, value: auth.logged_value, domain: '127.0.0.1', path: '/', httpOnly: true }
    ]);
    page = await context.newPage();
    page.on('dialog', (dialog) => dialog.accept());
    await page.goto('http://127.0.0.1:18102/wp-admin/tools.php?page=shieldx-reviewed-fixture', { waitUntil: 'domcontentloaded' });
    const form = page.locator('[data-shieldx-reviewed-file-job]').filter({ has: page.locator('[name="replacement_content"]') }).first();
    await form.waitFor({ timeout: 30000 });
    await form.locator('[name="replacement_content"]').fill('<?php\n// catalog browser saved\n');
    await form.locator('[type="submit"]').click();
    await form.getByText('File saved. The targeted backup is available for restoration.').waitFor({ timeout: 60000 });
    const saved = state();
    const oldIds = new Set(before.catalog.items.map((item) => item.id));
    const created = saved.catalog.items.filter((item) => !oldIds.has(item.id) && item.operation_status === 'committed');
    if (created.length !== 1 || saved.contents !== '<?php\n// catalog browser saved\n') throw new Error('The reviewed save did not create its indexed backup.');
    await page.goto('http://127.0.0.1:18102/wp-admin/admin.php?page=shield-x-backup', { waitUntil: 'domcontentloaded' });
    const deferred = page.locator('[data-shieldx-admin-page-content]');
    if (await deferred.count()) await deferred.waitFor({ state: 'attached' });
    const row = page.locator('[data-shieldx-file-backup]').filter({ hasText: created[0].id });
    await row.waitFor({ timeout: 30000 });
    if (!await row.getByText('wp-content/plugins/shieldx-fixture-target/demo.php').count()) throw new Error('The catalog omitted the target path.');
    await row.getByRole('button', { name: 'Restore previous file' }).click();
    await row.getByText('The previous file was restored.').waitFor({ timeout: 60000 });
    const after = state();
    const original = after.catalog.items.find((item) => item.id === created[0].id);
    const redo = after.catalog.items.filter((item) => !oldIds.has(item.id) && item.id !== created[0].id);
    if (after.contents !== before.contents || !original || original.restore_status !== 'committed' || redo.length !== 1 || redo[0].status !== 'ready') {
      throw new Error('The restore did not preserve its indexed current-file backup.');
    }
    process.stdout.write('PASS reviewed file save, Backup listing, bounded restore and indexed redo\n');
  } catch (error) {
    if (page) process.stderr.write('Page state: ' + JSON.stringify({ url: page.url(), headings: await page.locator('h1,h2,h3').allTextContents().catch(() => []), status: await page.locator('[role="status"], .notice, .shieldx-alert').allTextContents().catch(() => []) }) + '\n');
    throw error;
  } finally {
    await browser.close();
    try { php('cleanup-auth', auth.token); } catch (_) { process.stderr.write('Fixture session cleanup failed.\n'); }
  }
})().catch((error) => { process.stderr.write(error.stack + '\n'); process.exitCode = 1; });
