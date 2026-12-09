'use strict';
const { chromium } = require('playwright');
const { execFileSync } = require('child_process');
const container = 'shieldxv3cleanup20261201-wordpress-1';
const fixture = '/var/www/html/wp-content/shield-x-fixtures/';
function php(name, args = [], input) {
  return execFileSync('docker', ['exec', '-i', '--user', 'www-data', container, 'php', fixture + name, ...args], { encoding: 'utf8', input, timeout: 30000 });
}
function archives() {
  return execFileSync('docker', ['exec', container, 'ls', '/var/www/shield-x-v3-cleanup-fixture-v3/db-backups'], { encoding: 'utf8' }).trim().split('\n').filter((name) => name.endsWith('.zip')).sort();
}
(async () => {
  const before = archives();
  const candidate = 'db-20200101-000000-' + 'a'.repeat(32);
  const survivor = 'db-20200102-000000-' + 'b'.repeat(32);
  if (JSON.stringify(before) !== JSON.stringify([candidate + '.zip', survivor + '.zip'])) throw new Error('Unexpected disposable archive contents.');
  const auth = JSON.parse(php('browser-remote-auth.php'));
  const browser = await chromium.launch({ headless: true });
  let page;
  let confirmations = 0;
  try {
    const context = await browser.newContext();
    await context.addCookies([
      { name: auth.auth_name, value: auth.auth_value, domain: '127.0.0.1', path: '/wp-admin', httpOnly: true },
      { name: auth.logged_name, value: auth.logged_value, domain: '127.0.0.1', path: '/', httpOnly: true }
    ]);
    page = await context.newPage();
    page.on('dialog', (dialog) => { confirmations++; return dialog.accept(); });
    await page.goto('http://127.0.0.1:18106/wp-admin/admin.php?page=shield-x-backup', { waitUntil: 'domcontentloaded' });
    const form = page.locator('[data-shieldx-v3-cleanup]');
    await form.waitFor({ state: 'attached', timeout: 30000 });
    await page.locator('#shieldx-database-backups').getByRole('button', { name: 'Toggle section' }).click();
    await form.locator('[name="candidate"]').selectOption(candidate, { timeout: 3000 });
    await form.locator('[name="survivor"]').selectOption(survivor);
    await form.locator('[name="before_date"]').fill('2026-01-01');
    await form.getByRole('button', { name: 'Check backup' }).click();
    await form.locator('[data-v3-delete]').waitFor({ state: 'visible', timeout: 30000 });
    if (JSON.stringify(archives()) !== JSON.stringify(before)) throw new Error('Backup changed before confirmation.');
    await form.locator('[data-v3-delete]').click();
    await form.getByText('The selected backup was deleted.').waitFor({ timeout: 30000 });
    if (confirmations !== 1 || JSON.stringify(archives()) !== JSON.stringify([survivor + '.zip'])) throw new Error('Confirmation or retained archive check failed.');
    process.stdout.write('PASS disposable cleanup browser: explicit confirmation, candidate deletion, retained backup, fake exclusion provider\n');
  } catch (error) {
    if (page) process.stderr.write('Notices: ' + JSON.stringify(await page.locator('.notice, .shieldx-alert, [data-v3-status]').allTextContents().catch(() => [])) + '\n');
    if (page) process.stderr.write('Ancestors: ' + JSON.stringify(await page.locator('[data-shieldx-v3-cleanup]').evaluate((element) => {
      const items = []; for (let parent = element; parent; parent = parent.parentElement) items.push({ tag: parent.tagName, className: parent.className, id: parent.id, hidden: parent.hidden, display: getComputedStyle(parent).display }); return items;
    }).catch(() => [])) + '\n');
    throw error;
  } finally {
    await browser.close();
    try { php('browser-remote-auth.php', ['cleanup'], auth.token); } catch (_) { process.stderr.write('Fixture session cleanup failed.\n'); }
  }
})().catch((error) => { process.stderr.write(error.stack + '\n'); process.exitCode = 1; });
