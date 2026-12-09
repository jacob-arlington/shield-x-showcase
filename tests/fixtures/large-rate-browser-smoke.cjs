'use strict';
const { chromium } = require('playwright');
const { execFileSync } = require('child_process');
const container = 'shieldxcasverify20261201-wordpress-1';
const run = 'e47379d1a17dc667';
const fixture = '/var/www/html/wp-content/shield-x-fixtures/';
function php(name, args = [], input) {
  return execFileSync('docker', ['exec', '-i', '--user', 'www-data', container, 'php', fixture + name, ...args], { encoding: 'utf8', input, timeout: 30000 });
}
function state() { return JSON.parse(php('large-rate-benchmark.php', ['status', run])); }
(async () => {
  const before = state();
  if (before.rate.request_limit !== 120 || before.rate.request_rate_mode !== 'log_only') throw new Error('Benchmark settings were not seeded.');
  const auth = JSON.parse(php('browser-remote-auth.php'));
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
    let preflight;
    let sandbox = 0;
    page.on('request', (request) => { if (/shieldx[^/]*(?:sandbox|probe)|(?:sandbox|probe)[^/]*shieldx/i.test(new URL(request.url()).pathname)) sandbox++; });
    await page.route('**/wp-admin/admin-ajax.php', async (route) => {
      try {
        const response = await route.fetch();
        const payload = await response.json();
        if (payload && payload.data && payload.data.status === 'not_needed') preflight = payload;
        await route.fulfill({ response });
      } catch (_) { await route.abort().catch(() => {}); }
    });
    await page.goto('http://127.0.0.1:18097/wp-admin/admin.php?page=shield-x-hardening', { waitUntil: 'domcontentloaded' });
    await page.locator('[data-shieldx-hardening-preflight-ready="1"]').waitFor({ state: 'attached', timeout: 30000 });
    const rate = page.locator('[name="request_limit"]');
    if (!await rate.isVisible()) await page.getByRole('heading', { name: 'Rate Limiting' }).click();
    await rate.fill('121');
    if (await page.locator('[name="request_rate_mode"]').inputValue() !== 'log_only') throw new Error('Benchmark must remain in log-only mode.');
    const start = Date.now();
    await Promise.all([
      page.waitForURL(/shieldx_(?:saved=1|targeted_status=sealed)/, { timeout: 30000 }),
      page.getByRole('button', { name: 'Save hardening settings' }).click()
    ]);
    const duration = Date.now() - start;
    const after = state();
    if (!preflight || !preflight.success || preflight.data.status !== 'not_needed' || (preflight.data.probes || []).length || sandbox) throw new Error('Rate-only change ran a sandbox probe.');
    if (after.rate.request_limit !== 121 || after.rate.request_rate_mode !== 'log_only') throw new Error('The rate setting did not save correctly.');
    if (after.db_backups !== before.db_backups || after.htaccess !== before.htaccess) throw new Error('The rate-only change touched database backups or .htaccess.');
    const oldIds = new Set(before.catalog.map((entry) => entry.restore_id));
    const added = after.catalog.filter((entry) => !oldIds.has(entry.restore_id));
    if (added.length !== 1 || added[0].status !== 'sealed' || JSON.stringify(added[0].targets) !== JSON.stringify([{ option: 'shieldx_rate_limit_settings', path: ['request_limit'] }])) {
      throw new Error('The backup did not contain exactly the changed setting: ' + JSON.stringify(added));
    }
    process.stdout.write(JSON.stringify({ result: 'PASS', payload_bytes: 536870912, save_elapsed_ms: duration, target: 'request_limit', htaccess_unchanged: true, database_backup_created: false, mode: 'log_only' }) + '\n');
  } catch (error) {
    if (page) process.stderr.write('Notices: ' + JSON.stringify(await page.locator('.notice, .shieldx-alert').allTextContents().catch(() => [])) + '\n');
    throw error;
  } finally {
    await browser.close();
    try { php('browser-remote-auth.php', ['cleanup'], auth.token); } catch (_) { process.stderr.write('Fixture session cleanup failed.\n'); }
  }
})().catch((error) => { process.stderr.write(error.stack + '\n'); process.exitCode = 1; });
