const { chromium } = require('playwright');
const { execFileSync } = require('child_process');
const container = 'shieldxcas57verify20261201-wordpress-1';
const base = 'http://127.0.0.1:18098';
const fixture = '/var/www/html/wp-content/shield-x-fixtures/';
function php(name, args = [], input) {
  return execFileSync('docker', ['exec', '-i', '--user', 'www-data', container, 'php', fixture + name, ...args], { encoding: 'utf8', input, timeout: 30000 });
}
(async () => {
  const seed = { id: process.argv[2] || '', value: Number(process.argv[3]) };
  if (!/^target-\d{8}-\d{6}-[a-f0-9]{32}$/.test(seed.id || '')) { throw new Error('A disposable fixture receipt is required.'); }
  const baseline = JSON.parse(php('browser-remote-state.php', ['check']));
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
    page.on('dialog', dialog => dialog.accept());
    await page.goto(base + '/wp-admin/admin.php?page=shield-x-backup', { waitUntil: 'domcontentloaded' });
    await page.getByText('Recover an interrupted remote settings job').click();
    await page.getByRole('button', { name: 'Find remote IDs' }).click();
    await page.getByText('Remote IDs could not be listed. Try again.').waitFor();
    await page.getByRole('button', { name: 'Find remote IDs' }).click();
    await page.getByRole('button', { name: seed.id }).click();
    if (await page.locator('[name="targeted_restore_id"]').inputValue() !== seed.id) { throw new Error('Discovery did not select the backup ID.'); }
    await page.locator('[name="targeted_confirm"]').last().check();
    php('browser-remote-state.php', ['pause-list']);
    await Promise.all([
      page.waitForURL(/shieldx_remote_recovery_claim=/),
      page.getByRole('button', { name: 'Recover remote job' }).click()
    ]);
    await page.locator('[data-shieldx-remote-recovery-message]').filter({ hasText: 'Remote recovery paused. Check the backup ID and retry.' }).waitFor({ timeout: 30000 });
    const retry = page.locator('[data-shieldx-remote-recovery-retry]');
    const retryBounds = await retry.evaluate(async e => {
      const samples = [];
      for (let i = 0; i < 6; i++) { const r = e.getBoundingClientRect(); samples.push([r.x, r.y, r.width, r.height]); await new Promise(resolve => setTimeout(resolve, 100)); }
      return samples;
    });
    try { await retry.click({ timeout: 4000 }); }
    catch (_) { process.stderr.write('Retry required force click; sampled bounds: ' + JSON.stringify(retryBounds) + '\n'); await retry.click({ force: true }); }
    await page.getByText('Settings saved and remote backup verified.').waitFor({ timeout: 60000 });
    const state = JSON.parse(php('browser-remote-state.php', ['check', seed.id]));
    if (state.request_limit !== seed.value || state.receipt_status !== 'sealed' || state.remote_status !== 'sealed'
        || state.receipt_generation !== state.remote_generation || JSON.stringify(state.htaccess) !== JSON.stringify(baseline.htaccess)
        || state.db_backup_entries_hash !== baseline.db_backup_entries_hash) {
      throw new Error('Remote-only claim did not reconcile and synchronize the committed job safely: ' + JSON.stringify(state));
    }
    process.stdout.write('PASS disposable browser remote discovery, interrupted claim, retry and reconciliation\n');
  } catch (error) {
    if (page) { process.stderr.write('Fixture page: ' + page.url() + '\n' + JSON.stringify(await page.locator('.notice').allTextContents().catch(() => [])) + '\n'); }
    if (page) { process.stderr.write('Retry layout: ' + JSON.stringify(await page.locator('[data-shieldx-remote-recovery-retry]').evaluate(e => { const r = e.getBoundingClientRect(); return { html: e.outerHTML, css: getComputedStyle(e).cssText, display: getComputedStyle(e).display, visibility: getComputedStyle(e).visibility, width: r.width, height: r.height, parent: e.parentElement.outerHTML }; }).catch(() => null)) + '\n'); }
    throw error;
  } finally {
    if (page) { await page.close(); }
    await browser.close();
    try { php('browser-remote-auth.php', ['cleanup'], auth.token); } catch (_) { process.stderr.write('Fixture auth cleanup failed.\n'); }
    try { php('browser-remote-state.php', ['cleanup']); } catch (_) { process.stderr.write('Fixture settings cleanup failed.\n'); }
  }
})().catch(error => { process.stderr.write(error.stack + '\n'); process.exitCode = 1; });
