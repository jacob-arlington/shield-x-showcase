const { chromium } = require('playwright');
const { execFileSync } = require('child_process');

const container = 'shieldxcas57verify20261201-wordpress-1';
const baseUrl = 'http://127.0.0.1:18098';
const fixture = '/var/www/html/wp-content/shield-x-fixtures/';
const useImport = process.argv.includes('--import');
function php(name, args = [], input) {
  return execFileSync('docker', ['exec', '-i', '--user', 'www-data', container, 'php', fixture + name, ...args], { encoding: 'utf8', input, timeout: 30000 });
}
function readState(id) { return JSON.parse(php('browser-remote-state.php', ['check', ...(id ? [id] : [])])); }

(async () => {
  const baseline = readState();
  if (baseline.request_rate_mode !== 'log_only' || !baseline.request_rate_enabled) { throw new Error('Disposable fixture must already use the log-only monitor.'); }
  const auth = JSON.parse(php('browser-remote-auth.php'));
  const browser = await chromium.launch({ headless: true });
  let id = '';
  let page;
  try {
    const context = await browser.newContext();
    await context.addCookies([
      { name: auth.auth_name, value: auth.auth_value, domain: '127.0.0.1', path: '/wp-admin', httpOnly: true },
      { name: auth.logged_name, value: auth.logged_value, domain: '127.0.0.1', path: '/', httpOnly: true }
    ]);
    page = await context.newPage();
    page.on('dialog', (dialog) => dialog.accept());
    let preflight = null;
    let sandboxRequests = 0;
    page.on('request', (request) => { if (/shieldx[^/]*(?:sandbox|probe)|(?:sandbox|probe)[^/]*shieldx/i.test(new URL(request.url()).pathname)) { sandboxRequests++; } });
    await page.route('**/wp-admin/admin-ajax.php', async (route) => {
      try {
        const response = await route.fetch();
        const payload = await response.json();
        if (payload && payload.data && payload.data.status === 'not_needed') { preflight = payload; }
        await route.fulfill({ response });
      } catch (_) { await route.abort().catch(() => {}); }
    });
    await page.goto(baseUrl + '/wp-admin/admin.php?page=' + (useImport ? 'shield-x-system' : 'shield-x-hardening'), { waitUntil: 'domcontentloaded' });
    let submit;
    if (useImport) {
      await page.locator('#shieldx-system-tab-settings').click();
      const form = page.locator('form').filter({ has: page.locator('[name="action"][value="shieldx_import_settings"]') });
      await form.locator('[name="settings_import_json"]').fill(php('browser-remote-state.php', ['rate-import-payload', String(baseline.request_limit + 1)]));
      submit = form.locator('[type="submit"]');
    } else {
      if (!page.url().includes('shield-x-hardening')) { throw new Error('Disposable admin authentication did not succeed.'); }
      await page.locator('[data-shieldx-hardening-preflight-ready="1"]').waitFor({ state: 'attached', timeout: 30000 });
      const rate = page.locator('[name="request_limit"]');
      if (!await rate.isVisible()) { await page.getByRole('heading', { name: 'Rate Limiting' }).click(); }
      await rate.fill(String(baseline.request_limit + 1));
      if (await page.locator('[name="request_rate_mode"]').inputValue() !== 'log_only') { throw new Error('Fixture rate mode changed unexpectedly.'); }
      submit = page.getByRole('button', { name: 'Save hardening settings' });
    }
    await Promise.all([
      page.waitForURL(/shieldx_remote_rate_job=/, { timeout: 30000 }),
      submit.click()
    ]);
    id = new URL(page.url()).searchParams.get('shieldx_remote_rate_job') || '';
    if (!/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/.test(id)) { throw new Error('The remote receipt ID is invalid.'); }
    await page.locator('[data-shieldx-remote-rate-retry]').waitFor({ state: 'visible', timeout: 30000 });
    const paused = readState(id);
    if (paused.request_limit !== baseline.request_limit || paused.remote_files !== baseline.remote_files || paused.receipt_status !== 'prepared') {
      throw new Error('The paused remote upload changed settings or reported an unverified copy.');
    }
    if (sandboxRequests !== 0 || (!useImport && (!preflight || !preflight.success || preflight.data.status !== 'not_needed' || (preflight.data.probes || []).length !== 0))) {
      throw new Error('Rate-only preflight was unexpected: ' + JSON.stringify({ preflight, sandboxRequests }));
    }
    php('browser-remote-state.php', ['delegate', id]);
    await page.goto(baseUrl + '/wp-admin/admin.php?page=shield-x-backup', { waitUntil: 'domcontentloaded' });
    const takeover = page.locator('.shieldx-restore-point-row').filter({ hasText: id });
    await takeover.locator('form').filter({ has: page.locator('[value="shieldx_takeover_remote_rate_job"]') }).locator('[name="targeted_confirm"]').check({ force: true });
    await Promise.all([
      page.waitForURL(/shieldx_remote_rate_job=/, { timeout: 10000 }),
      takeover.getByRole('button', { name: 'Take over backup job' }).click({ force: true })
    ]);
    await page.getByText('Settings saved and remote backup verified.').waitFor({ timeout: 30000 });
    const saved = readState(id);
    if (saved.request_limit !== baseline.request_limit + 1 || saved.request_rate_mode !== 'log_only'
        || saved.receipt_status !== 'sealed' || saved.remote_status !== 'sealed'
        || saved.receipt_generation !== saved.remote_generation || saved.target_paths.join(',') !== 'request_limit') {
      throw new Error('The verified remote save did not capture exactly the changed rate field.');
    }
    if (JSON.stringify(saved.htaccess) !== JSON.stringify(baseline.htaccess) || saved.db_backup_entries_hash !== baseline.db_backup_entries_hash) {
      throw new Error('The rate-only save changed .htaccess or created a database backup.');
    }
    if (useImport) {
      process.stdout.write('PASS remote rate import, outage retry, scoped receipt and terminal sync\n');
      return;
    }
    await page.goto(baseUrl + '/wp-admin/admin.php?page=shield-x-backup', { waitUntil: 'domcontentloaded' });
    const row = page.locator('.shieldx-restore-point-row').filter({ hasText: id });
    await row.locator('[name="targeted_confirm"]').check({ force: true });
    php('browser-remote-state.php', ['pause']);
    await Promise.all([
      page.waitForURL(/shieldx_remote_rate_job=/, { timeout: 10000 }),
      row.getByRole('button', { name: 'Restore settings' }).click({ force: true })
    ]);
    await page.locator('[data-shieldx-remote-rate-retry]').waitFor({ state: 'visible', timeout: 30000 });
    const pendingRestore = readState(id);
    if (pendingRestore.request_limit !== baseline.request_limit + 1 || pendingRestore.receipt_status !== 'sealed'
        || !pendingRestore.remote_sync_pinned || pendingRestore.remote_status !== 'sealed'
        || pendingRestore.receipt_generation <= pendingRestore.remote_generation) {
      throw new Error('Interrupted pre-restore upload did not retain the unchanged setting, pin and older remote copy.');
    }
    await page.locator('[data-shieldx-remote-rate-retry]').click({ force: true });
    await page.getByText('Settings restored and remote backup verified.').waitFor({ timeout: 30000 });
    const restored = readState(id);
    if (restored.request_limit !== baseline.request_limit || restored.request_rate_mode !== 'log_only'
        || restored.option_exists !== baseline.option_exists
        || restored.receipt_status !== 'restored' || restored.remote_status !== 'restored'
        || restored.receipt_generation !== restored.remote_generation || restored.remote_sync_pinned
        || JSON.stringify(restored.htaccess) !== JSON.stringify(baseline.htaccess) || restored.db_backup_entries_hash !== baseline.db_backup_entries_hash) {
      throw new Error('The targeted restore did not return the original rate value safely.');
    }
    const redoId = restored.redo_id;
    if (!/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/.test(redoId)) { throw new Error('The scoped pre-restore redo receipt is missing.'); }
    php('browser-remote-state.php', ['set-unrelated']);
    await page.goto(baseUrl + '/wp-admin/admin.php?page=shield-x-backup', { waitUntil: 'domcontentloaded' });
    const redoRow = page.locator('.shieldx-restore-point-row').filter({ hasText: redoId });
    await redoRow.locator('form').filter({ has: page.locator('[value="shieldx_restore_targeted_option"]') }).locator('[name="targeted_confirm"]').check({ force: true });
    php('browser-remote-state.php', ['pause']);
    await Promise.all([
      page.waitForURL(/shieldx_remote_rate_job=/, { timeout: 10000 }),
      redoRow.getByRole('button', { name: 'Restore settings' }).click({ force: true })
    ]);
    await page.locator('[data-shieldx-remote-rate-retry]').waitFor({ state: 'visible', timeout: 30000 });
    const pausedRedo = readState(redoId);
    if (pausedRedo.request_limit !== baseline.request_limit || pausedRedo.login_failure_limit !== 19 || !pausedRedo.remote_sync_pinned) {
      throw new Error('A redo changed settings before its remote backup was verified.');
    }
    await page.locator('[data-shieldx-remote-rate-retry]').click({ force: true });
    await page.getByText('Settings restored and remote backup verified.').waitFor({ timeout: 30000 });
    const redone = readState(redoId);
    if (redone.request_limit !== baseline.request_limit + 1 || redone.login_failure_limit !== 19
        || redone.receipt_status !== 'restored' || redone.remote_status !== 'restored' || redone.receipt_generation !== redone.remote_generation) {
      throw new Error('Redo did not restore the changed field while preserving the unrelated later edit.');
    }
    const conflictId = redone.redo_id;
    php('browser-remote-state.php', ['set-conflict']);
    await page.goto(baseUrl + '/wp-admin/admin.php?page=shield-x-backup', { waitUntil: 'domcontentloaded' });
    const conflictRow = page.locator('.shieldx-restore-point-row').filter({ hasText: conflictId });
    await conflictRow.locator('form').filter({ has: page.locator('[value="shieldx_restore_targeted_option"]') }).locator('[name="targeted_confirm"]').check({ force: true });
    await Promise.all([
      page.waitForURL(/shieldx_backup_error=/, { timeout: 10000 }),
      conflictRow.getByRole('button', { name: 'Restore settings' }).click({ force: true })
    ]);
    const conflict = readState();
    if (conflict.request_limit !== 499 || conflict.login_failure_limit !== 19
        || JSON.stringify(conflict.htaccess) !== JSON.stringify(baseline.htaccess) || conflict.db_backup_entries_hash !== baseline.db_backup_entries_hash) {
      throw new Error('The conflicting restore changed settings, .htaccess or database backups.');
    }
    process.stdout.write('PASS staged browser remote save, restore, redo, outage retry and conflict\n');
  } catch (error) {
    if (page) {
      const notices = await page.locator('.notice, .shieldx-alert').allTextContents().catch(() => []);
      process.stderr.write('Fixture notices: ' + JSON.stringify(notices.map((notice) => notice.trim()).filter(Boolean).slice(0, 10)) + '\n');
      process.stderr.write('Fixture page: ' + page.url() + '\n');
      if (id && page.url().includes('shield-x-backup')) {
        process.stderr.write('Fixture receipt after restore attempt: ' + JSON.stringify(readState(id)) + '\n');
        const row = page.locator('.shieldx-restore-point-row').filter({ hasText: id });
        const form = await row.evaluate((element) => {
          const button = element.querySelector('button');
          const check = element.querySelector('[name="targeted_confirm"]');
          return { buttonType: button && button.type, formPresent: !!(button && button.form), checked: !!(check && check.checked), formValid: !!(button && button.form && button.form.checkValidity()), action: button && button.form && button.form.getAttribute('action'), fields: button && button.form && Array.from(button.form.elements).map((entry) => entry.name).filter(Boolean).slice(0, 20), confirmationAncestor: !!(button && button.closest('[data-shieldx-confirm]')) };
        }).catch(() => null);
        process.stderr.write('Fixture restore form: ' + JSON.stringify(form) + '\n');
      }
    }
    throw error;
  } finally {
    if (page) { await page.unrouteAll({ behavior: 'ignoreErrors' }).catch(() => {}); }
    await browser.close();
    try { php('browser-remote-auth.php', ['cleanup'], auth.token); } catch (_) { process.stderr.write('Fixture auth cleanup failed.\n'); }
    try { php('browser-remote-state.php', ['cleanup']); } catch (_) { process.stderr.write('Fixture settings cleanup failed.\n'); }
  }
})().catch((error) => { process.stderr.write(error.stack + '\n'); process.exitCode = 1; });
