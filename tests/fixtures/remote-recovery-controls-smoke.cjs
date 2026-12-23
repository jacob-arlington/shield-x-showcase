'use strict';

const { chromium } = require('@playwright/test');
const path = require('path');

(async () => {
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage();
    await page.setContent(`<main data-shieldx-admin>
      <details open><div data-shieldx-remote-discovery data-url="/ajax" data-nonce="nonce">
        <button data-shieldx-remote-discovery-next>Find remote IDs</button><p data-shieldx-remote-discovery-status></p><ul data-shieldx-remote-discovery-results></ul>
      </div><input name="targeted_restore_id"></details>
      <div data-shieldx-remote-recovery-claim data-url="/ajax" data-nonce="nonce" data-restore-id="target-20261201-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" data-next-url="/next">
        <p data-shieldx-remote-recovery-message></p><button data-shieldx-remote-recovery-retry hidden>Retry</button>
      </div><div data-shieldx-file-backup data-url="/ajax" data-nonce="file-nonce" data-id="file-20261201-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">
        <p data-shieldx-file-backup-status></p><button data-shieldx-file-backup-restore>Restore previous file</button>
      </div></main>`);
    await page.evaluate(() => {
      window.__calls = [];
      window.confirm = () => true;
      window.fetch = async (_url, request) => {
        const body = request.body;
        const action = body.get('action');
        window.__calls.push({ action, token: body.get('page_token'), id: body.get('restore_id') });
        if (action === 'shieldx_remote_recovery_discover') {
          const second = body.get('page_token') === 'page-two';
          return { ok: true, json: async () => ({ success: true, data: {
            ids: [second ? 'target-20261201-000000-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' : 'target-20261201-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '<script>bad</script>'],
            next_page_token: second ? '' : 'page-two'
          } }) };
        }
        if (action === 'shieldx_reviewed_file_job') {
          if (body.get('nonce') !== 'file-nonce' || body.get('job_id') !== 'file-20261201-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' || body.get('job_action') !== 'restore') throw new Error('The file restore request was not scoped.');
          const count = window.__calls.filter((call) => call.action === action).length;
          if (count === 1) return { ok: false, json: async () => ({ success: false }) };
          return { ok: true, json: async () => ({ success: true, data: { status: count === 2 ? 'building' : 'restored' } }) };
        }
        return { ok: false, json: async () => ({ success: false }) };
      };
    });
    await page.addScriptTag({ path: path.resolve(__dirname, '../../src/plugin/assets/js/admin.js') });
    await page.locator('[data-shieldx-remote-recovery-retry]').waitFor({ state: 'visible' });
    await page.locator('[data-shieldx-remote-recovery-retry]').click();
    await page.waitForFunction(() => window.__calls.filter((call) => call.action === 'shieldx_remote_recovery_claim_step').length === 2);
    await page.locator('[data-shieldx-remote-discovery-next]').click();
    await page.getByText('target-20261201-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa').click();
    if (await page.locator('[name="targeted_restore_id"]').inputValue() !== 'target-20261201-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa') throw new Error('Selection did not populate the ID.');
    await page.locator('[data-shieldx-remote-discovery-next]').click();
    await page.getByText('target-20261201-000000-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb').waitFor();
    if (await page.locator('[data-shieldx-remote-discovery-results] script').count()) throw new Error('Untrusted listing was rendered as HTML.');
    if (!await page.locator('[data-shieldx-remote-discovery-next]').isHidden()) throw new Error('The completed listing remained pageable.');
    const restore = page.locator('[data-shieldx-file-backup-restore]');
    await restore.click();
    await page.getByText('File restoration paused. Review the current file and retry.').waitFor();
    await restore.click();
    await page.getByText('The previous file was restored.').waitFor();
    if (!await restore.isHidden()) throw new Error('The completed file restore still offers the button.');
    const calls = await page.evaluate(() => window.__calls);
    if (!calls.some((call) => call.token === 'page-two') || calls.some((call) => call.action === 'shieldx_remote_recovery_claim_step' && call.id !== 'target-20261201-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')) throw new Error('The request was not bound to the expected checkpoint.');
    process.stdout.write('PASS recovery controls: safe paged IDs and retryable remote and file restores\n');
  } finally { await browser.close(); }
})().catch((error) => { process.stderr.write(error.stack + '\n'); process.exitCode = 1; });
