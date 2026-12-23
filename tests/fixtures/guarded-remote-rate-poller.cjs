const { chromium } = require('playwright');
const path = require('path');

(async () => {
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage();
    let requests = 0;
    let pause = true;
    let pageError = '';
    page.on('pageerror', (error) => { pageError = error.message; });
    await page.route('https://shieldx.test/**', async (route) => {
      if (route.request().method() === 'POST') {
        requests++;
        const body = new URLSearchParams(route.request().postData());
        if (body.get('action') !== 'shieldx_guarded_remote_rate_step' || body.get('_ajax_nonce') !== 'fixture-nonce' || body.get('restore_id') !== 'fixture-id') {
          throw new Error('Polling request lost its scoped identity.');
        }
        if (pause) {
          pause = false;
          await route.fulfill({ status: 409, contentType: 'application/json', body: JSON.stringify({ success: false }) });
        } else {
          const data = requests === 2 ? { status: 'running', phase: 'backup' }
            : requests === 3 ? { status: 'running', phase: 'sync_result' }
              : { status: 'completed', phase: 'done', outcome: 'sealed' };
          await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ success: true, data }) });
        }
      } else {
        await route.fulfill({ status: 200, contentType: 'text/html', body: '<main data-shieldx-admin><div data-shieldx-remote-rate-job data-url="https://shieldx.test/admin-ajax.php" data-nonce="fixture-nonce" data-restore-id="fixture-id"><p data-shieldx-remote-rate-message></p><button data-shieldx-remote-rate-retry hidden>Retry</button></div></main>' });
      }
    });
    await page.goto('https://shieldx.test/');
    await page.addScriptTag({ path: path.resolve(__dirname, '../../src/plugin/assets/js/admin.js') });
    await page.locator('[data-shieldx-remote-rate-retry]').waitFor({ state: 'visible' });
    if (requests !== 1) { throw new Error('Paused job kept polling.'); }
    await page.locator('[data-shieldx-remote-rate-retry]').click();
    await page.getByText('Settings saved and remote backup verified.').waitFor({ timeout: 10000 });
    if (requests !== 4 || pageError) { throw new Error(pageError || 'Unexpected number of polling steps.'); }
    process.stdout.write('PASS remote rate poller pause, retry and terminal sync\n');
  } finally {
    await browser.close();
  }
})().catch((error) => { process.stderr.write(error.stack + '\n'); process.exitCode = 1; });
