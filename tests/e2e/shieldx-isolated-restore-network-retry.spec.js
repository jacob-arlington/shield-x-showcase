const fs = require('fs');
const path = require('path');
const { expect, test } = require('@playwright/test');

function controllerSource(initialState) {
  const templatePath = path.resolve(
    __dirname,
    '../../src/plugin/addons/shieldx-recovery/templates/web/recovery-gateway.php.tpl'
  );
  const template = fs.readFileSync(templatePath, 'utf8');
  const scripts = [...template.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  if (!scripts.length) {
    throw new Error('The isolated restore browser controller was not found.');
  }

  return scripts[scripts.length - 1][1]
    .replace(/const jobId = <\?php[^;]+; \?>;/, 'const jobId = "job-network-retry";')
    .replace(/const csrf = <\?php[^;]+; \?>;/, 'const csrf = "csrf-network-retry";')
    .replace(/let state = <\?php[^;]+; \?>;/, `let state = ${JSON.stringify(initialState)};`);
}

function gatewayMarkup(controller) {
  return `
    <main>
      <div id="restore-progress" aria-valuenow="0"><span id="progress-bar"></span></div>
      <span id="phase"></span>
      <span id="work-label"></span>
      <span id="files"></span>
      <span id="batches"></span>
      <div id="database-metrics" hidden>
        <span id="database-tables"></span>
        <span id="database-elapsed"></span>
        <span id="database-throughput"></span>
        <span id="database-page-size"></span>
        <span id="database-eta"></span>
      </div>
      <div id="notice"></div>
      <button id="retry" type="button" hidden>Retry now</button>
      <button id="resume" type="button" hidden>Resume</button>
      <button id="rollback" type="button" hidden>Roll back</button>
      <button id="repair-missing" type="button" hidden>Repair missing files</button>
      <button id="finalize" type="button" hidden>Finalize restore</button>
      <a id="visit-homepage" href="#" hidden>Visit homepage</a>
      <a id="back-dashboard" href="#" hidden>Back to dashboard</a>
      <section id="rollback-confirm" hidden>
        <button id="rollback-cancel" type="button">Cancel</button>
        <button id="rollback-accept" type="button">Confirm rollback</button>
      </section>
      <section id="finalize-confirm" hidden>
        <button id="finalize-cancel" type="button">Cancel</button>
        <button id="finalize-accept" type="button">Confirm finalize</button>
      </section>
    </main>
    <script>${controller}</script>
  `;
}

test('isolated restore automatically retries a truncated network response from its checkpoint', async ({ page }) => {
  const initialState = {
    ok: true,
    status: 'running',
    phase: 'preflight_files',
    files_total: 15423,
    files_processed: 15375,
    batches: 205,
  };
  const completedStep = {
    ...initialState,
    status: 'awaiting_finalize',
    phase: 'health',
    files_processed: 15423,
    files_publish_processed: 15423,
    can_finalize: true,
    batches: 206,
  };

  await page.setContent(`
    <script>
      window.__shieldxFetchCalls = 0;
      window.fetch = async function () {
        window.__shieldxFetchCalls += 1;
        if (window.__shieldxFetchCalls === 1) {
          return {
            ok: true,
            status: 200,
            json: async function () { throw new SyntaxError('Unexpected end of JSON input'); }
          };
        }
        return {
          ok: true,
          status: 200,
          json: async function () { return ${JSON.stringify(completedStep)}; }
        };
      };
    </script>
    ${gatewayMarkup(controllerSource(initialState))}
  `);

  await expect(page.getByRole('button', { name: 'Retry now' })).toBeVisible();
  await expect(page.locator('#notice')).toContainText('Retrying automatically');
  await expect.poll(() => page.evaluate(() => window.__shieldxFetchCalls)).toBeGreaterThan(1);
  await expect(page.getByRole('button', { name: 'Finalize restore' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Retry now' })).toBeHidden();
  await expect(page.locator('#notice')).not.toHaveClass(/error/);
});

test('isolated restore retries a non-JSON server error from its checkpoint', async ({ page }) => {
  const initialState = {
    ok: true,
    status: 'running',
    phase: 'preflight_files',
    files_total: 15424,
    files_processed: 15375,
    batches: 205,
  };
  const completedStep = {
    ...initialState,
    ok: true,
    status: 'awaiting_finalize',
    phase: 'health',
    files_processed: 15424,
    files_publish_processed: 15424,
    can_finalize: true,
    batches: 206,
  };

  await page.setContent(`
    <script>
      window.__shieldxFetchCalls = 0;
      window.fetch = async function () {
        window.__shieldxFetchCalls += 1;
        if (window.__shieldxFetchCalls === 1) {
          return {
            ok: false,
            status: 500,
            json: async function () { throw new SyntaxError('Unexpected token < in JSON'); }
          };
        }
        return {
          ok: true,
          status: 200,
          json: async function () { return ${JSON.stringify(completedStep)}; }
        };
      };
    </script>
    ${gatewayMarkup(controllerSource(initialState))}
  `);

  await expect(page.getByRole('button', { name: 'Retry now' })).toBeVisible();
  await expect(page.locator('#notice')).toContainText('Retrying automatically');
  await expect.poll(() => page.evaluate(() => window.__shieldxFetchCalls)).toBeGreaterThan(1);
  await expect(page.getByRole('button', { name: 'Finalize restore' })).toBeVisible();
  await expect(page.locator('#notice')).not.toHaveClass(/error/);
});

test('interrupted active restore always offers rollback and retries that rollback from its checkpoint', async ({ page }) => {
  const initialState = {
    ok: true,
    status: 'running',
    phase: 'preflight_files',
    files_total: 15423,
    files_processed: 15375,
    batches: 205,
  };
  const rolledBack = {
    ...initialState,
    ok: true,
    status: 'rolled_back',
    phase: 'rolled_back',
    can_rollback: false,
    files_processed: 15423,
    batches: 206,
  };

  await page.setContent(`
    <script>
      window.__shieldxActions = [];
      window.__shieldxRollbackCalls = 0;
      window.fetch = async function (_url, options) {
        const action = new URLSearchParams(options.body).get('restore_action');
        window.__shieldxActions.push(action);
        if (action === 'step') {
          return {
            ok: true,
            status: 200,
            json: async function () { throw new SyntaxError('Unexpected end of JSON input'); }
          };
        }
        if (action === 'rollback') {
          window.__shieldxRollbackCalls += 1;
          if (window.__shieldxRollbackCalls === 1) {
            throw new TypeError('Failed to fetch');
          }
          return {
            ok: true,
            status: 200,
            json: async function () { return ${JSON.stringify(rolledBack)}; }
          };
        }
        throw new Error('Unexpected recovery action: ' + action);
      };
    </script>
    ${gatewayMarkup(controllerSource(initialState))}
  `);

  await expect(page.getByRole('button', { name: 'Retry now' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Stop restore and exit maintenance' })).toBeVisible();
  await page.getByRole('button', { name: 'Stop restore and exit maintenance' }).click();
  await expect(page.locator('#notice')).toContainText('rollback request was interrupted');
  await expect.poll(() => page.evaluate(() => window.__shieldxRollbackCalls)).toBeGreaterThan(1);
  await expect(page.locator('#phase')).toHaveText('Rolled Back');
  await expect(page.locator('#notice')).toContainText('rolled back to its pre-restore state');
  await expect(page.getByRole('button', { name: 'Retry now' })).toBeHidden();
  expect(await page.evaluate(() => window.__shieldxActions)).toEqual(['step', 'rollback', 'rollback']);
});

test('completed restore offers same-origin dashboard and homepage actions', async ({ page }) => {
  const completedState = {
    ok: true,
    status: 'completed',
    phase: 'complete',
    site_url: 'https://restore.example.test/wordpress/',
    home_url: 'https://restore.example.test/',
    dashboard_url: 'https://restore.example.test/wordpress/wp-admin/admin.php?page=shield-x-backup#shieldx-restore-points',
    files_total: 5082,
    files_publish_processed: 5082,
    batches: 332,
  };

  await page.route('https://restore.example.test/**', route => route.fulfill({
    contentType: 'text/html',
    body: gatewayMarkup(controllerSource(completedState)),
  }));
  await page.goto('https://restore.example.test/wp-content/shieldx-recovery-gateway.php');

  await expect(page.getByRole('link', { name: 'Visit homepage' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Visit homepage' })).toHaveAttribute('href', 'https://restore.example.test/');
  await expect(page.getByRole('link', { name: 'Back to dashboard' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Back to dashboard' })).toHaveAttribute(
    'href',
    'https://restore.example.test/wordpress/wp-admin/admin.php?page=shield-x-backup#shieldx-restore-points'
  );
  await page.getByRole('link', { name: 'Visit homepage' }).click();
  await expect(page).toHaveURL('https://restore.example.test/');
  await page.goBack();
  await page.getByRole('link', { name: 'Back to dashboard' }).click();
  await expect(page).toHaveURL(
    'https://restore.example.test/wordpress/wp-admin/admin.php?page=shield-x-backup#shieldx-restore-points'
  );
});
