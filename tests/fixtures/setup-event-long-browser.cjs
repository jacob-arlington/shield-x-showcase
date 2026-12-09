// Attach only to the already authenticated, disposable agent-browser session.
const { chromium } = require('playwright');
const { execFile } = require('node:child_process');

const endpoint = process.argv[2];
const dbContainer = process.argv[3] || 'shieldxlongtest1122-db';
const sitePort = process.argv[4] || '18089';
if (!endpoint || !endpoint.startsWith('ws://127.0.0.1:')) throw Error('A local disposable browser endpoint is required');
if (!/^shieldx(?:longtest|scope)\w*-db$/.test(dbContainer) || !/^18\d{3}$/.test(sitePort)) throw Error('A disposable test database and port are required');
const dbPassword = process.env.SHIELDX_TEST_DB_PASSWORD || 'longtestpass';
const mysql = sql => new Promise((resolve, reject) => execFile('docker', ['exec', dbContainer, 'mysql', '-N', '-uwordpress', `-p${dbPassword}`, 'wordpress', '-e', sql], (err, out) => err ? reject(err) : resolve(out.trim())));

(async () => {
  const browser = await chromium.connectOverCDP(endpoint);
  const page = browser.contexts().flatMap(context => context.pages()).find(item => item.url().startsWith(`http://127.0.0.1:${sitePort}/`));
  if (!page) throw Error('Unexpected test site');
  const requests = [];
  page.on('requestfinished', async req => {
    if (req.url().includes('shieldx') || req.method() === 'POST') {
      const response = await req.response();
      requests.push({ method: req.method(), url: req.url(), status: response && response.status(), ms: req.timing().responseEnd });
    }
  });
  let written = 0;
  let attempted = 0;
  let pending = 0;
  let slowestWrite = 0;
  const errors = [];
  const writeEvent = () => {
    if (pending) return;
    const n = ++attempted;
    pending++;
    const started = Date.now();
    const sql = `INSERT INTO wp_shieldx_user_events (visitor_id,ip,method,uri,path,visited_at) VALUES ('writer-${n}','127.0.0.1','GET','/writer','/writer',UTC_TIMESTAMP())`;
    execFile('docker', ['exec', dbContainer, 'mysql', '-uwordpress', `-p${dbPassword}`, 'wordpress', '-e', sql], (err, _out, stderr) => {
      pending--;
      slowestWrite = Math.max(slowestWrite, Date.now() - started);
      if (err) errors.push(stderr || err.message); else written++;
    });
  };
  const writeTimer = setInterval(writeEvent, 200);
  writeEvent();
  const start = Date.now();
  try {
    await page.waitForTimeout(1000);
    if (!(await page.locator('#shieldx-setup-mode-normal').isVisible())) {
      await page.getByRole('button', { name: 'Review Normal Security' }).click();
    }
    await page.locator('#shieldx-setup-mode-normal').getByRole('button', { name: 'Apply Normal Security' }).click();
    await page.locator('[data-shieldx-setup-job]').waitFor({ timeout: 30000 });
    console.log('started', JSON.stringify({ url: page.url(), elapsedMs: Date.now() - start }));
    for (const phase of ['scope_mirror', 'scope_count', 'scope_export']) {
      let observed = false;
      const deadline = Date.now() + 180000;
      while (Date.now() < deadline) {
        const row = await mysql("SELECT option_value FROM wp_options WHERE option_name='shieldx_setup_mode_job'");
        const match = row.match(/s:5:"phase";s:\d+:"([^"]+)"/);
        if (match && match[1] === phase) { observed = true; break; }
        await page.waitForTimeout(500);
      }
      if (!observed) throw Error('Did not observe setup phase ' + phase);
      if (phase === 'scope_count') {
        const tables = await mysql("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME LIKE 'sxsetup%e%'");
        const stage = tables.split(/\s+/).find(name => /^sxsetup_e_[a-f0-9]+$/.test(name));
        if (!stage) throw Error('The captured event stage is missing');
        const stagedRows = Number(await mysql(`SELECT COUNT(*) FROM \`${stage}\``));
        if (stagedRows < 16384) throw Error('The captured event stage lost seed rows');
        console.log('count-phase-stage', JSON.stringify({ stage, stagedRows }));
      }
      if (phase === 'scope_export') await page.waitForTimeout(5000);
      const before = await page.locator('[data-shieldx-setup-job]').getAttribute('data-status');
      await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 });
      const after = await page.locator('[data-shieldx-setup-job]').getAttribute('data-status');
      console.log('reload', JSON.stringify({ phase, before, after, elapsedMs: Date.now() - start }));
    }
    clearInterval(writeTimer);
    while (pending) await new Promise(resolve => setTimeout(resolve, 100));
    if (errors.length) throw Error('Concurrent visitor writes failed: ' + errors.join('; '));
    let terminal = '';
    const deadline = Date.now() + 600000;
    while (Date.now() < deadline) {
      const row = await mysql("SELECT option_value FROM wp_options WHERE option_name='shieldx_setup_mode_job'");
      const match = row.match(/s:6:"status";s:\d+:"([^"]+)"/);
      if (match && ['completed', 'failed', 'paused', 'uncertain'].includes(match[1])) { terminal = match[1]; break; }
      await page.waitForTimeout(2000);
    }
    if (!terminal) throw Error('Setup did not reach a terminal state');
    await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 });
    const status = await page.locator('[data-shieldx-setup-job]').getAttribute('data-status');
    const info = { status, elapsedMs: Date.now() - start, written, attempted, slowestWriteMs: slowestWrite,
      requests: requests.length, slowestRequestMs: Math.max(0, ...requests.map(x => x.ms || 0)),
      posts: requests.filter(x => x.method === 'POST') };
    console.log('result', JSON.stringify(info));
    if (status !== 'completed') throw Error('Setup did not complete: ' + await page.locator('[data-shieldx-setup-job]').innerText());
    if (info.slowestRequestMs >= 121000) throw Error('A browser request exceeded the timeout');
  } finally {
    clearInterval(writeTimer);
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
