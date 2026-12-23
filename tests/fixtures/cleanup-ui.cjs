const { chromium, expect } = require('@playwright/test');
const path = require('node:path');
const fs = require('node:fs');
const base = process.env.WORDPRESS_SITE_URL;
const out = process.env.CLEANUP_OUTPUT;
if (!/^http:\/\/localhost:18952$/.test(base)) throw new Error('Use isolated test site');
(async () => {
 const browser = await chromium.launch();
 try {
  const context = await browser.newContext({viewport:{width:1480,height:960}});
  const page = await context.newPage();
  page.setDefaultTimeout(20000);
  const failures=[];
  page.on('pageerror', err => failures.push(err.message.slice(0,90)));
  const started=Date.now();
  function cleanupAction(req) {
   return req.url().includes('admin-ajax.php') && new URLSearchParams(req.postData()).get('action')?.match(/^shieldx_cleanup_([a-z]+)$/)?.[1];
  }
  page.on('request',req=>{const action=cleanupAction(req);if(action) console.log(Date.now()-started,'start',action);});
  page.on('response',async res=>{
   const action=cleanupAction(res.request());
   if(action) {
    const body=await res.json().catch(()=>({}));
    console.log(Date.now()-started,'finish',action,res.status(),body.data?.reason||body.data?.phase||'-');
   }
  });
  await page.goto(base+'/wp-login.php');
  await page.locator('#user_login').fill(process.env.WORDPRESS_ADMIN_USER);
  await page.locator('#user_pass').fill(process.env.WORDPRESS_ADMIN_PASSWORD);
  await page.locator('#wp-submit').click();
  await page.goto(base+'/wp-admin/admin.php?page=shield-x-log-rotation');
  const ui = page.locator('[data-sx-clean]');
  const btn = name=>ui.getByRole('button',{name,exact:true}).first();
  try {
   async function waitForPhase(phase) {
    const response = await page.waitForResponse(async res=>{
     if (!res.url().includes('admin-ajax.php') || !res.request().postData()?.includes('shieldx_cleanup_step')) return false;
     const data = await res.json();
     return data.data?.phase===phase;
    },{timeout:60000});
    return (await response.json()).data;
   }
   if(process.env.SHIELDX_UI_RECOVER==='1') {
    await btn('History & Recovery').click();
    await expect(btn('Restore session')).toBeVisible();
    page.once('dialog',d=>d.accept());
    const recovery=waitForPhase('done');
    await btn('Restore session').click();
    const session=await recovery;
    expect(session.removed).toBeGreaterThan(0);
    expect(session.restored).toBe(session.removed);
    console.log('PASS previous session restored from fresh browser',session.restored);
    return;
   }
   const scanButton=ui.getByRole('button',{name:/^(Scan for cleanup|Scan again)$/});
   await expect(scanButton).toBeVisible();
   const checkScanLayout=async width=>{
    await page.setViewportSize({width,height:960});
    const toolbar=ui.locator('.sx-clean-toolbar');
    const button=await toolbar.getByRole('button').boundingBox();
    const notes=await toolbar.locator('.sx-note').evaluateAll(nodes=>nodes.map(node=>node.getBoundingClientRect().toJSON()));
    expect(notes.length).toBeGreaterThan(0);
    for(const note of notes){
     if(width<=782) expect(note.top).toBeGreaterThanOrEqual(button.y+button.height+8);
     else expect(note.left).toBeGreaterThanOrEqual(button.x+button.width+8);
     expect(note.left).toBeCloseTo(notes[0].left,0);
     expect(note.right).toBeLessThanOrEqual(width);
    }
   };
   for(const width of [320,390,820,1480]) await checkScanLayout(width);
   const oldLogForm=await page.locator('#shieldx-log-scan-form').elementHandle();
   const initial = waitForPhase('ready');
   await scanButton.click();
   await expect(ui.locator('.sx-job-meter')).toBeVisible();
   const scan = await initial;
   const results=ui.locator('.sx-scan-row');
   await expect(results).toHaveCount(5);
   await expect(ui.locator('.sx-health-score')).toHaveText(/^\d+ \/ 100$/);
   const scoring=ui.locator('details').filter({hasText:'How the score works'});
   await scoring.locator('summary').click();
   const outcomes=await scoring.locator('tbody .sx-badge').allTextContents();
   expect(outcomes).toHaveLength(6);
   const scored=outcomes.filter(x=>x!=='Unavailable');
   await expect(ui.locator('.sx-health-score')).toHaveText(Math.round(100*scored.filter(x=>x==='Passed').length/scored.length)+' / 100');
   await scoring.screenshot({path:path.join(out,'health.png')});
   await scoring.locator('summary').click();
   if(process.env.SHIELDX_UI_VOLUME==='1'){
    expect(outcomes).toContain('Unavailable');
    await ui.getByLabel('WordPress revisions',{exact:true}).check();
    await expect(ui.locator('.sx-selection .sx-large-selection')).toBeVisible();
    await btn('Preview cleanup').click();
    await expect(ui.locator('.sx-panel .sx-large-selection')).toBeVisible();
    await expect(btn('Confirm cleanup')).toBeDisabled();
    await ui.locator('.sx-large-selection').screenshot({path:path.join(out,'large-selection.png')});
    await ui.getByText('Inspect selected records',{exact:true}).click();
    await btn('Clear all records').click();
    await expect(ui.locator('.sx-large-selection')).toHaveCount(0);
    await expect(btn('Confirm cleanup')).toBeDisabled();
    await btn('Change selection').click();
    await btn('Elementor').click();
    await expect(ui.getByText('Large layout',{exact:true}).first()).toBeVisible();
    await expect(ui.getByText('Long history',{exact:true}).first()).toBeVisible();
    await page.screenshot({path:path.join(out,'recommendations.png'),fullPage:true});
    await btn('Overview').click();
    await ui.getByText(/^Compare recent scans/).click();
    await expect(ui.locator('.sx-removed meter').first()).toBeVisible();
    await ui.locator('.sx-removed').first().locator('xpath=ancestor::section[1]').screenshot({path:path.join(out,'trends.png')});
    expect(failures).toEqual([]);
    console.log('PASS volume warnings, clear selection, recommendations and trend bars');
    return;
   }
   await expect(ui.getByText('Storage trends',{exact:true})).toBeVisible();
   const trend=ui.getByText(/^Compare recent scans/);
   if (await trend.count()) {
    await trend.click();
    expect(await ui.locator('.sx-trend-value').count()).toBeGreaterThanOrEqual(2);
    await trend.locator('xpath=../..').screenshot({path:path.join(out,'trends.png')});
    await trend.click();
   }
   await expect(btn('Scan again')).toBeVisible();
   await expect(ui.locator('.sx-clean-toolbar .sx-badge')).toHaveText('Scan complete');
   await expect(results.locator('.sx-badge')).toHaveCount(5);
   await expect(results.filter({hasText:'Elementor'}).locator('.sx-badge')).toHaveText('Review needed');
   const schedule=ui.getByText(/^Scheduled reports ·/);
   await expect(ui.getByLabel('Report frequency')).toBeHidden();
   await schedule.click();
   await expect(ui.getByLabel('Report frequency')).toBeVisible();
   await schedule.click();
   const protectedToggle=ui.getByText(/^Protected records ·/);
   await protectedToggle.click();
   await expect(ui.getByText('Autosaves are kept for editor recovery.')).toBeVisible();
   await protectedToggle.click();
   const eligible=Object.entries(scan.stats).filter(([,s])=>s.count).sort((a,b)=>b[1].bytes-a[1].bytes);
   if(eligible.length<5){
    const empty=ui.getByText(/^No eligible items ·/);
    await empty.click();
    await expect(ui.getByText('0 eligible',{exact:true})).toHaveCount(5-eligible.length);
    await empty.click();
   }
   const names={wordpress:'WordPress revisions',elementor:'Elementor revisions',transients:'Expired transients',spam:'Spam comments',trash:'Trashed comments'};
   await expect(ui.locator('td .sx-check')).toHaveText(eligible.map(([key])=>names[key]));
   if(scan.stats.transients.count){
    await ui.getByLabel('Expired transients',{exact:true}).check();
    await expect(ui.locator('.sx-selection')).toContainText('Regenerable transients without recovery');
    await expect(ui.locator('.sx-selection')).not.toContainText('30-day recovery');
    await ui.getByLabel('Elementor revisions',{exact:true}).check();
    await expect(ui.locator('.sx-selection')).toContainText('30-day recovery');
    await expect(ui.locator('.sx-selection')).toContainText('Selected items · '+(scan.stats.transients.count+scan.stats.elementor.count));
    await ui.locator('.sx-selection').screenshot({path:path.join(out,'mixed-selection.png')});
    await ui.getByLabel('Elementor revisions',{exact:true}).uncheck();
    await ui.getByLabel('Expired transients',{exact:true}).uncheck();
    console.log('PASS transient-only and mixed recovery indicators');
   }
   expect(scan.info.overview.logs.status).toBe('completed');
   expect(scan.info.overview.temp.status).toBe('ready');
   expect(scan.info.overview.history.failed).toBe(0);
   await expect(ui.getByText('Cleanup recommendations',{exact:true})).toBeVisible();
   await btn('Select all eligible').click();
   await expect(ui.locator('td input:checked')).toHaveCount(eligible.length);
   await btn('Clear selection').click();
   await expect(ui.locator('td input:checked')).toHaveCount(0);
   await expect(btn('Preview cleanup')).toBeDisabled();
   const checkAlignment=async selector=>{
    const checks=ui.locator(selector);
    expect(await checks.count()).toBeGreaterThan(0);
    expect(await checks.evaluateAll(labels=>labels.every(label=>{
     const box=label.querySelector('input').getBoundingClientRect();
     const text=label.querySelector('span').getBoundingClientRect();
     return box.right<text.left && Math.abs((box.top+box.bottom)-(text.top+text.bottom))<3;
    }))).toBeTruthy();
   };
   for(const width of [320,390,820,1480]){
    await checkScanLayout(width);
    await expect(ui.locator('td .sx-check')).toHaveCount(eligible.length);
    await checkAlignment('td .sx-check');
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1)).toBeTruthy();
   }
   for(const name of ['Database','Elementor','Database Insights','Files & Logs','History & Recovery']){
    await results.filter({has:page.getByText(name,{exact:true})}).click();
    await expect(ui.locator('.sx-tabs [aria-current]')).toHaveText(name);
    await btn('Overview').click();
   }
   expect(await oldLogForm.evaluate(form=>form.isConnected)).toBe(false);
   await expect(page.locator('#shieldx-log-scan-form')).toHaveCount(1);
   console.log('PASS all five linked results, refreshed log form, checkbox alignment and mobile widths');
   await page.screenshot({path:path.join(out,'overview.png')});
   await ui.locator('.sx-tabs').scrollIntoViewIfNeeded();
   await ui.locator('.sx-body').screenshot({path:path.join(out,'recommendations.png')});
   await btn('Database Insights').click();
   await expect(ui.getByText('Autoloaded options',{exact:true})).toBeVisible();
   await btn('Files & Logs').click();
   await expect(page.locator('[data-sx-clean-files]')).toBeVisible();
   await btn('Database').click();
   await expect(ui.locator('[name="keep"]')).toHaveValue('10');
   await expect(ui.locator('.sx-storage-row meter').first()).toBeVisible();
   await expect(ui.locator('.sx-storage-row meter[aria-label="—"]')).toHaveCount(0);
   await ui.locator('[name="keep"]').fill('14');
   await ui.locator('[name="days"]').fill('45');
   await ui.locator('[name="exclude"]').fill('18, 24');
   await btn('Select all eligible').click();
   await btn('Clear selection').click();
   await btn('Overview').click();
   await btn('Database').click();
   await expect(ui.locator('[name="keep"]')).toHaveValue('14');
   await expect(ui.locator('[name="days"]')).toHaveValue('45');
   await expect(ui.locator('[name="exclude"]')).toHaveValue('18, 24');
   for(const width of [320,390,820,1480]){
    await page.setViewportSize({width,height:960});
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1)).toBeTruthy();
   }
   await page.screenshot({path:path.join(out,'database.png'),fullPage:true});
   console.log('PASS saved draft across selection and tabs, responsive storage meters and bulk controls');
   await btn('Elementor').click();
   await expect(ui.getByText('Elementor history',{exact:true})).toBeVisible();
   await expect(ui.getByText('Largest Elementor layouts',{exact:true})).toBeVisible();
   expect(scan.info.layouts.length).toBeGreaterThan(0);
   await ui.getByLabel('Sort history by').selectOption('meta');
   await expect(ui.getByLabel('Sort history by')).toHaveValue('meta');
   const lookup=ui.getByRole('button',{name:/^Find history ·/}).first();
   await lookup.click();
   await expect(ui.getByLabel('Filter pages')).toHaveValue(/^#\d+$/);
   await expect(ui.locator('td .sx-check')).toHaveCount(1);
   await ui.getByLabel('Filter pages').fill('');
   await ui.getByLabel('Filter pages').press('Tab');
   await expect(ui.locator('td .sx-check')).toHaveCount(scan.pages.filter(p=>p.group==='elementor').slice(0,25).length);
   await page.setViewportSize({width:390,height:844});
   await page.screenshot({path:path.join(out,'mobile.png'),fullPage:true});
   expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1)).toBeTruthy();
   await page.setViewportSize({width:1440,height:960});
   await ui.locator('td input[type=checkbox]:enabled').first().check();
   await expect(ui.locator('.sx-selection')).toContainText('30-day recovery');
   await expect(ui.locator('.sx-selection')).toContainText('Estimated saving');
   await expect(ui.locator('.sx-selection')).not.toContainText('Selected items · 0');
   await btn('Preview cleanup').click();
   await expect(btn('Confirm cleanup')).toBeDisabled();
   await checkAlignment('td .sx-check, .sx-panel > .sx-check');
   await expect(ui.getByText(/Estimated private storage including reserve/)).toBeVisible();
   await ui.getByText('Inspect selected records',{exact:true}).click();
   await expect(ui.locator('details[open] tbody tr').first()).toBeVisible();
   const approval=ui.getByLabel('I reviewed the selection and approve deletion.');
   await approval.check();
   await btn('Clear all records').click();
   await expect(approval).toBeDisabled();
   await expect(approval).not.toBeChecked();
   const choices=ui.locator('details[open] tbody input[type=checkbox]');
   await choices.first().check();
   await expect(approval).toBeEnabled();
   await expect(choices.first()).toBeChecked();
   await expect(btn('Confirm cleanup')).toBeDisabled();
   await expect(ui.locator('details[open] tbody input:checked')).toHaveCount(1);
   await page.screenshot({path:path.join(out,'preview.png')});
   await ui.getByLabel('I reviewed the selection and approve deletion.').check();
   const finished = waitForPhase('done');
   await btn('Confirm cleanup').click();
   const result = await finished;
   expect(result.job_id).toBe(scan.job_id);
   expect(result.removed).toBe(1);
   expect(result.removed).toBeGreaterThan(0);
   await expect(btn('Restore session')).toBeVisible({timeout:45000});
   const recoveryTotals=ui.locator('.sx-panel .sx-totals strong');
   await expect(recoveryTotals).toHaveCount(4);
   await expect(recoveryTotals.first()).toHaveText(/^[1-9]/);
   await expect(ui.locator('.sx-completion').first()).toContainText('Database allocation before');
   await expect(ui.locator('.sx-completion').first()).toContainText('Recovery expires');
   expect(result.cleanupReport.selected).toBe(result.removed);
   expect(result.cleanupReport.bytes).toBeGreaterThan(0);
   expect(result.cleanupReport.groups.elementor.removed).toBe(1);
   await ui.getByText('Compare selection and results',{exact:true}).first().click();
   await expect(ui.locator('.sx-completion').first().getByText('Not removed')).toBeVisible();
   await page.screenshot({path:path.join(out,'completion.png'),fullPage:true});
   await ui.getByLabel('Filter sessions').selectOption('archive');
   await ui.getByPlaceholder('Search date or session ID').fill(scan.job_id);
   await btn('Search').click();
   await expect(ui.getByText(/Time left ·/)).toHaveCount(1);
   await expect(ui.getByText('Verify archive before recovery')).toBeVisible();
   const from=ui.getByLabel('From',{exact:true});
   await from.fill('2099-01-01');
   await expect(btn('Export CSV')).toBeDisabled();
   await from.fill('2020-01-01');
   await ui.getByLabel('Through',{exact:true}).fill('2099-01-01');
   await expect(btn('Export CSV')).toBeEnabled();
   const csv=page.waitForEvent('download');
   await btn('Export CSV').click();
   const filename=path.join(out,'filtered-history.csv');
   await (await csv).saveAs(filename);
   const lines=fs.readFileSync(filename,'utf8').trim().split(/\r?\n/);
   expect(lines).toHaveLength(2);
   expect(lines[1]).toContain(scan.job_id);
   console.log('PASS one verified record, fresh confirmation, date filters and filtered CSV');
   // A redundant status call once allowed the confirmation dialog to appear
   // before the UI would send the restore. Assert the first request after health.
   const nextActions=[];
   page.on('request',req=>{const action=cleanupAction(req);if(action) nextActions.push(action);});
   await btn('Check archive').click();
   await expect(ui.getByText(/Archive verified/)).toBeVisible();
   await expect(ui.getByText('Ready for restore review')).toBeVisible();
   await expect(recoveryTotals.nth(1)).toHaveText(/^[1-9]/);
   await ui.locator('.sx-panel .sx-totals').screenshot({path:path.join(out,'archive-summary.png')});
   await ui.getByLabel('Filter sessions').selectOption('verified');
   await expect(btn('Restore session')).toBeVisible();
   await ui.getByLabel('Filter sessions').selectOption('archive');
   await expect(ui.locator('.sx-expiry')).toHaveText(/Time left · \d+d \d+h/);
   expect(nextActions.filter(action=>action!=='health')).toEqual([]);
   const clockContext=await browser.newContext({storageState:await context.storageState()});
   const checkTime=await clockContext.newPage();
   await checkTime.clock.install({time:new Date(Date.now()+25*3600000)});
   await checkTime.goto(base+'/wp-admin/admin.php?page=shield-x-log-rotation#history');
   const sessionCard=checkTime.locator('.sx-panel').filter({hasText:scan.job_id}).first();
   await expect(sessionCard.getByText('Verify archive before recovery')).toBeVisible({timeout:20000});
   // Keep each clock jump within a signed 32-bit timer interval.
   await checkTime.clock.fastForward(20*86400000);
   await checkTime.clock.fastForward(11*86400000);
   await expect(sessionCard.getByText('Recovery unavailable')).toBeVisible();
   await expect(sessionCard.getByRole('button',{name:'Restore session'})).toHaveCount(0);
   await clockContext.close();
   console.log('PASS verified archive ages out and expired session loses restore actions');
   await page.setViewportSize({width:390,height:844});
   expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1)).toBeTruthy();
   await page.screenshot({path:path.join(out,'history-mobile.png'),fullPage:true});
   await page.setViewportSize({width:1440,height:960});
   page.once('dialog',d=>{console.log(Date.now()-started,'confirm restore');d.accept();});
   const restored = waitForPhase('done');
   await btn('Restore session').click();
   const recovered = await restored;
   expect(nextActions.find(action=>action!=='health')).toBe('restore');
   expect(recovered.job_id).toBe(scan.job_id);
   expect(recovered.restored).toBe(result.removed);
   await expect(btn('Restore session')).toHaveCount(0);
   await expect(ui.getByText('No records left to restore').first()).toBeVisible();
   await expect(ui.getByText(/Removed [1-9].*Restored [1-9]/).first()).toBeVisible();
   await page.screenshot({path:path.join(out,'recovery.png')});
   console.log('PASS six tabs, scan, selection, preview, approval, cleanup, recovery and mobile', failures);
   expect(failures).toEqual([]);
  } catch(e) {
   console.log(new URL(page.url()).pathname,failures,(await ui.first().innerText({timeout:1000}).catch(()=>'' )).slice(0,330));
   throw e;
  }
 } finally { await browser.close(); }
})().catch(e=>{console.error(e.message.slice(0,360));process.exitCode=1;});
