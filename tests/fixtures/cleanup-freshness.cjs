const { chromium, expect } = require('@playwright/test');
const path = require('node:path');
const base = process.env.WORDPRESS_SITE_URL;
if (base !== 'http://localhost:18952') throw new Error('Disposable Cleanup test site required');
(async () => {
 const browser = await chromium.launch();
 try {
  const page = await browser.newPage({viewport:{width:1440,height:960}});
  await page.goto(base+'/wp-login.php');
  await page.locator('#user_login').fill(process.env.WORDPRESS_ADMIN_USER);
  await page.locator('#user_pass').fill(process.env.WORDPRESS_ADMIN_PASSWORD);
  await page.locator('#wp-submit').click();
  const url=base+'/wp-admin/admin.php?page=shield-x-log-rotation#database';
  await page.goto(url);
  const ui=page.locator('[data-sx-clean]');
  const scan=ui.getByRole('button',{name:'Save rules and scan'});
  await expect(scan).toBeVisible();
  await expect(ui.getByText('Scan complete',{exact:true})).toBeVisible();
  await expect(ui.getByRole('button',{name:'Select all eligible'})).toBeVisible();
  const storage=ui.getByRole('heading',{name:'Database storage'}).locator('..');
  await storage.screenshot({path:path.join(process.env.CLEANUP_OUTPUT,'storage.png')});
  await page.setViewportSize({width:390,height:860});
  await storage.screenshot({path:path.join(process.env.CLEANUP_OUTPUT,'storage-mobile.png')});
  await page.clock.setFixedTime(new Date(Date.now()+25*3600000));
  await page.reload();
  await expect(ui.getByText('Scan outdated',{exact:true})).toBeVisible();
  await expect(ui.getByText(/over 24 hours old/)).toBeVisible();
  await expect(ui.getByRole('button',{name:'Preview cleanup'})).toHaveCount(0);
  await expect(ui.locator('td input:enabled')).toHaveCount(0);
  await expect(scan).toBeEnabled();
  console.log('PASS stale scan warning, selection disabled and rescan available');
 } finally { await browser.close(); }
})().catch(e=>{console.error(e.message.slice(0,330));process.exitCode=1;});
