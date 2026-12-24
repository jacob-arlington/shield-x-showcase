const fs = require('fs');
const path = require('path');
const { expect, test } = require('@playwright/test');

const sessionPath = process.env.SHIELDX_ISOLATED_RESTORE_SESSION;

test('isolated restore browser controller survives failure, refresh, rollback, and completion', async ({ page }) => {
  test.skip(!sessionPath, 'SHIELDX_ISOLATED_RESTORE_SESSION is required.');

  const session = JSON.parse(fs.readFileSync(sessionPath, 'utf8'));
  const projectRoot = path.resolve(__dirname, '..', '..');
  const primaryPath = path.resolve(projectRoot, session.primary_path);
  const sourcePath = path.resolve(projectRoot, session.source_path);

  const openGateway = async (token) => {
    await page.setContent('<form id="open" method="post"></form>');
    await page.locator('#open').evaluate((form, values) => {
      form.action = values.url;
      for (const [name, value] of Object.entries({
        restore_action: 'open',
        job_id: values.jobId,
        browser_token: values.token,
      })) {
        const input = document.createElement('input');
        input.name = name;
        input.value = value;
        form.appendChild(input);
      }
      form.submit();
    }, {
      url: session.gateway_url,
      jobId: session.job_id,
      token,
    });
    await page.waitForLoadState('domcontentloaded');
  };

  await openGateway(session.browser_token);

  if (session.mode === 'expired') {
    await expect(page.locator('body')).toContainText('This restore page has expired');
    await expect(page.locator('body')).toContainText('Continue this restore');
    return;
  }

  await expect(page.getByRole('heading', { name: 'SHIELD-X isolated restore' })).toBeVisible();

  if (session.mode === 'resume') {
    await expect(page.locator('#notice')).toContainText('integrity verification', { timeout: 15000 });
    fs.writeFileSync(sourcePath, 'replacement');
    await page.getByRole('button', { name: 'Resume' }).click();
  } else {
    await page.waitForTimeout(100);
    await openGateway('');
    await expect(page.getByRole('heading', { name: 'SHIELD-X isolated restore' })).toBeVisible();
  }

  if (session.mode === 'rollback') {
    await expect(page.getByRole('button', { name: 'Roll back' })).toBeVisible({ timeout: 20000 });
    await page.getByRole('button', { name: 'Roll back' }).click();
    const confirm = page.getByRole('button', { name: 'Confirm rollback' });
    if (await confirm.isVisible()) await confirm.click();
    await expect(page.locator('#notice')).toContainText('rolled back', { timeout: 30000 });
    expect(fs.readFileSync(primaryPath, 'utf8')).toBe('original');
    return;
  }

  await expect(page.getByRole('button', { name: 'Finalize restore' })).toBeVisible({ timeout: 30000 });
  await page.getByRole('button', { name: 'Finalize restore' }).click();
  await page.getByRole('button', { name: 'Confirm finalize' }).click();
  await expect(page.locator('#notice')).toContainText('restore is complete', { timeout: 15000 });
  await expect(page.getByRole('link', { name: 'Visit homepage' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Back to dashboard' })).toBeVisible();
  const gatewayOrigin = new URL(session.gateway_url).origin;
  await expect(page.getByRole('link', { name: 'Visit homepage' })).toHaveAttribute('href', new RegExp('^' + gatewayOrigin.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  await expect(page.getByRole('link', { name: 'Back to dashboard' })).toHaveAttribute('href', new RegExp('^' + gatewayOrigin.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  expect(fs.readFileSync(primaryPath, 'utf8')).toBe('replacement');
});
