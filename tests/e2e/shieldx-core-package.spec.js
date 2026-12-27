const { expect, test } = require('@playwright/test');

const adminUser = process.env.WORDPRESS_ADMIN_USER || 'admin';
const adminPassword = process.env.WORDPRESS_ADMIN_PASSWORD || 'password';

async function loginAsAdmin(page, targetPath) {
  await page.goto('/wp-login.php', { waitUntil: 'domcontentloaded' });
  if (await page.locator('#user_login').count()) {
    // WordPress moves the cursor to the user name or password shortly after loading. Typing earlier can lose the password.
    await expect(page.locator('#user_login:focus, #user_pass:focus')).toHaveCount(1);
    await page.locator('#user_login').fill(adminUser);
    await page.locator('#user_pass').fill(adminPassword);
    await expect(page.locator('#user_pass')).toHaveValue(adminPassword);
    await Promise.all([
      // The login page itself is already loaded, so wait until the login has left it.
      page.waitForURL(url => !url.pathname.endsWith('/wp-login.php'), { waitUntil: 'domcontentloaded' }),
      page.locator('#wp-submit').click(),
    ]);
  }
  await page.goto(targetPath, { waitUntil: 'domcontentloaded' });
  const deferredContent = page.locator('[data-shieldx-admin-page-content]');
  if (await deferredContent.count()) {
    await expect(deferredContent).toHaveAttribute('data-shieldx-admin-page-loaded', '1');
  }
}

test.describe('WordPress.org core package', () => {
  test('toolbar license status keeps its badge on WordPress and SHIELD-X screens', async ({ page }) => {
    test.skip(process.env.SHIELDX_E2E_CORE_PACKAGE !== '1', 'Runs with the extracted public Core package.');
    await loginAsAdmin(page, '/wp-admin/plugins.php');
    for (const path of ['/wp-admin/plugins.php', '/wp-admin/index.php', '/wp-admin/admin.php?page=shield-x']) {
      await page.goto(path);
      const item = page.locator('#wp-admin-bar-shieldx-status > .ab-item');
      await expect(item).toHaveCSS('column-gap', '6px');
      const badge = item.locator('.shieldx-adminbar-state');
      await expect(badge).toBeVisible();
      await expect(badge).toHaveCSS('border-top-width', '1px');
      await expect(badge).toHaveCSS('border-radius', '999px');
    }
  });

  test('plugin backup policy rejects an unsigned settings change', async ({ page }) => {
    test.skip(process.env.SHIELDX_E2E_CORE_PACKAGE !== '1', 'Runs with the extracted public Core package.');
    await loginAsAdmin(page, '/wp-admin/plugins.php');
    const response = await page.request.post('/wp-admin/admin-post.php', {
      form: { action: 'shieldx_save_plugin_backup_policy' },
    });
    expect(response.status()).toBe(403);
  });
  test('enrolment and hardening cleanup routes enforce their preconditions', async ({ page }) => {
    test.skip(process.env.SHIELDX_E2E_CORE_PACKAGE !== '1', 'Runs with the extracted public Core package.');
    await loginAsAdmin(page, '/wp-admin/profile.php');

    const enrol = await page.request.get('/wp-admin/admin-post.php?action=shieldx_enrol_authenticator', {
      maxRedirects: 0,
    });
    expect(enrol.status()).toBe(302);
    expect(new URL(enrol.headers().location).pathname).toBe('/wp-admin/profile.php');

    await page.goto('/wp-admin/admin-post.php?action=shieldx_remove_hardening_markers');
    const confirmation = page.locator('form').filter({
      has: page.locator('input[name="action"][value="shieldx_remove_hardening_markers"]'),
    });
    await expect(confirmation.locator('input[name="_wpnonce"]')).toHaveCount(1);
    const unconfirmed = await page.request.post('/wp-admin/admin-post.php', {
      form: { action: 'shieldx_remove_hardening_markers' },
    });
    expect(unconfirmed.status()).toBe(403);
  });

  test('the extracted core ZIP renders every public core admin page without Extensions', async ({ page }) => {
    test.skip(process.env.SHIELDX_E2E_CORE_PACKAGE !== '1', 'Runs only while the generated core ZIP is installed.');
    test.setTimeout(180000);

    const pageErrors = [];
    page.on('pageerror', error => pageErrors.push(error.message));

    const pages = [
      '/wp-admin/admin.php?page=shield-x',
      '/wp-admin/admin.php?page=shield-x-setup',
      '/wp-admin/admin.php?page=shield-x-waf',
      '/wp-admin/admin.php?page=shield-x-login-security',
      '/wp-admin/admin.php?page=shield-x-scan',
      '/wp-admin/admin.php?page=shield-x-backup',
      '/wp-admin/admin.php?page=shield-x-hardening',
      '/wp-admin/admin.php?page=shield-x-lockdown',
      '/wp-admin/admin.php?page=shield-x-activity',
      '/wp-admin/admin.php?page=shield-x-log-rotation',
      '/wp-admin/admin.php?page=shield-x-system',
    ];

    for (const targetPath of pages) {
      await loginAsAdmin(page, targetPath);
      await expect(page.locator('#wpbody-content')).toBeVisible();
      await expect(page.locator('body')).not.toContainText(/Fatal error|Parse error|Uncaught Error/i);
      await expect(page.locator('.shieldx-admin-shell, .shieldx-admin-page, [data-shieldx-admin-page-content]')).not.toHaveCount(0);
    }

    await expect(page.locator('#adminmenu a[href*="page=shield-x-addons"]')).toHaveCount(0);
    expect(pageErrors).toEqual([]);
  });
});
