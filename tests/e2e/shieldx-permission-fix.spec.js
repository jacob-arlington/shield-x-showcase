const { expect, test } = require('@playwright/test');
const { execFileSync } = require('child_process');

const adminUser = process.env.WORDPRESS_ADMIN_USER || 'admin';
const adminPassword = process.env.WORDPRESS_ADMIN_PASSWORD || 'password';
const baseURL = process.env.PLAYWRIGHT_BASE_URL
  || process.env.WORDPRESS_SITE_URL
  || 'http://localhost:8080';
const deferredPageTimeout = Number.parseInt(process.env.SHIELDX_E2E_DEFERRED_TIMEOUT_MS || '60000', 10);

test.setTimeout(120000);

async function gotoReady(page, path, options = {}) {
  const waitForDeferred = options.waitForDeferred !== false;

  await page.goto(path, { waitUntil: 'domcontentloaded' });
  const deferredContent = page.locator('[data-shieldx-admin-page-content]');

  if (waitForDeferred && await deferredContent.count()) {
    await expect(deferredContent).toHaveAttribute('data-shieldx-admin-page-loaded', '1', { timeout: deferredPageTimeout });
  }
}

async function addWordPressAdminCookies(context) {
  if (process.env.SHIELDX_E2E_COOKIE_AUTH === '0') {
    return false;
  }

  const php = `<?php
chdir('/var/www/html');
require 'wp-load.php';
$user = get_user_by('login', ${JSON.stringify(adminUser)});
if (!$user) {
    fwrite(STDERR, "Missing WordPress admin user.\\n");
    exit(1);
}
$expiration = time() + 3600;
$cookies = [];
foreach ([[AUTH_COOKIE, 'auth', '/wp-admin'], [LOGGED_IN_COOKIE, 'logged_in', '/']] as $item) {
    [$name, $scheme, $path] = $item;
    $cookies[] = [
        'name' => $name,
        'value' => wp_generate_auth_cookie((int) $user->ID, $expiration, $scheme),
        'path' => $path,
        'httpOnly' => true,
        'secure' => false,
        'sameSite' => 'Lax',
    ];
}
echo wp_json_encode($cookies, JSON_UNESCAPED_SLASHES);
`;

  try {
    const output = execFileSync('docker', ['compose', 'exec', '-T', 'wordpress', 'php'], {
      input: php,
      encoding: 'utf8',
      maxBuffer: 1024 * 1024,
    });
    const cookies = JSON.parse(output).map(cookie => {
      const { path, ...browserCookie } = cookie;

      return {
        ...browserCookie,
        url: new URL(path, baseURL).toString(),
      };
    });
    await context.addCookies(cookies);

    return true;
  } catch (error) {
    return false;
  }
}

async function loginAsAdmin(page, targetPath, options = {}) {
  if (await addWordPressAdminCookies(page.context())) {
    await gotoReady(page, targetPath, options);
    if (await page.locator('[data-shieldx-admin]').isVisible().catch(() => false)) {
      return;
    }
  }

  await gotoReady(page, '/wp-login.php', { waitForDeferred: false });

  if (await page.locator('#user_login').isVisible().catch(() => false)) {
    await page.locator('#user_login').fill(adminUser);
    await page.locator('#user_pass').fill(adminPassword);
    await Promise.all([
      page.waitForLoadState('domcontentloaded'),
      page.locator('#wp-submit').click(),
    ]);
  }

  await gotoReady(page, targetPath, options);

  if (await page.locator('#user_login').isVisible().catch(() => false)) {
    throw new Error('WordPress admin login failed. Check WORDPRESS_ADMIN_USER and WORDPRESS_ADMIN_PASSWORD.');
  }
}

test.describe('SHIELD-X Permission Fix', () => {
  test('continues the Permission Fix progressive job from the modal', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-lockdown#shieldx-permission-fix');

    const form = page.locator('[data-shieldx-permission-fix-form]');
    await expect(form).toBeVisible();
    const modal = page.locator('[data-shieldx-scan-modal]');
    await expect(modal.locator('[data-shieldx-scan-modal-continue]')).toHaveAttribute('hidden', '');

    const firstContinue = page.waitForResponse(response => (
      response.url().includes('action=shieldx_continue_permission_fix')
        && response.url().includes('shieldx_ajax_progress=1')
    ), { timeout: 60000 });

    await form.locator('[data-shieldx-permission-fix-button]').click();

    await expect(modal).toBeVisible();

    const response = await firstContinue;
    const payload = JSON.parse(await response.text());

    expect(response.ok(), JSON.stringify(payload)).toBe(true);
    expect(payload.status, JSON.stringify(payload)).not.toBe('failed');
    expect(payload.error || '', JSON.stringify(payload)).not.toContain('invalid or has expired');

    await expect(modal).not.toContainText('The Permission Fix batch job is invalid or has expired.');
    await expect(modal.locator('[data-shieldx-scan-modal-title]')).toContainText(/Permission Fix (in progress|complete)/, { timeout: 60000 });
  });
});
