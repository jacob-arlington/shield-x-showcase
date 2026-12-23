const fs = require('fs');
const path = require('path');
const { expect, test } = require('@playwright/test');

function widgetBridgeScript() {
  const source = fs.readFileSync(
    path.resolve(__dirname, '../../src/plugin/includes/Security/HumanChallenge.php'),
    'utf8',
  );
  const match = source.match(
    /private static function widgetBridgeScript\(\): string\s*\{\s*return <<<'JS'\r?\n([\s\S]*?)\r?\nJS;/,
  );

  if (!match) {
    throw new Error('Could not extract the Human Challenge widget bridge.');
  }

  return match[1];
}

test('bundled Cap widget skips the WASM fetch when no module URL is configured', async ({ page }) => {
  const requests = [];
  await page.route('**/*', async route => {
    requests.push(route.request().url());
    await route.fulfill({ contentType: 'text/html', body: '<!doctype html><title>Checkout</title>' });
  });
  await page.goto('https://checkout.test/');
  await page.addScriptTag({
    path: path.resolve(__dirname, '../../src/plugin/assets/vendor/cap/cap.min.js'),
  });

  expect(await page.evaluate(() => Boolean(customElements.get('cap-widget')))).toBe(true);
  expect(requests).toEqual(['https://checkout.test/']);
});

test('attaches only to sign-in and password-recovery forms', async ({ page }) => {
  await page.setContent(`
    <template data-shieldx-cap-template="login">
      <div class="shieldx-cap-challenge">
        <cap-widget></cap-widget>
        <input data-shieldx-cap-token type="hidden">
        <span data-shieldx-cap-required hidden>Required</span>
      </div>
    </template>
    <template data-shieldx-cap-template="password_reset">
      <div class="shieldx-cap-challenge">
        <cap-widget></cap-widget>
        <input data-shieldx-cap-token type="hidden">
        <span data-shieldx-cap-required hidden>Required</span>
      </div>
    </template>

    <form id="checkout" class="checkout payment-form" action="/checkout">
      <input name="email" type="email" autocomplete="email">
      <input name="password" type="password" autocomplete="new-password">
      <button type="submit">Place order</button>
    </form>

    <form id="registration" class="registration-form" action="/create-account">
      <input name="email" type="email" autocomplete="email">
      <input name="password" type="password" autocomplete="new-password">
      <button type="submit">Create account</button>
    </form>

    <form id="login" class="account-login" action="/account/login">
      <input name="email" type="email" autocomplete="username">
      <input name="password" type="password" autocomplete="current-password">
      <button type="submit">Sign in</button>
    </form>

    <form id="recovery" class="forgot-password" action="/forgot-password">
      <input name="email" type="email" autocomplete="email">
      <button type="submit">Reset password</button>
    </form>
  `);

  await page.addScriptTag({ content: widgetBridgeScript() });

  await expect(page.locator('#login .shieldx-cap-challenge')).toHaveCount(1);
  await expect(page.locator('#recovery .shieldx-cap-challenge')).toHaveCount(1);
  await expect(page.locator('#checkout .shieldx-cap-challenge')).toHaveCount(0);
  await expect(page.locator('#registration .shieldx-cap-challenge')).toHaveCount(0);
});

test('recognises a dynamically inserted semantic sign-in form', async ({ page }) => {
  await page.setContent(`
    <template data-shieldx-cap-template="login">
      <div class="shieldx-cap-challenge">
        <cap-widget></cap-widget>
        <input data-shieldx-cap-token type="hidden">
        <span data-shieldx-cap-required hidden>Required</span>
      </div>
    </template>
  `);
  await page.addScriptTag({ content: widgetBridgeScript() });

  await page.evaluate(() => {
    const form = document.createElement('form');
    form.id = 'dynamic-sign-in';
    form.innerHTML = `
      <input name="user_login" autocomplete="username">
      <input name="user_pass" type="password" autocomplete="current-password">
      <button type="submit">Continue</button>
    `;
    document.body.appendChild(form);
  });

  await expect(page.locator('#dynamic-sign-in .shieldx-cap-challenge')).toHaveCount(1);
});
