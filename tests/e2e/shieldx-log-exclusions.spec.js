const path = require('path');
const { test, expect } = require('@playwright/test');

for (const asset of ['admin.js', 'admin.min.js']) {
  test(`log exclusions preserve leading spaces in ${asset}`, async ({ page }) => {
    await page.setContent(`
      <main data-shieldx-admin>
        <form><label><span>Log exclusions</span>
          <textarea name="log_excluded_file_logs" data-shieldx-token-field
            data-shieldx-allow-custom="0">live.log</textarea>
        </label></form>
      </main>
    `);
    const field = page.locator('textarea');
    await field.evaluate(element => {
      element.dataset.shieldxSuggestions = JSON.stringify([
        { value: 'live.log', label: 'live.log' },
        { value: 'Live.log', label: 'Live.log' },
        { value: 'one.log,two.log', label: 'one.log,two.log' },
        { value: ' live.log', label: '" live.log"' },
      ]);
    });
    await page.addScriptTag({ path: path.resolve(__dirname, '../../src/plugin/assets/js', asset) });
    await page.locator('.shieldx-token-input').focus();
    await page.locator('.shieldx-token-option[data-value=" live.log"]').click({ timeout: 5000 });
    await expect(field).toHaveValue('live.log\n live.log');
    for (const name of ['Live.log', 'one.log,two.log']) {
      await page.locator('.shieldx-token-input').focus();
      await page.locator(`.shieldx-token-option[data-value="${name}"]`).click({ timeout: 5000 });
    }
    expect(await field.evaluate(element => new FormData(element.form).get(element.name))).toBe('live.log\n live.log\nLive.log\none.log,two.log');
  });
}
