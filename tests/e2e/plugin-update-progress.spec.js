const path = require('node:path');
const { expect, test } = require('@playwright/test');

for (const failure of ['noPackage', 'licence', 'disconnect', 'single', 'bulk', 'external']) {
    test('update dialog handles ' + failure + ' without bypassing backups', async ({ page }) => {
        const calls = [];
        await page.route('**/fixture', route => route.fulfill({
            contentType: 'text/html',
            body: `<form name="upgrade-plugins">
                <input type="checkbox" name="checked[]" value="one/main.php" checked>
                <input type="checkbox" name="checked[]" value="two/main.php" ${failure === 'single' ? '' : 'checked'}>
                <button>Update Plugins</button></form>
                <script>
                window.ajaxurl = '/fixture-ajax';
                window.shieldxPluginProgress = {
                    dashboard: 'Go to dashboard', dashboardUrl: '${failure === 'external' ? 'https://elsewhere.invalid/' : '/site/wp-admin/network/index.php'}', dismiss: 'Close',
                    title: 'Updates', begin: 'Start', batch: 'Start', next: 'Continue to next plugin', done: 'Done',
                    missingPackage: 'No package', uncertain: 'Unconfirmed', skip: 'Skip backup',
                    offers: {
                        'one/main.php': { name: 'One', slug: 'one', noPackage: ${failure === 'noPackage'} },
                        'two/main.php': { name: 'Two', slug: 'two', skip: 'second-skip-nonce' }
                    }
                };</script>`
        }));
        await page.route('**/fixture-ajax*', route => {
            const fields = Object.fromEntries(new URLSearchParams(route.request().postData()));
            calls.push(fields);
            if (failure === 'disconnect') return route.abort();
            return route.fulfill({ json: failure === 'licence' && fields.plugin === 'one/main.php'
                ? { success: false, data: { errorMessage: '<b>Licence expired</b>' } }
                : { success: true } });
        });
        await page.goto('/fixture');
        await page.addScriptTag({ path: path.resolve(__dirname, '../../src/plugin/assets/js/plugin-update-progress.js') });
        await page.getByText('Update Plugins').click();
        await page.getByText('Start').click();
        if (['single', 'bulk', 'external'].includes(failure)) {
            await expect(page.getByRole('status')).toHaveText('Done');
            const link = page.getByRole('link', { name: 'Go to dashboard' });
            if (failure === 'external') {
                await expect(page.getByRole('button', { name: 'Close' })).toBeVisible();
                await expect(link).toHaveCount(0);
            } else {
                await expect(link).toBeFocused();
                await expect(link).toHaveAttribute('href', new URL('/site/wp-admin/network/index.php', page.url()).href);
                await expect(page.locator('#shieldx-update-progress button:visible')).toHaveCount(0);
            }
            expect(calls).toHaveLength(failure === 'single' ? 1 : 2);
            for (const call of calls) expect(call.shieldx_skip_backup).toBe('');
            return;
        }
        const reason = { licence: 'Licence expired', noPackage: 'No package', disconnect: 'Unconfirmed' }[failure];
        await expect(page.getByRole('status')).toHaveText(reason);
        await expect(page.getByRole('link', { name: 'Go to dashboard' })).toHaveCount(0);
        const next = page.getByText('Continue to next plugin');
        await expect(page.getByText('Skip backup')).toBeHidden();
        expect(calls).toHaveLength(failure === 'noPackage' ? 0 : 1);
        if (failure === 'disconnect') {
            await expect(next).toBeHidden();
            return;
        }
        await next.click();
        await expect(page.getByRole('status')).toHaveText('Done');
        await expect(page.locator('li')).toHaveText('One — ' + reason);
        await expect(page.getByRole('button', { name: 'Close' })).toBeVisible();
        await expect(page.getByRole('link', { name: 'Go to dashboard' })).toHaveCount(0);
        expect(calls.at(-1)).toMatchObject({ plugin: 'two/main.php', shieldx_skip_backup: '' });
    });
}

for (const width of [390, 1280]) {
    test(`update dialog removes the WordPress top margin only from its title at ${width}px`, async ({ page }) => {
        await page.setViewportSize({ width, height: 800 });
        const assets = '/wp-content/plugins/xerotact-shield-x-security/assets';
        await page.route('**' + assets + '/css/plugin-update-progress.css', route => route.fulfill({
            path: path.resolve(__dirname, '../../src/plugin/assets/css/plugin-update-progress.css')
        }));
        await page.route('**/shieldx-test-update-screen', route => route.fulfill({
            contentType: 'text/html',
            body: `<!doctype html>
                <link rel="stylesheet" href="/wp-admin/css/common.min.css">
                <link rel="stylesheet" href="/wp-includes/css/buttons.min.css">
                <link rel="stylesheet" href="${assets}/css/plugin-update-progress.css">
                <body class="wp-admin wp-core-ui update-core-php">
                <h2>Plugins</h2>
                <form name="upgrade-plugins">
                    <input type="checkbox" name="checked[]" value="example/example.php" checked>
                    <button>Update Plugins</button>
                </form>
                <script>
                    window.shieldxPluginProgress = {
                        title: 'Updating plugins', begin: 'Back up and update', close: 'Cancel',
                        queued: 'Ready to update.', skip: 'Skip this backup and update',
                        offers: { 'example/example.php': { name: 'Xerotact SHIELD-X Security' } }
                    };
                </script>`
        }));
        await page.goto('/shieldx-test-update-screen');
        await page.addScriptTag({ path: path.resolve(__dirname, '../../src/plugin/assets/js/plugin-update-progress.js') });
        await page.getByRole('button', { name: 'Update Plugins' }).click();
        await expect(page.getByRole('dialog', { name: 'Updating plugins' })).toBeVisible();
        await expect(page.locator('#shieldx-update-progress section')).toHaveCSS('padding-top', '24px');
        await expect(page.locator('body > h2')).not.toHaveCSS('margin-top', '0px');
        await expect(page.locator('#shieldx-update-title')).toHaveCSS('margin-top', '0px');
    });
}
