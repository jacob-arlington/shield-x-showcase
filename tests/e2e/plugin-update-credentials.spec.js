const path = require('node:path');
const { expect, test } = require('@playwright/test');

// Use the installed WordPress updates.js and its actual credential submit/cancel
// handlers. Intercept the fixture page and all update requests before they leave
// the browser, so the test needs neither an FTP service nor a plugin update.
for (const outcome of ['submit', 'cancel']) {
    test('plugin backup update handles the WordPress credential modal on ' + outcome, async ({ page }) => {
        const plugin = 'example/example.php';
        const fixture = '/shieldx-test-credential-screen';
        const requests = [];
        let completed = false;
        const errors = [];
        page.on('pageerror', error => errors.push(error.message));
        await page.route('**' + fixture, route => route.fulfill({
            contentType: 'text/html',
            body: `<form id="bulk-action-form"><table><tr class="plugin-update-tr" data-plugin="${plugin}">
                <td><a class="update-link" href="#">Update now</a></td></tr></table></form>
                <div id="request-filesystem-credentials-dialog" style="display:none">
                <form id="request-filesystem-credentials-form"><div id="request-filesystem-credentials-title">Connection</div>
                <input id="hostname"><input id="username"><input id="password"><input id="_fs_nonce" value="test-nonce">
                <input type="radio" name="connection_type" value="ftp" checked><button id="upgrade">Proceed</button>
                <button type="button" data-js-action="close">Cancel credentials</button></form></div>
                <script src="/wp-includes/js/jquery/jquery.min.js"></script>
                <script src="/wp-includes/js/underscore.min.js"></script>
                <script>
                    window.pagenow = 'plugins'; window.ajaxurl = '/shieldx-test-update-ajax';
                    window.wp = { i18n: { __: s => s }, template: () => () => '', a11y: { speak() {} }, deprecateL10nObject: (n, o) => o };
                    window._wpUpdatesSettings = {};
                    window.shieldxPluginProgress = { title: 'Update', begin: 'Back up and update', failed: 'Update failed',
                        offers: { '${plugin}': { name: 'Example', slug: 'example' } } };
                </script><script src="/wp-admin/js/updates.js"></script>`
        }));
        await page.route('**/shieldx-test-update-ajax*', async route => {
            const fields = Object.fromEntries(new URLSearchParams(route.request().postData()));
            expect(new URL(route.request().url()).searchParams.has('shieldx_plugin_update')).toBe(fields.action === 'update-plugin');
            requests.push(fields);
            let response;
            if (fields.action === 'shieldx_plugin_backup_progress') {
                response = { success: true, data: { status: 'completed' } };
            } else if (!fields._fs_nonce) {
                response = { success: false, data: { errorCode: 'unable_to_connect_to_filesystem', errorMessage: 'Connection required' } };
            } else if (requests.length === 2) {
                response = { success: false, data: { errorCode: 'shieldx_update_backup_pending' } };
            } else {
                completed = true;
                response = { success: true };
            }
            await route.fulfill({ json: response });
        });
        await page.goto(fixture);
        await page.waitForFunction(() => window.wp.updates.shouldRequestFilesystemCredentials);
        await page.addScriptTag({ path: path.resolve(__dirname, '../../src/plugin/assets/js/plugin-update-progress.js') });
        await page.getByText('Update now').click();
        await page.getByText('Back up and update').click();
        const modal = page.locator('#request-filesystem-credentials-dialog');
        await expect(modal).toBeVisible();
        await expect(page.locator('#shieldx-update-progress')).toBeHidden();
        if (outcome === 'cancel') {
            await modal.getByText('Cancel credentials').click();
            await expect(page.getByRole('status')).toHaveText('Connection required');
            expect(requests).toHaveLength(1);
        } else {
            await modal.locator('#hostname').fill('ftp.example.test');
            await modal.locator('#username').fill('test-user');
            await modal.getByText('Proceed').click();
            await expect.poll(() => completed).toBe(true);
            expect(requests.map(fields => fields.action)).toEqual(['update-plugin', 'update-plugin', 'shieldx_plugin_backup_progress', 'update-plugin']);
            expect(requests[1]).toMatchObject({ hostname: 'ftp.example.test', username: 'test-user', _fs_nonce: 'test-nonce' });
            expect(requests[2]).not.toHaveProperty('_fs_nonce');
            expect(new Set(requests.map(fields => fields.shieldx_request)).size).toBe(1);
        }
        expect(errors).toEqual([]);
    });
}
