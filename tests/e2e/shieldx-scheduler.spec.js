const { expect, test } = require('@playwright/test');
const { execFileSync } = require('child_process');

const adminUser = process.env.WORDPRESS_ADMIN_USER || 'admin';
const adminPassword = process.env.WORDPRESS_ADMIN_PASSWORD || 'password';
const baseURL = process.env.PLAYWRIGHT_BASE_URL
  || process.env.WORDPRESS_SITE_URL
  || 'http://localhost:8080';
const e2eLicenseKey = process.env.SHIELDX_LICENSE_KEY || process.env.SHIELDX_E2E_LICENSE_KEY || 'SHIELDX-TEST-LICENSE-KEY';
const schedulerPath = '/wp-admin/admin.php?page=shield-x-scheduler';
const deferredPageTimeout = Number.parseInt(process.env.SHIELDX_E2E_DEFERRED_TIMEOUT_MS || '60000', 10);
let wordpressRuntimeUser = '';

test.setTimeout(180000);

function assignedWordPressRuntimeUser() {
  if (wordpressRuntimeUser !== '') {
    return wordpressRuntimeUser;
  }

  wordpressRuntimeUser = execFileSync(
    'docker',
    ['compose', 'exec', '-T', 'wordpress', 'stat', '-c', '%u:%g', '/var/www/html/wp-content'],
    { encoding: 'utf8', maxBuffer: 1024 * 1024 }
  ).trim();
  if (!/^\d+:\d+$/.test(wordpressRuntimeUser)) {
    throw new Error('Could not derive the WordPress content runtime identity.');
  }

  return wordpressRuntimeUser;
}

function dockerPhp(code) {
  return execFileSync('docker', ['compose', 'exec', '-T', '--user', assignedWordPressRuntimeUser(), 'wordpress', 'php'], {
    input: `<?php
chdir('/var/www/html');
require 'wp-load.php';
if (class_exists('\\\\ShieldX\\\\Core\\\\AddonRegistry')) {
    \\ShieldX\\Core\\AddonRegistry::fromWordPress()->manifests();
}
${code}
`,
    encoding: 'utf8',
    maxBuffer: 5 * 1024 * 1024,
  });
}

function runWordPressCronEvent(hook) {
  const php = `<?php
// wp cron event run bootstraps WordPress before dispatching the selected hook.
// Running wp-cron.php directly keeps its DOING_CRON guard active so a due event
// is not auto-spawned once during bootstrap and then executed a second time.
define('DOING_CRON', true);
chdir('/var/www/html');
require 'wp-cron.php';
`;

  execFileSync('docker', [
    'compose',
    'exec', '-T',
    '--user', assignedWordPressRuntimeUser(),
    'wordpress',
    'php',
  ], {
    input: php,
    encoding: 'utf8',
    maxBuffer: 5 * 1024 * 1024,
  });
}

function wpJson(code) {
  const encoded = dockerPhp(`
ob_start();
${code}
$payload = ob_get_clean();
echo base64_encode((string) $payload);
`).trim();

  return JSON.parse(Buffer.from(encoded, 'base64').toString('utf8') || '{}');
}

function captureState() {
  return dockerPhp(`
$keys = [
    \\ShieldX\\Licensing\\LicenseSettings::OPTION_NAME,
    \\ShieldX\\Core\\AddonRegistry::DISABLED_OPTION,
    'shieldx_scheduler_settings',
    'cron',
    'shieldx_e2e_scheduler_probe_state',
    'shieldx_e2e_scheduler_last_save',
    'shieldx_e2e_scheduler_force_wp_cron_disabled',
    'shieldx_e2e_scheduler_force_system_cron_unavailable',
    'shieldx_e2e_scheduler_fixture_enabled',
    'shieldx_scheduler_setup_wizard_completed',
];
$snapshot = ['options' => []];
foreach ($keys as $key) {
    $value = get_option($key, null);
    $snapshot['options'][$key] = [
        'exists' => $value !== null,
        'value' => $value,
    ];
}
echo base64_encode((string) wp_json_encode($snapshot));
`).trim();
}

function restoreState(snapshot) {
  dockerPhp(`
$snapshot = json_decode((string) base64_decode(${JSON.stringify(snapshot)}), true);
if (is_array($snapshot) && isset($snapshot['options']) && is_array($snapshot['options'])) {
    foreach ($snapshot['options'] as $key => $record) {
        if (!is_string($key) || !is_array($record)) {
            continue;
        }
        if (empty($record['exists'])) {
            delete_option($key);
            continue;
        }
        update_option($key, $record['value'] ?? null, false);
    }
}
wp_clear_scheduled_hook('shieldx_e2e_scheduler_probe');
`);
}

function removeStaleSchedulerFixture() {
  dockerPhp(`
delete_option('shieldx_e2e_scheduler_fixture_enabled');
wp_clear_scheduled_hook('shieldx_e2e_scheduler_probe');
`);
}

function prepareSchedulerFixture() {
  dockerPhp(`
update_option(\\ShieldX\\Core\\AddonRegistry::DISABLED_OPTION, [], false);
$licenseKey = ${JSON.stringify(e2eLicenseKey)};
\\ShieldX\\Licensing\\LicenseSettings::fromWordPress()->save([
    'status' => \\ShieldX\\Licensing\\LicenseSettings::STATUS_ACTIVE,
    // Model a current protected stored key without contacting a license
    // service. Plaintext is intentionally rejected by the production gate.
    'license_key' => \\ShieldX\\Licensing\\LicenseSettings::protectLicenseKey($licenseKey),
    'license_key_mask' => \\ShieldX\\Licensing\\LicenseSettings::maskLicenseKey($licenseKey),
    'instance' => home_url('/'),
    'expires' => 'never',
    'activation_limit' => 0,
    'activation_count' => 1,
    'activation_remaining' => 0,
    'activated_at' => gmdate('c'),
    'last_checked_at' => gmdate('c'),
]);

delete_option('shieldx_e2e_scheduler_probe_state');
delete_option('shieldx_e2e_scheduler_last_save');
delete_option('shieldx_e2e_scheduler_force_wp_cron_disabled');
delete_option('shieldx_e2e_scheduler_force_system_cron_unavailable');
update_option('shieldx_e2e_scheduler_fixture_enabled', '1', false);
update_option('shieldx_scheduler_setup_wizard_completed', '1', false);
wp_clear_scheduled_hook('shieldx_e2e_scheduler_probe');
\\ShieldX\\Core\\AddonRegistry::fromWordPress()->manifests();
`);
}

function schedulerProbeState() {
  return wpJson(`
$settings = get_option('shieldx_scheduler_settings', []);
$taskSettings = is_array($settings) && isset($settings['tasks']['e2e.scheduler_probe']) && is_array($settings['tasks']['e2e.scheduler_probe'])
    ? $settings['tasks']['e2e.scheduler_probe']
    : [];
$schedule = wp_get_schedule('shieldx_e2e_scheduler_probe');
$next = wp_next_scheduled('shieldx_e2e_scheduler_probe');
$schedules = wp_get_schedules();
$scheduleKey = is_string($schedule) ? $schedule : '';
$state = get_option('shieldx_e2e_scheduler_probe_state', []);
$lastSave = get_option('shieldx_e2e_scheduler_last_save', []);
echo wp_json_encode([
    'task_settings' => $taskSettings,
    'schedule' => $scheduleKey,
    'next' => $next ? (int) $next : 0,
    'interval' => isset($schedules[$scheduleKey]['interval']) ? (int) $schedules[$scheduleKey]['interval'] : 0,
    'state' => is_array($state) ? $state : [],
    'last_save' => is_array($lastSave) ? $lastSave : [],
], JSON_UNESCAPED_SLASHES);
`);
}

function forceDueSchedulerProbe() {
  return wpJson(`
update_option('shieldx_scheduler_settings', [
    'tasks' => [
        'e2e.scheduler_probe' => [
            'enabled' => true,
            'recurrence' => 'custom',
            'custom_interval_minutes' => 5,
        ],
    ],
], false);
delete_option('shieldx_e2e_scheduler_probe_state');
delete_option('shieldx_e2e_scheduler_last_save');
wp_clear_scheduled_hook('shieldx_e2e_scheduler_probe');
wp_schedule_event(time() - 60, 'shieldx_scheduler_every_5_minutes', 'shieldx_e2e_scheduler_probe');
echo wp_json_encode([
    'schedule' => wp_get_schedule('shieldx_e2e_scheduler_probe'),
    'next' => (int) wp_next_scheduled('shieldx_e2e_scheduler_probe'),
]);
`);
}

function forceWpCronDisabledWarning() {
  dockerPhp(`
update_option('shieldx_e2e_scheduler_force_wp_cron_disabled', true, false);
update_option('shieldx_e2e_scheduler_force_system_cron_unavailable', true, false);
update_option('shieldx_scheduler_setup_wizard_completed', '1', false);
`);
}

async function gotoReady(page, path, options = {}) {
  const waitForDeferred = options.waitForDeferred !== false;

  await page.goto(path, { waitUntil: 'domcontentloaded' });
  const deferredContent = page.locator('[data-shieldx-admin-page-content]');

  if (waitForDeferred && await deferredContent.count()) {
    await expect(deferredContent).toHaveAttribute('data-shieldx-admin-page-loaded', '1', { timeout: deferredPageTimeout });
  }
}

async function addWordPressAdminCookies(context) {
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

async function loginAsAdmin(page, targetPath = schedulerPath, options = {}) {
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

function probeRow(page) {
  return page.locator('tr').filter({ hasText: 'E2E Scheduler Probe' }).first();
}

async function setNativeCheckbox(locator, checked) {
  await locator.evaluate((node, value) => {
    node.checked = Boolean(value);
    node.dispatchEvent(new Event('input', { bubbles: true }));
    node.dispatchEvent(new Event('change', { bubbles: true }));
  }, checked);
}

async function submitForm(page, form, expectedNotice) {
  await form.evaluate(node => node.requestSubmit());

  if (expectedNotice) {
    await expect(page.locator('.notice-success')).toContainText(expectedNotice, { timeout: 30000 });
  }
}

test.describe('SHIELD-X Scheduler add-on', () => {
  test.beforeEach(() => {
    removeStaleSchedulerFixture();
  });

  test.afterAll(() => {
    removeStaleSchedulerFixture();
  });

  test('saves custom cadence, schedules the task, and clears it when disabled', async ({ page }) => {
    const snapshot = captureState();

    try {
      prepareSchedulerFixture();
      await loginAsAdmin(page);

      const schedulerShell = page.locator('.wrap.shieldx-admin > .shieldx-scheduler-shell.shieldx-scheduler-page');
      const metrics = schedulerShell.locator('.shieldx-metrics');
      const firstSection = schedulerShell.locator('.shieldx-scheduler-section').first();
      await expect(schedulerShell).toBeVisible();
      await expect(schedulerShell).toHaveCSS('margin-top', '14px');
      await expect(schedulerShell).toHaveCSS('padding-top', '2px');
      await expect(metrics).toBeVisible();
      await expect(firstSection).toBeVisible();
      await expect(firstSection).toHaveCSS('margin-top', '12px');
      await expect(page.getByRole('heading', { name: /SHIELD-X Scheduler/i })).toBeVisible();
      await expect(page.locator('script[src*="scheduler-admin.js"]')).toHaveCount(1);
      await expect(page.locator('body')).not.toContainText(/Fatal error|Parse error|Uncaught Error/i);

      const row = probeRow(page);
      await expect(row).toBeVisible();
      await expect(row).toContainText('Safe Playwright scheduler probe.');

      const form = row.locator('form.shieldx-scheduler-task-form');
      const enabled = form.locator('input[name="enabled"]');
      const cadence = form.locator('[data-shieldx-scheduler-recurrence]');
      const customCadence = form.locator('[data-shieldx-scheduler-custom-cadence]');
      const minutes = form.locator('input[name="custom_interval_minutes"]');

      await setNativeCheckbox(enabled, true);
      await cadence.selectOption('custom');
      await expect(customCadence).toBeVisible();
      await expect(minutes).toBeEnabled();
      await minutes.fill('7');
      await submitForm(page, form, 'Task schedule saved.');
      await expect(probeRow(page).locator('form.shieldx-scheduler-task-form input[name="enabled"]')).toBeChecked();
      await expect(probeRow(page).locator('[data-shieldx-scheduler-recurrence]')).toHaveValue('custom');
      await expect(probeRow(page).locator('input[name="custom_interval_minutes"]')).toHaveValue('7');
      await expect(probeRow(page)).not.toContainText('Not scheduled');

      let state = schedulerProbeState();
      expect(state.task_settings).toMatchObject({
        enabled: true,
        recurrence: 'custom',
        custom_interval_minutes: 7,
      });
      expect(state.last_save.task_id).toBe('e2e.scheduler_probe');
      expect(state.schedule).toBe('shieldx_scheduler_every_7_minutes');
      expect(state.interval).toBe(420);
      expect(state.next).toBeGreaterThan(0);

      const savedForm = probeRow(page).locator('form.shieldx-scheduler-task-form');
      await setNativeCheckbox(savedForm.locator('input[name="enabled"]'), false);
      await savedForm.locator('[data-shieldx-scheduler-recurrence]').selectOption('daily');
      await submitForm(page, savedForm, 'Task schedule saved.');
      state = schedulerProbeState();
      expect(state.task_settings.enabled).toBe(false);
      expect(state.task_settings.recurrence).toBe('daily');
      expect(state.schedule).toBe('');
      expect(state.next).toBe(0);
    } finally {
      restoreState(snapshot);
    }
  });

  test('run now executes the registered scheduler task', async ({ page }) => {
    const snapshot = captureState();

    try {
      prepareSchedulerFixture();
      await loginAsAdmin(page);

      const row = probeRow(page);
      await expect(row).toBeVisible();

      const runForm = row.locator('form').filter({
        has: page.locator('input[name="action"][value="shieldx_scheduler_run_task"]'),
      });
      await submitForm(page, runForm, 'Task ran.');
      await expect(probeRow(page)).toContainText('Completed');
      await expect(probeRow(page)).not.toContainText('Fatal error');

      const state = schedulerProbeState();
      expect(state.state.runs).toBe(1);
      expect(state.state.last_task_id).toBe('e2e.scheduler_probe');
      expect(state.state.last_status).toBe('completed');
      expect(String(state.state.last_run_at || '')).toMatch(/^20\d{2}-\d{2}-\d{2}T/);
    } finally {
      restoreState(snapshot);
    }
  });

  test('runs an overdue scheduler task through the WordPress cron event runner', async () => {
    const snapshot = captureState();

    try {
      prepareSchedulerFixture();
      const dueState = forceDueSchedulerProbe();
      expect(dueState.schedule).toBe('shieldx_scheduler_every_5_minutes');
      expect(dueState.next).toBeGreaterThan(0);
      expect(dueState.next).toBeLessThanOrEqual(Math.floor(Date.now() / 1000));

      // Execute the registered event through WordPress's official cron runner
      // under the dynamically derived site runtime identity.
      runWordPressCronEvent('shieldx_e2e_scheduler_probe');

      await expect.poll(() => schedulerProbeState().state.runs || 0, { timeout: 30000 }).toBe(1);
      const state = schedulerProbeState();
      expect(['hook', 'e2e.scheduler_probe']).toContain(state.state.last_task_id);
      expect(state.state.last_status).toBe('completed');
      expect(state.schedule).toBe('shieldx_scheduler_every_5_minutes');
      expect(state.next).toBeGreaterThan(Math.floor(Date.now() / 1000));
    } finally {
      restoreState(snapshot);
    }
  });

  test('cron disabled warning can be ignored for the browser session', async ({ page }) => {
    const snapshot = captureState();

    try {
      prepareSchedulerFixture();
      forceWpCronDisabledWarning();
      await loginAsAdmin(page);

      const warning = page.locator('[data-shieldx-scheduler-cron-warning]');
      await expect(warning).toBeVisible();
      await expect(warning).toContainText('WordPress cron is disabled.');
      await expect(warning.getByRole('button', { name: 'Enable WordPress cron' })).toBeVisible();
      await expect(warning.getByRole('button', { name: 'Ignore for this session' })).toBeVisible();

      await warning.getByRole('button', { name: 'Ignore for this session' }).click();
      await expect(warning).toBeHidden();

      await page.reload({ waitUntil: 'domcontentloaded' });
      await expect(page.locator('[data-shieldx-scheduler-cron-warning]')).toBeHidden();
    } finally {
      restoreState(snapshot);
    }
  });
});
