const { expect, test } = require('@playwright/test');
const { execFileSync } = require('child_process');
const { randomBytes } = require('crypto');

const adminUser = process.env.WORDPRESS_ADMIN_USER || 'admin';
const adminPassword = process.env.WORDPRESS_ADMIN_PASSWORD || 'password';
const baseURL = process.env.PLAYWRIGHT_BASE_URL
  || process.env.WORDPRESS_SITE_URL
  || 'http://localhost:8080';
const deferredPageTimeout = Number.parseInt(process.env.SHIELDX_E2E_DEFERRED_TIMEOUT_MS || '60000', 10);
const extensionsPlugin = 'xerotact-shield-x-extensions/xerotact-shield-x-extensions.php';
let wordpressRuntimeUser = '';

test.setTimeout(420000);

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

function wpPhp(code, user = '') {
  user = user || assignedWordPressRuntimeUser();
  const args = ['compose', '--profile', 'tools', 'run', '--rm', '-T'];
  args.push('--user', user);
  args.push('--entrypoint', 'php', 'wpcli');

  return execFileSync('docker', args, {
    input: `<?php
chdir('/var/www/html');
require 'wp-load.php';
${code}
`,
    encoding: 'utf8',
    maxBuffer: 1024 * 1024,
  });
}

function wpPhpAsWebUser(code) {
  return wpPhp(code, assignedWordPressRuntimeUser());
}

function shadowBulkFixture(operation) {
  return wpPhp(`
$_SERVER['DOCUMENT_ROOT'] = rtrim(ABSPATH, '/');
$args = [${JSON.stringify(operation)}];
include WP_CONTENT_DIR . '/shield-x-fixtures/shadow-bulk-acceptance.php';
`).trim();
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

  const output = execFileSync('docker', ['compose', '--profile', 'tools', 'run', '--rm', '-T', '--entrypoint', 'php', 'wpcli'], {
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
}

async function loginAsAdmin(page, targetPath) {
  await addWordPressAdminCookies(page.context());
  await gotoReady(page, targetPath);

  if (await page.locator('#user_login').isVisible().catch(() => false)) {
    await page.locator('#user_login').fill(adminUser);
    await page.locator('#user_pass').fill(adminPassword);
    await Promise.all([
      page.waitForLoadState('domcontentloaded'),
      page.locator('#wp-submit').click(),
    ]);
    await gotoReady(page, targetPath);
  }

  await expect(page.locator('[data-shieldx-admin]')).toBeVisible();
}

async function openAccordionPanel(page, selector) {
  const panel = page.locator(selector);
  const toggle = panel.locator('.shieldx-accordion-toggle').first();

  if (await toggle.count()) {
    const expanded = await toggle.getAttribute('aria-expanded');
    if (expanded !== 'true') {
      await toggle.click();
    }
  }
}

function getOption(name) {
  return wpPhp(`
echo (string) get_option(${JSON.stringify(name)}, '');
`).trim();
}

function setOption(name, value) {
  wpPhp(`
update_option(${JSON.stringify(name)}, ${JSON.stringify(value)}, false);
`);
}

function extensionPluginActive() {
  return wpPhp(`
require_once ABSPATH . 'wp-admin/includes/plugin.php';
echo is_plugin_active(${JSON.stringify(extensionsPlugin)}) ? '1' : '0';
`).trim() === '1';
}

function setExtensionPluginActive(enabled) {
  const output = wpPhp(`
require_once ABSPATH . 'wp-admin/includes/plugin.php';
$plugin = ${JSON.stringify(extensionsPlugin)};
if (${enabled ? 'true' : 'false'}) {
    $result = activate_plugin($plugin, '', false, false);
    if (is_wp_error($result)) {
        echo wp_json_encode(['ok' => false, 'message' => $result->get_error_message()], JSON_UNESCAPED_SLASHES);
        exit;
    }
} else {
    deactivate_plugins($plugin, false, false);
}
echo wp_json_encode(['ok' => is_plugin_active($plugin)], JSON_UNESCAPED_SLASHES);
`);

  return JSON.parse(output);
}

function coreAddonEnabled(addonId) {
  return wpPhp(`
$registry = \\ShieldX\\Core\\AddonRegistry::fromWordPress();
echo in_array(${JSON.stringify(addonId)}, $registry->disabledIds(), true) ? '0' : '1';
`).trim() === '1';
}

function coreAddonLoaded(addonId) {
  return wpPhp(`
$manifests = \\ShieldX\\Core\\AddonRegistry::fromWordPress()->manifests();
echo isset($manifests[${JSON.stringify(addonId)}]) ? '1' : '0';
`).trim() === '1';
}

function setCoreAddonEnabled(addonId, enabled) {
  const output = wpPhp(`
$result = \\ShieldX\\Core\\AddonRegistry::fromWordPress()->setModuleEnabled(${JSON.stringify(addonId)}, ${enabled ? 'true' : 'false'});
echo wp_json_encode($result, JSON_UNESCAPED_SLASHES);
`);

  return JSON.parse(output);
}

function recoveryStateSnapshot() {
  return wpPhpAsWebUser(`
$repository = \\ShieldXRecovery\\RecoveryRepository::fromWordPress();
$repository->ensure();
echo base64_encode(wp_json_encode($repository->readState(), JSON_UNESCAPED_SLASHES));
`).trim();
}

function seedRestoringRecoveryCandidate(candidateId) {
  const result = wpPhpAsWebUser(`
$repository = \\ShieldXRecovery\\RecoveryRepository::fromWordPress();
$repository->ensure();
$state = $repository->readState();
$candidateId = ${JSON.stringify(candidateId)};
$state['candidates'][$candidateId] = [
    'candidate_id' => $candidateId,
    'status' => 'restoring',
    'restore_id' => 'restore-e2e-open-active',
    'created_at' => gmdate('c'),
    'scope' => 'browser_action_coverage',
    'pulse_anomalies' => [],
];
$saved = $repository->writeState($state);
echo $saved ? '1' : '0';
`).trim();

  return result === '1';
}

function restoreRecoveryState(snapshot) {
  wpPhpAsWebUser(`
$decoded = base64_decode(${JSON.stringify(snapshot)}, true);
$state = is_string($decoded) ? json_decode($decoded, true) : null;
if (!is_array($state)) {
    fwrite(STDERR, "Could not decode the Recovery state snapshot.\n");
    exit(1);
}
$repository = \\ShieldXRecovery\\RecoveryRepository::fromWordPress();
if (!$repository->writeState($state)) {
    fwrite(STDERR, "Could not restore the Recovery state snapshot.\n");
    exit(1);
}
$user = get_user_by('login', ${JSON.stringify(adminUser)});
if ($user) {
    delete_transient('shieldx_recovery_rollback_fail_' . (int) $user->ID);
}
`);
}

function backupInfo(backupId) {
  const output = wpPhp(`
$backupId = ${JSON.stringify(backupId)};
$backup = \\ShieldX\\Maintenance\\DatabaseBackupManager::fromWordPress()->backupById($backupId);
$path = is_array($backup) ? (string) ($backup['_path'] ?? '') : '';
echo wp_json_encode([
    'found' => is_array($backup),
    'path' => $path,
    'is_file' => $path !== '' && is_file($path),
    'extension' => $path !== '' ? strtolower(pathinfo($path, PATHINFO_EXTENSION)) : '',
    'tables' => is_array($backup) && isset($backup['tables']) && is_array($backup['tables']) ? count($backup['tables']) : 0,
], JSON_UNESCAPED_SLASHES);
`);

  return JSON.parse(output);
}

function createRestorePointCleanupFixture() {
  const suffix = randomBytes(16).toString('hex');
  const oldId = `restore-20010101-010101-${suffix}`;
  const retainedId = `restore-20010103-010101-${suffix}`;
  const output = wpPhpAsWebUser(`
$root = rtrim(str_replace('\\\\', '/', \\ShieldX\\Storage\\FileStorage::fromWordPress()->baseDir()), '/') . '/restore-points';
if (!is_dir($root) && !wp_mkdir_p($root)) {
    fwrite(STDERR, "Could not create restore point fixture root.\\n");
    exit(1);
}
$fixtures = [
    ${JSON.stringify(oldId)} => '2001-01-01T01:01:01+00:00',
    ${JSON.stringify(retainedId)} => '2001-01-03T01:01:01+00:00',
];
foreach ($fixtures as $restoreId => $createdAt) {
    $directory = $root . '/' . $restoreId;
    if (!wp_mkdir_p($directory . '/files')) {
        fwrite(STDERR, "Could not create restore point fixture.\\n");
        exit(1);
    }
    file_put_contents($directory . '/files/playwright-fixture.txt', $restoreId);
    file_put_contents($directory . '/manifest.json', wp_json_encode([
        'restore_id' => $restoreId,
        'created_at' => $createdAt,
        'snapshot_mode' => 'full',
        'base_restore_id' => '',
        'files' => [],
        'file_index' => [],
        'files_count' => 0,
    ], JSON_UNESCAPED_SLASHES));
}
echo wp_json_encode([
    'old_id' => ${JSON.stringify(oldId)},
    'retained_id' => ${JSON.stringify(retainedId)},
    'cutoff' => '2001-01-02',
], JSON_UNESCAPED_SLASHES);
`);

  return JSON.parse(output);
}

function restorePointCleanupFixtureState(fixture) {
  const output = wpPhp(`
$root = rtrim(str_replace('\\\\', '/', \\ShieldX\\Storage\\FileStorage::fromWordPress()->baseDir()), '/') . '/restore-points';
echo wp_json_encode([
    'old_exists' => is_dir($root . '/' . ${JSON.stringify(fixture.old_id)}),
    'retained_exists' => is_dir($root . '/' . ${JSON.stringify(fixture.retained_id)}),
], JSON_UNESCAPED_SLASHES);
`);

  return JSON.parse(output);
}

function removeRestorePointCleanupFixture(fixture) {
  wpPhpAsWebUser(`
$root = rtrim(str_replace('\\\\', '/', \\ShieldX\\Storage\\FileStorage::fromWordPress()->baseDir()), '/') . '/restore-points';
$restoreIds = [${JSON.stringify(fixture.old_id)}, ${JSON.stringify(fixture.retained_id)}];
foreach ($restoreIds as $restoreId) {
    if (!preg_match('/^restore-2001010[13]-010101-[a-f0-9]{32}$/', $restoreId)) {
        continue;
    }
    $directory = $root . '/' . $restoreId;
    if (!is_dir($directory)) {
        continue;
    }
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($iterator as $entry) {
        if ($entry->isDir() && !$entry->isLink()) {
            rmdir($entry->getPathname());
        } else {
            unlink($entry->getPathname());
        }
    }
    rmdir($directory);
}
`);
}

function createDeletableRestorePointFixture() {
  const suffix = randomBytes(16).toString('hex');
  const output = wpPhpAsWebUser(`
$directory = rtrim(str_replace('\\\\', '/', \\ShieldX\\Storage\\FileStorage::fromWordPress()->baseDir()), '/') . '/playwright-restore-handoff';
if (!wp_mkdir_p($directory)) {
    fwrite(STDERR, "Could not create restore handoff fixture directory.\\n");
    exit(1);
}
$sourcePath = $directory . '/playwright-' . ${JSON.stringify(suffix)} . '.txt';
file_put_contents($sourcePath, 'SHIELD-X restore handoff fixture');
$result = \\ShieldX\\Maintenance\\RestorePointManager::fromWordPress()->create('playwright_restore_handoff', [$sourcePath], 1, false);
if (empty($result['ok']) || (string) ($result['restore_id'] ?? '') === '') {
    fwrite(STDERR, (string) ($result['message'] ?? 'Could not create restore handoff fixture.') . "\\n");
    exit(1);
}
echo wp_json_encode([
    'restore_id' => (string) $result['restore_id'],
    'source_path' => $sourcePath,
], JSON_UNESCAPED_SLASHES);
`);

  return JSON.parse(output);
}

function restorePointFixtureExists(fixture) {
  return wpPhp(`
$root = rtrim(str_replace('\\\\', '/', \\ShieldX\\Storage\\FileStorage::fromWordPress()->baseDir()), '/') . '/restore-points';
echo is_dir($root . '/' . ${JSON.stringify(fixture.restore_id)}) ? '1' : '0';
`).trim() === '1';
}

function removeDeletableRestorePointFixture(fixture) {
  wpPhpAsWebUser(`
$root = rtrim(str_replace('\\\\', '/', \\ShieldX\\Storage\\FileStorage::fromWordPress()->baseDir()), '/') . '/restore-points';
$restoreId = ${JSON.stringify(fixture.restore_id)};
if (!preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId)) {
    exit(1);
}
$directory = $root . '/' . $restoreId;
if (is_dir($directory)) {
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($iterator as $entry) {
        if ($entry->isDir() && !$entry->isLink()) {
            rmdir($entry->getPathname());
        } else {
            unlink($entry->getPathname());
        }
    }
    rmdir($directory);
}
$sourcePath = ${JSON.stringify(fixture.source_path || '')};
if ($sourcePath !== '' && is_file($sourcePath)) {
    unlink($sourcePath);
}
`);
}

test('retention policy controls stay aligned across responsive widths', async ({ page }) => {
  await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup');
  await openAccordionPanel(page, '#shieldx-restore-points');

  const form = page.locator('form.shieldx-restore-retention-form');
  await expect(form).toHaveCount(1);

  await page.setViewportSize({ width: 1600, height: 900 });
  const desktopLayout = await form.evaluate((element) => {
    const styles = window.getComputedStyle(element);
    return {
      display: styles.display,
      columns: styles.gridTemplateColumns.trim().split(/\s+/).filter(Boolean).length,
      labels: Array.from(element.querySelectorAll('label')).map((label) => {
        const rect = label.getBoundingClientRect();
        return {
          left: Math.round(rect.left),
          top: Math.round(rect.top),
          width: Math.round(rect.width),
        };
      }),
      button: (() => {
        const button = element.querySelector('button[type="submit"]');
        const rect = button.getBoundingClientRect();
        return { top: Math.round(rect.top), width: Math.round(rect.width) };
      })(),
    };
  });
  expect(desktopLayout.display).toBe('grid');
  expect(desktopLayout.columns).toBe(3);
  expect(desktopLayout.labels).toHaveLength(3);
  expect(Math.max(...desktopLayout.labels.map((label) => label.top))
    - Math.min(...desktopLayout.labels.map((label) => label.top))).toBeLessThanOrEqual(1);
  expect(desktopLayout.labels[0].width).toBeGreaterThan(0);
  expect(desktopLayout.labels[1].width).toBeGreaterThan(0);
  expect(desktopLayout.labels[2].width).toBeGreaterThan(0);
  expect(desktopLayout.button.top).toBeGreaterThan(Math.max(...desktopLayout.labels.map((label) => label.top)));
  expect(desktopLayout.button.width).toBeGreaterThan(0);

  await page.setViewportSize({ width: 640, height: 900 });
  const mobileColumns = await form.evaluate((element) => (
    window.getComputedStyle(element).gridTemplateColumns.trim().split(/\s+/).filter(Boolean).length
  ));
  expect(mobileColumns).toBe(1);
  await expect(form.locator('button[type="submit"]')).toHaveCSS('width', /\d+px/);
});

test('restore point cleanup deletes only local points before the selected date', async ({ page }) => {
  const fixture = createRestorePointCleanupFixture();

  try {
    expect(restorePointCleanupFixtureState(fixture)).toEqual({
      old_exists: true,
      retained_exists: true,
    });

    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup');
    await openAccordionPanel(page, '#shieldx-restore-points');

    const cleanupForm = page.locator('form').filter({
      has: page.locator('input[name="action"][value="shieldx_delete_restore_points_before"]'),
    });
    await expect(cleanupForm).toBeVisible();
    await cleanupForm.locator('input[name="delete_before_date"]').fill(fixture.cutoff);

    page.once('dialog', dialog => dialog.accept());
    await Promise.all([
      page.waitForURL(/shieldx_restore_points_cleaned=1/, { timeout: 30000 }),
      cleanupForm.getByRole('button', { name: 'Clean restore points', exact: true }).click(),
    ]);

    await expect(page.locator('body')).toContainText(
      `1 local restore point older than ${fixture.cutoff} was deleted`,
      { timeout: deferredPageTimeout }
    );
    expect(restorePointCleanupFixtureState(fixture)).toEqual({
      old_exists: false,
      retained_exists: true,
    });
  } finally {
    removeRestorePointCleanupFixture(fixture);
  }
});

for (const missingCount of [0, 5]) {
test(`accept all confirms every file in a large shadow scan session (${missingCount} missing)`, async ({ page }) => {
  const sessionId = 'feedfacefeedfacefeedfacefeedface';

  try {
    // Finish the authenticated admin bootstrap before seeding. A delayed
    // background scan from an earlier test must not classify the fixture files
    // as trusted between fixture creation and session rendering.
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup');

    const seeded = JSON.parse(shadowBulkFixture(missingCount ? 'seed-missing' : 'seed'));
    expect(seeded).toEqual({
      session_id: sessionId,
      pending: 1005,
    });

    await gotoReady(page, '/wp-admin/index.php');
    const shadowNotice = page.locator('.notice').filter({ hasText: 'SHIELD-X shadow scan is ready.' });
    await expect(shadowNotice).toBeVisible();

    await gotoReady(
      page,
      `/wp-admin/admin.php?page=shield-x-backup&shieldx_shadow_scanned=1&shieldx_shadow_scan=${sessionId}&shieldx_shadow_changes=1005#shieldx-file-shadow-copies`
    );

    const acceptAll = page.getByRole('button', { name: 'Accept all', exact: true });
    await expect(acceptAll).toBeVisible();
    await expect(page.getByRole('button', { name: 'Acknowledge deletion', exact: true })).toHaveCount(missingCount);

    await acceptAll.evaluate(button => {
      const form = button.form;
      form.addEventListener('submit', () => {
        const button = form.querySelector('button[type="submit"]');
        window.sessionStorage.setItem('shieldxE2eBulkSubmitState', JSON.stringify({
          disabled: button.disabled,
          label: button.textContent.trim(),
        }));
      });
    });

    page.once('dialog', dialog => dialog.accept());
    await Promise.all([
      page.waitForURL(new RegExp(`shieldx_shadow_session_confirmed=1.*shieldx_shadow_ok=${1005 - missingCount}.*shieldx_shadow_missing_acknowledged=${missingCount}`), { timeout: 120000 }),
      acceptAll.click(),
    ]);

    const submitState = await page.evaluate(() => JSON.parse(
      window.sessionStorage.getItem('shieldxE2eBulkSubmitState') || '{}'
    ));
    expect(submitState).toEqual({
      disabled: true,
      label: 'Accepting files...',
    });
    expect(shadowBulkFixture('count')).toBe('0');
    await expect(page.locator('body')).toContainText(`${1005 - missingCount} files trusted, ${missingCount} missing files acknowledged, 0 failed.`);
    await expect(page.getByRole('button', { name: 'Accept all', exact: true })).toHaveCount(0);

    await gotoReady(page, '/wp-admin/admin.php?page=shield-x-backup#shieldx-file-shadow-copies');
    const completedSession = page.locator('.shieldx-shadow-session-card').filter({ hasText: sessionId });
    await expect(completedSession).toHaveCount(1);
    await expect(completedSession).toContainText('Review complete');
    await expect(completedSession).toContainText('No changed files remain pending in this session.');
    await expect(completedSession.getByRole('button', { name: /Accept next/ })).toHaveCount(0);

    await gotoReady(page, '/wp-admin/index.php');
    await expect(shadowNotice).toHaveCount(0);
  } finally {
    shadowBulkFixture('cleanup');
  }
});
}

test('compare plugin from file review brings the comparison result into view', async ({ page }) => {
  test.setTimeout(60000);
  await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-scan&shieldx_review_file=wp-content%2Fplugins%2Fwpvulnerability%2Fassets%2Fadmin.js#shieldx-file-review');
  const review = page.locator('#shieldx-file-review');
  await expect(review.getByRole('link', { name: 'Review with AI', exact: true })).toBeVisible();
  await expect(review.getByRole('link', { name: 'Review with AI', exact: true })).toHaveAttribute('href', /page=shield-x-ai(?:&|$)/);
  await review.getByRole('link', { name: 'Compare original', exact: true }).click();
  const result = page.locator('#shieldx-plugin-compare-result');
  await expect(page).toHaveURL(/#shieldx-plugin-compare-result$/);
  await expect(result).toContainText('Installed file matches the official WordPress.org plugin package.');
  await expect(result.getByRole('heading', { name: 'Installed plugin file', exact: true })).toBeVisible();
  await expect(result.getByRole('heading', { name: 'Official plugin file', exact: true })).toBeVisible();
  await expect.poll(() => result.evaluate(element => Math.round(element.getBoundingClientRect().top))).toBeGreaterThanOrEqual(-1);
  await expect.poll(() => result.evaluate(element => Math.round(element.getBoundingClientRect().top))).toBeLessThan(200);
});

test('shadow file preview opens the shared scan review without accepting changes', async ({ page }) => {
  test.setTimeout(90000);
  const sessionId = 'feedfacefeedfacefeedfacefeedface';
  try {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup');
    shadowBulkFixture('seed-missing');
    await gotoReady(page, `/wp-admin/admin.php?page=shield-x-backup&shieldx_shadow_scanned=1&shieldx_shadow_scan=${sessionId}#shieldx-file-shadow-copies`);
    const session = page.locator('.shieldx-shadow-session-card').filter({ hasText: sessionId });
    const deleted = session.locator('.shieldx-remediation-item').filter({ hasText: 'file-001.txt' });
    await expect(deleted).toContainText('File deleted');
    await expect(deleted.getByRole('button', { name: 'Confirm current', exact: true })).toHaveCount(0);
    await expect(deleted.getByRole('link', { name: 'Preview', exact: true })).toHaveCount(0);
    const available = session.locator('.shieldx-remediation-item').filter({ hasText: 'file-006.txt' });
    await expect(available.getByRole('button', { name: 'Confirm current', exact: true })).toBeVisible();
    const preview = available.getByRole('link', { name: 'Preview', exact: true });
    await expect(preview).toBeVisible();
    await expect(preview).toHaveAttribute('href', /page=shield-x-scan&shieldx_review_file_token=.+#shieldx-file-review$/);
    await preview.click();
    await expect(page.locator('#shieldx-file-review')).toBeVisible({ timeout: deferredPageTimeout });
    await expect(page.locator('#shieldx-file-review')).toContainText('file-006.txt');
    await expect(page.locator('#shieldx-file-review')).toContainText('Preview is read-only for safe admin review.');
    await expect(page.locator('#shieldx-file-review')).toContainText('current-6');
    expect(shadowBulkFixture('count')).toBe('1005');
  } finally {
    shadowBulkFixture('cleanup');
  }
});

test('shadow deletion acknowledgement and next batch preserve pending review counts', async ({ page }) => {
  test.setTimeout(90000);
  const sessionId = 'feedfacefeedfacefeedfacefeedface';
  try {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup');
    shadowBulkFixture('seed-missing');
    await gotoReady(page, `/wp-admin/admin.php?page=shield-x-backup&shieldx_shadow_scanned=1&shieldx_shadow_scan=${sessionId}#shieldx-file-shadow-copies`);
    const session = page.locator('.shieldx-shadow-session-card').filter({ hasText: sessionId });
    const deleted = session.locator('.shieldx-remediation-item').filter({ hasText: 'file-001.txt' });
    await expect(deleted).toContainText('File deleted');
    await expect(deleted.getByRole('button', { name: 'Confirm current', exact: true })).toHaveCount(0);
    page.once('dialog', dialog => dialog.accept());
    await Promise.all([
      page.waitForURL(/shieldx_shadow_missing_acknowledged=1/, { timeout: 20000 }),
      deleted.getByRole('button', { name: 'Acknowledge deletion', exact: true }).click({ timeout: 20000 }),
    ]);
    expect(shadowBulkFixture('count')).toBe('1004');

    await gotoReady(page, `/wp-admin/admin.php?page=shield-x-backup&shieldx_shadow_scanned=1&shieldx_shadow_scan=${sessionId}#shieldx-file-shadow-copies`);
    await expect(session.getByRole('button', { name: 'Accept next 25', exact: true })).toBeVisible();
    await expect(session.getByRole('button', { name: 'Accept next 25', exact: true })).toBeEnabled();
    page.once('dialog', dialog => dialog.accept());
    await Promise.all([
      page.waitForURL(/shieldx_shadow_ok=21.*shieldx_shadow_missing_acknowledged=4/, { timeout: 20000 }),
      session.getByRole('button', { name: 'Accept next 25', exact: true }).press('Enter', { timeout: 10000 }),
    ]);
    expect(shadowBulkFixture('count')).toBe('979');
    await gotoReady(page, '/wp-admin/index.php');
    await expect(page.locator('.notice').filter({ hasText: 'SHIELD-X shadow scan is ready.' })).toContainText('979 changed files');
  } finally {
    shadowBulkFixture('cleanup');
  }
});

test('restore point delete rejects an incorrect administrator password', async ({ page }) => {
  test.setTimeout(90000);
  const fixture = createDeletableRestorePointFixture();

  try {
    expect(restorePointFixtureExists(fixture)).toBe(true);

    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup');
    await openAccordionPanel(page, '#shieldx-restore-points');

    let restorePointCard = page.locator('[data-shieldx-restore-point-item]').filter({
      hasText: fixture.restore_id,
    });
    await expect(restorePointCard).toBeVisible({ timeout: deferredPageTimeout });
    await restorePointCard.getByRole('button', { name: 'Delete local restore point', exact: true }).click();

    let deleteDialog = page.getByRole('dialog', { name: 'Delete restore point?' });
    await expect(deleteDialog).toBeVisible();
    await expect(deleteDialog).toContainText('This cannot be undone.');
    const deleteAlertIcon = deleteDialog.locator('.shieldx-restore-delete-alert-icon');
    expect(await deleteAlertIcon.evaluate((element) => getComputedStyle(element).display)).toBe('flex');
    expect(await deleteAlertIcon.evaluate((element) => getComputedStyle(element).marginTop)).toBe('0px');
    await expect(deleteAlertIcon.locator('path[fill="currentColor"]')).toHaveCount(0);
    await expect(deleteDialog.locator('input[name="shieldx_current_password"]')).toBeFocused();
    await deleteDialog.locator('input[name="shieldx_current_password"]').fill('not-the-admin-password');
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'domcontentloaded' }),
      deleteDialog.getByRole('button', { name: 'Delete restore point', exact: true }).click(),
    ]);

    const deferredAfterWrongPassword = page.locator('[data-shieldx-admin-page-content]');
    if (await deferredAfterWrongPassword.count()) {
      await expect(deferredAfterWrongPassword).toHaveAttribute('data-shieldx-admin-page-loaded', '1', { timeout: deferredPageTimeout });
    }
    await expect(page.locator('body')).toContainText('The administrator password did not match. The restore point was not deleted.');
    expect(restorePointFixtureExists(fixture)).toBe(true);
  } finally {
    removeDeletableRestorePointFixture(fixture);
  }
});

test('active Recovery restore requires administrator re-authentication before reopening', async ({ page }) => {
  test.setTimeout(90000);
  test.skip(!coreAddonLoaded('shieldx-recovery'), 'SHIELD-X Recovery is required.');

  const candidateId = `rc-e2e-active-${randomBytes(8).toString('hex')}`;
  const originalState = recoveryStateSnapshot();

  try {
    expect(seedRestoringRecoveryCandidate(candidateId)).toBe(true);
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-recovery');

    const form = page.locator('form').filter({
      has: page.locator('input[name="action"][value="shieldx_recovery_open_active_restore"]'),
    }).filter({ has: page.locator(`input[name="candidate_id"][value="${candidateId}"]`) });
    await expect(form).toBeVisible({ timeout: deferredPageTimeout });
    await form.locator('input[name="current_admin_password"]').fill('not-the-admin-password');
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'domcontentloaded' }),
      form.getByRole('button', { name: 'Open active restore', exact: true }).click(),
    ]);

    const deferredAfterRejection = page.locator('[data-shieldx-admin-page-content]');
    if (await deferredAfterRejection.count()) {
      await expect(deferredAfterRejection).toHaveAttribute('data-shieldx-admin-page-loaded', '1', { timeout: deferredPageTimeout });
    }
    await expect(page.locator('body')).toContainText('Current admin password did not match.');
  } finally {
    restoreRecoveryState(originalState);
  }
});

test('restore point delete removes the selected local restore point with the current administrator password', async ({ page }) => {
  test.setTimeout(90000);
  const fixture = createDeletableRestorePointFixture();

  try {
    expect(restorePointFixtureExists(fixture)).toBe(true);

    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup');
    await openAccordionPanel(page, '#shieldx-restore-points');

    const restorePointCard = page.locator('[data-shieldx-restore-point-item]').filter({
      hasText: fixture.restore_id,
    });
    await expect(restorePointCard).toBeVisible({ timeout: deferredPageTimeout });
    await restorePointCard.getByRole('button', { name: 'Delete local restore point', exact: true }).click();

    const deleteDialog = page.getByRole('dialog', { name: 'Delete restore point?' });
    await expect(deleteDialog).toBeVisible();
    await expect(deleteDialog).toContainText('This cannot be undone.');
    await deleteDialog.locator('input[name="shieldx_current_password"]').fill(adminPassword);
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'domcontentloaded' }),
      deleteDialog.getByRole('button', { name: 'Delete restore point', exact: true }).click(),
    ]);

    const deferredAfterDelete = page.locator('[data-shieldx-admin-page-content]');
    if (await deferredAfterDelete.count()) {
      await expect(deferredAfterDelete).toHaveAttribute('data-shieldx-admin-page-loaded', '1', { timeout: deferredPageTimeout });
    }
    await expect(page.locator('body')).toContainText(
      'Local restore point deleted. Linked database backup files and remote copies were retained.'
    );
    expect(restorePointFixtureExists(fixture)).toBe(false);
  } finally {
    removeDeletableRestorePointFixture(fixture);
  }
});

test('restore point restore offers no-terminal recovery handoff when Recovery is unavailable', async ({ page }) => {
  const fixture = createDeletableRestorePointFixture();
  const extensionsWereActive = extensionPluginActive();
  const recoveryAddonWasEnabled = coreAddonLoaded('shieldx-recovery') && coreAddonEnabled('shieldx-recovery');

  try {
    if (recoveryAddonWasEnabled) {
      expect(setCoreAddonEnabled('shieldx-recovery', false).ok).toBe(true);
      expect(coreAddonEnabled('shieldx-recovery')).toBe(false);
    }
    if (extensionsWereActive) {
      expect(setExtensionPluginActive(false).ok).toBe(false);
      expect(extensionPluginActive()).toBe(false);
    }

    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup');
    await openAccordionPanel(page, '#shieldx-restore-points');

    const restorePointCard = page.locator('[data-shieldx-restore-point-item]').filter({
      hasText: fixture.restore_id,
    });
    await expect(restorePointCard).toBeVisible({ timeout: deferredPageTimeout });
    await restorePointCard.getByRole('button', { name: 'Restore local', exact: true }).click();

    const dialog = page.getByRole('dialog', { name: 'Restore without terminal access' });
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText(fixture.restore_id);
    await expect(dialog).toContainText('Open Extensions');
    await expect(dialog).toContainText('Use your hosting control panel');
    await expect(dialog).toContainText('Copy support request');
    await expect(dialog.locator('input[name="action"][value="shieldx_download_restore_handoff"]')).toHaveCount(1);
    await expect(dialog.locator('input[name="restore_id"]')).toHaveValue(fixture.restore_id);

    const downloadPromise = page.waitForEvent('download');
    await dialog.getByRole('button', { name: 'Download host handoff', exact: true }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toMatch(/^shield-x-restore-handoff-\d{8}-\d{6}\.json$/);
    const stream = await download.createReadStream();
    let handoff = '';
    for await (const chunk of stream) {
      handoff += chunk.toString();
    }
    expect(handoff).toContain('shieldx-hosting-restore-handoff-v1');
    expect(handoff).toContain(fixture.restore_id);
    expect(handoff).toContain('database credentials');
    expect(handoff).not.toContain('/var/www');

    await dialog.getByText('Advanced: restore with WP-CLI', { exact: true }).click();
    await expect(dialog).toContainText('Manual restore has no resume or rollback.');
    await expect(dialog).toContainText('RESTORE LIVE SITE');
    const copyButtons = dialog.locator('[data-shieldx-copy]');
    await expect(copyButtons).toHaveCount(3);
    await expect(copyButtons.nth(1)).toHaveAttribute(
      'data-shieldx-copy',
      'wp shield-x db restore-points --user=<administrator>'
    );
    await expect(copyButtons.nth(2)).toHaveAttribute(
      'data-shieldx-copy',
      `wp shield-x db restore-point-manual ${fixture.restore_id} --source=local --user=<administrator>`
    );
    await expect(page.locator('form input[name="action"][value="shieldx_restore_restore_point"]')).toHaveCount(0);
  } finally {
    if (extensionsWereActive) {
      expect(setExtensionPluginActive(true).ok).toBe(true);
      expect(extensionPluginActive()).toBe(true);
    }
    if (recoveryAddonWasEnabled) {
      expect(setCoreAddonEnabled('shieldx-recovery', true).ok).toBe(true);
      expect(coreAddonEnabled('shieldx-recovery')).toBe(true);
    }
    removeDeletableRestorePointFixture(fixture);
  }
});

test('backup page creates a zip database backup and restores the database from it', async ({ page }) => {
  const originalTitle = getOption('blogname');
  const beforeTitle = `SHIELD-X Playwright restore before ${Date.now()}`;
  const afterTitle = `SHIELD-X Playwright restore after ${Date.now()}`;

  try {
    setOption('blogname', beforeTitle);

    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup');
    await expect(page.getByRole('heading', { name: 'Database Backups' })).toBeVisible();
    await openAccordionPanel(page, '#shieldx-database-backups');
    await expect(page.getByRole('button', { name: 'Create database backup', exact: true })).toBeVisible();

    await page.getByRole('button', { name: 'Create database backup', exact: true }).click();
    const backupModal = page.getByRole('dialog', { name: 'Backup complete' });
    await expect(backupModal).toBeVisible({ timeout: 240000 });
    const viewResults = backupModal.getByRole('link', { name: 'View results', exact: true });
    await expect(viewResults).toBeVisible();
    const resultsHref = await viewResults.getAttribute('href');
    expect(resultsHref || '').toContain('shieldx_db_backup_created=db-');
    const createdUrl = new URL(resultsHref, page.url());
    const backupId = createdUrl.searchParams.get('shieldx_db_backup_created') || '';
    expect(backupId).toMatch(/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]+$/);
    await backupModal.locator('.shieldx-modal-close').click();
    await expect(backupModal).toBeHidden();
    await expect(page.locator('#shieldx-database-backups')).toContainText(backupId, { timeout: 30000 });
    expect(page.url()).not.toContain('shieldx_db_backup_created=');

    await gotoReady(page, `/wp-admin/admin.php?page=shield-x-backup&shieldx_db_backup_created=${encodeURIComponent(backupId)}#shieldx-database-backups`);
    await openAccordionPanel(page, '#shieldx-database-backups');
    const backupItem = page.locator('.shieldx-remediation-item--db').filter({ hasText: backupId }).first();
    await expect(backupItem).toBeVisible();
    await expect(backupItem.getByRole('button', { name: 'Restore database', exact: true })).toBeVisible();

    const info = backupInfo(backupId);
    expect(info.found).toBe(true);
    expect(info.is_file).toBe(true);
    expect(info.extension).toBe('zip');
    expect(info.tables).toBeGreaterThan(0);

    setOption('blogname', afterTitle);
    expect(getOption('blogname')).toBe(afterTitle);

    await expect(backupItem.getByRole('button', { name: 'Restore database', exact: true })).toBeVisible();
    page.once('dialog', dialog => dialog.accept());
    await Promise.all([
      page.waitForURL(new RegExp(`shieldx_db_backup_restored=${backupId}`), { timeout: 300000 }),
      page.evaluate(id => {
        const items = Array.from(document.querySelectorAll('.shieldx-remediation-item--db'));
        const item = items.find(node => (node.textContent || '').includes(id));
        if (!item) {
          throw new Error(`Could not find backup item ${id}`);
        }
        const buttons = Array.from(item.querySelectorAll('button'));
        const button = buttons.find(node => (node.textContent || '').trim() === 'Restore database');
        if (!button) {
          throw new Error(`Could not find restore button for ${id}`);
        }
        button.click();
      }, backupId),
    ]);

    expect(getOption('blogname')).toBe(beforeTitle);

    const response = await page.goto('/', { waitUntil: 'domcontentloaded' });
    const status = response ? response.status() : 0;
    expect(status).toBeGreaterThanOrEqual(200);
    expect(status).toBeLessThan(400);
    const bodyText = (await page.locator('body').innerText()).trim();
    expect(bodyText.length).toBeGreaterThan(10);
    await expect(page.locator('body')).not.toContainText(/SHIELD-X blocked this request|Request blocked|Too many requests|Fatal error|Parse error|Uncaught Error/i);
  } finally {
    setOption('blogname', originalTitle);
  }
});

test('full backup shows a useful preparing state before its first server response', async ({ page }) => {
  await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup#shieldx-restore-points');
  await openAccordionPanel(page, '#shieldx-restore-points');

  let releaseResponse;
  const requestStarted = new Promise(resolve => {
    releaseResponse = resolve;
  });
  let requestObserved;
  const requestObservedPromise = new Promise(resolve => {
    requestObserved = resolve;
  });

  await page.route('**/wp-admin/admin-post.php**', async route => {
    const request = route.request();
    const body = request.postData() || '';

    if (request.method() !== 'POST' || !body.includes('shieldx_create_restore_point') || !body.includes('restore_point_mode') || !body.includes('full')) {
      await route.continue();
      return;
    }

    requestObserved();
    await requestStarted;
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ok: true,
        status: 'completed',
        scan_id: 'restore-20990101-000000-deadbeef00',
        redirect_url: '/wp-admin/admin.php?page=shield-x-backup&shieldx_restore_created=restore-20990101-000000-deadbeef00#shieldx-restore-points',
        progress: {
          status: 'completed',
          percent: 100,
          files_processed: 1,
          files_total: 1,
          batches: 1,
          scope_label: 'Full backup complete.',
        },
      }),
    });
  });

  await page.getByRole('button', { name: 'Create full backup', exact: true }).click();
  await requestObservedPromise;

  const modal = page.locator('[data-shieldx-scan-modal]');
  const progressbar = modal.locator('[data-shieldx-scan-modal-progressbar]');
  await expect(modal).toBeVisible();
  await expect(modal.locator('[data-shieldx-scan-modal-title]')).toHaveText('Full backup in progress');
  await expect(modal.locator('[data-shieldx-scan-modal-stage]')).toContainText('Creating the recoverable full-backup job');
  await expect(progressbar).toHaveClass(/is-indeterminate/);
  await expect(modal.locator('[data-shieldx-scan-modal-percent-label]')).toHaveText('Status');
  await expect(modal.locator('[data-shieldx-scan-modal-percent]')).toHaveText('Starting');
  await expect(modal.locator('[data-shieldx-scan-modal-files-label]')).toHaveText('Backup');
  await expect(modal.locator('[data-shieldx-scan-modal-files]')).toHaveText('Preparing database export');
  await expect(modal.locator('[data-shieldx-scan-modal-batches-label]')).toHaveText('Database');
  await expect(modal.locator('[data-shieldx-scan-modal-batches]')).toHaveText('Queued');
  await expect(modal.locator('[data-shieldx-scan-modal-scope]')).toHaveText('Full WordPress root and complete database.');

  releaseResponse();
  await expect(modal.locator('[data-shieldx-scan-modal-title]')).toHaveText('Full backup complete');
});

test('full backup keeps its preparation display when a running response has no metrics', async ({ page }) => {
  await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup#shieldx-restore-points');
  await openAccordionPanel(page, '#shieldx-restore-points');

  await page.route('**/wp-admin/admin-post.php**', async route => {
    const request = route.request();
    const body = request.postData() || '';

    if (request.method() !== 'POST' || !body.includes('shieldx_create_restore_point') || !body.includes('restore_point_mode') || !body.includes('full')) {
      await route.continue();
      return;
    }

    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ok: true,
        status: 'running',
        scan_id: 'restore-20990101-000000-deadbeef00',
        progress: {
          status: 'running',
        },
      }),
    });
  });

  await page.getByRole('button', { name: 'Create full backup', exact: true }).click();

  const modal = page.locator('[data-shieldx-scan-modal]');
  const progressbar = modal.locator('[data-shieldx-scan-modal-progressbar]');
  await expect(modal).toBeVisible();
  await expect(progressbar).toHaveClass(/is-indeterminate/);
  await expect(modal.locator('[data-shieldx-scan-modal-percent-label]')).toHaveText('Status');
  await expect(modal.locator('[data-shieldx-scan-modal-percent]')).toHaveText('Starting');
  await expect(modal.locator('[data-shieldx-scan-modal-files-label]')).toHaveText('Backup');
  await expect(modal.locator('[data-shieldx-scan-modal-files]')).toHaveText('Preparing database export');
  await expect(modal.locator('[data-shieldx-scan-modal-batches-label]')).toHaveText('Database');
  await expect(modal.locator('[data-shieldx-scan-modal-batches]')).toHaveText('Queued');
  await expect(modal.locator('[data-shieldx-scan-modal-scope]')).toHaveText('Full WordPress root and complete database.');
});

test('full backup renders checkpointed database throughput and adaptive page size', async ({ page }) => {
  await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup#shieldx-restore-points');
  await openAccordionPanel(page, '#shieldx-restore-points');

  await page.route('**/wp-admin/admin-post.php**', async route => {
    const request = route.request();
    const body = request.postData() || '';
    if (request.method() !== 'POST' || !body.includes('shieldx_create_restore_point') || !body.includes('restore_point_mode') || !body.includes('full')) {
      await route.continue();
      return;
    }

    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ok: true,
        status: 'running',
        scan_id: 'restore-20990101-000000-deadbeef01',
        progress: {
          status: 'running',
          percent: 12,
          percent_label: 'Elapsed',
          percent_value_label: '2s',
          files_metric_label: 'Table progress',
          files_label: 'Table 1 / 3, 500 rows',
          batches_metric_label: 'Throughput',
          batches_label: '500 rows/s, page 750',
          files_processed: 1,
          files_total: 3,
          batches: 500,
          scope_label: 'Database backup: exporting wp_options. Estimated 4s remaining.',
        },
      }),
    });
  });

  await page.getByRole('button', { name: 'Create full backup', exact: true }).click();
  const modal = page.locator('[data-shieldx-scan-modal]');
  await expect(modal).toBeVisible();
  await expect(modal.locator('[data-shieldx-scan-modal-progressbar]')).not.toHaveClass(/is-indeterminate/);
  await expect(modal.locator('[data-shieldx-scan-modal-percent-label]')).toHaveText('Elapsed');
  await expect(modal.locator('[data-shieldx-scan-modal-percent]')).toHaveText('2s');
  await expect(modal.locator('[data-shieldx-scan-modal-files-label]')).toHaveText('Table progress');
  await expect(modal.locator('[data-shieldx-scan-modal-files]')).toHaveText('Table 1 / 3, 500 rows');
  await expect(modal.locator('[data-shieldx-scan-modal-batches-label]')).toHaveText('Throughput');
  await expect(modal.locator('[data-shieldx-scan-modal-batches]')).toHaveText('500 rows/s, page 750');
  await expect(modal.locator('[data-shieldx-scan-modal-scope]')).toContainText('Estimated 4s remaining');
});

test('one Accept all click drains a protected 469-file session', async ({ page }) => {
  const sessionId = 'feedfacefeedfacefeedfacefeedface';
  const saved = wpPhp("echo wp_json_encode(get_option('shieldx_restore_point_settings', null));");
  try {
    wpPhp("update_option('shieldx_restore_point_settings', array_merge((array)get_option('shieldx_restore_point_settings', []), ['enabled' => true]));");
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup');
    expect(JSON.parse(shadowBulkFixture('seed-protected')).pending).toBe(469);
    await gotoReady(page, '/wp-admin/admin.php?page=shield-x-backup&shieldx_shadow_scanned=1&shieldx_shadow_scan=' + sessionId);
    const panel = page.locator('#shieldx-file-shadow-copies');
    await openAccordionPanel(page, '#shieldx-file-shadow-copies');
    const session = panel.locator('.shieldx-shadow-session-card').filter({ hasText: sessionId });
    page.once('dialog', dialog => dialog.accept());
    await session.getByRole('button', { name: 'Accept all', exact: true }).click();
    const job = panel.locator('[data-shieldx-setup-job]');
    await expect(job).toBeVisible({timeout: 60000});
    const progress = job.getByRole('progressbar', {name: 'Shadow review progress'});
    await expect(progress).toBeVisible();
    await expect(panel.locator('[data-shieldx-shadow-history]')).toHaveCount(0);
    await expect(panel.getByRole('button', {name: /^Accept/})).toHaveCount(0);
    // A fast session may finish in its first apply step and immediately reload.
    await expect(job).toHaveAttribute('data-status', 'completed', {timeout: 390000});
    await expect(job).toContainText('Items completed 469. Items skipped or failed 0.', {timeout: 390000});
    expect(shadowBulkFixture('count')).toBe('0');
    expect(shadowBulkFixture('sample')).toBe('current-1');
    const jobId = await job.getAttribute('data-job-id');
    expect(jobId).toMatch(/^restore-\d{8}-\d{6}-[a-f0-9]{32}$/);
    const restore = JSON.parse(wpPhp(`
      $_SERVER['DOCUMENT_ROOT'] = rtrim(ABSPATH, '/');
      $admin = get_user_by('login', '${process.env.WORDPRESS_ADMIN_USER}');
      wp_set_current_user($admin->ID);
      $job = \\ShieldX\\Maintenance\\RemoteSettingsSave::status('${jobId}', $admin->ID);
      $id = $job['session_point'];
      $manifest = \\ShieldX\\Maintenance\\RestorePointManager::fromWordPress()->completedSetupManifest($id);
      echo wp_json_encode(['count' => count($manifest['scope_scanner_trust']['paths']), 'point' => $id]);
    `));
    expect(restore.count).toBe(469);
    await openAccordionPanel(page, '#shieldx-file-shadow-copies');
    const view = job.getByRole('link', {name: 'View session restore point'});
    await expect(view).toHaveAttribute('href', new RegExp(restore.point + '$'));
    await view.focus();
    await view.press('Enter');
    const undo = page.getByRole('button', {name: 'Restore session', exact: true});
    await expect(undo).toBeEnabled();
    page.once('dialog', dialog => dialog.accept());
    await undo.focus();
    await undo.press('Enter');
    await expect.poll(() => shadowBulkFixture('count'), {timeout: 90000}).toBe('469');
    expect(shadowBulkFixture('sample')).toBe('previous-1');
    expect(shadowBulkFixture('large-sample')).toBe(require('node:crypto').createHash('sha256').update(Buffer.alloc(3 * 1024 * 1024, 'B')).digest('hex'));
    expect(wpPhp(`global $wpdb;
      echo $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->prefix}shieldx_files WHERE file_path LIKE %s",
        $wpdb->esc_like('wp-content/uploads/shieldx-e2e-shadow-bulk/') . '%'));`).trim()).toBe('0');
  } finally {
    shadowBulkFixture('cleanup');
    wpPhp(JSON.parse(saved) === null ? "delete_option('shieldx_restore_point_settings');" :
      "update_option('shieldx_restore_point_settings', json_decode(base64_decode('" + Buffer.from(saved).toString('base64') + "'), true));");
  }
});

test('a busy shadow index preserves the queued session until the next step', () => {
  const result = JSON.parse(wpPhp(`
    $_SERVER['DOCUMENT_ROOT'] = rtrim(ABSPATH, '/');
    $admin = get_user_by('login', '${process.env.WORDPRESS_ADMIN_USER}');
    wp_set_current_user($admin->ID);
    $path = 'wp-content/uploads/shieldx-e2e-absent-' . bin2hex(random_bytes(8));
    $id = \\ShieldX\\Maintenance\\RemoteSettingsSave::queueTrustBatch([['path' => $path, 'missing' => true]], 0, $admin->ID);
    $index = \\ShieldX\\Maintenance\\FileShadowCopyManager::fromWordPress();
    $index->beginIndexBatch();
    try {
      \\ShieldX\\Maintenance\\RemoteSettingsSave::run($id);
      $busy = \\ShieldX\\Maintenance\\RemoteSettingsSave::status($id, $admin->ID);
    } finally { $index->commitIndexBatch(); }
    \\ShieldX\\Maintenance\\RemoteSettingsSave::run($id);
    $next = \\ShieldX\\Maintenance\\RemoteSettingsSave::status($id, $admin->ID);
    echo wp_json_encode([$busy['status'], $busy['shadow_lock_retries'], $next['last_error']]);`));
  expect(result).toEqual(['running', 1, 'The file is no longer missing or its absence could not be verified.']);
});

test('a stopped grouped shadow review reloads once and shows the saved cause', async ({ page }) => {
  await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup');
  const session = 'deadfeeddeadfeeddeadfeeddeadfeed';
  const id = wpPhp(`
    $_SERVER['DOCUMENT_ROOT'] = rtrim(ABSPATH, '/');
    $user = get_user_by('login', '${process.env.WORDPRESS_ADMIN_USER}');
    $store = new \\ShieldX\\Storage\\ResumableJobStore(\\ShieldX\\Storage\\FileStorage::fromWordPress());
    $id = 'restore-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(16));
    $point = substr($id, 0, -32) . substr(hash('sha256', $id . '/session'), 0, 32);
    $store->start('remote-rate-save', $id, ['user_id' => $user->ID, 'mode' => 'shadow_trust_batch',
      'scan_id' => '${session}', 'session_restore' => true, 'drive_required' => false, 'item' => 0,
      'target_count' => 2, 'done_count' => 0, 'failed_count' => 0]);
    $store->start('remote-rate-save', $point, ['user_id' => $user->ID, 'mode' => 'scanner_trust']);
    $store->fail('remote-rate-save', $point, 'The scanner baseline changed before it could be updated.');
    echo $id;`).trim();
  await gotoReady(page, '/wp-admin/admin.php?page=shield-x-backup&shieldx_shadow_scan=' + session + '&shieldx_rate_save=' + id);
  const job = page.locator('#shieldx-file-shadow-copies [data-shieldx-setup-job]');
  await expect(job).toHaveAttribute('data-status', 'failed', {timeout: 30000});
  await expect(job).toContainText('The scanner baseline changed before it could be updated.');
  await expect(job.getByRole('link', {name: 'View session restore point'})).toHaveCount(1);
  await expect(job.getByRole('progressbar')).toHaveCount(0);
  await expect(page.getByText('Your selection is being processed.', {exact:false})).toHaveCount(0);
});

test('older plugin update backups remain reachable after scanner trust backups', async ({page}) => {
  const stamp = 'restore-20991230-120000-';
  const fixture = `
    $base = \\ShieldX\\Maintenance\\RestorePointManager::fromWordPress()->restoreDirectory();
    for ($i=1; $i<=20; $i++) {
      $id = '${stamp}' . sprintf('%032x',$i);
      $path = $base . '/' . $id;
  `;
  try {
    wpPhp(fixture + `
      if (file_exists($path) || !mkdir($path,0700)) {throw new RuntimeException('Fixture path unavailable');}
      file_put_contents($path.'/manifest.json',wp_json_encode(['restore_id'=>$id,'created_at'=>'2099-12-30T12:00:00Z','reason'=>$i<=11?'pre_package_update':'pre_scanner_trust']));
    }`);
    await loginAsAdmin(page,'/wp-admin/admin.php?page=shield-x-backup');
    const panel = page.locator('#shieldx-restore-points');
    await openAccordionPanel(page, '#shieldx-restore-points');
    await expect(panel.locator('[data-shieldx-restore-point-item]')).toHaveCount(8);
    await expect(panel).not.toContainText('Pre Package Update');
    await panel.getByRole('link',{name:'Older restore points'}).click();
    const row = panel.locator('[data-shieldx-restore-point-item]').filter({hasText: stamp + 'b'.padStart(32,'0')});
    await expect(row).toContainText('Pre Package Update');
    await expect(row.getByText('View contents')).toHaveCount(1);
  } finally {
    wpPhp(fixture + " if(is_file($path.'/manifest.json')){unlink($path.'/manifest.json');rmdir($path);} }");
  }
});
