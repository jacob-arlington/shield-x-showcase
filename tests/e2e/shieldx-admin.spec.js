const { expect, test } = require('@playwright/test');
const { execFileSync } = require('child_process');
const crypto = require('crypto');

const adminUser = process.env.WORDPRESS_ADMIN_USER || 'admin';
const adminPassword = process.env.WORDPRESS_ADMIN_PASSWORD || 'password';
const adminPath = process.env.SHIELDX_E2E_ADMIN_PATH || '/wp-admin/admin.php?page=shield-x';
const baseURL = process.env.PLAYWRIGHT_BASE_URL
  || process.env.WORDPRESS_SITE_URL
  || 'http://localhost:8080';
const deferredPageTimeout = Number.parseInt(process.env.SHIELDX_E2E_DEFERRED_TIMEOUT_MS || '60000', 10);
const e2eLicenseKey = process.env.SHIELDX_LICENSE_KEY || process.env.SHIELDX_E2E_LICENSE_KEY || 'SHIELDX-TEST-LICENSE-KEY';
let wordpressRuntimeUser = '';
let wordpressAdminAuth = null;
const wordpressAdminLicenseCacheKeys = new Set();

test.setTimeout(120000);

async function gotoReady(page, path, options = {}) {
  const waitForDeferred = options.waitForDeferred !== false;

  await page.goto(path, { waitUntil: 'domcontentloaded' });
  const deferredContent = page.locator('[data-shieldx-admin-page-content]');

  if (waitForDeferred && await deferredContent.count()) {
    await expect(deferredContent).toHaveAttribute('data-shieldx-admin-page-loaded', '1', { timeout: deferredPageTimeout });
  }
}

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

function wpPhp(code) {
  const origin = new URL(baseURL);
  return execFileSync('docker', ['compose', 'exec', '-T', '--user', assignedWordPressRuntimeUser(), 'wordpress', 'php'], {
    input: `<?php
chdir('/var/www/html');
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
// The Compose WordPress image serves Apache. CLI fixtures have no HTTP server variables.
$_SERVER['SERVER_SOFTWARE'] = 'Apache';
$_SERVER['HTTP_HOST'] = ${JSON.stringify(origin.host)};
$_SERVER['HTTPS'] = '${origin.protocol === 'https:' ? 'on' : 'off'}';
require 'wp-load.php';
${code}
`,
    encoding: 'utf8',
    maxBuffer: 1024 * 1024,
  });
}

function captureShieldXOptionState() {
  return wpPhp(`
$keys = [
    \\ShieldX\\Licensing\\LicenseSettings::OPTION_NAME,
    \\ShieldX\\Core\\AddonRegistry::DISABLED_OPTION,
];
$snapshot = [];
foreach ($keys as $key) {
    $value = get_option($key, null);
    $snapshot[$key] = [
        'exists' => $value !== null,
        'value' => $value,
    ];
}
echo base64_encode((string) wp_json_encode($snapshot));
`).trim();
}

function restoreShieldXOptionState(snapshot) {
  wpPhp(`
$snapshot = json_decode((string) base64_decode(${JSON.stringify(snapshot)}), true);
if (is_array($snapshot)) {
    foreach ($snapshot as $key => $record) {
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
`);
}

function captureHardeningSettings() {
  return wpPhp(`
$value = get_option(\\ShieldX\\Security\\HardeningSettings::OPTION_NAME, null);
echo base64_encode((string) wp_json_encode([
    'exists' => $value !== null,
    'value' => $value,
]));
`).trim();
}

function restoreHardeningSettings(snapshot) {
  wpPhp(`
$snapshot = json_decode((string) base64_decode(${JSON.stringify(snapshot)}), true);
if (is_array($snapshot) && !empty($snapshot['exists'])) {
    update_option(\\ShieldX\\Security\\HardeningSettings::OPTION_NAME, $snapshot['value'] ?? [], false);
} else {
    delete_option(\\ShieldX\\Security\\HardeningSettings::OPTION_NAME);
}
\\ShieldX\\Core\\RequestCache::clear();
`);
  seedWordPressAdminLicenseSession();
}

function useDefaultResponseHeaderFixture() {
  wpPhp(`
$settings = get_option(\\ShieldX\\Security\\HardeningSettings::OPTION_NAME, []);
if (!is_array($settings)) {
    $settings = [];
}
$settings['response_headers'] = \\ShieldX\\Security\\HardeningSettings::defaultResponseHeaders();
unset($settings['security_headers_enabled'], $settings['hsts_enabled']);
update_option(\\ShieldX\\Security\\HardeningSettings::OPTION_NAME, $settings, false);
\\ShieldX\\Core\\RequestCache::clear();
`);
}

function activateShieldXForAddons() {
  wpPhp(`
$licenseKey = ${JSON.stringify(e2eLicenseKey)};
update_option(\\ShieldX\\Core\\AddonRegistry::DISABLED_OPTION, [], false);
\\ShieldX\\Licensing\\LicenseSettings::fromWordPress()->save([
    'status' => \\ShieldX\\Licensing\\LicenseSettings::STATUS_ACTIVE,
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
`);
}

function seedWafLatestHitEvents() {
  wpPhp(`
$storage = \\ShieldX\\Storage\\FileStorage::fromWordPress();
$storage->ensure();
$logDir = $storage->logDirectory();
foreach ((glob($logDir . '/*.log') ?: []) as $file) {
    if (is_file($file)) {
        @unlink($file);
    }
}
global $wpdb;
$wpdb->query(
    "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_shieldx_waf_stats_state_%' OR option_name LIKE '_transient_timeout_shieldx_waf_stats_state_%'"
);
$now = time();
$records = [
    [
        'event' => 'waf.block',
        'time' => gmdate('c', $now + 4),
        'context' => [
            'ip' => '198.51.100.77',
            'browser' => 'Other',
            'user_agent' => 'Mozilla/5.0 SHIELD-X-E2E-WAF-FILTER-BLOCKED',
            'method' => 'POST',
            'uri' => '/wp-admin/admin-ajax.php',
            'rules' => [],
            'score' => 0,
            'action' => 'block',
            'reason' => 'temporary_ip_block',
            'matched_value' => '198.51.100.77',
        ],
    ],
    [
        'event' => 'waf.match',
        'time' => gmdate('c', $now + 3),
        'context' => [
            'ip' => '198.51.100.78',
            'browser' => 'Other',
            'user_agent' => 'Mozilla/5.0 SHIELD-X-E2E-WAF-FILTER-LOGGED',
            'method' => 'GET',
            'uri' => '/wp-json/wp/v2/users',
            'rules' => ['shieldx-reputation-e2e'],
            'score' => 0,
            'action' => 'log',
            'reason' => 'reputation_user_agent_blocklist',
            'matched_value' => 'shieldx-reputation-e2e',
        ],
    ],
    [
        'event' => 'waf.match',
        'time' => gmdate('c', $now + 2),
        'context' => [
            'ip' => '198.51.100.79',
            'browser' => 'Other',
            'user_agent' => 'Mozilla/5.0 SHIELD-X-E2E-WAF-FILTER-SCORE',
            'method' => 'GET',
            'uri' => '/?e2e=<script>',
            'rules' => ['SX-WAF-E2E-CRITICAL'],
            'score' => 60,
            'action' => 'log',
            'reason' => 'rule_match',
            'matched_value' => '<script>',
        ],
    ],
    [
        'event' => 'waf.match',
        'time' => gmdate('c', $now + 1),
        'context' => [
            'ip' => '198.51.100.80',
            'browser' => 'Other',
            'user_agent' => 'Mozilla/5.0 SHIELD-X-E2E-WAF-FILTER-WOULD-BLOCK',
            'method' => 'GET',
            'uri' => '/?e2e=would-block',
            'rules' => ['SX-WAF-E2E-WOULD-BLOCK'],
            'score' => 30,
            'action' => 'log',
            'would_block' => true,
            'reason' => 'rule_match',
            'matched_value' => 'would-block',
        ],
    ],
];
$lines = [];
foreach ($records as $record) {
    $encoded = wp_json_encode($record);
    if (is_string($encoded)) {
        $lines[] = $encoded;
    }
}
$logFile = $storage->logFile($now);
file_put_contents($logFile, implode("\\n", $lines) . "\\n");
@chmod($logFile, 0664);
`);
  seedWordPressAdminLicenseSession();
}

function seedWafLoggedOnlyHitEvent() {
  wpPhp(`
$storage = \\ShieldX\\Storage\\FileStorage::fromWordPress();
$storage->ensure();
$logDir = $storage->logDirectory();
foreach ((glob($logDir . '/*.log') ?: []) as $file) {
    if (is_file($file)) {
        @unlink($file);
    }
}
global $wpdb;
$wpdb->query(
    "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_shieldx_waf_stats_state_%' OR option_name LIKE '_transient_timeout_shieldx_waf_stats_state_%'"
);
$now = time();
$record = [
    'event' => 'waf.match',
    'time' => gmdate('c', $now),
    'context' => [
        'ip' => '198.51.100.78',
        'browser' => 'Other',
        'user_agent' => 'Mozilla/5.0 SHIELD-X-E2E-WAF-LOGGED-ONLY',
        'method' => 'GET',
        'uri' => '/wp-json/wp/v2/users',
        'rules' => ['shieldx-reputation-e2e'],
        'score' => 0,
        'action' => 'log',
        'reason' => 'reputation_user_agent_blocklist',
        'matched_value' => 'shieldx-reputation-e2e',
    ],
];
$encoded = wp_json_encode($record);
if (is_string($encoded)) {
    $logFile = $storage->logFile($now);
    file_put_contents($logFile, $encoded . "\\n");
    @chmod($logFile, 0664);
}
`);
}

function seedWafTrendSummaryRows() {
  wpPhp(`
global $wpdb;
$table = $wpdb->prefix . 'shieldx_event_summaries';
$today = gmdate('Y-m-d');
$now = gmdate('Y-m-d H:i:s');
$wpdb->query(
    $wpdb->prepare(
        "DELETE FROM {$table} WHERE summary_date = %s AND event_type LIKE %s",
        $today,
        'waf.%'
    )
);
$rows = [
    ['waf.match', 'warning', 9],
    ['waf.hit', 'warning', 9],
    ['waf.action.blocked', 'warning', 2],
    ['waf.action.would_block', 'warning', 1],
    ['waf.action.logged', 'warning', 6],
    ['waf.severity.critical', 'warning', 3],
    ['waf.severity.high', 'warning', 4],
    ['waf.severity.medium', 'warning', 2],
    ['waf.category.reputation', 'warning', 2],
    ['waf.category.rule_match', 'warning', 7],
];
foreach ($rows as [$event, $severity, $count]) {
    $wpdb->insert($table, [
        'summary_date' => $today,
        'event_type' => $event,
        'severity' => $severity,
        'count' => $count,
        'first_seen' => $now,
        'last_seen' => $now,
        'sample_event_id' => substr(hash('sha256', $today . '|' . $event . '|' . $severity), 0, 32),
    ]);
}
$wpdb->query(
    "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_shieldx_incident_daily_summary_%' OR option_name LIKE '_transient_timeout_shieldx_incident_daily_summary_%'"
);
`);
}

function databaseThreatId(ruleId, path) {
  return `sx-${crypto.createHash('sha1').update(`${ruleId}|${path}`).digest('hex').slice(0, 29)}`;
}

function createDatabaseReviewIssue() {
  const path = 'db:options:_shieldx_e2e_review_target';
  const threatId = databaseThreatId('SX-DB-E2E-001', path);

  wpPhp(`
$threatId = ${JSON.stringify(threatId)};
update_option('_shieldx_e2e_review_target', '<script>alert("shieldx")</script>', false);
\\ShieldX\\Scanner\\ScanRepository::fromWordPress()->upsertIssue([
    'threat_id' => $threatId,
    'rule_id' => 'SX-DB-E2E-001',
    'type' => 'database',
    'severity' => 'medium',
    'description' => 'E2E database review close-link target.',
    'affected_path' => ${JSON.stringify(path)},
]);
`);

  return threatId;
}

function createStaleDatabaseReviewIssue() {
  const path = 'db:options:_shieldx_e2e_missing_review_target';
  const threatId = databaseThreatId('SX-DB-CODE-001', path);

  wpPhp(`
$threatId = ${JSON.stringify(threatId)};
delete_option('_shieldx_e2e_missing_review_target');
\\ShieldX\\Scanner\\ScanRepository::fromWordPress()->upsertIssue([
    'threat_id' => $threatId,
    'rule_id' => 'SX-DB-CODE-001',
    'type' => 'database_code_injection',
    'severity' => 'critical',
    'description' => 'Executable code in missing option. Evidence: content length 35 bytes; sha256 e2e-stale',
    'affected_path' => ${JSON.stringify(path)},
]);
`);

  return threatId;
}

function deleteDatabaseReviewIssue(threatId) {
  wpPhp(`
global $wpdb;
$threatId = ${JSON.stringify(threatId)};
$wpdb->delete($wpdb->prefix . 'shieldx_threats', ['threat_id' => $threatId]);
delete_option('_shieldx_e2e_review_target');
delete_option('_shieldx_e2e_missing_review_target');
`);
}

async function addWordPressAdminCookies(context) {
  if (process.env.SHIELDX_E2E_COOKIE_AUTH === '0') {
    return false;
  }

  if (!wordpressAdminAuth) {
    const browserUrl = new URL(baseURL);
    const php = `<?php
$_SERVER['HTTP_HOST'] = ${JSON.stringify(browserUrl.host)};
$_SERVER['SERVER_NAME'] = ${JSON.stringify(browserUrl.hostname)};
$_SERVER['SERVER_PORT'] = ${JSON.stringify(browserUrl.port || (browserUrl.protocol === 'https:' ? '443' : '80'))};
$_SERVER['REQUEST_SCHEME'] = ${JSON.stringify(browserUrl.protocol.replace(':', ''))};
$_SERVER['HTTPS'] = ${JSON.stringify(browserUrl.protocol === 'https:' ? 'on' : 'off')};
$_SERVER['REQUEST_METHOD'] = 'GET';
$_SERVER['REQUEST_URI'] = '/wp-admin/';
chdir('/var/www/html');
require 'wp-load.php';
$user = get_user_by('login', ${JSON.stringify(adminUser)});
if (!$user) {
    fwrite(STDERR, "Missing WordPress admin user.\\n");
    exit(1);
}
$expiration = time() + 3600;
$manager = \\WP_Session_Tokens::get_instance((int) $user->ID);
$sessionToken = $manager->create($expiration);
$cookies = [];
foreach ([[AUTH_COOKIE, 'auth', '/wp-admin'], [LOGGED_IN_COOKIE, 'logged_in', '/']] as $item) {
    [$name, $scheme, $path] = $item;
    $cookies[] = [
        'name' => $name,
        'value' => wp_generate_auth_cookie((int) $user->ID, $expiration, $scheme, $sessionToken),
        'path' => $path,
        'httpOnly' => true,
        'secure' => false,
        'sameSite' => 'Lax',
    ];
}
echo wp_json_encode([
    'cookies' => $cookies,
    'user_id' => (int) $user->ID,
    'session_token' => $sessionToken,
], JSON_UNESCAPED_SLASHES);
`;

    try {
      const output = execFileSync('docker', ['compose', 'exec', '-T', 'wordpress', 'php'], {
        input: php,
        encoding: 'utf8',
        maxBuffer: 1024 * 1024,
      });
      wordpressAdminAuth = JSON.parse(output);
      seedWordPressAdminLicenseSession();
    } catch (error) {
      wordpressAdminAuth = null;

      return false;
    }
  }

  try {
    const cookies = wordpressAdminAuth.cookies.map(cookie => {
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

async function loginAsAdmin(page, targetPath = adminPath, options = {}) {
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

function seedWordPressAdminLicenseSession() {
  if (!wordpressAdminAuth) {
    return;
  }

  const cacheKeys = JSON.parse(wpPhp(`
$userId = (int) ${JSON.stringify(wordpressAdminAuth.user_id)};
$sessionToken = ${JSON.stringify(wordpressAdminAuth.session_token)};
$licenseSettings = \\ShieldX\\Licensing\\LicenseSettings::fromWordPress();
$summary = $licenseSettings->summary();
$status = \\ShieldX\\Licensing\\LicenseSettings::sanitizeStatus((string) ($summary['status'] ?? 'inactive'));
$licenseKey = $licenseSettings->licenseKey();
$settings = $licenseSettings->all();
if ($userId > 0 && $sessionToken !== '' && $licenseKey !== '' && $status === \\ShieldX\\Licensing\\LicenseSettings::STATUS_ACTIVE) {
    $instance = (string) ($settings['instance'] ?? '');
    if ($instance === '') {
        $instance = home_url('/');
    }
    $cacheKey = 'shieldx_license_session_' . hash('sha256', $userId . '|' . $sessionToken . '|' . hash('sha256', $licenseKey) . '|' . $instance);
    set_transient($cacheKey, [
        'ok' => true,
        'status' => \\ShieldX\\Licensing\\LicenseSettings::STATUS_ACTIVE,
        'message' => '',
    ], WEEK_IN_SECONDS);
    $lockKey = 'shieldx_license_lock_' . hash('sha256', hash('sha256', $licenseKey) . '|' . $instance);
    set_transient($lockKey, '1', HOUR_IN_SECONDS);
    echo wp_json_encode([$cacheKey, $lockKey]);
} else {
    echo '[]';
}
`).trim());

  for (const cacheKey of cacheKeys) {
    if (cacheKey) {
      wordpressAdminLicenseCacheKeys.add(cacheKey);
    }
  }
}

function cleanupWordPressAdminCookies() {
  if (!wordpressAdminAuth) {
    return;
  }

  const auth = wordpressAdminAuth;
  const cacheKeys = Array.from(wordpressAdminLicenseCacheKeys);
  wordpressAdminAuth = null;
  wordpressAdminLicenseCacheKeys.clear();

  wpPhp(`
$userId = (int) ${JSON.stringify(auth.user_id)};
$sessionToken = ${JSON.stringify(auth.session_token)};
if ($userId > 0 && $sessionToken !== '') {
    \\WP_Session_Tokens::get_instance($userId)->destroy($sessionToken);
}
foreach (${JSON.stringify(cacheKeys)} as $cacheKey) {
    if (
        is_string($cacheKey)
        && (strpos($cacheKey, 'shieldx_license_session_') === 0 || strpos($cacheKey, 'shieldx_license_lock_') === 0)
    ) {
        delete_transient($cacheKey);
    }
}
`);
}

function createStaleFileIssue() {
  const path = 'wp-content/uploads/shieldx-e2e-missing-file.php';
  const threatId = databaseThreatId('SX-FILE-E2E-MISSING-001', path);

  wpPhp(`
$threatId = ${JSON.stringify(threatId)};
$path = ${JSON.stringify(path)};
$target = ABSPATH . ltrim($path, '/');
if (is_file($target)) {
    unlink($target);
}
\\ShieldX\\Scanner\\ScanRepository::fromWordPress()->upsertIssue([
    'threat_id' => $threatId,
    'rule_id' => 'SX-FILE-E2E-MISSING-001',
    'type' => 'webshell_indicator',
    'severity' => 'critical',
    'description' => 'E2E missing file finding.',
    'affected_path' => $path,
]);
`);

  return { path, threatId };
}

function deleteFileIssue(threatId) {
  wpPhp(`
global $wpdb;
$wpdb->delete($wpdb->prefix . 'shieldx_threats', ['threat_id' => ${JSON.stringify(threatId)}]);
`);
}

async function expectFrontendContentVisible(page, path = '/') {
  const response = await page.goto(path, { waitUntil: 'domcontentloaded' });
  const status = response ? response.status() : 0;

  expect(status, `frontend ${path} should return a successful HTTP response`).toBeGreaterThanOrEqual(200);
  expect(status, `frontend ${path} should not be blocked or broken`).toBeLessThan(400);

  await page.locator('body').waitFor({ state: 'visible' });
  const body = page.locator('body');
  const bodyText = (await body.innerText()).trim();

  expect(bodyText.length, `frontend ${path} should render visible content`).toBeGreaterThan(10);
  await expect(body).not.toContainText(/SHIELD-X blocked this request|Request blocked|Too many requests/i);
  await expect(body).not.toContainText(/Fatal error|Parse error|Uncaught Error/i);
}

async function expectProgressCardRefreshesAfterModalHide(page, config) {
  const continueAction = `shieldx_e2e_continue_${config.action}`;
  let progressRequests = 0;
  let refreshRequests = 0;

  await page.route('**/wp-admin/admin-post.php**', async route => {
    const request = route.request();
    const url = new URL(request.url());
    const body = request.postData() || '';
    const isStart = request.method() === 'POST' && body.includes('name="action"') && body.includes(config.action);
    const isContinue = url.searchParams.get('action') === continueAction;

    if (!isStart && !isContinue) {
      await route.continue();
      return;
    }

    progressRequests += 1;

    if (isStart) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          status: 'running',
          next_url: `/wp-admin/admin-post.php?action=${continueAction}`,
          progress: {
            status: 'running',
            percent: 35,
            files_processed: 1,
            files_total: 3,
            batches: 1,
            scope_label: config.runningLabel,
          },
        }),
      });
      return;
    }

    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ok: true,
        status: 'completed',
        redirect_url: `/wp-admin/admin.php?page=shield-x-scan#${config.cardId}`,
        progress: {
          status: 'completed',
          percent: 100,
          files_processed: 3,
          files_total: 3,
          batches: 2,
          scope_label: config.completeLabel,
        },
      }),
    });
  });

  await page.route('**/wp-admin/admin-ajax.php**', async route => {
    const request = route.request();
    const body = request.postData() || '';

    if (request.method() !== 'POST' || !body.includes('shieldx_admin_page_content')) {
      await route.continue();
      return;
    }

    refreshRequests += 1;
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        success: true,
        data: {
          html: `<div id="${config.cardId}" class="shieldx-core-summary-card">
            <dl class="shieldx-detail-list">
              <dt>${config.readyLabel}</dt>
              <dd>${config.readyValue}</dd>
            </dl>
            <form method="post" action="/wp-admin/admin-post.php" ${config.formAttribute}
              data-shieldx-progress-refresh-selector="#${config.cardId}"
              data-shieldx-progress-refresh-url="/wp-admin/admin.php?page=shield-x-scan">
              <input type="hidden" name="action" value="${config.action}">
              <button type="submit">${config.refreshedButtonLabel}</button>
            </form>
          </div>`,
        },
      }),
    });
  });

  const card = page.locator(`#${config.cardId}`);
  await expect(card.getByRole('button', { name: config.initialButtonLabel })).toBeVisible();
  await card.getByRole('button', { name: config.initialButtonLabel }).click();

  const modal = page.locator('[data-shieldx-scan-modal]');
  await expect(modal).toBeVisible();
  await modal.getByRole('button', { name: 'Hide', exact: true }).click();
  await expect(modal).toBeHidden();

  await expect(card).toContainText(config.readyValue, { timeout: 15000 });
  await expect(card.getByRole('button', { name: config.refreshedButtonLabel })).toBeVisible();
  await expect(card.locator('form')).toHaveAttribute('data-shieldx-progress-form-ready', '1');
  expect(progressRequests).toBeGreaterThanOrEqual(2);
  expect(refreshRequests).toBeGreaterThanOrEqual(1);
}

test.describe('SHIELD-X WordPress admin', () => {
  test.afterAll(() => {
    cleanupWordPressAdminCookies();
  });

  test('overview page loads without browser runtime errors', async ({ page }) => {
    const pageErrors = [];
    page.on('pageerror', error => {
      pageErrors.push(error.message);
    });

    await loginAsAdmin(page);

    await expect(page.locator('[data-shieldx-admin]')).toBeVisible();
    await expect(page.getByText('SHIELD-X', { exact: false }).first()).toBeVisible();
    await expect(page.locator('body')).not.toContainText(/Fatal error|Parse error|Uncaught Error/i);
    expect(pageErrors).toEqual([]);
  });

  test('dashboard widget renders in the initial response without a second AJAX request', async ({ page }) => {
    const widgetRequests = [];
    page.on('request', request => {
      const body = request.postData() || '';
      if (request.url().includes('/wp-admin/admin-ajax.php') && body.includes('action=shieldx_dashboard_overview')) {
        widgetRequests.push(request.url());
      }
    });

    await loginAsAdmin(page, '/wp-admin/', { waitForDeferred: false });

    const widget = page.locator('[data-shieldx-dashboard-widget-content]');
    await expect.poll(() => page.evaluate(() => {
      const postbox = document.getElementById('shieldx_security_trends');
      return postbox ? postbox.parentElement?.id : '';
    })).toBe('shieldx-dashboard-widget-sortables');
    const initialLayout = await page.evaluate(() => {
      const postbox = document.getElementById('shieldx_security_trends');
      const rect = postbox?.getBoundingClientRect();

      return {
        scrollY: window.scrollY,
        firstWidget: document.querySelector('#dashboard-widgets .postbox') === postbox,
        offsetFromGrid: rect.top - document.getElementById('dashboard-widgets').getBoundingClientRect().top,
      };
    });
    expect(initialLayout.scrollY).toBe(0);
    expect(initialLayout.firstWidget).toBe(true);
    expect(Math.abs(initialLayout.offsetFromGrid)).toBeLessThan(32);
    expect(await page.getByText('Choose a SHIELD-X setup profile to finish configuring protection.', { exact: true }).count()).toBeLessThanOrEqual(1);
    await expect(widget).toBeVisible();
    await expect(widget).toHaveAttribute('data-shieldx-dashboard-widget-ready', '1');
    await expect(widget).toContainText('Security Trends');
    await expect(widget).not.toContainText('Loading security trends');
    await widget.scrollIntoViewIfNeeded();
    await expect(page.locator('#shieldx-dashboard-admin-script')).toHaveCount(1);
    await page.waitForTimeout(250);
    expect(widgetRequests).toEqual([]);
  });

  test('dashboard widget recovers from a saved unsupported dashboard context', async ({ page }) => {
    const dashboardOrderState = JSON.parse(wpPhp(`
global $wpdb;
$user = get_user_by('login', ${JSON.stringify(adminUser)});
if (!$user) {
    throw new RuntimeException('Missing WordPress admin user.');
}
$metaKey = $wpdb->get_blog_prefix() . 'meta-box-order_dashboard';
$state = [
    'exists' => metadata_exists('user', (int) $user->ID, $metaKey),
    'value' => get_user_meta((int) $user->ID, $metaKey, true),
];
update_user_meta((int) $user->ID, $metaKey, [
    'normal' => 'dashboard_site_health,dashboard_activity',
    'side' => 'dashboard_quick_press',
    'column3' => '',
    'column4' => '',
    'unsupported' => 'shieldx_security_trends',
]);
echo wp_json_encode($state);
`));

    try {
      await loginAsAdmin(page, '/wp-admin/', { waitForDeferred: false });

      await expect(page.locator('#shieldx_security_trends')).toBeVisible();
      await expect(page.locator('[data-shieldx-dashboard-widget-content]')).toContainText('Security Trends');
      await expect.poll(() => page.evaluate(() => {
        const postbox = document.getElementById('shieldx_security_trends');

        return {
          parent: postbox?.parentElement?.id || '',
          firstWidget: document.querySelector('#dashboard-widgets .postbox') === postbox,
          scrollY: window.scrollY,
        };
      })).toEqual({
        parent: 'shieldx-dashboard-widget-sortables',
        firstWidget: true,
        scrollY: 0,
      });
    } finally {
      wpPhp(`
global $wpdb;
$user = get_user_by('login', ${JSON.stringify(adminUser)});
$state = json_decode(${JSON.stringify(JSON.stringify(dashboardOrderState))}, true);
if ($user) {
    $metaKey = $wpdb->get_blog_prefix() . 'meta-box-order_dashboard';
    if (!empty($state['exists'])) {
        update_user_meta((int) $user->ID, $metaKey, $state['value']);
    } else {
        delete_user_meta((int) $user->ID, $metaKey);
    }
}
`);
    }
  });

  test('frontend content remains visible for visitors and logged-in admins', async ({ page }) => {
    await expectFrontendContentVisible(page, '/');

    if (!await addWordPressAdminCookies(page.context())) {
      await loginAsAdmin(page);
    }

    await expectFrontendContentVisible(page, '/');
  });

  test('setup page exposes the setup assistant surface', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-setup');

    await expect(page.locator('[data-shieldx-admin]')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Setup Assistant', exact: true })).toBeVisible();
    const setupScore = page.locator('.shieldx-setup-score');
    await expect.poll(() => setupScore.evaluate(node => ({
      height: window.getComputedStyle(node).height,
      width: window.getComputedStyle(node).width,
    }))).toEqual({ height: '87px', width: '87px' });
    await expect(setupScore).not.toContainText('baseline');
    await expect(page.locator('body')).not.toContainText(/Fatal error|Parse error|Uncaught Error/i);
  });

  test('setup profile review distinguishes managed settings from preserved settings', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-setup');

    await page.getByRole('button', { name: 'Review Normal Security', exact: true }).click();

    const normalModal = page.locator('#shieldx-setup-mode-normal');
    await expect(normalModal).toBeVisible();
    await expect(normalModal.getByRole('heading', { name: 'Will change', exact: true })).toBeVisible();
    await expect(normalModal.getByRole('heading', { name: 'Will preserve', exact: true })).toBeVisible();
    await expect(normalModal).toContainText('Setup leaves existing visitor history in place and does not include it in this restore point.');
    await expect(normalModal).toContainText('Normal retention, manual deletion, and privacy cleanup still apply.');
    const automaticBackups = wpPhp(`echo \\ShieldX\\Maintenance\\RestorePointSettings::fromWordPress()->enabled() ? '1' : '0';`).trim() === '1';
    await expect(normalModal).toContainText(automaticBackups
      ? 'A setup restore point will be created for affected SHIELD-X settings and managed file changes.'
      : 'Restore points are disabled by policy. Setup will be applied without one.');
    await expect(normalModal).toContainText('Admin gate is unchanged.');
    await expect(normalModal).toContainText('Backup file types');
    await expect(normalModal).toContainText('endpoint-specific rate limits');
    await normalModal.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(normalModal).not.toBeVisible();

    await page.getByRole('button', { name: 'Review Extreme Security', exact: true }).click();
    const extremeModal = page.locator('#shieldx-setup-mode-extreme');
    await expect(extremeModal).toContainText('Setup leaves existing visitor history in place and does not include it in this restore point.');
    await expect(extremeModal).toContainText('High and critical rules block.');
    await expect(extremeModal).toContainText('Scheduled file scans');
    await extremeModal.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(extremeModal).not.toBeVisible();

    await page.getByRole('button', { name: 'Review Panic Mode', exact: true }).click();
    const panicModal = page.locator('#shieldx-setup-mode-panic');
    await expect(panicModal).toContainText('Setup leaves existing visitor history in place and does not include it in this restore point.');
    await expect(panicModal).toContainText('Medium rules challenge when available, otherwise block.');
    await expect(panicModal.locator('input[name="apply_lockdown_now"]')).toBeVisible();
    await expect(panicModal).toContainText('Filesystem Lockdown remains unchanged until explicitly selected.');
  });

  test('targeted backups are visible and unknown restore points are rejected', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-backup');
    await expect(page.locator('#shieldx-targeted-option-backups')).toContainText('These encrypted backups contain only changed settings.');
    expect(wordpressAdminAuth).toBeTruthy();
    const nonce = wpPhp(`
wp_set_current_user((int) ${JSON.stringify(wordpressAdminAuth.user_id)});
$_COOKIE[LOGGED_IN_COOKIE] = wp_generate_auth_cookie((int) ${JSON.stringify(wordpressAdminAuth.user_id)}, time() + 3600, 'logged_in', ${JSON.stringify(wordpressAdminAuth.session_token)});
echo wp_create_nonce('shieldx_restore_targeted_option');
`).trim();
    const response = await page.request.post('/wp-admin/admin-post.php', {
      form: {
        action: 'shieldx_restore_targeted_option',
        _wpnonce: nonce,
        targeted_restore_id: 'target-20261201-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        targeted_action: 'restore',
        targeted_confirm: '1',
      },
    });
    expect(response.url()).toContain('shieldx_backup_error=1');
    expect(await response.text()).toContain('SHIELD-X could not safely verify or restore this backup.');
  });

  test('hardening progress describes the decision and save without claiming a file test', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-hardening');
    const form = page.locator('[data-shieldx-hardening-form]');
    await expect(form).toHaveAttribute('data-shieldx-hardening-preflight-ready', '1');
    const status = form.locator('[data-shieldx-hardening-preflight-status]');
    let releasePreparation;
    const preparationGate = new Promise((resolve) => { releasePreparation = resolve; });
    await page.evaluate(() => {
      window.HTMLFormElement.prototype.submit = function () { this.dataset.testSubmitCalled = '1'; };
    });
    await page.route('**/wp-admin/admin-ajax.php', async (route) => {
      if (!(route.request().postData() || '').includes('shieldx_prepare_hardening_preflight')) {
        await route.continue();
        return;
      }
      await preparationGate;
      await route.fulfill({ json: { success: true, data: { status: 'not_needed', job_id: '', probes: [] } } });
    });
    try {
      await form.getByRole('button', { name: 'Save hardening settings', exact: true }).click();
      await expect(status).toHaveText('Checking settings...');
      releasePreparation();
      await expect(status).toHaveText('Saving hardening settings...');
      await expect(form).toHaveAttribute('data-test-submit-called', '1');
    } finally {
      releasePreparation();
    }
  });

  test('stale hardening form does not overwrite a newer rate setting', async ({ page }) => {
    const rateSnapshot = wpPhp(`
$value = get_option(\\ShieldX\\Security\\RateLimitSettings::OPTION_NAME, null);
echo base64_encode((string) wp_json_encode(['exists' => $value !== null, 'value' => $value]));
`).trim();
    try {
      await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-hardening');
      const form = page.locator('[data-shieldx-hardening-form]');
      await expect(form).toHaveAttribute('data-shieldx-hardening-preflight-ready', '1');
      const ratePanel = page.locator('.shieldx-panel').filter({
        has: page.getByRole('heading', { name: 'Rate Limiting', exact: true }),
      });
      await ratePanel.getByRole('button', { name: 'Toggle section', exact: true }).click();
      const limit = form.locator('input[name="request_limit"]');
      const previous = Number(await limit.inputValue());
      const newer = previous === 133 ? 134 : 133;
      await limit.fill(String(previous === 121 ? 122 : 121));
      wpPhp(`
$settings = \\ShieldX\\Security\\RateLimitSettings::fromWordPress()->all();
$settings['request_limit'] = ${newer};
update_option(\\ShieldX\\Security\\RateLimitSettings::OPTION_NAME, $settings, false);
`);
      await Promise.all([
        page.waitForURL(/shieldx_hardening_error=1/),
        form.getByRole('button', { name: 'Save hardening settings', exact: true }).click(),
      ]);
      await expect(page.locator('.notice-error')).toContainText('Rate-limit settings changed since this page was loaded.');
      const savedLimit = wpPhp(`echo (string) \\ShieldX\\Security\\RateLimitSettings::fromWordPress()->requestLimit();`).trim();
      expect(savedLimit).toBe(String(newer));
    } finally {
      wpPhp(`
$snapshot = json_decode((string) base64_decode(${JSON.stringify(rateSnapshot)}), true);
if (is_array($snapshot) && !empty($snapshot['exists'])) {
    update_option(\\ShieldX\\Security\\RateLimitSettings::OPTION_NAME, $snapshot['value'] ?? [], false);
} else {
    delete_option(\\ShieldX\\Security\\RateLimitSettings::OPTION_NAME);
}
`);
    }
  });

  test('targeted rate backup allows other plugins to keep their query filters', () => {
    const result = JSON.parse(wpPhp(`
global $wpdb;
$filter = static function (string $sql): string {
    if ($sql === 'SELECT 101') {
        return 'SELECT 102';
    }
    if (stripos($sql, 'SHOW TABLE STATUS WHERE Name') === 0) {
        throw new RuntimeException('The targeted readiness query entered another plugin’s filter.');
    }
    return $sql;
};
add_filter('query', $filter);
try {
    $before = $wpdb->get_var('SELECT 101');
    \\ShieldX\\Maintenance\\TargetedOptionBackup::forLocalWrite();
    $sql = 'SELECT 101';
    $isolated = \\ShieldX\\Maintenance\\ScopedDatabaseQuery::run($wpdb, $sql, static function () use ($wpdb, $sql) {
        return $wpdb->get_var($sql);
    });
    $after = $wpdb->get_var('SELECT 101');
    echo wp_json_encode([(int) $before, (int) $isolated, (int) $after]);
} finally {
    remove_filter('query', $filter);
}
`).trim());
    expect(result).toEqual([102, 101, 102]);
  });

  test('rate-only save creates a targeted backup and restores only its changed field', async ({ page }) => {
    const enabled = wpPhp(`echo defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true ? '1' : '0';`).trim();
    test.skip(enabled === '1', 'This check covers the standard local settings backup workflow.');
    const snapshot = wpPhp(`
$names = [\\ShieldX\\Security\\RateLimitSettings::OPTION_NAME, \\ShieldX\\Maintenance\\RestorePointSettings::OPTION_NAME];
$out = [];
foreach ($names as $name) {
    $value = get_option($name, null);
    $out[$name] = ['exists' => $value !== null, 'value' => $value];
}
echo base64_encode((string) wp_json_encode($out));
`).trim();
    const fullBackups = () => wpPhp(`
$base = \\ShieldX\\Storage\\FileStorage::fromWordPress()->baseDir();
$paths = array_merge(glob($base . '/restore-points/restore-*') ?: [], glob($base . '/db-backups/db-*.zip') ?: []);
sort($paths);
echo wp_json_encode($paths);
`).trim();
    try {
      wpPhp(`
$policy = \\ShieldX\\Maintenance\\RestorePointSettings::fromWordPress()->all();
$policy['enabled'] = true;
$policy['include_database'] = true;
update_option(\\ShieldX\\Maintenance\\RestorePointSettings::OPTION_NAME, $policy, false);
$rate = \\ShieldX\\Security\\RateLimitSettings::fromWordPress()->all();
$rate['request_limit'] = 120;
$rate['login_failure_limit'] = 6;
update_option(\\ShieldX\\Security\\RateLimitSettings::OPTION_NAME, $rate, false);
`);
      const catalogBefore = JSON.parse(wpPhp(`echo wp_json_encode(\\ShieldX\\Maintenance\\TargetedOptionBackup::fromWordPress()->catalog());`).trim());
      const fullBefore = fullBackups();
      await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-hardening');
      const form = page.locator('[data-shieldx-hardening-form]');
      await expect(form).toHaveAttribute('data-shieldx-hardening-preflight-ready', '1');
      const ratePanel = page.locator('.shieldx-panel').filter({ has: page.getByRole('heading', { name: 'Rate Limiting', exact: true }) });
      await ratePanel.getByRole('button', { name: 'Toggle section', exact: true }).click();
      await form.locator('input[name="request_limit"]').fill('121');
      let probes = 0;
      await page.route(/\/shieldx-config-check-[a-f0-9]{24}\//, async (route) => {
        probes += 1;
        await route.abort();
      });
      await Promise.all([
        page.waitForURL(/shieldx_targeted_status=prepared/),
        form.getByRole('button', { name: 'Save hardening settings', exact: true }).click(),
      ]);
      expect(probes).toBe(0);
      expect(fullBackups()).toBe(fullBefore);
      const catalogAfter = JSON.parse(wpPhp(`echo wp_json_encode(\\ShieldX\\Maintenance\\TargetedOptionBackup::fromWordPress()->catalog());`).trim());
      const oldIds = new Set(catalogBefore.map((item) => item.restore_id));
      const created = catalogAfter.find((item) => !oldIds.has(item.restore_id));
      expect(created).toBeTruthy();
      expect(created.status).toBe('prepared');
      expect(created.targets).toEqual([{ option: 'shieldx_rate_limit_settings', path: ['request_limit'] }]);
      wpPhp(`
$rateSettings = \\ShieldX\\Security\\RateLimitSettings::fromWordPress();
$rate = $rateSettings->all();
$rate['login_failure_limit'] = 7;
$rateSettings->save($rate);
`);
      await gotoReady(page, '/wp-admin/admin.php?page=shield-x-backup');
      let row = page.locator('.shieldx-restore-point-row').filter({ hasText: created.restore_id });
      await expect(row).toContainText('request_limit');
      const verifyBox = row.getByRole('checkbox', { name: 'I want to verify this change or restore.' });
      await expect(verifyBox).toBeVisible();
      // Some headless runs suspend animation frames and never finish Playwright's stability check.
      await verifyBox.check({ force: true, timeout: 10000 });
      await expect(row.getByRole('button', { name: 'Verify pending change', exact: true })).toBeVisible();
      await Promise.all([
        page.waitForURL(/shieldx_(?:targeted_status=sealed|backup_error=)/, { timeout: 15000 }),
        row.getByRole('button', { name: 'Verify pending change', exact: true }).click({ force: true, timeout: 10000 }),
      ]);
      expect(JSON.parse(wpPhp(`echo wp_json_encode(\\ShieldX\\Maintenance\\TargetedOptionBackup::fromWordPress()->catalog());`).trim()).find((item) => item.restore_id === created.restore_id).status).toBe('sealed');
      await expect(page.locator('[data-shieldx-admin-page-content]')).toHaveAttribute('data-shieldx-admin-page-loaded', '1');
      row = page.locator('.shieldx-restore-point-row').filter({ hasText: created.restore_id });
      await expect(row.getByRole('checkbox', { name: 'I want to restore these settings.' })).toBeVisible();
      await row.getByRole('checkbox', { name: 'I want to restore these settings.' }).check({ force: true, timeout: 10000 });
      await expect(row.getByRole('button', { name: 'Restore settings', exact: true })).toBeVisible();
      await Promise.all([
        page.waitForURL(/shieldx_(?:targeted_status=restoring|backup_error=)/, { timeout: 15000 }),
        row.getByRole('button', { name: 'Restore settings', exact: true }).click({ force: true, timeout: 10000 }),
      ]);
      expect(JSON.parse(wpPhp(`echo wp_json_encode(\\ShieldX\\Maintenance\\TargetedOptionBackup::fromWordPress()->catalog());`).trim()).find((item) => item.restore_id === created.restore_id).status).toBe('restoring');
      await expect(page.locator('[data-shieldx-admin-page-content]')).toHaveAttribute('data-shieldx-admin-page-loaded', '1');
      row = page.locator('.shieldx-restore-point-row').filter({ hasText: created.restore_id });
      await expect(row.getByRole('checkbox', { name: 'I want to verify this change or restore.' })).toBeVisible();
      await row.getByRole('checkbox', { name: 'I want to verify this change or restore.' }).check({ force: true, timeout: 10000 });
      await expect(row.getByRole('button', { name: 'Verify pending change', exact: true })).toBeVisible();
      await Promise.all([
        page.waitForURL(/shieldx_(?:targeted_status=restored|backup_error=)/, { timeout: 15000 }),
        row.getByRole('button', { name: 'Verify pending change', exact: true }).click({ force: true, timeout: 10000 }),
      ]);
      expect(JSON.parse(wpPhp(`echo wp_json_encode(\\ShieldX\\Maintenance\\TargetedOptionBackup::fromWordPress()->catalog());`).trim()).find((item) => item.restore_id === created.restore_id).status).toBe('restored');
      const restored = JSON.parse(wpPhp(`echo wp_json_encode(\\ShieldX\\Security\\RateLimitSettings::fromWordPress()->all());`).trim());
      expect(restored.request_limit).toBe(120);
      expect(restored.login_failure_limit).toBe(7);
    } finally {
      wpPhp(`
$snapshot = json_decode((string) base64_decode(${JSON.stringify(snapshot)}), true);
foreach ((array) $snapshot as $name => $state) {
    if (!empty($state['exists'])) { update_option($name, $state['value'], false); } else { delete_option($name); }
}
`);
    }
  });

  test('rate limit changes save without retrying unapplied file rules', async ({ page }) => {
    const hardeningSnapshot = captureHardeningSettings();
    const rateSnapshot = wpPhp(`
$value = get_option(\\ShieldX\\Security\\RateLimitSettings::OPTION_NAME, null);
echo base64_encode((string) wp_json_encode(['exists' => $value !== null, 'value' => $value]));
`).trim();
    const fileState = () => wpPhp(`
$paths = [ABSPATH . '.htaccess', ABSPATH . 'wp-config.php'];
foreach (['uploads', 'cache', 'upgrade'] as $dir) {
    $paths[] = WP_CONTENT_DIR . '/' . $dir . '/.htaccess';
}
$state = [];
foreach ($paths as $path) {
    $state[$path] = is_file($path) ? hash_file('sha256', $path) : null;
}
echo wp_json_encode($state);
`).trim();

    try {
      wpPhp(`
$settings = \\ShieldX\\Security\\HardeningSettings::fromWordPress()->all();
$settings['block_xmlrpc'] = true;
foreach ([true, false] as $directoryBrowsing) {
    $settings['directory_browsing_protection'] = $directoryBrowsing;
    $status = \\ShieldX\\Security\\Hardening::webServerRuleStatus(new \\ShieldX\\Security\\HardeningSettings($settings));
    if (($status['root_status'] ?? '') !== 'active') {
        break;
    }
}
if (!in_array($status['root_status'] ?? '', ['not_applied', 'needs_apply'], true)) {
    throw new RuntimeException('Could not arrange unapplied root rules for the test.');
}
update_option(\\ShieldX\\Security\\HardeningSettings::OPTION_NAME, $settings, false);
\\ShieldX\\Core\\RequestCache::clear();
`);
      const filesBefore = fileState();
      await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-hardening');
      const form = page.locator('[data-shieldx-hardening-form]');
      await expect(form).toHaveAttribute('data-shieldx-hardening-preflight-ready', '1');
      const directRules = page.locator('.shieldx-panel').filter({
        has: page.getByRole('heading', { name: 'Direct File Access Rules', exact: true }),
      });
      await directRules.getByRole('button', { name: 'Toggle section', exact: true }).click();
      await expect(directRules).toContainText(/Needs Apply|Not Applied/);

      const ratePanel = page.locator('.shieldx-panel').filter({
        has: page.getByRole('heading', { name: 'Rate Limiting', exact: true }),
      });
      await ratePanel.getByRole('button', { name: 'Toggle section', exact: true }).click();
      const limit = form.locator('input[name="request_limit"]');
      const nextLimit = (await limit.inputValue()) === '120' ? '121' : '120';
      await limit.fill(nextLimit);

      let sandboxRequests = 0;
      await page.route(/\/shieldx-config-check-[a-f0-9]{24}\//, async (route) => {
        sandboxRequests += 1;
        await route.fulfill({ status: 403, body: 'Sandbox should not be requested for rate-only changes.' });
      });
      await Promise.all([
        page.waitForURL(/shieldx_(?:saved=1|targeted_status=prepared)/),
        form.getByRole('button', { name: 'Save hardening settings', exact: true }).click(),
      ]);
      expect(sandboxRequests).toBe(0);
      const savedLimit = wpPhp(`echo (string) \\ShieldX\\Security\\RateLimitSettings::fromWordPress()->requestLimit();`).trim();
      expect(savedLimit).toBe(nextLimit);
      expect(fileState()).toBe(filesBefore);
    } finally {
      wpPhp(`
$snapshot = json_decode((string) base64_decode(${JSON.stringify(rateSnapshot)}), true);
if (is_array($snapshot) && !empty($snapshot['exists'])) {
    update_option(\\ShieldX\\Security\\RateLimitSettings::OPTION_NAME, $snapshot['value'] ?? [], false);
} else {
    delete_option(\\ShieldX\\Security\\RateLimitSettings::OPTION_NAME);
}
\\ShieldX\\Core\\RequestCache::clear();
`);
      restoreHardeningSettings(hardeningSnapshot);
    }
  });

  test('explicitly reapplying unchanged hardening rules verifies the sandbox before writing', async ({ page }) => {
    const hardeningSnapshot = captureHardeningSettings();
    try {
      wpPhp(`
$settings = \\ShieldX\\Security\\HardeningSettings::fromWordPress()->all();
$settings['block_xmlrpc'] = true;
foreach ([true, false] as $directoryBrowsing) {
    $settings['directory_browsing_protection'] = $directoryBrowsing;
    $status = \\ShieldX\\Security\\Hardening::webServerRuleStatus(new \\ShieldX\\Security\\HardeningSettings($settings));
    if (($status['root_status'] ?? '') !== 'active') {
        break;
    }
}
if (!in_array($status['root_status'] ?? '', ['not_applied', 'needs_apply'], true)) {
    throw new RuntimeException('Could not arrange unapplied root rules for the test.');
}
update_option(\\ShieldX\\Security\\HardeningSettings::OPTION_NAME, $settings, false);
\\ShieldX\\Core\\RequestCache::clear();
`);
      const rootBefore = wpPhp(`echo is_file(ABSPATH . '.htaccess') ? hash_file('sha256', ABSPATH . '.htaccess') : 'missing';`).trim();
      await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-hardening');
      const form = page.locator('[data-shieldx-hardening-form]');
      await expect(form).toHaveAttribute('data-shieldx-hardening-preflight-ready', '1');
      await form.getByRole('checkbox', { name: 'Reapply server rules and the file editor restriction' }).check();
      let sandboxRequests = 0;
      await page.route(/\/shieldx-config-check-[a-f0-9]{24}\//, async (route) => {
        sandboxRequests += 1;
        await route.fulfill({ status: 403, body: 'The sandbox test was blocked.' });
      });
      await Promise.all([
        page.waitForURL(/shieldx_hardening_error=1/),
        form.getByRole('button', { name: 'Save hardening settings', exact: true }).click(),
      ]);
      expect(sandboxRequests).toBeGreaterThan(0);
      await expect(page.locator('.notice-error')).toContainText('No hardening files were changed.');
      const rootAfter = wpPhp(`echo is_file(ABSPATH . '.htaccess') ? hash_file('sha256', ABSPATH . '.htaccess') : 'missing';`).trim();
      expect(rootAfter).toBe(rootBefore);
    } finally {
      restoreHardeningSettings(hardeningSnapshot);
    }
  });

  test('hardening browser preflight verifies and removes its same-origin sandbox', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-hardening');

    const form = page.locator('[data-shieldx-hardening-form]');
    await expect(form).toBeVisible();
    await expect(form).toHaveAttribute('data-shieldx-hardening-preflight-ready', '1');

    const result = await page.evaluate(async () => {
      const hardeningForm = document.querySelector('[data-shieldx-hardening-form]');
      const rootRule = hardeningForm ? hardeningForm.querySelector('input[name="block_xmlrpc"]') : null;

      if (!hardeningForm || !rootRule) {
        throw new Error('Hardening preflight form is unavailable.');
      }

      rootRule.checked = true;
      const endpoint = hardeningForm.getAttribute('data-shieldx-hardening-preflight-url') || '';
      const nonce = hardeningForm.getAttribute('data-shieldx-hardening-preflight-nonce') || '';
      const prepareData = new FormData(hardeningForm);
      let jobId = '';
      let output = null;

      prepareData.set('action', 'shieldx_prepare_hardening_preflight');
      prepareData.set('_ajax_nonce', nonce);
      prepareData.delete('_wpnonce');

      try {
        const prepareResponse = await fetch(endpoint, {
          method: 'POST',
          credentials: 'same-origin',
          cache: 'no-store',
          body: prepareData,
        });
        const prepared = await prepareResponse.json();
        if (!prepareResponse.ok || !prepared.success || !prepared.data) {
          throw new Error(`Hardening browser preflight could not be prepared: HTTP ${prepareResponse.status} ${JSON.stringify(prepared)}`);
        }

        jobId = String(prepared.data.job_id || '');
        const probes = Array.isArray(prepared.data.probes) ? prepared.data.probes : [];
        if (!jobId || !probes.length) {
          throw new Error('Hardening browser preflight did not return a sandbox.');
        }

        const probeResults = [];
        for (const probe of probes) {
          const parsed = new URL(String(probe.url || ''), window.location.href);
          const probeUrl = window.location.origin + parsed.pathname + parsed.search;
          const response = await fetch(probeUrl, {
            method: 'GET',
            credentials: 'same-origin',
            cache: 'no-store',
            headers: {
              Accept: 'text/plain, */*;q=0.1',
              'Cache-Control': 'no-cache, no-store, max-age=0',
              Pragma: 'no-cache',
            },
          });
          const body = await response.text();
          const token = String(probe.token || '');
          const label = String(probe.label || '');
          const tokenMatched = token !== '' && body.includes(token);

          probeResults.push({
            ok: response.ok && tokenMatched,
            label,
            status: response.status,
            url: probeUrl,
            cacheControl: response.headers.get('cache-control') || '',
          });
        }

        output = {
          jobId,
          probeResults,
          cancelled: false,
        };
      } finally {
        if (jobId) {
          const cancelData = new FormData();
          cancelData.set('action', 'shieldx_prepare_hardening_preflight');
          cancelData.set('_ajax_nonce', nonce);
          cancelData.set('cancel_job_id', jobId);
          const cancelResponse = await fetch(endpoint, {
            method: 'POST',
            credentials: 'same-origin',
            cache: 'no-store',
            body: cancelData,
          });
          const cancelled = await cancelResponse.json();
          if (output) {
            output.cancelled = cancelResponse.ok && !!cancelled.success;
          }
        }
      }

      return output;
    });

    expect(result.jobId).toMatch(/^hp-[a-f0-9]{32}$/);
    expect(result.probeResults.length).toBeGreaterThan(0);
    const probeSummary = result.probeResults
      .map(probe => `${probe.label}:${probe.status}:${probe.ok ? 'ok' : 'failed'}`)
      .join(', ');
    expect(result.probeResults.every(probe => probe.ok), `Sandbox probe results: ${probeSummary}`).toBe(true);
    expect(result.probeResults.some(probe => probe.label === 'root' && probe.status === 200)).toBe(true);
    expect(result.probeResults.every(probe => /\/shieldx-config-check-[a-f0-9]{24}\/$/.test(probe.url))).toBe(true);
    expect(result.probeResults.every(probe => probe.cacheControl === '' || /no-store/i.test(probe.cacheControl))).toBe(true);
    expect(result.cancelled).toBe(true);
  });

  test('failed hardening browser preflight shows a temporary manual-test URL and uses real browser request headers', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-hardening');

    const probePattern = /\/shieldx-config-check-[a-f0-9]{24}\/$/;
    const testRay = `browser-test-ray-${Date.now().toString(36)}`;
    await page.route(probePattern, async (route) => {
      await route.fulfill({
        status: 403,
        contentType: 'text/html',
        headers: {
          server: 'cloudflare',
          'cf-ray': testRay,
          'cf-cache-status': 'DYNAMIC',
          'cf-mitigated': 'challenge',
        },
        body: '<title>Just a moment...</title><p>Cloudflare Ray ID</p>',
      });
    });

    const form = page.locator('[data-shieldx-hardening-form]');
    await expect(form).toBeVisible();
    await expect(form).toHaveAttribute('data-shieldx-hardening-preflight-ready', '1');
    await form.locator('input[name="block_xmlrpc"]').evaluate((input) => {
      input.checked = true;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    });
    const currentUserAgent = await page.evaluate(() => window.navigator.userAgent);
    const probeRequestPromise = page.waitForRequest(probePattern);
    const failureNavigation = page.waitForURL(/shieldx_hardening_error=1/);
    await form.getByRole('button', { name: 'Save hardening settings', exact: true }).click();
    const probeRequest = await probeRequestPromise;
    const probeHeaders = await probeRequest.allHeaders();
    await failureNavigation;

    const directAccessPanel = page.locator('.shieldx-panel').filter({
      has: page.getByRole('heading', { name: 'Direct File Access Rules', exact: true }),
    });
    await expect(page.locator('.notice-error')).toContainText(
      'The sandbox .htaccess file was created and verified on the host, but Cloudflare returned a challenge or block page. Any host-created sandbox .htaccess was preserved as htaccess.bak. No hardening files were changed.'
    );
    await expect(directAccessPanel).toContainText('Cdn Intercepted / HTTP 403');
    await expect(directAccessPanel).toContainText('Root sandbox URL');
    const manualTestLink = directAccessPanel.locator('a[href*="/shieldx-config-check-"]');
    await expect(manualTestLink).toHaveCount(1);
    await expect(manualTestLink).toHaveAttribute('href', probePattern);
    await expect(manualTestLink).toHaveAttribute('target', '_blank');
    await expect(manualTestLink).toHaveAttribute('rel', 'noopener noreferrer');
    await expect(directAccessPanel).toContainText('Sandbox available until (UTC)');
    await expect(directAccessPanel).toContainText(testRay);
    await expect(directAccessPanel).toContainText('DYNAMIC');

    expect(probeHeaders['user-agent']).toBe(currentUserAgent);
    expect(probeHeaders.referer).toContain('/wp-admin/admin.php?page=shield-x-hardening');

    await page.unroute(probePattern);
  });

  test('plain origin 404 passing through Cloudflare is not mislabeled as a Cloudflare interception', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-hardening');

    const probePattern = /\/shieldx-config-check-[a-f0-9]{24}\/$/;
    const testRay = `origin-404-ray-${Date.now().toString(36)}`;
    await page.route(probePattern, async (route) => {
      await route.fulfill({
        status: 404,
        contentType: 'text/html',
        headers: {
          server: 'cloudflare',
          'cf-ray': testRay,
          'cf-cache-status': 'DYNAMIC',
        },
        body: '<!doctype html><title>Not found</title><p>The requested folder was not found.</p>',
      });
    });

    const form = page.locator('[data-shieldx-hardening-form]');
    await expect(form).toHaveAttribute('data-shieldx-hardening-preflight-ready', '1');
    await form.locator('input[name="block_xmlrpc"]').evaluate((input) => {
      input.checked = true;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    });
    const failureNavigation = page.waitForURL(/shieldx_hardening_error=1/);
    await form.getByRole('button', { name: 'Save hardening settings', exact: true }).click();
    await failureNavigation;

    const directAccessPanel = page.locator('.shieldx-panel').filter({
      has: page.getByRole('heading', { name: 'Direct File Access Rules', exact: true }),
    });
    await expect(page.locator('.notice-error')).toContainText(
      'The sandbox .htaccess file was created and verified on the host, but the browser could not verify it. Any host-created sandbox .htaccess was preserved as htaccess.bak. No hardening files were changed.'
    );
    await expect(page.locator('.notice-error')).not.toContainText('through Cloudflare');
    await expect(directAccessPanel).toContainText('Browser Probe Failed / HTTP 404');
    await expect(directAccessPanel).toContainText(testRay);
    await expect(directAccessPanel).toContainText('DYNAMIC');

    await page.unroute(probePattern);
  });

  test('hardening response-header cards persist safely and send the selected baseline', async ({ page }) => {
    const hardeningSnapshot = captureHardeningSettings();

    try {
      useDefaultResponseHeaderFixture();
      await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-hardening');

      const headersPanel = page.locator('.shieldx-panel').filter({
        has: page.getByRole('heading', { name: 'Response Headers', exact: true }),
      });
      const mime = page.locator('input[name="response_headers[]"][value="mime_type_protection"]');
      const frame = page.locator('input[name="response_headers[]"][value="frame_embedding_protection"]');
      const hsts = page.locator('input[name="response_headers[]"][value="hsts"]');
      const permissions = page.locator('input[name="response_headers[]"][value="permissions_policy"]');

      await expect(headersPanel).toBeVisible();
      await headersPanel.getByRole('button', { name: 'Toggle section', exact: true }).click();
      await expect(mime).toBeChecked();
      await expect(frame).toBeChecked();
      await expect(hsts).not.toBeChecked();
      await expect(permissions).not.toBeChecked();
      await expect(headersPanel).toContainText('server, CDN, and static-file responses may use different headers');

      const responseHeaders = await page.evaluate(async () => {
        const response = await fetch('/?shieldx_response_header_test=1', {
          cache: 'no-store',
          credentials: 'same-origin',
          headers: {
            'Cache-Control': 'no-cache, no-store, max-age=0',
            Pragma: 'no-cache',
          },
        });

        return {
          contentTypeOptions: response.headers.get('x-content-type-options'),
          frameOptions: response.headers.get('x-frame-options'),
          contentSecurityPolicy: response.headers.get('content-security-policy'),
          referrerPolicy: response.headers.get('referrer-policy'),
          crossDomainPolicy: response.headers.get('x-permitted-cross-domain-policies'),
        };
      });

      expect(responseHeaders).toEqual({
        contentTypeOptions: 'nosniff',
        frameOptions: 'SAMEORIGIN',
        contentSecurityPolicy: "frame-ancestors 'self'",
        referrerPolicy: 'strict-origin-when-cross-origin',
        crossDomainPolicy: 'none',
      });

      await permissions.check();
      await Promise.all([
        page.waitForURL(/shieldx_saved=1/),
        page.getByRole('button', { name: 'Save hardening settings', exact: true }).click(),
      ]);
      await expect(page.locator('input[name="response_headers[]"][value="permissions_policy"]')).toBeChecked();
    } finally {
      restoreHardeningSettings(hardeningSnapshot);
    }
  });

  test('firewall mode uses the response-card band above latest WAF hits', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-waf');

    const mode = page.locator('#shieldx-waf-mode');
    const metrics = page.locator('.shieldx-waf-activity-metrics');
    const trends = page.locator('#shieldx-waf-trends');
    const latestHits = page.locator('#shieldx-waf-latest-hits');

    await expect(mode).toBeVisible();
    await expect(mode.locator('.shieldx-waf-mode-band-option')).toHaveCount(3);
    await expect(mode.locator('input[name="waf_mode"]')).toHaveCount(3);
    await expect(metrics).toBeVisible();
    await expect(trends.getByRole('heading', { name: 'WAF Trends', exact: true })).toBeVisible();
    await expect(trends.getByText('WAF hits', { exact: true }).first()).toBeVisible();
    await expect(trends.locator('[data-shieldx-chart-option]')).toHaveCount(0);
    await expect(latestHits).toBeVisible();

    await trends.locator('[data-shieldx-chart-range-select]').selectOption('weekly');
    await expect(trends.locator('[data-shieldx-chart-range-panel="weekly"]')).not.toHaveClass(/is-hidden/);
    await expect(trends.locator('[data-shieldx-chart-range-panel="daily"]')).toHaveClass(/is-hidden/);

    const layout = await page.evaluate(() => {
      const modePanel = document.querySelector('#shieldx-waf-mode');
      const metricsPanel = document.querySelector('.shieldx-waf-activity-metrics');
      const trendsPanel = document.querySelector('#shieldx-waf-trends');
      const latestHitsPanel = document.querySelector('#shieldx-waf-latest-hits');
      const modeInputs = Array.from(document.querySelectorAll('#shieldx-waf-mode input[name="waf_mode"]'));

      return {
        modeTop: modePanel ? modePanel.getBoundingClientRect().top : Number.POSITIVE_INFINITY,
        metricsTop: metricsPanel ? metricsPanel.getBoundingClientRect().top : Number.NEGATIVE_INFINITY,
        trendsTop: trendsPanel ? trendsPanel.getBoundingClientRect().top : Number.NEGATIVE_INFINITY,
        latestHitsTop: latestHitsPanel ? latestHitsPanel.getBoundingClientRect().top : Number.NEGATIVE_INFINITY,
        formIds: modeInputs.map((input) => input.form ? input.form.id : ''),
      };
    });

    expect(layout.modeTop).toBeLessThan(layout.metricsTop);
    expect(layout.metricsTop).toBeLessThan(layout.trendsTop);
    expect(layout.trendsTop).toBeLessThan(layout.latestHitsTop);
    expect(layout.formIds).toEqual([
      'shieldx-waf-settings-form',
      'shieldx-waf-settings-form',
      'shieldx-waf-settings-form',
    ]);
  });

  test('WAF trends compare total hits by action, severity, and category', async ({ page }) => {
    seedWafTrendSummaryRows();

    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-waf');

    const trends = page.locator('#shieldx-waf-trends');
    const group = trends.locator('[data-shieldx-chart-group-select]');
    const total = trends.locator('[data-shieldx-chart-legend="waf_total"]');
    const blocked = trends.locator('[data-shieldx-chart-legend="waf_action_blocked"]');
    const critical = trends.locator('[data-shieldx-chart-legend="waf_severity_critical"]');
    const reputation = trends.locator('[data-shieldx-chart-legend="waf_category_reputation"]');

    await expect(group).toHaveValue('action');
    await expect(total).toBeVisible();
    await expect(blocked).toBeVisible();
    await expect(critical).toBeHidden();

    await group.selectOption('severity');
    await expect(total).toBeVisible();
    await expect(blocked).toBeHidden();
    await expect(critical).toBeVisible();

    await group.selectOption('category');
    await expect(total).toBeVisible();
    await expect(critical).toBeHidden();
    await expect(reputation).toBeVisible();
  });

  test('latest WAF hits default to all events and support specific filters', async ({ page }) => {
    seedWafLatestHitEvents();

    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-waf');

    const panel = page.locator('#shieldx-waf-latest-hits');
    const list = panel.locator('[data-shieldx-waf-latest-hits]');
    const hits = list.locator('[data-shieldx-waf-latest-hit]');
    const visibleHits = list.locator('[data-shieldx-waf-latest-hit]:visible');
    const blockedHit = list.locator('[data-shieldx-waf-latest-hit]').filter({ hasText: 'SHIELD-X-E2E-WAF-FILTER-BLOCKED' });
    const scoreHit = list.locator('[data-shieldx-waf-latest-hit]').filter({ hasText: 'SHIELD-X-E2E-WAF-FILTER-SCORE' });
    const wouldBlockHit = list.locator('[data-shieldx-waf-latest-hit]').filter({ hasText: 'SHIELD-X-E2E-WAF-FILTER-WOULD-BLOCK' });
    const loggedHit = list.locator('[data-shieldx-waf-latest-hit]').filter({ hasText: 'SHIELD-X-E2E-WAF-FILTER-LOGGED' });
    const loggedRequest = loggedHit.locator('.shieldx-event-request-strip');

    await expect(panel.getByRole('heading', { name: 'Latest WAF Hits' })).toBeVisible();
    await expect(blockedHit).toBeVisible();
    await expect(scoreHit).toBeVisible();
    await expect(wouldBlockHit).toBeHidden();
    await expect(loggedRequest).toBeHidden();
    await expect(visibleHits).toHaveCount(3);

    await panel.getByRole('button', { name: 'Filter latest WAF hits' }).click();
    const allFilter = panel.locator('[data-shieldx-waf-hit-filter-option][value="all"]');
    const loggedFilter = panel.locator('[data-shieldx-waf-hit-filter-option][value="logged"]');
    const criticalFilter = panel.locator('[data-shieldx-waf-hit-filter-option][value="critical"]');

    await expect(allFilter).toBeChecked();
    await expect(criticalFilter).not.toBeChecked();
    await expect(loggedFilter).not.toBeChecked();
    await criticalFilter.check();

    await expect(allFilter).not.toBeChecked();
    await expect(loggedHit).toBeHidden();
    await expect(scoreHit).toBeVisible();
    await expect(blockedHit).toBeVisible();
    await expect(wouldBlockHit).toBeVisible();

    await loggedFilter.check();
    await expect(loggedHit).toBeVisible();
  });

  test('latest WAF hit request details are revealed on hover and keyboard focus', async ({ page }) => {
    seedWafLatestHitEvents();

    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-waf');

    const panel = page.locator('#shieldx-waf-latest-hits');
    const hit = panel.locator('[data-shieldx-waf-latest-hit]').filter({ hasText: 'SHIELD-X-E2E-WAF-FILTER-LOGGED' });
    const card = hit.locator('.shieldx-event');
    const request = card.locator('.shieldx-event-request-strip');

    await expect(request).toBeHidden();
    await card.hover();
    await expect(request).toBeVisible();

    await panel.getByRole('heading', { name: 'Latest WAF Hits' }).hover();
    await expect(request).toBeHidden();
    await card.getByRole('link', { name: 'Review in WAF Access' }).focus();
    await expect(request).toBeVisible();
  });

  test('latest WAF hits filter menu remains usable in a compact viewport', async ({ page }) => {
    seedWafLatestHitEvents();
    await page.setViewportSize({ width: 400, height: 500 });

    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-waf');

    const panel = page.locator('#shieldx-waf-latest-hits');
    const filterButton = panel.getByRole('button', { name: 'Filter latest WAF hits' });
    const allFilter = panel.locator('[data-shieldx-waf-hit-filter-option][value="all"]');

    await filterButton.evaluate((button) => {
      window.scrollBy(0, button.getBoundingClientRect().top - 40);
    });
    await filterButton.click();
    await expect(allFilter).toBeVisible();

    const isTopmost = await allFilter.evaluate((option) => {
      const bounds = option.getBoundingClientRect();
      const element = document.elementFromPoint(
        bounds.left + (bounds.width / 2),
        bounds.top + (bounds.height / 2)
      );

      return element !== null && option.contains(element);
    });

    expect(isTopmost).toBe(true);

    const menuGeometry = await allFilter.evaluate((option) => {
      const menu = option.closest('[data-shieldx-waf-hit-filter-menu]');
      const bounds = menu ? menu.getBoundingClientRect() : null;

      return {
        bottom: bounds ? bounds.bottom : null,
        top: bounds ? bounds.top : null,
        viewportHeight: window.innerHeight
      };
    });

    expect(menuGeometry.top).toBeGreaterThanOrEqual(0);
    expect(menuGeometry.bottom).toBeLessThanOrEqual(menuGeometry.viewportHeight);
  });

  test('latest WAF hits keep logged events visible when no critical event exists', async ({ page }) => {
    seedWafLoggedOnlyHitEvent();

    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-waf');

    const panel = page.locator('#shieldx-waf-latest-hits');
    const loggedHit = panel.locator('[data-shieldx-waf-latest-hit]').filter({ hasText: 'SHIELD-X-E2E-WAF-LOGGED-ONLY' });
    const filterButton = panel.getByRole('button', { name: 'Filter latest WAF hits' });

    await filterButton.click();

    const allFilter = panel.locator('[data-shieldx-waf-hit-filter-option][value="all"]');
    const loggedFilter = panel.locator('[data-shieldx-waf-hit-filter-option][value="logged"]');
    const criticalFilter = panel.locator('[data-shieldx-waf-hit-filter-option][value="critical"]');

    await expect(allFilter).toBeChecked();
    await expect(loggedFilter).not.toBeChecked();
    await expect(criticalFilter).not.toBeChecked();

    await loggedFilter.check();
    await expect(allFilter).not.toBeChecked();
    await expect(loggedFilter).toBeChecked();
    await expect(loggedHit).toBeVisible();
  });

  test('Activity rate-state shortcuts open the matching enforcement settings', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-activity');

    const rateSettingsLink = page.getByRole('link', { name: 'Open request rate-limit settings in Hardening' });
    const loginSettingsLink = page.getByRole('link', { name: 'Open login brute-force protection settings' });

    await expect(rateSettingsLink).toHaveAttribute('href', /page=shield-x-hardening#shieldx-rate-limiting$/);
    await expect(loginSettingsLink).toHaveAttribute('href', /page=shield-x-login-security#shieldx-login-bruteforce$/);

    await rateSettingsLink.click();
    await expect(page.locator('#shieldx-rate-limiting')).toBeVisible();
    await expect(page.locator('select[name="request_rate_mode"]')).toBeVisible();
  });

  test('System audit cards collapse and expose safe posture and provenance actions', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-system');

    const diagnosticsTab = page.locator('[data-shieldx-system-tab="diagnostics"]');
    const diagnosticsPanel = page.locator('[data-shieldx-system-panel="diagnostics"]');

    await expect(diagnosticsTab).toBeVisible();
    await diagnosticsTab.click();
    await expect(diagnosticsTab).toHaveAttribute('aria-selected', 'true');
    await expect(diagnosticsPanel).toBeVisible();

    async function openAuditCard(id) {
      const card = page.locator(id);
      const toggle = card.locator('.shieldx-accordion-toggle');

      await expect(card).toHaveClass(/shieldx-js-accordion-panel/);
      await expect(toggle).toHaveAttribute('aria-expanded', 'false');
      await toggle.click();
      await expect(toggle).toHaveAttribute('aria-expanded', 'true');
      await expect(card.locator('.shieldx-js-accordion-body')).toBeVisible();

      return card;
    }

    const posture = await openAuditCard('#shieldx-security-posture');
    const provenance = await openAuditCard('#shieldx-component-provenance');
    const attentionRows = posture.locator('tbody tr[data-shieldx-posture-status="warning"], tbody tr[data-shieldx-posture-status="unavailable"]');
    const unverifiedComponents = provenance.locator('tbody tr[data-shieldx-component-status="unverified"]');

    await expect(posture.locator('tbody tr')).not.toHaveCount(0);
    await expect(provenance.locator('tbody tr')).not.toHaveCount(0);

    if (await attentionRows.count()) {
      await expect(attentionRows.locator('[data-shieldx-posture-action]')).toHaveCount(await attentionRows.count());
    }

    if (await unverifiedComponents.count()) {
      const component = unverifiedComponents.first();

      await expect(component.locator('.shieldx-component-provenance-actions')).toBeVisible();
      await expect(component.getByRole('button', { name: 'Trust installed files' })).toBeVisible();
      await expect(component.getByLabel('Choose ZIP package')).toHaveCount(1);
      await expect(component.getByRole('button', { name: 'Verify ZIP package' })).toBeVisible();
      await expect(component.locator('input[name="provenance_return"][value="system"]')).toHaveCount(2);
    }

    await page.goto('/wp-admin/admin.php?page=shield-x-system#shieldx-component-provenance');
    await expect(diagnosticsTab).toHaveAttribute('aria-selected', 'true');
    await expect(diagnosticsPanel).toBeVisible();
  });

  test('Malware/Virus scope cards do not block on presentation-only file counts', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-scan');

    const uploadsScope = page.locator('.shieldx-scope-card:has(input[value="uploads"])');
    await expect(uploadsScope).toBeVisible();
    await expect(uploadsScope).toContainText('File count calculated when scan starts');
    await expect(uploadsScope).not.toContainText('0 files');
  });

  test('official core compare card refreshes after hidden download modal completes', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-scan');

    await expectProgressCardRefreshesAfterModalHide(page, {
      action: 'shieldx_prepare_core_release',
      cardId: 'shieldx-core-compare',
      formAttribute: 'data-shieldx-core-progress-form',
      initialButtonLabel: /^(Download|Refresh) official core$/,
      refreshedButtonLabel: 'Refresh official core',
      readyLabel: 'Clean package',
      readyValue: 'Ready',
      runningLabel: 'Official core',
      completeLabel: 'Official core',
    });
  });

  test('official plugin compare card refreshes after hidden download modal completes', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-scan');

    await expectProgressCardRefreshesAfterModalHide(page, {
      action: 'shieldx_prepare_plugin_packages',
      cardId: 'shieldx-plugin-compare',
      formAttribute: 'data-shieldx-plugin-packages-progress-form',
      initialButtonLabel: /^(Download|Refresh) official plugins$/,
      refreshedButtonLabel: 'Refresh official plugins',
      readyLabel: 'Ready',
      readyValue: '15 / 15',
      runningLabel: 'Official plugins',
      completeLabel: 'Official plugins',
    });
  });

  test('completed database scan hides stale continue action', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-scan');

    await page.route('**/wp-admin/admin-post.php**', async route => {
      const request = route.request();
      const body = request.postData() || '';

      if (
        request.method() !== 'POST'
        || !body.includes('name="action"')
        || !body.includes('shieldx_run_scan')
        || !body.includes('name="scan_scopes[]"')
        || !body.includes('database')
      ) {
        await route.continue();
        return;
      }

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          status: 'completed',
          scan_id: 'database-e2e',
          redirect_url: '/wp-admin/admin.php?page=shield-x-scan&shieldx_scan_completed=1',
          progress: {
            status: 'completed',
            percent: 100,
            files_processed: 0,
            files_total: 0,
            batches: 1,
            scope_label: 'Database',
          },
        }),
      });
    });

    await page.locator('[data-shieldx-scan-tab="database"]').click();
    await expect(page.locator('#shieldx-database-scanner')).toBeVisible();
    await page.getByRole('button', { name: 'Run database scan' }).click();

    const modal = page.locator('[data-shieldx-scan-modal]');
    await expect(modal.locator('[data-shieldx-scan-modal-title]')).toHaveText('Scan complete');
    await expect(modal.locator('[data-shieldx-scan-modal-continue]')).toBeHidden();
  });

  test('vulnerability scan shows active status while its request is running', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-scan#shieldx-vulnerability-scanner');

    let beginResponse;
    let releaseResponse;
    const requestStarted = new Promise(resolve => {
      beginResponse = resolve;
    });
    const responseReleased = new Promise(resolve => {
      releaseResponse = resolve;
    });

    await page.route('**/wp-admin/admin-post.php**', async route => {
      const request = route.request();
      const body = request.postData() || '';

      if (request.method() !== 'POST' || !body.includes('name="action"') || !body.includes('shieldx_run_vulnerability_scan')) {
        await route.continue();
        return;
      }

      beginResponse();
      await responseReleased;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          status: 'completed',
          scan_id: 'vulnerability-e2e',
          redirect_url: '/wp-admin/admin.php?page=shield-x-scan&shieldx_vuln_scanned=1#shieldx-vulnerability-scanner',
          progress: {
            status: 'completed',
            percent: 100,
            files_processed: 4,
            files_total: 4,
            batches: 0,
            scope_label: 'Vulnerability scanner',
          },
        }),
      });
    });

    await page.getByRole('button', { name: 'Run vulnerability scan' }).click();
    await requestStarted;

    const modal = page.locator('[data-shieldx-scan-modal]');
    const progressbar = modal.locator('[data-shieldx-scan-modal-progressbar]');
    await expect(modal).toBeVisible();
    await expect(modal.locator('[data-shieldx-scan-modal-title]')).toHaveText('Vulnerability scan in progress');
    await expect(modal.locator('[data-shieldx-scan-modal-stage]')).toContainText('Checking installed versions and vulnerability feeds');
    await expect(progressbar).toHaveClass(/is-indeterminate/);
    await expect(progressbar).toHaveAttribute('aria-valuetext', /Checking installed versions and vulnerability feeds/);
    await expect(progressbar).not.toHaveAttribute('aria-valuenow');
    await expect(modal.locator('[data-shieldx-scan-modal-percent-label]')).toHaveText('Status');
    await expect(modal.locator('[data-shieldx-scan-modal-percent]')).toHaveText('Working');
    await expect(modal.locator('[data-shieldx-scan-modal-files]')).toHaveText('Preparing inventory');
    await expect(modal.locator('[data-shieldx-scan-modal-batches]')).toHaveText('Checking');

    releaseResponse();
    await expect(modal.locator('[data-shieldx-scan-modal-title]')).toHaveText('Scan complete');
  });

  test('database review close link returns to scan page instead of admin ajax', async ({ page }) => {
    const threatId = createDatabaseReviewIssue();

    try {
      await loginAsAdmin(page, `/wp-admin/admin.php?page=shield-x-scan&shieldx_db_review=${encodeURIComponent(threatId)}`);

      const review = page.locator('#shieldx-db-review');
      await expect(review).toBeVisible();

      const closeReview = review.getByRole('link', { name: 'Close review' });
      await expect(closeReview).toBeVisible();

      const href = await closeReview.getAttribute('href');
      expect(href).toContain('/wp-admin/admin.php');
      expect(href).toContain('page=shield-x-scan');
      expect(href).not.toContain('admin-ajax.php');

      await closeReview.click();
      await page.waitForLoadState('domcontentloaded');
      await expect(page).toHaveURL(/\/wp-admin\/admin\.php\?page=shield-x-scan/);
      await expect(page).not.toHaveURL(/admin-ajax\.php/);
      await expect(page.locator('body')).not.toHaveText(/^0$/);
    } finally {
      deleteDatabaseReviewIssue(threatId);
    }
  });

  test('stale database review displays stored evidence instead of empty error', async ({ page }) => {
    const threatId = createStaleDatabaseReviewIssue();

    try {
      await loginAsAdmin(page, `/wp-admin/admin.php?page=shield-x-scan&shieldx_db_review=${encodeURIComponent(threatId)}`);

      const review = page.locator('#shieldx-db-review');
      await expect(review).toBeVisible();
      await expect(review).not.toContainText('Database review unavailable');
      await expect(review).toContainText('The database row is no longer present');
      await expect(review).toContainText('Database row no longer exists');
      await expect(review).toContainText('content length 35 bytes');
      await expect(review).toContainText('Resolved');
    } finally {
      deleteDatabaseReviewIssue(threatId);
    }
  });

  test('missing file findings retain ignore controls but hide file actions', async ({ page }) => {
    const issue = createStaleFileIssue();

    try {
      await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-scan');

      const panel = page.locator('details[data-shieldx-scan-panel="file"]', { hasText: 'File Issues' });
      await panel.locator('summary').click();

      const row = panel.locator('tbody tr', { hasText: issue.path });
      await expect(row).toBeVisible();
      await expect(row).toContainText('File no longer exists');
      await expect(row.getByRole('link', { name: 'Review file' })).toHaveCount(0);
      await expect(row.getByRole('button', { name: 'Quarantine' })).toHaveCount(0);
      await expect(row.getByRole('button', { name: 'Ignore once' })).toBeVisible();
      await expect(row.getByRole('button', { name: 'Ignore file' })).toBeVisible();
      await expect(row.getByRole('button', { name: 'Ignore rule' })).toBeVisible();

      const checkbox = row.locator('input[name="bulk_threat_ids[]"]');
      await expect(checkbox).toBeVisible();
      await checkbox.check();

      const bulkAction = panel.locator('select[name="bulk_scan_action"]');
      await expect(bulkAction.locator('option[value="recheck"]')).toHaveAttribute('disabled', '');
      await expect(bulkAction.locator('option[value="trust_current"]')).toHaveAttribute('disabled', '');
      await expect(bulkAction.locator('option[value="quarantine"]')).toHaveAttribute('disabled', '');
      await expect(bulkAction.locator('option[value="ignore_once"]')).not.toHaveAttribute('disabled', '');
      await expect(panel.getByText('Missing files can only be ignored.')).toBeVisible();

      await panel.locator('form.shieldx-bulk-toolbar').evaluate((form) => {
        const select = form.querySelector('select[name="bulk_scan_action"]');
        const recheck = select ? select.querySelector('option[value="recheck"]') : null;
        if (!select || !recheck) {
          throw new Error('Missing bulk recheck control.');
        }

        recheck.disabled = false;
        select.value = 'recheck';
        form.submit();
      });
      await page.waitForURL(/shieldx_scan_action_error=/);
      await expect(page.locator('body')).toContainText('1 selected file no longer exists. Use an ignore action or deselect it.');
    } finally {
      deleteFileIssue(issue.threatId);
    }
  });

  test('core admin hides Extensions from the menu but keeps the header action', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x');

    await expect(page.locator('.shieldx-subnav a[href*="page=shield-x-addons"]')).toHaveCount(0);
    await expect(page.locator('.shieldx-addons-title-control')).toHaveCount(0);
    await expect(page.locator('#adminmenu a[href*="page=shield-x-addons"]')).toHaveCount(0);
    await expect(page.locator('#wp-admin-bar-shieldx-addons')).toHaveCount(0);
    await expect(page.locator('[data-shieldx-overview-card-id="update_attention"]')).toHaveCount(0);
    await expect(page.locator('[data-shieldx-overview-card-id="notification_problems"]')).toHaveCount(0);
    await expect(page.locator('[data-shieldx-overview-card-id="addon_problems"]')).toHaveCount(0);
    await expect(page.locator('.shieldx-title-row .shieldx-extensions-header-action[href*="page=shield-x-addons"]')).toHaveCount(1);
    await expect(page.locator('body')).not.toContainText(/Fatal error|Parse error|Uncaught Error/i);
  });

  test('threat intelligence exposes automatic updates without an import workflow', async ({ page }) => {
    const shieldxState = captureShieldXOptionState();

    try {
      activateShieldXForAddons();
      await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-threat-intelligence');

      await expect(page.getByRole('heading', { name: /SHIELD-X Threat Intelligence/ })).toBeVisible();
      await expect(page.getByRole('link', { name: 'Update now', exact: true })).toBeVisible();
      await expect(page.getByRole('link', { name: 'Review virtual patches', exact: true })).toBeVisible();
      await expect(page.locator('#adminmenu a[href*="page=shield-x-virtual-patches"]')).toHaveCount(0);
      await expect(page.locator('input[type="file"]')).toHaveCount(0);
      await expect(page.locator('body')).not.toContainText(/Import JSON|Upload definition|Fatal error|Parse error|Uncaught Error/i);

      await page.getByRole('link', { name: 'Review virtual patches', exact: true }).click();
      await expect(page.getByRole('heading', { name: /SHIELD-X Virtual Patches/ })).toBeVisible();
      await expect(page.getByRole('link', { name: 'Back to Threat Intelligence', exact: true })).toBeVisible();
      await expect(page.locator('#adminmenu a[href*="page=shield-x-virtual-patches"]')).toHaveCount(0);
      await expect(page.locator('body')).not.toContainText(/Import JSON|Upload definition|Fatal error|Parse error|Uncaught Error/i);
    } finally {
      restoreShieldXOptionState(shieldxState);
    }
  });

  test('recovery installer keeps compact vertical spacing', async ({ page }) => {
    const shieldxState = captureShieldXOptionState();

    try {
      activateShieldXForAddons();
      await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-recovery');

      await expect(page.locator('.shieldx-recovery-installer-panel')).toBeVisible();
      await expect(page.getByRole('heading', { name: 'Recovery layers', exact: true })).toBeVisible();
      await expect(page.locator('.shieldx-recovery-details dt')).toHaveCount(8);
      await expect(page.locator('.shieldx-recovery-layer-state')).toHaveCount(5);
      await expect(page.locator('[data-shieldx-recovery-layer="vault"] input')).toBeChecked();
      await expect(page.locator('[data-shieldx-recovery-layer="runner"] input')).toBeChecked();
      await expect(page.locator('[data-shieldx-recovery-layer="gateway"] input')).toBeChecked();

      const spacing = await page.evaluate(() => ({
        rowHeights: Array.from(document.querySelectorAll('.shieldx-recovery-layer-option')).map((row) => row.getBoundingClientRect().height),
        actionGap: document.querySelector('.shieldx-recovery-details').getBoundingClientRect().top
          - document.querySelector('.shieldx-recovery-install-actions').getBoundingClientRect().bottom,
      }));

      expect(Math.max(...spacing.rowHeights)).toBeLessThanOrEqual(58);
      expect(spacing.actionGap).toBeGreaterThanOrEqual(8);
      expect(spacing.actionGap).toBeLessThanOrEqual(14);
      await expect(page.locator('body')).not.toContainText(/Fatal error|Parse error|Uncaught Error/i);
    } finally {
      restoreShieldXOptionState(shieldxState);
    }
  });

  test('pulse custom cadence exposes minute input only for Every mode', async ({ page }) => {
    const shieldxState = captureShieldXOptionState();

    try {
      activateShieldXForAddons();
      await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-pulse');

      const cadence = page.locator('#shieldx_pulse_recurrence');
      const customCadence = page.locator('[data-shieldx-select-conditional][data-shieldx-select-name="recurrence"]');
      const minutes = page.locator('#shieldx_pulse_custom_interval_minutes');

      await expect(cadence).toBeVisible();
      await expect(page.locator('.shieldx-pulse-settings-section')).toHaveCount(6);
      await expect(page.locator('.shieldx-pulse-toggle-grid .shieldx-pulse-toggle')).toHaveCount(5);
      await expect(page.locator('.shieldx-pulse-website-grid > *')).toHaveCount(2);
      await expect(page.locator('.shieldx-pulse-form-actions')).toContainText('Save Pulse settings');
      await expect(page.locator('.shieldx-pulse-form-actions')).toContainText('Trust current baseline');
      await expect(page.locator('.shieldx-pulse-form-actions')).not.toContainText('Rotate token');
      await expect(page.locator('.shieldx-pulse-token-rotate')).toHaveText('Rotate token');
      await expect(page.locator('.shieldx-pulse-token-rotate')).toHaveAttribute('form', 'shieldx-pulse-rotate-token-form');
      const inputStyle = await page.getByLabel('Slow after ms').evaluate((input) => {
        const style = window.getComputedStyle(input);
        return {
          borderRadius: style.borderRadius,
          hasShadow: style.boxShadow !== 'none',
        };
      });
      const checkboxStyle = await page.getByLabel('Enable Pulse').evaluate((input) => {
        const style = window.getComputedStyle(input);
        return {
          borderRadius: style.borderRadius,
          hasShadow: style.boxShadow !== 'none',
        };
      });
      expect(inputStyle).toEqual({ borderRadius: '8px', hasShadow: true });
      expect(checkboxStyle).toEqual({ borderRadius: '7px', hasShadow: true });
      await expect(page.locator('script[src*="pulse-admin.js"]')).toHaveCount(1);
      await cadence.selectOption('hourly');
      await expect(customCadence).toBeHidden();
      await expect(minutes).toBeDisabled();

      await cadence.selectOption('every');
      await expect(customCadence).toBeVisible();
      await expect(minutes).toBeEnabled();
      await minutes.fill('1');

      await cadence.selectOption('daily');
      await expect(customCadence).toBeHidden();
      await expect(minutes).toBeDisabled();
      await expect(page.locator('body')).not.toContainText(/Fatal error|Parse error|Uncaught Error/i);
    } finally {
      restoreShieldXOptionState(shieldxState);
    }
  });

  test('scheduler custom cadence exposes minute input only for Every mode', async ({ page }) => {
    const shieldxState = captureShieldXOptionState();

    try {
      activateShieldXForAddons();
      await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-scheduler');

      const form = page.locator('.shieldx-scheduler-task-form').first();
      const cadence = form.locator('[data-shieldx-scheduler-recurrence]');
      const customCadence = form.locator('[data-shieldx-scheduler-custom-cadence]');
      const minutes = form.locator('input[name="custom_interval_minutes"]');

      await expect(form).toBeVisible();
      await expect(page.locator('script[src*="scheduler-admin.js"]')).toHaveCount(1);
      await cadence.selectOption('daily');
      await expect(customCadence).toBeHidden();
      await expect(minutes).toBeDisabled();

      await cadence.selectOption('custom');
      await expect(customCadence).toBeVisible();
      await expect(minutes).toBeEnabled();
      await minutes.fill('60');

      await cadence.selectOption('weekly');
      await expect(customCadence).toBeHidden();
      await expect(minutes).toBeDisabled();
      await expect(page.locator('body')).not.toContainText(/Fatal error|Parse error|Uncaught Error/i);
    } finally {
      restoreShieldXOptionState(shieldxState);
    }
  });
});
