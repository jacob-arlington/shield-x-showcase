const { expect, test } = require('@playwright/test');
const { execFileSync } = require('child_process');

const adminUser = process.env.WORDPRESS_ADMIN_USER || 'admin';
const adminPassword = process.env.WORDPRESS_ADMIN_PASSWORD || 'password';
const baseURL = process.env.PLAYWRIGHT_BASE_URL
  || process.env.WORDPRESS_SITE_URL
  || 'http://localhost:8080';

const adminPath = '/wp-admin/admin.php?page=shield-x';
const mailRecipient = process.env.SHIELDX_E2E_MAIL_TO || 'admin@example.test';
const deferredPageTimeout = Number.parseInt(process.env.SHIELDX_E2E_DEFERRED_TIMEOUT_MS || '60000', 10);
const e2eLicenseKey = process.env.SHIELDX_LICENSE_KEY || process.env.SHIELDX_E2E_LICENSE_KEY || 'SHIELDX-TEST-LICENSE-KEY';

async function gotoReady(page, path, options = {}) {
  const waitForDeferred = options.waitForDeferred !== false;

  await page.goto(path, { waitUntil: 'domcontentloaded' });
  const deferredContent = page.locator('[data-shieldx-admin-page-content]');

  if (waitForDeferred && await deferredContent.count()) {
    await expect(deferredContent).toHaveAttribute('data-shieldx-admin-page-loaded', '1', { timeout: deferredPageTimeout });
  }
}

const eventKeys = [
  'firewall.waf_block',
  'firewall.waf_challenge',
  'firewall.waf_high_confidence_hit',
  'firewall.waf_match',
  'firewall.reputation_match',
  'login.lockout',
  'login.failure_burst',
  'login.2fa_disabled',
  'login.2fa_reset',
  'login.recovery_used',
  'scanner.scan_failed',
  'scanner.high_finding',
  'scanner.medium_finding',
  'scanner.db_finding',
  'scanner.vulnerability_finding',
  'scanner.scan_completed',
  'backup.restore_point_created',
  'backup.restore_failed',
  'backup.restore_restored',
  'backup.backup_failed',
  'backup.shadow_changes',
  'hardening.lockdown_applied',
  'hardening.lockdown_reverted',
  'hardening.lockdown_failure',
  'hardening.lockdown_policy_changed',
  'hardening.hardening_applied',
  'system.settings_changed',
  'system.setup_mode_applied',
  'system.human_challenge_changed',
  'system.compatibility_warning',
  'system.log_rotation',
  'system.update_coordination',
  'pulse.website_down',
  'pulse.website_anomaly',
  'pulse.traffic_anomaly',
  'pulse.website_recovered',
  'pulse.traffic_recovered',
  'pulse.mail_anomaly',
  'pulse.mail_recovered',
  'pulse.cron_anomaly',
  'pulse.cron_recovered',
  'recovery.candidate_prepared',
  'recovery.restore_applied',
];

function dockerCompose(args, input = '') {
  try {
    return execFileSync('docker', ['compose', ...args], {
      cwd: process.cwd(),
      input,
      encoding: 'utf8',
      maxBuffer: 50 * 1024 * 1024,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  } catch (error) {
    const stdout = error && error.stdout ? String(error.stdout) : '';
    const stderr = error && error.stderr ? String(error.stderr) : '';
    throw new Error(`docker compose ${args.join(' ')} failed\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`);
  }
}

let wordpressRuntimeUser = '';

function assignedWordPressRuntimeUser() {
  if (wordpressRuntimeUser !== '') {
    return wordpressRuntimeUser;
  }

  wordpressRuntimeUser = dockerCompose([
    'exec', '-T', 'wordpress', 'stat', '-c', '%u:%g', '/var/www/html/wp-content',
  ]).trim();
  if (!/^\d+:\d+$/.test(wordpressRuntimeUser)) {
    throw new Error('Could not derive the WordPress content runtime identity.');
  }

  return wordpressRuntimeUser;
}

function wpPhp(code) {
  const origin = new URL(baseURL);
  return dockerCompose(['exec', '-T', '--user', assignedWordPressRuntimeUser(), 'wordpress', 'php'], `<?php
chdir('/var/www/html');
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
$_SERVER['HTTP_HOST'] = ${JSON.stringify(origin.host)};
$_SERVER['HTTPS'] = '${origin.protocol === 'https:' ? 'on' : 'off'}';
require 'wp-load.php';
if (class_exists('\\ShieldX\\Core\\AddonRegistry')) {
    \\ShieldX\\Core\\AddonRegistry::fromWordPress()->manifests();
}
${code}
`);
}

function captureShieldXOptionState() {
  return wpPhp(`
$keys = [
    \\ShieldX\\Licensing\\LicenseSettings::OPTION_NAME,
    \\ShieldX\\Core\\AddonRegistry::DISABLED_OPTION,
    'shieldx_pulse_settings',
];
$snapshot = ['options' => []];
foreach ($keys as $key) {
    $value = get_option($key, null);
    $snapshot['options'][$key] = [
        'exists' => $value !== null,
        'value' => $value,
    ];
}
$file = WP_CONTENT_DIR . '/mu-plugins/shieldx-e2e-license-transport.php';
$snapshot['fixture_file'] = [
    'exists' => is_file($file),
    'contents' => is_file($file) ? (string) file_get_contents($file) : '',
];
$pulseState = '';
if (class_exists('\\\\ShieldXPulse\\\\PulseRepository')) {
    $pulseState = rtrim(\\ShieldXPulse\\PulseRepository::fromWordPress()->baseDir(), '/\\\\') . '/pulse-state.json';
} else {
    $storage = \\ShieldX\\Storage\\FileStorage::fromWordPress();
    $pulseState = rtrim($storage->baseDir(), '/\\\\') . '/addons/shieldx-pulse/pulse-state.json';
}
$snapshot['pulse_state'] = [
    'exists' => is_file($pulseState),
    'contents' => is_file($pulseState) ? (string) file_get_contents($pulseState) : '',
];
echo base64_encode((string) wp_json_encode($snapshot));
`).trim();
}

function restoreShieldXOptionState(snapshot) {
  wpPhp(`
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
$file = WP_CONTENT_DIR . '/mu-plugins/shieldx-e2e-license-transport.php';
$fixture = is_array($snapshot ?? null) && isset($snapshot['fixture_file']) && is_array($snapshot['fixture_file'])
    ? $snapshot['fixture_file']
    : [];
if (!empty($fixture['exists'])) {
    wp_mkdir_p(dirname($file));
    file_put_contents($file, (string) ($fixture['contents'] ?? ''), LOCK_EX);
} elseif (is_file($file)) {
    unlink($file);
}
$pulseState = '';
if (class_exists('\\\\ShieldXPulse\\\\PulseRepository')) {
    $pulseState = rtrim(\\ShieldXPulse\\PulseRepository::fromWordPress()->baseDir(), '/\\\\') . '/pulse-state.json';
} else {
    $storage = \\ShieldX\\Storage\\FileStorage::fromWordPress();
    $pulseState = rtrim($storage->baseDir(), '/\\\\') . '/addons/shieldx-pulse/pulse-state.json';
}
$pulseSnapshot = is_array($snapshot ?? null) && isset($snapshot['pulse_state']) && is_array($snapshot['pulse_state'])
    ? $snapshot['pulse_state']
    : [];
if (!empty($pulseSnapshot['exists'])) {
    wp_mkdir_p(dirname($pulseState));
    file_put_contents($pulseState, (string) ($pulseSnapshot['contents'] ?? ''), LOCK_EX);
} elseif (is_file($pulseState)) {
    unlink($pulseState);
}
`);
}

function removeStaleE2eLicenseTransportFixture() {
  wpPhp(`
$file = WP_CONTENT_DIR . '/mu-plugins/shieldx-e2e-license-transport.php';
if (!is_file($file)) {
    return;
}

$contents = (string) file_get_contents($file);
if (
    strpos($contents, 'SHIELD-X E2E license transport fixture.') !== false
    && strpos($contents, 'shieldx_e2e_license_transport_fixture') !== false
    && strpos($contents, '$expected = \\'SHIELDX-TEST-LICENSE-KEY\\';') === false
) {
    unlink($file);
}
`);
}

function installE2eLicenseTransportFixture() {
  wpPhp(`
$file = WP_CONTENT_DIR . '/mu-plugins/shieldx-e2e-license-transport.php';
$expected = ${JSON.stringify(e2eLicenseKey)};
$contents = <<<'PHP'
<?php
/* SHIELD-X E2E license transport fixture. */
$expected = __SHIELDX_E2E_LICENSE_KEY__;

add_filter('pre_http_request', static function ($pre, $args, $url) use ($expected) {
    $parts = wp_parse_url($url);
    if (!is_array($parts) || strtolower((string) ($parts['host'] ?? '')) !== 'xerotact.com') {
        return $pre;
    }

    parse_str((string) ($parts['query'] ?? ''), $query);
    $action = isset($query['wckm-api']) && is_scalar($query['wckm-api']) ? (string) $query['wckm-api'] : '';
    $body = isset($args['body']) && is_array($args['body']) ? $args['body'] : [];
    $key = isset($body['key']) && is_scalar($body['key']) ? (string) $body['key'] : '';
    if (!in_array($action, ['validate_key', 'activate_key'], true) || !hash_equals($expected, $key)) {
        return $pre;
    }

    return [
        'headers' => [],
        'body' => wp_json_encode([
            'success' => true,
            'status' => 'active',
            'instance_status' => 'active',
            'message' => 'E2E fixture license.',
        ]),
        'response' => ['code' => 200, 'message' => 'OK'],
        'cookies' => [],
        'filename' => null,
    ];
}, 10, 3);

function shieldx_e2e_license_transport_fixture(): void {
}
PHP;
$contents = str_replace('__SHIELDX_E2E_LICENSE_KEY__', var_export($expected, true), $contents);
wp_mkdir_p(dirname($file));
file_put_contents($file, $contents, LOCK_EX);
`);
}

function wpNonce(action) {
  return wpPhp(`
$user = get_user_by('login', ${JSON.stringify(adminUser)});
if ($user) {
    wp_set_current_user((int) $user->ID);
}
echo wp_create_nonce(${JSON.stringify(action)});
`).trim();
}

function clearNotificationThrottle() {
  wpPhp(`
global $wpdb;
$wpdb->query("DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_shieldx_notify_%' OR option_name LIKE '_transient_timeout_shieldx_notify_%'");
if (function_exists('wp_cache_flush')) {
    wp_cache_flush();
}
`);
}

function rawHttpGet(path, headers = {}) {
  const url = new URL(path, baseURL).toString();
  const args = [
    '-sS',
    '-o',
    process.platform === 'win32' ? 'NUL' : '/dev/null',
    '-w',
    '%{http_code}',
  ];

  for (const [name, value] of Object.entries(headers)) {
    args.push('-H', `${name}: ${value}`);
  }

  args.push(url);

  try {
    return execFileSync(process.platform === 'win32' ? 'curl.exe' : 'curl', args, {
      cwd: process.cwd(),
      encoding: 'utf8',
      maxBuffer: 1024 * 1024,
    }).trim();
  } catch (error) {
    const stdout = error && error.stdout ? String(error.stdout) : '';
    const stderr = error && error.stderr ? String(error.stderr) : '';
    throw new Error(`curl ${url} failed\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`);
  }
}

function rawHttpPost(path, form, headers = {}) {
  const url = new URL(path, baseURL).toString();
  const params = applyOverrides([], form);
  const args = [
    '-sS',
    '--connect-timeout',
    '5',
    '--max-time',
    '20',
    '-o',
    process.platform === 'win32' ? 'NUL' : '/dev/null',
    '-w',
    '%{http_code}',
    '-X',
    'POST',
    '-H',
    'Content-Type: application/x-www-form-urlencoded',
  ];

  for (const [name, value] of Object.entries(headers)) {
    args.push('-H', `${name}: ${value}`);
  }

  args.push('--data-binary', params.toString(), url);

  try {
    return execFileSync(process.platform === 'win32' ? 'curl.exe' : 'curl', args, {
      cwd: process.cwd(),
      encoding: 'utf8',
      maxBuffer: 1024 * 1024,
    }).trim();
  } catch (error) {
    const stdout = error && error.stdout ? String(error.stdout) : '';
    const stderr = error && error.stderr ? String(error.stderr) : '';
    throw new Error(`curl POST ${url} failed\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`);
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
$token = \\WP_Session_Tokens::get_instance((int) $user->ID)->create($expiration);
$cookies = [];
foreach ([[AUTH_COOKIE, 'auth', '/wp-admin'], [LOGGED_IN_COOKIE, 'logged_in', '/']] as $item) {
    [$name, $scheme, $path] = $item;
    $cookies[] = [
        'name' => $name,
        'value' => wp_generate_auth_cookie((int) $user->ID, $expiration, $scheme, $token),
        'path' => $path,
        'httpOnly' => true,
        'secure' => false,
        'sameSite' => 'Lax',
    ];
}
$licenseSettings = \\ShieldX\\Licensing\\LicenseSettings::fromWordPress();
$licenseSummary = $licenseSettings->summary();
$licenseKey = $licenseSettings->licenseKey();
$instance = (string) ($licenseSummary['instance'] ?? home_url('/'));
if ($licenseKey !== '' && (string) ($licenseSummary['status'] ?? '') === \\ShieldX\\Licensing\\LicenseSettings::STATUS_ACTIVE && $instance !== '') {
    $sessionCacheKey = 'shieldx_license_session_' . hash('sha256', (string) $user->ID . '|' . $token . '|' . hash('sha256', $licenseKey) . '|' . $instance);
    set_transient($sessionCacheKey, [
        'ok' => true,
        'status' => \\ShieldX\\Licensing\\LicenseSettings::STATUS_ACTIVE,
        'message' => 'E2E fixture license.',
    ], 3600);
}
echo wp_json_encode($cookies, JSON_UNESCAPED_SLASHES);
`;

  const output = dockerCompose(['exec', '-T', 'wordpress', 'php'], php);
  const cookies = JSON.parse(output).map(cookie => {
    const { path, ...browserCookie } = cookie;

    return {
      ...browserCookie,
      url: new URL(path, baseURL).toString(),
    };
  });
  await context.addCookies(cookies);
}

async function loginAsAdmin(page, targetPath = adminPath, options = {}) {
  await addWordPressAdminCookies(page.context());
  await gotoReady(page, targetPath, options);

  if (await page.locator('#user_login').isVisible().catch(() => false)) {
    await page.locator('#user_login').fill(adminUser);
    await page.locator('#user_pass').fill(adminPassword);
    await Promise.all([
      page.waitForLoadState('domcontentloaded'),
      page.locator('#wp-submit').click(),
    ]);
  }

  await gotoReady(page, targetPath, options);
  await expect(page.locator('[data-shieldx-admin]')).toBeVisible();
}

function applyOverrides(pairs, overrides) {
  const map = new Map();

  for (const [name, value] of pairs) {
    if (!map.has(name)) {
      map.set(name, []);
    }
    map.get(name).push(String(value));
  }

  for (const [name, value] of Object.entries(overrides || {})) {
    if (value === null || typeof value === 'undefined' || value === false) {
      map.delete(name);
      continue;
    }

    const values = Array.isArray(value) ? value : [value === true ? '1' : value];
    map.set(name, values.map(item => String(item)));
  }

  const params = new URLSearchParams();
  for (const [name, values] of map.entries()) {
    for (const value of values) {
      params.append(name, value);
    }
  }

  return params;
}

async function formDetails(page, action, nth = 0) {
  const selector = `form:has(input[name="action"][value="${action}"])`;
  const locator = page.locator(selector).nth(nth);
  await locator.waitFor({ state: 'attached', timeout: 15000 });

  return locator.evaluate(form => {
    const pairs = [];
    for (const element of Array.from(form.elements)) {
      if (!element.name || element.disabled) {
        continue;
      }

      const tag = element.tagName.toLowerCase();
      const type = (element.getAttribute('type') || '').toLowerCase();
      if ((type === 'checkbox' || type === 'radio') && !element.checked) {
        continue;
      }
      if (tag === 'button' || type === 'button' || type === 'submit') {
        continue;
      }
      if (tag === 'select' && element.multiple) {
        for (const option of Array.from(element.selectedOptions)) {
          pairs.push([element.name, option.value]);
        }
        continue;
      }
      pairs.push([element.name, element.value || '']);
    }

    return {
      action: form.getAttribute('action') || window.location.href,
      pairs,
    };
  });
}

async function postFormByAction(page, pagePath, action, overrides = {}, options = {}) {
  await gotoReady(page, pagePath);
  const details = await formDetails(page, action, options.nth || 0);
  const params = applyOverrides(details.pairs, overrides);
  const target = new URL(details.action, baseURL).toString();
  const response = await page.request.post(target, {
    data: params.toString(),
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      ...(options.headers || {}),
    },
    maxRedirects: options.maxRedirects ?? 0,
  });
  expect(response.status(), `${action} returned ${response.status()}`).toBeLessThan(400);

  return response;
}

async function runProgressiveFormByAction(page, pagePath, action, overrides = {}, options = {}) {
  await gotoReady(page, pagePath);
  const details = await formDetails(page, action, options.nth || 0);
  const params = applyOverrides(details.pairs, {
    ...overrides,
    shieldx_ajax_progress: '1',
  });
  const target = new URL(details.action, baseURL).toString();
  const headers = {
    'Content-Type': 'application/x-www-form-urlencoded',
    Accept: 'application/json',
    'X-ShieldX-Progress': '1',
  };
  let response = await page.request.post(target, {
    data: params.toString(),
    headers,
    maxRedirects: 0,
  });
  let payload = await response.json();
  const seen = [];

  for (let i = 0; i < (options.maxSteps || 80); i++) {
    seen.push(payload);
    if (payload.status === 'completed' || payload.status === 'failed') {
      return { payload, seen };
    }
    if (!payload.next_url) {
      return { payload, seen };
    }

    response = await page.request.get(new URL(payload.next_url, baseURL).toString(), {
      headers: {
        Accept: 'application/json',
        'X-ShieldX-Progress': '1',
      },
      maxRedirects: 0,
    });
    payload = await response.json();
  }

  throw new Error(`${action} did not complete within the progressive step budget.`);
}

async function adminPost(page, values, options = {}) {
  const params = applyOverrides([], values);
  const response = await page.request.post(new URL('/wp-admin/admin-post.php', baseURL).toString(), {
    data: params.toString(),
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      ...(options.headers || {}),
    },
    maxRedirects: options.maxRedirects ?? 0,
  });
  expect(response.status(), `${values.action} returned ${response.status()}`).toBeLessThan(500);

  return response;
}

function mailRows() {
  const output = wpPhp(`
global $wpdb;
$messages = [];
$mailpit = @file_get_contents('http://mailpit:8025/api/v1/messages?limit=500');
if (is_string($mailpit) && $mailpit !== '') {
    $payload = json_decode($mailpit, true);
    if (is_array($payload) && isset($payload['messages']) && is_array($payload['messages'])) {
        foreach ($payload['messages'] as $message) {
            if (!is_array($message)) {
                continue;
            }
            $to = '';
            if (isset($message['To']) && is_array($message['To']) && isset($message['To'][0]) && is_array($message['To'][0])) {
                $to = (string) ($message['To'][0]['Address'] ?? '');
            }
            $messages[] = [
                'id' => (string) ($message['ID'] ?? ''),
                'to_email' => $to,
                'subject' => (string) ($message['Subject'] ?? ''),
                'captured_gmt' => (string) ($message['Created'] ?? ''),
            ];
        }
    }
}
if (!empty($messages)) {
    echo wp_json_encode($messages, JSON_UNESCAPED_SLASHES);
    return;
}
$table = $wpdb->prefix . 'wml_entries';
$tableExists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) === $table;
if (!$tableExists) {
    echo '[]';
    return;
}
$rows = $wpdb->get_results("SELECT id, to_email, subject, captured_gmt FROM " . $table . " ORDER BY id ASC", ARRAY_A);
echo wp_json_encode(is_array($rows) ? $rows : [], JSON_UNESCAPED_SLASHES);
`);

  return JSON.parse(output || '[]');
}

function sentEventKeys() {
  const found = new Set();
  for (const row of mailRows()) {
    const match = String(row.subject || '').match(/\(([a-z0-9_.-]+)\)$/);
    if (match) {
      found.add(match[1]);
    }
  }

  return found;
}

async function waitForMailEvent(eventKey, timeoutMs = 25000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (sentEventKeys().has(eventKey)) {
      return;
    }
    await new Promise(resolve => setTimeout(resolve, 750));
  }

  throw new Error(`Missing email notification for ${eventKey}. Sent keys: ${Array.from(sentEventKeys()).sort().join(', ')}`);
}

function triggerAuditEvent(event, severity = 'warning', context = {}) {
  wpPhp(`
$context = ${JSON.stringify(JSON.stringify(context))};
do_action('shieldx_audit_event', ${JSON.stringify(severity)}, ${JSON.stringify(event)}, json_decode($context, true), ['time' => gmdate('c')]);
`);
}

function bootstrapWordPressState() {
  wpPhp(`
$licenseKey = ${JSON.stringify(e2eLicenseKey)};
if (!function_exists('activate_plugin')) {
    require_once ABSPATH . 'wp-admin/includes/plugin.php';
}
if (function_exists('is_plugin_active') && !is_plugin_active('wp-mail-log/wp-mail-log.php') && file_exists(WP_PLUGIN_DIR . '/wp-mail-log/wp-mail-log.php')) {
    activate_plugin('wp-mail-log/wp-mail-log.php');
}

$mainPlugin = 'xerotact-shield-x-security/shield-x.php';
$extensionsPlugin = 'xerotact-shield-x-extensions/xerotact-shield-x-extensions.php';
$activePlugins = get_option('active_plugins', []);
if (is_array($activePlugins)) {
    $activePlugins = array_values(array_filter($activePlugins, static function ($plugin) use ($mainPlugin, $extensionsPlugin): bool {
        return $plugin !== $mainPlugin && $plugin !== $extensionsPlugin;
    }));
    array_unshift($activePlugins, $extensionsPlugin);
    array_unshift($activePlugins, $mainPlugin);
    update_option('active_plugins', $activePlugins, false);
}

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

\\ShieldX\\Core\\NotificationSettings::save([
    'profile' => \\ShieldX\\Core\\NotificationSettings::PROFILE_PANIC,
    'enabled_events' => array_keys(\\ShieldX\\Core\\NotificationSettings::eventCatalog()),
    'recipients' => [${JSON.stringify(mailRecipient)}],
    'delivery_mode' => \\ShieldX\\Core\\NotificationSettings::DELIVERY_CRITICAL_ONLY,
    'last_saved_at' => gmdate('c'),
    'last_saved_by' => 1,
]);

$table = $wpdb->prefix . 'wml_entries';
if ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) === $table) {
    $wpdb->query('TRUNCATE TABLE ' . esc_sql($table));
}
@file_get_contents('http://mailpit:8025/api/v1/messages', false, stream_context_create([
    'http' => [
        'method' => 'DELETE',
        'ignore_errors' => true,
    ],
]));
$wpdb->query("DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_shieldx_notify_%' OR option_name LIKE '_transient_timeout_shieldx_notify_%'");

\\ShieldX\\Security\\WafSettings::fromWordPress()->save([], [], [
    'mode' => 'log_only',
    'rule_actions' => [],
    'plugin_whitelist' => [],
    'ip_allowlist' => [],
    'ip_blocklist' => [],
    'country_blocklist' => [],
    'user_agent_blocklist' => [],
    'referrer_blocklist' => [],
    'hostname_blocklist' => [],
    'reputation_enabled' => false,
    'reputation_user_agent_blocklist' => [],
]);

\\ShieldX\\Security\\RateLimitSettings::fromWordPress()->save([
    'request_rate_enabled' => false,
    'request_rate_mode' => 'log_only',
    'request_limit' => 5000,
    'request_window_seconds' => 60,
    'burst_limit' => 1000,
    'burst_window_seconds' => 10,
    'login_protection_enabled' => true,
    'login_failure_limit' => 2,
    'login_window_seconds' => 60,
    'login_lockout_seconds' => 60,
]);

$challengeSettings = \\ShieldX\\Security\\HumanChallengeSettings::fromWordPress();
try {
    $challengeSettings->saveGeneratedStandaloneDefaults();
} catch (\\Throwable $error) {
}
\\ShieldX\\Security\\HumanChallengeSettings::fromWordPress()->save([
    'login_enabled' => false,
    'login_fullscreen_enabled' => false,
    'waf_enabled' => true,
]);

delete_option('shieldx_recent_login_failures');
delete_option('shieldx_login_lockouts');
delete_option('shieldx_pulse_settings');

$rateStorage = \\ShieldX\\Storage\\FileStorage::fromWordPress();
$rateStorage->ensure();
$rateStateDir = $rateStorage->baseDir() . '/cache/rate-limit-state';
if (is_dir($rateStateDir)) {
    foreach ((array) glob($rateStateDir . '/*.json') as $rateStateFile) {
        if (is_file($rateStateFile)) {
            unlink($rateStateFile);
        }
    }
}

$upload = wp_upload_dir();
if (!empty($upload['basedir'])) {
    wp_mkdir_p($upload['basedir']);
    file_put_contents(trailingslashit($upload['basedir']) . 'shieldx-e2e-webshell.php', '<?php system($_GET["cmd"] ?? "id"); // wso shell');
}
file_put_contents(WP_CONTENT_DIR . '/themes/shieldx-e2e-medium.php', "<?php\n/*\nPlugin Name: SHIELD-X E2E Medium Probe\n*/\n");
file_put_contents(ABSPATH . 'shieldx-e2e-pulse.html', '<html><head><title>ShieldX E2E</title></head><body><h1>Pulse baseline</h1><p>clean</p></body></html>');
file_put_contents(ABSPATH . 'shieldx-e2e-pulse-recovery.html', '<html><head><title>Recovery</title></head><body><h1>Recovery OK</h1></body></html>');
update_option('insert_shieldx_e2e_payload', '<script>eval(atob("YQ=="))</script>', false);

$storage = \\ShieldX\\Storage\\FileStorage::fromWordPress();
$storage->ensure();
$cacheDir = $storage->baseDir() . '/cache';
wp_mkdir_p($cacheDir);
$advisory = [
    'format' => 'shieldx-advisory-cache-v1',
    'source' => 'e2e-local-cache',
    'updated_at' => gmdate('c'),
    'records_total' => 1,
    'core' => [],
    'plugins' => [],
    'themes' => [],
    'software' => [
        'php' => [[
            'id' => 'SX-E2E-PHP-ADVISORY',
            'title' => 'E2E PHP advisory',
            'severity' => 'high',
            'score' => 8.8,
            'affected_versions' => ['*'],
            'fixed_in' => ['999.0.0'],
            'patched' => true,
            'source' => 'E2E',
        ]],
    ],
];
file_put_contents($cacheDir . '/vulnerability-advisories.json', wp_json_encode($advisory, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
\\ShieldX\\Scanner\\VulnerabilityScanner::saveSettings(['feed_source' => 'local_cache', 'custom_feed_url' => '']);

if (class_exists('\\ShieldXPulse\\PulseRepository')) {
    $pulseRepository = \\ShieldXPulse\\PulseRepository::fromWordPress();
    $pulseRepository->remove();
    $pulseRepository->ensure();
}
if (class_exists('\\ShieldXRecovery\\RecoveryRepository')) {
    \\ShieldXRecovery\\RecoveryRepository::fromWordPress()->ensure();
    \\ShieldXRecovery\\RecoveryRepository::fromWordPress()->ensureConfirmationToken();
}
`);
}

function cleanupWordPressState() {
  wpPhp(`
$upload = wp_upload_dir();
if (!empty($upload['basedir'])) {
    @unlink(trailingslashit($upload['basedir']) . 'shieldx-e2e-webshell.php');
}
@unlink(WP_CONTENT_DIR . '/themes/shieldx-e2e-medium.php');
@unlink(ABSPATH . 'shieldx-e2e-pulse.html');
@unlink(ABSPATH . 'shieldx-e2e-pulse-recovery.html');
delete_option('insert_shieldx_e2e_payload');
delete_option('shieldx_pulse_settings');
if (class_exists('\\\\ShieldXPulse\\\\PulseRepository')) {
    \\ShieldXPulse\\PulseRepository::fromWordPress()->remove();
}
global $wpdb;
$wpdb->delete($wpdb->prefix . 'shieldx_threats', ['affected_path' => 'db:options:insert_shieldx_e2e_payload']);
\\ShieldX\\Security\\WafSettings::fromWordPress()->save([], [], ['mode' => 'log_only', 'rule_actions' => [], 'reputation_enabled' => false]);
`);
}

function resetWafToLogOnly() {
  wpPhp(`
\\ShieldX\\Security\\WafSettings::fromWordPress()->save([], [], [
    'mode' => 'log_only',
    'rule_actions' => [],
    'plugin_whitelist' => [],
    'ip_allowlist' => [],
    'ip_blocklist' => [],
    'country_blocklist' => [],
    'user_agent_blocklist' => [],
    'referrer_blocklist' => [],
    'hostname_blocklist' => [],
    'reputation_enabled' => false,
    'reputation_user_agent_blocklist' => [],
]);
`);
}

async function saveNotificationSettingsFromModal(page) {
  await gotoReady(page, '/wp-admin/admin.php?page=shield-x');
  await postFormByAction(page, '/wp-admin/admin.php?page=shield-x', 'shieldx_save_notification_settings', {
    notification_profile: 'panic',
    notification_recipients: mailRecipient,
    notification_delivery_mode: 'immediate',
    'notification_events[]': eventKeys,
    return_page: 'shield-x',
  });
}

async function configureWaf(page, mode, overrides = {}) {
  await postFormByAction(page, '/wp-admin/admin.php?page=shield-x-waf', 'shieldx_save_waf_settings', {
    waf_mode: mode,
    'rule_actions[SX-WAF-CRS-001]': overrides.crsAction || 'default',
    user_agent_blocklist: overrides.userAgentBlocklist || '',
    reputation_enabled: overrides.reputationEnabled ? '1' : null,
    reputation_user_agent_blocklist: overrides.reputationUserAgentBlocklist || '',
  });
}

async function wafProbe(page, path, headers = {}) {
  await page.request.get(new URL(path, baseURL).toString(), {
    headers: {
      'User-Agent': 'Mozilla/5.0 SHIELD-X-E2E-WAF',
      Accept: 'text/html',
      ...headers,
    },
    maxRedirects: 0,
    failOnStatusCode: false,
  });
}

function rawWafProbe(path, headers = {}) {
  rawHttpGet(path, {
    'User-Agent': 'Mozilla/5.0 SHIELD-X-E2E-WAF',
    Accept: 'text/html',
    ...headers,
  });
}

async function triggerWafEvents(page) {
  await configureWaf(page, 'log_only');
  clearNotificationThrottle();
  rawWafProbe(`/?__proto__=polluted&sx_e2e_low=${Date.now()}`);
  await waitForMailEvent('firewall.waf_match');

  clearNotificationThrottle();
  rawWafProbe(`/?id=1+UNION+SELECT+password+FROM+wp_users&sx_e2e_high=${Date.now()}`);
  await waitForMailEvent('firewall.waf_high_confidence_hit');

  await configureWaf(page, 'enforce', { crsAction: 'block' });
  rawWafProbe(`/?id=1+UNION+SELECT+password+FROM+wp_users&sx_e2e_block=${Date.now()}`);
  await waitForMailEvent('firewall.waf_block');

  await configureWaf(page, 'enforce', { crsAction: 'challenge' });
  rawWafProbe(`/?id=1+UNION+SELECT+password+FROM+wp_users&sx_e2e_challenge=${Date.now()}`);
  await waitForMailEvent('firewall.waf_challenge');

  const reputationUa = `ShieldX-Reputation-E2E-${Date.now()}`;
  await configureWaf(page, 'enforce', {
    reputationEnabled: true,
  });
  wpPhp(`
$settings = \\ShieldX\\Security\\WafSettings::fromWordPress()->all();
$settings['mode'] = 'enforce';
$settings['reputation_enabled'] = true;
$settings['reputation_user_agent_blocklist'] = [${JSON.stringify(reputationUa)}];
$settings['reputation_feed_url'] = 'https://example.com/shieldx-e2e-reputation.json';
\\ShieldX\\Security\\WafSettings::fromWordPress()->save(
    (array) ($settings['disabled_rules'] ?? []),
    (array) ($settings['plugin_whitelist'] ?? []),
    $settings
);
`);
  clearNotificationThrottle();
  rawWafProbe(`/?sx_e2e_reputation=${Date.now()}`, { 'User-Agent': reputationUa });
  await waitForMailEvent('firewall.reputation_match');

  await configureWaf(page, 'log_only');
  resetWafToLogOnly();
}

async function triggerLoginEvents(page) {
  for (let i = 0; i < 3; i++) {
    rawHttpPost('/wp-login.php', {
      log: adminUser,
      pwd: `bad-password-${i}`,
      'wp-submit': 'Log In',
      redirect_to: new URL('/wp-admin/', baseURL).toString(),
      testcookie: '1',
    }, {
      Accept: 'text/html',
      Cookie: 'wordpress_test_cookie=WP%20Cookie%20check',
      Referer: new URL('/wp-login.php', baseURL).toString(),
      'User-Agent': 'Mozilla/5.0 SHIELD-X-E2E-Login',
    });
  }
  await waitForMailEvent('login.failure_burst');
  await waitForMailEvent('login.lockout');
}

async function triggerScannerEvents(page) {
  await runProgressiveFormByAction(page, '/wp-admin/admin.php?page=shield-x-scan', 'shieldx_run_scan', {
    'scan_scopes[]': ['uploads'],
  }, { maxSteps: 100 });
  await waitForMailEvent('scanner.scan_completed');
  await waitForMailEvent('scanner.high_finding');

  await runProgressiveFormByAction(page, '/wp-admin/admin.php?page=shield-x-scan', 'shieldx_run_scan', {
    'scan_scopes[]': ['themes'],
  }, { maxSteps: 100 });
  await waitForMailEvent('scanner.medium_finding');

  await runProgressiveFormByAction(page, '/wp-admin/admin.php?page=shield-x-scan', 'shieldx_run_scan', {
    'scan_scopes[]': ['database'],
  }, { maxSteps: 60 });
  await waitForMailEvent('scanner.db_finding');

  await postFormByAction(page, '/wp-admin/admin.php?page=shield-x-scan#shieldx-vulnerability-scanner', 'shieldx_run_vulnerability_scan', {
    vulnerability_feed_source: 'local_cache',
    refresh_vulnerability_feed: null,
  }, { maxRedirects: 0 });
  await waitForMailEvent('scanner.vulnerability_finding');
}

async function triggerBackupEvents(page) {
  const restorePointRun = await runProgressiveFormByAction(page, '/wp-admin/admin.php?page=shield-x-backup#shieldx-restore-points', 'shieldx_create_restore_point', {
    restore_reason: 'notification_e2e',
  }, { maxSteps: 160 });
  expect(restorePointRun.payload.status).toBe('completed');
  await waitForMailEvent('backup.restore_point_created', 45000);

  const restoreDetailUrl = String(restorePointRun.payload.redirect_url || '');
  expect(restoreDetailUrl).not.toBe('');
  const restoreDetail = new URL(restoreDetailUrl, baseURL);
  const restoreDetailPath = `${restoreDetail.pathname}${restoreDetail.search}${restoreDetail.hash}`;
  await postFormByAction(page, restoreDetailPath, 'shieldx_restore_restore_point', {
    restore_id: 'restore-20990101-000000-deadbeef00',
    restore_selection_mode: 'selected',
    restore_scope: 'files',
    restore_source: 'local',
  });
  await waitForMailEvent('backup.restore_failed');

  const backupStart = await postFormByAction(page, '/wp-admin/admin.php?page=shield-x-backup', 'shieldx_create_database_backup', {
    shieldx_ajax_progress: '1',
  }, {
    headers: {
      Accept: 'application/json',
      'X-ShieldX-Progress': '1',
    },
    maxRedirects: 0,
  });
  const backupPayload = await backupStart.json();
  const backupId = String(backupPayload.scan_id || '');
  expect(backupId, 'database backup progress id').toMatch(/^db-/);
  wpPhp(`
$backupId = ${JSON.stringify(backupId)};
$manager = \\ShieldX\\Maintenance\\DatabaseBackupManager::fromWordPress();
$jobPath = $manager->backupDirectory() . '/jobs/' . basename($backupId) . '.json';
if (is_file($jobPath)) {
    unlink($jobPath);
}
(new \\ShieldX\\Storage\\DurableJobStore())->delete('database_backup', $backupId);
`);
  await page.request.get(new URL(String(backupPayload.next_url || ''), baseURL).toString(), {
    headers: {
      Accept: 'application/json',
      'X-ShieldX-Progress': '1',
    },
    maxRedirects: 0,
    failOnStatusCode: false,
  });
  await waitForMailEvent('backup.backup_failed');
}

async function triggerHardeningAndSystemForms(page) {
  const hidesSignature = wpPhp(`echo !empty(\\ShieldX\\Security\\HardeningSettings::fromWordPress()->all()['hide_wordpress_signature']) ? '1' : '0';`).trim() === '1';
  const hardeningResponse = await postFormByAction(page, '/wp-admin/admin.php?page=shield-x-hardening', 'shieldx_save_hardening_settings', {
    hide_wordpress_signature: hidesSignature ? null : '1',
    request_rate_enabled: null,
    login_protection_enabled: '1',
    login_failure_limit: '2',
  });
  expect(hardeningResponse.headers().location || '').not.toContain('shieldx_hardening_error');
  await waitForMailEvent('hardening.hardening_applied');

  const readOnly = wpPhp(`echo !empty(\\ShieldX\\Security\\LockdownSettings::fromWordPress()->policy()['read_only_enabled']) ? '1' : '0';`).trim() === '1';
  const policyResponse = await postFormByAction(page, '/wp-admin/admin.php?page=shield-x-lockdown', 'shieldx_save_lockdown_settings', {
    lockdown_submit: 'save',
    lockdown_read_only_enabled: readOnly ? null : '1',
  });
  expect(policyResponse.headers().location || '').not.toContain('shieldx_lockdown_error');
  await waitForMailEvent('hardening.lockdown_policy_changed');

  await postFormByAction(page, '/wp-admin/admin.php?page=shield-x-lockdown', 'shieldx_save_lockdown_settings', {
    lockdown_submit: 'enable',
    lockdown_confirm: null,
  });
  await waitForMailEvent('hardening.lockdown_failure');

  wpPhp(`
$settings = \\ShieldX\\Maintenance\\RestorePointSettings::fromWordPress();
$values = $settings->all();
$values['enabled'] = true;
$values['include_database'] = true;
$settings->save($values);
$job = \\ShieldX\\Core\\SetupModeJob::fromWordPress()->status();
if (in_array((string) ($job['status'] ?? ''), ['queued', 'initializing', 'running', 'paused', 'applying', 'uncertain'], true)) {
    throw new \\RuntimeException('Cannot run the notification smoke while another setup job needs attention.');
}
`);
  const setupResponse = await postFormByAction(page, '/wp-admin/admin.php?page=shield-x-setup', 'shieldx_apply_setup_mode', {
    setup_mode: 'normal',
  });
  const setupLocation = setupResponse.headers().location;
  expect(setupLocation, 'Setup did not redirect to its progress page').toBeTruthy();
  await page.goto(new URL(setupLocation, baseURL).toString(), { waitUntil: 'domcontentloaded' });
  // The POST helper leaves the browser on this page, so following a same-page
  // fragment alone would not perform the reload of a real form submission.
  await page.reload({ waitUntil: 'domcontentloaded' });
  await expect(page.locator('[data-shieldx-setup-job]')).toHaveAttribute('data-status', 'completed', { timeout: 180000 });
  const setupState = JSON.parse(wpPhp(`
$job = \\ShieldX\\Core\\SetupModeJob::fromWordPress()->status();
$restoreId = (string) ($job['restore_id'] ?? '');
$manifest = \\ShieldX\\Maintenance\\RestorePointManager::fromWordPress()->completedSetupManifest($restoreId);
echo wp_json_encode([
    'mode' => $job['mode'] ?? '',
    'restore_id' => $restoreId,
    'scope' => $manifest['setup_mode'] ?? '',
    'has_database' => !empty($manifest['include_database']) || !empty($manifest['database_backup']),
]);
`));
  expect(setupState.mode).toBe('normal');
  expect(setupState.restore_id).not.toBe('');
  expect(setupState.scope).toBe('setup_profile');
  expect(setupState.has_database).toBe(false);
  await waitForMailEvent('system.setup_mode_applied');

  await postFormByAction(page, '/wp-admin/admin.php?page=shield-x-system#shieldx-human-challenge', 'shieldx_save_human_challenge_settings', {
    cap_provider: 'none',
  });
  await waitForMailEvent('system.human_challenge_changed');

  const logRotationRun = await runProgressiveFormByAction(page, '/wp-admin/admin.php?page=shield-x-log-rotation', 'shieldx_save_log_rotation', {
    log_rotation_enabled: '1',
    log_retention_days: '90',
    log_max_files: '90',
    rotate_now: '1',
  });
  expect(logRotationRun.payload.status).toBe('completed');
  await waitForMailEvent('system.log_rotation');
}

async function savePulseSettings(page, monitoredUrls) {
  await postFormByAction(page, '/wp-admin/admin.php?page=shield-x-pulse', 'shieldx_pulse_save', {
    enabled: '1',
    website_enabled: '1',
    traffic_enabled: '1',
    mail_enabled: '1',
    cron_enabled: '1',
    external_runner_enabled: '1',
    recurrence: 'hourly',
    monitored_urls: monitoredUrls,
    slow_min_ms: '300',
    content_change_percent: '5',
    traffic_spike_multiplier: '1.5',
    traffic_sample_rate: '1',
    mail_failure_rate_percent: '25',
    mail_surge_multiplier: '1.5',
    mail_surge_min_attempts: '5',
  });
}

async function runPulseNow(page) {
  void page;
  wpPhp(`
add_filter('home_url', static function ($url, $path = '', $origScheme = null, $blogId = null) {
    unset($url, $origScheme, $blogId);
    $path = is_string($path) ? $path : '';
    return 'http://127.0.0.1' . ($path !== '' ? '/' . ltrim($path, '/') : '');
}, 10, 4);
$plugin = \\ShieldXPulse\\PulsePlugin::instance();
$method = new ReflectionMethod($plugin, 'runPulse');
$method->setAccessible(true);
$result = $method->invoke($plugin, \\ShieldXPulse\\PulseSettings::fromWordPress(), null, microtime(true) + 45);
echo wp_json_encode($result, JSON_UNESCAPED_SLASHES);
`);
}

function pulseWebsiteAnomaly(path, type = 'website_down') {
  const output = wpPhp(`
$repository = \\ShieldXPulse\\PulseRepository::fromWordPress();
$urlKey = strtolower(preg_replace('/[^a-z0-9]+/', '-', trim(${JSON.stringify(path)}, '/')) ?: 'home');
$urlKey = trim($urlKey, '-') !== '' ? trim($urlKey, '-') : 'home';
$key = 'website:' . $urlKey . ':' . ${JSON.stringify(type)};
$state = $repository->readState();
$anomaly = isset($state['anomalies'][$key]) && is_array($state['anomalies'][$key]) ? $state['anomalies'][$key] : [];
echo wp_json_encode($anomaly, JSON_UNESCAPED_SLASHES);
`);

  return JSON.parse(output || '{}');
}

function seedPulseWebsiteAnomaly(path, type = 'website_down') {
  wpPhp(`
$repository = \\ShieldXPulse\\PulseRepository::fromWordPress();
$urlKey = strtolower(preg_replace('/[^a-z0-9]+/', '-', trim(${JSON.stringify(path)}, '/')) ?: 'home');
$urlKey = trim($urlKey, '-') !== '' ? trim($urlKey, '-') : 'home';
$key = 'website:' . $urlKey . ':' . ${JSON.stringify(type)};
$state = $repository->readState();
$state['anomalies'][$key] = [
    'status' => 'open',
    'type' => ${JSON.stringify(type)},
    'source' => 'website',
    'path' => ${JSON.stringify(path)},
    'label' => 'Missing E2E',
    'severity' => 'critical',
    'message' => 'Availability check failed',
    'opened_at' => gmdate('c', time() - 60),
    'updated_at' => gmdate('c', time() - 60),
];
$repository->saveState($state);
`);
}

function seedPulseAvailabilityConfirmation(path) {
  wpPhp(`
$repository = \\ShieldXPulse\\PulseRepository::fromWordPress();
$urlKey = strtolower(preg_replace('/[^a-z0-9]+/', '-', trim(${JSON.stringify(path)}, '/')) ?: 'home');
$urlKey = trim($urlKey, '-') !== '' ? trim($urlKey, '-') : 'home';
$state = $repository->readState();
if (!isset($state['website']) || !is_array($state['website'])) {
    $state['website'] = [];
}
if (!isset($state['website']['urls']) || !is_array($state['website']['urls'])) {
    $state['website']['urls'] = [];
}
if (!isset($state['website']['urls'][$urlKey]) || !is_array($state['website']['urls'][$urlKey])) {
    $state['website']['urls'][$urlKey] = [];
}
$state['website']['urls'][$urlKey]['pending']['website_down'] = [
    'count' => 2,
    'first_attempt_at' => time() - 600,
    'last_attempt_at' => time() - 301,
    'updated_at' => gmdate('c', time() - 301),
];
$repository->saveState($state);
`);
}

async function triggerPulseEvents(page) {
  const recoveryPath = '/shieldx-e2e-pulse-recovery.html';
  await savePulseSettings(page, `${recoveryPath} | Recovery E2E | 404`);
  seedPulseAvailabilityConfirmation(recoveryPath);
  await runPulseNow(page);
  await waitForMailEvent('pulse.website_down');

  await savePulseSettings(page, `${recoveryPath} | Recovery E2E | 200`);
  seedPulseWebsiteAnomaly(recoveryPath);
  await runPulseNow(page);
  expect(pulseWebsiteAnomaly(recoveryPath)).toMatchObject({ status: 'recovered', type: 'website_down' });
  await waitForMailEvent('pulse.website_recovered');

  await savePulseSettings(page, '/shieldx-e2e-pulse.html | Pulse E2E | 200');
  await runPulseNow(page);
  wpPhp(`file_put_contents(ABSPATH . 'shieldx-e2e-pulse.html', '<html><head><title>Changed</title></head><body><h1>Changed</h1><p>casino eval(atob("YQ==")) major content drift major content drift major content drift</p></body></html>');`);
  await runPulseNow(page);
  await runPulseNow(page);
  await waitForMailEvent('pulse.website_anomaly');

  const contentAnomalyPath = '/shieldx-e2e-pulse.html';
  const contentAnomalyId = 'website:shieldx-e2e-pulse-html:content_changed';
  expect(pulseWebsiteAnomaly(contentAnomalyPath, 'content_changed')).toMatchObject({
    status: 'open',
    type: 'content_changed',
  });
  await gotoReady(page, '/wp-admin/admin.php?page=shield-x-pulse');
  const ignoreForm = page.locator('form').filter({
    has: page.locator('input[name="action"][value="shieldx_pulse_ignore_anomaly"]'),
  }).filter({ has: page.locator(`input[name="anomaly_id"][value="${contentAnomalyId}"]`) });
  await expect(ignoreForm).toBeVisible();
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'domcontentloaded' }),
    ignoreForm.getByRole('button', { name: 'Ignore', exact: true }).click(),
  ]);
  expect(pulseWebsiteAnomaly(contentAnomalyPath, 'content_changed')).toMatchObject({
    status: 'ignored',
    type: 'content_changed',
  });

  wpPhp(`
$repo = \\ShieldXPulse\\PulseRepository::fromWordPress();
$state = $repo->readState();
$current = gmdate('Y-m-d H:00', time() - 3600);
$state['traffic']['hours'] = [];
for ($i = 5; $i >= 1; $i--) {
    $hour = gmdate('Y-m-d H:00', strtotime($current . ' UTC') - ($i * 3600));
    $state['traffic']['hours'][$hour] = [
        'total' => 5,
        'login' => 0,
        'admin' => 0,
        'not_found' => 0,
        'waf_near_miss' => 0,
        'status' => ['200' => 5],
        'ua' => ['chrome' => 5],
        'referrer_hosts' => ['direct' => 5],
        'countries' => ['unknown' => 5],
    ];
}
$state['traffic']['hours'][$current] = [
    'total' => 60,
    'login' => 0,
    'admin' => 0,
    'not_found' => 0,
    'waf_near_miss' => 0,
    'status' => ['200' => 60],
    'ua' => ['curl' => 60],
    'referrer_hosts' => ['direct' => 60],
    'countries' => ['unknown' => 60],
];
$state['traffic']['pending']['traffic_spike'] = ['count' => 1, 'updated_at' => gmdate('c')];
$repo->saveState($state);
`);
  await runPulseNow(page);
  await waitForMailEvent('pulse.traffic_anomaly');

  wpPhp(`
$repo = \\ShieldXPulse\\PulseRepository::fromWordPress();
$state = $repo->readState();
$current = gmdate('Y-m-d H:00', time() - 3600);
$state['traffic']['hours'][$current]['total'] = 1;
$state['traffic']['hours'][$current]['ua'] = ['chrome' => 1];
$state['traffic']['hours'][$current]['status'] = ['200' => 1];
$repo->saveState($state);
`);
  await runPulseNow(page);
  await waitForMailEvent('pulse.traffic_recovered');

  wpPhp(`
$repo = \\ShieldXPulse\\PulseRepository::fromWordPress();
$state = $repo->readState();
$current = gmdate('Y-m-d H:00', time() - 3600);
$state['mail']['hours'] = [];
for ($i = 5; $i >= 1; $i--) {
    $hour = gmdate('Y-m-d H:00', strtotime($current . ' UTC') - ($i * 3600));
    $state['mail']['hours'][$hour] = [
        'attempted' => 2,
        'succeeded' => 2,
        'failed' => 0,
        'preempted' => 0,
        'errors' => [],
    ];
}
$state['mail']['hours'][$current] = [
    'attempted' => 6,
    'succeeded' => 0,
    'failed' => 6,
    'preempted' => 0,
    'errors' => ['e2e_mail_failure' => 6],
];
$repo->saveState($state);
`);
  await runPulseNow(page);
  await waitForMailEvent('pulse.mail_anomaly');

  wpPhp(`
$repo = \\ShieldXPulse\\PulseRepository::fromWordPress();
$state = $repo->readState();
$current = gmdate('Y-m-d H:00', time() - 3600);
$state['mail']['hours'][$current] = [
    'attempted' => 2,
    'succeeded' => 2,
    'failed' => 0,
    'preempted' => 0,
    'errors' => [],
];
$repo->saveState($state);
`);
  await runPulseNow(page);
  await waitForMailEvent('pulse.mail_recovered');

  clearNotificationThrottle();
  wpPhp(`
$repo = \\ShieldXPulse\\PulseRepository::fromWordPress();
$state = $repo->readState();
unset($state['anomalies']['cron:wp_cron_pending_visit']);
$state['cron']['monitor_started_at'] = gmdate('c', time() - 20000);
$state['cron']['last_heartbeat_at'] = '';
$repo->saveState($state);
`);
  await runPulseNow(page);
  await waitForMailEvent('pulse.cron_anomaly');

  wpPhp(`\\ShieldXPulse\\PulseRepository::fromWordPress()->recordCronHeartbeat(time());`);
  await runPulseNow(page);
  await waitForMailEvent('pulse.cron_recovered');
}

function triggerFallbackEvents() {
  const fallback = [
    ['login.2fa_disabled', 'critical', { user_id: 1, operation: 'e2e_2fa_disabled' }],
    ['login.2fa_reset', 'critical', { user_id: 1, operation: 'e2e_2fa_reset' }],
    ['login.recovery_used', 'critical', { user_id: 1, operation: 'e2e_owner_recovery_used' }],
    ['scan.scheduled_failed', 'warning', { scan_id: 'e2e-failed', scan_type: 'file', status: 'failed', error: 'e2e scheduled scan failure' }],
    ['restore_point.restore_completed', 'info', { restore_id: 'restore-e2e-hook', status: 'completed' }],
    ['shadow.changed', 'warning', { changed_files: 1, operation: 'e2e_shadow_scan' }],
    ['lockdown.applied', 'critical', { ok: true, operation: 'e2e_lockdown_applied' }],
    ['lockdown.reverted', 'critical', { ok: true, operation: 'e2e_lockdown_reverted' }],
    ['system.compatibility_warning', 'warning', { operation: 'e2e_compatibility_check', status: 'warning', missing: 0, warning: 1 }],
    ['update.pre_install', 'critical', { operation: 'e2e_update_coordination' }],
    ['recovery.candidate_prepared', 'critical', { candidate_id: 'rc-e2e', restore_id: 'restore-e2e-hook' }],
    ['recovery.restore_applied', 'critical', { candidate_id: 'rc-e2e', restore_id: 'restore-e2e-hook' }],
  ];

  for (const [event, severity, context] of fallback) {
    triggerAuditEvent(event, severity, context);
  }
}

test.describe('SHIELD-X notification add-on actions', () => {
  test.setTimeout(600000);

  test('triggers all notification emails through UI handlers, HTTP probes, and documented audit hooks', async ({ page }) => {
    removeStaleE2eLicenseTransportFixture();
    const shieldxState = captureShieldXOptionState();

    const coverage = {
      ui: [
        'system.settings_changed',
        'scanner.high_finding',
        'scanner.medium_finding',
        'scanner.db_finding',
        'scanner.vulnerability_finding',
        'scanner.scan_completed',
        'backup.restore_point_created',
        'backup.restore_failed',
        'backup.backup_failed',
        'hardening.lockdown_failure',
        'hardening.lockdown_policy_changed',
        'hardening.hardening_applied',
        'system.setup_mode_applied',
        'system.human_challenge_changed',
        'system.log_rotation',
        'pulse.website_down',
        'pulse.website_anomaly',
        'pulse.traffic_anomaly',
        'pulse.website_recovered',
        'pulse.traffic_recovered',
        'pulse.mail_anomaly',
        'pulse.mail_recovered',
        'pulse.cron_anomaly',
        'pulse.cron_recovered',
      ],
      http: [
        'firewall.waf_block',
        'firewall.waf_challenge',
        'firewall.waf_high_confidence_hit',
        'firewall.waf_match',
        'firewall.reputation_match',
        'login.lockout',
        'login.failure_burst',
      ],
      auditHookTradeoff: [
        'login.2fa_disabled',
        'login.2fa_reset',
        'login.recovery_used',
        'scanner.scan_failed',
        'backup.restore_restored',
        'backup.shadow_changes',
        'hardening.lockdown_applied',
        'hardening.lockdown_reverted',
        'system.compatibility_warning',
        'system.update_coordination',
        'recovery.candidate_prepared',
        'recovery.restore_applied',
      ],
    };

    try {
      installE2eLicenseTransportFixture();
      bootstrapWordPressState();
      await loginAsAdmin(page, adminPath, { waitForDeferred: false });

      await saveNotificationSettingsFromModal(page);
      await waitForMailEvent('system.settings_changed');

      await triggerWafEvents(page);
      await triggerLoginEvents(page);
      await triggerScannerEvents(page);
      await triggerBackupEvents(page);
      await triggerHardeningAndSystemForms(page);
      await triggerPulseEvents(page);
      triggerFallbackEvents();

      for (const key of coverage.auditHookTradeoff) {
        await waitForMailEvent(key);
      }

      const sent = sentEventKeys();
      const missing = eventKeys.filter(key => !sent.has(key));
      expect(missing, `Missing notification emails: ${missing.join(', ')}`).toEqual([]);

      await test.info().attach('shieldx-notification-coverage.json', {
        body: JSON.stringify({
          coverage,
          sent: Array.from(sent).sort(),
          mailRows: mailRows(),
        }, null, 2),
        contentType: 'application/json',
      });
    } finally {
      cleanupWordPressState();
      restoreShieldXOptionState(shieldxState);
    }
  });
});
