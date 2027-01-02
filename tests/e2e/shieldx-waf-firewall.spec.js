const { expect, test } = require('@playwright/test');
const { execFileSync } = require('child_process');
const net = require('net');

const adminUser = process.env.WORDPRESS_ADMIN_USER || 'admin';
const adminPassword = process.env.WORDPRESS_ADMIN_PASSWORD || 'password';
const baseURL = process.env.PLAYWRIGHT_BASE_URL
  || process.env.WORDPRESS_SITE_URL
  || 'http://localhost:8080';
const deferredPageTimeout = Number.parseInt(process.env.SHIELDX_E2E_DEFERRED_TIMEOUT_MS || '60000', 10);
let wordpressRuntimeUser = '';

test.setTimeout(180000);

const ruleProbes = [
  { id: 'SX-WAF-CRS-001', path: '/?sx_waf_rule=sql&id=1+UNION+SELECT+password+FROM+wp_users' },
  { id: 'SX-WAF-CRS-002', path: '/?sx_waf_rule=lfi&file=../../wp-config.php' },
  { id: 'SX-WAF-CRS-003', path: '/?sx_waf_rule=xss&q=javascript:alert(1)' },
  { id: 'SX-WAF-CRS-004', path: '/?sx_waf_rule=cmd&run=;cat+/etc/passwd' },
  { id: 'SX-WAF-CRS-005', path: '/?sx_waf_rule=ssrf&url=http://169.254.169.254/latest/meta-data' },
  {
    id: 'SX-WAF-CRS-006',
    path: '/?sx_waf_rule=header-injection',
    method: 'POST',
    body: '%0d%0aX-Injected:%20yes',
    headers: { 'Content-Type': 'text/plain' },
  },
  { id: 'SX-WAF-CRS-007', path: '/?sx_waf_rule=dangerous-method', method: 'DEBUG' },
  { id: 'SX-WAF-CRS-008', path: '/?sx_waf_rule=template&tpl={{7*7}}' },
  { id: 'SX-WAF-CRS-009', path: '/?sx_waf_rule=prototype&__proto__=polluted' },
  { id: 'SX-WAF-WP-001', path: '/?sx_waf_rule=scanner-ua', headers: { 'X-ShieldX-E2E-Scanner': 'wpscan' } },
  { id: 'SX-WAF-WP-002', path: '/?sx_waf_rule=sensitive-file&file=wp-config.php.bak' },
  { id: 'SX-WAF-WP-003', path: '/?sx_waf_rule=enumeration&probe=/wp-json/wp/v2/users' },
  { id: 'SX-WAF-CRS-010', path: '/?sx_waf_rule=rfi&include=php://filter/resource=index.php' },
  { id: 'SX-WAF-CRS-011', path: '/?sx_waf_rule=upload-evasion&filename=shell.php.jpg' },
  { id: 'SX-WAF-CRS-012', path: '/?sx_waf_rule=webshell&pass=whoami' },
  {
    id: 'SX-WAF-WP-004',
    path: '/xmlrpc.php?sx_waf_rule=xmlrpc',
    method: 'POST',
    body: '<methodCall><methodName>system.multicall</methodName></methodCall>',
    headers: { 'Content-Type': 'text/xml' },
  },
  { id: 'SX-WAF-WP-005', path: '/?sx_waf_rule=auth-abuse&log=admin&pwd=password' },
  { id: 'SX-WAF-WP-006', path: '/?sx_waf_rule=plugin-endpoint&action=revslider_show_image' },
  {
    id: 'SX-WAF-WP-CS-001',
    engineUri: '/wp-content/uploads/sx-e2e-shell.php',
  },
  { id: 'SX-WAF-WP-CS-002', path: '/?sx_waf_rule=uploads-listing&probe=/wp-content/uploads/?C=N;O=D' },
  { id: 'SX-WAF-WP-CS-003', path: '/?sx_waf_rule=virtual-patch&action=revslider_ajax_action' },
  { id: 'SX-WAF-WP-CS-004', path: '/?sx_waf_rule=missing-ua', omitUserAgent: true },
  { id: 'SX-WAF-CRS-013', path: '/?sx_waf_rule=open-redirect&redirect_to=https://evil.example/path' },
  {
    id: 'SX-WAF-CRS-014',
    path: '/?sx_waf_rule=object-injection',
    method: 'POST',
    body: 'O:8:"stdClass":0:{}',
    headers: { 'Content-Type': 'text/plain' },
  },
  { id: 'SX-WAF-CRS-015', path: '/?sx_waf_rule=nosql&filter[$ne]=admin' },
  { id: 'SX-WAF-CRS-016', path: '/?sx_waf_rule=smuggling', headers: { 'X-HTTP-Method-Override': 'TRACE' } },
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
  return dockerCompose(['exec', '-T', '--user', assignedWordPressRuntimeUser(), 'wordpress', 'php'], `<?php
chdir('/var/www/html');
require 'wp-load.php';
${code}
`);
}

function snapshotState() {
  return wpPhp(`
$keys = [
    \\ShieldX\\Security\\WafSettings::OPTION_NAME,
    \\ShieldX\\Security\\HumanChallengeSettings::OPTION_NAME,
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

function restoreState(snapshot) {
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
delete_transient('shieldx_waf_stats_summary_v4');
`);
}

function wafState() {
  return JSON.parse(wpPhp(`
$settings = \\ShieldX\\Security\\WafSettings::fromWordPress();
echo wp_json_encode([
    'mode' => $settings->mode(),
    'temporary_rule_block_minutes' => $settings->temporaryRuleBlockMinutes(),
    'rule_actions' => $settings->ruleActions(),
]);
`));
}

function savedWafSettings() {
  return JSON.parse(wpPhp(`
$settings = \\ShieldX\\Security\\WafSettings::fromWordPress()->all();
echo wp_json_encode([
    'mode' => $settings['mode'] ?? '',
    'temporary_rule_block_minutes' => $settings['temporary_rule_block_minutes'] ?? 0,
    'max_body_inspection_bytes' => $settings['max_body_inspection_bytes'] ?? 0,
    'anomaly_threshold_enabled' => !empty($settings['anomaly_threshold_enabled']),
    'anomaly_challenge_threshold' => $settings['anomaly_challenge_threshold'] ?? 0,
    'anomaly_block_threshold' => $settings['anomaly_block_threshold'] ?? 0,
    'disabled_rules' => $settings['disabled_rules'] ?? [],
    'rule_actions' => $settings['rule_actions'] ?? [],
    'trusted_proxy_header' => $settings['trusted_proxy_header'] ?? '',
    'trusted_proxy_cidrs' => $settings['trusted_proxy_cidrs'] ?? [],
    'ip_allowlist' => $settings['ip_allowlist'] ?? [],
    'ip_blocklist' => $settings['ip_blocklist'] ?? [],
    'user_agent_blocklist' => $settings['user_agent_blocklist'] ?? [],
    'hostname_resolution_enabled' => !empty($settings['hostname_resolution_enabled']),
    'temporary_blocks' => $settings['temporary_blocks'] ?? [],
    'reputation_enabled' => !empty($settings['reputation_enabled']),
    'plugin_whitelist' => $settings['plugin_whitelist'] ?? [],
]);
`));
}

function configureWaf({ mode = 'log_only', temporaryMinutes = 5, ruleActions = {}, disabledRules = [], extra = {} } = {}) {
  const encodedExtra = Buffer.from(JSON.stringify(extra)).toString('base64');
  const encodedRuleActions = Buffer.from(JSON.stringify(ruleActions)).toString('base64');
  const encodedDisabledRules = Buffer.from(JSON.stringify(disabledRules)).toString('base64');

  wpPhp(`
$settings = \\ShieldX\\Security\\WafSettings::fromWordPress()->all();
$extra = json_decode((string) base64_decode(${JSON.stringify(encodedExtra)}), true);
$ruleActions = json_decode((string) base64_decode(${JSON.stringify(encodedRuleActions)}), true);
$disabledRules = json_decode((string) base64_decode(${JSON.stringify(encodedDisabledRules)}), true);
$baseline = [
    'ip_allowlist' => [],
    'ip_blocklist' => [],
    'country_blocklist' => [],
    'user_agent_blocklist' => [],
    'referrer_blocklist' => [],
    'hostname_blocklist' => [],
    'hostname_resolution_enabled' => false,
    'reputation_enabled' => false,
    'reputation_feed_url' => '',
    'reputation_allowlist' => [],
    'reputation_ip_blocklist' => [],
    'reputation_hostname_blocklist' => [],
    'reputation_user_agent_blocklist' => [],
    'trusted_proxy_header' => '',
    'trusted_proxy_cidrs' => [],
    'temporary_blocks' => [],
];
$settings = array_merge($settings, $baseline, is_array($extra) ? $extra : []);
$settings['mode'] = ${JSON.stringify(mode)};
$settings['temporary_rule_block_minutes'] = ${JSON.stringify(temporaryMinutes)};
$settings['rule_actions'] = is_array($ruleActions) ? $ruleActions : [];
$settings['temporary_blocks'] = [];
\\ShieldX\\Security\\WafSettings::fromWordPress()->save(
    is_array($disabledRules) ? $disabledRules : [],
    [],
    $settings
);
delete_transient('shieldx_waf_stats_summary_v4');
`);
}

function configureChallengeForWaf() {
  wpPhp(`
$settings = \\ShieldX\\Security\\HumanChallengeSettings::fromWordPress();
$settings->saveGeneratedStandaloneDefaults();
$all = \\ShieldX\\Security\\HumanChallengeSettings::fromWordPress()->all();
$all['waf_enabled'] = true;
$all['fail_behavior'] = 'fail_closed';
\\ShieldX\\Security\\HumanChallengeSettings::fromWordPress()->save($all);
echo \\ShieldX\\Security\\HumanChallengeSettings::fromWordPress()->enabledForWaf() ? 'waf_challenge=yes' : 'waf_challenge=no';
`);
}

function clearWafLog() {
  wpPhp(`
$storage = \\ShieldX\\Storage\\FileStorage::fromWordPress();
$storage->ensure();
$file = $storage->logFile();
if (is_file($file)) {
    file_put_contents($file, '');
}
delete_transient('shieldx_waf_stats_summary_v4');
`);
}

function auditEventsForMarker(marker) {
  const encoded = wpPhp(`
$marker = ${JSON.stringify(marker)};
$storage = \\ShieldX\\Storage\\FileStorage::fromWordPress();
$file = $storage->logFile();
$events = [];
if (is_file($file)) {
    foreach (file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
        $record = json_decode((string) $line, true);
        if (!is_array($record)) {
            continue;
        }
        $context = isset($record['context']) && is_array($record['context']) ? $record['context'] : [];
        $uri = isset($context['uri']) && is_scalar($context['uri']) ? (string) $context['uri'] : '';
        $ua = isset($context['user_agent']) && is_scalar($context['user_agent']) ? (string) $context['user_agent'] : '';
        $rules = isset($context['rules']) && is_array($context['rules']) ? implode(',', array_map('strval', $context['rules'])) : '';
        if (strpos($uri, $marker) !== false || strpos($ua, $marker) !== false || strpos($rules, $marker) !== false) {
            $events[] = $record;
        }
    }
}
echo base64_encode((string) wp_json_encode($events));
`).trim();

  return JSON.parse(Buffer.from(encoded, 'base64').toString('utf8'));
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

async function loginAsAdmin(page, targetPath = '/wp-admin/admin.php?page=shield-x-waf', options = {}) {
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

async function submitWafMode(page, mode, minutes = 5) {
  await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-waf');
  const disclosure = page.locator('#shieldx-waf-mode details[data-shieldx-waf-mode-disclosure]');
  if ((await disclosure.getAttribute('open')) === null) {
    await disclosure.evaluate(node => {
      node.open = true;
    });
  }
  await page.locator(`input[name="waf_mode"][value="${mode}"]`).check({ force: true });
  await page.locator('input[name="temporary_rule_block_minutes"]').fill(String(minutes));
  const form = page.locator('form').filter({
    has: page.locator('input[name="action"][value="shieldx_save_waf_settings"]'),
  });
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'domcontentloaded' }),
    form.evaluate(node => node.requestSubmit()),
  ]);
}

async function addToken(page, label, value) {
  const input = page.getByRole('combobox', { name: label, exact: true });

  await input.fill(value);
  await input.press('Enter');
  await expect(input).toHaveValue('');
}

async function openSection(page, heading) {
  const section = page.getByRole('heading', { name: heading, exact: true })
    .locator('xpath=ancestor::section[contains(@class, "shieldx-js-accordion-panel")]');
  const toggle = section.locator('.shieldx-accordion-toggle');

  if (await toggle.getAttribute('aria-expanded') !== 'true') {
    await toggle.click();
  }

  await expect(section.locator('.shieldx-js-accordion-body')).toBeVisible();

  return section;
}

function curlProbe(path, { method = 'GET', headers = {}, body = '', omitUserAgent = false } = {}) {
  const url = new URL(path, baseURL).toString();
  const args = [
    '-sS',
    '--globoff',
    '--connect-timeout',
    '5',
    '--max-time',
    '20',
    '-o',
    process.platform === 'win32' ? 'NUL' : '/dev/null',
    '-w',
    '%{http_code}',
    '-X',
    method,
  ];

  if (omitUserAgent) {
    args.push('-H', 'User-Agent:');
  } else if (!Object.keys(headers).some(name => name.toLowerCase() === 'user-agent')) {
    args.push('-H', 'User-Agent: Mozilla/5.0 SHIELD-X-E2E-WAF');
  }

  args.push('-H', 'Accept: text/html');

  for (const [name, value] of Object.entries(headers)) {
    args.push('-H', `${name}: ${value}`);
  }

  if (body !== '') {
    args.push('--data-binary', body);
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
    throw new Error(`curl ${method} ${url} failed\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`);
  }
}

function rawHttpStatus(path, { method = 'GET', headers = {}, body = '' } = {}) {
  const target = new URL(baseURL);
  if (target.protocol !== 'http:') {
    throw new Error('The raw WAF probe currently requires an HTTP test target.');
  }

  return new Promise((resolve, reject) => {
    const socket = net.createConnection({
      host: target.hostname,
      port: Number(target.port || 80),
    });
    let response = '';

    socket.setTimeout(20000);
    socket.on('connect', () => {
      const requestHeaders = {
        Host: target.host,
        Connection: 'close',
        'User-Agent': 'Mozilla/5.0 SHIELD-X-E2E-WAF',
        Accept: 'text/html',
        ...headers,
      };
      if (body !== '' && !Object.keys(requestHeaders).some(name => name.toLowerCase() === 'content-length')) {
        requestHeaders['Content-Length'] = String(Buffer.byteLength(body));
      }

      const lines = [`${method} ${path} HTTP/1.1`];
      for (const [name, value] of Object.entries(requestHeaders)) {
        lines.push(`${name}: ${value}`);
      }
      socket.write(`${lines.join('\r\n')}\r\n\r\n${body}`);
    });
    socket.on('data', chunk => {
      response += chunk.toString('utf8');
    });
    socket.on('end', () => {
      const match = /^HTTP\/\d\.\d\s+(\d{3})\b/.exec(response);
      if (!match) {
        reject(new Error(`Raw HTTP probe returned an invalid response: ${response.slice(0, 256)}`));
        return;
      }

      resolve(match[1]);
    });
    socket.on('timeout', () => {
      socket.destroy();
      reject(new Error(`Raw HTTP probe timed out for ${path}`));
    });
    socket.on('error', reject);
  });
}

function probe(rule, marker) {
  const separator = rule.path.includes('?') ? '&' : '?';
  const path = `${rule.path}${separator}sx_waf_marker=${encodeURIComponent(marker)}`;

  return curlProbe(path, {
    method: rule.method || 'GET',
    headers: rule.headers || {},
    body: rule.body || '',
    omitUserAgent: rule.omitUserAgent || false,
  });
}

function assertEngineRuleMatches(rule, marker) {
  const separator = rule.engineUri.includes('?') ? '&' : '?';
  const uri = `${rule.engineUri}${separator}sx_waf_marker=${encodeURIComponent(marker)}`;
  const encodedRequest = Buffer.from(JSON.stringify({
    uri,
    query_string: uri.includes('?') ? uri.split('?').slice(1).join('?') : '',
    user_agent: 'Mozilla/5.0 SHIELD-X-E2E-WAF',
    browser: 'other',
    ip: '127.0.0.1',
    trusted_proxy: false,
    remote_host: '',
    method: 'GET',
    headers: [],
    body: '',
    body_truncated: false,
    body_sources: [],
    body_is_inspection_text: false,
    content_type: '',
  })).toString('base64');

  const output = wpPhp(`
$request = json_decode((string) base64_decode(${JSON.stringify(encodedRequest)}), true);
$request = is_array($request) ? $request : [];
$waf = new \\ShieldX\\Security\\MinimalWaf(
    \\ShieldX\\Security\\MinimalWaf::defaultRules(),
    \\ShieldX\\Security\\WafSettings::fromWordPress()
);
echo wp_json_encode($waf->evaluate($request));
`);
  const result = JSON.parse(output);

  expect(result.action, `${rule.id} should be log-only in engine evaluation`).toBe('log');
  expect(result.rules || [], `${rule.id} should match in engine evaluation`).toContain(rule.id);
}

function evaluateBudgetExhaustion() {
  const output = wpPhp(`
$waf = new \\ShieldX\\Security\\MinimalWaf([
    [
        'id' => 'SX-WAF-E2E-BUDGET',
        'name' => 'E2E budget probe',
        'category' => 'test',
        'severity' => 'low',
        'fields' => ['query_string'],
        'patterns' => array_fill(0, 513, '~\\Anever-match\\z~'),
        'score' => 0,
        'action' => 'log',
    ],
], new \\ShieldX\\Security\\WafSettings(['mode' => 'enforce']));
echo wp_json_encode($waf->evaluate([
    'uri' => '/',
    'query_string' => 'safe=value',
    'method' => 'GET',
]));
`);

  return JSON.parse(output);
}

function assertRuleLogged(ruleId, marker, expectedEvent = 'waf.match') {
  const events = auditEventsForMarker(marker);
  const wafEvents = events.filter(event => event.event === expectedEvent || event.event === 'waf.match' || event.event === 'waf.block');
  const matched = wafEvents.some(event => {
    const rules = event.context && Array.isArray(event.context.rules) ? event.context.rules : [];

    return rules.includes(ruleId);
  });

  expect(matched, `${ruleId} should appear in audit events for marker ${marker}; saw ${JSON.stringify(wafEvents)}`).toBe(true);
}

function uploadsPhpIsBlockedBeforeWordPress(marker) {
  const directMarker = `${marker}-direct-control`;
  const status = curlProbe(`/wp-content/uploads/${directMarker}.php?sx_waf_marker=${directMarker}`);

  return status === '403' && auditEventsForMarker(directMarker).length === 0;
}

test.describe('SHIELD-X firewall WAF', () => {
  let state;

  test.beforeEach(() => {
    state = snapshotState();
    clearWafLog();
  });

  test.afterEach(() => {
    restoreState(state);
  });

  test('Firewall Mode UI saves log only, temporary block minutes, and enforce blocking', async ({ page }) => {
    await submitWafMode(page, 'log_only', 5);
    expect(wafState()).toMatchObject({ mode: 'log_only', temporary_rule_block_minutes: 5 });

    await submitWafMode(page, 'temporary', 7);
    expect(wafState()).toMatchObject({ mode: 'temporary', temporary_rule_block_minutes: 7 });

    await submitWafMode(page, 'enforce', 9);
    expect(wafState()).toMatchObject({ mode: 'enforce', temporary_rule_block_minutes: 9 });
  });

  test('Firewall Mode reveals the mode cards on demand and previews the selected mode color', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-waf');

    const band = page.locator('#shieldx-waf-mode');
    const disclosure = band.locator('details[data-shieldx-waf-mode-disclosure]');
    const summary = disclosure.locator('summary');

    await expect(disclosure).not.toHaveAttribute('open', '');
    await expect.poll(() => summary.evaluate(node => window.getComputedStyle(node).alignItems)).toBe('center');
    await summary.click();
    await expect(disclosure).toHaveAttribute('open', '');

    await band.locator('input[name="waf_mode"][value="temporary"]').check();
    await expect(band).toHaveAttribute('data-shieldx-waf-mode', 'temporary');
    await expect.poll(() => band.evaluate(node => window.getComputedStyle(node).backgroundColor)).toBe('rgb(255, 255, 255)');
    await expect.poll(() => band.locator('.shieldx-waf-mode-band-state').evaluate(node => window.getComputedStyle(node).backgroundColor)).toBe('rgb(138, 75, 0)');

    await band.locator('input[name="waf_mode"][value="enforce"]').check();
    await expect(band).toHaveAttribute('data-shieldx-waf-mode', 'enforce');
    await expect.poll(() => band.evaluate(node => window.getComputedStyle(node).backgroundColor)).toBe('rgb(255, 255, 255)');
    await expect.poll(() => band.locator('.shieldx-waf-mode-band-state').evaluate(node => window.getComputedStyle(node).backgroundColor)).toBe('rgb(8, 116, 67)');
    await expect.poll(() => band.locator('[data-shieldx-waf-mode-label]').evaluate(node => window.getComputedStyle(node).color)).toBe('rgb(255, 255, 255)');
    await expect.poll(() => band.locator('.shieldx-waf-mode-band-caret').evaluate(node => window.getComputedStyle(node).color)).toBe('rgb(255, 255, 255)');
  });

  test('Firewall settings persist advanced inspection, rule, trust, blocking, and reputation controls', async ({ page }) => {
    await loginAsAdmin(page, '/wp-admin/admin.php?page=shield-x-waf');

    const form = page.locator('form').filter({
      has: page.locator('input[name="action"][value="shieldx_save_waf_settings"]'),
    });
    const ruleAction = form.locator('select[name="rule_actions[SX-WAF-CRS-001]"]');
    const disabledRule = form.locator('input[name="enabled_rules[]"][value="SX-WAF-CRS-002"]');
    const pluginWhitelist = form.locator('input[name="plugin_whitelist[]"]').first();

    await openSection(page, 'Advanced Inspection');
    await openSection(page, 'Managed Firewall Rules');
    await openSection(page, 'Trusted Proxy Headers');
    await openSection(page, 'Whitelist IP');
    await openSection(page, 'Advanced Blocking');
    await openSection(page, 'Reputation Feed');
    await openSection(page, 'Plugin Whitelist');

    // Server addresses require the same explicit allowlist as other clients.
    await expect(form.getByRole('combobox', { name: 'Whitelisted IPs / ranges', exact: true })).toBeVisible();
    await expect(form.locator('.shieldx-auto-server-ip-list')).toHaveCount(0);
    const originalAllowlist = savedWafSettings().ip_allowlist;

    const modeBand = page.locator('#shieldx-waf-mode');
    const modeDisclosure = modeBand.locator('details[data-shieldx-waf-mode-disclosure]');
    if (!(await modeDisclosure.getAttribute('open'))) {
      await modeDisclosure.locator('summary').click();
    }
    await modeBand.locator('input[name="waf_mode"][value="enforce"]').check({ force: true });
    await modeBand.locator('input[name="temporary_rule_block_minutes"]').fill('15');
    await form.locator('input[name="max_body_inspection_bytes"]').fill('8192');
    // Without force, Playwright waits until the page stands still after scrolling.
    await form.locator('input[name="anomaly_threshold_enabled"]').check();
    await form.locator('input[name="anomaly_challenge_threshold"]').fill('50');
    await form.locator('input[name="anomaly_block_threshold"]').fill('75');
    await ruleAction.selectOption('challenge');
    await disabledRule.uncheck({ force: true });
    await form.locator('select[name="trusted_proxy_header"]').selectOption('cf_connecting_ip');

    await addToken(page, 'Trusted proxy CIDRs', '203.0.113.0/24');
    await addToken(page, 'Whitelisted IPs / ranges', '198.51.100.0/24');
    await addToken(page, 'Blocked IPs / ranges', '203.0.113.44');
    await addToken(page, 'Blocked user agents', 'SHIELD-X-E2E-BLOCKED-UA');

    await form.locator('input[name="hostname_resolution_enabled"]').check({ force: true });
    await form.locator('select[name="temporary_block_type"]').selectOption('user_agent');
    await form.locator('input[name="temporary_block_value"]').fill('SHIELD-X-E2E-TEMPORARY-UA');
    await form.locator('input[name="temporary_block_minutes"]').fill('5');
    await form.locator('input[name="reputation_enabled"]').check({ force: true });
    await pluginWhitelist.check({ force: true });

    await Promise.all([
      page.waitForNavigation({ waitUntil: 'domcontentloaded' }),
      form.evaluate(node => node.requestSubmit()),
    ]);

    const deferredContent = page.locator('[data-shieldx-admin-page-content]');
    if (await deferredContent.count()) {
      await expect(deferredContent).toHaveAttribute('data-shieldx-admin-page-loaded', '1', { timeout: deferredPageTimeout });
    }

    const settings = savedWafSettings();

    expect(settings).toMatchObject({
      mode: 'enforce',
      temporary_rule_block_minutes: 15,
      max_body_inspection_bytes: 8192,
      anomaly_threshold_enabled: true,
      anomaly_challenge_threshold: 50,
      anomaly_block_threshold: 75,
      trusted_proxy_header: 'cf_connecting_ip',
      hostname_resolution_enabled: true,
      reputation_enabled: true,
    });
    expect(settings.disabled_rules).toContain('SX-WAF-CRS-002');
    expect(settings.rule_actions).toMatchObject({ 'SX-WAF-CRS-001': 'challenge' });
    expect(settings.trusted_proxy_cidrs).toContain('203.0.113.0/24');
    expect(settings.ip_allowlist).toEqual([...new Set([...originalAllowlist, '198.51.100.0/24'])]);
    expect(settings.ip_blocklist).toContain('203.0.113.44');
    expect(settings.user_agent_blocklist).toContain('SHIELD-X-E2E-BLOCKED-UA');
    expect(settings.temporary_blocks.some(block => block.value === 'SHIELD-X-E2E-TEMPORARY-UA')).toBe(true);
    expect(settings.plugin_whitelist.length).toBeGreaterThan(0);
  });

  test('log-only mode records every HTTP-safe managed firewall rule hit without blocking requests', async () => {
    configureWaf({ mode: 'log_only' });

    for (const rule of ruleProbes) {
      const marker = `sx-e2e-${rule.id.toLowerCase()}-${Date.now()}-${Math.random().toString(16).slice(2)}`;

      if (rule.engineUri) {
        assertEngineRuleMatches(rule, marker);
        continue;
      }

      const status = probe(rule, marker);

      expect(rule.allowedStatuses || ['200'], `${rule.id} should not be blocked in log-only mode`).toContain(status);
      assertRuleLogged(rule.id, marker);
    }
  });

  test('default, explicit log, permanent block, challenge, and temporary block actions affect real requests', async () => {
    const sqlRule = ruleProbes.find(rule => rule.id === 'SX-WAF-CRS-001');
    expect(sqlRule).toBeTruthy();

    configureWaf({ mode: 'log_only' });
    let marker = `sx-e2e-default-log-${Date.now()}`;
    expect(probe(sqlRule, marker)).toBe('200');
    assertRuleLogged(sqlRule.id, marker);

    configureWaf({ mode: 'enforce', ruleActions: { [sqlRule.id]: 'log' } });
    marker = `sx-e2e-explicit-log-${Date.now()}`;
    expect(probe(sqlRule, marker)).toBe('200');
    assertRuleLogged(sqlRule.id, marker);

    configureWaf({ mode: 'enforce', ruleActions: { [sqlRule.id]: 'block' } });
    marker = `sx-e2e-permanent-block-${Date.now()}`;
    expect(probe(sqlRule, marker)).toBe('403');
    assertRuleLogged(sqlRule.id, marker, 'waf.block');

    configureChallengeForWaf();
    configureWaf({ mode: 'enforce', ruleActions: { [sqlRule.id]: 'challenge' } });
    marker = `sx-e2e-challenge-${Date.now()}`;
    const challengeStatus = probe(sqlRule, marker);
    expect(['200', '403']).toContain(challengeStatus);
    assertRuleLogged(sqlRule.id, marker);

    configureWaf({ mode: 'temporary', temporaryMinutes: 1, ruleActions: { [sqlRule.id]: 'block' } });
    marker = `sx-e2e-temporary-first-${Date.now()}`;
    expect(probe(sqlRule, marker)).toBe('403');
    assertRuleLogged(sqlRule.id, marker, 'waf.block');

    // Docker sends these probes from a private address. Many visitors can share one, so only the attack itself is refused.
    const cleanPath = name => `/?sx_waf_marker=${encodeURIComponent(`sx-e2e-temporary-${name}-${Date.now()}`)}&sx_waf_clean=1`;
    expect(curlProbe(cleanPath('shared'))).toBe('200');

    // A visitor with a public address is blocked with every following request, and nobody else is.
    configureWaf({
      mode: 'temporary',
      temporaryMinutes: 1,
      ruleActions: { [sqlRule.id]: 'block' },
      extra: { trusted_proxy_header: 'cf_connecting_ip', trusted_proxy_cidrs: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'] },
    });
    const attacker = { headers: { 'CF-Connecting-IP': '203.0.113.77' } };
    const neighbour = { headers: { 'CF-Connecting-IP': '203.0.113.78' } };
    expect(curlProbe(cleanPath('before'), attacker)).toBe('200');
    marker = `sx-e2e-temporary-public-${Date.now()}`;
    expect(probe({ ...sqlRule, headers: { ...sqlRule.headers, ...attacker.headers } }, marker)).toBe('403');
    assertRuleLogged(sqlRule.id, marker, 'waf.block');
    expect(curlProbe(cleanPath('followup'), attacker)).toBe('403');
    expect(curlProbe(cleanPath('neighbour'), neighbour)).toBe('200');
  });

  test('security regression probes retain raw data, inspect PHP PATH_INFO, and report budget exhaustion', async () => {
    configureWaf({ mode: 'enforce' });

    const rawMarker = `sx-e2e-raw-xss-${Date.now()}`;
    const rawStatus = await rawHttpStatus(`/?q=<script>alert(1)</script>&sx_waf_marker=${rawMarker}`);
    expect(rawStatus).toBe('403');
    assertRuleLogged('SX-WAF-CRS-003', rawMarker, 'waf.block');

    const pathInfoMarker = `sx-e2e-path-info-${Date.now()}`;
    const pathInfoStatus = curlProbe(`/index.php/wp-content/uploads/${pathInfoMarker}.php/anything.css?sx_waf_marker=${pathInfoMarker}`);
    expect(pathInfoStatus).toBe('403');
    if (!uploadsPhpIsBlockedBeforeWordPress(pathInfoMarker)) {
      assertRuleLogged('SX-WAF-WP-CS-001', pathInfoMarker, 'waf.block');
    }

    const budget = evaluateBudgetExhaustion();
    expect(budget.budget_exhausted).toBe(true);
    expect(budget.budget_exhausted_reason).toBe('pattern_limit');
    expect(budget.action).toBe('block');
    expect(budget.would_block).toBe(true);
    expect(budget.rules || []).toContain('SHIELDX-WAF-EVALUATION-BUDGET');
    expect(budget.blocking_rules || []).toContain('SHIELDX-WAF-EVALUATION-BUDGET');
  });
});
