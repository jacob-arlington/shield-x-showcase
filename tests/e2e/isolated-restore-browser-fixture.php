<?php

declare(strict_types=1);

use ShieldXRecoveryRuntime\IsolatedRestoreEngine;

$repo = '/repo';
$work = '/work';
$mode = isset($argv[1]) ? trim((string) $argv[1]) : 'complete';

function shieldx_isolated_e2e_remove(string $path): void
{
    if (!file_exists($path) && !is_link($path)) {
        return;
    }
    if (is_file($path) || is_link($path)) {
        @unlink($path);
        return;
    }
    $items = scandir($path);
    foreach (is_array($items) ? $items : [] as $item) {
        if ($item !== '.' && $item !== '..') {
            shieldx_isolated_e2e_remove($path . '/' . $item);
        }
    }
    @rmdir($path);
}

foreach (['web', 'site', 'shieldx-recovery'] as $directory) {
    shieldx_isolated_e2e_remove($work . '/' . $directory);
}
@unlink($work . '/session.json');

if ($mode === 'cleanup') {
    exit(0);
}

$engineTemplate = $repo . '/src/plugin/addons/shieldx-recovery/templates/bin/isolated-restore-engine.php.tpl';
$runnerTemplate = $repo . '/src/plugin/addons/shieldx-recovery/templates/bin/recovery.php.tpl';
$gatewayTemplate = $repo . '/src/plugin/addons/shieldx-recovery/templates/web/recovery-gateway.php.tpl';
$vault = $work . '/shieldx-recovery';
$site = $work . '/site';
$web = $work . '/web';
$siteUrl = $mode === 'cli'
    ? 'http://host.docker.internal:8091/health.php'
    : 'http://127.0.0.1:8091/health.php';

foreach ([$vault . '/bin', $vault . '/snapshots', $site . '/wp-content/mu-plugins', $site . '/wp-content/e2e', $web] as $directory) {
    if (!is_dir($directory) && !mkdir($directory, 0777, true) && !is_dir($directory)) {
        throw new RuntimeException('Could not create isolated browser fixture directory.');
    }
}

if (!copy($engineTemplate, $vault . '/bin/isolated-restore-engine.php')) {
    throw new RuntimeException('Could not install the isolated restore engine fixture.');
}
if (!copy($runnerTemplate, $vault . '/bin/recovery.php')) {
    throw new RuntimeException('Could not install the isolated restore CLI fixture.');
}
$gateway = file_get_contents($gatewayTemplate);
if (!is_string($gateway)) {
    throw new RuntimeException('Could not read the isolated browser gateway template.');
}
$gateway = str_replace('__SHIELDX_RECOVERY_VAULT__', $vault, $gateway);
file_put_contents($web . '/recovery.php', $gateway);

$health = <<<'PHP'
<?php
define('ABSPATH', '/work/site/');
if (!function_exists('nocache_headers')) {
    function nocache_headers(): void
    {
        header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    }
}
$probe = '/work/site/wp-content/mu-plugins/shieldx-restore-health.php';
if (is_file($probe)) {
    require $probe;
}
http_response_code(503);
echo 'Restore health bridge unavailable.';
PHP;
file_put_contents($web . '/health.php', $health);

$secret = bin2hex(random_bytes(32));
$confirmToken = bin2hex(random_bytes(24));
file_put_contents($vault . '/secret.key', $secret);
file_put_contents($vault . '/state.json', json_encode([
    'confirm_token_hash' => hash_hmac('sha256', $confirmToken, $secret),
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
$config = [
    'format' => 'shieldx-recovery-config-v1',
    'updated_at' => gmdate('c'),
    'mode' => 'browser-e2e',
    'site_root' => $site,
    'site_url' => $siteUrl,
    'content_dir' => $site . '/wp-content',
    'vault_dir' => $vault,
    'state_file' => $vault . '/state.json',
    'restore_points_dir' => $vault . '/restore-points',
    'pulse_profile' => [],
];
$configJson = json_encode($config, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
file_put_contents($vault . '/config.json', json_encode([
    'payload' => $config,
    'signature' => hash_hmac('sha256', is_string($configJson) ? $configJson : '', $secret),
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));

require_once $vault . '/bin/isolated-restore-engine.php';

$primaryTarget = $site . '/wp-content/e2e/primary.txt';
$source = $vault . '/snapshots/replacement.txt';
file_put_contents($primaryTarget, 'original');
file_put_contents($source, 'replacement');
$files = [[
    'relative_path' => 'wp-content/e2e/primary.txt',
    'source_path' => $source,
    'existed' => true,
    'size' => (int) filesize($source),
    'hash' => (string) hash_file('sha256', $source),
    'mode' => 0644,
]];
for ($index = 0; $index < 150; $index++) {
    $files[] = [
        'relative_path' => sprintf('wp-content/e2e/generated-%03d.txt', $index),
        'source_path' => $source,
        'existed' => true,
        'size' => (int) filesize($source),
        'hash' => (string) hash_file('sha256', $source),
        'mode' => 0644,
    ];
}

$engine = new IsolatedRestoreEngine($vault, $secret, $config);
$start = $engine->start([
    'restore_id' => 'restore-20260724-000000-' . str_repeat('a', 32),
    'site_root' => $site,
    'site_url' => $siteUrl,
    'started_by' => 1,
    'files' => $files,
    'database' => ['included' => false],
    'manifest_chain' => [[
        'restore_id' => 'restore-browser-e2e',
        'snapshot_mode' => 'full',
        'base_restore_id' => '',
        'manifest_hmac' => str_repeat('b', 64),
    ]],
    'file_type_policy' => [
        'context' => 'backup',
        'selected' => ['txt'],
    ],
]);
if (empty($start['ok'])) {
    throw new RuntimeException((string) ($start['message'] ?? 'Could not start isolated browser fixture.'));
}

if ($mode === 'resume') {
    file_put_contents($source, 'corrupted-after-start');
} elseif ($mode === 'expired') {
    $jobPath = $vault . '/jobs/' . (string) $start['job_id'] . '/job.json';
    $job = json_decode((string) file_get_contents($jobPath), true);
    if (!is_array($job)) {
        throw new RuntimeException('Could not read isolated browser fixture job.');
    }
    $job['browser_token_expires_at'] = time() - 1;
    $writeJob = new ReflectionMethod(IsolatedRestoreEngine::class, 'writeJob');
    if (PHP_VERSION_ID < 80100) {
        $writeJob->setAccessible(true);
    }
    if (!$writeJob->invoke($engine, $job)) {
        throw new RuntimeException('Could not expire isolated browser fixture credential.');
    }
}

file_put_contents($work . '/session.json', json_encode([
    'mode' => $mode,
    'gateway_url' => 'http://127.0.0.1:8091/recovery.php',
    'job_id' => (string) $start['job_id'],
    'browser_token' => (string) $start['browser_token'],
    'confirm_token' => $confirmToken,
    'primary_path' => 'output/isolated-restore-browser/site/wp-content/e2e/primary.txt',
    'source_path' => 'output/isolated-restore-browser/shieldx-recovery/snapshots/replacement.txt',
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
