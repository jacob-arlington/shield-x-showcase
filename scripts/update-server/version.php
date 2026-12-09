<?php

declare(strict_types=1);

const SHIELDX_UPDATE_LICENSE_API = 'https://xerotact.com/index.php?wckm-api=validate_key';
const SHIELDX_UPDATE_LICENSE_ACTIVATION_API = 'https://xerotact.com/index.php?wckm-api=activate_key';
const SHIELDX_UPDATE_TOKEN_TTL = 900;
const SHIELDX_UPDATE_SERVER_BUILD = '20261209.1';

if (!function_exists('shieldx_update_handle')) {
    function shieldx_update_handle(): void
    {
        $dir = __DIR__;
        if (isset($_GET['download'])) {
            shieldx_update_download($dir);
            return;
        }

        shieldx_update_feed($dir);
    }
}

function shieldx_update_feed(string $dir): void
{
    $request = shieldx_update_feed_request();
    $key = $request['key'];
    $instance = $request['instance'];
    $licenseDecision = shieldx_update_license_decision($key, $instance);
    if (!$licenseDecision['valid']) {
        shieldx_update_json([
            'ok' => false,
            'message' => shieldx_update_license_error_message($licenseDecision['code'], $instance),
            'server_build' => SHIELDX_UPDATE_SERVER_BUILD,
            'validation_code' => $licenseDecision['code'],
            'products' => [],
        ], 403);
        return;
    }

    $secret = shieldx_update_secret($dir);
    $protected = shieldx_update_folder_protected($dir);
    $products = shieldx_update_scan_packages($dir);
    $mainPluginIcons = shieldx_update_main_plugin_icons($dir);
    if (isset($products['shield-x']) && $mainPluginIcons === []) {
        shieldx_update_json([
            'ok' => false,
            'message' => 'Private SHIELD-X update icon assets are missing or invalid.',
            'server_build' => SHIELDX_UPDATE_SERVER_BUILD,
            'products' => [],
        ], 503);
        return;
    }
    foreach ($products as $id => $product) {
        if ($protected && $secret !== '') {
            $products[$id]['download_url'] = shieldx_update_signed_url($product, $secret);
        } else {
            $products[$id]['download_url'] = '';
        }
        if ($id === 'shield-x') {
            $products[$id]['icons'] = $mainPluginIcons;
        }
        unset($products[$id]['file_path']);
    }

    shieldx_update_json([
        'ok' => true,
        'message' => $protected ? 'Private SHIELD-X update feed ready.' : 'Package folder protection is missing; package URLs are withheld.',
        'generated_at' => gmdate('c'),
        'protected' => $protected,
        'server_build' => SHIELDX_UPDATE_SERVER_BUILD,
        'validation_code' => $licenseDecision['code'],
        'products' => $products,
    ]);
}

/**
 * @return array{key:string,instance:string}
 */
function shieldx_update_feed_request(): array
{
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Public licensed update feed, authenticated by the submitted license key instead of a WordPress nonce.
    $key = isset($_POST['key']) && is_scalar($_POST['key']) ? shieldx_update_clean_text((string) $_POST['key'], 191) : '';
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Public licensed update feed, authenticated by the submitted site instance instead of a WordPress nonce.
    $instance = isset($_POST['instance']) && is_scalar($_POST['instance']) ? shieldx_update_clean_text((string) $_POST['instance'], 220) : '';

    return [
        'key' => $key,
        'instance' => $instance,
    ];
}

function shieldx_update_download(string $dir): void
{
    $secret = shieldx_update_secret($dir);
    $productId = isset($_GET['product']) && is_scalar($_GET['product']) ? shieldx_update_product_id((string) $_GET['product']) : '';
    $version = isset($_GET['version']) && is_scalar($_GET['version']) ? shieldx_update_version((string) $_GET['version']) : '';
    $hash = isset($_GET['hash']) && is_scalar($_GET['hash']) ? strtolower((string) $_GET['hash']) : '';
    $nonce = isset($_GET['nonce']) && is_scalar($_GET['nonce']) ? shieldx_update_clean_text((string) $_GET['nonce'], 80) : '';
    $expires = isset($_GET['expires']) ? (int) $_GET['expires'] : 0;
    $signature = isset($_GET['signature']) && is_scalar($_GET['signature']) ? strtolower((string) $_GET['signature']) : '';

    if ($secret === '' || $productId === '' || $version === '' || $nonce === '' || $expires < time() || !preg_match('/^[a-f0-9]{64}$/', $hash)) {
        shieldx_update_json(['ok' => false, 'message' => 'Download token is invalid or expired.'], 403);
        return;
    }

    $expected = shieldx_update_signature($productId, $version, $hash, $expires, $nonce, $secret);
    if (!hash_equals($expected, $signature)) {
        shieldx_update_json(['ok' => false, 'message' => 'Download token signature is invalid.'], 403);
        return;
    }

    $products = shieldx_update_scan_packages($dir);
    $product = $products[$productId] ?? [];
    $file = isset($product['file_path']) ? (string) $product['file_path'] : '';
    if (!is_file($file) || (string) ($product['version'] ?? '') !== $version || (string) ($product['sha256'] ?? '') !== $hash) {
        shieldx_update_json(['ok' => false, 'message' => 'Requested package is no longer available.'], 404);
        return;
    }

    while (ob_get_level() > 0) {
        ob_end_clean();
    }

    header('Content-Type: application/zip');
    header('Content-Disposition: attachment; filename="' . basename($file) . '"');
    header('Content-Length: ' . (string) filesize($file));
    header('X-Content-Type-Options: nosniff');
    readfile($file);
    exit;
}

/**
 * @return array<string,array<string,mixed>>
 */
function shieldx_update_scan_packages(string $dir): array
{
    $items = scandir($dir);
    if (!is_array($items)) {
        return [];
    }

    $products = [];
    foreach ($items as $item) {
        $package = shieldx_update_package_from_filename($item);
        if ($package === []) {
            continue;
        }

        $path = $dir . DIRECTORY_SEPARATOR . $item;
        if (!is_file($path)) {
            continue;
        }

        $id = (string) $package['id'];
        $version = (string) $package['version'];
        $hash = hash_file('sha256', $path);
        if (!is_string($hash) || !preg_match('/^[a-f0-9]{64}$/', $hash)) {
            continue;
        }
        $packageSignature = [];
        if ($id === 'shield-x') {
            $version = shieldx_update_main_package_version($path);
            $packageSignature = shieldx_update_main_package_signature($path, $hash);
            if ($version === '' || $packageSignature === []) {
                continue;
            }
        }
        if (isset($products[$id]) && version_compare((string) $products[$id]['version'], $version, '>=')) {
            continue;
        }

        $products[$id] = [
            'id' => $id,
            'name' => shieldx_update_product_name($id),
            'type' => $id === 'shield-x' ? 'plugin' : 'addon',
            'version' => $version,
            'sha256' => $hash,
            'size' => (int) filesize($path),
            'requires' => '6.5',
            'min_shieldx_version' => shieldx_update_min_shieldx_version($id),
            'requires_php' => '7.4',
            'tested' => '',
            'changelog' => '',
            'file' => $item,
            'file_path' => $path,
        ];
        if ($packageSignature !== []) {
            $products[$id]['package_signature'] = $packageSignature;
        }
    }

    return $products;
}

function shieldx_update_main_package_version(string $packagePath): string
{
    if (!class_exists(ZipArchive::class)) {
        return '';
    }

    $archive = new ZipArchive();
    if ($archive->open($packagePath) !== true) {
        return '';
    }

    try {
        $source = $archive->getFromName('xerotact-shield-x-security/shield-x.php');
        if (!is_string($source) || preg_match('/^\s*\*\s*Version:\s*([^\r\n]+)\s*$/mi', $source, $match) !== 1) {
            return '';
        }

        return shieldx_update_version((string) $match[1]);
    } finally {
        $archive->close();
    }
}

/**
 * @return array{algorithm:string,payload_sha256:string,signature:string}|array{}
 */
function shieldx_update_main_package_signature(string $packagePath, string $expectedHash): array
{
    $signaturePath = $packagePath . '.signature.json';
    if (!is_file($signaturePath) || !is_readable($signaturePath)) {
        return [];
    }

    $raw = file_get_contents($signaturePath);
    if (!is_string($raw) || $raw === '' || strlen($raw) > 65536) {
        return [];
    }

    $decoded = json_decode($raw, true);

    return is_array($decoded) ? shieldx_update_clean_main_package_signature($decoded, $expectedHash) : [];
}

/**
 * @return array{algorithm:string,payload_sha256:string,signature:string}|array{}
 */
function shieldx_update_clean_main_package_signature(array $decoded, string $expectedHash): array
{
    $expectedHash = strtolower($expectedHash);
    $algorithm = strtolower(trim((string) ($decoded['algorithm'] ?? '')));
    $payloadHash = strtolower(trim((string) ($decoded['payload_sha256'] ?? '')));
    $signature = trim((string) ($decoded['signature'] ?? ''));
    $signatureBytes = base64_decode($signature, true);
    if (
        $algorithm !== 'sha256-rsa'
        || !preg_match('/^[a-f0-9]{64}$/', $expectedHash)
        || !preg_match('/^[a-f0-9]{64}$/', $payloadHash)
        || !hash_equals($expectedHash, $payloadHash)
        || $signature === ''
        || strlen($signature) > 8192
        || !preg_match('/^[A-Za-z0-9+\/]+={0,2}$/', $signature)
        || !is_string($signatureBytes)
        || $signatureBytes === ''
    ) {
        return [];
    }

    return [
        'algorithm' => $algorithm,
        'payload_sha256' => $payloadHash,
        'signature' => $signature,
    ];
}

/**
 * @return array{id:string,version:string}|array<string,mixed>
 */
function shieldx_update_package_from_filename(string $filename): array
{
    if ($filename === 'xerotact-shield-x-security.zip') {
        return ['id' => 'shield-x', 'version' => ''];
    }

    if (preg_match('/^(shieldx-[a-z0-9-]+)_([0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.\-]+)?)\.zip$/', $filename, $match) === 1) {
        return ['id' => $match[1], 'version' => $match[2]];
    }

    return [];
}

function shieldx_update_min_shieldx_version(string $id): string
{
    $minimums = [
        'shieldx-ai' => '2.0.60',
        'shieldx-cloudflare' => '2.0.153',
        'shieldx-notifications' => '1.0.31',
        'shieldx-threat-intelligence' => '2.0.160',
    ];

    return isset($minimums[$id]) ? $minimums[$id] : '';
}

function shieldx_update_signed_url(array $product, string $secret): string
{
    $productId = (string) ($product['id'] ?? '');
    $version = (string) ($product['version'] ?? '');
    $hash = (string) ($product['sha256'] ?? '');
    $expires = time() + SHIELDX_UPDATE_TOKEN_TTL;
    $nonce = bin2hex(random_bytes(12));
    $query = [
        'download' => '1',
        'product' => $productId,
        'version' => $version,
        'hash' => $hash,
        'expires' => (string) $expires,
        'nonce' => $nonce,
        'signature' => shieldx_update_signature($productId, $version, $hash, $expires, $nonce, $secret),
    ];

    return shieldx_update_base_url() . '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
}

function shieldx_update_signature(string $productId, string $version, string $hash, int $expires, string $nonce, string $secret): string
{
    return hash_hmac('sha256', $productId . '|' . $version . '|' . $hash . '|' . (string) $expires . '|' . $nonce, $secret);
}

function shieldx_update_secret(string $dir): string
{
    $file = $dir . DIRECTORY_SEPARATOR . 'shieldx-update-secret.php';
    if (!is_file($file)) {
        return '';
    }

    $secret = require $file;

    return is_string($secret) && strlen($secret) >= 32 ? $secret : '';
}

function shieldx_update_folder_protected(string $dir): bool
{
    $htaccess = $dir . DIRECTORY_SEPARATOR . '.htaccess';
    if (is_file($htaccess)) {
        $content = (string) file_get_contents($htaccess);
        if (stripos($content, 'Require all denied') !== false || stripos($content, 'Deny from all') !== false) {
            return true;
        }
    }

    $webConfig = $dir . DIRECTORY_SEPARATOR . 'web.config';
    if (is_file($webConfig)) {
        $content = (string) file_get_contents($webConfig);
        if (stripos($content, 'requestFiltering') !== false && stripos($content, 'zip') !== false) {
            return true;
        }
    }

    return false;
}

function shieldx_update_license_valid(string $key, string $instance, ?callable $httpPost = null): bool
{
    $decision = shieldx_update_license_decision($key, $instance, $httpPost);

    return $decision['valid'];
}

/**
 * @return array{valid:bool,code:string}
 */
function shieldx_update_license_decision(string $key, string $instance, ?callable $httpPost = null): array
{
    if ($key === '' || $instance === '') {
        return ['valid' => false, 'code' => 'missing_credentials'];
    }

    $response = shieldx_update_license_request($key, $instance, $httpPost);
    if (shieldx_update_license_payload_succeeded($response)) {
        return ['valid' => true, 'code' => 'license_api_active'];
    }

    // Mirror the established SHIELD-X activation flow. WC Key Manager can
    // return invalid_key from validate_key for an already-activated encrypted
    // key while activate_key correctly returns the existing active binding.
    if (shieldx_update_license_payload_error_code($response) !== 'invalid_key') {
        return ['valid' => false, 'code' => $response === [] ? 'license_api_unavailable' : 'license_api_rejected'];
    }

    $activation = shieldx_update_license_activation_request($key, $instance, $httpPost);
    if (shieldx_update_license_activation_payload_succeeded($activation, $instance)) {
        return ['valid' => true, 'code' => 'license_api_activation_active'];
    }

    return ['valid' => false, 'code' => $activation === [] ? 'license_activation_api_unavailable' : 'license_activation_api_rejected'];
}

function shieldx_update_normalize_instance(string $instance): string
{
    $instance = trim($instance);
    if ($instance === '') {
        return '';
    }

    $host = parse_url($instance, PHP_URL_HOST);
    if (is_string($host) && $host !== '') {
        $instance = $host;
    }

    if (function_exists('idn_to_ascii')) {
        $ascii = idn_to_ascii($instance);
        if (is_string($ascii) && $ascii !== '') {
            $instance = $ascii;
        }
    }

    return strtolower(rtrim(trim($instance), '.'));
}

function shieldx_update_license_error_message(string $code, string $instance): string
{
    $code = strtolower(shieldx_update_clean_text($code, 80));
    $code = preg_replace('/[^a-z0-9_]/', '', $code) ?: 'license_rejected';
    $host = shieldx_update_normalize_instance($instance);
    $message = 'A valid SHIELD-X license is required. Validation: ' . $code . '.';

    return $host !== '' ? $message . ' Instance: ' . $host . '.' : $message;
}

/**
 * @return array<string,mixed>
 */
function shieldx_update_license_request(string $key, string $instance, ?callable $httpPost = null): array
{
    $body = [
        'key' => $key,
        'instance' => $instance,
    ];

    if ($httpPost) {
        $response = $httpPost(shieldx_update_license_api_url(), $body);

        return is_array($response) ? $response : [];
    }

    return shieldx_update_http_post(shieldx_update_license_api_url(), $body);
}

/**
 * @return array<string,mixed>
 */
function shieldx_update_license_activation_request(string $key, string $instance, ?callable $httpPost = null): array
{
    $body = [
        'key' => $key,
        'instance' => $instance,
    ];

    if ($httpPost) {
        $response = $httpPost(shieldx_update_license_activation_api_url(), $body);

        return is_array($response) ? $response : [];
    }

    return shieldx_update_http_post(shieldx_update_license_activation_api_url(), $body);
}

function shieldx_update_license_api_url(): string
{
    return SHIELDX_UPDATE_LICENSE_API;
}

function shieldx_update_license_activation_api_url(): string
{
    return SHIELDX_UPDATE_LICENSE_ACTIVATION_API;
}

/**
 * @return array<int,string>
 */
function shieldx_update_license_headers(): array
{
    // The vendor WAF rejects requests without a User-Agent. Keep this explicit
    // for both cURL and stream transports so license validation stays reliable.
    return [
        'Accept: application/json',
        'User-Agent: Xerotact-SHIELD-X-Update-Server/1.0',
    ];
}

/**
 * @param array<string,mixed> $response
 */
function shieldx_update_license_payload_succeeded(array $response): bool
{
    if (
        $response === []
        || !array_key_exists('success', $response)
        || $response['success'] !== true
    ) {
        return false;
    }

    $statusValue = $response['status'] ?? $response['license_status'] ?? '';
    $instanceStatusValue = $response['instance_status'] ?? '';
    $status = is_scalar($statusValue) ? strtolower((string) $statusValue) : '';
    $instanceStatus = is_scalar($instanceStatusValue) ? strtolower((string) $instanceStatusValue) : '';
    if (in_array($instanceStatus, ['inactive', 'deactivated'], true) || in_array($status, ['inactive', 'deactivated', 'expired'], true)) {
        return false;
    }

    return in_array($instanceStatus, ['active', 'valid', 'activated'], true) || in_array($status, ['active', 'valid', 'activated'], true);
}

/**
 * WC Key Manager's successful activate_key response has no status field. It
 * binds the sanitized instance and includes a request checksum plus expiry.
 *
 * @param array<string,mixed> $response
 */
function shieldx_update_license_activation_payload_succeeded(array $response, string $instance): bool
{
    if ($response === [] || ($response['success'] ?? null) !== true) {
        return false;
    }

    foreach (['status', 'license_status', 'instance_status'] as $statusKey) {
        if (array_key_exists($statusKey, $response)) {
            return shieldx_update_license_payload_succeeded($response)
                && shieldx_update_license_instance_matches($instance, $response['instance'] ?? '');
        }
    }

    if (!shieldx_update_license_instance_matches($instance, $response['instance'] ?? '')) {
        return false;
    }

    $checksum = isset($response['checksum']) && is_scalar($response['checksum'])
        ? trim((string) $response['checksum'])
        : '';
    if (preg_match('/\A[a-f0-9]{32}\z/i', $checksum) !== 1) {
        return false;
    }

    if (!isset($response['expires']) || !is_scalar($response['expires'])) {
        return false;
    }

    $expires = trim((string) $response['expires']);
    if (strtolower($expires) === 'never') {
        return true;
    }

    $expiresAt = strtotime($expires);

    return $expiresAt !== false && $expiresAt >= time();
}

/**
 * @param mixed $responseInstance
 */
function shieldx_update_license_instance_matches(string $instance, $responseInstance): bool
{
    if (!is_scalar($responseInstance)) {
        return false;
    }

    $requested = shieldx_update_normalize_instance($instance);
    $returned = shieldx_update_normalize_instance((string) $responseInstance);

    return $requested !== '' && $returned !== '' && hash_equals($requested, $returned);
}

/**
 * @param array<string,mixed> $response
 */
function shieldx_update_license_payload_error_code(array $response): string
{
    if (!isset($response['error']) || !is_scalar($response['error'])) {
        return '';
    }

    $error = strtolower(shieldx_update_clean_text((string) $response['error'], 80));

    return preg_replace('/[^a-z0-9_\-]/', '', $error) ?: '';
}

/**
 * @return array<string,mixed>
 */
function shieldx_update_http_post(string $url, array $body): array
{
    $encoded = http_build_query($body, '', '&', PHP_QUERY_RFC3986);
    if (function_exists('curl_init')) {
        $handle = curl_init($url);
        if ($handle === false) {
            return [];
        }
        curl_setopt($handle, CURLOPT_POST, true);
        curl_setopt($handle, CURLOPT_POSTFIELDS, $encoded);
        curl_setopt($handle, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($handle, CURLOPT_CONNECTTIMEOUT, 10);
        curl_setopt($handle, CURLOPT_TIMEOUT, 20);
        curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, true);
        curl_setopt($handle, CURLOPT_HTTPHEADER, shieldx_update_license_headers());
        $raw = curl_exec($handle);
        $code = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        if (!is_string($raw) || $code < 200 || $code >= 300) {
            return [];
        }
    } else {
        $context = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => "Content-Type: application/x-www-form-urlencoded\r\n" . implode("\r\n", shieldx_update_license_headers()) . "\r\n",
                'content' => $encoded,
                'timeout' => 20,
            ],
        ]);
        $raw = file_get_contents($url, false, $context);
        if (!is_string($raw)) {
            return [];
        }
    }

    $decoded = json_decode($raw, true);

    return is_array($decoded) ? $decoded : [];
}

function shieldx_update_base_url(): string
{
    $https = !empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off';
    $scheme = $https ? 'https' : 'http';
    $host = isset($_SERVER['HTTP_HOST']) && is_scalar($_SERVER['HTTP_HOST']) ? (string) $_SERVER['HTTP_HOST'] : 'xerotact.com';
    $script = isset($_SERVER['SCRIPT_NAME']) && is_scalar($_SERVER['SCRIPT_NAME']) ? (string) $_SERVER['SCRIPT_NAME'] : '/update-server/shield-x/version.php';

    return $scheme . '://' . $host . $script;
}

function shieldx_update_directory_url(): string
{
    $baseUrl = shieldx_update_base_url();
    $slash = strrpos($baseUrl, '/');

    return $slash === false ? $baseUrl . '/' : substr($baseUrl, 0, $slash + 1);
}

/**
 * @return array{1x:string,2x:string}|array{}
 */
function shieldx_update_main_plugin_icons(string $dir): array
{
    $assets = [
        '1x' => 'shield-x-app-icon-128.png',
        '2x' => 'shield-x-app-icon-256.png',
    ];
    foreach ($assets as $filename) {
        $path = $dir . DIRECTORY_SEPARATOR . $filename;
        if (!is_file($path) || !is_readable($path) || (int) filesize($path) < 1) {
            return [];
        }
    }

    $baseUrl = shieldx_update_directory_url();
    $cacheKey = '?build=' . rawurlencode(SHIELDX_UPDATE_SERVER_BUILD);

    return [
        '1x' => $baseUrl . $assets['1x'] . $cacheKey,
        '2x' => $baseUrl . $assets['2x'] . $cacheKey,
    ];
}

function shieldx_update_product_id(string $id): string
{
    $id = strtolower(trim($id));
    if ($id === 'shield-x') {
        return $id;
    }

    return preg_match('/^shieldx-[a-z0-9-]+$/', $id) === 1 ? $id : '';
}

function shieldx_update_version(string $version): string
{
    $version = trim($version);

    return preg_match('/^[0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.\-]+)?$/', $version) === 1 ? $version : '';
}

function shieldx_update_product_name(string $id): string
{
    if ($id === 'shield-x') {
        return 'Xerotact SHIELD-X Security';
    }

    $label = ucwords(str_replace('-', ' ', preg_replace('/^shieldx-/', '', $id) ?: $id));

    return 'SHIELD-X ' . $label;
}

function shieldx_update_clean_text(string $text, int $maxLength): string
{
    $text = strip_tags($text);
    $text = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $text) ?: '';

    return trim(substr($text, 0, $maxLength));
}

function shieldx_update_json(array $payload, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    echo json_encode($payload, JSON_UNESCAPED_SLASHES);
    exit;
}

if (realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    shieldx_update_handle();
}
