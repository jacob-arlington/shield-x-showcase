<?php

declare(strict_types=1);

require_once __DIR__ . '/version.php';

$request = shieldx_update_feed_request();
$decision = shieldx_update_license_decision($request['key'], $request['instance']);
if (!$decision['valid']) {
    shieldx_update_json([
        'ok' => false,
        'message' => shieldx_update_license_error_message($decision['code'], $request['instance']),
        'server_build' => SHIELDX_UPDATE_SERVER_BUILD,
        'validation_code' => $decision['code'],
    ], 403);
}

// A WordPress nonce cannot protect this standalone, licensed machine endpoint.
// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash
$resource = isset($_POST['resource']) && is_scalar($_POST['resource'])
    ? (string) preg_replace('/[^a-z-]/', '', strtolower((string) $_POST['resource']))
    : 'legacy';
$repositoryId = isset($_POST['repository_id']) && is_scalar($_POST['repository_id'])
    ? (string) preg_replace('/[^a-z0-9:._-]/', '', strtolower((string) $_POST['repository_id']))
    : '';
// phpcs:enable
$bundlePath = __DIR__ . '/threat-intelligence/current.json';
$expectedSchema = 'shieldx.virtual-patch-bundle.v1';
$maximumBytes = 1048576;
$expectedHash = '';
$expectedSize = 0;

if ($resource === 'catalog') {
    $bundlePath = __DIR__ . '/threat-intelligence/catalog/current.json';
    $expectedSchema = 'shieldx.virtual-patch-catalog.v1';
    $maximumBytes = 262144;
} elseif ($resource === 'repository') {
    $catalogPath = __DIR__ . '/threat-intelligence/catalog/current.json';
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local signed catalog, never a URL.
    $catalogJson = is_file($catalogPath) ? file_get_contents($catalogPath) : false;
    $catalog = is_string($catalogJson) ? json_decode($catalogJson, true) : null;
    if (!is_array($catalog) || (string) ($catalog['schema'] ?? '') !== 'shieldx.virtual-patch-catalog.v1') {
        shieldx_update_json([
            'ok' => false,
            'message' => 'No verified threat repository catalog is currently published.',
            'server_build' => SHIELDX_UPDATE_SERVER_BUILD,
        ], 404);
    }
    $entry = null;
    foreach ((array) ($catalog['repositories'] ?? []) as $candidate) {
        if (is_array($candidate) && hash_equals((string) ($candidate['repository_id'] ?? ''), $repositoryId)) {
            $entry = $candidate;
            break;
        }
    }
    if (!is_array($entry)) {
        shieldx_update_json([
            'ok' => false,
            'message' => 'The requested threat repository is not published.',
            'server_build' => SHIELDX_UPDATE_SERVER_BUILD,
        ], 404);
    }
    $component = isset($entry['component']) && is_array($entry['component']) ? $entry['component'] : [];
    $type = (string) ($component['type'] ?? '');
    $slug = (string) ($component['slug'] ?? '');
    if ($repositoryId === 'platform' && $type === 'platform' && $slug === 'platform') {
        $bundlePath = __DIR__ . '/threat-intelligence/repositories/platform/current.json';
    } elseif (in_array($type, ['plugin', 'theme'], true)
        && preg_match('/^[a-z0-9][a-z0-9._-]{0,190}$/', $slug) === 1
        && hash_equals($type . ':' . $slug, $repositoryId)) {
        $bundlePath = __DIR__ . '/threat-intelligence/repositories/' . $type . '/' . $slug . '/current.json';
    } else {
        shieldx_update_json([
            'ok' => false,
            'message' => 'The requested threat repository identifier is invalid.',
            'server_build' => SHIELDX_UPDATE_SERVER_BUILD,
        ], 400);
    }
    $expectedSchema = 'shieldx.virtual-patch-repository.v1';
    $expectedHash = (string) ($entry['sha256'] ?? '');
    $expectedSize = (int) ($entry['bytes'] ?? 0);
} elseif ($resource !== '' && $resource !== 'legacy') {
    shieldx_update_json([
        'ok' => false,
        'message' => 'The requested threat-intelligence resource is invalid.',
        'server_build' => SHIELDX_UPDATE_SERVER_BUILD,
    ], 400);
}

$size = is_file($bundlePath) ? filesize($bundlePath) : false;
if ($size === false || $size < 2 || $size > $maximumBytes) {
    shieldx_update_json([
        'ok' => false,
        'message' => 'The requested verified threat-intelligence artifact is not currently published.',
        'server_build' => SHIELDX_UPDATE_SERVER_BUILD,
    ], 404);
}

// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local signed artifact, never a URL.
$bundle = file_get_contents($bundlePath);
$decoded = is_string($bundle) ? json_decode($bundle, true) : null;
if (!is_string($bundle) || !is_array($decoded)
    || (string) ($decoded['schema'] ?? '') !== $expectedSchema
    || !isset($decoded['signature'])
    || ($resource === 'repository' && (
        $expectedSize !== strlen($bundle)
        || preg_match('/^[a-f0-9]{64}$/', $expectedHash) !== 1
        || !hash_equals($expectedHash, hash('sha256', $bundle))
        || !hash_equals($repositoryId, (string) ($decoded['repository_id'] ?? ''))
    ))
) {
    shieldx_update_json([
        'ok' => false,
        'message' => 'The published threat-intelligence artifact is invalid.',
        'server_build' => SHIELDX_UPDATE_SERVER_BUILD,
    ], 503);
}

while (ob_get_level() > 0) {
    ob_end_clean();
}

header('Content-Type: application/json; charset=utf-8');
header('Content-Length: ' . (string) strlen($bundle));
header('Cache-Control: private, no-store, max-age=0');
header('X-Content-Type-Options: nosniff');
// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Signed JSON is the endpoint response body.
echo $bundle;
