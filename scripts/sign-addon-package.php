<?php

declare(strict_types=1);

if ($argc !== 5) {
    fwrite(STDERR, "Usage: php scripts/sign-addon-package.php <addon-stage-dir> <addon-root-name> <private-key-path> <trusted-public-key-path>\n");
    exit(2);
}

$stageDir = rtrim(str_replace('\\', '/', (string) $argv[1]), '/');
$rootName = trim(str_replace('\\', '/', (string) $argv[2]), '/');
$privateKeyPath = (string) $argv[3];
$publicKeyPath = (string) $argv[4];

if ($stageDir === '' || !is_dir($stageDir)) {
    fwrite(STDERR, "Add-on stage directory was not found.\n");
    exit(1);
}

if ($rootName === '' || preg_match('~^[a-z0-9][a-z0-9_-]*$~', $rootName) !== 1) {
    fwrite(STDERR, "Add-on root name is invalid.\n");
    exit(1);
}

if ($privateKeyPath === '' || !is_readable($privateKeyPath)) {
    fwrite(STDERR, "Add-on signing private key was not readable.\n");
    exit(1);
}

$privateKeyPem = file_get_contents($privateKeyPath);
if (!is_string($privateKeyPem) || $privateKeyPem === '') {
    fwrite(STDERR, "Add-on signing private key was empty.\n");
    exit(1);
}

$privateKey = openssl_pkey_get_private($privateKeyPem);
if ($privateKey === false) {
    fwrite(STDERR, "Add-on signing private key could not be parsed.\n");
    exit(1);
}

if ($publicKeyPath === '' || !is_readable($publicKeyPath)) {
    fwrite(STDERR, "Trusted package signing public key was not readable.\n");
    exit(1);
}

$publicKeyPem = file_get_contents($publicKeyPath);
$publicKey = is_string($publicKeyPem) ? openssl_pkey_get_public($publicKeyPem) : false;
$privateDetails = openssl_pkey_get_details($privateKey);
$publicDetails = $publicKey !== false ? openssl_pkey_get_details($publicKey) : false;
if (
    !is_array($privateDetails)
    || !is_array($publicDetails)
    || !isset($privateDetails['key'], $publicDetails['key'])
    || !hash_equals(trim((string) $publicDetails['key']), trim((string) $privateDetails['key']))
) {
    fwrite(STDERR, "Package signing private key does not match the trusted public key.\n");
    exit(1);
}

$signaturePath = $stageDir . '/shieldx-signature.json';
if (is_file($signaturePath) && !unlink($signaturePath)) {
    fwrite(STDERR, "Could not remove stale add-on signature metadata.\n");
    exit(1);
}

$entries = [];
$iterator = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($stageDir, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::LEAVES_ONLY
);

foreach ($iterator as $fileInfo) {
    if (!$fileInfo instanceof SplFileInfo || !$fileInfo->isFile()) {
        continue;
    }

    $path = str_replace('\\', '/', $fileInfo->getPathname());
    $relative = ltrim(substr($path, strlen($stageDir)), '/');
    if ($relative === '' || $relative === 'shieldx-signature.json') {
        continue;
    }

    $hash = hash_file('sha256', $path);
    if (!is_string($hash) || $hash === '') {
        fwrite(STDERR, "Could not hash add-on package file: {$relative}\n");
        exit(1);
    }

    $entries[$rootName . '/' . $relative] = $hash;
}

ksort($entries, SORT_STRING);

$manifest = '';
foreach ($entries as $name => $hash) {
    $manifest .= $name . "\0" . $hash . "\n";
}

$payloadHash = hash('sha256', $manifest);
$signature = '';
if (!openssl_sign($payloadHash, $signature, $privateKey, OPENSSL_ALGO_SHA256)) {
    fwrite(STDERR, "Could not sign add-on package payload.\n");
    exit(1);
}

$metadata = json_encode([
    'algorithm' => 'sha256-rsa',
    'payload_sha256' => $payloadHash,
    'signature' => base64_encode($signature),
    'files' => $entries,
], JSON_UNESCAPED_SLASHES);

if (!is_string($metadata) || file_put_contents($signaturePath, $metadata) === false) {
    fwrite(STDERR, "Could not write add-on signature metadata.\n");
    exit(1);
}

echo "Signed {$rootName}\n";
