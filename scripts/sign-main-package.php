<?php

declare(strict_types=1);

if ($argc < 4 || $argc > 5) {
    fwrite(STDERR, "Usage: php scripts/sign-main-package.php <package-zip> <private-key-path> <trusted-public-key-path> [signature-path]\n");
    exit(2);
}

$packagePath = (string) $argv[1];
$privateKeyPath = (string) $argv[2];
$publicKeyPath = (string) $argv[3];
$signaturePath = isset($argv[4]) && is_string($argv[4]) && $argv[4] !== ''
    ? (string) $argv[4]
    : $packagePath . '.signature.json';

foreach ([
    'Core package ZIP' => $packagePath,
    'Package signing private key' => $privateKeyPath,
    'Trusted package signing public key' => $publicKeyPath,
] as $label => $path) {
    if (!is_file($path) || !is_readable($path)) {
        fwrite(STDERR, $label . " was not readable.\n");
        exit(1);
    }
}

$privateKeyPem = file_get_contents($privateKeyPath);
$publicKeyPem = file_get_contents($publicKeyPath);
$privateKey = is_string($privateKeyPem) ? openssl_pkey_get_private($privateKeyPem) : false;
$publicKey = is_string($publicKeyPem) ? openssl_pkey_get_public($publicKeyPem) : false;
if ($privateKey === false || $publicKey === false) {
    fwrite(STDERR, "Package signing key material could not be parsed.\n");
    exit(1);
}

$hash = hash_file('sha256', $packagePath);
if (!is_string($hash) || preg_match('/^[a-f0-9]{64}$/', $hash) !== 1) {
    fwrite(STDERR, "Core package SHA-256 could not be calculated.\n");
    exit(1);
}

$signature = '';
if (!openssl_sign($hash, $signature, $privateKey, OPENSSL_ALGO_SHA256) || $signature === '') {
    fwrite(STDERR, "Could not sign core package payload.\n");
    exit(1);
}
if (openssl_verify($hash, $signature, $publicKey, OPENSSL_ALGO_SHA256) !== 1) {
    fwrite(STDERR, "Package signing private key does not match the trusted public key.\n");
    exit(1);
}

try {
    $metadata = json_encode([
        'algorithm' => 'sha256-rsa',
        'payload_sha256' => $hash,
        'signature' => base64_encode($signature),
    ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
} catch (\Throwable $error) {
    unset($error);
    fwrite(STDERR, "Could not encode core package signature metadata.\n");
    exit(1);
}

$directory = dirname($signaturePath);
if (!is_dir($directory) || !is_writable($directory)) {
    fwrite(STDERR, "Core package signature directory was not writable.\n");
    exit(1);
}

$temporary = tempnam($directory, '.shieldx-main-signature-');
if (!is_string($temporary) || $temporary === '') {
    fwrite(STDERR, "Could not create temporary core package signature metadata.\n");
    exit(1);
}

try {
    if (file_put_contents($temporary, $metadata . "\n", LOCK_EX) === false || !rename($temporary, $signaturePath)) {
        fwrite(STDERR, "Could not write core package signature metadata.\n");
        exit(1);
    }
    $temporary = '';
} finally {
    if ($temporary !== '' && is_file($temporary)) {
        @unlink($temporary);
    }
}

fwrite(STDOUT, "Core package signed.\n");
