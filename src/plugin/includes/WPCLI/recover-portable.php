<?php

declare(strict_types=1);

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- The standalone CLI writes directly to STDOUT and STDERR without WordPress.

// Standalone offline entry point. Never bootstrap WordPress or execute restored files.
if (!defined('ABSPATH')) {
    if (PHP_SAPI !== 'cli' || realpath($argv[0] ?? '') !== __FILE__) {
        exit;
    }
    define('ABSPATH', __DIR__ . '/');
} else {
    exit;
}

require_once __DIR__ . '/../Support/CryptoBox.php';
require_once __DIR__ . '/../Maintenance/PortableBackup.php';

use ShieldX\Maintenance\PortableBackup;

if ($argc !== 5 || !preg_match('/^[a-f0-9]{64}$/D', $argv[3])) {
    fwrite(STDERR, "Usage: php recover-portable.php ARCHIVE KEY_FILE SOURCE_ID NEW_PRIVATE_DIRECTORY\n");
    exit(2);
}

try {
    PortableBackup::recover($argv[1], PortableBackup::key($argv[2]), $argv[3], $argv[4]);
    fwrite(STDOUT, "Verified and extracted private recovery data. No site or database was modified.\n");
} catch (\Throwable $error) {
    fwrite(STDERR, "Recovery failed. Check the source ID, key, archive and destination. Discard incomplete output.\n");
    exit(1);
}
