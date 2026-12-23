<?php

use ShieldX\Maintenance\TargetedFileSnapshot;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Storage\FileStorage;

if (PHP_SAPI !== 'cli' || !defined('SHIELDX_ZIP_FIXTURE') || SHIELDX_ZIP_FIXTURE !== true
    || ABSPATH !== '/var/www/html/' || get_option('siteurl') !== 'http://localhost') {
    throw new RuntimeException('Requires a disposable local WordPress installation.');
}

$configured = '';
$source = static function () use (&$configured): string {
    return $configured;
};
$snapshots = static function (): TargetedFileSnapshot {
    return new TargetedFileSnapshot(FileStorage::fromWordPress(), ABSPATH, wp_salt('auth'), ABSPATH);
};
$https = $_SERVER['HTTPS'] ?? 'off';
add_filter('option_siteurl', $source);
try {
    foreach (['https', 'http'] as $scheme) {
        $configured = $scheme . '://localhost:8080/subsite';
        $expected = hash_hmac('sha256', 'targeted-options-site|' . $configured . '/', wp_salt('auth'));
        $_SERVER['HTTPS'] = 'on';
        $state = $snapshots()->start('.htaccess');
        for ($i = 0; $i < 10 && $state['status'] !== 'ready'; ++$i) {
            $_SERVER['HTTPS'] = $i % 2 ? 'on' : 'off';
            if (TargetedOptionJournal::fromWordPress()->siteIdentity() !== $expected) {
                throw new RuntimeException('Journal identity changed with request transport.');
            }
            $state = $snapshots()->step($state['id']);
        }
        foreach (['off', 'on'] as $transport) {
            $_SERVER['HTTPS'] = $transport;
            if ($snapshots()->readChunk($state['id'], 0) !== file_get_contents(ABSPATH . '.htaccess')) {
                throw new RuntimeException('Cross-runtime backup mismatch.');
            }
        }
        $configured .= '/different';
        try {
            $snapshots()->readChunk($state['id'], 0);
        } catch (RuntimeException $error) {
            if (strpos($error->getMessage(), 'receipt failed authentication') !== false) {
                continue;
            }
            throw $error;
        }
        throw new RuntimeException('A different installation could read the receipt.');
    }
    echo "HTTP and HTTPS backup identity, cross-runtime reads and site isolation passed.\n";
} finally {
    remove_filter('option_siteurl', $source);
    $_SERVER['HTTPS'] = $https;
}
