<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

// Loaded only in isolated backup publication and retention tests.
function rename($from, $to)
{
    $captureStep = $GLOBALS['shieldx_test_failed_capture_step'] ?? '';
    if (($captureStep === 'checkpoint' && strpos(str_replace('\\', '/', $to), '/.starting-restore-') !== false)
        || ($captureStep === 'directory' && strpos(basename($from), '.starting-restore-') === 0)) {
        return false;
    }
    return ($GLOBALS['shieldx_test_catalog_failed_destination'] ?? null) === $to ? false : \rename($from, $to);
}

function file_get_contents($path, ...$args)
{
    if (($GLOBALS['shieldx_test_unavailable_manifest'] ?? null) === $path) {
        return false;
    }
    $contents = \file_get_contents($path, ...$args);
    if (($GLOBALS['shieldx_test_catalog_reader_index'] ?? null) === $path) {
        unset($GLOBALS['shieldx_test_catalog_reader_index']);
        ($GLOBALS['shieldx_test_catalog_publish_after_index_read'])();
    }
    return $contents;
}
