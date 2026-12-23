<?php

declare(strict_types=1);

// This fixture runs in an isolated process and simulates a WordPress deletion filter.
function wp_delete_file(string $file): bool
{
    if (($GLOBALS['late_restore_manifest'] ?? '') === $file) {
        unset($GLOBALS['late_restore_manifest']);
        file_put_contents(dirname($file) . '/late.log', 'late');
    }
    return unlink($file);
}
