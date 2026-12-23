<?php

declare(strict_types=1);

if (!function_exists('is_ssl')) {
    function is_ssl(): bool
    {
        return !empty($GLOBALS['shieldx_test_setup_ssl']);
    }
}
