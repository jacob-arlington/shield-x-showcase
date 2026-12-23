<?php

declare(strict_types=1);

if (!function_exists('current_user_can')) {
    /**
     * @param mixed $capability
     */
    function current_user_can($capability): bool
    {
        unset($capability);

        return !array_key_exists('shieldx_test_current_user_can', $GLOBALS)
            || !empty($GLOBALS['shieldx_test_current_user_can']);
    }
}
