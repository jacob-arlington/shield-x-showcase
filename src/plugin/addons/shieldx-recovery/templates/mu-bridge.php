<?php
/**
 * SHIELD-X Recovery MU bridge.
 *
 * Optional private must-use bridge. It only exposes a boot signal and a safe
 * vault location convention; the heavy recovery runner stays outside the
 * WordPress document root.
 */

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

if (!defined('SHIELDX_RECOVERY_MU_BOOT_LOADED')) {
    define('SHIELDX_RECOVERY_MU_BOOT_LOADED', true);
}

if (!defined('SHIELDX_RECOVERY_VAULT_DIR')) {
    define('SHIELDX_RECOVERY_VAULT_DIR', rtrim(str_replace('\\', '/', dirname((string) ABSPATH)), '/') . '/shieldx-recovery');
}

if (!function_exists('shieldx_recovery_vault_config_path')) {
    function shieldx_recovery_vault_config_path(): string
    {
        return SHIELDX_RECOVERY_VAULT_DIR . '/config.json';
    }
}

if (!function_exists('shieldx_recovery_vault_ready')) {
    function shieldx_recovery_vault_ready(): bool
    {
        return is_file(shieldx_recovery_vault_config_path());
    }
}
