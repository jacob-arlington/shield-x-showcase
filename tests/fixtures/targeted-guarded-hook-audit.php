<?php
declare(strict_types=1);

require '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== 'shieldx_cas_verify' || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This fixture must run only against the isolated test database.');
}

foreach (['query', 'pre_option', 'pre_option_shieldx_rate_limit_settings', 'option_shieldx_rate_limit_settings',
    'sanitize_option_shieldx_rate_limit_settings', 'pre_update_option_shieldx_rate_limit_settings',
    'pre_update_option', 'update_option', 'update_option_shieldx_rate_limit_settings', 'updated_option',
    'pre_add_option', 'add_option', 'add_option_shieldx_rate_limit_settings', 'added_option', 'deleted_option'] as $name) {
    $hook = $GLOBALS['wp_filter'][$name] ?? null;
    echo $name . ':' . PHP_EOL;
    foreach ($hook instanceof WP_Hook ? $hook->callbacks : [] as $priority => $callbacks) {
        foreach ($callbacks as $entry) {
            $fn = $entry['function'];
            if (is_array($fn)) {
                $fn = (is_object($fn[0]) ? get_class($fn[0]) : $fn[0]) . '::' . $fn[1];
            } elseif (!is_string($fn)) {
                $fn = is_object($fn) ? get_class($fn) : gettype($fn);
            }
            echo '  ' . $priority . ' ' . $fn . PHP_EOL;
        }
    }
}
