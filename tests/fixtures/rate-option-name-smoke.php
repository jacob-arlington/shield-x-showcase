<?php

declare(strict_types=1);

use ShieldX\Security\RateLimitOptionStore;
use ShieldX\Security\RateLimitSettings;

require '/var/www/html/wp-load.php';

if (!preg_match('/^shieldx_cas_[a-z0-9_]+$/D', DB_NAME) || getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME) {
    throw new RuntimeException('Use the explicitly named disposable CAS database.');
}
// Intercept only the final WordPress redirect so both real admin handlers can be exercised.
final class ShieldXFixtureRedirect extends Exception {}
function shieldx_fixture_form(string $method, string $action): string {
    $page = new \ShieldX\Admin\AdminPage(\ShieldX\Core\Plugin::instance());
    wp_set_current_user((int) get_user_by('login', 'admin')->ID);
    $_POST = ['_wpnonce' => wp_create_nonce($action), 'waf_mode' => 'log_only', 'backup_storage_mode' => 'local'];
    if ($method === 'saveWafSettings') {
        $revision = new ReflectionMethod($page, 'settingsRevision');
        if (PHP_VERSION_ID < 80100) {
            $revision->setAccessible(true);
        }
        $_POST['shieldx_settings_revision'] = $revision->invoke(null, 'waf');
    }
    $_REQUEST = $_POST;
    $redirect = static function ($url) { throw new ShieldXFixtureRedirect($url); };
    add_filter('wp_redirect', $redirect);
    try {
        $page->$method();
        throw new RuntimeException('The settings handler did not redirect.');
    } catch (ShieldXFixtureRedirect $result) {
        return $result->getMessage();
    } finally {
        remove_filter('wp_redirect', $redirect);
    }
}
global $wpdb;
$name = RateLimitSettings::OPTION_NAME;
$alias = strtoupper($name);
$wpdb->query('START TRANSACTION');
try {
    $wpdb->delete($wpdb->options, ['option_name' => $name]);
    $initial = RateLimitOptionStore::read();
    $desired = ['exists' => true, 'value' => ['request_limit' => 120]];
    if (!RateLimitOptionStore::compareAndSwap($initial, $desired)) {
        throw new RuntimeException('Exact-name insert failed.');
    }
    $before = RateLimitOptionStore::read();
    $desired['value']['request_limit']++;
    if ($wpdb->update($wpdb->options, ['option_name' => $alias], ['option_name' => $name]) !== 1) {
        throw new RuntimeException('Could not stage case-variant option.');
    }
    $rejected = false;
    try {
        RateLimitOptionStore::read();
    } catch (\ShieldX\Security\RateLimitOptionConflict $error) {
        $rejected = strpos($error->getMessage(), $alias) !== false;
    }
    if (!$rejected || RateLimitOptionStore::compareAndSwap($initial, $desired) || RateLimitOptionStore::compareAndSwap($before, $desired)
        || RateLimitOptionStore::compareAndSwap($before, ['exists' => false])) {
        throw new RuntimeException('Case-variant option accepted.');
    }
    $wpdb->update($wpdb->options, ['option_name' => $name], ['option_name' => $alias]);
    if (!RateLimitOptionStore::compareAndSwap($before, $desired)
        || !RateLimitOptionStore::compareAndSwap(RateLimitOptionStore::read(), ['exists' => false])) {
        throw new RuntimeException('Exact-name update or delete failed.');
    }
    echo "PASS exact-name insert, read, update and delete; case-variant read, update and delete rejected.\n";
    foreach ([\ShieldX\Security\WafSettings::OPTION_NAME, \ShieldX\Maintenance\BackupStorageSettings::OPTION_NAME] as $name) {
        $alias = strtoupper($name);
        $before = ['exists' => true, 'value' => ['fixture' => true], 'raw' => serialize(['fixture' => true]), 'autoload' => 'off'];
        $wpdb->delete($wpdb->options, ['option_name' => $name]);
        if (!$wpdb->insert($wpdb->options, ['option_name' => $alias, 'option_value' => serialize(['fixture' => true]), 'autoload' => 'off'])) {
            throw new RuntimeException('Could not seed scoped option conflict.');
        }
        try {
            \ShieldX\Maintenance\ScopedOptionChange::plan($name, [], ['fixture' => false], static function (array $value): array { return $value; });
            throw new RuntimeException('Scoped reader accepted a conflicting option.');
        } catch (\ShieldX\Security\RateLimitOptionConflict $conflict) {
            if (strpos($conflict->getMessage(), $name) === false || strpos($conflict->getMessage(), $alias) === false) {
                throw new RuntimeException('Scoped conflict must identify both names.');
            }
        }
        if (RateLimitOptionStore::compareAndSwap($initial, $desired, $name)
            || RateLimitOptionStore::compareAndSwap($before, $desired, $name)
            || RateLimitOptionStore::compareAndSwap($before, ['exists' => false], $name)) {
            throw new RuntimeException('A conditional write accepted a scoped alias.');
        }
        $stored = $wpdb->get_row($wpdb->prepare('SELECT option_name, option_value, autoload FROM %i WHERE option_name = %s', $wpdb->options, $name), ARRAY_A);
        if ($stored !== ['option_name' => $alias, 'option_value' => $before['raw'], 'autoload' => 'off']) {
            throw new RuntimeException('A scoped conflict changed the stored row.');
        }
        $waf = $name === \ShieldX\Security\WafSettings::OPTION_NAME;
        $method = $waf ? 'saveWafSettings' : 'saveBackupStorage';
        $action = $waf ? 'shieldx_save_waf_settings' : 'shieldx_save_backup_storage';
        $key = $waf ? 'shieldx_waf_error' : 'shieldx_google_drive_error';
        $url = shieldx_fixture_form($method, $action);
        $message = \ShieldX\Support\AdminFlashNotice::consume($key);
        if (($waf && parse_url($url, PHP_URL_FRAGMENT)) || strpos($url, $key) === false || strpos($message, $alias) === false || strpos($message, $name) === false) {
            throw new RuntimeException('The admin form did not identify the conflicting row.');
        }
        $after = $wpdb->get_row($wpdb->prepare('SELECT option_name, option_value, autoload FROM %i WHERE option_name = %s', $wpdb->options, $name), ARRAY_A);
        if ($after !== $stored) {
            throw new RuntimeException('The form changed a conflicting row.');
        }
        $wpdb->update($wpdb->options, ['option_name' => $name], ['option_name' => $alias]);
        $url = shieldx_fixture_form($method, $action);
        $value = get_option($name);
        if (strpos($url, $key) !== false || !is_array($value) || ($value['mode'] ?? '') !== ($waf ? 'log_only' : 'local')) {
            throw new RuntimeException('The form did not resume ordinary saves after correction.');
        }
        foreach (['object' => serialize((object) ['fixture' => 1]), 'incomplete class' => 'O:15:"UnknownFixtureX":0:{}', 'string' => 'fixture'] as $kind => $malformed) {
            $wpdb->update($wpdb->options, ['option_value' => $malformed], ['option_name' => $name]);
            wp_cache_flush();
            \ShieldX\Core\RequestCache::clear();
            $url = shieldx_fixture_form($method, $action);
            $raw = $wpdb->get_var($wpdb->prepare('SELECT option_value FROM %i WHERE BINARY option_name = BINARY %s', $wpdb->options, $name));
            $fixed = maybe_unserialize($raw);
            if (strpos($url, $key) !== false || !is_array($fixed) || ($fixed['mode'] ?? '') !== ($waf ? 'log_only' : 'local')) {
                throw new RuntimeException("Failed to repair {$kind} through {$method}.");
            }
            echo "PASS {$kind} repaired by {$method}.\n";
        }
        echo "PASS administrator form notice, unchanged row and corrected save for {$name}.\n";
        echo "PASS scoped conflict preserved for {$name}.\n";
    }
    $pad = $wpdb->get_var($wpdb->prepare("SELECT c.PAD_ATTRIBUTE FROM information_schema.COLUMNS col JOIN information_schema.COLLATIONS c ON c.COLLATION_NAME=col.COLLATION_NAME WHERE col.TABLE_SCHEMA=DATABASE() AND col.TABLE_NAME=%s AND col.COLUMN_NAME='option_name'", $wpdb->options));
    if ($pad !== 'PAD SPACE') {
        throw new RuntimeException('Run the padding fixture on a verified PAD SPACE option index.');
    }
    $padded = $name . ' ';
    $wpdb->update($wpdb->options, ['option_name' => $padded], ['option_name' => $name]);
    try {
        \ShieldX\Maintenance\SetupDatabaseSnapshot::fromWordPress()->captureOptions([\ShieldX\Security\WafSettings::OPTION_NAME, $name]);
        throw new RuntimeException('Multi-option snapshot accepted the padded row.');
    } catch (\ShieldX\Security\RateLimitOptionConflict $failure) {
        if (strpos($failure->getMessage(), '"' . $padded . '"') === false || strpos($failure->getMessage(), '"' . $name . '"') === false) {
            throw new RuntimeException('Multi-option attribution lost the actual stored name.');
        }
    }
    echo "PASS multi-option trailing-space attribution on {$pad}.\n";
} finally {
    $wpdb->query('ROLLBACK');
}
