<?php

declare(strict_types=1);

require '/var/www/html/wp-load.php';

use ShieldX\Core\RequestCache;
use ShieldX\Security\RateLimitOptionStore;
use ShieldX\Security\RateLimitSettings;

// This fixture exercises ordinary saves, including their native option hooks.
if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
    throw new RuntimeException('Run the ordinary option CAS fixture in standard mode.');
}

global $wpdb;
$testDatabase = getenv('SHIELDX_RATE_CAS_TEST_DATABASE');
if (!is_string($testDatabase) || preg_match('/^shieldx_cas_[a-z0-9_]+$/D', $testDatabase) !== 1 || $testDatabase !== DB_NAME) {
    throw new RuntimeException('Run this destructive fixture only against its explicitly named disposable shieldx_cas_* database.');
}
$name = RateLimitSettings::OPTION_NAME;
$original = $wpdb->get_row($wpdb->prepare("SELECT option_value, autoload FROM {$wpdb->options} WHERE option_name = %s", $name), ARRAY_A);
$checks = 0;
$assert = static function (bool $condition, string $message) use (&$checks): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
    $checks++;
};
$clear = static function () use ($name): void {
    wp_cache_delete($name, 'options');
    wp_cache_delete('alloptions', 'options');
    wp_cache_delete('notoptions', 'options');
    RequestCache::forgetOption($name);
};

try {
    $wpdb->delete($wpdb->options, ['option_name' => $name]);
    $clear();
    $initial = RateLimitOptionStore::read();
    $assert(!$initial['exists'], 'The test option must start absent.');
    $created = ['request_limit' => 120, 'login_failure_limit' => 5];
    $assert(RateLimitOptionStore::compareAndSwap($initial, ['exists' => true, 'value' => $created]), 'The missing option was not created.');
    $assert(RateLimitOptionStore::read()['value'] === $created, 'The created option did not match.');

    $baseline = (new RateLimitSettings($created))->all();
    $first = new RateLimitSettings($created);
    $second = new RateLimitSettings($created);
    $rateChange = $baseline;
    $rateChange['request_limit'] = 121;
    $first->save($rateChange);
    $loginChange = $baseline;
    $loginChange['login_failure_limit'] = 6;
    $second->save($loginChange);
    $stored = RateLimitOptionStore::read();
    $assert($stored['value']['request_limit'] === 121, 'The unrelated request limit was overwritten.');
    $assert($stored['value']['login_failure_limit'] === 6, 'The login change was not saved.');
    $assert($stored['autoload'] === 'no', 'The autoload value was not preserved.');

    $wpdb->update($wpdb->options, ['autoload' => 'auto'], ['option_name' => $name]);
    $clear();
    $successState = RateLimitOptionStore::read();
    $successEvents = ['specific_filter' => 0, 'filter' => 0, 'before' => 0, 'specific_after' => 0, 'after' => 0];
    $specificFilter = static function ($value) use (&$successEvents) { $successEvents['specific_filter']++; return $value; };
    $successFilter = static function ($value, $option) use (&$successEvents, $name) { if ($option === $name) { $successEvents['filter']++; } return $value; };
    $successBefore = static function ($option) use (&$successEvents, $name): void { if ($option === $name) { $successEvents['before']++; } };
    $successSpecificAfter = static function () use (&$successEvents): void { $successEvents['specific_after']++; };
    $successAfter = static function ($option) use (&$successEvents, $name): void { if ($option === $name) { $successEvents['after']++; } };
    add_filter('pre_update_option_' . $name, $specificFilter);
    add_filter('pre_update_option', $successFilter, 10, 2);
    add_action('update_option', $successBefore, 10, 1);
    add_action('update_option_' . $name, $successSpecificAfter);
    add_action('updated_option', $successAfter, 10, 1);
    $successValue = $successState['value'];
    $successValue['request_limit'] = 122;
    $assert(RateLimitOptionStore::compareAndSwap($successState, ['exists' => true, 'value' => $successValue]), 'The atomic update did not succeed.');
    remove_filter('pre_update_option_' . $name, $specificFilter);
    remove_filter('pre_update_option', $successFilter, 10);
    remove_action('update_option', $successBefore, 10);
    remove_action('update_option_' . $name, $successSpecificAfter);
    remove_action('updated_option', $successAfter, 10);
    $assert($successEvents === ['specific_filter' => 1, 'filter' => 1, 'before' => 1, 'specific_after' => 1, 'after' => 1], 'A successful update emitted incorrect WordPress hooks.');
    $assert(RateLimitOptionStore::read()['autoload'] === 'auto', 'An auto autoload value was not preserved.');
    $assert(get_option($name)['request_limit'] === 122, 'The WordPress option cache was not invalidated.');

    $stale = new RateLimitSettings($created);
    $different = $baseline;
    $different['request_limit'] = 123;
    try {
        $stale->save($different);
        throw new RuntimeException('A conflicting stale change was accepted.');
    } catch (RuntimeException $error) {
        $assert(strpos($error->getMessage(), 'concurrently') !== false, 'The stale change did not report a conflict.');
    }

    $beforeRace = RateLimitOptionStore::read();
    $events = ['pre' => 0, 'before' => 0, 'after' => 0];
    $filter = static function ($value, $option) use (&$events, $name) {
        if ($option === $name) {
            $events['pre']++;
        }
        return $value;
    };
    $race = static function ($option) use (&$events, $name, $wpdb): void {
        if ($option !== $name) {
            return;
        }
        $events['before']++;
        $wpdb->update($wpdb->options, ['option_value' => maybe_serialize(['request_limit' => 130])], ['option_name' => $name]);
    };
    $after = static function ($option) use (&$events, $name): void {
        if ($option === $name) {
            $events['after']++;
        }
    };
    add_filter('pre_update_option', $filter, 10, 2);
    add_action('update_option', $race, 10, 1);
    add_action('updated_option', $after, 10, 1);
    $losing = $beforeRace['value'];
    $losing['request_limit'] = 125;
    $assert(!RateLimitOptionStore::compareAndSwap($beforeRace, ['exists' => true, 'value' => $losing]), 'A lost race was accepted.');
    remove_filter('pre_update_option', $filter, 10);
    remove_action('update_option', $race, 10);
    remove_action('updated_option', $after, 10);
    $assert($events === ['pre' => 1, 'before' => 1, 'after' => 0], 'A lost race emitted incorrect WordPress hooks.');
    $afterRace = RateLimitOptionStore::read();
    $assert($afterRace['value'] === ['request_limit' => 130], 'The concurrent write was overwritten.');
    $assert(RateLimitOptionStore::compareAndSwap($afterRace, ['exists' => false, 'value' => null]), 'The option was not deleted.');
    $assert(!RateLimitOptionStore::read()['exists'], 'The originally absent option was not restored.');
    echo "PASS {$checks} rate-option CAS checks\n";
} finally {
    if (is_array($original)) {
        $wpdb->query($wpdb->prepare("INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s,%s,%s) ON DUPLICATE KEY UPDATE option_value=VALUES(option_value),autoload=VALUES(autoload)", $name, $original['option_value'], $original['autoload']));
    } else {
        $wpdb->delete($wpdb->options, ['option_name' => $name]);
    }
    $clear();
}
