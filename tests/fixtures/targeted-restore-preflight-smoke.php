<?php

declare(strict_types=1);

require '/var/www/html/wp-load.php';

use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Storage\FileStorage;

global $wpdb;
$database = getenv('SHIELDX_RATE_CAS_TEST_DATABASE');
if (!is_string($database) || preg_match('/^shieldx_cas_[a-z0-9_]+$/D', $database) !== 1 || $database !== DB_NAME) {
    throw new RuntimeException('This fixture requires an explicitly named disposable shieldx_cas_* database.');
}
$originalTable = $wpdb->options;
$table = 'wp_shieldx_tx_' . bin2hex(random_bytes(8));
if (!preg_match('/^wp_shieldx_tx_[a-f0-9]{16}$/D', $table)) {
    throw new RuntimeException('Invalid disposable table name.');
}
$quoted = '`' . $table . '`';
$originalQuoted = '`' . str_replace('`', '``', (string) $originalTable) . '`';
$storage = new FileStorage(sys_get_temp_dir() . '/shieldx-targeted-preflight-' . bin2hex(random_bytes(8)));
$checks = 0;
$assert = static function (bool $condition, string $message) use (&$checks): void {
    $checks++;
    if (!$condition) {
        throw new RuntimeException($message);
    }
};
try {
    if ($wpdb->query("CREATE TABLE {$quoted} LIKE {$originalQuoted}") === false
        || $wpdb->query("ALTER TABLE {$quoted} ENGINE=MyISAM") === false) {
        throw new RuntimeException('Could not create the disposable nontransactional table.');
    }
    $wpdb->options = $table;
    $manager = new DatabaseBackupManager($wpdb, $storage);
    $marker = RateLimitSettings::TARGETED_FIELD_REVISIONS;
    foreach (['valid_myisam_v1', 'malformed_v1', 'oversized_v1', 'malformed_innodb_v1', 'oversized_innodb_v1', 'case_variant_v1', 'accent_variant_v1', 'unrelated_v1', 'unrelated_malformed_v1', 'malformed_v2', 'malformed_innodb_v2'] as $case) {
        if ($wpdb->query("DELETE FROM {$quoted}") === false) {
            throw new RuntimeException('Could not reset the disposable table.');
        }
        $engine = strpos($case, 'innodb') !== false || in_array($case, ['case_variant_v1', 'accent_variant_v1', 'unrelated_v1', 'unrelated_malformed_v1'], true) ? 'InnoDB' : 'MyISAM';
        if ($wpdb->query("ALTER TABLE {$quoted} ENGINE={$engine}") === false) {
            throw new RuntimeException('Could not set the disposable table engine.');
        }
        $name = in_array($case, ['unrelated_v1', 'unrelated_malformed_v1'], true) ? 'unrelated_plugin_settings' : RateLimitSettings::OPTION_NAME;
        if ($case === 'case_variant_v1') {
            $name = strtoupper($name);
        } elseif ($case === 'accent_variant_v1') {
            $name = 'shíeldx_rate_limit_settings';
        }
        if ($case === 'valid_myisam_v1') {
            $bad = serialize(['request_limit' => 121]);
        } elseif (strpos($case, 'oversized') === 0) {
            $bad = serialize([$marker => ['id' => 'old'], 'padding' => str_repeat('x', 16777216)]);
        } elseif (in_array($case, ['case_variant_v1', 'accent_variant_v1', 'unrelated_v1'], true)) {
            $bad = serialize(['request_limit' => 121, $marker => ['key' => 'old']]);
        } else {
            $bad = 'malformed-' . $marker;
        }
        $insert = $wpdb->prepare("INSERT INTO {$quoted} (option_name, option_value, autoload) VALUES (%s,%s,%s)", $name, $bad, 'no');
        if ($wpdb->query($insert) !== 1) {
            throw new RuntimeException('Could not seed the disposable options row.');
        }
        $originalUnrelated = in_array($case, ['unrelated_v1', 'unrelated_malformed_v1'], true) ? $bad : '';
        unset($bad);
        if (in_array($case, ['case_variant_v1', 'accent_variant_v1'], true)) {
            $collation = $wpdb->get_row("SHOW FULL COLUMNS FROM {$quoted} WHERE Field = 'option_name'", ARRAY_A);
            $match = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$quoted} WHERE option_name = %s", RateLimitSettings::OPTION_NAME));
            $assert(is_array($collation) && stripos((string) ($collation['Collation'] ?? ''), '_ci') !== false && (int) $match === 1, 'The fixture needs a case-insensitive options collation.');
        }
        if (substr($case, -3) === '_v2') {
            $wpdb->query('SET @shieldx_fixture_n = 0');
            if ($wpdb->query("INSERT INTO {$quoted} (option_name, option_value, autoload) SELECT CONCAT('fixture_padding_', (@shieldx_fixture_n := @shieldx_fixture_n + 1)), REPEAT('x',1000), 'no' FROM information_schema.columns a CROSS JOIN information_schema.columns b LIMIT 18000") !== 18000) {
                throw new RuntimeException('Could not seed part-based backup data.');
            }
        }
        $created = $manager->create([$table], 0, false, substr($case, -3) === '_v2' ? 0 : 10, true);
        if (empty($created['backup_id']) || ($created['status'] ?? '') === 'failed') {
            throw new RuntimeException('The isolated backup could not be created: ' . (string) ($created['message'] ?? 'unknown'));
        }
        $archive = $manager->backupById((string) $created['backup_id'], false);
        $expectedFormat = substr($case, -3) === '_v2' ? 'shieldx-db-json-v2' : 'shieldx-db-json-v1';
        $assert(is_array($archive) && ($archive['format'] ?? '') === $expectedFormat, 'The fixture produced the wrong backup format.');
        $sentinel = 'current-safe-' . $case;
        if ($wpdb->query($wpdb->prepare("UPDATE {$quoted} SET option_value=%s WHERE option_name=%s", $sentinel, $name)) !== 1) {
            throw new RuntimeException('Could not set the current-data sentinel.');
        }
        $count = (int) $wpdb->get_var("SELECT COUNT(*) FROM {$quoted}");
        $result = $manager->restore((string) $created['backup_id'], [$table], false, false);
        if (in_array($case, ['unrelated_v1', 'unrelated_malformed_v1'], true)) {
            $actual = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$quoted} WHERE option_name=%s", $name));
            $assert(!empty($result['ok']) && $actual === $originalUnrelated, 'An unrelated option with marker-like data was changed or blocked.');
            continue;
        }
        $assert(empty($result['ok']), 'An unsafe backup unexpectedly restored.');
        $actual = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$quoted} WHERE option_name=%s", $name));
        $assert($actual === $sentinel && (int) $wpdb->get_var("SELECT COUNT(*) FROM {$quoted}") === $count, 'Preflight failure changed current nontransactional data.');
    }
    echo "PASS {$checks} targeted restore preflight checks\n";
} finally {
    $wpdb->options = $originalTable;
    $wpdb->query("DROP TABLE IF EXISTS {$quoted}");
}
