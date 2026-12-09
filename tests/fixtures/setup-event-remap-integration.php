<?php

declare(strict_types=1);

// Run only in a disposable WordPress database.
require '/var/www/html/wp-load.php';
require_once WP_PLUGIN_DIR . '/xerotact-shield-x-security/includes/Maintenance/SetupEventIdRemap.php';

$db = new wpdb(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
$db->prefix = 'sxremap_' . bin2hex(random_bytes(5)) . '_';
$id = 'restore-20261122-123456-' . bin2hex(random_bytes(16));
$suffix = substr(hash('sha256', $db->prefix . ':' . $id), 0, 32);
$live = $db->prefix . 'shieldx_user_events';
$stage = 'sxsetup_r_' . $suffix;
$marker = 'sxsetup_m_' . $suffix;
$map = 'sxsetup_i_' . $suffix;
$created = [];

function remapAssert(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

try {
    foreach ([$map, $marker, $stage, $live] as $table) {
        remapAssert($db->get_var($db->prepare('SHOW TABLES LIKE %s', $db->esc_like($table))) === null, 'Probe table already exists.');
    }
    remapAssert($db->query("CREATE TABLE `{$live}` (id bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY, value varchar(100) NOT NULL) ENGINE=InnoDB") !== false, $db->last_error);
    $created[] = $live;
    remapAssert($db->query("CREATE TABLE `{$stage}` LIKE `{$live}`") !== false, $db->last_error);
    $created[] = $stage;
    remapAssert($db->query("CREATE TABLE `{$marker}` (restore_id varchar(96) PRIMARY KEY, remap_initialized tinyint NOT NULL DEFAULT 0, remap_high_water bigint unsigned NOT NULL DEFAULT 0, remap_auth char(64) NOT NULL DEFAULT '') ENGINE=InnoDB") !== false, $db->last_error);
    $created[] = $marker;
    remapAssert($db->query($db->prepare("INSERT INTO `{$marker}` (restore_id) VALUES (%s)", $id)) === 1, $db->last_error);
    remapAssert($db->query("INSERT INTO `{$live}` VALUES (1,'new event')") === 1, $db->last_error);
    remapAssert($db->query("INSERT INTO `{$stage}` VALUES (1,'old event'),(2,'other old event')") === 2, $db->last_error);
    $rows = $db->get_results("SELECT * FROM `{$stage}` ORDER BY id", ARRAY_A);
    $remap = new \ShieldX\Maintenance\SetupEventIdRemap($db, $id);
    $remap->prepare();
    $created[] = $map;
    $remap->verifyExisting($rows);
    $db->query('START TRANSACTION');
    $remap->merge($rows);
    $db->query('ROLLBACK');
    remapAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}`") === 1, 'Rollback left new live events.');
    remapAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$map}`") === 0, 'Rollback left identity mappings.');
    $db->query('START TRANSACTION');
    $remap->merge($rows);
    $db->query('COMMIT');
    remapAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}`") === 3, 'A conflicting event was lost.');
    remapAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$map}`") === 2, 'Mappings were not committed.');
    $db->query('START TRANSACTION');
    $remap->merge($rows);
    $db->query('COMMIT');
    remapAssert((int) $db->get_var("SELECT COUNT(*) FROM `{$live}`") === 3, 'Retry duplicated events.');
    $db->query("UPDATE `{$map}` SET digest=REPEAT('0',64) WHERE original_id=1");
    try {
        $remap->verifyExisting($rows);
        throw new RuntimeException('A tampered mapping was accepted.');
    } catch (RuntimeException $error) {
        remapAssert(strpos($error->getMessage(), 'changed or disappeared') !== false, $error->getMessage());
    }
    $mappedId = (string) $db->get_var("SELECT live_id FROM `{$map}` WHERE original_id=1");
    $digest = hash_hmac('sha256', $id . ':mapping:1:' . $mappedId, wp_salt('auth'));
    $db->query($db->prepare("UPDATE `{$map}` SET digest=%s WHERE original_id=1", $digest));
    $db->query("UPDATE `{$marker}` SET remap_high_water=0");
    try {
        $remap->prepare();
        throw new RuntimeException('A tampered checkpoint was accepted.');
    } catch (RuntimeException $error) {
        remapAssert(strpos($error->getMessage(), 'checkpoint is invalid') !== false, $error->getMessage());
    }
    $db->query("UPDATE `{$marker}` SET remap_high_water=2");
    $db->query("UPDATE `{$live}` l JOIN `{$map}` m ON l.id=m.live_id SET l.value='changed' WHERE m.original_id=1");
    try {
        $remap->verifyExisting($rows);
        throw new RuntimeException('A changed mapped event was accepted.');
    } catch (RuntimeException $error) {
        remapAssert(strpos($error->getMessage(), 'changed or disappeared') !== false, $error->getMessage());
    }
    $db->query("UPDATE `{$live}` l JOIN `{$map}` m ON l.id=m.live_id SET l.value='old event' WHERE m.original_id=1");
    $db->query("DELETE FROM `{$map}` WHERE original_id=1");
    try {
        $remap->verifyExisting($rows);
        throw new RuntimeException('A missing identity mapping was accepted.');
    } catch (RuntimeException $error) {
        remapAssert(strpos($error->getMessage(), 'mapping is missing') !== false, $error->getMessage());
    }
    $db->query("DROP TABLE `{$map}`");
    try {
        $remap->prepare();
        throw new RuntimeException('A missing initialized mapping was accepted.');
    } catch (RuntimeException $error) {
        remapAssert(strpos($error->getMessage(), 'missing') !== false, $error->getMessage());
    }
    echo "Visitor event remap integration passed.\n";
} finally {
    foreach (array_reverse($created) as $table) {
        $db->query("DROP TABLE IF EXISTS `{$table}`");
    }
}
