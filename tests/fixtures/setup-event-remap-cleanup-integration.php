<?php

declare(strict_types=1);

// Run only in a disposable WordPress database.
require '/var/www/html/wp-load.php';
require_once WP_PLUGIN_DIR . '/xerotact-shield-x-security/includes/Maintenance/SetupDatabaseSnapshot.php';

$db = new wpdb(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
$db->prefix = 'sxcleanup_' . bin2hex(random_bytes(5)) . '_';
$db->options = $db->prefix . 'options';
$created = [];

function cleanupAssert(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function cleanupNames($db, string $restoreId): array
{
    $suffix = substr(hash('sha256', $db->prefix . ':' . $restoreId), 0, 32);
    return ['sxsetup_e_' . $suffix, 'sxsetup_n_' . $suffix, 'sxsetup_r_' . $suffix,
        'sxsetup_p_' . $suffix, 'sxsetup_i_' . $suffix, 'sxsetup_m_' . $suffix];
}

function cleanupExists($db, string $table): bool
{
    return (string) $db->get_var($db->prepare('SHOW TABLES LIKE %s', $db->esc_like($table))) === $table;
}

try {
    $id = 'restore-20261122-123456-' . bin2hex(random_bytes(16));
    $names = cleanupNames($db, $id);
    foreach ($names as $name) {
        cleanupAssert(!cleanupExists($db, $name), 'Probe table already exists.');
    }
    foreach (array_slice($names, 0, 5) as $name) {
        cleanupAssert($db->query("CREATE TABLE `{$name}` (id bigint unsigned NOT NULL PRIMARY KEY) ENGINE=InnoDB") !== false, $db->last_error);
        $created[] = $name;
    }
    $marker = $names[5];
    cleanupAssert($db->query("CREATE TABLE `{$marker}` (restore_id varchar(96) NOT NULL PRIMARY KEY, state varchar(16) NOT NULL, backup_id varchar(96) NOT NULL DEFAULT '', rehydrate_state varchar(16) NOT NULL DEFAULT '', page_cursor bigint NOT NULL DEFAULT 0, rows_imported bigint NOT NULL DEFAULT 0, merge_page bigint NOT NULL DEFAULT 0, merge_cursor bigint NOT NULL DEFAULT 0, merge_rows bigint NOT NULL DEFAULT 0, merge_done tinyint NOT NULL DEFAULT 0) ENGINE=InnoDB") !== false, $db->last_error);
    $created[] = $marker;
    cleanupAssert($db->query($db->prepare("INSERT INTO `{$marker}` (restore_id,state) VALUES (%s,'captured')", $id)) === 1, $db->last_error);
    $snapshot = new \ShieldX\Maintenance\SetupDatabaseSnapshot($db);
    $snapshot->deleteEventStage($id, true);
    foreach (array_slice($names, 0, 4) as $name) {
        cleanupAssert(!cleanupExists($db, $name), 'Temporary stage was not removed.');
    }
    cleanupAssert(cleanupExists($db, $names[4]) && cleanupExists($db, $marker), 'Remote retention lost the identity receipt.');
    cleanupAssert($db->get_var("SELECT state FROM `{$marker}`") === 'released', 'The retained marker was not released.');
    $snapshot->deleteEventStage($id);
    cleanupAssert(!cleanupExists($db, $names[4]) && !cleanupExists($db, $marker), 'Final deletion retained the identity receipt.');

    $purgeId = 'restore-20261122-123457-' . bin2hex(random_bytes(16));
    $purgeNames = cleanupNames($db, $purgeId);
    $purgeMap = $purgeNames[4];
    $purgeMarker = $purgeNames[5];
    cleanupAssert(!cleanupExists($db, $purgeMap) && !cleanupExists($db, $purgeMarker), 'Purge probe already exists.');
    cleanupAssert($db->query("CREATE TABLE `{$purgeMap}` (id bigint unsigned NOT NULL PRIMARY KEY) ENGINE=InnoDB") !== false, $db->last_error);
    $created[] = $purgeMap;
    cleanupAssert($db->query("CREATE TABLE `{$purgeMarker}` (restore_id varchar(96) NOT NULL PRIMARY KEY, state varchar(16) NOT NULL) ENGINE=InnoDB") !== false, $db->last_error);
    $created[] = $purgeMarker;
    cleanupAssert($db->query($db->prepare("INSERT INTO `{$purgeMarker}` VALUES (%s,'released')", $purgeId)) === 1, $db->last_error);
    cleanupAssert($snapshot->purgeOwnedEventStages() >= 1, 'Purge did not find the owned marker.');
    cleanupAssert(!cleanupExists($db, $purgeMap) && !cleanupExists($db, $purgeMarker), 'Data purge retained the identity receipt.');
    echo "Visitor event remap cleanup integration passed.\n";
} finally {
    foreach (array_reverse($created) as $table) {
        $db->query("DROP TABLE IF EXISTS `{$table}`");
    }
}
