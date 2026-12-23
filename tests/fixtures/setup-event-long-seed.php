<?php
// Run only on the disposable Docker site created for this test.
if (get_option('blogname') !== 'SHIELD-X long export test') {
    throw new RuntimeException('The isolated long-export site is required.');
}
global $wpdb;
$table = $wpdb->prefix . 'shieldx_user_events';
$sql = "INSERT INTO `{$table}` (visitor_id, ip, method, uri, path, visited_at) VALUES ('seed', '127.0.0.1', 'GET', '/long-test', '/long-test', UTC_TIMESTAMP())";
if ($wpdb->query($sql) !== 1) {
    throw new RuntimeException('Could not seed visitor events.');
}
for ($i = 0; $i < 14; $i++) {
    $sql = "INSERT INTO `{$table}` (visitor_id, ip, method, uri, path, visited_at) SELECT visitor_id, ip, method, uri, path, visited_at FROM `{$table}`";
    if ($wpdb->query($sql) === false) {
        throw new RuntimeException('Could not expand visitor events.');
    }
}
\ShieldX\Maintenance\RestorePointSettings::fromWordPress()->save(['enabled' => true, 'include_database' => true]);
\ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => 'local']);
echo wp_json_encode(['seeded' => (int) $wpdb->get_var("SELECT COUNT(*) FROM `{$table}`")]) . "\n";
