<?php
declare(strict_types=1);
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== 'shieldx_cas_verify' || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('A disposable test database is required.');
}
global $wpdb;
$suffix = bin2hex(random_bytes(8));
$table = 'shieldx_file_index_' . $suffix;
$base = '/tmp/shieldx-file-index-' . $suffix;
$ids = [];
$created = false;
try {
    if ($wpdb->query("CREATE TABLE `{$table}` (option_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, option_name VARCHAR(191) NOT NULL UNIQUE, option_value LONGTEXT NOT NULL, autoload VARCHAR(20) NOT NULL) ENGINE=InnoDB") === false) {
        throw new RuntimeException('Could not create disposable index table.');
    }
    $created = true;
    if (!mkdir($base . '/site', 0700, true)) { throw new RuntimeException('Could not create test root.'); }
    $storage = new \ShieldX\Storage\FileStorage($base . '/storage');
    $storage->ensure();
    $fakeDb = clone $wpdb;
    $fakeDb->options = $table;
    $catalog = new \ShieldX\Maintenance\TargetedFileCatalog($fakeDb, 'test-key', hash('sha256', 'test-site'));
    $snapshots = new \ShieldX\Maintenance\TargetedFileSnapshot($storage, $base . '/site', 'test-key', $base . '/site', $catalog);
    foreach (['one.php', 'two.php', 'three.php'] as $file) {
        file_put_contents($base . '/site/' . $file, 'prior ' . $file);
        $result = $snapshots->start($file);
        $ids[] = $result['id'];
        while ($result['status'] !== 'ready') { $result = $snapshots->step($result['id']); }
        $catalog->requireRegistered($result['id']);
    }
    $page = $catalog->page($snapshots, '', 2);
    if (count($page['items']) !== 2 || $page['next_cursor'] === '') { throw new RuntimeException('The first catalog page is invalid.'); }
    $next = $catalog->page($snapshots, $page['next_cursor'], 2);
    if (count($next['items']) !== 1 || $next['next_cursor'] !== '') { throw new RuntimeException('The second catalog page is invalid.'); }
    $found = array_column(array_merge($page['items'], $next['items']), 'id');
    sort($ids); sort($found);
    if ($ids !== $found) { throw new RuntimeException('The catalog lost or duplicated a snapshot.'); }
    $receiptDir = $storage->baseDir() . '/restore-points/targeted-files/' . $ids[0];
    if (!rename($receiptDir, $receiptDir . '.fixture')) { throw new RuntimeException('Could not simulate a missing snapshot.'); }
    try {
        $listing = $catalog->page($snapshots, '', 3);
        $missing = array_values(array_filter($listing['items'], static function (array $item) use ($ids): bool { return $item['id'] === $ids[0]; }));
        if (count($listing['items']) !== 3 || count($missing) !== 1 || $missing[0]['status'] !== 'unavailable'
            || $missing[0]['operation_status'] !== '') {
            throw new RuntimeException('An unavailable snapshot should not hide other backups or offer a restore.');
        }
    } finally {
        if (!rename($receiptDir . '.fixture', $receiptDir)) { throw new RuntimeException('Could not restore the test snapshot.'); }
    }
    $name = 'shieldx_targeted_file_' . $ids[0];
    $wpdb->update($table, ['option_value' => 'forged'], ['option_name' => $name]);
    try { $catalog->requireRegistered($ids[0]); throw new RuntimeException('A forged catalog entry was accepted.'); }
    catch (RuntimeException $error) { if (strpos($error->getMessage(), 'authentication') === false) { throw $error; } }
    if ($wpdb->query("DROP TABLE `{$table}`") === false) { throw new RuntimeException('Could not remove disposable index table.'); }
    $created = false;
    $fakeDb->suppress_errors(true);
    file_put_contents($base . '/site/four.php', 'unchanged');
    try { $snapshots->start('four.php'); throw new RuntimeException('An unavailable index was accepted.'); }
    catch (RuntimeException $error) { if (strpos($error->getMessage(), 'catalog') === false) { throw $error; } }
    if (file_get_contents($base . '/site/four.php') !== 'unchanged') { throw new RuntimeException('A failed catalog write changed the target.'); }
    echo "PASS file catalog pagination, scoped records, forged-entry rejection, and failed-index safety\n";
} finally {
    if ($created && $wpdb->query("DROP TABLE `{$table}`") === false) { throw new RuntimeException('Could not remove disposable index table.'); }
    if (isset($storage)) { $storage->remove(); }
    foreach (['one.php', 'two.php', 'three.php', 'four.php'] as $file) { if (is_file($base . '/site/' . $file)) { unlink($base . '/site/' . $file); } }
    @rmdir($base . '/site');
    @rmdir($base);
}
