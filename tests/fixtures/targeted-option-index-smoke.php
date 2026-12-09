<?php
declare(strict_types=1);
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== 'shieldx_cas_verify' || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('A disposable test database is required.');
}
global $wpdb;
$suffix = bin2hex(random_bytes(8));
$table = 'shieldx_option_index_' . $suffix;
$base = '/tmp/shieldx-option-index-' . $suffix;
$created = false;
try {
    if ($wpdb->query("CREATE TABLE `{$table}` (option_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, option_name VARCHAR(191) NOT NULL UNIQUE, option_value LONGTEXT NOT NULL, autoload VARCHAR(20) NOT NULL) ENGINE=InnoDB") === false) {
        throw new RuntimeException('Could not create disposable index table.');
    }
    $created = true;
    $storage = new \ShieldX\Storage\FileStorage($base . '/storage');
    $storage->ensure();
    $siteSource = static function (): string { return 'https://fixture.invalid/'; };
    $key = 'fixture-index-key';
    $site = hash_hmac('sha256', 'targeted-options-site|' . $siteSource(), $key);
    $fakeDb = clone $wpdb; $fakeDb->options = $table;
    $index = new \ShieldX\Maintenance\TargetedOptionIndex($fakeDb, $key, $site);
    $journal = new \ShieldX\Maintenance\TargetedOptionJournal($storage, $key, static function (): bool { return false; }, $siteSource, $index);
    $targets = [['option' => 'shieldx_rate_limit_settings', 'path' => ['request_limit'],
        'before' => ['exists' => true, 'value' => 120], 'after' => ['exists' => true, 'value' => 121]]];
    $ids = [];
    foreach (range(1, 3) as $unused) { $ids[] = $journal->create('pre_hardening_save', $targets); }
    $first = $journal->catalog(null, 2);
    $second = $journal->catalog($first[1]['restore_id'], 2);
    $found = array_column(array_merge($first, $second), 'restore_id');
    sort($ids); sort($found);
    if (count($first) !== 2 || count($second) !== 1 || $ids !== $found) { throw new RuntimeException('The option index pagination lost a receipt.'); }
    $receipt = $storage->baseDir() . '/restore-points/targeted-options/' . $ids[0] . '/options.receipt';
    if (!rename($receipt, $receipt . '.fixture')) { throw new RuntimeException('Could not simulate a missing receipt.'); }
    try {
        $listing = $journal->catalog(null, 3);
        $missing = array_values(array_filter($listing, static function ($item) use ($ids): bool { return $item['restore_id'] === $ids[0]; }));
        if (count($missing) !== 1 || $missing[0]['status'] !== 'unavailable') { throw new RuntimeException('A missing indexed receipt was hidden.'); }
    } finally { rename($receipt . '.fixture', $receipt); }
    $name = 'shieldx_targeted_option_' . $ids[0];
    $export = $journal->exportReceipt($ids[0]);
    if ($wpdb->delete($table, ['option_name' => $name], ['%s']) !== 1) { throw new RuntimeException('Could not prepare remote import simulation.'); }
    $importStorage = new \ShieldX\Storage\FileStorage($base . '/import-storage');
    $importStorage->ensure();
    $importJournal = new \ShieldX\Maintenance\TargetedOptionJournal($importStorage, $key, static function (): bool { return false; }, $siteSource, $index);
    $importJournal->importReceipt($ids[0], $export['generation'], $export['sha256'], $export['receipt']);
    if (!in_array($ids[0], $index->page(null, 3), true)) { throw new RuntimeException('Remote import did not repopulate the index.'); }
    $wpdb->update($table, ['option_value' => 'forged'], ['option_name' => $name]);
    try { $journal->catalog(null, 3); throw new RuntimeException('A forged option index entry was accepted.'); }
    catch (RuntimeException $error) { if (strpos($error->getMessage(), 'authentication') === false) { throw $error; } }
    if ($wpdb->query("DROP TABLE `{$table}`") === false) { throw new RuntimeException('Could not remove disposable index table.'); }
    $created = false; $fakeDb->suppress_errors(true);
    try { $journal->create('pre_hardening_save', $targets); throw new RuntimeException('A failed index was accepted.'); }
    catch (RuntimeException $error) { if (strpos($error->getMessage(), 'index') === false) { throw $error; } }
    echo "PASS settings receipt index pagination, missing receipt visibility, tamper rejection and index failure\n";
} finally {
    if ($created && $wpdb->query("DROP TABLE `{$table}`") === false) { throw new RuntimeException('Could not remove disposable index table.'); }
    if (isset($importStorage)) { $importStorage->remove(); }
    if (isset($storage)) { $storage->remove(); }
    @rmdir($base);
}
