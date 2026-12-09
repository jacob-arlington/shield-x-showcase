<?php
declare(strict_types=1);
require dirname(__DIR__) . '/bootstrap.php';
define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
if (count($argv) !== 3 || preg_match('~^/tmp/shieldx-setup-lock-[a-f0-9]{16}$~D', $argv[1]) !== 1
    || preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $argv[2]) !== 1) {
    throw new RuntimeException('Only a disposable setup lock fixture is supported.');
}
$journal = new \ShieldX\Maintenance\SetupScopeJournal(new \ShieldX\Storage\FileStorage($argv[1]), 'test-key');
$journal->withTargetedOperationLock($argv[2], static function (): void {
    echo "locked\n";
    flush();
    fgets(STDIN);
});
