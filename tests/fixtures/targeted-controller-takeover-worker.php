<?php
declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

$journal = new \ShieldX\Maintenance\TargetedOptionJournal(new \ShieldX\Storage\FileStorage($argv[1]), 'test-secret');
try {
    $journal->takeOverRemoteController($argv[2], 43);
    fwrite(STDERR, "Takeover unexpectedly succeeded.\n");
    exit(1);
} catch (\RuntimeException $error) {
    if (strpos($error->getMessage(), 'busy') === false) { fwrite(STDERR, $error->getMessage()); exit(1); }
    echo "blocked\n";
}
