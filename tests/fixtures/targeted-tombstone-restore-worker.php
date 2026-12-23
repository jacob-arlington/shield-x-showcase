<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Storage\FileStorage;

$journal = new TargetedOptionJournal(new FileStorage($argv[1]), 'test-secret');
try {
    $journal->beginRestore($argv[2], str_repeat('a', 32), []);
    fwrite(STDERR, "Restore unexpectedly began.\n");
    exit(1);
} catch (RuntimeException $error) {
    if (strpos($error->getMessage(), 'reserved for remote deletion') === false) {
        fwrite(STDERR, $error->getMessage());
        exit(1);
    }
    echo "blocked\n";
}
