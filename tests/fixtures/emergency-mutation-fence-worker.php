<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

$fence = new \ShieldX\Maintenance\TargetedMutationFence(
    new \ShieldX\Storage\FileStorage($argv[1] . '/storage'),
    $argv[1] . '/site',
    'emergency-test',
    'test-key'
);
$fence->beginEmergencyMutation('job-20261201-120001-' . str_repeat('c', 32), str_repeat('d', 64));
