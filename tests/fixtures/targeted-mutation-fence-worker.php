<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Storage\FileStorage;

if (count($argv) !== 5 || !preg_match('/^\/tmp\/shieldx-fence-test-[a-f0-9]{16}$/D', $argv[1]) || !is_numeric($argv[4])) {
    throw new RuntimeException('Invalid disposable fence test fixture arguments.');
}
$fence = new TargetedMutationFence(new FileStorage($argv[1] . '/storage'), $argv[1] . '/site', $argv[2], $argv[3]);
$epochs = [];
for ($index = 0; $index < (int) $argv[4]; $index++) {
    for ($attempt = 0; ; $attempt++) {
        try {
            $epochs[] = $fence->withMutation(static function (array $state): int { return $state['epoch']; });
            break;
        } catch (RuntimeException $error) {
            if ($attempt >= 1000 || strpos($error->getMessage(), 'busy') === false) {
                throw $error;
            }
            usleep(2000);
        }
    }
}
echo json_encode($epochs);
