<?php
declare(strict_types=1);
define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
require dirname(__DIR__) . '/bootstrap.php';
$base = (string) ($argv[1] ?? '');
if ($base === '' || !is_dir($base . '/site') || !is_dir($base . '/storage')) { throw new RuntimeException('Fixture paths are unavailable.'); }
$manager = new \ShieldX\Maintenance\FileShadowCopyManager(new \ShieldX\Storage\FileStorage($base . '/storage'), $base . '/site');
$manager->beginIndexBatch();
echo "locked\n";
fflush(STDOUT);
fgets(STDIN);
$manager->commitIndexBatch();
echo "released\n";
