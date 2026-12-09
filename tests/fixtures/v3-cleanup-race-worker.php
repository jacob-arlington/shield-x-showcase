<?php

declare(strict_types=1);

require dirname(__DIR__) . '/bootstrap.php';

use ShieldX\Maintenance\ArchivePinRegistry;
use ShieldX\Storage\FileStorage;

$base = $argv[1] ?? '';
$backup = $argv[2] ?? '';
if ($base === '' || !is_dir($base . '/site') || preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $backup) !== 1) {
    throw new RuntimeException('Invalid isolated cleanup race fixture.');
}
$_SERVER['DOCUMENT_ROOT'] = $base . '/site';
$pins = new ArchivePinRegistry(new FileStorage($base . '/storage'), wp_salt('auth'));
$pins->withExclusiveLock(static function (ArchivePinRegistry $locked) use ($base, $backup): void {
    $locked->pin($backup, str_repeat('d', 32), 'restore');
    file_put_contents($base . '/worker-ready', 'ready');
    $deadline = microtime(true) + 10;
    while (!is_file($base . '/worker-release') && microtime(true) < $deadline) { usleep(20000); }
    if (!is_file($base . '/worker-release')) { throw new RuntimeException('Fixture release timed out.'); }
});
