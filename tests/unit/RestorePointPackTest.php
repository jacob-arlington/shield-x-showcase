<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\RecoveryStatusMemory;
use ShieldX\Maintenance\RestorePointPack;

final class RestorePointPackTest extends TestCase
{
    /** @var string */
    private $dir = '';

    protected function setUp(): void
    {
        $this->dir = str_replace('\\', '/', sys_get_temp_dir()) . '/shieldx-pack-' . bin2hex(random_bytes(6));
        mkdir($this->dir . '/out', 0700, true);
    }

    protected function tearDown(): void
    {
        $items = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($items as $item) {
            $item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
        }
        rmdir($this->dir);
    }

    /** @return array<string,array{path:string,size:int}> */
    private function files(array $contents): array
    {
        $files = [];
        foreach ($contents as $relative => $body) {
            $path = $this->dir . '/' . md5((string) $relative);
            file_put_contents($path, $body);
            $files[$relative] = ['path' => $path, 'size' => strlen($body)];
        }

        return $files;
    }

    public function testPlanIsStableAndBounded(): void
    {
        $files = [];
        for ($i = 0; $i < 4100; ++$i) {
            $files['files/' . $i . '.txt'] = ['path' => 'x', 'size' => $i < 10 ? 8000000 : 10];
        }
        $packs = RestorePointPack::plan($files);
        self::assertSame($packs, RestorePointPack::plan(array_reverse($files, true)));
        self::assertSame(4100, array_sum(array_map('count', $packs)));
        foreach ($packs as $pack) {
            self::assertLessThanOrEqual(2000, count($pack));
            self::assertLessThanOrEqual(16777216, array_sum(array_column($pack, 'size')));
        }
    }

    public function testNamesThatAZipReaderCouldChangeAreSentAlone(): void
    {
        foreach (["files/a:b.txt", "files/a\nb.txt", "files/\xE9t\xE9.txt", 'files/' . str_repeat('a', 1100), str_repeat('d/', 40) . 'a.txt', '../a.txt', 'files/../a', '/a.txt', 'files//a', 'manifest.json'] as $name) {
            self::assertFalse(RestorePointPack::accepts($name, 10), $name);
        }
        self::assertFalse(RestorePointPack::accepts('files/a.txt', 8388609));
        self::assertTrue(RestorePointPack::accepts("files/caf\xC3\xA9 \xE6\x97\xA5.txt", 0));
        self::assertTrue(RestorePointPack::accepts('files/.htaccess', 8388608));
    }

    public function testContentSurvivesAndEveryChangeIsRefused(): void
    {
        $contents = ['files/empty.txt' => '', "files/caf\xC3\xA9.css" => 'a{}', 'files/bin' => random_bytes(200000), 'files/.htaccess' => 'Deny'];
        $files = $this->files($contents);
        $name = RestorePointPack::name(1, $files);
        self::assertTrue(RestorePointPack::isName($name));
        $path = $this->dir . '/pack.zip';
        self::assertTrue(RestorePointPack::write($path, $name, $files));
        $target = function (string $relative): string {
            return $this->dir . '/out/' . md5($relative);
        };
        self::assertTrue(RestorePointPack::read($path, $name, $target));
        foreach ($contents as $relative => $body) {
            self::assertSame($body, file_get_contents($target($relative)));
        }

        // Another file list, another content or a compressed copy does not fit the name.
        self::assertFalse(RestorePointPack::read($path, RestorePointPack::name(1, array_slice($files, 0, 3, true)), null));
        $damaged = (string) file_get_contents($path);
        $damaged[(int) strpos($damaged, 'a{}')] = 'b';
        file_put_contents($this->dir . '/damaged.zip', $damaged);
        self::assertFalse(RestorePointPack::read($this->dir . '/damaged.zip', $name, null));
        file_put_contents($this->dir . '/short.zip', substr($damaged, 0, -30));
        self::assertFalse(RestorePointPack::read($this->dir . '/short.zip', $name, null));
        $zip = new \ZipArchive();
        $zip->open($this->dir . '/deflated.zip', \ZipArchive::CREATE);
        foreach ($contents as $relative => $body) {
            $zip->addFromString((string) $relative, $body . str_repeat(' ', 5000));
        }
        $zip->close();
        self::assertFalse(RestorePointPack::read($this->dir . '/deflated.zip', $name, null));

        // A file that changes between the name and the pack.
        file_put_contents($files['files/.htaccess']['path'], 'Live');
        self::assertFalse(RestorePointPack::write($path, $name, $files));
        self::assertNotSame($name, RestorePointPack::name(1, $files));
        unlink($files['files/.htaccess']['path']);
        self::assertFalse(@RestorePointPack::write($path, $name, $files));
    }

    public function testStatusMemoryNeedsTheSameStateAndExpires(): void
    {
        $GLOBALS['shieldx_test_options'] = $GLOBALS['shieldx_test_options'] ?? [];
        $runs = 0;
        $result = true;
        $check = static function () use (&$runs, &$result): bool {
            ++$runs;
            return $result;
        };
        $key = 'local|' . bin2hex(random_bytes(6));
        self::assertTrue(RecoveryStatusMemory::remember($key, 'one', $check));
        self::assertTrue(RecoveryStatusMemory::remember($key, 'one', $check));
        self::assertSame(1, $runs);
        $result = false;
        self::assertFalse(RecoveryStatusMemory::remember($key, 'two', $check));
        self::assertFalse(RecoveryStatusMemory::remember($key, 'two', $check));
        self::assertSame(2, $runs);
        $records = get_option('shieldx_recovery_status_memory');
        $records[hash('sha256', $key)]['time'] -= 601;
        update_option('shieldx_recovery_status_memory', $records);
        $result = true;
        self::assertTrue(RecoveryStatusMemory::remember($key, 'two', $check));
        $records = get_option('shieldx_recovery_status_memory');
        $records[hash('sha256', $key)]['time'] -= 12 * 3600 + 1;
        update_option('shieldx_recovery_status_memory', $records);
        self::assertTrue(RecoveryStatusMemory::remember($key, 'two', $check));
        self::assertSame(4, $runs);
    }
}
