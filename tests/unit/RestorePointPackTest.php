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
        self::assertSame(filesize($path), array_sum(array_column($files, 'size')) + RestorePointPack::overhead([$files]));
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

    /** One request checks. The others do not wait for it and do not repeat it. */
    public function testPageStatusRunsOneCheckAtATime(): void
    {
        $GLOBALS['shieldx_test_options'] = $GLOBALS['shieldx_test_options'] ?? [];
        $before = $GLOBALS['wpdb'] ?? null;
        $GLOBALS['wpdb'] = new class {
            /** @var string */
            public $options = 'wp_options';
            /** @var string */
            public $last_error = '';
            /** @var string */
            public $free = '1';
            /** @var array<int,string> */
            public $calls = [];
            public function prepare(string $sql, string $name): string
            {
                return str_replace('%s', $name, $sql);
            }
            public function get_var(string $sql): string
            {
                $this->calls[] = $sql;
                return $this->free;
            }
        };
        $runs = 0;
        $check = static function () use (&$runs): bool {
            ++$runs;
            return true;
        };
        $key = 'local|' . bin2hex(random_bytes(6));
        $id = hash('sha256', $key);
        $age = static function (string $field, int $seconds) use ($id): void {
            $records = get_option(RecoveryStatusMemory::OPTION);
            $records[$id][$field] = time() - $seconds;
            update_option(RecoveryStatusMemory::OPTION, $records);
        };
        try {
            self::assertFalse(RecoveryStatusMemory::status($key, '', $check));
            $GLOBALS['wpdb']->free = '0';
            self::assertNull(RecoveryStatusMemory::status($key, 'one', $check));
            self::assertSame(0, $runs);
            $GLOBALS['wpdb']->free = '1';
            $GLOBALS['wpdb']->calls = [];
            self::assertTrue(RecoveryStatusMemory::status($key, 'one', $check));
            self::assertTrue(RecoveryStatusMemory::status($key, 'one', $check));
            self::assertSame(1, $runs);
            self::assertCount(2, $GLOBALS['wpdb']->calls);
            self::assertStringContainsString('GET_LOCK(shieldx_check_', $GLOBALS['wpdb']->calls[0]);
            self::assertStringContainsString('RELEASE_LOCK(shieldx_check_', $GLOBALS['wpdb']->calls[1]);
            // An expired result stays visible while another request checks again.
            $age('time', 12 * 3600 + 1);
            $GLOBALS['wpdb']->free = '0';
            self::assertTrue(RecoveryStatusMemory::status($key, 'one', $check));
            $age('time', 7 * 86400 + 1);
            self::assertNull(RecoveryStatusMemory::status($key, 'one', $check));
            // Another state never shows the old result.
            self::assertNull(RecoveryStatusMemory::status($key, 'two', $check));
            // The server stopped a check. The next page does not start it again at once.
            $GLOBALS['wpdb']->free = '1';
            $age('started', 5);
            self::assertNull(RecoveryStatusMemory::status($key, 'one', $check));
            self::assertSame(1, $runs);
            $age('started', 601);
            self::assertTrue(RecoveryStatusMemory::status($key, 'one', $check));
            self::assertSame(2, $runs);
        } finally {
            $GLOBALS['wpdb'] = $before;
        }
    }

    /** A check that the server always stops must not say "checking" for days, and must not run with every page. */
    public function testPageStatusGivesUpAfterThreeStoppedChecks(): void
    {
        $GLOBALS['shieldx_test_options'] = $GLOBALS['shieldx_test_options'] ?? [];
        $key = 'local|' . bin2hex(random_bytes(6));
        $id = hash('sha256', $key);
        $started = 0;
        $stopped = static function () use (&$started): bool {
            ++$started;
            throw new \RuntimeException('The server stopped the check.');
        };
        $later = static function (int $seconds) use ($id): void {
            $records = get_option(RecoveryStatusMemory::OPTION);
            $records[$id]['started'] = time() - $seconds;
            update_option(RecoveryStatusMemory::OPTION, $records);
        };
        for ($attempt = 1; $attempt <= 3; $attempt++) {
            try {
                RecoveryStatusMemory::status($key, 'one', $stopped);
                self::fail('The check did not run.');
            } catch (\RuntimeException $error) {
                self::assertSame('The server stopped the check.', $error->getMessage());
            }
            self::assertNull(RecoveryStatusMemory::status($key, 'one', $stopped));
            $later(601);
        }
        self::assertFalse(RecoveryStatusMemory::status($key, 'one', $stopped));
        self::assertSame(3, $started);
        // It still tries again later, and one complete check ends this state.
        $later(12 * 3600 + 1);
        self::assertTrue(RecoveryStatusMemory::status($key, 'one', static function (): bool { return true; }));
        self::assertArrayNotHasKey('attempts', get_option(RecoveryStatusMemory::OPTION)[$id]);
    }

    /** A slow check must not replace the result of a complete check that finished in the meantime. */
    public function testSlowCheckKeepsANewerResult(): void
    {
        $GLOBALS['shieldx_test_options'] = $GLOBALS['shieldx_test_options'] ?? [];
        $key = 'local|' . bin2hex(random_bytes(6));
        $result = RecoveryStatusMemory::checkOnce($key, 'one', static function () use ($key): bool {
            RecoveryStatusMemory::store($key, 'one', false);
            return true;
        });
        self::assertFalse($result);
        self::assertFalse(RecoveryStatusMemory::status($key, 'one', static function (): bool { return true; }));
    }


    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testPageStatusChecksAfterTheResponse(): void
    {
        $GLOBALS['shieldx_test_options'] = $GLOBALS['shieldx_test_options'] ?? [];
        $GLOBALS['shieldx_test_order'] = [];
        if (!function_exists('wp_ob_end_flush_all')) {
            eval('function wp_ob_end_flush_all() { $GLOBALS["shieldx_test_order"][] = "flush"; }');
        }
        eval('function fastcgi_finish_request() { $GLOBALS["shieldx_test_order"][] = "sent"; return true; }');
        $check = static function (): bool {
            $GLOBALS['shieldx_test_order'][] = 'check';
            return true;
        };
        self::assertNull(RecoveryStatusMemory::status('local|a', 'one', $check));
        self::assertNull(RecoveryStatusMemory::status('local|a', 'one', $check));
        self::assertSame([], $GLOBALS['shieldx_test_order']);
        RecoveryStatusMemory::runQueue();
        self::assertSame(['flush', 'sent', 'check'], $GLOBALS['shieldx_test_order']);
        self::assertTrue(RecoveryStatusMemory::status('local|a', 'one', $check));
        RecoveryStatusMemory::runQueue();
        self::assertCount(3, $GLOBALS['shieldx_test_order']);
    }
}
