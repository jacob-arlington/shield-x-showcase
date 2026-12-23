<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\Plugin;
use ShieldX\Core\RequestCache;
use ShieldX\Security\AuditLogger;
use ShieldX\Storage\FileStorage;

final class NormalVisitTest extends TestCase
{
    /** @var string */
    private $storageDir;

    protected function setUp(): void
    {
        $this->storageDir = sys_get_temp_dir() . '/shieldx-normal-visit-' . bin2hex(random_bytes(8));
        $GLOBALS['shieldx_test_options'] = [];
        RequestCache::clear();
    }

    protected function tearDown(): void
    {
        (new FileStorage($this->storageDir))->remove();
        FileStorage::clearRuntimeCache();
        RequestCache::clear();
        unset($GLOBALS['shieldx_test_options']);
    }

    public function testRecordsEveryEligiblePublicPageView(): void
    {
        [$plugin, $logger, $storage] = $this->pluginWithAuditLogger();
        $recordVisit = new \ReflectionMethod(Plugin::class, 'recordNormalVisit');
        if (PHP_VERSION_ID < 80100) {
            $recordVisit->setAccessible(true);
        }

        for ($index = 1; $index <= 40; $index++) {
            $recordVisit->invoke($plugin, [
                'method' => 'GET',
                'uri' => '/normal-visit-' . $index,
                'path' => '/normal-visit-' . $index,
                'ip' => '203.0.113.' . $index,
                'browser' => 'Unit test',
            ]);
        }

        $logger->flush();
        $contents = (string) file_get_contents($storage->logFile());

        self::assertSame(40, substr_count($contents, '"event":"visit.page"'));
    }

    public function testDoesNotRecordAdminOrStaticRequests(): void
    {
        [$plugin, $logger, $storage] = $this->pluginWithAuditLogger();
        $recordVisit = new \ReflectionMethod(Plugin::class, 'recordNormalVisit');
        if (PHP_VERSION_ID < 80100) {
            $recordVisit->setAccessible(true);
        }

        foreach (['/wp-admin/admin.php?page=shield-x', '/assets/site.css'] as $uri) {
            $recordVisit->invoke($plugin, [
                'method' => 'GET',
                'uri' => $uri,
                'path' => strtok($uri, '?'),
                'ip' => '203.0.113.42',
                'browser' => 'Unit test',
            ]);
        }

        $logger->flush();

        self::assertFileDoesNotExist($storage->logFile());
    }

    /**
     * @return array{0:Plugin,1:AuditLogger,2:FileStorage}
     */
    private function pluginWithAuditLogger(): array
    {
        $storage = new FileStorage($this->storageDir);
        $logger = new AuditLogger($storage);
        $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();

        foreach (['storage' => $storage, 'logger' => $logger] as $property => $value) {
            $reflection = new \ReflectionProperty(Plugin::class, $property);
            if (PHP_VERSION_ID < 80100) {
                $reflection->setAccessible(true);
            }
            $reflection->setValue($plugin, $value);
        }

        return [$plugin, $logger, $storage];
    }
}
