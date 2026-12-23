<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Support\PrivateStoragePath;

final class PrivateStoragePathTest extends TestCase
{
    private $root;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/shieldx-private-path-' . bin2hex(random_bytes(8));
        mkdir($this->root . '/served/wordpress', 0700, true);
        mkdir($this->root . '/served/private', 0700, true);
        mkdir($this->root . '/private', 0700, true);
    }

    protected function tearDown(): void
    {
        rmdir($this->root . '/served/wordpress');
        rmdir($this->root . '/served/private');
        rmdir($this->root . '/served');
        rmdir($this->root . '/private');
        rmdir($this->root);
    }

    public function testRejectsPublicSiblingOfWordPressAndUnknownRoots(): void
    {
        PrivateStoragePath::assertOutsideServedRoot($this->root . '/private', $this->root . '/served');
        foreach ([
            [$this->root . '/served/private', $this->root . '/served', $this->root . '/served/wordpress'],
            [$this->root . '/private', $this->root . '/missing', $this->root . '/served/wordpress'],
            [$this->root . '/served/wordpress', $this->root . '/private', $this->root . '/served/wordpress'],
        ] as [$path, $served, $wordpress]) {
            try {
                PrivateStoragePath::assertOutsideServedRoot($path, $served, $wordpress);
                self::fail('Unverified or publicly served storage must not be accepted.');
            } catch (\RuntimeException $error) {
                self::assertNotSame('', $error->getMessage());
            }
        }
    }
}
