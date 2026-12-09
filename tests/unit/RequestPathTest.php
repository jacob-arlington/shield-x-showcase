<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Support\RequestPath;

final class RequestPathTest extends TestCase
{
    public function testDecodeTwiceStopsAfterTwoPasses(): void
    {
        self::assertSame('/wp-admin/admin.php', RequestPath::decodeTwice('/wp-admin%2Fadmin.php'));
        self::assertSame('/wp-admin/admin.php', RequestPath::decodeTwice('/wp-admin%252Fadmin.php'));
        self::assertSame('/wp-admin%2Fadmin.php', RequestPath::decodeTwice('/wp-admin%25252Fadmin.php'));
    }

    public function testExecutablePathInfoIsReducedToTheScriptPath(): void
    {
        self::assertSame(
            '/wp-content/uploads/shell.php',
            RequestPath::stripExecutablePathInfo('/wp-content/uploads/shell.php/x.jpg')
        );
        self::assertSame(
            '/wp-content/uploads/shell.php',
            RequestPath::stripExecutablePathInfo(
                RequestPath::decodeTwice('/wp-content/uploads/shell.php%2Fx.jpg')
            )
        );
        self::assertSame(
            '/wp-content/uploads/file.txt/x.jpg',
            RequestPath::stripExecutablePathInfo('/wp-content/uploads/file.txt/x.jpg')
        );
    }
}
