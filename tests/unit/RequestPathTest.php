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

    /** Issues 1440, 1448, 1464: the server stops at the first PHP file, and the rest of the address changes nothing. */
    public function testIssue1440ScriptPathsAlwaysContainTheFileThatRuns(): void
    {
        foreach ([
            '/wp-login.php', '/wp-login.php/', '/wp-login.php/x', '/wp-login.php/x.php', '/wp-login.php/x.phtml', '/wp-login.php/admin-ajax.php',
            '//wp-login.php', '/wp-login%2Ephp', '/wp-login%2ephp/x.php?action=foo', '/x/../wp-login.php', '/./wp-login.php', '/WP-LOGIN.php/x',
            '/wp-login.php.', '/wp-login.php%20', '/wp-login.php./x', 'https://example.test/wp-login.php/x.php', '/wp-login.php%2Fx.php', '/wp-login.php#/x',
        ] as $uri) {
            self::assertContains('/wp-login.php', RequestPath::scriptPaths($uri), $uri);
        }
        self::assertContains('/old.php/wp-login.php', RequestPath::scriptPaths('/old.php/wp-login.php/x'), 'a folder can end in .php');
        self::assertContains('/wp-login.php', RequestPath::scriptPaths('/secret', '/wp-login.php'));
        self::assertNotContains('/wp-login.php', RequestPath::scriptPaths('/how-to-fix-wp-login.php-errors/'));
        self::assertContains('/page/', RequestPath::scriptPaths('/index.php/page/'));
    }

    public function testIssue1440RunningScriptComesFromTheServerOnly(): void
    {
        self::assertSame('/wp-login.php', RequestPath::runningScript(['SCRIPT_NAME' => '/wp-login.php', 'PATH_INFO' => '/x.php', 'PHP_SELF' => '/wp-login.php/x.php']));
        self::assertSame('/wp-login.php', RequestPath::runningScript(['PHP_SELF' => '/wp-login.php/x.php', 'PATH_INFO' => '/x.php']));
        self::assertSame('/wp-login.php', RequestPath::runningScript(['SCRIPT_NAME' => '/wp-login.php/x.php']), 'Nginx without a split path');
        self::assertSame('/blog/wp-login.php', RequestPath::runningScript(['SCRIPT_NAME' => '//blog//wp-login.php']));
        self::assertSame('/wp-login.php', RequestPath::runningScript(['SCRIPT_NAME' => '/cgi-bin/php.cgi', 'PHP_SELF' => '/wp-login.php']));
        foreach ([[], ['SCRIPT_NAME' => 'vendor/bin/phpunit'], ['SCRIPT_NAME' => ['/a.php']], ['SCRIPT_NAME' => 'C:/x/a.php']] as $server) {
            self::assertSame('', RequestPath::runningScript($server));
        }
    }
}
