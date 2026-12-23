<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;

final class PhpunitDiscoveryTest extends TestCase
{
    public function testDefaultSuiteRunsEveryTestFileInIsolation(): void
    {
        $root = dirname(__DIR__, 2);
        $configuration = (string) file_get_contents($root . '/phpunit.xml.dist');
        $runner = (string) file_get_contents($root . '/tests/IsolatedPhpunitSuiteTest.php');

        self::assertStringContainsString('<file>tests/IsolatedPhpunitSuiteTest.php</file>', $configuration);
        self::assertStringContainsString("glob(\$root . '/tests/unit/*Test.php')", $runner);
        self::assertStringContainsString("glob(\$root . '/tests/integration/*Test.php')", $runner);
        self::assertStringContainsString('proc_open($command', $runner);
        self::assertNotEmpty(glob($root . '/tests/unit/*Test.php'));
    }
}
