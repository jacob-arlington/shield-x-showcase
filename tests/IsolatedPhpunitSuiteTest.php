<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;

final class IsolatedPhpunitSuiteTest extends TestCase
{
    /**
     * @dataProvider provideTestFiles
     */
    public function testFilePassesInItsOwnProcess(string $relative): void
    {
        $root = dirname(__DIR__);
        $command = [
            PHP_BINARY,
            $root . '/vendor/bin/phpunit',
            '--configuration',
            $root . '/phpunit.xml.dist',
            '--colors=never',
            $root . '/' . $relative,
        ];
        $pipes = [];
        $process = proc_open($command, [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ], $pipes, $root);
        self::assertIsResource($process, 'Could not start isolated PHPUnit for ' . $relative);
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($process);
        $output = trim((string) $stdout . "\n" . (string) $stderr);

        self::assertSame(0, $exitCode, $relative . " failed in isolation:\n" . $output);
    }

    /** @return array<string,array{0:string}> */
    public static function provideTestFiles(): array
    {
        $root = dirname(__DIR__);
        $files = array_merge(
            (array) glob($root . '/tests/unit/*Test.php'),
            (array) glob($root . '/tests/integration/*Test.php')
        );
        sort($files, SORT_STRING);
        $cases = [];
        foreach ($files as $file) {
            $relative = str_replace('\\', '/', substr($file, strlen($root) + 1));
            $cases[$relative] = [$relative];
        }

        return $cases;
    }
}
