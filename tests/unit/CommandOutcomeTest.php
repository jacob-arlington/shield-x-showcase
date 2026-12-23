<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\WPCLI\DatabaseCommand;
use ShieldX\WPCLI\ScanCommand;

// The suite runs each file in an isolated process.
final class CommandFixture
{
    public static array $lines = [];
    public static string $status = 'failed';

    public static function line(string $text): void
    {
        self::$lines[] = $text;
    }

    public static function error(string $message): void
    {
        throw new \RuntimeException($message, 1);
    }

    public static function halt(int $code): void
    {
        throw new \RuntimeException('halt', $code);
    }

    public static function requireDestructiveDatabaseRestore(): void
    {
    }

    public function step(): array
    {
        return ['status' => self::$status, 'message' => 'Interrupted'];
    }

    public static function fromWordPress(): self
    {
        return new self();
    }

    public function sanitizeFileScopes(array $scopes): array
    {
        return ['plugins'];
    }

    public function runQuickScan($max, array $scopes): array
    {
        return $scopes === ['plugins'] ? ['status' => 'partial', 'error' => 'Incomplete'] : ['status' => 'completed'];
    }

    public function scan(): array
    {
        return ['status' => 'completed'];
    }

    public static function shadowMemoryWarning(): string
    {
        return 'Shadow copies were not saved.';
    }
}

final class CommandOutcomeTest extends TestCase
{
    public static function setUpBeforeClass(): void
    {
        foreach (['WP_CLI', 'ShieldX\Scanner\LocalScanner', 'ShieldX\Scanner\VulnerabilityScanner',
            'ShieldX\Maintenance\SetupScopeRestore', 'ShieldX\WPCLI\AdminGate'] as $name) {
            class_alias(CommandFixture::class, $name);
        }
    }

    private function failedCommand($command, string $method, array $args, bool $json): array
    {
        CommandFixture::$lines = [];
        $run = new \ReflectionMethod($command, $method);
        if (PHP_VERSION_ID < 80100) {
            $run->setAccessible(true);
        }
        try {
            $run->invoke($command, $args, [], $json);
            self::fail('Command reported success');
        } catch (\RuntimeException $error) {
            self::assertSame(1, $error->getCode());
        }
        return CommandFixture::$lines;
    }

    public function testAdvisoryStatusDistinguishesFailedAndCleanResults(): void
    {
        $method = new \ReflectionMethod(\ShieldX\WPCLI\StatusCommand::class, 'formatVulnerabilityScanner');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        foreach (['failed', 'partial', 'not_run', 'completed'] as $status) {
            $text = $method->invoke(null, ['status' => $status, 'issues_found' => 0]);
            self::assertStringContainsString('status=' . $status, $text);
            self::assertStringContainsString(in_array($status, ['failed', 'not_run'], true) ? 'issues=unknown' : 'issues=0', $text);
        }
    }

    public function testRestoreSynopsisAndInteractiveOutputAreSeparateFromJson(): void
    {
        $doc = (string) (new \ReflectionMethod(DatabaseCommand::class, '__invoke'))->getDocComment();
        self::assertStringContainsString('[--detach]', $doc);
        self::assertStringContainsString('[--batch-size=<batch-size>]', $doc);
        $summary = new \ReflectionMethod(DatabaseCommand::class, 'printManualRestoreSummary');
        if (PHP_VERSION_ID < 80100) {
            $summary->setAccessible(true);
        }
        CommandFixture::$lines = [];
        $summary->invoke(new DatabaseCommand(), ['restore_id' => 'fixture']);
        \ShieldX\WPCLI\CommandOutput::writeJson(['result' => ['ok' => true]]);
        self::assertSame(['{"result":{"ok":true}}'], CommandFixture::$lines);
    }

    public function testAllScansRunEvenWhenTheFirstIsPartial(): void
    {
        $text = $this->failedCommand(new ScanCommand(), 'run', ['run', 'all'], false);
        $json = $this->failedCommand(new ScanCommand(), 'run', ['run', 'all'], true);
        $report = json_decode($json[0], true);
        self::assertFalse($report['ok']);
        self::assertSame(['file', 'database', 'vulnerability'], array_keys($report['results']));
        foreach (array_values($report['results']) as $i => $result) {
            self::assertStringContainsString($result['status'], $text[$i]);
        }
    }

    public function testDefect8ScanOutputWarnsWhenShadowCopiesWereNotSaved(): void
    {
        $print = new \ReflectionMethod(ScanCommand::class, 'printResult');
        if (PHP_VERSION_ID < 80100) {
            $print->setAccessible(true);
        }
        foreach ([false, true] as $skipped) {
            CommandFixture::$lines = [];
            $print->invoke(new ScanCommand(), 'file', ['status' => 'completed', 'shadow_copies_skipped' => $skipped]);
            self::assertSame($skipped, in_array('Shadow copies were not saved.', CommandFixture::$lines, true));
        }
    }

    public function testSetupRestoreReportsUnsuccessfulStepsInBothFormats(): void
    {
        foreach (['failed', 'uncertain'] as $status) {
            CommandFixture::$status = $status;
            $this->failedCommand(new DatabaseCommand(), 'restoreSetup', ['restore-setup', 'step'], false);
            $json = $this->failedCommand(new DatabaseCommand(), 'restoreSetup', ['restore-setup', 'step'], true);
            self::assertSame($status, json_decode($json[0], true)['result']['status']);
        }
    }
}
