<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\ScheduledBackupRunner;
use ShieldX\Maintenance\ScheduledBackupSettings;
use ShieldX\Support\ExternalRunnerToken;

final class ScheduledBackupSettingsTest extends TestCase
{
    public function testDefaultsCreateProtectedExternalUrl(): void
    {
        $settings = new ScheduledBackupSettings();
        $all = $settings->all();

        self::assertFalse($settings->enabled());
        self::assertFalse($settings->externalRunnerEnabled());
        self::assertSame(ScheduledBackupSettings::DEFAULT_MAX_ROWS_PER_TABLE, $settings->maxRowsPerTable());
        self::assertMatchesRegularExpression('/^[a-f0-9]{48}$/', $settings->externalToken());
        self::assertSame('https://example.test/autobackup', $all['external_url']);
        self::assertTrue($settings->matchesExternalToken($settings->externalToken()));
        self::assertFalse($settings->matchesExternalToken('wrong'));
    }

    public function testExternalTokenIsEncryptedAndHashedAtRest(): void
    {
        $previousOptions = $GLOBALS['shieldx_test_options'] ?? null;
        $token = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $protected = ExternalRunnerToken::protect($token);
        $GLOBALS['shieldx_test_options'] = [
            ScheduledBackupSettings::OPTION_NAME => [
                'external_token' => $protected,
                'external_token_hash' => ExternalRunnerToken::hash($token),
            ],
        ];

        try {
            $settings = ScheduledBackupSettings::fromWordPress();
            $stored = $GLOBALS['shieldx_test_options'][ScheduledBackupSettings::OPTION_NAME];

            self::assertSame($token, $settings->externalToken());
            self::assertTrue($settings->matchesExternalToken($token));
            self::assertSame($protected, (string) $stored['external_token']);
            self::assertSame(ExternalRunnerToken::hash($token), $stored['external_token_hash']);
            self::assertSame($token, $settings->all()['external_token']);
        } finally {
            if ($previousOptions === null) {
                unset($GLOBALS['shieldx_test_options']);
            } else {
                $GLOBALS['shieldx_test_options'] = $previousOptions;
            }
        }
    }

    public function testLegacyRowSettingIsMigratedToUnlimited(): void
    {
        $settings = new ScheduledBackupSettings([
            'enabled' => 'yes',
            'recurrence' => 'minute',
            'max_rows_per_table' => 999999,
            'email_reports_enabled' => 'on',
            'alert_on_warning' => '0',
            'alert_on_failure' => '1',
            'external_runner_enabled' => '0',
            'external_token' => 'abc',
            'recipients' => "admin@example.test\nbad\nops@example.test",
        ]);

        self::assertTrue($settings->enabled());
        self::assertSame('daily', $settings->recurrence());
        self::assertSame(0, $settings->maxRowsPerTable());
        self::assertTrue($settings->emailReportsEnabled());
        self::assertFalse($settings->alertOnWarning());
        self::assertTrue($settings->alertOnFailure());
        self::assertFalse($settings->externalRunnerEnabled());
        self::assertMatchesRegularExpression('/^[a-f0-9]{48}$/', $settings->externalToken());
        self::assertSame(['admin@example.test', 'ops@example.test'], $settings->recipients());
    }

    public function testRecordRunStoresLastRunState(): void
    {
        $settings = new ScheduledBackupSettings([
            'external_token' => '1234567890abcdef1234567890abcdef1234567890abcdef',
        ]);

        $settings->recordRun([
            'backup_id' => 'db-20260628-010203-abcdef1234',
            'status' => 'completed',
            'rows_exported' => 99,
            'tables' => 12,
            'size' => 4096,
            'warning_count' => 1,
        ], true);
        $all = $settings->all();

        self::assertSame('db-20260628-010203-abcdef1234', $all['last_backup_id']);
        self::assertSame('completed', $all['last_status']);
        self::assertSame(99, $all['last_rows_exported']);
        self::assertSame(12, $all['last_tables']);
        self::assertSame(4096, $all['last_size']);
        self::assertSame(1, $all['last_warning_count']);
        self::assertNotSame('', $all['last_run_at']);
        self::assertNotSame('', $all['last_report_sent_at']);
    }

    public function testWeeklyCronScheduleIsAdded(): void
    {
        $schedules = ScheduledBackupRunner::cronSchedules([]);

        self::assertArrayHasKey('weekly', $schedules);
        self::assertSame(604800, $schedules['weekly']['interval']);
    }

    public function testNextRunTimestampUsesSelectedRecurrence(): void
    {
        $now = 1710000000;

        self::assertSame($now + 3600, ScheduledBackupRunner::nextRunTimestamp('hourly', $now));
        self::assertSame($now + 43200, ScheduledBackupRunner::nextRunTimestamp('twicedaily', $now));
        self::assertSame($now + 86400, ScheduledBackupRunner::nextRunTimestamp('daily', $now));
        self::assertSame($now + 604800, ScheduledBackupRunner::nextRunTimestamp('weekly', $now));
        self::assertSame($now + 86400, ScheduledBackupRunner::nextRunTimestamp('invalid', $now));
    }

    public function testScheduledBackupEmailContentUsesStructuredHtml(): void
    {
        $runner = (new \ReflectionClass(ScheduledBackupRunner::class))->newInstanceWithoutConstructor();
        $method = new \ReflectionMethod(ScheduledBackupRunner::class, 'mailContent');

        $html = (string) $method->invoke($runner, [
            'status' => 'failed',
            'backup_id' => 'db-123',
            'tables' => 4,
            'rows_exported' => 80,
            'size' => 4096,
            'warning_count' => 0,
            'error' => 'Disk full',
        ]);

        self::assertStringContainsString('Database backup failed', $html);
        self::assertStringContainsString('border-left:5px solid #dc2626', $html);
        self::assertStringContainsString('Backup ID', $html);
        self::assertStringContainsString('db-123', $html);
        self::assertStringContainsString('Disk full', $html);
        self::assertStringNotContainsString('<pre', $html);
    }
}
