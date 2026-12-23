<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\ScheduledRestorePointRunner;
use ShieldX\Maintenance\ScheduledRestorePointSettings;
use ShieldX\Support\ExternalRunnerToken;

final class ScheduledRestorePointSettingsTest extends TestCase
{
    public function testDatabasePreferenceAndMalformedReportAddresses(): void
    {
        foreach ([' yes ' => true, 'off' => false, 'unknown' => true] as $input => $expected) {
            self::assertSame($expected, (new ScheduledRestorePointSettings(['include_database' => $input]))->includeDatabase());
        }
        $settings = ['recipients' => [new \stdClass(), 'ops@example.org']];
        foreach ([new ScheduledRestorePointSettings($settings), new \ShieldX\Maintenance\ScheduledBackupSettings($settings),
            new \ShieldX\Scanner\ScheduledScanSettings(['sections' => ['file' => $settings]])] as $schedule) {
            self::assertSame(['ops@example.org'], $schedule->recipients());
            self::assertSame(['ops@example.org'], $schedule->deliveryRecipients());
        }
        $old = $GLOBALS['shieldx_test_options'] ?? [];
        try {
            update_option('admin_email', 'admin@example.org');
            foreach ([ScheduledRestorePointSettings::class, \ShieldX\Maintenance\ScheduledBackupSettings::class,
                \ShieldX\Scanner\ScheduledScanSettings::class] as $class) {
                $broken = new $class(['recipients' => [new \stdClass()]]);
                self::assertSame([], $broken->deliveryRecipients());
                self::assertSame([], (new $class($broken->all()))->deliveryRecipients());
                self::assertSame(['admin@example.org'], (new $class(['recipients' => []]))->deliveryRecipients());
            }
        } finally {
            $GLOBALS['shieldx_test_options'] = $old;
        }
    }

    public function testNonReportingWorkerPreservesNewerDeliveryTime(): void
    {
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        try {
            $GLOBALS['shieldx_test_options'] = [];
            $late = new ScheduledRestorePointSettings();
            self::assertTrue((new ScheduledRestorePointSettings())->recordRun(['status' => 'completed'], true));
            self::assertTrue($late->recordRun(['status' => 'completed'], false));
            self::assertNotEmpty(ScheduledRestorePointSettings::fromWordPress()->all()['last_report_sent_at']);
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
            \ShieldX\Core\RequestCache::clear();
        }
    }

    public function testDefaultsCreateProtectedExternalUrl(): void
    {
        $settings = new ScheduledRestorePointSettings();
        $all = $settings->all();

        self::assertFalse($settings->enabled());
        self::assertFalse($settings->externalRunnerEnabled());
        self::assertTrue($settings->includeDatabase());
        self::assertMatchesRegularExpression('/^[a-f0-9]{48}$/', $settings->externalToken());
        self::assertSame('https://example.test/autorestorepoint', $all['external_url']);
        self::assertTrue($settings->matchesExternalToken($settings->externalToken()));
        self::assertFalse($settings->matchesExternalToken('wrong'));
    }

    public function testExternalTokenIsEncryptedAndHashedAtRest(): void
    {
        $previousOptions = $GLOBALS['shieldx_test_options'] ?? null;
        $token = 'cccccccccccccccccccccccccccccccccccccccccccccccc';
        $protected = ExternalRunnerToken::protect($token);
        $GLOBALS['shieldx_test_options'] = [
            ScheduledRestorePointSettings::OPTION_NAME => [
                'external_token' => $protected,
                'external_token_hash' => ExternalRunnerToken::hash($token),
            ],
        ];

        try {
            $settings = ScheduledRestorePointSettings::fromWordPress();
            $stored = $GLOBALS['shieldx_test_options'][ScheduledRestorePointSettings::OPTION_NAME];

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

    public function testSettingsAreSanitizedAndBounded(): void
    {
        $settings = new ScheduledRestorePointSettings([
            'enabled' => 'yes',
            'recurrence' => 'minute',
            'include_database' => '0',
            'email_reports_enabled' => 'on',
            'alert_on_warning' => '0',
            'alert_on_failure' => '1',
            'external_runner_enabled' => '0',
            'external_token' => 'abc',
            'recipients' => "admin@example.test\nbad\nops@example.test",
        ]);

        self::assertFalse($settings->enabled(), 'An unsupported minute schedule must stay paused.');
        self::assertSame('daily', $settings->recurrence());
        self::assertFalse($settings->includeDatabase());
        self::assertTrue($settings->emailReportsEnabled());
        self::assertFalse($settings->alertOnWarning());
        self::assertTrue($settings->alertOnFailure());
        self::assertFalse($settings->externalRunnerEnabled());
        self::assertMatchesRegularExpression('/^[a-f0-9]{48}$/', $settings->externalToken());
        self::assertSame(['admin@example.test', 'ops@example.test'], $settings->recipients());
    }

    public function testWorkerCannotOverwriteNewScheduleAndLegacyRunIsRetained(): void
    {
        $previous = $GLOBALS['shieldx_test_options'];
        try {
            \ShieldX\Core\RequestCache::clear();
            $GLOBALS['shieldx_test_options'] = [ScheduledRestorePointSettings::OPTION_NAME => [
                'enabled' => true, 'recurrence' => 'daily', 'last_status' => 'running',
            ]];
            $worker = ScheduledRestorePointSettings::fromWordPress();
            self::assertSame('running', $worker->all()['last_status']);
            $admin = new ScheduledRestorePointSettings(get_option(ScheduledRestorePointSettings::OPTION_NAME));
            $admin->save(['enabled' => false, 'recurrence' => 'weekly', 'email_reports_enabled' => true]);
            $updated = get_option(ScheduledRestorePointSettings::OPTION_NAME);
            $worker->recordRun(['status' => 'completed'], true);
            self::assertSame($updated, get_option(ScheduledRestorePointSettings::OPTION_NAME));
            self::assertArrayNotHasKey('enabled', get_option(ScheduledRestorePointSettings::LAST_RUN_OPTION));
            $fresh = ScheduledRestorePointSettings::fromWordPress();
            self::assertFalse($fresh->enabled());
            self::assertSame('weekly', $fresh->recurrence());
            self::assertTrue($fresh->emailReportsEnabled());
            self::assertSame('completed', $fresh->all()['last_status']);
            self::assertNotEmpty($fresh->all()['last_report_sent_at']);
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
            \ShieldX\Core\RequestCache::clear();
        }
    }

    public function testRecordRunStoresLastRunState(): void
    {
        $settings = new ScheduledRestorePointSettings([
            'external_token' => '1234567890abcdef1234567890abcdef1234567890abcdef',
        ]);

        $settings->recordRun([
            'restore_id' => 'rp-20260628-010203-abcdef1234',
            'status' => 'completed',
            'files' => 12,
            'bytes_exported' => 4096,
            'database_backup_id' => 'db-20260628-010203-abcdef1234',
            'warning_count' => 1,
        ], true);
        $all = $settings->all();

        self::assertSame('rp-20260628-010203-abcdef1234', $all['last_restore_id']);
        self::assertSame('completed', $all['last_status']);
        self::assertSame(12, $all['last_files']);
        self::assertSame(4096, $all['last_bytes_exported']);
        self::assertSame('db-20260628-010203-abcdef1234', $all['last_database_backup_id']);
        self::assertSame(1, $all['last_warning_count']);
        self::assertNotSame('', $all['last_run_at']);
        self::assertNotSame('', $all['last_report_sent_at']);
    }

    public function testWeeklyCronScheduleIsAdded(): void
    {
        $schedules = ScheduledRestorePointRunner::cronSchedules([]);

        self::assertArrayHasKey('weekly', $schedules);
        self::assertSame(604800, $schedules['weekly']['interval']);
    }

    public function testNextRunTimestampUsesSelectedRecurrence(): void
    {
        $now = 1710000000;

        self::assertSame($now + 3600, ScheduledRestorePointRunner::nextRunTimestamp('hourly', $now));
        self::assertSame($now + 43200, ScheduledRestorePointRunner::nextRunTimestamp('twicedaily', $now));
        self::assertSame($now + 86400, ScheduledRestorePointRunner::nextRunTimestamp('daily', $now));
        self::assertSame($now + 604800, ScheduledRestorePointRunner::nextRunTimestamp('weekly', $now));
        self::assertSame($now + 86400, ScheduledRestorePointRunner::nextRunTimestamp('invalid', $now));
    }

    public function testScheduledRestorePointEmailContentUsesStructuredHtml(): void
    {
        $runner = (new \ReflectionClass(ScheduledRestorePointRunner::class))->newInstanceWithoutConstructor();
        $method = new \ReflectionMethod(ScheduledRestorePointRunner::class, 'mailContent');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $html = (string) $method->invoke($runner, [
            'status' => 'completed',
            'restore_id' => 'restore-123',
            'files' => 11,
            'bytes_exported' => 8192,
            'database_backup_id' => 'db-123',
            'warning_count' => 1,
        ]);

        self::assertStringContainsString('Restore point completed with warnings', $html);
        self::assertStringContainsString('border-left:5px solid #d97706', $html);
        self::assertStringContainsString('Restore point ID', $html);
        self::assertStringContainsString('restore-123', $html);
        self::assertStringNotContainsString('<pre', $html);
    }
}
