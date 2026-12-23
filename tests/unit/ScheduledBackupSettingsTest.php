<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\ScheduledBackupRunner;
use ShieldX\Maintenance\ScheduledBackupSettings;
use ShieldX\Support\ExternalRunnerToken;

final class ScheduledBackupSettingsTest extends TestCase
{
    public function testStaleBackupEditPreservesOptOut(): void
    {
        foreach ([ScheduledBackupSettings::class, \ShieldX\Maintenance\ScheduledRestorePointSettings::class] as $class) {
            $settings = new $class(['enabled' => true]);
            self::assertTrue($settings->save([]));
            $earlier = clone $settings;
            self::assertTrue($settings->save(['enabled' => false]));
            self::assertTrue($earlier->save(['recurrence' => 'hourly']));
            \ShieldX\Core\RequestCache::clear();
            self::assertFalse($class::fromWordPress()->enabled());
        }
    }

    public function testPaddedFailureAlertFlags(): void
    {
        foreach ([ScheduledBackupSettings::class, \ShieldX\Maintenance\ScheduledRestorePointSettings::class, \ShieldX\Scanner\ScheduledScanSettings::class] as $class) {
            $settings = new $class();
            self::assertTrue($settings->save(['alert_on_failure' => ' yes ']));
            self::assertTrue($settings->alertOnFailure());
            self::assertFalse($settings->save(['alert_on_failure' => 'invalid']));
            self::assertTrue($settings->alertOnFailure());
        }
    }

    public function testRefusedQueueRemovalDoesNotRepeatUpload(): void
    {
        $queue = \ShieldX\Maintenance\ScheduledTransferQueue::class;
        $hook = \ShieldX\Maintenance\ScheduledBackupRunner::HOOK;
        update_option(\ShieldX\Maintenance\BackupStorageSettings::OPTION_NAME, ['mode' => 'both']);
        \ShieldX\Core\RequestCache::clear();
        update_option($hook . '_transfers', ['pending' => ['example' => ['destination' => $queue::destination(), 'due' => time() - 10]]]);
        $GLOBALS['shieldx_test_refused_writes'] = [$hook . '_transfers'];
        try {
            $queue::captured($hook, 'example', ['status' => 'completed', 'remote_status' => 'uploaded']);
        } finally {
            unset($GLOBALS['shieldx_test_refused_writes']);
        }
        $called = false;
        $queue::retry($hook, static function () use (&$called) {
            $called = true;
            return ['remote_status' => 'uploaded'];
        });
        self::assertFalse($called);
        self::assertSame([], $queue::pending($hook));
    }

    public function testFalseParentFlagHonorsDeadline(): void
    {
        $queue = \ShieldX\Maintenance\ScheduledTransferQueue::class;
        $hook = \ShieldX\Maintenance\ScheduledBackupRunner::HOOK;
        update_option(\ShieldX\Maintenance\BackupStorageSettings::OPTION_NAME, ['mode' => 'both']);
        \ShieldX\Core\RequestCache::clear();
        $item = ['due' => time() + 900, 'destination' => $queue::destination(), 'waiting_for_parent' => 'false'];
        self::assertFalse($queue::needsAttention($item));
    }

    public function testUnreadableRetryCounterDoesNotLoseNextAttempt(): void
    {
        $old = $GLOBALS['shieldx_test_options'] ?? [];
        try {
            update_option(\ShieldX\Maintenance\BackupStorageSettings::OPTION_NAME, ['mode' => 'both']);
            \ShieldX\Core\RequestCache::clear();
            $hook = \ShieldX\Maintenance\ScheduledBackupRunner::HOOK;
            $queue = \ShieldX\Maintenance\ScheduledTransferQueue::class;
            update_option($hook . '_transfers', ['pending' => ['demo' => ['destination' => $queue::destination(),
                'due' => time() - 30, 'attempts' => new \stdClass()]]]);
            self::assertSame('paused', $queue::retry($hook, static fn() => ['status' => 'paused'])['status']);
            $pending = $queue::pending($hook)['demo'];
            self::assertSame(1, $pending['attempts']);
            self::assertGreaterThan(time(), $pending['due']);
        } finally {
            $GLOBALS['shieldx_test_options'] = $old;
            \ShieldX\Core\RequestCache::clear();
        }
    }

    public function testPartialRunCannotHideDeliveryOrPendingTransfers(): void
    {
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        try {
            foreach ([ScheduledBackupSettings::class, \ShieldX\Maintenance\ScheduledRestorePointSettings::class] as $class) {
                $when = gmdate('Y-m-d H:i:s', time() - 300);
                update_option($class::OPTION_NAME, ['last_report_sent_at' => $when]);
                update_option($class::LAST_RUN_OPTION, ['last_status' => 'completed']);
                self::assertSame($when, $class::fromWordPress()->all()['last_report_sent_at']);
                \ShieldX\Core\RequestCache::forgetOption($class::LAST_RUN_OPTION);
                self::assertNull(\ShieldX\Core\RequestCache::get($class));
                $class::fromWordPress();
                \ShieldX\Core\RequestCache::forgetOption($class::LAST_RUN_OPTION . '_reported_at');
                self::assertNull(\ShieldX\Core\RequestCache::get($class));
            }
            update_option(ScheduledBackupRunner::HOOK . '_transfers', ['last_capture_at' => new \stdClass(), 'pending' => ['id' => []]]);
            $state = ScheduledBackupRunner::scheduleState();
            self::assertSame(1, $state['pending_uploads']);
            self::assertSame(0, $state['last_capture_at']);
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
            \ShieldX\Core\RequestCache::clear();
        }
    }

    public function testReportHistoryRejectsInvalidRunAndFutureDelivery(): void
    {
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        $key = ScheduledBackupSettings::LAST_RUN_OPTION;
        try {
            $when = gmdate('Y-m-d H:i:s', time() - 10);
            update_option($key, new \stdClass());
            update_option($key . '_reported_at', $when);
            self::assertSame($when, ScheduledBackupSettings::fromWordPress()->all()['last_report_sent_at']);
            update_option($key, ['last_report_sent_at' => $when]);
            update_option($key . '_reported_at', gmdate('Y-m-d H:i:s', time() + 86400));
            self::assertSame($when, \ShieldX\Core\ScheduledReportTime::latest($key, ''));
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
            \ShieldX\Core\RequestCache::clear();
        }
    }

    public function testTransferRetriesOnlyKnownUnblockedStates(): void
    {
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        try {
            $hook = ScheduledBackupRunner::HOOK;
            update_option(\ShieldX\Maintenance\BackupStorageSettings::OPTION_NAME, ['mode' => 'both']);
            $destination = \ShieldX\Maintenance\ScheduledTransferQueue::destination();
            foreach (['false', false, 'true', true, 'unknown'] as $blocked) {
                $item = ['destination' => $destination, 'due' => time() - 60, 'blocked' => $blocked];
                update_option($hook . '_transfers', ['pending' => ['sample' => $item]]);
                $result = \ShieldX\Maintenance\ScheduledTransferQueue::retry($hook, static fn() => ['remote_status' => 'uploaded']);
                self::assertSame(in_array($blocked, ['false', false], true) ? 'completed' : 'skipped', $result['status']);
            }
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
            \ShieldX\Core\RequestCache::clear();
        }
    }

    public function testPartialMarkerFailurePreservesDeliveryAndUnreadableHistoryCanRecover(): void
    {
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        try {
            foreach ([ScheduledBackupSettings::class, \ShieldX\Maintenance\ScheduledRestorePointSettings::class] as $class) {
                $GLOBALS['shieldx_test_options'] = [];
                $GLOBALS['shieldx_test_refused_writes'] = [$class::LAST_RUN_OPTION . '_reported_at'];
                $late = new $class();
                self::assertFalse((new $class())->recordRun(['status' => 'completed'], true));
                self::assertTrue($late->recordRun(['status' => 'completed'], false));
                self::assertNotEmpty($class::fromWordPress()->all()['last_report_sent_at']);
                update_option($class::LAST_RUN_OPTION, ['last_error' => new \stdClass()]);
                \ShieldX\Core\RequestCache::clear();
                self::assertSame('', $class::fromWordPress()->all()['last_error']);
                self::assertTrue($class::fromWordPress()->recordRun(['status' => 'completed'], false));
                $database = $class === ScheduledBackupSettings::class;
                $hook = $database ? ScheduledBackupRunner::HOOK : \ShieldX\Maintenance\ScheduledRestorePointRunner::HOOK;
                update_option($hook . '_transfers', ['verified_run_id' => new \stdClass()]);
                update_option($class::LAST_RUN_OPTION, ['last_status' => 'paused', ($database ? 'last_backup_id' : 'last_restore_id') => 'demo']);
                \ShieldX\Core\RequestCache::clear();
                self::assertSame('paused', $class::fromWordPress()->all()['last_status']);
            }
        } finally {
            unset($GLOBALS['shieldx_test_refused_writes']);
            $GLOBALS['shieldx_test_options'] = $previous;
            \ShieldX\Core\RequestCache::clear();
        }
    }

    public function testNonReportingWorkerPreservesNewerDeliveryTime(): void
    {
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        try {
            $GLOBALS['shieldx_test_options'] = [];
            $late = new ScheduledBackupSettings();
            self::assertTrue((new ScheduledBackupSettings())->recordRun(['status' => 'completed'], true));
            self::assertTrue($late->recordRun(['status' => 'completed'], false));
            self::assertNotEmpty(ScheduledBackupSettings::fromWordPress()->all()['last_report_sent_at']);
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
            \ShieldX\Core\RequestCache::clear();
        }
    }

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

        self::assertFalse($settings->enabled(), 'An unsupported minute schedule must stay paused.');
        self::assertSame('daily', $settings->recurrence());
        self::assertSame(0, $settings->maxRowsPerTable());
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
            $GLOBALS['shieldx_test_options'] = [ScheduledBackupSettings::OPTION_NAME => [
                'enabled' => true, 'recurrence' => 'daily', 'last_status' => 'running',
            ]];
            $worker = ScheduledBackupSettings::fromWordPress();
            self::assertSame('running', $worker->all()['last_status']);
            $admin = new ScheduledBackupSettings(get_option(ScheduledBackupSettings::OPTION_NAME));
            $admin->save(['enabled' => false, 'recurrence' => 'weekly', 'email_reports_enabled' => true]);
            $updated = get_option(ScheduledBackupSettings::OPTION_NAME);
            $worker->recordRun(['status' => 'completed'], true);
            self::assertSame($updated, get_option(ScheduledBackupSettings::OPTION_NAME));
            self::assertArrayNotHasKey('enabled', get_option(ScheduledBackupSettings::LAST_RUN_OPTION));
            $fresh = ScheduledBackupSettings::fromWordPress();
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
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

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
