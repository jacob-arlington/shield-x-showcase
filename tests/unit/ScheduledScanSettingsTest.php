<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Scanner\ScheduledScanRunner;
use ShieldX\Scanner\ScheduledScanSettings;
use ShieldX\Support\ExternalRunnerToken;

final class ScheduledScanSettingsTest extends TestCase
{
    public function testInvalidIssueCountIsUnknown(): void
    {
        foreach (['4.9', '1e4', str_repeat('9', 25)] as $count) {
            $settings = new ScheduledScanSettings(['last_issues_found' => $count]);
            self::assertNull($settings->section('file')['last_issues_found']);
        }
    }

    public function testDamagedScheduledRecipientsDoNotRequestAdminDelivery(): void
    {
        update_option('admin_email', 'admin@example.org');
        foreach ([[' '], ',,'] as $input) {
            $settings = ['recipients' => $input];
            self::assertSame([], (new \ShieldX\Scanner\ScheduledScanSettings($settings))->deliveryRecipients());
            self::assertSame([], (new \ShieldX\Maintenance\ScheduledRestorePointSettings($settings))->deliveryRecipients());
        }
    }

    public function testNewScanDoesNotInheritOldResults(): void
    {
        update_option(\ShieldX\Scanner\ScheduledScanSettings::OPTION_NAME, ['last_scan_id' => 'old', 'last_issues_found' => 13, 'last_error' => 'old warning']);
        update_option('shieldx_scheduled_scan_last_run_file', ['last_scan_id' => 'new', 'last_status' => 'failed']);
        \ShieldX\Core\RequestCache::clear();
        $run = \ShieldX\Scanner\ScheduledScanSettings::fromWordPress()->section('file');
        self::assertSame('new', $run['last_scan_id']);
        self::assertSame(0, $run['last_issues_found']);
        self::assertSame('', $run['last_error']);
    }

    public function testUnknownRecurrencePausesStoredJobs(): void
    {
        foreach ([ScheduledScanSettings::class, \ShieldX\Maintenance\ScheduledBackupSettings::class, \ShieldX\Maintenance\ScheduledRestorePointSettings::class] as $class) {
            self::assertFalse((new $class(['enabled' => true, 'recurrence' => 'weekley']))->enabled());
            self::assertTrue((new $class(['enabled' => true, 'recurrence' => 'weekly']))->enabled());
        }
    }

    public function testNullStoredSelectionDisablesScan(): void
    {
        self::assertFalse((new ScheduledScanSettings(['enabled' => true, 'scopes' => null]))->enabled());
        self::assertTrue((new ScheduledScanSettings(['enabled' => true, 'scopes' => []]))->enabled());
    }

    public function testDatabaseCannotReportPluginScope(): void
    {
        $settings = new ScheduledScanSettings();
        self::assertTrue($settings->save(['sections' => ['database' => ['enabled' => true, 'scopes' => ['plugins']]]]));
        self::assertSame(['database'], $settings->scopes('database'));
    }

    public function testInvalidRecipientsPreserveWorkingDelivery(): void
    {
        foreach ([new ScheduledScanSettings(), new \ShieldX\Maintenance\ScheduledBackupSettings(), new \ShieldX\Maintenance\ScheduledRestorePointSettings()] as $settings) {
            self::assertTrue($settings->save(['recipients' => ['ops@example.org']]));
            self::assertFalse($settings->save(['recipients' => ['bad']]));
            self::assertSame(['ops@example.org'], $settings->deliveryRecipients());
            self::assertTrue($settings->save(['recipients' => []]));
        }
    }

    public function testInvalidRunTypePreservesFileHistory(): void
    {
        $settings = new ScheduledScanSettings();
        self::assertTrue($settings->recordRun(['scan_id' => 'first', 'status' => 'completed'], false));
        self::assertFalse($settings->recordRun(['scan_id' => 'other', 'status' => 'failed'], false, 'databse'));
        self::assertSame('first', get_option('shieldx_scheduled_scan_last_run_file')['last_scan_id']);
    }

    public function testUnreadableRecurrencesDoNotStopSettingsReaders(): void
    {
        foreach ([ScheduledScanSettings::class, \ShieldX\Maintenance\ScheduledBackupSettings::class, \ShieldX\Maintenance\ScheduledRestorePointSettings::class] as $class) {
            $settings = new $class(['enabled' => true, 'recurrence' => new \stdClass()]);
            self::assertFalse($settings->enabled());
            self::assertSame('daily', $settings->recurrence());
        }
    }

    public function testInvalidScheduleFlagsPreserveSavedChoices(): void
    {
        $fields = ['enabled', 'email_reports_enabled', 'external_runner_enabled'];
        foreach ([ScheduledScanSettings::class, \ShieldX\Maintenance\ScheduledBackupSettings::class,
            \ShieldX\Maintenance\ScheduledRestorePointSettings::class] as $class) {
            $settings = new $class();
            self::assertTrue($settings->save(array_fill_keys($fields, true)));
            foreach ($fields as $field) {
                self::assertFalse($settings->save([$field => 'typo']));
                self::assertTrue($settings->all()[$field]);
            }
        }
    }

    public function testOutOfOrderReportMarkersRetainNewestTime(): void
    {
        $key = 'shieldx_report_fixture';
        $newer = gmdate('Y-m-d H:i:s', time() - 20);
        self::assertTrue(\ShieldX\Core\ScheduledReportTime::sent($key, $newer));
        self::assertTrue(\ShieldX\Core\ScheduledReportTime::sent($key, gmdate('Y-m-d H:i:s', time() - 60)));
        self::assertSame($newer, \ShieldX\Core\ScheduledReportTime::latest($key, ''));
    }

    public function testDeletedScheduleRejectsStaleSave(): void
    {
        $settings = new ScheduledScanSettings();
        self::assertTrue($settings->save(['enabled' => true, 'recurrence' => 'weekly']));
        delete_option(ScheduledScanSettings::OPTION_NAME);
        self::assertFalse($settings->save(['recurrence' => 'hourly']));
        self::assertNull(get_option(ScheduledScanSettings::OPTION_NAME, null));
    }

    public function testIssueAndWarningFlagsRejectTypos(): void
    {
        foreach ([new ScheduledScanSettings(), new \ShieldX\Maintenance\ScheduledBackupSettings(), new \ShieldX\Maintenance\ScheduledRestorePointSettings()] as $settings) {
            $key = $settings instanceof ScheduledScanSettings ? 'alert_on_issues' : 'alert_on_warning';
            self::assertTrue($settings->save([$key => true]));
            self::assertFalse($settings->save([$key => 'typo']));
            self::assertTrue($settings->all()[$key]);
            self::assertTrue($settings->save([$key => 'false']));
            self::assertFalse($settings->all()[$key]);
        }
    }

    public function testUnknownSectionIsRejected(): void
    {
        $settings = new ScheduledScanSettings();
        self::assertFalse($settings->save(['sections' => ['databse' => ['enabled' => true]]]));
    }

    public function testIndependentEditsKeepLatestSections(): void
    {
        $settings = new ScheduledScanSettings(['sections' => ['database' => ['enabled' => true]]]);
        self::assertTrue($settings->save([]));
        $earlier = clone $settings;
        self::assertTrue($settings->save(['sections' => ['database' => ['enabled' => false]]]));
        self::assertTrue($earlier->save(['recurrence' => 'hourly']));
        self::assertFalse(ScheduledScanSettings::fromWordPress()->enabled('database'));
        self::assertSame('hourly', $earlier->recurrence());
    }

    public function testInvalidScheduleRecurrencesPreserveWeeklyRuns(): void
    {
        foreach ([new ScheduledScanSettings(), new \ShieldX\Maintenance\ScheduledBackupSettings(), new \ShieldX\Maintenance\ScheduledRestorePointSettings()] as $settings) {
            self::assertTrue($settings->save(['enabled' => true, 'recurrence' => 'weekly']));
            foreach (['weeky', null, new \stdClass()] as $bad) {
                self::assertFalse($settings->save(['recurrence' => $bad]));
                self::assertSame('weekly', $settings->recurrence());
            }
        }
    }

    public function testFileScansRejectDatabaseOnlySelection(): void
    {
        $settings = new ScheduledScanSettings(['scopes' => ['root']]);
        self::assertFalse($settings->save(['enabled' => true, 'scopes' => ['database']]));
        self::assertSame(['root'], $settings->scopes());
        self::assertTrue($settings->save(['sections' => ['database' => ['enabled' => true, 'scopes' => ['database']]]]));
        self::assertTrue($settings->enabled('database'));
    }

    public function testInvalidDepthCannotDowngradeScan(): void
    {
        $settings = new ScheduledScanSettings(['sections' => ['database' => ['database_depth' => 'deep']]]);
        foreach (['bogus', null, new \stdClass()] as $depth) {
            self::assertFalse($settings->save(['sections' => ['database' => ['database_depth' => $depth]]]));
            self::assertSame('deep', $settings->databaseDepth());
        }
    }

    public function testMalformedSectionsCannotReplaceAWeeklyScan(): void
    {
        $settings = new ScheduledScanSettings(['enabled' => true, 'recurrence' => 'weekly', 'scopes' => ['plugins']]);
        self::assertTrue($settings->save([]));
        $before = get_option(ScheduledScanSettings::OPTION_NAME);
        foreach (['bad', null, ['file' => 'bad']] as $sections) {
            self::assertFalse($settings->save(['sections' => $sections]));
            self::assertSame($before, get_option(ScheduledScanSettings::OPTION_NAME));
        }
    }

    public function testNonStringScopeDoesNotHideValidSelection(): void
    {
        $settings = new ScheduledScanSettings(['scopes' => [new \stdClass(), 'plugins']]);
        self::assertSame(['plugins'], $settings->scopes());
        self::assertFalse($settings->save(['scopes' => [new \stdClass()]]));
        self::assertSame(['plugins'], $settings->scopes());
    }

    public function testStoredFlatFileScheduleMigratesOnce(): void
    {
        $old = $GLOBALS['shieldx_test_options'] ?? [];
        try {
            $flat = ['enabled' => true, 'recurrence' => 'weekly', 'scopes' => ['plugins'], 'recipients' => ['ops@example.org']];
            update_option(ScheduledScanSettings::OPTION_NAME, $flat);
            foreach ([1, 2] as $read) {
                \ShieldX\Core\RequestCache::clear();
                $settings = ScheduledScanSettings::fromWordPress();
                self::assertTrue($settings->enabled());
                self::assertSame('weekly', $settings->recurrence());
                self::assertSame(['plugins'], $settings->scopes());
                self::assertSame($flat['recipients'], $settings->recipients());
            }
        } finally {
            $GLOBALS['shieldx_test_options'] = $old;
            \ShieldX\Core\RequestCache::clear();
        }
    }

    public function testDistantScanTimersAreBroughtForward(): void
    {
        $old = $GLOBALS['shieldx_test_options'] ?? [];
        $cron = $GLOBALS['shieldx_test_cron_events'] ?? [];
        try {
            $GLOBALS['shieldx_test_cron_events'] = [];
            update_option(\ShieldX\Core\Activator::CORE_SCAN_SCHEDULES, true);
            $hook = ScheduledScanRunner::HOOK;
            wp_schedule_event(time() + 86400, 'hourly', $hook, ['file']);
            $settings = new ScheduledScanSettings(['sections' => ['file' => ['enabled' => true, 'recurrence' => 'hourly']]]);
            self::assertTrue(ScheduledScanRunner::ensureScheduled($settings));
            self::assertGreaterThan(0, wp_next_scheduled($hook, ['file']));
            self::assertLessThanOrEqual(time() + 3660, wp_next_scheduled($hook, ['file']));
            $hook = ScheduledScanRunner::MANUAL_CONTINUATION;
            wp_schedule_single_event(time() + 86400, $hook, ['file', 'scan-123']);
            update_option('shieldx_scheduled_scan_progress_file', ['scan_id' => 'scan-123', 'retry_continuation' => true, 'forced' => true]);
            ScheduledScanRunner::retryContinuation();
            self::assertGreaterThan(0, wp_next_scheduled($hook, ['file', 'scan-123']));
            self::assertLessThanOrEqual(time() + 120, wp_next_scheduled($hook, ['file', 'scan-123']));
        } finally {
            $GLOBALS['shieldx_test_cron_events'] = $cron;
            $GLOBALS['shieldx_test_options'] = $old;
            \ShieldX\Core\RequestCache::clear();
        }
    }

    public function testEmbeddedHistorySurvivesOlderRunAndMalformedError(): void
    {
        $old = $GLOBALS['shieldx_test_options'] ?? [];
        try {
            $sent = '2025-01-10 10:00:00';
            foreach (ScheduledScanSettings::types() as $type) {
                update_option(ScheduledScanSettings::OPTION_NAME, ['sections' => [
                    'database' => ['enabled' => true], $type => ['enabled' => true, 'last_report_sent_at' => $sent, 'last_error' => new \stdClass()],
                ]]);
                update_option('shieldx_scheduled_scan_last_run_' . $type, ['last_report_sent_at' => '2024-01-10 10:00:00']);
                $settings = ScheduledScanSettings::fromWordPress();
                self::assertTrue($settings->enabled('database'));
                self::assertSame($sent, $settings->section($type)['last_report_sent_at']);
            }
        } finally {
            $GLOBALS['shieldx_test_options'] = $old;
            \ShieldX\Core\RequestCache::clear();
        }
    }

    public function testFlatFileChangesAreAppliedAndReloaded(): void
    {
        $settings = new ScheduledScanSettings(['sections' => [
            'file' => ['enabled' => true, 'recipients' => ['ops@example.test']],
            'database' => ['enabled' => true, 'recurrence' => 'hourly'],
        ]]);
        self::assertTrue($settings->save(['enabled' => false, 'recurrence' => 'weekly', 'recipients' => []]));
        $saved = new ScheduledScanSettings(get_option(ScheduledScanSettings::OPTION_NAME));
        self::assertFalse($saved->enabled());
        self::assertSame([], $saved->recipients());
        self::assertSame('weekly', $saved->recurrence());
        self::assertSame('hourly', $saved->recurrence('database'));
    }

    public function testFileScopesAndInvalidRunHistoryRemainSeparateFromDatabaseJobs(): void
    {
        $scanner = \ShieldX\Scanner\LocalScanner::fromWordPress();
        self::assertSame([], $scanner->sanitizeFileScopes(['retired_scope']));
        self::assertSame(['root'], $scanner->sanitizeFileScopes(['retired_scope', 'root']));
        foreach ([[], ['all']] as $scopes) {
            $files = $scanner->sanitizeFileScopes($scopes);
            self::assertNotEmpty($files);
            self::assertNotContains('database', $files);
        }
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        try {
            $GLOBALS['shieldx_test_options'] = ['shieldx_scheduled_scan_last_run_file' => [
                'last_issues_found' => -11, 'last_report_sent_at' => new \stdClass(),
            ]];
            \ShieldX\Core\RequestCache::clear();
            $settings = ScheduledScanSettings::fromWordPress();
            self::assertNull($settings->section('file')['last_issues_found']);
            self::assertTrue($settings->recordRun(['status' => 'completed'], false));
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
            \ShieldX\Core\RequestCache::clear();
        }
    }
    public function testNonReportingWorkerPreservesNewerDeliveryTime(): void
    {
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        try {
            $GLOBALS['shieldx_test_options'] = [];
            $late = new ScheduledScanSettings();
            self::assertTrue((new ScheduledScanSettings())->recordRun(['status' => 'completed'], true));
            self::assertTrue($late->recordRun(['status' => 'completed'], false));
            self::assertNotEmpty(ScheduledScanSettings::fromWordPress()->all()['last_report_sent_at']);
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
            \ShieldX\Core\RequestCache::clear();
        }
    }


    public function testScheduledErrorsRetainOnlyCompleteCharactersAtByteLimit(): void
    {
        foreach ([252, 253, 254, 255] as $n) {
            $input = ['last_error' => str_repeat('x', $n) . "\xe2\x82\xac"];
            $jobs = [
                new ScheduledScanSettings(['sections' => [ScheduledScanSettings::TYPE_FILE => $input]]),
                new \ShieldX\Maintenance\ScheduledBackupSettings($input),
                new \ShieldX\Maintenance\ScheduledRestorePointSettings($input),
            ];
            foreach ($jobs as $job) {
                self::assertSame($n === 252 ? $input['last_error'] : str_repeat('x', $n), $job->all()['last_error']);
                self::assertNotFalse(json_encode($job->all()));
            }
        }
    }

    public function testEveryEnabledSectionNeedsATimerOrExternalRunner(): void
    {
        $ready = new \ReflectionMethod(\ShieldX\Core\Plugin::class, 'scheduledScansReady');
        if (PHP_VERSION_ID < 80100) {
            $ready->setAccessible(true);
        }
        $sections = ['file' => ['enabled' => false], 'database' => ['enabled' => true]];
        self::assertFalse($ready->invoke(null, ['sections' => $sections]));
        $sections['database']['external_runner_enabled'] = true;
        self::assertTrue($ready->invoke(null, ['sections' => $sections]));
        $sections['file'] = ['enabled' => true, 'next_run' => gmdate('c', time() + 60)];
        self::assertTrue($ready->invoke(null, ['sections' => $sections]));
    }

    public function testDefaultsCreateProtectedExternalUrl(): void
    {
        $settings = new ScheduledScanSettings();
        $all = $settings->all();

        self::assertFalse($settings->enabled());
        self::assertFalse($settings->externalRunnerEnabled());
        self::assertMatchesRegularExpression('/^[a-f0-9]{48}$/', $settings->externalToken());
        self::assertSame('https://example.test/autoscan', $all['external_url']);
        self::assertArrayHasKey('sections', $all);
        self::assertArrayHasKey('file', $all['sections']);
        self::assertArrayHasKey('database', $all['sections']);
        self::assertArrayHasKey('vulnerability', $all['sections']);
        self::assertSame('https://example.test/autoscan', $all['sections']['database']['external_url']);
        self::assertTrue($settings->matchesExternalToken($settings->externalToken()));
        self::assertSame('database', $settings->typeFromExternalToken($settings->externalToken('database')));
        self::assertFalse($settings->matchesExternalToken('wrong'));
    }

    public function testLegacyFileCountSettingMigratesToUnlimited(): void
    {
        $settings = new ScheduledScanSettings([
            'sections' => [
                'file' => [
                    'enabled' => 'yes',
                    'recurrence' => 'minute',
                    'max_files' => 999999,
                    'email_reports_enabled' => 'on',
                    'alert_on_issues' => '0',
                    'alert_on_failure' => '1',
                    'external_runner_enabled' => '0',
                    'external_token' => 'abc',
                    'scopes' => ['plugins', '../bad', 'themes'],
                    'recipients' => "admin@example.test\nbad\nops@example.test",
                ],
            ],
        ]);

        self::assertFalse($settings->enabled(), 'An unsupported minute schedule must stay paused.');
        self::assertSame('daily', $settings->recurrence());
        self::assertSame(0, $settings->maxFiles());
        self::assertSame(0, $settings->all()['sections']['file']['max_files']);
        self::assertTrue($settings->emailReportsEnabled());
        self::assertFalse($settings->alertOnIssues());
        self::assertTrue($settings->alertOnFailure());
        self::assertFalse($settings->externalRunnerEnabled());
        self::assertMatchesRegularExpression('/^[a-f0-9]{48}$/', $settings->externalToken());
        self::assertSame(['plugins', 'themes'], $settings->scopes());
        self::assertSame(['admin@example.test', 'ops@example.test'], $settings->recipients());
        self::assertSame(['database'], $settings->scopes('database'));
        self::assertSame([], $settings->scopes('vulnerability'));
    }

    public function testSectionSettingsAreIndependent(): void
    {
        $settings = new ScheduledScanSettings([
            'sections' => [
                'file' => [
                    'enabled' => '1',
                    'recurrence' => 'hourly',
                    'scopes' => ['plugins'],
                    'external_token' => ExternalRunnerToken::protect('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),
                    'external_token_hash' => ExternalRunnerToken::hash('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),
                ],
                'database' => [
                    'enabled' => '0',
                    'recurrence' => 'weekly',
                    'scopes' => ['database'],
                    'external_token' => ExternalRunnerToken::protect('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'),
                    'external_token_hash' => ExternalRunnerToken::hash('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'),
                ],
                'vulnerability' => [
                    'enabled' => 'yes',
                    'recurrence' => 'twicedaily',
                    'external_token' => ExternalRunnerToken::protect('cccccccccccccccccccccccccccccccccccccccccccccccc'),
                    'external_token_hash' => ExternalRunnerToken::hash('cccccccccccccccccccccccccccccccccccccccccccccccc'),
                ],
            ],
        ]);

        self::assertTrue($settings->enabled('file'));
        self::assertFalse($settings->enabled('database'));
        self::assertTrue($settings->enabled('vulnerability'));
        self::assertSame('hourly', $settings->recurrence('file'));
        self::assertSame('weekly', $settings->recurrence('database'));
        self::assertSame('twicedaily', $settings->recurrence('vulnerability'));
        self::assertSame(['plugins'], $settings->scopes('file'));
        self::assertSame(['database'], $settings->scopes('database'));
        self::assertSame('vulnerability', $settings->typeFromExternalToken('cccccccccccccccccccccccccccccccccccccccccccccccc'));
    }

    public function testExplicitRecipientsReplaceTheEntireList(): void
    {
        $settings = new ScheduledScanSettings();
        foreach ([['one@example.test', 'two@example.test'], ['one@example.test'], []] as $addresses) {
            $settings->save(['sections' => ['file' => ['recipients' => $addresses]]]);
            self::assertSame($addresses, $settings->recipients());
        }
    }

    public function testSaveAllowsNarrowingSectionScopes(): void
    {
        $settings = new ScheduledScanSettings([
            'sections' => [
                'file' => [
                    'enabled' => true,
                    'scopes' => ['plugins', 'themes', 'uploads'],
                ],
            ],
        ]);

        $settings->save([
            'sections' => [
                'file' => [
                    'scopes' => ['plugins'],
                ],
            ],
        ]);

        self::assertSame(['plugins'], $settings->scopes('file'));
    }

    public function testExternalTokensAreEncryptedAndHashedAtRest(): void
    {
        $previousOptions = $GLOBALS['shieldx_test_options'] ?? null;
        $token = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $protected = ExternalRunnerToken::protect($token);
        $GLOBALS['shieldx_test_options'] = [
            ScheduledScanSettings::OPTION_NAME => [
                'sections' => [
                    'file' => [
                        'external_token' => $protected,
                        'external_token_hash' => ExternalRunnerToken::hash($token),
                    ],
                ],
            ],
        ];

        try {
            $settings = ScheduledScanSettings::fromWordPress();
            $stored = $GLOBALS['shieldx_test_options'][ScheduledScanSettings::OPTION_NAME]['sections']['file'];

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

    public function testRecordRunStoresLastRunState(): void
    {
        $settings = new ScheduledScanSettings([
            'sections' => [
                'file' => [
                    'external_token' => '1234567890abcdef1234567890abcdef1234567890abcdef',
                ],
            ],
        ]);

        $settings->recordRun([
            'scan_id' => 'abcdef1234567890',
            'status' => 'completed',
            'issues_found' => 2,
        ], true);
        $all = $settings->all();

        self::assertSame('abcdef1234567890', $all['last_scan_id']);
        self::assertSame('completed', $all['last_status']);
        self::assertSame(2, $all['last_issues_found']);
        self::assertNotSame('', $all['last_run_at']);
        self::assertNotSame('', $all['last_report_sent_at']);
    }

    public function testConcurrentScanCompletionsPreserveConfigurationAndOtherRunHistory(): void
    {
        $previous = $GLOBALS['shieldx_test_options'];
        try {
            $GLOBALS['shieldx_test_options'] = [];
            $initial = ScheduledScanSettings::fromWordPress();
            $snapshot = get_option(ScheduledScanSettings::OPTION_NAME);
            $fileRunner = new ScheduledScanSettings($snapshot);
            $dbRunner = new ScheduledScanSettings($snapshot);
            $initial->save(['sections' => ['database' => ['enabled' => true, 'recurrence' => 'hourly']]]);
            $updated = get_option(ScheduledScanSettings::OPTION_NAME);
            $dbRunner->recordRun(['scan_id' => 'db-1', 'status' => 'completed'], true, 'database');
            $fileRunner->recordRun(['scan_id' => 'file-1', 'status' => 'completed'], false, 'file');
            self::assertSame($updated, get_option(ScheduledScanSettings::OPTION_NAME));

            $fresh = ScheduledScanSettings::fromWordPress();
            self::assertTrue($fresh->enabled('database'));
            self::assertSame('hourly', $fresh->recurrence('database'));
            self::assertSame('db-1', $fresh->section('database')['last_scan_id']);
            self::assertNotEmpty($fresh->section('database')['last_report_sent_at']);
            self::assertSame('file-1', $fresh->all()['last_scan_id']);
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
            \ShieldX\Core\RequestCache::clear();
        }
    }

    public function testRecordRunStoresSectionRunState(): void
    {
        $settings = new ScheduledScanSettings([
            'sections' => [
                'database' => [
                    'external_token' => 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                ],
            ],
        ]);

        $settings->recordRun([
            'scan_id' => 'dbscan',
            'status' => 'failed',
            'issues_found' => 1,
            'error' => 'boom',
        ], false, 'database');
        $all = $settings->all();

        self::assertSame('', $all['last_scan_id']);
        self::assertSame('dbscan', $all['sections']['database']['last_scan_id']);
        self::assertSame('failed', $all['sections']['database']['last_status']);
        self::assertSame(1, $all['sections']['database']['last_issues_found']);
        self::assertSame('boom', $all['sections']['database']['last_error']);
    }

    public function testInvalidSavedExternalTokenRotationIsAudited(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Scanner/ScheduledScanSettings.php');

        self::assertStringContainsString('scan.external_token_rotated', $source);
        self::assertStringContainsString('invalid_saved_token', $source);
        self::assertStringContainsString('Audit logging must not prevent settings recovery', $source);
        self::assertStringNotContainsString("'external_token' => \$token", $source);
    }

    public function testWeeklyCronScheduleIsAdded(): void
    {
        $schedules = ScheduledScanRunner::cronSchedules([]);

        self::assertArrayHasKey('weekly', $schedules);
        self::assertSame(604800, $schedules['weekly']['interval']);
    }

    public function testNextRunTimestampUsesSelectedRecurrence(): void
    {
        $now = 1710000000;

        self::assertSame($now + 3600, ScheduledScanRunner::nextRunTimestamp('hourly', $now));
        self::assertSame($now + 43200, ScheduledScanRunner::nextRunTimestamp('twicedaily', $now));
        self::assertSame($now + 86400, ScheduledScanRunner::nextRunTimestamp('daily', $now));
        self::assertSame($now + 604800, ScheduledScanRunner::nextRunTimestamp('weekly', $now));
        self::assertSame($now + 86400, ScheduledScanRunner::nextRunTimestamp('invalid', $now));
    }

    public function testScheduledScanEmailContentUsesStructuredHtml(): void
    {
        $runner = (new \ReflectionClass(ScheduledScanRunner::class))->newInstanceWithoutConstructor();
        $method = new \ReflectionMethod(ScheduledScanRunner::class, 'mailContent');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $html = (string) $method->invoke($runner, [
            'scan_type' => 'file',
            'status' => 'completed',
            'scan_id' => 'scan-123',
            'scope_label' => 'Plugins',
            'files_total' => 10,
            'files_scanned' => 9,
            'files_skipped' => 1,
            'files_hash_checked' => 7,
            'database_items_scanned' => 0,
            'issues_found' => 2,
        ]);

        self::assertStringContainsString('Scheduled scan found issues', $html);
        self::assertStringContainsString('border-left:5px solid #d97706', $html);
        self::assertStringContainsString('Scan ID', $html);
        self::assertStringContainsString('scan-123', $html);
        self::assertStringNotContainsString('<pre', $html);
    }

    public function testMalformedScopeCannotExpandToAll(): void
    {
        $settings = new ScheduledScanSettings();
        self::assertTrue($settings->save(['enabled' => true, 'scopes' => ['plugins']]));
        self::assertFalse($settings->save(['enabled' => true, 'scopes' => ['a/l/l']]));
        self::assertSame(['plugins'], $settings->scopes());
    }
}
