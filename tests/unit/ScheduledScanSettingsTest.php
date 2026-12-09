<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Scanner\ScheduledScanRunner;
use ShieldX\Scanner\ScheduledScanSettings;
use ShieldX\Support\ExternalRunnerToken;

final class ScheduledScanSettingsTest extends TestCase
{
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

        self::assertTrue($settings->enabled());
        self::assertSame('daily', $settings->recurrence());
        self::assertSame(0, $settings->maxFiles());
        self::assertSame(0, $settings->all()['sections']['file']['max_files']);
        self::assertTrue($settings->emailReportsEnabled());
        self::assertFalse($settings->alertOnIssues());
        self::assertTrue($settings->alertOnFailure());
        self::assertFalse($settings->externalRunnerEnabled());
        self::assertMatchesRegularExpression('/^[a-f0-9]{48}$/', $settings->externalToken());
        self::assertSame(['bad', 'plugins', 'themes'], $settings->scopes());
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
}
