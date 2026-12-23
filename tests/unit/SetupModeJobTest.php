<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\RequestCache;
use ShieldX\Core\SetupModeJob;
use ShieldX\Maintenance\BackupStorageSettings;

final class SetupModeJobTest extends TestCase
{
    /** @var array<string,mixed> */
    private $calls;

    /** @var array<int,array<string,mixed>> */
    private $batches;

    /** @var bool */
    private $authorized;

    public function testLockDiagnosticsDistinguishContentionAndDatabaseFailure(): void
    {
        $db = new class {
            public $result;
            public $last_error = '';
            public function prepare($sql, $value) { return $sql; }
            public function get_var($sql) { return $this->result; }
        };
        $db->last_error = 'Lost connection (private account details)';
        self::assertNull(\ShieldX\Database\SetupLock::acquire($db, 'setup', $message));
        self::assertSame('The database connection was lost while acquiring the setup lock.', $message);
        $db->last_error = '';
        self::assertNull(\ShieldX\Database\SetupLock::acquire($db, 'setup', $message));
        self::assertSame('', $message);
        $db->result = '0';
        self::assertFalse(\ShieldX\Database\SetupLock::acquire($db, 'setup', $message));
        $db->result = '1';
        self::assertTrue(\ShieldX\Database\SetupLock::acquire($db, 'setup', $message));
    }

    protected function setUp(): void
    {
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_cron_events'] = [];
        $GLOBALS['shieldx_test_cron_mutations'] = [];
        $this->calls = ['start' => [], 'batch' => [], 'resume' => [], 'apply' => [], 'notify' => []];
        $this->batches = [];
        $this->authorized = true;
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['shieldx_test_refused_single_events'], $GLOBALS['shieldx_test_refused_deletes']);
        unset($GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_cron_events'], $GLOBALS['shieldx_test_cron_mutations']);
    }

    public function testRefusedSetupWorkerCanBeScheduledAgainWithoutDuplicatingWork(): void
    {
        $job = $this->job();
        $GLOBALS['shieldx_test_refused_single_events'] = [SetupModeJob::HOOK];
        self::assertSame('paused', $job->start('normal', false, 7)['status']);
        self::assertSame('paused', $job->status()['status']);
        self::assertFalse(wp_next_scheduled(SetupModeJob::HOOK));
        unset($GLOBALS['shieldx_test_refused_single_events']);
        self::assertSame('queued', $job->start('normal', false, 7)['status']);
        self::assertNotFalse(wp_next_scheduled(SetupModeJob::HOOK));
        self::assertSame([], $this->calls['start']);
    }

    public function testFailedAcknowledgementKeepsSetupUnderReview(): void
    {
        $job = $this->job();
        update_option(SetupModeJob::OPTION, ['scope' => 'setup_changes', 'status' => 'uncertain', 'phase' => 'initializing']);
        $GLOBALS['shieldx_test_refused_deletes'] = [SetupModeJob::OPTION];
        self::assertSame('uncertain', $job->acknowledge()['status']);
        self::assertSame('uncertain', $job->status()['status']);
        unset($GLOBALS['shieldx_test_refused_deletes']);
        self::assertSame('', $job->acknowledge()['status']);
    }

    public function testScopedSetupRetainsEventsAndCompletesWithoutExportingThem(): void
    {
        update_option(\ShieldX\Core\Activator::SETUP_PENDING, 1);
        $calls = ['apply' => 0, 'notify' => 0];
        $job = $this->job([
            'scope_prepare' => static function (string $mode, bool $lockdown, int $userId, string $policy): array {
                self::assertSame('retain', $policy);
                return ['ok' => true, 'restore_id' => 'restore-test'];
            },
            'scope_apply' => static function (string $id, string $mode, bool $lockdown, int $userId, string $policy) use (&$calls): array {
                self::assertSame('retain', $policy);
                $calls['apply']++;
                return ['mode' => 'normal', 'warnings' => []];
            },
            'scope_export_start' => static function (): array { self::fail('Retained events must not be exported.'); },
            'scope_mirror' => static function (): array { self::fail('Retained events must not be mirrored.'); },
            'scope_finalize' => static function (string $id, string $backupId): array {
                self::assertSame('restore-test', $id);
                self::assertSame('', $backupId);
                return ['ok' => true];
            },
            'remote_enabled' => static function (): bool { return false; },
            'notify' => static function () use (&$calls): void { $calls['notify']++; },
        ]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'ok' => true, 'scope' => 'setup_changes', 'event_policy' => 'retain', 'status' => 'queued', 'phase' => 'queued',
            'mode' => 'normal', 'apply_lockdown' => false, 'user_id' => 7, 'restore_id' => '',
        ];
        $job->step();
        self::assertSame('scope_apply_ready', $job->status()['phase']);
        $job->step();
        self::assertSame('scope_finalize', $job->status()['phase']);
        self::assertTrue((bool) get_option(\ShieldX\Core\Activator::SETUP_PENDING));
        $job->step();
        $job->step();
        self::assertSame('completed', $job->status()['status']);
        self::assertFalse(get_option(\ShieldX\Core\Activator::SETUP_PENDING));
        self::assertSame(['apply' => 1, 'notify' => 1], $calls);
    }

    public function testScopedSubmissionsRetainScopeAcrossReload(): void
    {
        $job = $this->job(['scope_enabled' => static function (): bool { return true; }]);
        self::assertSame('setup_changes', $job->start('normal', false, 7)['scope']);
        self::assertSame('setup_changes', $this->job()->status()['scope']);
    }

    public function testNewSubmissionsUseTargetedScopeByDefault(): void
    {
        $queued = (new SetupModeJob())->start('normal', false, 7);
        self::assertSame('setup_changes', $queued['scope']);
        self::assertSame('retain', $queued['event_policy']);
    }

    public function testSetupStopsBeforeChangesWhenDrivePreChangeProtectionIsUnavailable(): void
    {
        $job = $this->job([
            'scope_enabled' => static function (): bool { return true; },
            'scope_prepare' => static function (): array { return ['ok' => true, 'restore_id' => 'restore-test']; },
            'scope_apply' => static function (): array { self::fail('The profile must wait for the required Drive backup.'); },
        ]);
        $job->start('normal', false, 7);
        $job->step();
        self::assertSame('scope_apply_ready', $job->status()['phase']);
        $GLOBALS['shieldx_test_options'][BackupStorageSettings::OPTION_NAME] = ['mode' => 'both'];
        RequestCache::clear();
        try {
            $result = $job->step();
            self::assertSame('failed', $result['status']);
            self::assertStringContainsString('No profile changes were applied', $result['message']);
        } finally {
            RequestCache::clear();
        }
    }

    public function testScopedEventExportFailureRequiresReviewAfterApply(): void
    {
        $job = $this->job(['scope_export_start' => static function (): array { return ['ok' => false, 'status' => 'failed']; }]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'running', 'phase' => 'scope_export_start',
            'scope_applied' => true, 'mode' => 'normal', 'restore_id' => 'restore-test', 'user_id' => 7,
        ];
        $job->step();
        self::assertSame('uncertain', $job->status()['status']);
        self::assertStringContainsString('Setup was applied', $job->status()['message']);
    }

    public function testScopedUploadFailureRetainsLocalPointWithoutRepeatingApply(): void
    {
        $calls = ['notify' => 0, 'apply' => 0];
        $job = $this->job([
            'upload' => static function (): array { return ['status' => 'failed', 'message' => 'Drive unavailable']; },
            'scope_apply' => static function () use (&$calls): array { $calls['apply']++; return []; },
            'notify' => static function () use (&$calls): void { $calls['notify']++; },
        ]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'running', 'phase' => 'scope_upload', 'scope_applied' => true,
            'mode' => 'normal', 'restore_id' => 'restore-test', 'user_id' => 7,
            'result' => ['mode' => 'normal', 'warnings' => []],
        ];
        $job->step();
        self::assertSame('completed', $job->status()['status']);
        self::assertContains('Drive unavailable', $job->status()['result']['warnings']);
        self::assertSame(['notify' => 1, 'apply' => 0], $calls);
    }

    public function testScopedUploadRejectsInvalidLocalPointAfterApply(): void
    {
        $job = $this->job(['upload' => static function (): array {
            return ['status' => 'failed', 'local_invalid' => true];
        }]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'running', 'phase' => 'scope_upload',
            'scope_applied' => true, 'mode' => 'normal', 'restore_id' => 'restore-test', 'user_id' => 7,
        ];
        $job->step();
        self::assertSame('uncertain', $job->status()['status']);
        self::assertStringContainsString('Setup was applied', $job->status()['message']);
    }

    public function testInterruptedScopedSetupRequiresReviewedRecoveryAndIsNeverReapplied(): void
    {
        $calls = ['reconcile' => 0, 'apply' => 0, 'notify' => 0];
        $job = $this->job([
            'scope_reconcile' => static function () use (&$calls): array { $calls['reconcile']++; return ['ok' => true, 'events' => 'unchanged']; },
            'scope_apply' => static function () use (&$calls): array { $calls['apply']++; return []; },
            'scope_export_start' => static function (string $id, string $mode): array {
                return ['ok' => true, 'status' => 'completed', 'backup_id' => ''];
            },
            'scope_finalize' => static function (string $id, string $backupId): array {
                return ['ok' => true];
            },
            'remote_enabled' => static function (): bool { return false; },
            'notify' => static function () use (&$calls): void { $calls['notify']++; },
        ]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'uncertain', 'phase' => 'applying',
            'mode' => 'normal', 'apply_lockdown' => false, 'restore_id' => 'restore-test', 'user_id' => 7,
        ];
        self::assertFalse($job->acknowledge()['ok']);
        self::assertSame('uncertain', $job->status()['status']);
        self::assertSame('scope_count', $job->recoverUncertain(7)['phase']);
        $job->step();
        $job->step();
        $job->step();
        self::assertSame('completed', $job->status()['status']);
        self::assertStringContainsString('interrupted setup', $job->status()['message']);
        self::assertSame(['reconcile' => 1, 'apply' => 0, 'notify' => 0], $calls);
    }

    public function testReviewedRecoveryReusesAlreadySealedBackup(): void
    {
        $job = $this->job([
            'scope_reconcile' => static function (): array { return ['ok' => true, 'sealed' => true, 'backup_id' => 'existing-backup']; },
        ]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'uncertain', 'phase' => 'scope_finalize',
            'mode' => 'normal', 'apply_lockdown' => false, 'restore_id' => 'restore-test', 'user_id' => 7,
        ];
        $state = $job->recoverUncertain(7);
        self::assertSame('scope_finalize', $state['phase']);
        self::assertSame('existing-backup', $state['database_backup_id']);
    }

    public function testVisitorEventCountResumesAcrossWorkerReloads(): void
    {
        $calls = 0;
        $job = $this->job(['scope_count' => static function () use (&$calls): array {
            $calls++;
            return ['status' => $calls === 1 ? 'running' : 'completed'];
        }]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'running', 'phase' => 'scope_count',
            'scope_applied' => true, 'mode' => 'normal', 'restore_id' => 'restore-test', 'user_id' => 7,
        ];
        self::assertSame('scope_count', $job->step()['phase']);
        self::assertSame('scope_export_start', $job->step()['phase']);
        self::assertSame(2, $calls);
    }

    public function testLegacyPendingMirrorIsAbortedWithoutApplyingChanges(): void
    {
        $calls = ['mirror' => 0, 'abort' => 0];
        $job = $this->job([
            'scope_mirror' => static function () use (&$calls): array { $calls['mirror']++; return ['status' => 'running']; },
            'scope_abort_mirror' => static function () use (&$calls): void { $calls['abort']++; },
        ]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'running', 'phase' => 'scope_mirror',
            'mode' => 'normal', 'restore_id' => 'restore-test', 'user_id' => 7,
        ];
        self::assertSame('failed', $job->step()['status']);
        self::assertSame(['mirror' => 0, 'abort' => 1], $calls);
    }

    public function testLegacyApplyReadyIsAbortedBeforeAnySettingsChange(): void
    {
        $applied = false;
        $job = $this->job([
            'scope_apply' => static function () use (&$applied): array { $applied = true; return []; },
            'scope_abort_mirror' => static function (): void {},
        ]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'running', 'phase' => 'scope_apply_ready',
            'mode' => 'normal', 'apply_lockdown' => false, 'restore_id' => 'restore-test', 'user_id' => 7,
        ];
        $result = $job->step();
        self::assertSame('failed', $result['status']);
        self::assertFalse($applied);
    }

    public function testPausedLegacyMirrorIsAbortedOnResumeAndCanBeRetried(): void
    {
        $aborted = 0;
        $job = $this->job([
            'scope_abort_mirror' => static function () use (&$aborted): void { $aborted++; },
            'scope_enabled' => static function (): bool { return true; },
        ]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'paused', 'phase' => 'scope_mirror',
            'mode' => 'normal', 'restore_id' => 'restore-test', 'user_id' => 7,
        ];
        self::assertFalse($job->start('normal', false, 7)['ok']);
        self::assertSame('failed', $job->resume()['status']);
        self::assertSame(1, $aborted);
        self::assertSame('retain', $job->start('normal', false, 7)['event_policy']);
    }

    public function testMirrorCleanupFailureBlocksAnotherJob(): void
    {
        $job = $this->job([
            'scope_mirror' => static function (): array { throw new \RuntimeException('Mirror failed.'); },
            'scope_abort_mirror' => static function (): void { throw new \RuntimeException('Cleanup failed.'); },
        ]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'running', 'phase' => 'scope_mirror',
            'mode' => 'normal', 'restore_id' => 'restore-test', 'user_id' => 7,
        ];
        self::assertSame('uncertain', $job->step()['status']);
        self::assertFalse($job->start('extreme', false, 7)['ok']);
    }

    public function testReviewedInterruptedMirrorStopsWithoutApplyingProfile(): void
    {
        $calls = ['abort' => 0, 'apply' => 0];
        $job = $this->job([
            'scope_abort_mirror' => static function () use (&$calls): void { $calls['abort']++; },
            'scope_apply' => static function () use (&$calls): array { $calls['apply']++; return []; },
        ]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'uncertain', 'phase' => 'scope_mirror',
            'mode' => 'normal', 'restore_id' => 'restore-test', 'user_id' => 7,
        ];
        self::assertSame('failed', $job->recoverUncertain(7)['status']);
        self::assertSame(['abort' => 1, 'apply' => 0], $calls);
    }

    public function testReviewedInterruptedApplyCanStopAnUncommittedMirror(): void
    {
        $job = $this->job(['scope_reconcile' => static function (): array { return ['ok' => true, 'aborted' => true]; }]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'uncertain', 'phase' => 'applying',
            'mode' => 'normal', 'restore_id' => 'restore-test', 'user_id' => 7,
        ];
        self::assertSame('failed', $job->recoverUncertain(7)['status']);
    }

    public function testInterruptedApplyStopsRemainingMirrorTriggersBeforeReview(): void
    {
        $stopped = 0;
        $job = $this->job(['scope_stop_for_deactivation' => static function () use (&$stopped): void { $stopped++; }]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'applying', 'phase' => 'applying',
            'mode' => 'normal', 'restore_id' => 'restore-test', 'user_id' => 7,
        ];
        self::assertSame('uncertain', $job->step()['status']);
        self::assertSame(1, $stopped);
    }

    public function testDeactivationStopsAnActiveMirror(): void
    {
        $stopped = [];
        $job = $this->job(['scope_stop_for_deactivation' => static function (string $id, string $mode) use (&$stopped): void {
            $stopped[] = [$id, $mode];
        }]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'running', 'phase' => 'scope_mirror',
            'mode' => 'normal', 'restore_id' => 'restore-test', 'user_id' => 7,
        ];
        $job->prepareDeactivation();
        self::assertSame([['restore-test', 'normal']], $stopped);
        self::assertSame('failed', $job->status()['status']);
    }

    public function testDeactivationPreservesReviewStateAfterApplying(): void
    {
        $job = $this->job(['scope_stop_for_deactivation' => static function (): void {}]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'status' => 'applying', 'phase' => 'applying',
            'mode' => 'normal', 'restore_id' => 'restore-test', 'user_id' => 7,
        ];
        $job->prepareDeactivation();
        self::assertSame('uncertain', $job->status()['status']);
    }

    public function testRetainedEventsDoNotRequireEventSnapshotPrivileges(): void
    {
        $prepared = false;
        $job = $this->job([
            'scope_validate' => static function (): void { throw new \RuntimeException('Database metadata is not visible.'); },
            'scope_prepare' => static function () use (&$prepared): array { $prepared = true; return ['ok' => true, 'restore_id' => 'restore-test']; },
        ]);
        $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = [
            'scope' => 'setup_changes', 'event_policy' => 'retain', 'status' => 'queued', 'phase' => 'queued',
            'mode' => 'normal', 'apply_lockdown' => false, 'restore_id' => '', 'user_id' => 7,
        ];
        $result = $job->step();
        self::assertSame('scope_apply_ready', $result['phase']);
        self::assertTrue($prepared);
    }

    public function testSetupCannotStartWhileScopedRestoreNeedsReview(): void
    {
        $GLOBALS['shieldx_test_options']['shieldx_setup_scope_restore'] = ['status' => 'uncertain'];
        self::assertFalse($this->job()->start('normal', false, 7)['ok']);
        self::assertFalse($this->job()->applyWithoutBackup('normal', false, 7)['ok']);
    }

    public function testLockdownCannotBeRequestedForAnUnsupportedProfile(): void
    {
        $job = $this->job();
        self::assertFalse($job->start('normal', true, 7)['ok']);
        self::assertFalse($job->applyWithoutBackup('extreme', true, 7)['ok']);
        self::assertSame([], $job->status());
    }

    public function testQueuedJobSurvivesReloadAndAppliesOnceAfterBackupCompletes(): void
    {
        $job = $this->job();
        $queued = $job->start('panic', true, 7);

        self::assertSame('queued', $queued['status']);
        self::assertCount(0, $this->calls['start']);
        self::assertCount(0, $this->calls['apply']);
        self::assertSame('queued', $this->job()->status()['status']);

        $job->step();
        self::assertSame([['panic', 7]], $this->calls['start']);
        self::assertCount(0, $this->calls['apply']);

        $this->batches[] = $this->restoreResult('running');
        $job->step();
        self::assertCount(0, $this->calls['apply']);

        $this->batches[] = $this->restoreResult('completed');
        $job->step();
        self::assertCount(0, $this->calls['apply']);
        $this->job()->step();
        self::assertSame([['panic', true, 7]], $this->calls['apply']);
        self::assertSame('completed', $this->job()->status()['status']);

        $job->step();
        self::assertCount(1, $this->calls['apply']);
        self::assertCount(1, $this->calls['notify']);
    }

    public function testRepeatSubmissionReusesPendingJobAndOriginalSelection(): void
    {
        $job = $this->job();
        $job->start('extreme', false, 7);
        $job->start('panic', true, 8);
        $job->step();
        self::assertSame([['extreme', 7]], $this->calls['start']);

        $this->batches[] = $this->restoreResult('completed');
        $job->step();
        $job->step();
        self::assertSame([['extreme', false, 7]], $this->calls['apply']);
    }

    public function testFailedBackupNeverAppliesProfile(): void
    {
        $job = $this->job();
        $job->start('normal', false, 7);
        $job->step();
        $this->batches[] = $this->restoreResult('failed');
        $job->step();
        $job->step();

        self::assertSame('failed', $job->status()['status']);
        self::assertCount(0, $this->calls['apply']);
    }

    public function testPausedBackupCanResumeWithoutStartingAnotherBackup(): void
    {
        $job = $this->job();
        $job->start('normal', false, 7);
        $job->step();
        $this->batches[] = $this->restoreResult('paused');
        $job->step();
        self::assertSame('paused', $job->status()['status']);

        $job->resume();
        self::assertSame(['restore-test'], $this->calls['resume']);
        self::assertCount(1, $this->calls['start']);
        $this->batches[] = $this->restoreResult('completed');
        $job->step();
        $job->step();
        self::assertCount(1, $this->calls['apply']);
    }

    public function testAuthorizationLossPreventsApply(): void
    {
        $job = $this->job();
        $job->start('normal', false, 7);
        $job->step();
        $this->batches[] = $this->restoreResult('completed');
        $job->step();
        $this->authorized = false;
        $job->step();

        self::assertSame('failed', $job->status()['status']);
        self::assertCount(0, $this->calls['apply']);
    }

    public function testTruncatedRestorePointDoesNotAllowProfileChanges(): void
    {
        $job = $this->job();
        $job->start('normal', false, 7);
        $job->step();
        $this->batches[] = array_merge($this->restoreResult('completed'), ['truncated' => true]);
        $job->step();
        $job->step();

        self::assertSame('failed', $job->status()['status']);
        self::assertCount(0, $this->calls['apply']);
    }

    public function testInterruptedApplyRequiresReviewAndIsNotRepeated(): void
    {
        $attempts = 0;
        $job = $this->job([
            'apply' => static function () use (&$attempts): array {
                $attempts++;
                throw new \RuntimeException('Interrupted after a possible change.');
            },
        ]);
        $job->start('normal', false, 7);
        $job->step();
        $this->batches[] = $this->restoreResult('completed');
        $job->step();
        $job->step();
        $job->step();

        self::assertSame('uncertain', $job->status()['status']);
        self::assertSame(1, $attempts);
        self::assertCount(0, $this->calls['notify']);
        self::assertFalse($job->start('panic', false, 7)['ok']);
    }

    public function testInterruptedInitializationRequiresReviewBeforeStartingAnotherBackup(): void
    {
        $attempts = 0;
        $job = $this->job([
            'start' => static function () use (&$attempts): array {
                $attempts++;
                throw new \RuntimeException('Interrupted after possible backup creation.');
            },
        ]);
        $job->start('normal', false, 7);
        $job->step();
        $job->step();

        self::assertSame('uncertain', $job->status()['status']);
        self::assertSame(1, $attempts);
        self::assertCount(0, $this->calls['apply']);
    }

    public function testCompletedBackupCanBeRecoveredWhenItsWorkerStateIsGone(): void
    {
        $recoveries = [];
        $job = $this->job([
            'recover' => function (string $restoreId) use (&$recoveries): array {
                $recoveries[] = $restoreId;
                return $this->restoreResult('completed');
            },
        ]);
        $job->start('normal', false, 7);
        $job->step();
        $this->batches[] = $this->restoreResult('failed');
        $job->step();
        $job->step();

        self::assertSame(['restore-test'], $recoveries);
        self::assertSame('completed', $job->status()['status']);
        self::assertCount(1, $this->calls['apply']);
    }

    public function testConcurrentWorkerCannotAdvanceAnAlreadyLockedJob(): void
    {
        $job = $this->job();
        $job->start('normal', false, 7);
        // A single event is removed by WP-Cron before its callback runs.
        $GLOBALS['shieldx_test_cron_events'] = [];
        $GLOBALS['shieldx_test_options']['shieldx_setup_mode_job_lock'] = [
            'owner' => 'other-worker',
            'expires' => time() + 60,
        ];

        self::assertSame('queued', $job->step()['status']);
        self::assertCount(0, $this->calls['start']);
        self::assertSame('other-worker', $GLOBALS['shieldx_test_options']['shieldx_setup_mode_job_lock']['owner']);
        self::assertNotFalse(wp_next_scheduled(SetupModeJob::HOOK));
    }

    public function testUncheckedRestorePointAppliesImmediatelyWithoutStartingBackup(): void
    {
        $result = $this->job()->applyWithoutBackup('panic', true, 7);

        self::assertSame('completed', $result['status']);
        self::assertSame([['panic', true, 7]], $this->calls['apply']);
        self::assertCount(0, $this->calls['start']);
        self::assertSame([], $result['result']['warnings']);
        self::assertCount(1, $this->calls['notify']);
    }

    public function testDisabledRestorePointPolicyIsReportedAsAnApplicationWarning(): void
    {
        $result = $this->job()->applyWithoutBackup('normal', false, 7, true);

        self::assertSame('completed', $result['status']);
        self::assertCount(0, $this->calls['start']);
        self::assertCount(1, $result['result']['warnings']);
        self::assertStringContainsString('disabled', $result['result']['warnings'][0]);
        self::assertSame($result['result']['warnings'], $this->calls['notify'][0]['warnings']);
    }

    public function testDatabaseBackupWarningsSurviveUntilSetupCompletes(): void
    {
        $job = $this->job();
        $job->start('normal', false, 7);
        $job->step();
        $this->batches[] = array_merge($this->restoreResult('completed'), [
            'database_warning_count' => 3,
            'database_warning_details' => ['First database warning', 'Second database warning'],
        ]);
        $job->step();
        $completed = $this->job()->step();

        self::assertSame('completed', $completed['status']);
        $warnings = $completed['result']['warnings'];
        $warningText = implode(' ', $warnings);
        self::assertStringContainsString('3', $warningText);
        self::assertStringContainsString('First database warning', $warningText);
        self::assertStringContainsString('Second database warning', $warningText);
        self::assertSame($warnings, $this->job()->status()['result']['warnings']);
        self::assertSame($warnings, $this->calls['notify'][0]['warnings']);
    }

    public function testDatabaseWarningCountIsShownEvenWithoutDetails(): void
    {
        $job = $this->job();
        $job->start('normal', false, 7);
        $job->step();
        $this->batches[] = array_merge($this->restoreResult('completed'), [
            'database_warning_count' => 2,
            'database_warning_details' => [],
        ]);
        $job->step();
        $completed = $job->step();

        self::assertStringContainsString('2', implode(' ', $completed['result']['warnings']));
    }

    public function testFilesOnlyRestorePointIsReported(): void
    {
        $job = $this->job();
        $job->start('normal', false, 7);
        $job->step();
        $this->batches[] = array_merge($this->restoreResult('completed'), ['database_backup_id' => '']);
        $job->step();
        $completed = $job->step();

        self::assertSame('completed', $completed['status']);
        self::assertStringContainsString('database', strtolower(implode(' ', $completed['result']['warnings'])));
    }

    public function testImmediateApplyIsBlockedByPendingBackup(): void
    {
        $job = $this->job();
        $job->start('normal', false, 7);
        $result = $job->applyWithoutBackup('panic', true, 7);

        self::assertFalse($result['ok']);
        self::assertSame('queued', $job->status()['status']);
        self::assertCount(0, $this->calls['apply']);
    }

    public function testGoogleUploadRunsInBatchesBeforeProfileApply(): void
    {
        $uploads = [];
        $job = $this->job([
            'remote_enabled' => static function (): bool { return true; },
            'upload' => static function (string $id, bool $resume) use (&$uploads): array {
                $uploads[] = [$id, $resume];
                return count($uploads) === 1
                    ? ['ok' => true, 'status' => 'running', 'percent' => 40]
                    : ['ok' => true, 'status' => 'completed'];
            },
        ]);
        $job->start('normal', false, 7);
        $job->step();
        $this->batches[] = $this->restoreResult('completed');
        self::assertSame('upload', $job->step()['phase']);
        self::assertSame('upload', $job->step()['phase']);
        self::assertCount(0, $this->calls['apply']);
        self::assertSame('apply_ready', $job->step()['phase']);
        self::assertSame('completed', $job->step()['status']);
        self::assertSame([['restore-test', false], ['restore-test', false]], $uploads);
        self::assertSame([], $job->status()['result']['warnings']);
    }

    public function testPausedGoogleUploadResumesWithoutRepeatingBackup(): void
    {
        $uploads = [];
        $job = $this->job([
            'remote_enabled' => static function (): bool { return true; },
            'upload' => static function (string $id, bool $resume) use (&$uploads): array {
                $uploads[] = [$id, $resume];
                return $resume ? ['ok' => true, 'status' => 'completed'] : ['ok' => false, 'status' => 'paused', 'message' => 'Storage unavailable'];
            },
        ]);
        $job->start('normal', false, 7);
        $job->step();
        $this->batches[] = $this->restoreResult('completed');
        $job->step();
        self::assertSame('paused', $job->step()['status']);
        self::assertSame('apply_ready', $job->resume()['phase']);
        self::assertSame('completed', $job->step()['status']);
        self::assertSame([['restore-test', false], ['restore-test', true]], $uploads);
        self::assertCount(1, $this->calls['start']);
    }

    public function testFailedGoogleUploadRetainsWarningAndStillAppliesLocalBackup(): void
    {
        $job = $this->job([
            'remote_enabled' => static function (): bool { return true; },
            'upload' => static function (): array { return ['ok' => false, 'status' => 'failed', 'message' => 'Upload failed; local point retained.']; },
        ]);
        $job->start('normal', false, 7);
        $job->step();
        $this->batches[] = $this->restoreResult('completed');
        $job->step();
        self::assertSame('apply_ready', $job->step()['phase']);
        $completed = $job->step();
        self::assertSame('completed', $completed['status']);
        self::assertContains('Upload failed; local point retained.', $completed['result']['warnings']);
        self::assertCount(1, $this->calls['apply']);
    }

    public function testInvalidLocalBackupDiscoveredDuringUploadBlocksProfile(): void
    {
        $job = $this->job([
            'remote_enabled' => static function (): bool { return true; },
            'upload' => static function (): array { return ['ok' => false, 'status' => 'failed', 'local_invalid' => true, 'message' => 'Missing backup file']; },
        ]);
        $job->start('normal', false, 7);
        $job->step();
        $this->batches[] = $this->restoreResult('completed');
        $job->step();
        self::assertSame('failed', $job->step()['status']);
        $job->step();
        self::assertCount(0, $this->calls['apply']);
    }

    /** @param array<string,callable> $overrides */
    private function job(array $overrides = []): SetupModeJob
    {
        return new SetupModeJob(array_merge([
            // These cases exercise jobs that were already queued by older versions.
            'scope_enabled' => static function (): bool { return false; },
            'profile_supported' => static function (): bool { return false; },
            'scope_validate' => static function (): void {},
            'scope_mirror' => static function (): array { return ['status' => 'completed']; },
            'scope_abort_mirror' => static function (): void {},
            'scope_count' => static function (): array { return ['status' => 'completed']; },
            'start' => function (string $mode, int $userId): array {
                $this->calls['start'][] = [$mode, $userId];
                return $this->restoreResult('running');
            },
            'batch' => function (string $restoreId): array {
                $this->calls['batch'][] = $restoreId;
                return array_shift($this->batches) ?: $this->restoreResult('running');
            },
            'resume' => function (string $restoreId): array {
                $this->calls['resume'][] = $restoreId;
                return $this->restoreResult('running');
            },
            'recover' => static function (string $restoreId): array {
                return [];
            },
            'apply' => function (string $mode, bool $lockdown, int $userId): array {
                $this->calls['apply'][] = [$mode, $lockdown, $userId];
                return ['mode' => $mode, 'warnings' => []];
            },
            'authorize' => function (int $userId): bool {
                return $this->authorized;
            },
            'notify' => function (array $result): void {
                $this->calls['notify'][] = $result;
            },
        ], $overrides));
    }

    /** @return array<string,mixed> */
    private function restoreResult(string $status): array
    {
        return [
            'ok' => $status !== 'failed',
            'status' => $status,
            'restore_id' => 'restore-test',
            'message' => $status === 'failed' ? 'Restore storage is unavailable.' : '',
        ];
    }
}
