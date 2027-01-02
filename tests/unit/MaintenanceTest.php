<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\FileTypeSettings;
use ReflectionMethod;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\DatabaseTableReporter;
use ShieldX\Maintenance\LogRotationSettings;
use ShieldX\Maintenance\LogRotator;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScheduledBackupRunner;
use ShieldX\Maintenance\ScheduledBackupSettings;
use ShieldX\Maintenance\ScheduledRestorePointRunner;
use ShieldX\Maintenance\ScheduledRestorePointSettings;
use ShieldX\Security\AuditLogger;
use ShieldX\Storage\FileStorage;

final class MaintenanceTest extends TestCase
{
    public function testUnknownStoredTargetFlagsCleanup(): void
    {
        $settings = LogRotationSettings::normalize(['targets' => ['file_daily_logs', 'unknown']]);
        self::assertTrue($settings['invalid_targets']);
        self::assertSame([], $settings['targets']);
    }

    public function testMixedInvalidPathsPreservePreviousScope(): void
    {
        $policy = new RestorePointSettings();
        self::assertTrue($policy->save(['default_paths' => ['plugins', 'themes']]));
        self::assertFalse($policy->save(['default_paths' => ['plugins', '../wrong']]));
        self::assertSame(['plugins', 'themes'], $policy->defaultPaths([]));
    }

    public function testCleanupResultRefusalWarnsCaller(): void
    {
        $settings = new LogRotationSettings();
        $settings->save(['enabled' => true, 'targets' => ['file_daily_logs']]);
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $GLOBALS['shieldx_test_refused_writes'] = ['shieldx_temp_cleanup_last_result'];
        try {
            $result = (new LogRotator($storage, $settings, null, $this->baseDir))->cleanupTemporaryFiles();
            self::assertSame('completed_with_warnings', $result['status']);
            self::assertStringContainsString('could not be saved', $result['message']);
        } finally {
            $GLOBALS['shieldx_test_refused_writes'] = [];
        }
    }

    /** @var string */
    private $baseDir;

    protected function setUp(): void
    {
        $this->baseDir = sys_get_temp_dir() . '/shieldx-maintenance-test-' . bin2hex(random_bytes(6));
        $GLOBALS['shieldx_test_actions'] = [];
        if (!$this->isInIsolation()) {
            // Backup workers lock a file in the site storage. Tests that run at the same time must not share that folder.
            $this->useSiteStorage($this->baseDir . '/site-storage');
        }
    }

    protected function tearDown(): void
    {
        $this->useSiteStorage(null);
        (new FileStorage($this->baseDir))->remove();
        unset($GLOBALS['shieldx_test_actions']);
    }

    private function useSiteStorage(?string $path): void
    {
        $base = new \ReflectionProperty(FileStorage::class, 'wordpressBaseDir');
        if (PHP_VERSION_ID < 80100) {
            $base->setAccessible(true);
        }
        $base->setValue(null, $path);
    }

    private function checkpointFixtures(): array
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $database = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        return [
            ['database_backup', 'backup_id', $database, 'Backup', 'db'],
            ['restore_point', 'restore_id', new RestorePointManager($storage, $database, $this->baseDir), 'Restore', 'restore'],
        ];
    }

    public function testEmptyRootDoesNotScanWorkingDirectory(): void
    {
        $rotator = new LogRotator(new FileStorage($this->baseDir));
        $method = new ReflectionMethod($rotator, 'wordpressRoot');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        self::assertSame('', $method->invoke($rotator));
    }

    public function testRotationResultRefusalWarnsCaller(): void
    {
        $settings = new LogRotationSettings();
        $settings->save(['enabled' => true, 'targets' => ['file_daily_logs']]);
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $GLOBALS['shieldx_test_refused_writes'] = ['shieldx_log_rotation_last_result'];
        try {
            $result = (new LogRotator($storage, $settings))->rotate(true);
            self::assertSame('completed_with_warnings', $result['status']);
            self::assertStringContainsString('could not be saved', $result['message']);
        } finally {
            $GLOBALS['shieldx_test_refused_writes'] = [];
        }
    }

    public function testNullModeCannotRemoveRetentionLimit(): void
    {
        $policy = new RestorePointSettings();
        self::assertTrue($policy->save(['retention_count' => 5]));
        self::assertFalse($policy->save(['retention_count' => 5, 'retention_mode' => null]));
        self::assertSame('count', $policy->all()['retention_mode']);
    }

    public function testInvalidRestoreSwitchCannotDisableCapture(): void
    {
        $policy = new RestorePointSettings();
        foreach (['enabled', 'include_database'] as $key) {
            self::assertFalse($policy->save([$key => 'typo']));
            self::assertTrue($policy->all()[$key]);
        }
    }

    public function testExactLogNamesSurviveSelectionAndRotation(): void
    {
        $site = $this->baseDir . '/site';
        foreach (['root.log', 'wp-content/root.log', 'app..log', 'a.log,b.log', 'Access.log'] as $name) {
            $this->writeFile($site . '/' . $name, 'data');
        }
        $settings = LogRotationSettings::fromWordPress();
        self::assertTrue($settings->save(['excluded_file_logs' => ['a.log,b.log', 'Access.log']]));
        $rotator = new LogRotator(new FileStorage($this->baseDir . '/storage'), $settings, null, $site);
        self::assertSame('completed', $rotator->rotateFileNow('root.log')['status']);
        self::assertFileExists($site . '/wp-content/root.log');
        self::assertSame('failed', $rotator->rotateFileNow('root.log')['status']);
        self::assertFileExists($site . '/wp-content/root.log');
        self::assertTrue($settings->save(['excluded_file_logs' => ['root.log', 'a.log,b.log', 'Access.log', 'a+b.log', "caf\u{00e9}.log"]]));
        self::assertSame('completed', $rotator->rotateFileNow('wp-content/root.log')['status']);
        self::assertSame('completed', $rotator->rotateFileNow('app..log')['status']);
        self::assertSame('skipped', $rotator->rotateFileNow('a.log,b.log')['status']);
        self::assertSame('skipped', $rotator->rotateFileNow('Access.log')['status']);
        if (!is_file($site . '/access.log')) {
            $this->writeFile($site . '/access.log', 'data');
            self::assertSame('completed', $rotator->rotateFileNow('access.log')['status']);
        }
    }

    public function testOlderLogExclusionKeepsEverySpellingAfterSave(): void
    {
        $site = $this->baseDir . '/site';
        $write = function (string $name) use ($site): void {
            $this->writeFile($site . '/' . $name, 'data');
            touch($site . '/' . $name, time() - 120 * 86400);
        };
        $write('Audit.log');
        $write('Other.log');
        $old = ['enabled' => true, 'targets' => ['file_daily_logs'], 'retention_days' => 90, 'max_files' => 90,
            'excluded_file_logs' => ['audit.log']];
        update_option(LogRotationSettings::OPTION_NAME, $old);
        $settings = LogRotationSettings::fromWordPress();
        // The form posts back the stored lowercase name together with a newly added exact name.
        for ($save = 0; $save < 2; $save++) {
            self::assertTrue($settings->save(['excluded_file_logs' => ['audit.log', 'new.log']] + $old));
        }
        $rotator = new LogRotator(new FileStorage($this->baseDir . '/storage'), $settings, null, $site);
        $rotator->rotate(true);
        self::assertFileExists($site . '/Audit.log');
        self::assertFileDoesNotExist($site . '/Other.log');

        // A log that appears later is still protected, also during Rotate Now. A new exclusion stays exact.
        $write('wp-content/AUDIT.LOG');
        $write('New.log');
        $run = $rotator->startProgressiveLogRotation();
        for ($i = 0; $i < 50 && $run['status'] === 'running'; $i++) {
            $run = $rotator->runProgressiveLogRotationBatch($run['job_id']);
        }
        self::assertSame('completed', $run['status']);
        self::assertFileExists($site . '/Audit.log');
        self::assertFileExists($site . '/wp-content/AUDIT.LOG');
        self::assertFileDoesNotExist($site . '/New.log');

        // Removing the name from the form ends its protection.
        self::assertTrue($settings->save(['excluded_file_logs' => []] + $old));
        self::assertSame('completed', $rotator->rotateFileNow('Audit.log')['status']);
    }

    public function testDatabaseOnlyRotationDoesNotReadTheFilesystem(): void
    {
        $settings = LogRotationSettings::fromWordPress();
        $policy = ['enabled' => true, 'retention_days' => 90, 'max_files' => 90];
        $root = $this->baseDir . '/missing-site';
        $storage = new FileStorage($this->baseDir . '/storage');
        foreach ([[[], 'completed', ''], [['file_daily_logs'], 'completed', 'scan']] as [$targets, $status, $scan]) {
            self::assertTrue($settings->save($policy + ['targets' => $targets]));
            $settings->recordLastFileScan(['scan_id' => 'before', 'status' => 'completed', 'items' => []]);
            $rotator = new LogRotator($storage, $settings, null, $root);
            $run = $rotator->startProgressiveLogRotation();
            for ($i = 0; $i < 50 && $run['status'] === 'running'; $i++) {
                $run = $rotator->runProgressiveLogRotationBatch($run['job_id']);
            }
            self::assertSame($status, $run['status']);
            self::assertSame($scan === '', ($settings->lastFileScan()['scan_id'] ?? '') === 'before');
        }
    }

    public function testLeadingSpaceLogExclusionIsExact(): void
    {
        $site = $this->baseDir . '/site';
        foreach ([' live.log', 'live.log'] as $name) {
            $this->writeFile($site . '/' . $name, 'data');
            touch($site . '/' . $name, time() - 120 * 86400);
        }
        $settings = LogRotationSettings::fromWordPress();
        self::assertTrue($settings->save(['targets' => ['file_daily_logs'], 'enabled' => true, 'retention_days' => 90, 'excluded_file_logs' => [' live.log']]));
        (new LogRotator(new FileStorage($this->baseDir . '/storage'), $settings, null, $site))->rotate();
        self::assertFileExists($site . '/ live.log');
        self::assertFileDoesNotExist($site . '/live.log');
    }

    public function testMalformedExclusionFormCannotClearSelection(): void
    {
        $admin = (new \ReflectionClass(\ShieldX\Admin\AdminPage::class))->newInstanceWithoutConstructor();
        $read = new \ReflectionMethod($admin, 'postedLogExclusions');
        if (PHP_VERSION_ID < 80100) { $read->setAccessible(true); }
        $settings = LogRotationSettings::fromWordPress();
        self::assertTrue($settings->save(['excluded_file_logs' => ['keep.log']]));
        $post = $_POST;
        try {
            $_POST['log_excluded_file_logs'] = ['keep.log'];
            self::assertFalse($settings->save(['excluded_file_logs' => $read->invoke($admin)]));
            self::assertSame(['keep.log'], $settings->all()['excluded_file_logs']);
            $_POST['log_excluded_file_logs'] = " live.log\r\nkeep.log";
            self::assertSame([' live.log', 'keep.log'], $read->invoke($admin));
            $_POST['log_excluded_file_logs'] = '';
            self::assertSame([], $read->invoke($admin));
        } finally {
            $_POST = $post;
        }
    }

    public function testInvalidLogTargetsLeaveSelectionIntact(): void
    {
        $settings = LogRotationSettings::fromWordPress();
        self::assertTrue($settings->save(['enabled' => true, 'targets' => ['file_daily_logs']]));
        foreach (['file_daily_logs', ['unknown'], ['file_daily_logs', null]] as $bad) {
            self::assertFalse($settings->save(['enabled' => true, 'targets' => $bad]));
            self::assertSame(['file_daily_logs'], $settings->all()['targets']);
        }
        self::assertTrue($settings->save(['targets' => []]));
        self::assertSame([], $settings->all()['targets']);
    }

    public function testInvalidLogRetentionPreservesLogs(): void
    {
        $settings = LogRotationSettings::fromWordPress();
        $policy = ['targets' => ['file_daily_logs'], 'enabled' => true, 'retention_days' => 'bad'];
        self::assertFalse($settings->save($policy));
        update_option(LogRotationSettings::OPTION_NAME, $policy);
        $this->writeFile($this->baseDir . '/site/app.log', 'data');
        touch($this->baseDir . '/site/app.log', time() - 86400 * 7);
        $rotator = new LogRotator(new FileStorage($this->baseDir . '/storage'), $settings, null, $this->baseDir . '/site');
        self::assertSame('failed', $rotator->rotate()['status']);
        self::assertFileExists($this->baseDir . '/site/app.log');
    }

    public function testValidLogExclusionsSurviveRotation(): void
    {
        $settings = LogRotationSettings::fromWordPress();
        $names = ['app log.log', 'app..log'];
        foreach ($names as $name) {
            $this->writeFile($this->baseDir . '/site/' . $name, 'data');
            touch($this->baseDir . '/site/' . $name, time() - 86400 * 120);
        }
        self::assertTrue($settings->save(['enabled' => true, 'targets' => ['file_daily_logs'], 'excluded_file_logs' => $names]));
        $rotator = new LogRotator(new FileStorage($this->baseDir . '/storage'), $settings, null, $this->baseDir . '/site');
        $rotator->rotate();
        foreach ($names as $name) {
            self::assertFileExists($this->baseDir . '/site/' . $name);
        }
        self::assertFalse($settings->save(['excluded_file_logs' => ['../other.log']]));
    }

    public function testRestoreScopeRequiresExplicitOptIn(): void
    {
        $settings = new RestorePointSettings(['enabled' => 'false', 'include_database' => 'off', 'allow_full_site_snapshots' => 'false']);
        self::assertFalse($settings->enabled());
        self::assertFalse($settings->includeDatabase());
        self::assertFalse($settings->allowFullSiteSnapshots());
    }

    public function testInvalidPointCountCannotReduceRetention(): void
    {
        $settings = new RestorePointSettings();
        self::assertTrue($settings->save(['retention_mode' => 'count', 'retention_count' => 10]));
        foreach (['', 'bad', -1, 0, 1.5] as $bad) {
            self::assertFalse($settings->save(['retention_mode' => 'count', 'retention_count' => $bad]));
            self::assertSame(10, $settings->retentionCount());
        }
    }

    public function testNumericZeroBackupPath(): void
    {
        $settings = new RestorePointSettings(['default_paths' => ['0']]);
        self::assertSame(['0'], $settings->defaultPaths(['fallback']));
        $storage = new FileStorage($this->baseDir);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage), '', $settings);
        $expand = new ReflectionMethod($manager, 'expandBackupTargets');
        if (PHP_VERSION_ID < 80100) {
            $expand->setAccessible(true);
        }
        self::assertSame(['0'], $expand->invoke($manager, ['0']));
    }

    public function testRecentFillsPagePastUnreadableManifest(): void
    {
        $storage = new FileStorage($this->baseDir);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage));
        $base = $manager->restoreDirectory();
        foreach (['01', '02'] as $day) {
            $id = "restore-202612$day-120000-" . str_repeat('a', 32);
            mkdir("$base/$id", 0700, true);
            file_put_contents("$base/$id/manifest.json", $day === '02' ? '{' : json_encode([
                'restore_id' => $id, 'created_at' => '2026-12-01T12:00:00Z', 'snapshot_scope' => 'full_site',
            ]));
        }
        self::assertCount(1, $manager->recent(1));
    }

    public function testBackupContinuationAdvancesAnImplausiblyLateTimer(): void
    {
        update_option(ScheduledBackupRunner::PROGRESS_OPTION, ['retry_continuation' => true, 'backup_id' => 'test', 'forced' => true]);
        $args = [ScheduledBackupRunner::CONTINUATION_ARG];
        wp_schedule_single_event(time() + 86400, ScheduledBackupRunner::HOOK, $args);
        ScheduledBackupRunner::retryContinuation();
        $next = wp_next_scheduled(ScheduledBackupRunner::HOOK, $args);
        self::assertGreaterThan(time(), $next);
        self::assertLessThanOrEqual(time() + 60, $next);
    }

    public function testDurableJobWithoutChecksumIsRejected(): void
    {
        $this->checkDurableCheckpoint('unsigned');
    }

    public function testDurableJobWithInvalidChecksumIsRejected(): void
    {
        $this->checkDurableCheckpoint('invalid');
    }

    public function testLegacyDurableJobIsResignedFromValidFileOnce(): void
    {
        $previous = $GLOBALS['wpdb'] ?? null;
        $GLOBALS['wpdb'] = new class {
            public $options = 'wp_options';

            public function update($table, $data, $where): int
            {
                $name = $where['option_name'];
                if ($table !== $this->options || serialize(get_option($name)) !== $where['option_value']) {
                    return 0;
                }
                update_option($name, unserialize($data['option_value'], ['allowed_classes' => false]), false);
                return 1;
            }
        };
        try {
            $this->checkDurableCheckpoint('repair');
        } finally {
            $GLOBALS['wpdb'] = $previous;
        }
    }

    private function checkDurableCheckpoint(string $mode): void
    {
        $store = new \ShieldX\Storage\DurableJobStore();
        foreach ($this->checkpointFixtures() as [$type, $field, $manager, $name, $prefix]) {
            $id = $prefix . '-20261208-123456-' . str_repeat('b', 32);
            $reader = new ReflectionMethod($manager, 'read' . $name . 'Job');
            $writer = new ReflectionMethod($manager, 'write' . $name . 'Job');
            if (PHP_VERSION_ID < 80100) {
                $reader->setAccessible(true);
                $writer->setAccessible(true);
            }
            $fixture = [$field => $id, 'cursor' => 3];
            if ($mode === 'repair') {
                self::assertTrue($writer->invoke($manager, $id, $fixture));
            } elseif ($mode === 'invalid') {
                $fixture['job_checksum'] = str_repeat('0', 64);
            }
            $fixture['cursor'] = 9;
            self::assertTrue($store->save($type, $id, $fixture, 600));
            if ($mode === 'repair') {
                $signed = $reader->invoke($manager, $id);
                self::assertSame(3, $signed['cursor']);
                self::assertSame($signed, $store->read($type, $id));
                $options = $GLOBALS['shieldx_test_options'];
                self::assertSame($signed, $reader->invoke($manager, $id));
                self::assertSame($options, $GLOBALS['shieldx_test_options']);
            } else {
                self::assertSame([], $reader->invoke($manager, $id));
            }
            $store->delete($type, $id);
        }
    }

    public function testJobFileWithoutChecksumIsRejected(): void
    {
        $this->checkUnsignedJobs(false);
    }

    public function testUpgradeResignsLegacyJobOnce(): void
    {
        $this->checkUnsignedJobs(true);
    }

    private function checkUnsignedJobs(bool $withDurable): void
    {
        foreach ($this->checkpointFixtures() as [$type, $field, $manager, $name, $prefix]) {
            $id = $prefix . '-20261207-123456-' . str_repeat('a', 32);
            $pathMethod = new ReflectionMethod($manager, strtolower($name) . 'JobPath');
            if (PHP_VERSION_ID < 80100) {
                $pathMethod->setAccessible(true);
            }
            $path = $pathMethod->invoke($manager, $id, true);
            if (!is_dir(dirname($path))) {
                mkdir(dirname($path), 0700, true);
            }
            $disk = [$field => $id, 'status' => 'running', 'cursor' => 9];
            file_put_contents($path, wp_json_encode($disk));
            $reader = new ReflectionMethod($manager, 'read' . $name . 'Job');
            if (PHP_VERSION_ID < 80100) {
                $reader->setAccessible(true);
            }
            if (!$withDurable) {
                self::assertSame([], $reader->invoke($manager, $id));
                continue;
            }
            $store = new \ShieldX\Storage\DurableJobStore();
            $disk['cursor'] = 3;
            $signer = new ReflectionMethod($manager, 'jobChecksum');
            if (PHP_VERSION_ID < 80100) {
                $signer->setAccessible(true);
            }
            $disk['job_checksum'] = $signer->invoke($manager, $disk);
            self::assertTrue($store->save($type, $id, $disk, 600));
            self::assertSame(3, $reader->invoke($manager, $id)['cursor']);
            $rewritten = file_get_contents($path);
            self::assertArrayHasKey('job_checksum', json_decode($rewritten, true));
            self::assertSame(3, $reader->invoke($manager, $id)['cursor']);
            self::assertSame($rewritten, file_get_contents($path));
        }
    }

    public function testDatabaseTableReporterCalculatesTotals(): void
    {
        $wpdb = new MaintenanceFakeWpdb();
        $report = (new DatabaseTableReporter($wpdb))->report();

        self::assertTrue($report['available']);
        self::assertSame('wordpress', $report['database']);
        self::assertSame('wp_', $report['prefix']);
        self::assertCount(3, $report['tables']);
        self::assertSame(3, $report['totals']['tables']);
        self::assertSame(1, $report['totals']['shieldx_tables']);
        self::assertSame(67, $report['totals']['rows']);
        self::assertSame(6656, $report['totals']['total_bytes']);
        self::assertSame(512, $report['totals']['shieldx_total_bytes']);
    }

    public function testLogRotatorDeletesOldLogsButKeepsToday(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();

        $oldLog = $storage->logDirectory() . '/2026-01-01.log';
        $todayLog = $storage->logFile(time());
        file_put_contents($oldLog, str_repeat('A', 2048));
        file_put_contents($todayLog, 'today');
        touch($oldLog, time() - 120 * 86400);
        touch($todayLog, time() - 120 * 86400);

        $result = (new LogRotator($storage))->rotate(true);

        self::assertSame('completed', $result['status']);
        self::assertSame(1, $result['deleted_files']);
        self::assertGreaterThanOrEqual(2048, $result['deleted_bytes']);
        self::assertFileDoesNotExist($oldLog);
        self::assertFileExists($todayLog);
        self::assertSame(1, $result['remaining_files']);
    }

    public function testIndividualLogRotationRemovesFreshLargeLogAndKeepsExcludedLog(): void
    {
        $root = $this->baseDir . '/wordpress-individual-log-rotation';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        $settings = LogRotationSettings::fromWordPress();
        $previous = $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] ?? null;
        $fresh = $storage->logDirectory() . '/fresh.log';
        $excluded = $storage->logDirectory() . '/keep.log';
        file_put_contents($fresh, str_repeat('x', 2 * 1024 * 1024));
        file_put_contents($excluded, 'keep');
        $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] = [
            'enabled' => true,
            'retention_days' => 3650,
            'max_files' => 1,
            'targets' => ['file_daily_logs'],
            'excluded_file_logs' => ['wp-content/uploads/.shield-x/logs/keep.log'],
        ];

        try {
            $rotator = new LogRotator($storage, $settings, null, $root);
            $result = $rotator->rotateFileNow('wp-content/uploads/.shield-x/logs/fresh.log');
        } finally {
            if ($previous === null) {
                unset($GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings']);
            } else {
                $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] = $previous;
            }
        }

        self::assertSame('completed', $result['status']);
        self::assertSame(1, $result['deleted_files']);
        self::assertGreaterThanOrEqual(2 * 1024 * 1024, $result['deleted_bytes']);
        self::assertFileDoesNotExist($fresh);
        self::assertFileExists($excluded);
    }

    public function testRetentionRefreshesInventoryAndHonorsAnotherWorkersLease(): void
    {
        $old = $GLOBALS['shieldx_test_options'] ?? [];
        $storage = new FileStorage($this->baseDir . '/storage');
        $storage->ensure();
        $settings = new LogRotationSettings();
        $root = $this->baseDir . '/site';
        mkdir($root);
        $rotator = new LogRotator($storage, $settings, null, $root);
        try {
            $settings->save(['enabled' => true, 'targets' => ['file_daily_logs'], 'retention_days' => 1]);
            touch($root . '/debug.log', time() - 864000);
            self::assertSame(1, $rotator->scanFileLogsForRotation()['total_files']);
            touch($root . '/new.log', time() - 864000);
            self::assertSame(2, $rotator->rotate()['deleted_files']);
            file_put_contents($root . '/new.log', 'new');
            $job = $rotator->startProgressiveLogRotation();
            $other = new \ShieldX\Storage\ResumableJobStore($storage);
            self::assertTrue($other->lease('log_rotation', $job['job_id'], 'another-worker'));
            self::assertSame('paused', $rotator->runProgressiveLogRotationBatch($job['job_id'])['status']);
            self::assertFileExists($root . '/new.log');
            $settings->save(['enabled' => true, 'targets' => ['db_user_events']]);
            self::assertSame('completed_with_warnings', $rotator->rotate()['status']);
            $job = $rotator->startProgressiveLogRotation();
            for ($i = 0; $i < 5 && $job['status'] === 'running'; ++$i) {
                $job = $rotator->runProgressiveLogRotationBatch($job['job_id']);
            }
            self::assertSame('paused', $job['status']);
        } finally {
            $GLOBALS['shieldx_test_options'] = $old;
        }
    }

    public function testHistoryRotationRetriesExternalRecordsAndPreservesOtherScans(): void
    {
        $storage = new FileStorage($this->baseDir . '/history');
        $expired = str_repeat('a', 32);
        $active = str_repeat('b', 32);
        foreach ([$expired, $active] as $id) {
            (new \ShieldX\Storage\ScanResultStore($storage, $id))->put('issues', 'one', ['path' => 'sample']);
        }
        $db = new class {
            public $prefix = 'wp_';
            public $deleted = false;
            public $reads = [];
            public function get_col($sql) {
                $this->reads[] = $sql;
                return $this->deleted ? [] : [str_repeat('a', 32)];
            }
            public function get_row($sql) {
                $this->reads[] = $sql;
                return ['record_count' => 0];
            }
            public function prepare($sql, ...$args) { return $sql; }
            public function query($sql) { $this->deleted = true; return 1; }
        };
        $rotator = new LogRotator($storage, null, $db, $this->baseDir);
        $method = new ReflectionMethod($rotator, 'rotateDatabaseTarget');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $block = $storage->baseDir() . '/scan-results/' . $expired . '/unrelated.txt';
        touch($block);
        $first = $method->invoke($rotator, 'db_scan_history', 30, true);
        self::assertSame('failed', $first['status']);
        self::assertSame(1, $first['deleted_rows']);
        self::assertStringContainsString('status IN', $db->reads[0]);
        self::assertStringContainsString('status IN', end($db->reads));
        self::assertFileExists($block);
        unlink($block);
        self::assertSame('completed', $method->invoke($rotator, 'db_scan_history', 30, true)['status']);
        self::assertDirectoryDoesNotExist(dirname($block));
        self::assertTrue((new \ShieldX\Storage\ScanResultStore($storage, $active))->contains('issues', 'one'));
    }

    /** @return array{0:LogRotator,1:object,2:string,3:FileStorage} */
    private function leftoverRotator(array $recorded = []): array
    {
        delete_option('shieldx_scan_leftover_pending');
        $storage = new FileStorage($this->baseDir . '/leftover');
        $db = new class($recorded) {
            public $prefix = 'wp_';
            public $recorded;
            public $delay = 0;
            public $last_error = '';
            public $args = [];
            public function __construct(array $recorded) { $this->recorded = $recorded; }
            // Recorded scans are recent, so the retention query finds none of them.
            public function get_col($sql) { usleep(strpos($sql, '%i') !== false ? $this->delay : 0); return strpos($sql, '%i') !== false ? $this->recorded : []; }
            public function get_row($sql) { return ['record_count' => 0]; }
            public function prepare($sql, ...$args) { $this->args = strpos($sql, '%i') !== false ? $args[0] : $this->args; return $sql; }
            public function query($sql) { return 0; }
        };

        return [new LogRotator($storage, null, $db, $this->baseDir), $db, $storage->baseDir() . '/scan-results/', $storage];
    }

    private function scanFolder(FileStorage $storage, string $id, int $days): string
    {
        (new \ShieldX\Storage\ScanResultStore($storage, $id))->put('paths', 'one', ['path' => 'sample']);
        $folder = $storage->baseDir() . '/scan-results/' . $id;
        touch($folder . '/paths', time() - $days * 86400);
        touch($folder, time() - $days * 86400);

        return $folder;
    }

    private function rotateScans(LogRotator $rotator, bool $all = false): array
    {
        $method = new ReflectionMethod($rotator, 'rotateDatabaseTarget');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        return $method->invoke($rotator, 'db_scan_history', 7, $all);
    }

    public function testRotationRemovesOnlyOldScanFoldersWithoutRecordOrJob(): void
    {
        [$rotator, , , $storage] = $this->leftoverRotator([str_repeat('b', 32)]);
        $left = $this->scanFolder($storage, str_repeat('a', 32), 8);
        $kept = [
            'recorded' => $this->scanFolder($storage, str_repeat('b', 32), 8),
            'recent' => $this->scanFolder($storage, str_repeat('c', 32), 6),
            'blocked' => $this->scanFolder($storage, str_repeat('d', 32), 8),
            'protected job name' => $this->scanFolder($storage, str_repeat('e', 32), 8),
            'retired' => $this->scanFolder($storage, str_repeat('f', 32), 8),
            'new record in an old folder' => $this->scanFolder($storage, str_repeat('1', 32), 8),
        ];
        touch($kept['new record in an old folder'] . '/paths');
        $jobs = $storage->baseDir() . '/jobs/scans';
        mkdir($jobs . '/retired/' . str_repeat('f', 32) . '-0123456789abcdef', 0700, true);
        touch($jobs . '/' . str_repeat('a', 32) . '.json.lock');
        touch($jobs . '/' . str_repeat('d', 32) . '.json.blocked');
        touch($jobs . '/' . str_repeat('9', 32) . '-' . str_repeat('e', 32) . '.json');

        $result = $this->rotateScans($rotator);

        self::assertSame('completed', $result['status']);
        self::assertSame([1, 0, 1], [$result['leftover_folders'], $result['leftover_kept'], $result['deleted_files']]);
        self::assertGreaterThan(0, $result['deleted_bytes']);
        self::assertDirectoryDoesNotExist($left);
        foreach ($kept as $reason => $folder) {
            self::assertDirectoryExists($folder . '/paths', $reason);
        }
        self::assertFalse(get_option('shieldx_scan_leftover_pending', false));
    }

    public function testCompleteRotationKeepsTheScanFoldersOfTheLastDay(): void
    {
        [$rotator, , , $storage] = $this->leftoverRotator();
        $old = $this->scanFolder($storage, str_repeat('a', 32), 2);
        $new = $this->scanFolder($storage, str_repeat('b', 32), 0);
        self::assertSame(1, $this->rotateScans($rotator, true)['leftover_folders']);
        self::assertDirectoryDoesNotExist($old);
        self::assertDirectoryExists($new);
    }

    public function testDatabaseErrorKeepsEveryScanFolder(): void
    {
        [$rotator, $db, , $storage] = $this->leftoverRotator();
        $folder = $this->scanFolder($storage, str_repeat('a', 32), 8);
        $method = new ReflectionMethod($rotator, 'removeLeftoverScanResults');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $db->last_error = 'Table is missing';
        self::assertNull($method->invoke($rotator, 86400));
        self::assertDirectoryExists($folder . '/paths');
    }

    public function testUnknownFileKeepsItsScanFolderButNotTheOthers(): void
    {
        [$rotator, , , $storage] = $this->leftoverRotator();
        $strange = $this->scanFolder($storage, str_repeat('a', 32), 8);
        $left = $this->scanFolder($storage, str_repeat('b', 32), 8);
        touch($strange . '/unrelated.txt');
        touch($strange, time() - 8 * 86400);
        $result = $this->rotateScans($rotator);
        self::assertSame('completed_with_warnings', $result['status']);
        self::assertSame([1, 1], [$result['leftover_folders'], $result['leftover_kept']]);
        self::assertFileExists($strange . '/unrelated.txt');
        self::assertDirectoryDoesNotExist($left);
    }

    public function testScanFolderRemovalStopsAtTheTimeLimitAndContinuesLater(): void
    {
        [$rotator, $db, , $storage] = $this->leftoverRotator();
        $folder = $this->scanFolder($storage, str_repeat('a', 32), 8);
        $db->delay = 3100000;
        $result = $this->rotateScans($rotator);
        self::assertSame('completed_with_warnings', $result['status']);
        self::assertTrue($result['batch_limit_reached']);
        self::assertTrue($result['leftover_more']);
        self::assertDirectoryExists($folder . '/paths');
        $db->delay = 0;
        self::assertSame('completed', $this->rotateScans($rotator)['status']);
        self::assertDirectoryDoesNotExist($folder);
    }

    /** @return array<string,mixed> */
    private function rotateScansInJob(LogRotator $rotator, FileStorage $storage): array
    {
        $jobs = new \ShieldX\Storage\ResumableJobStore($storage);
        $id = str_repeat('9', 32);
        self::assertNotEmpty($jobs->start('log_rotation', $id, ['phase' => 'database', 'db_targets' => ['db_scan_history'], 'db_index' => 0, 'retention_days' => 7]));
        $method = new ReflectionMethod($rotator, 'runProgressiveLogRotationDatabase');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $method->invoke($rotator, $id, (array) $jobs->read('log_rotation', $id));

        return (array) $jobs->read('log_rotation', $id);
    }

    /** @param array<string,mixed> $state @return array<string,mixed> */
    private function finishedJob(LogRotator $rotator, array $state): array
    {
        $method = new ReflectionMethod($rotator, 'progressiveLogRotationResult');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        return $method->invoke($rotator, ['status' => 'completed'] + $state);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testJobContinuesWhileScanFilesDisappearAndKeepsItsTotals(): void
    {
        // The first deleted file uses up the time of the batch.
        eval('function wp_delete_file($file) { unlink($file); usleep($GLOBALS["shieldx_slow_delete"] ?? 0); }');
        [$rotator, , , $storage] = $this->leftoverRotator();
        foreach (['a', 'b', 'c'] as $letter) {
            $this->scanFolder($storage, str_repeat($letter, 32), 8);
        }
        (new \ShieldX\Storage\ScanResultStore($storage, str_repeat('a', 32)))->put('paths', 'two', ['path' => 'sample']);
        $GLOBALS['shieldx_slow_delete'] = 3100000;
        update_option('shieldx_scan_retention_pending', [str_repeat('a', 32)], false);
        $paused = $this->rotateScansInJob($rotator, $storage);
        self::assertSame(['paused', 1], [$paused['status'], $paused['deleted_files']]);
        self::assertGreaterThan(0, $paused['deleted_bytes']);

        delete_option('shieldx_scan_retention_pending');
        $jobs = new \ShieldX\Storage\ResumableJobStore($storage);
        $jobs->resume('log_rotation', str_repeat('9', 32));
        $method = new ReflectionMethod($rotator, 'runProgressiveLogRotationDatabase');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $run = static function () use ($method, $rotator, $jobs): array {
            $method->invoke($rotator, str_repeat('9', 32), (array) $jobs->read('log_rotation', str_repeat('9', 32)));
            return (array) $jobs->read('log_rotation', str_repeat('9', 32));
        };
        $first = $run();
        self::assertSame([0, 2], [$first['db_index'], $first['deleted_files']], 'Files were deleted, so the job continues with the same target.');
        $GLOBALS['shieldx_slow_delete'] = 0;
        $second = $run();
        self::assertSame([1, 3, false], [$second['db_index'], $second['deleted_files'], $second['leftover_more']]);
    }

    public function testBusyScanCleanupPausesTheJobWithTheRealReason(): void
    {
        [$rotator, , $folders, $storage] = $this->leftoverRotator();
        $this->scanFolder($storage, str_repeat('a', 32), 8);
        $lock = fopen($folders . 'retention.lock', 'c+b');
        self::assertTrue(flock($lock, LOCK_EX | LOCK_NB));
        $state = $this->rotateScansInJob($rotator, $storage);
        fclose($lock);
        self::assertSame('paused', $state['status']);
        self::assertSame('Another log rotation is still removing old scan results. Resume this job in a few minutes.', $state['paused_reason']);
    }

    public function testUnfinishedScanOfAnOlderVersionKeepsItsFolder(): void
    {
        [$rotator, , , $storage] = $this->leftoverRotator();
        $id = str_repeat('a', 32);
        $folder = $this->scanFolder($storage, $id, 8);
        $jobs = new \ShieldX\Storage\DurableJobStore();
        self::assertTrue($jobs->save('scan', $id, ['status' => 'paused'], 3600));
        self::assertSame(0, $this->rotateScans($rotator)['leftover_folders']);
        self::assertDirectoryExists($folder . '/paths');
        $jobs->delete('scan', $id);
        self::assertSame(1, $this->rotateScans($rotator)['leftover_folders']);
    }

    public function testJobDoesNotRepeatWhenNoScanFolderCanBeRemoved(): void
    {
        [$rotator, $db, , $storage] = $this->leftoverRotator();
        $this->scanFolder($storage, str_repeat('a', 32), 8);
        $db->delay = 3100000;
        $state = $this->rotateScansInJob($rotator, $storage);
        self::assertSame(1, $state['db_index'], 'A batch without progress ends this target.');
        $result = $this->finishedJob($rotator, $state);
        self::assertSame('completed_with_warnings', $result['status']);
        self::assertSame('Some old scan folders are left. The next rotation continues with them.', $result['message']);
    }

    public function testJobNamesKeptScanFolders(): void
    {
        [$rotator, , , $storage] = $this->leftoverRotator();
        $strange = $this->scanFolder($storage, str_repeat('a', 32), 8);
        touch($strange . '/unrelated.txt');
        touch($strange, time() - 8 * 86400);
        $state = $this->rotateScansInJob($rotator, $storage);
        self::assertSame([1, 1], [$state['db_index'], $state['leftover_kept']]);
        $result = $this->finishedJob($rotator, $state);
        self::assertSame(1, $result['leftover_kept']);
        self::assertSame('completed_with_warnings', $result['status']);
        self::assertSame('Some old scan folders were kept, because they contain unknown or locked files.', $result['message']);
    }

    public function testBusyScanFolderCleanupIsNoDatabaseError(): void
    {
        [$rotator, , $folders, $storage] = $this->leftoverRotator();
        $folder = $this->scanFolder($storage, str_repeat('a', 32), 8);
        $method = new ReflectionMethod($rotator, 'removeLeftoverScanResults');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $lock = fopen($folders . 'retention.lock', 'c+b');
        self::assertTrue(flock($lock, LOCK_EX | LOCK_NB));
        self::assertSame(0, $method->invoke($rotator, 86400)['folders'] ?? null);
        self::assertDirectoryExists($folder . '/paths');
        fclose($lock);
        self::assertSame(1, $method->invoke($rotator, 86400)['folders'] ?? null);
    }

    public function testScanFolderRemovalBeginsWhereItStopped(): void
    {
        [$rotator, $db, , $storage] = $this->leftoverRotator();
        $ids = [str_repeat('a', 32), str_repeat('b', 32), str_repeat('c', 32)];
        foreach ($ids as $id) {
            $this->scanFolder($storage, $id, 8);
        }
        update_option('shieldx_scan_leftover_pending', $ids[1], false);
        self::assertSame(3, $this->rotateScans($rotator)['leftover_folders']);
        self::assertSame(['wp_shieldx_scans', $ids[1], $ids[2], $ids[0]], $db->args);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testScheduledCleanupKeepsItsShortLimitUnderWpCli(): void
    {
        define('WP_CLI', true);
        [$rotator] = $this->leftoverRotator();
        $method = new ReflectionMethod($rotator, 'leftoverSeconds');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        self::assertFalse(function_exists('wp_doing_cron'));
        self::assertSame(600, $method->invoke($rotator));
        eval('function wp_doing_cron() { return true; }');
        self::assertSame(10, $method->invoke($rotator));
    }

    public function testStartedScanFolderRemovalContinuesAtAnyAge(): void
    {
        [$rotator, , , $storage] = $this->leftoverRotator();
        $folder = $this->scanFolder($storage, str_repeat('a', 32), 0);
        update_option('shieldx_scan_leftover_pending', str_repeat('a', 32), false);
        self::assertSame(1, $this->rotateScans($rotator)['leftover_folders']);
        self::assertDirectoryDoesNotExist($folder);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testNetworkSitesKeepTheSharedScanFolders(): void
    {
        if (!function_exists('is_multisite')) {
            eval('function is_multisite() { return true; }');
        }
        [$rotator, , , $storage] = $this->leftoverRotator();
        $folder = $this->scanFolder($storage, str_repeat('a', 32), 8);
        $result = $this->rotateScans($rotator);
        self::assertSame(0, $result['leftover_folders']);
        self::assertTrue($result['leftover_shared']);
        self::assertDirectoryExists($folder);
    }

    public function testStorageThatIsNotProvenOwnKeepsItsScanFolders(): void
    {
        [$rotator, , , $storage] = $this->leftoverRotator();
        $folder = $this->scanFolder($storage, str_repeat('a', 32), 8);
        $known = new \ReflectionProperty(\ShieldX\Storage\StorageOwner::class, 'known');
        if (PHP_VERSION_ID < 80100) {
            $known->setAccessible(true);
        }
        self::assertTrue($storage->isProvenOwn());
        self::assertNotSame([], $known->getValue());
        // The storage tests cover how a copied site gets this answer.
        $known->setValue(null, array_fill_keys(array_keys($known->getValue()), \ShieldX\Storage\StorageOwner::UNSURE));
        try {
            $result = $this->rotateScans($rotator);
            self::assertSame('completed', $result['status']);
            self::assertSame(0, $result['leftover_folders']);
            self::assertTrue($result['leftover_shared']);
            self::assertDirectoryExists($folder . '/paths');
        } finally {
            \ShieldX\Storage\StorageOwner::forget();
        }
        self::assertSame(1, $this->rotateScans($rotator)['leftover_folders']);
    }

    public function testRefusedRotationWritesAndQueueRecovery(): void
    {
        $storage = new FileStorage($this->baseDir . '/store');
        $storage->ensure();
        $settings = new LogRotationSettings();
        $root = $this->baseDir . '/site';
        mkdir($root);
        $rotator = new LogRotator($storage, $settings, null, $root);
        $oldOptions = $GLOBALS['shieldx_test_options'] ?? [];
        try {
            $policy = ['targets' => ['file_daily_logs']];
            self::assertTrue($settings->save($policy));
            $GLOBALS['shieldx_test_refused_writes'] = [LogRotationSettings::OPTION_NAME, 'shieldx_log_rotation_last_file_scan'];
            self::assertFalse($settings->save(['targets' => ['db_user_events']]));
            self::assertTrue($settings->save($policy));
            file_put_contents($root . '/debug.log', 'test');
            $scan = $rotator->scanFileLogsForRotation();
            self::assertSame('paused', $scan['status']);
            unset($GLOBALS['shieldx_test_refused_writes']);
            self::assertSame('completed', $rotator->scanFileLogsForRotation($scan['scan_id'])['status']);
            self::assertSame($scan['scan_id'], $settings->lastFileScan()['scan_id']);
            $jobs = new \ShieldX\Storage\ResumableJobStore($storage);
            foreach (['empty', 'missing'] as $mode) {
                file_put_contents($root . '/debug.log', 'test');
                $job = $rotator->startProgressiveLogRotation();
                $id = $job['job_id'];
                $queue = $jobs->read('log_rotation', $id)['queue_path'];
                if ($mode === 'empty') {
                    file_put_contents($queue, '');
                } else {
                    unlink($queue);
                }
                clearstatcache();
                self::assertSame('paused', $rotator->runProgressiveLogRotationBatch($id)['status']);
                self::assertFileExists($root . '/debug.log');
                self::assertSame('running', $rotator->runProgressiveLogRotationBatch($id)['status']);
                $end = $rotator->runProgressiveLogRotationBatch($id);
                self::assertSame('completed', $end['status']);
                self::assertSame(1, $end['items_completed']);
                self::assertFileDoesNotExist($root . '/debug.log');
            }
        } finally {
            $GLOBALS['shieldx_test_options'] = $oldOptions;
            unset($GLOBALS['shieldx_test_refused_writes']);
        }
    }

    public function testRotationWarningsAndInaccessibleDiscovery(): void
    {
        $storage = new FileStorage($this->baseDir . '/store');
        $storage->ensure();
        $rotator = new LogRotator($storage, null, null, $this->baseDir);
        $method = new ReflectionMethod(LogRotator::class, 'progressiveLogRotationResult');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $end = $method->invoke($rotator, ['status' => 'completed', 'failed_files' => 1]);
        self::assertSame('completed_with_warnings', $end['status']);
        self::assertStringContainsString('could not be deleted', $end['message']);
        $dir = $this->baseDir . '/unreadable';
        mkdir($dir, 0000);
        try {
            if (!is_readable($dir)) {
                self::assertTrue($rotator->scanFileLogsForRotation()['truncated']);
            }
        } finally {
            chmod($dir, 0700);
        }
    }

    public function testCleanupContinuesAfterLargeStablePrefix(): void
    {
        $storage = new FileStorage($this->baseDir . '/store');
        $storage->ensure();
        $root = $this->baseDir . '/site';
        mkdir($root);
        $rotator = new LogRotator($storage, new LogRotationSettings(), null, $root);
        for ($i = 0; $i < 20001; $i++) {
            touch($root . '/' . $i . '.tmp');
        }
        foreach (new \FilesystemIterator($root) as $item) {
            $last = $item->getPathname();
        }
        touch($last, time() - 90000);
        self::assertSame('partial', $rotator->cleanupTemporaryFiles()['status']);
        self::assertFileExists($last);
        self::assertSame(1, $rotator->previewTemporaryFiles()['candidate_files']);
        self::assertFileExists($last);
        self::assertSame(1, $rotator->cleanupTemporaryFiles()['deleted_files']);
        self::assertFileDoesNotExist($last);
    }

    public function testProgressiveRotateAllRemovesEveryDateAndSizeRegardlessOfRetention(): void
    {
        $root = $this->baseDir . '/wordpress-progressive-log-rotation';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        $settings = LogRotationSettings::fromWordPress();
        $previous = $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] ?? null;
        $previousLastScan = $GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_file_scan'] ?? null;
        $excluded = $storage->logDirectory() . '/keep.log';
        file_put_contents($excluded, 'keep');
        for ($index = 0; $index < 230; $index++) {
            file_put_contents($storage->logDirectory() . '/fresh-' . $index . '.log', str_repeat('z', 2048));
        }
        $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] = [
            'enabled' => true,
            'retention_days' => 3650,
            'max_files' => 1,
            'targets' => ['file_daily_logs'],
            'excluded_file_logs' => ['wp-content/uploads/.shield-x/logs/keep.log'],
        ];

        try {
            $rotator = new LogRotator($storage, $settings, null, $root);
            $result = $rotator->startProgressiveLogRotation();
            for ($attempt = 0; $attempt < 30 && ($result['status'] ?? '') === 'running'; $attempt++) {
                $result = $rotator->runProgressiveLogRotationBatch((string) ($result['job_id'] ?? ''));
            }
        } finally {
            if ($previous === null) {
                unset($GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings']);
            } else {
                $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] = $previous;
            }

            if ($previousLastScan === null) {
                unset($GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_file_scan']);
            } else {
                $GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_file_scan'] = $previousLastScan;
            }
        }

        self::assertSame('completed', $result['status']);
        self::assertSame(230, $result['deleted_files']);
        self::assertSame(0, $result['failed_files']);
        self::assertFileDoesNotExist($storage->logDirectory() . '/fresh-0.log');
        self::assertFileExists($excluded);
        self::assertSame(1, $result['remaining_files']);
    }

    public function testLogRotatorEmitsAuditEventForCompletedRotation(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();

        $oldLog = $storage->logDirectory() . '/2026-01-01.log';
        file_put_contents($oldLog, 'old');
        touch($oldLog, time() - 120 * 86400);

        $result = (new LogRotator($storage, null, null, '', new AuditLogger($storage)))->rotate(true);
        $events = array_values(array_filter((array) ($GLOBALS['shieldx_test_actions'] ?? []), static function (array $action): bool {
            return (string) ($action['hook'] ?? '') === 'shieldx_audit_event';
        }));

        self::assertSame('completed', $result['status']);
        self::assertNotEmpty($events);
        self::assertSame('info', $events[0]['args'][0]);
        self::assertSame('log_rotation.completed', $events[0]['args'][1]);
        self::assertSame(1, $events[0]['args'][2]['deleted_files']);
        self::assertSame(true, $events[0]['args'][2]['manual']);
    }

    public function testManualLogRotationKeepsTodayRuntimeLogsByDefault(): void
    {
        $root = $this->baseDir . '/wordpress';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();

        $runtimeLog = $root . '/wp-content/debug.log';
        $todayLog = $storage->logFile(time());
        file_put_contents($runtimeLog, str_repeat('B', 2048));
        file_put_contents($todayLog, 'today');

        $result = (new LogRotator($storage, null, null, $root))->rotate(true);

        self::assertSame('completed', $result['status']);
        self::assertSame(0, $result['deleted_files']);
        self::assertSame(0, $result['trimmed_files']);
        self::assertSame(0, $result['trimmed_bytes']);
        self::assertFileExists($runtimeLog);
        self::assertGreaterThanOrEqual(2048, (int) filesize($runtimeLog));
        self::assertSame('today', (string) file_get_contents($todayLog));
    }

    public function testManualLogRotationDoesNotTruncateTodayRuntimeLogs(): void
    {
        $root = $this->baseDir . '/wordpress-today-rotation';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        $settings = LogRotationSettings::fromWordPress();
        $previous = $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] ?? null;
        $previousLastResult = $GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_result'] ?? null;

        $runtimeLog = $root . '/wp-content/debug.log';
        $todayLog = $storage->logFile(time());
        file_put_contents($runtimeLog, str_repeat('B', 2048));
        file_put_contents($todayLog, 'today');
        $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] = [
            'enabled' => true,
            'retention_days' => 30,
            'max_files' => 1,
            'rotate_today_logs' => true,
            'targets' => ['file_daily_logs'],
        ];

        try {
            $result = (new LogRotator($storage, $settings, null, $root))->rotate(true);
        } finally {
            if ($previous === null) {
                unset($GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings']);
            } else {
                $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] = $previous;
            }

            if ($previousLastResult === null) {
                unset($GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_result']);
            } else {
                $GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_result'] = $previousLastResult;
            }
        }

        self::assertSame('completed', $result['status']);
        self::assertSame(0, $result['deleted_files']);
        self::assertSame(0, $result['trimmed_files']);
        self::assertSame(0, $result['trimmed_bytes']);
        self::assertFileExists($runtimeLog);
        self::assertGreaterThanOrEqual(2048, (int) filesize($runtimeLog));
        self::assertSame('today', (string) file_get_contents($todayLog));
    }

    public function testLogRotatorCleansIncidentActivityTables(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $rotator = new LogRotator($storage, null, $wpdb, $this->baseDir);

        $method = new ReflectionMethod(LogRotator::class, 'rotateDatabaseTarget');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $result = $method->invoke($rotator, 'db_incident_activity', 30);

        self::assertSame('completed', $result['status']);
        self::assertSame(2, $result['deleted_rows']);
        self::assertCount(2, $wpdb->queries);
        self::assertStringContainsString('shieldx_user_events', $wpdb->queries[0]);
        self::assertStringContainsString('LIMIT 1000', $wpdb->queries[0]);
        self::assertStringContainsString('shieldx_event_summaries', $wpdb->queries[1]);
        self::assertStringContainsString('LIMIT 1000', $wpdb->queries[1]);
    }

    public function testManualLogRotationUsesDateBoundedIncidentActivityDeletes(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-manual-db');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $settings = LogRotationSettings::fromWordPress();
        $previous = $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] ?? null;
        $previousLastResult = $GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_result'] ?? null;
        $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] = [
            'enabled' => true,
            'retention_days' => 30,
            'max_files' => 90,
            'rotate_today_logs' => true,
            'targets' => ['db_incident_activity'],
        ];

        try {
            $started = time();
            $result = (new LogRotator($storage, $settings, $wpdb, $this->baseDir))->rotate(true);
            $finished = time();
        } finally {
            if ($previous === null) {
                unset($GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings']);
            } else {
                $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] = $previous;
            }

            if ($previousLastResult === null) {
                unset($GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_result']);
            } else {
                $GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_result'] = $previousLastResult;
            }
        }

        self::assertSame('completed', $result['status']);
        self::assertSame(2, $result['deleted_rows']);
        self::assertCount(2, $wpdb->queries);
        self::assertStringContainsString('DELETE FROM wp_shieldx_user_events WHERE visited_at < %s LIMIT 1000', $wpdb->queries[0]);
        self::assertStringContainsString('DELETE FROM wp_shieldx_event_summaries WHERE last_seen < %s LIMIT 1000', $wpdb->queries[1]);
        self::assertSame(1, preg_match('/ARGS:\["([^"]+)"\]/', $wpdb->queries[1], $match));
        $cutoff = strtotime($match[1] . ' UTC');
        self::assertNotFalse($cutoff);
        self::assertGreaterThanOrEqual($started - (365 * 86400), $cutoff);
        self::assertLessThanOrEqual($finished - (365 * 86400), $cutoff);
    }

    public function testLogRotatorChunksLargeDatabaseDeletes(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-chunked-db');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->queryResults = [1000, 1000, 25];
        $rotator = new LogRotator($storage, null, $wpdb, $this->baseDir);

        $method = new ReflectionMethod(LogRotator::class, 'rotateDatabaseTarget');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $result = $method->invoke($rotator, 'db_scan_history', 30);

        self::assertSame('completed', $result['status']);
        self::assertSame(2025, $result['deleted_rows']);
        self::assertCount(3, $wpdb->queries);
        $wpdb->queryResults = [1000, false];
        $partial = $method->invoke($rotator, 'db_scan_history', 30);
        self::assertSame('failed', $partial['status']);
        self::assertSame(1000, $partial['deleted_rows']);
        foreach ($wpdb->queries as $query) {
            self::assertStringContainsString("DELETE FROM wp_shieldx_scans WHERE started_at < %s AND status IN ('completed','failed','partial','cancelled') LIMIT 1000", $query);
        }
    }

    public function testLogRotatorPreservesExcludedFileLogs(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();

        $excludedLog = $storage->logDirectory() . '/2026-01-01.log';
        $rotatableLog = $storage->logDirectory() . '/2026-01-02.log';
        file_put_contents($excludedLog, 'keep');
        file_put_contents($rotatableLog, 'delete');
        touch($excludedLog, time() - 60 * 86400);
        touch($rotatableLog, time() - 60 * 86400);

        $method = new ReflectionMethod(LogRotator::class, 'rotateFileLogs');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $result = $method->invoke(new LogRotator($storage), 30, 90, ['2026-01-01.log']);

        self::assertSame('completed', $result['status']);
        self::assertSame(1, $result['deleted_files']);
        self::assertFileExists($excludedLog);
        self::assertFileDoesNotExist($rotatableLog);
        self::assertSame(1, $result['remaining']['excluded_count']);
    }

    public function testLogRotatorRevalidatesStoredScanEntriesBeforeDeletion(): void
    {
        $root = $this->baseDir . '/wordpress-log-rotation-revalidation';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        $runtimeLog = $root . '/wp-content/debug.log';
        $config = $root . '/wp-config.php';
        $outsideLog = $this->baseDir . '/outside-runtime.log';
        file_put_contents($runtimeLog, 'old runtime log');
        file_put_contents($config, 'database password and salts');
        file_put_contents($outsideLog, 'outside runtime log');
        $old = time() - (60 * 86400);
        touch($runtimeLog, $old);
        touch($config, $old);
        touch($outsideLog, $old);

        $GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_file_scan'] = [
            'items' => [
                ['path' => $config],
                ['path' => $outsideLog],
                ['path' => $runtimeLog],
            ],
        ];

        try {
            $method = new ReflectionMethod(LogRotator::class, 'rotateFileLogs');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $result = $method->invoke(new LogRotator($storage, LogRotationSettings::fromWordPress(), null, $root), 30, 90, []);
        } finally {
            unset($GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_file_scan']);
        }

        self::assertSame('completed', $result['status']);
        self::assertSame(1, $result['deleted_files']);
        self::assertFileDoesNotExist($runtimeLog);
        self::assertFileExists($config);
        self::assertFileExists($outsideLog);
    }

    public function testLogRotatorUsesMaxFileCountToDeleteRecentUnprotectedLogs(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-recent-log-count');
        $storage->ensure();
        $files = [];
        for ($index = 0; $index < 10; $index++) {
            $path = $storage->logDirectory() . '/retained-' . $index . '.log';
            file_put_contents($path, (string) $index);
            touch($path, time() - ((10 - $index) * 86400));
            $files[] = $path;
        }

        $method = new ReflectionMethod(LogRotator::class, 'rotateFileLogs');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $result = $method->invoke(new LogRotator($storage), 30, 3, []);

        self::assertSame('completed', $result['status']);
        self::assertSame(7, $result['deleted_files']);
        foreach (array_slice($files, 0, 7) as $file) {
            self::assertFileDoesNotExist($file);
        }
        foreach (array_slice($files, 7) as $file) {
            self::assertFileExists($file);
        }
    }

    public function testLogRotatorDoesNotProtectMatchingDailyBasenameOutsideShieldXLogDirectory(): void
    {
        $root = $this->baseDir . '/wordpress-daily-basename';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        $runtimeDirectory = $root . '/wp-content';

        $runtimeLog = $runtimeDirectory . '/' . gmdate('Y-m-d') . '.log';
        file_put_contents($runtimeLog, 'old runtime log');
        touch($runtimeLog, time() - (60 * 86400));

        $method = new ReflectionMethod(LogRotator::class, 'rotateFileLogs');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $result = $method->invoke(new LogRotator($storage, null, null, $root), 30, 90, []);

        self::assertSame('completed', $result['status']);
        self::assertSame(1, $result['deleted_files']);
        self::assertFileDoesNotExist($runtimeLog);
    }

    public function testLogRotatorRemovesExpiredScanJobsAtScanStart(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-scan-jobs');
        $storage->ensure();
        $directory = $storage->baseDir() . '/jobs/log-rotation';
        mkdir($directory, 0777, true);

        $expired = $directory . '/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json';
        $fresh = $directory . '/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.json';
        file_put_contents($expired, '{"scan_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}');
        file_put_contents($fresh, '{"scan_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}');
        touch($expired, time() - (25 * 3600));

        $result = (new LogRotator($storage))->scanFileLogsForRotation();

        self::assertContains($result['status'], ['running', 'completed']);
        self::assertFileDoesNotExist($expired);
        self::assertFileExists($fresh);
    }

    public function testLogRotationReportsDatabaseFailureAndTruncatedInventoryAsWarnings(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-rotation-warning');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->queryResults = [false];
        $settings = LogRotationSettings::fromWordPress();
        $previousSettings = $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] ?? null;
        $previousScan = $GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_file_scan'] ?? null;
        $previousLastResult = $GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_result'] ?? null;
        $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] = [
            'enabled' => true,
            'retention_days' => 30,
            'max_files' => 90,
            'targets' => ['db_user_events'],
        ];
        $GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_file_scan'] = [
            'truncated' => true,
            'truncation_reason' => 'entry_limit',
            'truncation_limit' => 20000,
            'items' => [],
        ];

        try {
            $result = (new LogRotator($storage, $settings, $wpdb, $this->baseDir))->rotate(true);
        } finally {
            if ($previousSettings === null) {
                unset($GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings']);
            } else {
                $GLOBALS['shieldx_test_options']['shieldx_log_rotation_settings'] = $previousSettings;
            }

            if ($previousScan === null) {
                unset($GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_file_scan']);
            } else {
                $GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_file_scan'] = $previousScan;
            }

            if ($previousLastResult === null) {
                unset($GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_result']);
            } else {
                $GLOBALS['shieldx_test_options']['shieldx_log_rotation_last_result'] = $previousLastResult;
            }
        }

        self::assertSame('completed_with_warnings', $result['status']);
        self::assertSame('Log rotation completed with warnings.', $result['message']);
        self::assertSame(0, $result['failed_files']);
        self::assertTrue($result['scan_truncated']);
        self::assertSame('entry_limit', $result['scan_truncation_reason']);
        self::assertSame(20000, $result['scan_truncation_limit']);
        self::assertSame('failed', $result['target_results']['db_user_events']['status']);
    }

    public function testLogDiscoveryProcessesEveryEligibleFileWithoutAProductCeiling(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-log-discovery-file-limit');
        $storage->ensure();
        $root = $this->baseDir . '/wordpress-log-discovery-file-limit';
        mkdir($root, 0777, true);

        for ($index = 0; $index <= 500; $index++) {
            file_put_contents($root . '/runtime-' . $index . '.log', 'log');
        }

        $rotator = new LogRotator($storage, null, null, $root);
        $result = $rotator->scanFileLogsForRotation();
        for ($attempt = 0; $attempt < 40 && ($result['status'] ?? '') === 'running'; $attempt++) {
            $result = $rotator->scanFileLogsForRotation((string) ($result['scan_id'] ?? ''));
        }

        self::assertSame('completed', $result['status']);
        self::assertFalse($result['truncated']);
        self::assertSame('', $result['truncation_reason']);
        self::assertSame(0, $result['truncation_limit']);
        self::assertSame(501, $result['total_files']);
    }

    public function testLogRotationSettingsCleansExcludedFileLogNames(): void
    {
        self::assertSame(
            ['bad name.log', 'nested/waf.log', 'wp-content/debug.log', 'wp-content/plugins/demo/logs/activity.txt', 'wp-content/wflogs/events.json', 'error_log', '2026-01-01.log', 'Logs/Debug.log'],
            LogRotationSettings::cleanFileLogNames([
                '../2026-01-01.log',
                'not-a-log.txt',
                'bad name.log',
                'nested\\waf.log',
                'wp-content/debug.log',
                'wp-content/plugins/demo/logs/activity.txt',
                'wp-content/wflogs/events.json',
                'wp-content/plugins/demo/changelog.txt',
                'wp-content/../secret.log',
                'error_log',
                '2026-01-01.log',
                'Logs/Debug.log',
            ])
        );
    }

    public function testLogRotatorMatchesExcludedLogsCaseInsensitively(): void
    {
        $root = $this->baseDir . '/wordpress-excluded-log-case';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        $logDirectory = $root . '/wp-content/logs';
        mkdir($logDirectory, 0777, true);

        $excludedLog = $logDirectory . '/debug.log';
        $rotatableLog = $logDirectory . '/activity.log';
        file_put_contents($excludedLog, 'keep');
        file_put_contents($rotatableLog, 'delete');
        $old = time() - (60 * 86400);
        touch($excludedLog, $old);
        touch($rotatableLog, $old);

        $method = new ReflectionMethod(LogRotator::class, 'rotateFileLogs');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $result = $method->invoke(
            new LogRotator($storage, null, null, $root),
            30,
            90,
            LogRotationSettings::cleanFileLogNames(['Wp-Content/Logs/Debug.log'])
        );

        self::assertSame('completed', $result['status']);
        self::assertSame(1, $result['deleted_files']);
        self::assertFileExists($excludedLog);
        self::assertFileDoesNotExist($rotatableLog);
    }

    public function testRotationRequiresAnExplicitLogNameOrDirectoryAndValidTargets(): void
    {
        foreach (['plugins/example/file.log.php', 'logs/script.log.js', 'uploads/catalogs/products.csv',
            'uploads/catalogs/data.json', 'exports/orders.ndjson', 'exports/orders.jsonl'] as $file) {
            self::assertFalse(LogRotationSettings::matchesLogPath($file), $file);
        }
        foreach (['debug.log', 'access.log.1.gz', 'wc-logs/data.jsonl', 'logs/metrics.ndjson'] as $file) {
            self::assertTrue(LogRotationSettings::matchesLogPath($file), $file);
        }
        update_option(LogRotationSettings::OPTION_NAME, ['targets' => 'file_daily_logs']);
        $settings = new LogRotationSettings();
        self::assertSame([], $settings->all()['targets']);
        $rotator = new LogRotator(new FileStorage($this->baseDir), $settings, null, $this->baseDir);
        self::assertSame('failed', $rotator->rotate(true)['status']);
        update_option(LogRotationSettings::OPTION_NAME, ['enabled' => 'false', 'targets' => ['file_daily_logs']]);
        self::assertSame('skipped', $rotator->rotate(false)['status']);
        self::assertTrue(LogRotationSettings::normalize([])['enabled']);
    }

    public function testLogRotatorDiscoversWordPressRuntimeLogs(): void
    {
        $root = $this->baseDir . '/wordpress';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();

        file_put_contents($storage->logDirectory() . '/2026-06-20.log', 'shieldx');
        file_put_contents($root . '/wp-content/debug.log', 'debug');
        $pluginLogDirectory = $root . '/wp-content/plugins/sample-extension/logs';
        mkdir($pluginLogDirectory, 0777, true);
        file_put_contents($pluginLogDirectory . '/activity.txt', 'plugin activity');
        file_put_contents($pluginLogDirectory . '/events.jsonl', '{}');
        file_put_contents($pluginLogDirectory . '/changelog.txt', 'not a runtime log');
        $pluginVendorDirectory = $root . '/wp-content/plugins/sample-extension/vendor/package/logs';
        mkdir($pluginVendorDirectory, 0777, true);
        file_put_contents($pluginVendorDirectory . '/debug.log', 'source fixture');
        $themeDirectory = $root . '/wp-content/themes/sample-theme';
        mkdir($themeDirectory, 0777, true);
        file_put_contents($themeDirectory . '/error_log', 'theme error');
        $uploadLogDirectory = $root . '/wp-content/uploads/wc-logs';
        mkdir($uploadLogDirectory, 0777, true);
        file_put_contents($uploadLogDirectory . '/fatal-errors.log', 'upload log');
        $thirdPartyLogDirectory = $root . '/wp-content/wflogs';
        mkdir($thirdPartyLogDirectory, 0777, true);
        file_put_contents($thirdPartyLogDirectory . '/events.json', '{}');
        $coreLogDirectory = $root . '/wp-includes/logs';
        mkdir($coreLogDirectory, 0777, true);
        file_put_contents($coreLogDirectory . '/debug.log', 'core tree log');
        $rootLogDirectory = $root . '/private-logs';
        mkdir($rootLogDirectory, 0777, true);
        file_put_contents($rootLogDirectory . '/site.log', 'root log');
        $cacheDirectory = $root . '/wp-content/uploads/.shield-x/cache/wordpress-core/7.0';
        mkdir($cacheDirectory, 0777, true);
        file_put_contents($cacheDirectory . '/debug.log', 'reference');

        $result = (new LogRotator($storage, null, null, $root))->scanFileLogsForRotation();
        $files = $result['items'] ?? [];
        $names = array_map(static function (array $file): string {
            return (string) ($file['name'] ?? '');
        }, $files);
        sort($names);

        self::assertSame([
            'private-logs/site.log',
            'wp-content/debug.log',
            'wp-content/plugins/sample-extension/logs/activity.txt',
            'wp-content/plugins/sample-extension/logs/events.jsonl',
            'wp-content/themes/sample-theme/error_log',
            'wp-content/uploads/.shield-x/logs/2026-06-20.log',
            'wp-content/uploads/wc-logs/fatal-errors.log',
            'wp-content/wflogs/events.json',
            'wp-includes/logs/debug.log',
        ], $names);
    }

    public function testLogRotatorScansLargeLogTreesInBatches(): void
    {
        $root = $this->baseDir . '/wordpress';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();

        $largeLogDirectory = $root . '/wp-content/uploads/bulk-logs';
        mkdir($largeLogDirectory, 0777, true);
        for ($index = 0; $index < 2020; $index++) {
            file_put_contents($largeLogDirectory . '/asset-' . str_pad((string) $index, 4, '0', STR_PAD_LEFT) . '.tmp', 'asset');
        }
        file_put_contents($largeLogDirectory . '/runtime.log', 'runtime');

        $rotator = new LogRotator($storage, null, null, $root);
        $first = $rotator->scanFileLogsForRotation();

        self::assertSame('running', $first['status']);
        self::assertNotEmpty($first['scan_id']);
        self::assertGreaterThanOrEqual(500, $first['scanned_entries']);

        $result = $first;
        for ($attempt = 0; $attempt < 20 && ($result['status'] ?? '') === 'running'; $attempt++) {
            $result = $rotator->scanFileLogsForRotation((string) $first['scan_id']);
        }

        $files = isset($result['items']) && is_array($result['items']) ? $result['items'] : [];
        $names = array_map(static function (array $file): string {
            return (string) ($file['name'] ?? '');
        }, $files);

        self::assertSame('completed', $result['status']);
        self::assertContains('wp-content/uploads/bulk-logs/runtime.log', $names);
    }

    public function testProgressiveLogDiscoveryDoesNotStopAtFormerWholeSiteEntryCeiling(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-log-discovery-former-entry-limit');
        $storage->ensure();
        $root = $this->baseDir . '/wordpress-log-discovery-former-entry-limit';
        mkdir($root, 0777, true);
        file_put_contents($root . '/runtime.log', 'log');

        $rotator = new LogRotator($storage, null, null, $root);
        $method = new ReflectionMethod(LogRotator::class, 'processLogScanJob');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $job = $method->invoke($rotator, [
            'scan_id' => str_repeat('a', 32),
            'queue' => [['path' => $root, 'recursive' => true, 'offset' => 0]],
            'files' => [],
            'seen_files' => [],
            'scanned_entries' => 19999,
            'truncated' => false,
            'truncation_reason' => '',
            'truncation_limit' => 0,
        ]);

        self::assertIsArray($job);
        self::assertEmpty($job['queue']);
        self::assertFalse($job['truncated']);
        self::assertSame('', $job['truncation_reason']);
        self::assertCount(1, $job['files']);
    }

    public function testTemporaryCleanupRemovesStaleTempArtifactsAcrossWordPressRootOnly(): void
    {
        $root = $this->baseDir . '/wordpress-temp-cleanup';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        $old = time() - 7200;

        $staleFiles = [
            $root . '/.maintenance',
            $root . '/wp-content/debug.tmp',
            $root . '/wp-content/cache/page-cache/index.html',
            $root . '/wp-content/tmp/plugin-leftover.dat',
            $root . '/wp-content/uploads/incoming/upload.part',
            $root . '/wp-content/upgrade/demo/plugin.php',
            $root . '/wp-content/plugins/demo/source.tmp',
        ];
        foreach ($staleFiles as $file) {
            $this->writeFile($file, 'delete');
            touch($file, $old);
        }

        $emptyTempDirectory = $root . '/wp-content/uploads/temp';
        mkdir($emptyTempDirectory, 0777, true);
        touch($emptyTempDirectory, $old);

        $protectedFiles = [
            $storage->baseDir() . '/cache.tmp',
            $root . '/wp-content/plugins/demo/vendor/package/cache.tmp',
            $root . '/wp-content/backups/db.tmp',
            $root . '/wp-content/uploads/incoming/new.tmp',
            $root . '/wp-content/cache/page-cache/fresh.html',
            $root . '/wp-content/cache/.htaccess',
            $root . '/wp-content/upgrade/.htaccess',
            $root . '/wp-config.php',
        ];
        foreach ($protectedFiles as $file) {
            $this->writeFile($file, 'keep');
        }
        touch($protectedFiles[0], $old);
        touch($protectedFiles[1], $old);
        touch($protectedFiles[2], $old);
        touch($protectedFiles[5], $old);
        touch($protectedFiles[6], $old);

        $result = (new LogRotator($storage, null, null, $root))->cleanupTemporaryFiles(true);

        self::assertSame('completed', $result['status']);
        self::assertGreaterThanOrEqual(7, $result['deleted_files']);
        self::assertGreaterThanOrEqual(1, $result['deleted_directories']);
        self::assertFileDoesNotExist($emptyTempDirectory);
        foreach ($staleFiles as $file) {
            self::assertFileDoesNotExist($file);
        }

        foreach ($protectedFiles as $file) {
            self::assertFileExists($file);
        }
    }

    public function testTemporaryCleanupPreviewListsCandidatesWithoutDeleting(): void
    {
        $root = $this->baseDir . '/wordpress-temp-cleanup-preview';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        $old = time() - 7200;

        $staleFile = $root . '/wp-content/upgrade/demo/plugin.php';
        $staleCacheFile = $root . '/wp-content/cache/demo/cache.html';
        $staleTmpFile = $root . '/wp-content/tmp/demo-leftover.dat';
        $protectedFile = $storage->baseDir() . '/cache.tmp';
        $protectedHtaccess = $root . '/wp-content/cache/.htaccess';
        $emptyTempDirectory = $root . '/wp-content/uploads/temp';

        $this->writeFile($staleFile, 'delete');
        $this->writeFile($staleCacheFile, 'delete');
        $this->writeFile($staleTmpFile, 'delete');
        $this->writeFile($protectedFile, 'keep');
        $this->writeFile($protectedHtaccess, 'keep');
        mkdir($emptyTempDirectory, 0777, true);
        touch($staleFile, $old);
        touch($staleCacheFile, $old);
        touch($staleTmpFile, $old);
        touch($protectedFile, $old);
        touch($protectedHtaccess, $old);
        touch($emptyTempDirectory, $old);

        $rotator = new LogRotator($storage, null, null, $root);
        $preview = $rotator->previewTemporaryFiles();
        $status = $rotator->status();
        $targets = isset($preview['targets']) && is_array($preview['targets']) ? array_values($preview['targets']) : [];
        $items = isset($preview['items']) && is_array($preview['items']) ? $preview['items'] : [];
        $names = array_map(static function (array $item): string {
            return (string) ($item['name'] ?? '');
        }, $items);

        self::assertSame('ready', $preview['status']);
        self::assertGreaterThanOrEqual(1, (int) ($preview['candidate_files'] ?? 0));
        self::assertGreaterThanOrEqual(1, (int) ($preview['candidate_directories'] ?? 0));
        self::assertContains('wp-content/upgrade/demo/plugin.php', $names);
        self::assertContains('wp-content/cache/demo/cache.html', $names);
        self::assertContains('wp-content/tmp/demo-leftover.dat', $names);
        self::assertContains('wp-content/uploads/temp', $names);
        self::assertNotContains('wp-content/cache/.htaccess', $names);
        self::assertSame(['wp-content/cache/*', 'wp-content/upgrade/*', 'wp-content/tmp/*'], $targets);
        self::assertStringNotContainsString('wp-content/cache/*', (string) ($status['temp_cleanup']['policy'] ?? ''));
        self::assertStringNotContainsString('wp-content/upgrade/*', (string) ($status['temp_cleanup']['policy'] ?? ''));
        self::assertStringNotContainsString('wp-content/tmp/*', (string) ($status['temp_cleanup']['policy'] ?? ''));
        self::assertFileExists($staleFile);
        self::assertFileExists($staleCacheFile);
        self::assertFileExists($staleTmpFile);
        self::assertFileExists($protectedFile);
        self::assertFileExists($protectedHtaccess);
        self::assertDirectoryExists($emptyTempDirectory);
    }

    public function testDatabaseBackupManagerCreatesManualZipBackup(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage');
        $storage->ensure();
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);

        $result = $manager->create(['wp_options'], 10);
        $recent = $manager->recent(5);

        self::assertTrue($result['ok']);
        self::assertSame(1, $result['tables']);
        self::assertGreaterThan(0, $result['rows_exported']);
        self::assertMatchesRegularExpression('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', (string) $result['backup_id']);
        self::assertStringEndsWith('.zip', (string) $result['path']);
        self::assertFileExists((string) $result['path']);
        self::assertSame($result['backup_id'], $this->readDatabaseBackupPayload((string) $result['path'])['backup_id'] ?? '');
        self::assertCount(1, $recent);
        self::assertSame($result['backup_id'], $recent[0]['backup_id']);
    }

    public function testDatabaseZipUsesOnlyTheLogicalFilenameInBothStorageModes(): void
    {
        foreach ([false, true] as $exposed) {
            $storage = new FileStorage($this->baseDir . ($exposed ? '/public' : '/private'), $exposed);
            $storage->ensure();
            $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
            $result = $manager->create(['wp_options'], 10);
            self::assertTrue($result['ok'], (string) ($result['message'] ?? ''));
            $zip = new \ZipArchive();
            self::assertTrue($zip->open($result['path']));
            try {
                self::assertSame(1, $zip->numFiles);
                self::assertSame($result['backup_id'] . '.json', $zip->getNameIndex(0));
            } finally {
                $zip->close();
            }
        }
    }

    public function testFailedDatabasePageNeverProducesACompletedArchive(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-read-error');
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->pageReadError = true;
        $manager = new DatabaseBackupManager($wpdb, $storage);
        self::assertFalse($manager->create(['wp_options'], 0, false, 5)['ok']);
        $job = $manager->startProgressiveBackup(['wp_options'], 0, false);
        $result = $manager->runProgressiveBackupBatch($job['backup_id']);
        self::assertSame('failed', $result['status']);
        self::assertEmpty(glob($manager->backupDirectory() . '/*.zip'));
    }

    public function testProgressiveBackupPreservesBinaryAndLegacyTextValues(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-binary-roundtrip');
        $wpdb = new MaintenanceFakeWpdb();
        $original = ['option_id' => '1', 'option_name' => 'binary_test', 'option_value' => hex2bin('ff807f00'), 'autoload' => 'no'];
        $wpdb->backupRows = [$original];
        $manager = new DatabaseBackupManager($wpdb, $storage);
        $job = $manager->startProgressiveBackup(['wp_options'], 0, false);
        $done = $manager->runProgressiveBackupBatch($job['backup_id']);
        self::assertSame('completed', $done['status']);
        $archive = $manager->backupById($job['backup_id'], false);
        $saved = $archive['tables'][0]['rows'][0];
        self::assertSame(['shieldx_binary_hex' => 'ff807f00'], $saved['option_value']);
        $reader = new \ReflectionMethod($manager, 'decodeDatabaseRow');
        $reader->setAccessible(true);
        self::assertSame($original, $reader->invoke($manager, $saved));
        $legacy = ['option_name' => 'siteurl', 'option_value' => 'https://example.test/'];
        self::assertSame($legacy, $reader->invoke($manager, $legacy));
        $inserter = new \ReflectionMethod($manager, 'restoreRows');
        $inserter->setAccessible(true);
        self::assertSame(1, $inserter->invoke($manager, 'wp_options', [$saved]));
        self::assertStringContainsString('UNHEX(%s)', end($wpdb->queries));
        self::assertStringContainsString('ff807f00', end($wpdb->queries));
    }

    public function testDatabaseBackupZipIsPrivateAndLeavesNoTemporaryFile(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-private');
        $storage->ensure();
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);

        $result = $manager->create(['wp_options'], 10);
        $path = (string) ($result['path'] ?? '');
        $temporaryFiles = glob($storage->baseDir() . '/db-backups/shieldx-db-*');
        $temporaryDirectories = glob($storage->baseDir() . '/db-backups/.pack-db-*');

        self::assertTrue($result['ok']);
        self::assertFileExists($path);
        self::assertSame([], is_array($temporaryFiles) ? $temporaryFiles : []);
        self::assertSame([], is_array($temporaryDirectories) ? $temporaryDirectories : []);
        self::assertSame(0600, fileperms($path) & 0777);
    }

    public function testDatabaseBackupIgnoresLegacyRowCapAndStoresCompleteArchive(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-backup-warning-details');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->backupRows = [
            [
                'option_id' => 1,
                'option_name' => 'siteurl',
                'option_value' => 'http://example.test',
                'autoload' => 'yes',
            ],
            [
                'option_id' => 2,
                'option_name' => 'home',
                'option_value' => 'http://example.test',
                'autoload' => 'yes',
            ],
        ];
        $manager = new DatabaseBackupManager($wpdb, $storage);

        // Legacy row-limit arguments remain accepted for callers but are
        // ignored for newly-created backups. The complete table is durable.
        $result = $manager->create(['wp_options'], 1, false);
        self::assertTrue($result['ok']);
        self::assertSame(2, $result['rows_exported']);
        self::assertSame(0, $result['warning_count']);
        self::assertSame([], $result['warning_details']);

        $payload = $this->readDatabaseBackupPayload((string) $result['path']);
        self::assertSame('complete', $payload['row_export_mode']);
        self::assertSame(0, $payload['max_rows_per_table']);
        self::assertSame(0, $payload['warning_count']);
        self::assertSame($result['warning_details'], $payload['warning_details']);
        self::assertCount(2, $payload['tables'][0]['rows']);
        self::assertFalse($payload['tables'][0]['truncated']);

        $recent = $manager->recent(1);
        self::assertSame(0, $recent[0]['warning_count']);
        self::assertSame($result['warning_details'], $recent[0]['warning_details']);
    }

    public function testProgressiveDatabaseBackupIgnoresLegacyPerTableCap(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-progressive-complete');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->backupRows = [
            [
                'option_id' => 1,
                'option_name' => 'siteurl',
                'option_value' => 'http://example.test',
                'autoload' => 'yes',
            ],
            [
                'option_id' => 2,
                'option_name' => 'home',
                'option_value' => 'http://example.test',
                'autoload' => 'yes',
            ],
        ];
        $manager = new DatabaseBackupManager($wpdb, $storage);

        $started = $manager->startProgressiveBackup(['wp_options'], 1, false);
        $completed = $manager->runProgressiveBackupBatch((string) $started['backup_id'], 25, 2);

        self::assertSame('completed', $completed['status']);
        self::assertSame(2, $completed['rows_exported']);
        self::assertSame(0, $completed['warning_count']);

        $payload = $this->readDatabaseBackupPayload((string) $completed['path']);
        self::assertSame('complete', $payload['row_export_mode']);
        self::assertSame(0, $payload['max_rows_per_table']);
        self::assertCount(2, $payload['tables'][0]['rows']);
        self::assertFalse($payload['tables'][0]['truncated']);
    }

    public function testProgressiveDatabaseBackupKeepsLargeJobStateOutOfWordPressOptions(): void
    {
        $previousOptions = $GLOBALS['shieldx_test_options'] ?? null;
        $GLOBALS['shieldx_test_options'] = [];

        try {
            $storage = new FileStorage($this->baseDir . '/storage-progressive-file-job');
            $storage->ensure();
            $wpdb = new MaintenanceFakeWpdb();
            $wpdb->backupRows = [[
                'option_id' => 1,
                'option_name' => 'siteurl',
                'option_value' => 'http://example.test',
                'autoload' => 'yes',
            ]];
            $manager = new DatabaseBackupManager($wpdb, $storage);
            $started = $manager->startProgressiveBackup([], 0, false, true);

            self::assertSame('running', $started['status']);
            self::assertFileExists($storage->baseDir() . '/db-backups/jobs/' . $started['backup_id'] . '.json');
            self::assertSame([], array_filter(array_keys($GLOBALS['shieldx_test_options']), static function (string $key): bool {
                return strpos($key, 'shieldx_durable_job_database_backup_') === 0;
            }));
        } finally {
            if ($previousOptions === null) {
                unset($GLOBALS['shieldx_test_options']);
            } else {
                $GLOBALS['shieldx_test_options'] = $previousOptions;
            }
        }
    }

    public function testProgressiveRestorePointKeepsManifestJobStateOutOfWordPressOptions(): void
    {
        $previousOptions = $GLOBALS['shieldx_test_options'] ?? null;
        $GLOBALS['shieldx_test_options'] = [];

        try {
            $root = $this->baseDir . '/wordpress-progressive-file-job';
            $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
            $storage->ensure();
            file_put_contents($root . '/wp-config.php', 'stable config');
            $manager = new RestorePointManager(
                $storage,
                new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage),
                $root,
                new RestorePointSettings(['allow_full_site_snapshots' => true])
            );

            $started = $manager->startProgressiveCreate('file-backed-job', [$root . '/wp-config.php'], 7, false);

            self::assertSame('running', $started['status']);
            self::assertFileExists($storage->baseDir() . '/restore-points/' . $started['restore_id'] . '/job.json');
            self::assertSame([], array_filter(array_keys($GLOBALS['shieldx_test_options']), static function (string $key): bool {
                return strpos($key, 'shieldx_durable_job_restore_point_') === 0;
            }));
        } finally {
            if ($previousOptions === null) {
                unset($GLOBALS['shieldx_test_options']);
            } else {
                $GLOBALS['shieldx_test_options'] = $previousOptions;
            }
        }
    }

    public function testProgressiveRestorePointReportsExternalQueueProgress(): void
    {
        $root = $this->baseDir . '/wordpress-progressive-queue-progress';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        $manager = new RestorePointManager(
            $storage,
            new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage),
            $root,
            new RestorePointSettings(['allow_full_site_snapshots' => true])
        );

        $method = new ReflectionMethod(RestorePointManager::class, 'publicProgressiveCreateState');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $progress = $method->invoke($manager, [
            'restore_id' => 'restore-20260913-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            'status' => 'running',
            'phase' => 'files',
            'pending_paths' => [],
            'pending_paths_external' => true,
            'pending_queue_entries' => 250,
            'files_seen' => 17041,
            'deleted_cursor' => 0,
            'deleted_done' => true,
            'base_file_keys' => [],
            'base_file_index_count' => 0,
            'batches' => 38,
            'manifest' => [
                'full_root_export' => true,
                'files_count' => 17041,
                'bytes_exported' => 0,
            ],
        ]);

        self::assertSame(17291, $progress['files_total']);
        self::assertLessThan(95, $progress['percent']);
    }

    public function testBothProgressiveWritersRejectIncompletePageSets(): void
    {
        $storage = new FileStorage($this->baseDir . '/incomplete-pages');
        $storage->ensure();
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $read = new ReflectionMethod($manager, 'readBackupJob');
        $write = new ReflectionMethod($manager, 'writeProgressiveBackupPage');
        $stream = new ReflectionMethod($manager, 'writeProgressiveBackupStream');
        $parts = new ReflectionMethod($manager, 'writeProgressiveBackupPartArchive');
        foreach ([$read, $write, $stream, $parts] as $method) {
            $method->setAccessible(true);
        }
        foreach ([[0], [0, 2], [0, 1, 2]] as $offsets) {
            $id = $manager->startProgressiveBackup(['wp_options'], 1, false, true)['backup_id'];
            $job = $read->invoke($manager, $id);
            $job['rows_exported'] = 2;
            $job['payload']['tables'] = [['name' => 'wp_options', 'rows_exported' => 2, 'create_sql' => 'CREATE TABLE wp_options (option_id int)']];
            foreach ($offsets as $offset) {
                self::assertTrue($write->invoke($manager, $id, 0, $offset, [['option_id' => $offset]]));
            }
            $path = $this->baseDir . '/' . $id . '.json';
            $result = $stream->invoke($manager, $path, $job);
            self::assertFalse($result['ok']);
            self::assertStringContainsString('page', $result['message']);
            self::assertFileDoesNotExist($path);
            try {
                $parts->invoke($manager, $path, $id, $job, $path . '.zip');
                self::fail('Incomplete multipart backup accepted.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('page', $error->getMessage());
            }
            self::assertFileDoesNotExist($path . '.zip');
        }
    }

    public function testProgressiveDatabaseBackupProcessesMultiplePagesWithinWorkTarget(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-progressive-pages');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->backupRows = [];
        for ($index = 1; $index <= 80; $index++) {
            $wpdb->backupRows[] = [
                'option_id' => $index,
                'option_name' => sprintf('progress_row_%03d', $index),
                'option_value' => str_repeat((string) ($index % 10), 256),
                'autoload' => 'no',
            ];
        }

        $manager = new DatabaseBackupManager($wpdb, $storage);
        $started = $manager->startProgressiveBackup(['wp_options'], 1, false, true);
        $backupId = (string) $started['backup_id'];
        $firstBatch = $manager->runProgressiveBackupBatch($backupId, 25, 2);

        self::assertSame('completed', $firstBatch['status']);
        self::assertSame(80, $firstBatch['rows_exported']);
        self::assertSame(1, $firstBatch['batches']);

        $jobPath = $storage->baseDir() . '/db-backups/jobs/' . $backupId . '.json';
        self::assertFileDoesNotExist($jobPath);

        $state = $firstBatch;

        $payload = $this->readDatabaseBackupPayload((string) $state['path']);
        self::assertCount(80, $payload['tables'][0]['rows']);
        self::assertSame('progress_row_001', $payload['tables'][0]['rows'][0]['option_name']);
        self::assertSame('progress_row_080', $payload['tables'][0]['rows'][79]['option_name']);
        $verified = $manager->backupById($backupId, false);
        self::assertIsArray($verified);
        self::assertCount(80, $verified['tables'][0]['rows']);
        $restoreMetadata = $manager->restorePackageMetadata($backupId, false);
        self::assertIsArray($restoreMetadata);
        self::assertSame('complete', $restoreMetadata['row_export_mode']);
        self::assertSame(1, $restoreMetadata['table_count']);
        self::assertSame(80, $restoreMetadata['rows_exported']);
        self::assertDirectoryDoesNotExist($storage->baseDir() . '/db-backups/jobs/' . $backupId . '-data');
    }

    public function testProgressiveDatabaseBackupSwitchesToSignedPartsWithoutInlineRows(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-progressive-parts');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->backupRows = [];
        for ($index = 1; $index <= 33000; $index++) {
            $wpdb->backupRows[] = [
                'option_id' => $index,
                'option_name' => 'part_row_' . $index,
                'option_value' => 'value',
                'autoload' => 'no',
            ];
        }

        $manager = new DatabaseBackupManager($wpdb, $storage);
        $started = $manager->startProgressiveBackup(['wp_options'], 1, false, true);
        $backupId = (string) $started['backup_id'];
        $state = $manager->runProgressiveBackupBatch($backupId, 1000, 8);
        while ((string) ($state['status'] ?? '') === 'running') {
            $state = $manager->runProgressiveBackupBatch($backupId, 1000, 8);
        }

        self::assertSame('completed', $state['status']);
        self::assertSame(33000, $state['rows_exported']);
        $payload = $this->readDatabaseBackupPayload((string) $state['path']);
        self::assertSame('shieldx-db-json-v2', $payload['format']);
        self::assertSame([], $payload['tables'][0]['rows'] ?? []);
        self::assertGreaterThan(32, count((array) ($payload['tables'][0]['pages'] ?? [])));

        $verified = $manager->backupById($backupId, false);
        self::assertIsArray($verified);
        self::assertSame('shieldx-db-json-v2', $verified['format']);
        $restored = $manager->restore($backupId, ['wp_options']);
        self::assertTrue($restored['ok']);
        self::assertSame(33000, $restored['rows_restored']);

        $wpdb->failCommit = true;
        $unconfirmed = $manager->restore($backupId, ['wp_options']);
        self::assertFalse($unconfirmed['ok']);
        self::assertTrue($unconfirmed['commit_uncertain']);
        self::assertStringContainsString('before retrying', $unconfirmed['message']);

        $wpdb->failCommit = false;
        $wpdb->queries = [];
        $cleanup = new ReflectionMethod($manager, 'readCleanupArchiveManifest');
        $cleanup->setAccessible(true);
        self::assertTrue($cleanup->invoke($manager, $state['path'], $backupId, ['wp_options'])['retention_candidate']);
        $zip = new \ZipArchive();
        self::assertTrue($zip->open($state['path']));
        $page = $payload['tables'][0]['pages'][1]['path'];
        $bytes = $zip->getFromName($page);
        $changed = str_replace('value', 'other', $bytes);
        self::assertNotSame($bytes, $changed);
        self::assertSame(strlen($bytes), strlen($changed));
        self::assertTrue($zip->addFromString($page, $changed));
        self::assertTrue($zip->close());
        clearstatcache();
        self::assertFalse($cleanup->invoke($manager, $state['path'], $backupId, ['wp_options'])['retention_candidate']);
        self::assertFalse($manager->manualRestoreDatabaseReady($verified));
        self::assertFalse($manager->restore($backupId, ['wp_options'])['ok']);
        self::assertNotContains('START TRANSACTION', $wpdb->queries);
        self::assertDoesNotMatchRegularExpression('/CREATE TABLE|DELETE FROM/i', implode("\n", $wpdb->queries));
    }

    public function testBackupOfManyMediumTablesCanBeReadAndRestoredAgain(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-medium-tables');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $row = ['option_id' => 0] + array_fill_keys(array_map(static function (int $i): string {
            return 'c' . $i;
        }, range(1, 40)), '1');
        // Less than 16 MB as saved pages, more than 16 MB as a formatted list.
        for ($index = 1; $index <= 17000; $index++) {
            $wpdb->backupRows[] = ['option_id' => $index] + $row;
        }
        $memory = (string) ini_get('memory_limit');
        ini_set('memory_limit', '1G');
        try {
            $manager = new DatabaseBackupManager($wpdb, $storage);
            $id = (string) $manager->startProgressiveBackup(['wp_options', 'wp_posts'], 0, false, true)['backup_id'];
            do {
                $state = $manager->runProgressiveBackupBatch($id, 1000, 8);
            } while (($state['status'] ?? '') === 'running');

            self::assertSame(['completed', 34000], [$state['status'], $state['rows_exported']]);
            self::assertNotSame([], $manager->siteArchiveIdentity((string) $state['path'], $id));
            self::assertIsArray($manager->backupById($id, false));
            $restored = $manager->restore($id, ['wp_options']);
            self::assertSame([true, 17000], [$restored['ok'], $restored['rows_restored']]);
        } finally {
            unset($manager, $wpdb, $state, $restored);
            gc_collect_cycles();
            gc_mem_caches();
            ini_set('memory_limit', $memory);
        }
    }

    public function testBackupThatCouldNeverBeReadAgainIsReportedAsFailed(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-oversized-list');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->createSuffix = " COMMENT='" . str_repeat('x', 17000000) . "'";
        $manager = new DatabaseBackupManager($wpdb, $storage);
        $id = (string) $manager->startProgressiveBackup(['wp_options'], 0, false, true)['backup_id'];
        do {
            $state = $manager->runProgressiveBackupBatch($id, 1000, 8);
        } while (($state['status'] ?? '') === 'running');

        self::assertSame('failed', $state['status']);
        self::assertStringContainsString('too large to be read again', $state['message']);
        self::assertSame([], glob($storage->baseDir() . '/db-backups/*.zip'));
    }

    public function testProgressiveDatabaseBackupCheckpointsNumericPrimaryKeyCursor(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-progressive-keyset');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->primaryKeyRows = [
            ['Seq_in_index' => 1, 'Column_name' => 'option_id'],
        ];
        $wpdb->primaryKeyColumnRows = [
            ['Field' => 'option_id', 'Type' => 'bigint unsigned'],
        ];
        $wpdb->backupRows = [];
        for ($index = 1; $index <= 1200; $index++) {
            $wpdb->backupRows[] = [
                'option_id' => $index,
                'option_name' => 'keyset_' . $index,
                'option_value' => 'value',
                'autoload' => 'no',
            ];
        }
        $wpdb->backupRowsDelayMicroseconds = 900000;

        $manager = new DatabaseBackupManager($wpdb, $storage);
        $started = $manager->startProgressiveBackup(['wp_options'], 1, false, true);
        $backupId = (string) $started['backup_id'];
        $running = $manager->runProgressiveBackupBatch($backupId, 250, 2);

        self::assertSame('running', $running['status']);
        self::assertGreaterThan(0, $running['rows_exported']);
        self::assertTrue((bool) preg_grep('/WHERE `option_id` > %s/', $wpdb->resultQueries));

        // Simulate changes between HTTP requests. The inserted row is behind
        // the durable cursor and the deleted row is immediately after it;
        // continuation must not duplicate the earlier page or skip later IDs.
        array_unshift($wpdb->backupRows, [
            'option_id' => 0,
            'option_name' => 'inserted_before_cursor',
            'option_value' => 'new',
            'autoload' => 'no',
        ]);
        $wpdb->backupRows = array_values(array_filter($wpdb->backupRows, static function (array $row): bool {
            return (int) ($row['option_id'] ?? 0) !== 751;
        }));

        do {
            $running = $manager->runProgressiveBackupBatch($backupId, 250, 2);
        } while ($running['status'] === 'running');

        self::assertSame('completed', $running['status']);
        $payload = $this->readDatabaseBackupPayload((string) $running['path']);
        self::assertCount(1199, $payload['tables'][0]['rows']);
        self::assertSame(1, $payload['tables'][0]['rows'][0]['option_id']);
        self::assertSame(1200, $payload['tables'][0]['rows'][1198]['option_id']);
        self::assertNotContains(0, array_column($payload['tables'][0]['rows'], 'option_id'));
        self::assertNotContains(751, array_column($payload['tables'][0]['rows'], 'option_id'));
        self::assertContains(752, array_column($payload['tables'][0]['rows'], 'option_id'));
    }

    public function testProgressivePageSizeAdaptsWithinPortableBounds(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-progressive-page-size');
        $storage->ensure();
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $method = new \ReflectionMethod(DatabaseBackupManager::class, 'nextProgressivePageSize');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertSame(500, $method->invoke($manager, 250, 250, 1024, 0.1, 67108864));
        self::assertSame(1000, $method->invoke($manager, 1000, 1000, 1024, 0.1, 67108864));
        self::assertSame(250, $method->invoke($manager, 500, 500, 2097152, 0.1, 67108864));
        self::assertSame(250, $method->invoke($manager, 500, 500, 1024, 2.0, 67108864));
        self::assertSame(250, $method->invoke($manager, 500, 500, 1024, 0.1, 1024));
    }

    public function testDatabaseBackupRecentUsesCurrentZipMetadataOnly(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-recent-metadata');
        $storage->ensure();
        $directory = $storage->baseDir() . '/db-backups';
        if (!is_dir($directory)) {
            mkdir($directory, 0755, true);
        }

        $retiredId = 'db-20260710-000001-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $newerId = 'db-20260710-000001-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $retiredPath = $directory . '/' . $retiredId . '.json';
        $newerPath = $directory . '/' . $newerId . '.zip';

        file_put_contents($retiredPath, '{not a current backup package');
        file_put_contents($newerPath, '{also not a backup payload');
        file_put_contents($directory . '/' . $newerId . '.meta.json', json_encode([
            'backup_id' => $newerId,
            'created_at' => '2026-07-10T00:00:01+00:00',
            'table_count' => 3,
            'rows_exported' => 42,
        ]) . "\n");
        file_put_contents($directory . '/db-20260710-000002-not-a-valid-id.json', json_encode(['backup_id' => 'invalid']));

        // The filename, not filesystem mtime, controls the normal-backup order.
        touch($retiredPath, time() + 600);
        touch($newerPath, time() - 600);

        $recent = (new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage))->recent(8);

        self::assertCount(1, $recent);
        self::assertSame($newerId, $recent[0]['backup_id']);
        self::assertSame('2026-07-10T00:00:01+00:00', $recent[0]['created_at']);
        self::assertSame(3, $recent[0]['table_count']);
        self::assertSame(42, $recent[0]['rows_exported']);
        self::assertTrue($recent[0]['metadata_complete']);
        self::assertFileExists($retiredPath);
    }

    public function testMetadataOnlyBackupListingKeepsAmbiguousArchivesPrivate(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-metadata-only-backups');
        $storage->ensure();
        $directory = $storage->baseDir() . '/db-backups';
        $known = 'db-20260710-000001-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $scoped = 'db-20260710-000002-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $legacy = 'db-20260710-000003-cccccccccccccccccccccccccccccccc';
        $missing = 'db-20260710-000004-dddddddddddddddddddddddddddddddd';
        $mismatched = 'db-20260710-000005-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee';

        foreach ([$known, $scoped, $legacy, $missing, $mismatched] as $id) {
            file_put_contents($directory . '/' . $id . '.zip', 'not-a-zip');
        }
        file_put_contents($directory . '/' . $known . '.meta.json', json_encode(['backup_id' => $known, 'setup_restore_id' => '']));
        file_put_contents($directory . '/' . $scoped . '.meta.json', json_encode(['backup_id' => $scoped, 'setup_restore_id' => 'restore-private']));
        file_put_contents($directory . '/' . $legacy . '.meta.json', json_encode(['backup_id' => $legacy]));
        file_put_contents($directory . '/' . $mismatched . '.meta.json', json_encode(['backup_id' => $known, 'setup_restore_id' => '']));

        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $incomplete = false;
        $recent = $manager->recent(8, true, $incomplete);

        self::assertTrue($incomplete);
        self::assertSame([$known], array_column($recent, 'backup_id'));
        // The normal Backup page still lists legacy files for review.
        self::assertContains($legacy, array_column($manager->recent(8), 'backup_id'));
    }

    public function testMetadataOnlyBackupListingReportsCompleteWhenScopeIsKnown(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-known-backups');
        $storage->ensure();
        $id = 'db-20260710-000001-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        file_put_contents($storage->baseDir() . '/db-backups/' . $id . '.zip', 'not-a-zip');
        file_put_contents($storage->baseDir() . '/db-backups/' . $id . '.meta.json', json_encode(['backup_id' => $id, 'setup_restore_id' => '']));
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $incomplete = true;

        self::assertCount(1, $manager->recent(8, true, $incomplete));
        self::assertFalse($incomplete);
    }

    public function testLegacyZipIsVerifiedWithoutExtractingItTwice(): void
    {
        if (!class_exists('ZipArchive')) {
            self::markTestSkipped('ZipArchive is required for the direct ZIP read.');
        }
        $storage = new FileStorage($this->baseDir . '/storage-legacy-direct-read');
        $storage->ensure();
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $created = $manager->create(['wp_options'], 0, false);
        self::assertTrue($created['ok']);
        self::assertSame('shieldx-db-json-v1', $this->readDatabaseBackupPayload((string) $created['path'])['format'] ?? '');

        $previousFilesystem = $GLOBALS['wp_filesystem'] ?? null;
        $GLOBALS['wp_filesystem'] = null;
        try {
            $backup = $manager->backupById((string) $created['backup_id'], false);
            self::assertIsArray($backup);
            self::assertNull($GLOBALS['wp_filesystem']);
        } finally {
            $GLOBALS['wp_filesystem'] = $previousFilesystem;
        }
    }

    public function testScopedBackupWithoutSidecarStaysPrivateAndCannotBeDeletedAsOrdinary(): void
    {
        if (!class_exists('ZipArchive')) {
            self::markTestSkipped('ZipArchive is required to create the scoped fixture.');
        }
        $storage = new FileStorage($this->baseDir . '/storage-legacy-scoped-backup');
        $storage->ensure();
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $created = $manager->create(['wp_options'], 0, false);
        self::assertTrue($created['ok']);
        $id = 'db-' . gmdate('Ymd-His', time() - (2 * 86400)) . '-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $path = $storage->baseDir() . '/db-backups/' . $id . '.zip';
        $payload = $this->readDatabaseBackupPayload((string) $created['path']);
        $payload['backup_id'] = $id;
        $payload['setup_restore_id'] = 'restore-20260710-000001-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $sign = new \ReflectionMethod(DatabaseBackupManager::class, 'signPayload');
        if (PHP_VERSION_ID < 80100) {
            $sign->setAccessible(true);
        }
        $payload['signature'] = ['alg' => 'hmac-sha256', 'value' => $sign->invoke($manager, $payload)];
        $zip = new \ZipArchive();
        self::assertTrue($zip->open($path, \ZipArchive::CREATE | \ZipArchive::OVERWRITE));
        self::assertTrue($zip->addFromString($id . '.json', (string) json_encode($payload)));
        self::assertTrue($zip->close());
        unlink((string) $created['path']);
        unlink($storage->baseDir() . '/db-backups/' . $created['backup_id'] . '.meta.json');

        $incomplete = false;
        self::assertSame([], $manager->recent(8, true, $incomplete));
        self::assertTrue($incomplete);
        self::assertSame([], $manager->recent(8));
        $metaPath = $storage->baseDir() . '/db-backups/' . $id . '.meta.json';
        file_put_contents($metaPath, json_encode(['backup_id' => $id, 'setup_restore_id' => '']));
        $result = $manager->deleteBeforeDate(gmdate('Y-m-d', time()));
        self::assertTrue($result['ok']);
        self::assertSame(0, $result['deleted_backups']);
        self::assertFileExists($path);
        self::assertFileExists($metaPath);
    }

    public function testRestorePackageMetadataDoesNotDecodeDatabaseArchive(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-package-metadata');
        $storage->ensure();
        $directory = $storage->baseDir() . '/db-backups';
        if (!is_dir($directory)) {
            mkdir($directory, 0755, true);
        }

        $backupId = 'db-20260710-000001-cccccccccccccccccccccccccccccccc';
        $backupPath = $directory . '/' . $backupId . '.zip';
        file_put_contents($backupPath, 'bounded-metadata-test-archive');
        file_put_contents($directory . '/' . $backupId . '.meta.json', json_encode([
            'backup_id' => $backupId,
            'created_at' => '2026-07-10T00:00:01+00:00',
            'table_count' => 3,
            'rows_exported' => 42,
            'row_export_mode' => 'complete',
            'warning_count' => 0,
        ]) . "\n");

        $metadata = (new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage))->restorePackageMetadata($backupId, false);

        self::assertIsArray($metadata);
        self::assertSame($backupPath, $metadata['backup_path']);
        self::assertSame('complete', $metadata['row_export_mode']);
        self::assertSame(3, $metadata['table_count']);
        self::assertSame(42, $metadata['rows_exported']);
        self::assertSame(hash_file('sha256', $backupPath), $metadata['backup_sha256']);
    }

    public function testRestorePackageMetadataAcceptsLegacyCompleteRestoreSidecarOnlyWhenExplicitlyAllowed(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-legacy-restore-package-metadata');
        $storage->ensure();
        $directory = $storage->baseDir() . '/db-backups';
        if (!is_dir($directory)) {
            mkdir($directory, 0755, true);
        }

        $backupId = 'db-20260710-000001-dddddddddddddddddddddddddddddddd';
        $backupPath = $directory . '/' . $backupId . '.zip';
        file_put_contents($backupPath, 'legacy-complete-restore-archive');
        file_put_contents($directory . '/' . $backupId . '.meta.json', json_encode([
            'backup_id' => $backupId,
            'created_at' => '2026-07-10T00:00:01+00:00',
            'table_count' => 3,
            'rows_exported' => 42,
            'warning_count' => 0,
        ]) . "\n");

        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);

        self::assertNull($manager->restorePackageMetadata($backupId, false));
        self::assertIsArray($manager->restorePackageMetadata($backupId, false, true));
    }

    public function testDatabaseBackupCleanupDeletesOnlyBackupsBeforeSelectedDate(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-cleanup');
        $storage->ensure();
        $directory = $storage->baseDir() . '/db-backups';
        if (!is_dir($directory)) {
            mkdir($directory, 0755, true);
        }

        $oldId = 'db-20260709-235959-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $cutoffId = 'db-20260710-000000-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $newId = 'db-20260711-120000-cccccccccccccccccccccccccccccccc';
        $oldPath = $directory . '/' . $oldId . '.zip';
        $oldMetaPath = $directory . '/' . $oldId . '.meta.json';
        $cutoffPath = $directory . '/' . $cutoffId . '.zip';
        $newPath = $directory . '/' . $newId . '.zip';
        $invalidPath = $directory . '/db-20260701-000000-not-valid.json';

        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $this->writeSignedDatabaseFixture($manager, $oldPath, $oldId);
        file_put_contents($oldMetaPath, '{"backup_id":"' . $oldId . '","table_count":1,"rows_exported":2}');
        file_put_contents($cutoffPath, '{"backup_id":"' . $cutoffId . '"}');
        file_put_contents($newPath, '{"backup_id":"' . $newId . '"}');
        file_put_contents($invalidPath, '{"backup_id":"invalid"}');

        $result = $manager->deleteBeforeDate('2026-07-10');

        self::assertTrue($result['ok']);
        self::assertSame(1, $result['deleted_backups']);
        self::assertSame(2, $result['deleted_files']);
        self::assertGreaterThan(0, $result['deleted_bytes']);
        self::assertSame(0, $result['failed_files']);
        self::assertFileDoesNotExist($oldPath);
        self::assertFileDoesNotExist($oldMetaPath);
        self::assertFileExists($cutoffPath);
        self::assertFileExists($newPath);
        self::assertFileExists($invalidPath);
    }

    public function testDatabaseBackupCleanupPreservesUnverifiedArchivesAndTheirSidecars(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-cleanup-unverified');
        $storage->ensure();
        $directory = $storage->baseDir() . '/db-backups';
        $timestamp = time() - (2 * 86400);
        $invalidId = 'db-' . gmdate('Ymd-His', $timestamp) . '-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $missingId = 'db-' . gmdate('Ymd-His', $timestamp - 1) . '-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $invalidPath = $directory . '/' . $invalidId . '.zip';
        $missingPath = $directory . '/' . $missingId . '.zip';
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $this->writeSignedDatabaseFixture($manager, $invalidPath, $invalidId);
        $payload = $this->readDatabaseBackupPayload($invalidPath);
        $payload['signature']['value'] = str_repeat('0', 64);
        $this->writeDatabaseBackupPayload($invalidPath, $payload);
        file_put_contents($directory . '/' . $invalidId . '.meta.json', json_encode(['backup_id' => $invalidId, 'setup_restore_id' => '']));
        file_put_contents($missingPath, 'corrupt ZIP with no sidecar');

        $result = $manager->deleteBeforeDate(gmdate('Y-m-d', time()));

        self::assertTrue($result['ok']);
        self::assertSame(0, $result['deleted_backups']);
        self::assertFileExists($invalidPath);
        self::assertFileExists($directory . '/' . $invalidId . '.meta.json');
        self::assertFileExists($missingPath);
    }

    public function testDatabaseBackupCleanupDoesNotOpenArchivesNewerThanCutoff(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-cleanup-new-backup');
        $storage->ensure();
        $id = 'db-' . gmdate('Ymd-His') . '-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $path = $storage->baseDir() . '/db-backups/' . $id . '.zip';
        $meta = $storage->baseDir() . '/db-backups/' . $id . '.meta.json';
        file_put_contents($path, 'not-a-zip');
        file_put_contents($meta, json_encode(['backup_id' => $id]));
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $previousFilesystem = $GLOBALS['wp_filesystem'] ?? null;
        $GLOBALS['wp_filesystem'] = null;
        try {
            $result = $manager->deleteBeforeDate(gmdate('Y-m-d'));
            self::assertTrue($result['ok']);
            self::assertSame(0, $result['deleted_backups']);
            self::assertNull($GLOBALS['wp_filesystem']);
            self::assertFileExists($path);
            self::assertFileExists($meta);
        } finally {
            $GLOBALS['wp_filesystem'] = $previousFilesystem;
        }
    }

    public function testDatabaseBackupCleanupRejectsInvalidBeforeDate(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-cleanup-invalid');
        $storage->ensure();

        $result = (new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage))->deleteBeforeDate('2026-02-31');

        self::assertFalse($result['ok']);
        self::assertSame('Choose a valid before date.', $result['message']);
    }

    public function testDatabaseBackupCleanupRejectsFutureDatesWithoutDeletingFiles(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-cleanup-future');
        $storage->ensure();
        $directory = $storage->baseDir() . '/db-backups';
        if (!is_dir($directory)) {
            mkdir($directory, 0755, true);
        }

        $oldId = 'db-' . gmdate('Ymd-His', time() - (2 * 86400)) . '-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $oldPath = $directory . '/' . $oldId . '.zip';
        file_put_contents($oldPath, '{"backup_id":"' . $oldId . '"}');

        $result = (new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage))->deleteBeforeDate(gmdate('Y-m-d', time() + 86400));

        self::assertFalse($result['ok']);
        self::assertSame('Choose a valid before date.', $result['message']);
        self::assertSame(0, $result['deleted_backups']);
        self::assertSame(0, $result['deleted_files']);
        self::assertFileExists($oldPath);
    }

    public function testDatabaseBackupCleanupRejectsUnrepresentableFutureDate(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-cleanup-unrepresentable-date');
        $storage->ensure();

        $result = (new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage))->deleteBeforeDate('9999-01-01');

        self::assertFalse($result['ok']);
        self::assertSame('Choose a valid before date.', $result['message']);
    }

    public function testDatabaseBackupCleanupKeepsExcludedSafetyBackup(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-cleanup-safety-backup');
        $storage->ensure();
        $directory = $storage->baseDir() . '/db-backups';
        if (!is_dir($directory)) {
            mkdir($directory, 0755, true);
        }

        $timestamp = time() - (2 * 86400);
        $safetyBackupId = 'db-' . gmdate('Ymd-His', $timestamp) . '-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $oldBackupId = 'db-' . gmdate('Ymd-His', $timestamp - 1) . '-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $safetyPath = $directory . '/' . $safetyBackupId . '.zip';
        $oldPath = $directory . '/' . $oldBackupId . '.zip';
        file_put_contents($safetyPath, '{"backup_id":"' . $safetyBackupId . '"}');
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $this->writeSignedDatabaseFixture($manager, $oldPath, $oldBackupId);

        $result = $manager->deleteBeforeDate(
            gmdate('Y-m-d', time()),
            $safetyBackupId
        );

        self::assertTrue($result['ok']);
        self::assertSame(1, $result['deleted_backups']);
        self::assertFileExists($safetyPath);
        self::assertFileDoesNotExist($oldPath);
    }

    public function testDriveRetirementRespectsAnotherRestorePointReference(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage');
        $storage->ensure();
        $database = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $archive = $database->create([], 0, false);
        self::assertTrue($archive['ok']);
        $points = new RestorePointManager($storage, $database);
        $id = 'restore-20261216-120000-' . str_repeat('b', 32);
        $write = new ReflectionMethod($points, 'writeManifest');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
        }
        self::assertTrue($write->invoke($points, $id, [
            'restore_id' => $id, 'include_database' => true,
            'database_backup' => ['ok' => true, 'backup_id' => $archive['backup_id']],
        ]));
        $digest = hash_file('sha256', $archive['path']);
        self::assertFalse($database->retireUploadedArchive($archive['path'], $digest));
        self::assertFileExists($archive['path']);
        self::assertTrue($points->deleteById($id)['ok']);
        // The archive pin registry requires a durable directory sync before deletion.
        self::assertSame(\ShieldX\Maintenance\BackupSync::available(), $database->retireUploadedArchive($archive['path'], $digest));
        if (!\ShieldX\Maintenance\BackupSync::available()) {
            self::assertFileExists($archive['path']);
        }
    }

    public function testDatabaseCleanupDefersWhenRestoreReferenceIsHidden(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage');
        $storage->ensure();
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $id = 'db-' . gmdate('Ymd-His', time() - 172800) . '-' . str_repeat('a', 32);
        $path = $manager->backupDirectory() . '/' . $id . '.zip';
        $this->writeSignedDatabaseFixture($manager, $path, $id);
        self::assertTrue($manager->create([], 0, false)['ok']);
        $points = new RestorePointManager($storage, $manager);
        $point = 'restore-20261216-120000-' . str_repeat('b', 32);
        $write = new ReflectionMethod($points, 'writeManifest');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
        }
        self::assertTrue($write->invoke($points, $point, [
            'restore_id' => $point, 'include_database' => true, 'database_backup' => ['ok' => true, 'backup_id' => $id],
        ]));
        $directory = $points->restoreDirectory() . '/' . $point;
        $today = gmdate('Y-m-d');
        if (!\ShieldX\Maintenance\BackupSync::available()) {
            self::assertFalse($manager->deleteConfirmedBackupsBefore($today)['ok']);
            self::assertFileExists($path);
            return;
        }
        self::assertSame(0, $manager->deleteConfirmedBackupsBefore($today)['deleted_backups']);
        try {
            chmod($directory, 0000);
            clearstatcache();
            if (DIRECTORY_SEPARATOR !== '/' || is_readable($directory)) {
                self::markTestSkipped('Requires POSIX directory permissions.');
            }
            self::assertFalse($manager->deleteConfirmedBackupsBefore($today)['ok']);
            self::assertFileExists($path);
        } finally {
            chmod($directory, 0700);
        }
        self::assertTrue($points->deleteById($point)['ok']);
        self::assertSame(1, $manager->deleteConfirmedBackupsBefore($today)['deleted_backups']);
    }

    public function testConfirmedDatabaseBackupCleanupKeepsExistingCompleteBackup(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-confirmed-cleanup');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $manager = new DatabaseBackupManager($wpdb, $storage);
        $directory = $manager->backupDirectory();
        $timestamp = time() - 172800;
        $oldId = 'db-' . gmdate('Ymd-His', $timestamp) . '-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $oldPath = $directory . '/' . $oldId . '.zip';
        $this->writeSignedDatabaseFixture($manager, $oldPath, $oldId);
        $beforeDate = gmdate('Y-m-d');

        $noSurvivor = $manager->deleteConfirmedBackupsBefore($beforeDate);
        self::assertFalse($noSurvivor['ok']);
        self::assertFileExists($oldPath);

        $survivor = $manager->create([], 0, false);
        self::assertTrue($survivor['ok']);
        $result = $manager->deleteConfirmedBackupsBefore($beforeDate);
        if (!\ShieldX\Maintenance\BackupSync::available()) {
            self::assertFalse($result['ok']);
            self::assertFileExists($oldPath);
            return;
        }

        self::assertTrue($result['ok'], (string) ($result['message'] ?? ''));
        self::assertSame(1, $result['deleted_backups']);
        self::assertFileDoesNotExist($oldPath);
        self::assertSame([$survivor['path']], glob($directory . '/db-*.zip'));

        $pinnedId = 'db-' . gmdate('Ymd-His', $timestamp) . '-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $pinnedPath = $directory . '/' . $pinnedId . '.zip';
        $this->writeSignedDatabaseFixture($manager, $pinnedPath, $pinnedId);
        $pins = new \ShieldX\Maintenance\ArchivePinRegistry($storage, wp_salt('auth'));
        $pins->withExclusiveLock(static function ($registry) use ($pinnedId): void {
            $registry->pin($pinnedId, str_repeat('a', 32), 'restore');
        });

        self::assertSame(0, $manager->deleteConfirmedBackupsBefore($beforeDate)['deleted_backups']);
        self::assertFileExists($pinnedPath);

        $lock = fopen($directory . '/.cleanup.lock', 'rb');
        self::assertIsResource($lock);
        try {
            self::assertTrue(flock($lock, LOCK_SH | LOCK_NB));
            self::assertFalse($manager->deleteConfirmedBackupsBefore($beforeDate)['ok']);
        } finally {
            fclose($lock);
        }
    }

    public function testDatabaseBackupCleanupRemovesOrphanedMetadata(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-cleanup-orphan-metadata');
        $storage->ensure();
        $directory = $storage->baseDir() . '/db-backups';
        if (!is_dir($directory)) {
            mkdir($directory, 0755, true);
        }

        $newId = 'db-' . gmdate('Ymd-His', time() + 86400) . '-cccccccccccccccccccccccccccccccc';
        $newMetadataPath = $directory . '/' . $newId . '.meta.json';
        file_put_contents($newMetadataPath, '{"backup_id":"' . $newId . '"}');
        $orphanId = 'db-' . gmdate('Ymd-His', time() - 86400) . '-cccccccccccccccccccccccccccccccc';
        $orphanMetadataPath = $directory . '/' . $orphanId . '.meta.json';
        file_put_contents($orphanMetadataPath, '{"backup_id":"' . $orphanId . '"}');

        $result = (new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage))->deleteBeforeDate(gmdate('Y-m-d', time()));

        self::assertTrue($result['ok']);
        self::assertSame(0, $result['deleted_backups']);
        self::assertSame(1, $result['deleted_files']);
        self::assertFileDoesNotExist($orphanMetadataPath);
        self::assertFileExists($newMetadataPath);
    }

    public function testDatabaseBackupCreateTimesOutAndRemovesPartialFile(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-backup-timeout');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->backupRowsDelayMicroseconds = 2100000;

        $result = (new DatabaseBackupManager($wpdb, $storage))->create(['wp_options'], 10, false, 2);

        self::assertFalse($result['ok']);
        self::assertSame('Database backup timed out before it could be completed.', $result['message']);
        self::assertSame([], glob($storage->baseDir() . '/db-backups/db-*.json'));
        self::assertSame([], glob($storage->baseDir() . '/db-backups/db-*.zip'));
        self::assertSame([], glob($storage->baseDir() . '/db-backups/shieldx-db-*'));
        self::assertSame([], glob($storage->baseDir() . '/db-backups/.pack-db-*'));
    }

    public function testRestorePointCleanupDeletesOnlyLocalRestorePointsBeforeSelectedDate(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-cleanup');
        $storage->ensure();
        $directory = $storage->baseDir() . '/restore-points';
        if (!is_dir($directory)) {
            mkdir($directory, 0755, true);
        }

        $oldId = 'restore-20260709-235959-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $cutoffId = 'restore-20260710-000000-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $newId = 'restore-20260711-120000-cccccccccccccccccccccccccccccccc';
        $invalidId = 'restore-20260701-000000-not-valid';
        $oldPath = $directory . '/' . $oldId;
        $cutoffPath = $directory . '/' . $cutoffId;
        $newPath = $directory . '/' . $newId;
        $invalidPath = $directory . '/' . $invalidId;

        mkdir($oldPath . '/files/wp-content/plugins/demo', 0755, true);
        mkdir($cutoffPath, 0755, true);
        mkdir($newPath, 0755, true);
        mkdir($invalidPath, 0755, true);
        $this->writeCleanupManifest($storage, $oldId);
        file_put_contents($oldPath . '/files/wp-content/plugins/demo/demo.php.shieldx-snapshot', 'snapshot');
        $this->writeCleanupManifest($storage, $cutoffId);
        $this->writeCleanupManifest($storage, $newId);
        file_put_contents($invalidPath . '/manifest.json', '{"restore_id":"invalid"}');

        $manager = new RestorePointManager(
            $storage,
            new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage),
            '',
            new RestorePointSettings(['retention_count' => 1])
        );
        $result = $manager->deleteBeforeDate('2026-07-10');

        self::assertTrue($result['ok']);
        self::assertSame(1, $result['deleted_restore_points']);
        self::assertSame(2, $result['deleted_files']);
        self::assertGreaterThan(0, $result['deleted_bytes']);
        self::assertSame(0, $result['failed_files']);
        self::assertDirectoryDoesNotExist($oldPath);
        self::assertDirectoryExists($cutoffPath);
        self::assertDirectoryExists($newPath);
        self::assertDirectoryExists($invalidPath);
    }

    public function testRestorePointCleanupRejectsFutureBeforeDateWithoutDeletingRestorePoints(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-cleanup-future');
        $storage->ensure();
        $directory = $storage->baseDir() . '/restore-points';
        $restoreId = 'restore-20260701-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $restorePath = $directory . '/' . $restoreId;

        mkdir($restorePath, 0755, true);
        file_put_contents($restorePath . '/manifest.json', '{"restore_id":"' . $restoreId . '"}');

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage));
        $result = $manager->deleteBeforeDate('9999-01-01');

        self::assertFalse($result['ok']);
        self::assertSame('Choose a valid before date.', $result['message']);
        self::assertDirectoryExists($restorePath);
    }

    public function testRestorePointCleanupHonorsManualCutoffInsteadOfConfiguredRetentionFloor(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-cleanup-retention');
        $storage->ensure();
        $directory = $storage->baseDir() . '/restore-points';
        $now = time();
        $oldestId = 'restore-' . gmdate('Ymd', $now - 3 * 86400) . '-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $middleId = 'restore-' . gmdate('Ymd', $now - 2 * 86400) . '-000000-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $newestId = 'restore-' . gmdate('Ymd', $now - 86400) . '-000000-cccccccccccccccccccccccccccccccc';

        foreach ([$oldestId, $middleId, $newestId] as $restoreId) {
            $restorePath = $directory . '/' . $restoreId;
            mkdir($restorePath . '/files', 0755, true);
            $this->writeCleanupManifest($storage, $restoreId);
            file_put_contents($restorePath . '/files/snapshot', 'snapshot');
        }

        $manager = new RestorePointManager(
            $storage,
            new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage),
            '',
            new RestorePointSettings(['retention_count' => 2])
        );
        $result = $manager->deleteBeforeDate(gmdate('Y-m-d', $now));

        self::assertTrue($result['ok']);
        self::assertSame(3, $result['deleted_restore_points']);
        self::assertSame(0, $result['skipped_restore_points']);
        self::assertDirectoryDoesNotExist($directory . '/' . $oldestId);
        self::assertDirectoryDoesNotExist($directory . '/' . $middleId);
        self::assertDirectoryDoesNotExist($directory . '/' . $newestId);
    }

    public function testRestorePointCleanupKeepsOlderBaseRequiredByNewerIncremental(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-cleanup-required-base');
        $storage->ensure();
        $directory = $storage->baseDir() . '/restore-points';
        $now = time();
        $baseId = 'restore-' . gmdate('Ymd', $now - 2 * 86400) . '-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $oldUnrelatedId = 'restore-' . gmdate('Ymd', $now - 86400) . '-000000-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $incrementalId = 'restore-' . gmdate('Ymd', $now) . '-000000-cccccccccccccccccccccccccccccccc';

        foreach ([$baseId, $oldUnrelatedId, $incrementalId] as $restoreId) {
            mkdir($directory . '/' . $restoreId . '/files', 0755, true);
        }
        $this->writeCleanupManifest($storage, $baseId);
        $this->writeCleanupManifest($storage, $oldUnrelatedId);
        $this->writeCleanupManifest($storage, $incrementalId, $baseId);

        $manager = new RestorePointManager(
            $storage,
            new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage),
            '',
            new RestorePointSettings(['retention_count' => 1])
        );
        $result = $manager->deleteBeforeDate(gmdate('Y-m-d', $now));

        self::assertTrue($result['ok']);
        self::assertSame(1, $result['deleted_restore_points']);
        self::assertSame(1, $result['skipped_restore_points']);
        self::assertSame(0, $result['skipped_active_restore_points']);
        self::assertSame(1, $result['skipped_required_restore_points']);
        self::assertDirectoryExists($directory . '/' . $baseId);
        self::assertDirectoryDoesNotExist($directory . '/' . $oldUnrelatedId);
        self::assertDirectoryExists($directory . '/' . $incrementalId);
    }

    public function testRestorePointCleanupSkipsRunningProgressiveRestorePointJobs(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-cleanup-running-job');
        $storage->ensure();
        $directory = $storage->baseDir() . '/restore-points';
        $now = time();
        $runningId = 'restore-' . gmdate('Ymd', $now - 3 * 86400) . '-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $deletableId = 'restore-' . gmdate('Ymd', $now - 2 * 86400) . '-000000-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $newestId = 'restore-' . gmdate('Ymd', $now - 86400) . '-000000-cccccccccccccccccccccccccccccccc';

        foreach ([$runningId, $deletableId, $newestId] as $restoreId) {
            $restorePath = $directory . '/' . $restoreId;
            mkdir($restorePath, 0755, true);
            $this->writeCleanupManifest($storage, $restoreId);
        }
        file_put_contents($directory . '/' . $runningId . '/job.json', '{"restore_id":"' . $runningId . '","status":"running"}');

        $manager = new RestorePointManager(
            $storage,
            new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage),
            '',
            new RestorePointSettings(['retention_count' => 1])
        );
        $result = $manager->deleteBeforeDate(gmdate('Y-m-d', $now));

        self::assertTrue($result['ok']);
        self::assertSame(2, $result['deleted_restore_points']);
        self::assertSame(1, $result['skipped_restore_points']);
        self::assertSame(1, $result['skipped_active_restore_points']);
        self::assertSame(0, $result['skipped_required_restore_points']);
        self::assertDirectoryExists($directory . '/' . $runningId);
        self::assertDirectoryDoesNotExist($directory . '/' . $deletableId);
        self::assertDirectoryDoesNotExist($directory . '/' . $newestId);
    }

    public function testMissingParentPayloadInvalidatesCompletedChild(): void
    {
        [$manager, $target] = $this->restorePlanFixture(3);
        file_put_contents($target . '/one.php', 'original');
        $base = $manager->create('manual', [], 7, true);
        $manifest = $manager->completedLocalManifest($base['restore_id'], true);
        file_put_contents($target . '/two.php', 'new file');
        $id = $manager->create('manual', [], 7, true)['restore_id'];
        self::assertSame($base['restore_id'], $manager->completedLocalManifest($id, true)['base_restore_id']);
        self::assertTrue($manager->localRestorePointResult($id)['ok']);
        self::assertTrue($manager->recoverCompletedProgressiveCreate($id, true)['ok']);
        unlink($base['path'] . '/files/' . $manifest['files'][0]['backup_path']);
        self::assertFalse($manager->localRestorePointResult($id)['ok']);
        self::assertFalse($manager->recoverCompletedProgressiveCreate($id, true)['ok']);
    }

    public function testInterruptedCleanupCannotReportCompletedCapture(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        file_put_contents($target . '/one.php', 'original');
        $point = $manager->create('manual', [], 7, true, true);
        $id = $point['restore_id'];
        $manifest = $manager->completedLocalManifest($id);
        self::assertSame('completed', $manager->recoverCompletedProgressiveCreate($id, true)['status']);
        unlink($point['path'] . '/files/' . $manifest['files'][0]['backup_path']);
        self::assertSame('failed', $manager->recoverCompletedProgressiveCreate($id, true)['status']);
        self::assertSame('failed', $manager->localRestorePointResult($id)['status']);
        self::assertTrue($manager->deleteById($id)['ok']);
    }

    /** @runInSeparateProcess @preserveGlobalState disabled */
    public function testLateFileDuringFinalRemovalLeavesRetryableInventory(): void
    {
        require __DIR__ . '/support/LateRestoreFile.php';
        $storage = new FileStorage($this->baseDir . '/storage');
        $storage->ensure();
        $points = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage));
        $id = 'restore-20261216-120000-' . str_repeat('a', 32);
        $other = 'restore-20261216-120001-' . str_repeat('b', 32);
        $this->writeCleanupManifest($storage, $id);
        $this->writeCleanupManifest($storage, $other);
        $manifest = $storage->restoreManifest($points->restoreDirectory() . '/' . $id);
        $GLOBALS['late_restore_manifest'] = $manifest;
        self::assertFalse($points->deleteById($id)['ok']);
        self::assertFileExists($manifest);
        self::assertTrue($points->deleteById($other)['ok']);
        self::assertTrue($points->deleteById($id)['ok']);
    }

    public static function restrictedCleanupDirectories(): array
    {
        return ['unreadable' => [0000], 'read only' => [0555]];
    }

    /** @dataProvider restrictedCleanupDirectories */
    public function testRestrictedCleanupPreservesManifestAndCanRetry(int $mode): void
    {
        $storage = new FileStorage($this->baseDir . '/storage');
        $storage->ensure();
        $points = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage));
        $id = 'restore-20261216-120000-' . str_repeat('a', 32);
        $other = 'restore-20261216-120001-' . str_repeat('b', 32);
        $this->writeCleanupManifest($storage, $id);
        $this->writeCleanupManifest($storage, $other);
        $dir = $points->restoreDirectory() . '/' . $id;
        $manifest = $storage->restoreManifest($dir);
        mkdir($dir . '/private');
        file_put_contents($dir . '/private/part', 'preserve');
        file_put_contents($dir . '/sibling', 'preserve');
        try {
            chmod($dir . '/private', $mode);
            clearstatcache();
            if (DIRECTORY_SEPARATOR !== '/' || is_writable($dir . '/private')) {
                self::markTestSkipped('Requires POSIX directory permissions.');
            }
            $result = $points->deleteById($id);
            self::assertFalse($result['ok']);
            self::assertGreaterThan(0, $result['failed_files']);
            self::assertFileExists($manifest);
            self::assertFileExists($dir . '/sibling');
        } finally {
            chmod($dir . '/private', 0700);
            clearstatcache();
        }
        self::assertTrue($points->deleteById($other)['ok']);
        self::assertTrue($points->deleteById($id)['ok']);
    }

    public function testRestorePointDeleteByIdDeletesOnlyTheSelectedLocalRestorePoint(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-delete-one');
        $storage->ensure();
        $directory = $storage->baseDir() . '/restore-points';
        $targetId = 'restore-20260710-010101-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $retainedId = 'restore-20260711-010101-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $targetPath = $directory . '/' . $targetId;
        $retainedPath = $directory . '/' . $retainedId;

        foreach ([$targetId => $targetPath, $retainedId => $retainedPath] as $restoreId => $restorePath) {
            mkdir($restorePath . '/files', 0755, true);
            file_put_contents($restorePath . '/files/snapshot', $restoreId);
            $this->writeCleanupManifest($storage, $restoreId);
        }

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage));
        $result = $manager->deleteById($targetId);

        self::assertTrue($result['ok']);
        self::assertSame($targetId, $result['restore_id']);
        self::assertSame(1, $result['deleted_restore_points']);
        self::assertSame(2, $result['deleted_files']);
        self::assertSame(0, $result['failed_files']);
        self::assertDirectoryDoesNotExist($targetPath);
        self::assertDirectoryExists($retainedPath);
    }

    public function testRestorePointDeleteByIdKeepsBaseRequiredByIncremental(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-delete-required-base');
        $storage->ensure();
        $directory = $storage->baseDir() . '/restore-points';
        $baseId = 'restore-20260710-010101-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        $incrementalId = 'restore-20260711-010101-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $basePath = $directory . '/' . $baseId;
        $incrementalPath = $directory . '/' . $incrementalId;

        mkdir($basePath . '/files', 0755, true);
        mkdir($incrementalPath . '/files', 0755, true);
        $this->writeCleanupManifest($storage, $baseId);
        $this->writeCleanupManifest($storage, $incrementalId, $baseId);

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage));
        $result = $manager->deleteById($baseId);

        self::assertFalse($result['ok']);
        self::assertSame(
            'This restore point is required by a newer incremental restore point and cannot be deleted.',
            $result['message']
        );
        self::assertDirectoryExists($basePath);
        self::assertDirectoryExists($incrementalPath);
    }

    public static function cleanupOperations(): array
    {
        return [['by_id'], ['before_date'], ['count'], ['days']];
    }

    /**
     * @runInSeparateProcess
     * @dataProvider cleanupOperations
     */
    public function testCleanupDefersDeletionUntilTheDependencyInventoryCanBeAuthenticated(string $operation): void
    {
        require dirname(__DIR__) . '/fixtures/catalog-publication-io.php';
        $storage = new FileStorage($this->baseDir . '/shield-x-retention');
        $storage->ensure();
        $log = $this->baseDir . '/retention.log';
        ini_set('error_log', $log);
        $directory = $storage->baseDir() . '/restore-points';
        $base = 'restore-' . gmdate('Ymd', time() - 10 * 86400) . '-000000-' . str_repeat('a', 32);
        $unrelated = 'restore-' . gmdate('Ymd', time() - 9 * 86400) . '-000000-' . str_repeat('b', 32);
        $child = 'restore-' . gmdate('Ymd', time() - 86400) . '-000000-' . str_repeat('c', 32);
        $this->writeCleanupManifest($storage, $base);
        $this->writeCleanupManifest($storage, $child, $base);
        $this->writeCleanupManifest($storage, $unrelated);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage), '', new RestorePointSettings([
            'retention_mode' => $operation === 'days' ? 'days' : 'count', 'retention_count' => 1, 'retention_days' => 3,
        ]));
        $run = static function () use ($manager, $operation, $base): string {
            if ($operation === 'by_id') {
                $result = $manager->deleteById($base);
                self::assertFalse($result['ok']);
                return $result['message'];
            } elseif ($operation === 'before_date') {
                return $manager->deleteBeforeDate(gmdate('Y-m-d', time() - 3 * 86400))['message'];
            } else {
                $retention = new ReflectionMethod($manager, 'enforceRetention');
                if (PHP_VERSION_ID < 80100) {
                    $retention->setAccessible(true);
                }
                $retention->invoke($manager);
                return RestorePointManager::cleanupBlockerMessage();
            }
        };
        $assertBlocked = static function (string $reason) use ($run, $operation, $child, $log): void {
            $message = $run();
            self::assertStringContainsString($child, $message);
            self::assertStringContainsString($reason, $message);
            self::assertSame($message, RestorePointManager::cleanupBlockerMessage());
            if (in_array($operation, ['count', 'days'], true)) {
                self::assertStringContainsString($message, file_get_contents($log));
            }
        };
        $path = $storage->restoreManifest($directory . '/' . $child);
        $signed = file_get_contents($path);
        $GLOBALS['shieldx_test_unavailable_manifest'] = $path;
        $assertBlocked('manifest could not be read');
        unset($GLOBALS['shieldx_test_unavailable_manifest']);
        self::assertDirectoryExists($directory . '/' . $base);
        self::assertDirectoryExists($directory . '/' . $unrelated);
        rename($path, $path . '.offline');
        $assertBlocked('manifest is missing');
        self::assertDirectoryExists($directory . '/' . $base);
        self::assertDirectoryExists($directory . '/' . $unrelated);
        rename($path . '.offline', $path);
        file_put_contents($path, '{');
        $assertBlocked('manifest contains invalid data');
        $tampered = json_decode($signed, true);
        $tampered['snapshot_mode'] = 'full';
        $tampered['base_restore_id'] = '';
        file_put_contents($path, wp_json_encode($tampered));
        $assertBlocked('signature could not be verified');
        $tampered['manifest_hmac'] = [];
        file_put_contents($path, wp_json_encode($tampered));
        $assertBlocked('signature could not be verified');
        self::assertDirectoryExists($directory . '/' . $base);
        self::assertDirectoryExists($directory . '/' . $unrelated);
        file_put_contents($path, $signed);
        $run();
        self::assertSame('', RestorePointManager::cleanupBlockerMessage());
        self::assertDirectoryExists($directory . '/' . $base);
        self::assertDirectoryExists($directory . '/' . $child);
        if ($operation === 'by_id') {
            self::assertTrue($manager->deleteById($unrelated)['ok']);
        } elseif ($operation !== 'before_date') {
            self::assertStringContainsString('retention was deferred', file_get_contents($log));
        }
        self::assertDirectoryDoesNotExist($directory . '/' . $unrelated);
    }

    /** @runInSeparateProcess */
    public function testCleanupReportsOnlyValidatedIdsForBrokenOrCircularDependencies(): void
    {
        $storage = new FileStorage($this->baseDir . '/shield-x-dependency-diagnostics');
        $storage->ensure();
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage));
        $base = 'restore-20240101-000000-' . str_repeat('a', 32);
        $child = 'restore-20240102-000000-' . str_repeat('b', 32);
        $this->writeCleanupManifest($storage, $child, $base);

        $result = $manager->deleteById($child);
        self::assertFalse($result['ok']);
        self::assertStringContainsString($child, $result['message']);
        self::assertStringContainsString('baseline ' . $base . ' is missing', $result['message']);

        $this->writeCleanupManifest($storage, $base, $child);
        $result = $manager->deleteBeforeDate('2024-02-01');
        self::assertFalse($result['ok']);
        self::assertStringContainsString($base, $result['message']);
        self::assertStringContainsString('contains a cycle', $result['message']);
        self::assertDirectoryExists($manager->restoreDirectory() . '/' . $child);

        $this->writeCleanupManifest($storage, $child, '/private/archive/' . $base);
        $result = $manager->deleteById($base);
        self::assertFalse($result['ok']);
        self::assertStringContainsString($child, $result['message']);
        self::assertStringContainsString('unexpected ID, format, or dependency', $result['message']);
        self::assertStringNotContainsString('/private/', $result['message']);
        self::assertSame($result['message'], RestorePointManager::cleanupBlockerMessage());
        update_option(RestorePointManager::CLEANUP_ISSUE_OPTION, ['reason' => 'signature', 'restore_id' => $base . "\n"]);
        self::assertSame('', RestorePointManager::cleanupBlockerMessage());
    }

    public function testCleanupAndNewBaselineSelectionRespectAnActiveInventoryLock(): void
    {
        $storage = new FileStorage($this->baseDir . '/shield-x-inventory-lock');
        $storage->ensure();
        $id = 'restore-' . gmdate('Ymd', time() - 2 * 86400) . '-000000-' . str_repeat('d', 32);
        $this->writeCleanupManifest($storage, $id);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage));
        $lock = fopen($manager->restoreDirectory() . '/.dependencies.lock', 'c+b');
        self::assertTrue(flock($lock, LOCK_EX));
        try {
            self::assertFalse($manager->deleteById($id)['ok']);
            self::assertFalse($manager->deleteBeforeDate(gmdate('Y-m-d'))['ok']);
            self::assertFalse($manager->startProgressiveCreate('scheduled', [], 0, false)['ok']);
            self::assertDirectoryExists($manager->restoreDirectory() . '/' . $id);
        } finally {
            fclose($lock);
        }
        self::assertTrue($manager->deleteById($id)['ok']);
    }

    /** @runInSeparateProcess */
    public function testFailedInitialPublicationLeavesPruningAndSubsequentCapturesAvailable(): void
    {
        require dirname(__DIR__) . '/fixtures/catalog-publication-io.php';
        $root = $this->baseDir . '/wordpress';
        $storage = new FileStorage($this->baseDir . '/shield-x-publication');
        $storage->ensure();
        mkdir($root);
        file_put_contents($root . '/index.php', 'test');
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage), $root, new RestorePointSettings([
            'include_database' => false, 'default_paths' => [$root], 'allow_full_site_snapshots' => true,
        ]));
        $base = $manager->create('baseline', [], 7, false);
        self::assertTrue($base['ok']);
        $visible = glob($manager->restoreDirectory() . '/restore-*');
        foreach (['checkpoint', 'directory'] as $step) {
            $GLOBALS['shieldx_test_failed_capture_step'] = $step;
            self::assertFalse($manager->startProgressiveCreate('scheduled', [], 7, false)['ok']);
            unset($GLOBALS['shieldx_test_failed_capture_step']);
            self::assertSame($visible, glob($manager->restoreDirectory() . '/restore-*'));
            self::assertSame([], glob($manager->restoreDirectory() . '/.starting-*'));
        }
        $pending = $manager->startProgressiveCreate('scheduled', [], 7, false);
        self::assertTrue($pending['ok']);
        self::assertFalse($manager->deleteById($base['restore_id'])['ok']);
        $unrelated = 'restore-20261101-120000-' . str_repeat('e', 32);
        $this->writeCleanupManifest($storage, $unrelated);
        self::assertTrue($manager->deleteById($unrelated)['ok']);
        $completed = $manager->runProgressiveCreateBatch($pending['restore_id'], 10, 2);
        self::assertSame('completed', $completed['status']);
        self::assertFalse($manager->deleteById($base['restore_id'])['ok']);
    }

    private function writeCleanupManifest(FileStorage $storage, string $id, string $parent = ''): void
    {
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage));
        $write = new ReflectionMethod($manager, 'writeManifest');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
        }
        self::assertTrue($write->invoke($manager, $id, [
            'restore_id' => $id, 'snapshot_mode' => $parent === '' ? 'full' : 'incremental', 'base_restore_id' => $parent,
        ]));
    }

    public function testDatabaseBackupRestoreRejectsTamperedJson(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-tamper');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $manager = new DatabaseBackupManager($wpdb, $storage);

        $created = $manager->create(['wp_options'], 10);
        self::assertTrue($created['ok']);

        $path = (string) $created['path'];
        $payload = $this->readDatabaseBackupPayload($path);
        $payload['tables'][0]['rows'][0]['option_value'] = 'tampered';
        $this->writeDatabaseBackupPayload($path, $payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

        $restored = $manager->restore((string) $created['backup_id']);

        self::assertFalse($restored['ok']);
        self::assertSame([], $wpdb->queries);
        self::assertSame([], $wpdb->inserted);
    }

    public function testExplicitBackupRejectsIncompleteTableSet(): void
    {
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), new FileStorage($this->baseDir));
        $mixed = ['wp_options', 'wp_stale'];
        self::assertFalse($manager->create($mixed, 0, false)['ok']);
        self::assertFalse($manager->startProgressiveBackup($mixed, 0, false)['ok']);
        $valid = $manager->create(['wp_options', 'wp_options'], 0, false);
        self::assertTrue($valid['ok']);
        self::assertSame(1, $valid['tables']);
    }

    public function testExplicitRestoreRejectsIncompleteTableSetBeforeWriting(): void
    {
        $wpdb = new MaintenanceFakeWpdb();
        $manager = new DatabaseBackupManager($wpdb, new FileStorage($this->baseDir));
        $point = $manager->create(['wp_options'], 0, false);
        foreach ([['wp_options', 'wp_stale'], ['wp_options', ''], []] as $selection) {
            $wpdb->queries = [];
            self::assertFalse($manager->restore($point['backup_id'], $selection)['ok']);
            self::assertNotContains('START TRANSACTION', $wpdb->queries);
        }
        self::assertTrue($manager->restore($point['backup_id'], ['wp_options', 'wp_options'])['ok']);
    }

    public function testDatabaseBackupRestoreUsesPreparedIdentifierForTableClear(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-prepared');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $manager = new DatabaseBackupManager($wpdb, $storage);

        $created = $manager->create(['wp_options'], 10);
        self::assertTrue($created['ok']);

        $restored = $manager->restore((string) $created['backup_id']);

        self::assertTrue($restored['ok']);
        self::assertNotFalse(array_search('DELETE FROM %i /*ARGS:["wp_options"]*/', $wpdb->queries, true));
        self::assertCount(1, $wpdb->inserted);
    }

    public function testOrdinaryRestoreReportsUnconfirmedCommit(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-commit-result');
        $wpdb = new MaintenanceFakeWpdb();
        $manager = new DatabaseBackupManager($wpdb, $storage);
        $created = $manager->create(['wp_options'], 0, false);
        self::assertTrue($created['ok']);
        self::assertSame('shieldx-db-json-v1', $this->readDatabaseBackupPayload($created['path'])['format']);
        $wpdb->failCommit = true;
        $result = $manager->restore($created['backup_id']);
        self::assertFalse($result['ok']);
        self::assertTrue($result['commit_uncertain']);
        self::assertStringContainsString('before retrying', $result['message']);
        self::assertContains('COMMIT', $wpdb->queries);
        self::assertContains('ROLLBACK', $wpdb->queries);
    }

    public function testRestoreRejectsCommitAcknowledgedOnAnotherSession(): void
    {
        $wpdb = new MaintenanceFakeWpdb();
        $manager = new DatabaseBackupManager($wpdb, new FileStorage($this->baseDir));
        $commit = new ReflectionMethod($manager, 'commitTransaction');
        if (PHP_VERSION_ID < 80100) {
            $commit->setAccessible(true);
        }
        $wpdb->connectionId = '481';
        $commit->invoke($manager, '481');
        self::assertContains('COMMIT', $wpdb->queries);
        $wpdb->connectionId = '482';
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('could not be confirmed');
        $commit->invoke($manager, '481');
    }

    public function testDatabaseBackupRestorePreparesSchemaBeforeTransaction(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-ddl-before-transaction');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $manager = new DatabaseBackupManager($wpdb, $storage);

        $created = $manager->create(['wp_options'], 10);
        self::assertTrue($created['ok']);

        $restored = $manager->restore((string) $created['backup_id']);
        self::assertTrue($restored['ok']);

        $createIndex = $this->firstQueryIndex($wpdb->queries, 'CREATE TABLE IF NOT EXISTS `wp_options`');
        $transactionIndex = $this->firstQueryIndex($wpdb->queries, 'START TRANSACTION');
        $deleteIndex = $this->firstQueryIndex($wpdb->queries, 'DELETE FROM');

        self::assertGreaterThanOrEqual(0, $createIndex);
        self::assertGreaterThanOrEqual(0, $transactionIndex);
        self::assertGreaterThanOrEqual(0, $deleteIndex);
        self::assertLessThan($transactionIndex, $createIndex);
        self::assertLessThan($deleteIndex, $transactionIndex);
        self::assertContains('SET FOREIGN_KEY_CHECKS=0', $wpdb->queries);
        self::assertContains('SET FOREIGN_KEY_CHECKS=1', $wpdb->queries);
    }

    public function testDatabaseBackupRestorePreservesControlCharactersFromSignedPayload(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-control-chars');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $manager = new DatabaseBackupManager($wpdb, $storage);

        $created = $manager->create(['wp_options'], 10);
        self::assertTrue($created['ok']);

        $path = (string) $created['path'];
        $payload = $this->readDatabaseBackupPayload($path);
        $payload['tables'][0]['rows'][0]['option_value'] = "before\x1Bafter\x7F";
        $this->resignDatabaseBackupPayload($manager, $payload);
        $this->writeDatabaseBackupPayload($path, $payload, JSON_UNESCAPED_SLASHES);

        $restored = $manager->restore((string) $created['backup_id']);
        $insertQueries = array_values(array_filter($wpdb->queries, static function (string $query): bool {
            return stripos($query, 'INSERT INTO `wp_options`') !== false;
        }));

        self::assertTrue($restored['ok']);
        self::assertNotEmpty($insertQueries);
        self::assertStringContainsString('\\u001b', strtolower($insertQueries[0]));
        self::assertStringContainsString("after\x7F", $insertQueries[0]);
    }

    public function testInvisibleValuesAreExportedAndRequiredEvenWhenNullable(): void
    {
        $db = new MaintenanceFakeWpdb();
        $db->supportsIdentifierPlaceholders = false;
        $db->fullColumnRows = [['Field' => 'id', 'Extra' => ''], ['Field' => 'cost', 'Extra' => 'INVISIBLE']];
        $manager = new DatabaseBackupManager($db, new FileStorage($this->baseDir . '/invisible'));
        foreach (['prepareTableRowsQuery' => [10, 0], 'prepareTableRowsKeysetQuery' => ['id', '10', 20]] as $name => $args) {
            $method = new ReflectionMethod($manager, $name);
            $method->setAccessible(true);
            self::assertStringStartsWith('SELECT `id`, `cost` FROM `wp_options`', $method->invoke($manager, 'wp_options', ...$args));
        }
        $check = new ReflectionMethod($manager, 'archiveRowsValid');
        $check->setAccessible(true);
        $table = ['create_sql' => "CREATE TABLE `wp_options` (\n `id` int,\n `cost` int /*!80023 INVISIBLE */\n)",
            'rows' => [['id' => '1']], 'rows_exported' => 1];
        self::assertFalse($check->invoke($manager, [], [$table], null));
        $table['rows'][0]['cost'] = null;
        self::assertTrue($check->invoke($manager, [], [$table], null));
    }

    public function testDirectRestoreStopsBeforeMutationForTriggersAndOutsideReferences(): void
    {
        $db = new MaintenanceFakeWpdb();
        $manager = new DatabaseBackupManager($db, new FileStorage($this->baseDir . '/dependency-checks'));
        $method = new ReflectionMethod($manager, 'restoreValidatedBackup');
        $method->setAccessible(true);
        $db->restoreTriggers = [['trigger_table' => 'wp_options']];
        $tables = [['name' => 'wp_options', 'rows' => [], 'rows_exported' => 0]];
        $result = $method->invoke($manager, [], 'fixture', $tables, false);
        self::assertFalse($result['ok']);
        self::assertStringContainsString('triggers', $result['message']);
        $db->restoreTriggers = [];
        foreach ([['ledger', 'wp_options'], ['wp_options', 'ledger']] as [$child, $parent]) {
            $db->restoreKeys = [['child_name' => $child, 'parent_name' => $parent, 'child_local' => 1, 'parent_local' => 1]];
            $result = $method->invoke($manager, [], 'fixture', $tables, false);
            self::assertFalse($result['ok']);
            self::assertStringContainsString('foreign key', $result['message']);
        }
        self::assertSame([], $db->queries);
    }

    public function testDatabaseBackupPagesRowsWithPreparedLimitBounds(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-prepared-page');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->supportsIdentifierPlaceholders = false;
        $manager = new DatabaseBackupManager($wpdb, $storage);
        $method = new ReflectionMethod(DatabaseBackupManager::class, 'tableRowsPage');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $queryMethod = new ReflectionMethod(DatabaseBackupManager::class, 'prepareTableRowsQuery');
        if (PHP_VERSION_ID < 80100) {
            $queryMethod->setAccessible(true);
        }

        self::assertSame('SELECT * FROM `wp_options` LIMIT %d, %d /*ARGS:[7,25]*/', $queryMethod->invoke($manager, 'wp_options', 25, 7));
    }

    public function testDatabaseBackupPagesRowsWithPrimaryKeyOrdering(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-prepared-page-pk');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->supportsIdentifierPlaceholders = false;
        $wpdb->primaryKeyRows = [
            ['Column_name' => 'site_id', 'Seq_in_index' => 2],
            ['Column_name' => 'option_id', 'Seq_in_index' => 1],
        ];
        $manager = new DatabaseBackupManager($wpdb, $storage);
        $queryMethod = new ReflectionMethod(DatabaseBackupManager::class, 'prepareTableRowsQuery');
        if (PHP_VERSION_ID < 80100) {
            $queryMethod->setAccessible(true);
        }

        self::assertSame('SELECT * FROM `wp_options` ORDER BY `option_id`, `site_id` LIMIT %d, %d /*ARGS:[7,25]*/', $queryMethod->invoke($manager, 'wp_options', 25, 7));
    }

    public function testDatabaseBackupDiscoveryFiltersViews(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-discover-base-tables');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->fullTablesRows = [
            ['Tables_in_wordpress' => 'wp_options', 'Table_type' => 'BASE TABLE'],
            ['Tables_in_wordpress' => 'wp_report_view', 'Table_type' => 'VIEW'],
            ['Tables_in_wordpress' => 'wp_posts_sxrs_a123456789', 'Table_type' => 'BASE TABLE'],
            ['Tables_in_wordpress' => 'wp_posts_sxro_123456abcd', 'Table_type' => 'BASE TABLE'],
            ['Tables_in_wordpress' => 'wp_posts_sxrp_1234567890', 'Table_type' => 'BASE TABLE'],
            ['Tables_in_wordpress' => 'wp_posts_sxrf_abcdefabcd', 'Table_type' => 'BASE TABLE'],
        ];
        $manager = new DatabaseBackupManager($wpdb, $storage);
        $method = new ReflectionMethod(DatabaseBackupManager::class, 'discoverTables');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertSame(['wp_options'], $method->invoke($manager));
    }

    public function testRestoreOmitsComputedColumnsButKeepsGeneratedDefaults(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-generated');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->fullColumnRows = [
            ['Field' => 'price', 'Extra' => 'DEFAULT_GENERATED'],
            ['Field' => 'total', 'Extra' => 'STORED GENERATED'],
            ['Field' => 'discount', 'Extra' => 'VIRTUAL GENERATED'],
        ];
        $manager = new DatabaseBackupManager($wpdb, $storage);
        $method = new ReflectionMethod($manager, 'restoreRows');
        $method->setAccessible(true);
        self::assertSame(1, $method->invoke($manager, 'wp_posts', [['price' => 25, 'total' => 50, 'discount' => 5]]));
        $sql = implode(' ', $wpdb->queries);
        self::assertStringContainsString('`price`', $sql);
        self::assertStringNotContainsString('`total`', $sql);
        self::assertStringNotContainsString('`discount`', $sql);
    }

    /** The archive must keep an ID of 0 and the number in a BIT column, whichever form the driver returned. */
    public function testRestoreKeepsZeroIdsAndBitValuesAndPutsTheSqlModeBack(): void
    {
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->fullColumnRows = [
            ['Field' => 'id', 'Type' => 'bigint unsigned', 'Extra' => 'auto_increment'],
            ['Field' => 'active', 'Type' => 'bit(1)', 'Extra' => ''],
            ['Field' => 'label', 'Type' => 'varchar(20)', 'Extra' => ''],
        ];
        $manager = new DatabaseBackupManager($wpdb, new FileStorage($this->baseDir . '/storage-restore-bit'));
        $rows = new ReflectionMethod($manager, 'restoreRows');
        $select = new ReflectionMethod($manager, 'exportSelect');
        if (PHP_VERSION_ID < 80100) {
            $rows->setAccessible(true);
            $select->setAccessible(true);
        }

        self::assertSame(3, $rows->invoke($manager, 'wp_flags', [
            ['id' => '0', 'active' => '1', 'label' => '1'],
            ['id' => '1', 'active' => 0, 'label' => '0'],
            ['id' => '2', 'active' => "\x01", 'label' => 'raw'],
        ]));
        $insert = (string) end($wpdb->queries);
        self::assertStringContainsString("VALUES (%s,1,%s),(%s,0,%s),(%s,UNHEX(%s),%s)", $insert);
        self::assertStringContainsString('["0","1","1","0","2","01","raw"]', $insert, 'Ordinary text keeps its own value.');
        self::assertStringContainsString('CAST(`active` AS UNSIGNED) AS `active`', $select->invoke($manager, 'wp_flags'));

        foreach ([false, true] as $failCommit) {
            $wpdb = new MaintenanceFakeWpdb();
            $manager = new DatabaseBackupManager($wpdb, new FileStorage($this->baseDir . '/storage-restore-mode-' . (int) $failCommit));
            $created = $manager->create(['wp_options'], 0, false);
            $wpdb->queries = [];
            $wpdb->failCommit = $failCommit;
            self::assertSame(!$failCommit, $manager->restore($created['backup_id'])['ok']);
            $set = array_keys(preg_grep('/NO_AUTO_VALUE_ON_ZERO/', $wpdb->queries));
            $write = array_keys(preg_grep('/^INSERT INTO `wp_options`/', $wpdb->queries));
            $reset = array_keys(preg_grep('/^SET SESSION sql_mode = COALESCE/', $wpdb->queries));
            self::assertCount(1, $set);
            self::assertCount(1, $reset);
            self::assertLessThan($write[0], $set[0]);
            self::assertGreaterThan($write[0], $reset[0]);
        }
        self::assertStringContainsString('SELECT *', $select->invoke($manager, 'wp_options'), 'Tables without BIT columns keep the plain read.');
    }

    /** @runInSeparateProcess */
    public function testDatabaseRestoreClearsTheObjectCacheWithoutDependingOnIt(): void
    {
        ini_set('error_log', $this->baseDir . '/php-errors.log');
        eval('function wp_cache_flush() { $GLOBALS["shieldx_test_flushes"][] = count($GLOBALS["shieldx_test_flush_db"]->queries); if ($GLOBALS["shieldx_test_flush_fails"]) { throw new \RuntimeException("cache down"); } return true; }');
        foreach ([[false, false], [false, true], [true, false]] as $case => [$failCommit, $failFlush]) {
            $wpdb = new MaintenanceFakeWpdb();
            $GLOBALS['shieldx_test_flush_db'] = $wpdb;
            $GLOBALS['shieldx_test_flush_fails'] = $failFlush;
            $manager = new DatabaseBackupManager($wpdb, new FileStorage($this->baseDir . '/storage-flush-' . $case));
            $created = $manager->create(['wp_options'], 0, false);
            $GLOBALS['shieldx_test_flushes'] = [];
            $wpdb->failCommit = $failCommit;
            $result = $manager->restore($created['backup_id']);
            self::assertSame(!$failCommit, $result['ok']);
            self::assertCount(1, $GLOBALS['shieldx_test_flushes']);
            self::assertGreaterThan(array_search('COMMIT', $wpdb->queries, true), $GLOBALS['shieldx_test_flushes'][0]);

            $GLOBALS['shieldx_test_flushes'] = [];
            self::assertFalse($manager->restore($created['backup_id'], ['wp_missing'])['ok']);
            self::assertSame([], $GLOBALS['shieldx_test_flushes'], 'A refused restore leaves the cache alone.');
        }
    }

    /** Rows that appear or disappear behind the cursor must not shift the next page. */
    public function testCompositeKeyBackupContinuesAfterTheCompleteKey(): void
    {
        $wpdb = new MaintenanceKeyTableWpdb();
        $wpdb->beforePage[2] = static function (MaintenanceKeyTableWpdb $db): void {
            unset($db->rows['b|00003']);
            $db->rows['a|00001'] = ['slug' => 'a', 'term' => '1'];
        };
        $manager = new DatabaseBackupManager($wpdb, new FileStorage($this->baseDir . '/storage-composite'));
        $created = $manager->create(['wp_options'], 0, false);
        self::assertSame('completed', $created['status']);
        $rows = $this->readDatabaseBackupPayload($created['path'])['tables'][0]['rows'];
        $keys = array_map(static function (array $row): string { return $row['slug'] . '|' . $row['term']; }, $rows);
        self::assertCount(700, $keys);
        self::assertSame($keys, array_values(array_unique($keys)));
        self::assertSame([], preg_grep('/LIMIT %d, %d .*ARGS:\[[1-9]/', $wpdb->resultQueries), 'Pages are not addressed by position.');
        self::assertNotEmpty(preg_grep("/WHERE \\(`slug` > _utf8mb4 X'62'\\) OR \\(`slug` = _utf8mb4 X'62' AND `term` > [0-9]+\\)/", $wpdb->resultQueries));
    }

    public function testTableWithoutAKeyIsCopiedFromOneSnapshotOrRefused(): void
    {
        // InnoDB: one consistent snapshot, closed again afterwards.
        $wpdb = new MaintenanceKeyTableWpdb();
        $wpdb->primaryKeyRows = [];
        $created = (new DatabaseBackupManager($wpdb, new FileStorage($this->baseDir . '/storage-keyless')))->create(['wp_options'], 0, false);
        self::assertSame('completed', $created['status']);
        self::assertSame(700, $created['rows_exported']);
        self::assertContains('START TRANSACTION WITH CONSISTENT SNAPSHOT', $wpdb->queries);
        self::assertSame('COMMIT', end($wpdb->queries));

        // Other engines: unchanged tables pass, tables that never settle are refused by name.
        foreach (['completed' => false, 'failed' => true] as $status => $changing) {
            $wpdb = new MaintenanceKeyTableWpdb();
            $wpdb->primaryKeyRows = [];
            $wpdb->restoreEngine = 'MyISAM';
            $wpdb->changing = $changing;
            $created = (new DatabaseBackupManager($wpdb, new FileStorage($this->baseDir . '/storage-keyless-' . $status)))->create(['wp_options'], 0, false);
            self::assertSame($status, $created['status']);
            self::assertNotContains('START TRANSACTION WITH CONSISTENT SNAPSHOT', $wpdb->queries);
            if ($changing) {
                self::assertStringContainsString('wp_options kept changing', $created['message']);
            } else {
                self::assertSame(700, $created['rows_exported']);
            }
        }
    }

    public function testCopiedPagesWithTheSameUniqueValueAreDetected(): void
    {
        $wpdb = new MaintenanceKeyTableWpdb();
        $wpdb->uniqueRows = [['Key_name' => 'name', 'Seq_in_index' => 1, 'Column_name' => 'slug', 'Sub_part' => null]];
        $manager = new DatabaseBackupManager($wpdb, new FileStorage($this->baseDir . '/storage-unique'));
        $write = new ReflectionMethod($manager, 'writeProgressiveBackupPage');
        $check = new ReflectionMethod($manager, 'pagesRepeatUniqueKey');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
            $check->setAccessible(true);
        }
        foreach ([['a', 'b', 'c', false], ['a', 'b', 'A', true], ['a', null, null, false], ["\xc3\xa9", 'e', 'x', false]] as $index => [$one, $two, $three, $expected]) {
            $id = 'db-20261201-010203-' . str_repeat((string) $index, 32);
            self::assertTrue($write->invoke($manager, $id, 0, 0, [['slug' => $one, 'term' => 1], ['slug' => $two, 'term' => 2]], false));
            self::assertTrue($write->invoke($manager, $id, 0, 2, [['slug' => $three, 'term' => 3]], false));
            self::assertSame($expected, $check->invoke($manager, $id, 0, 'wp_options', false));
        }
    }

    /** Large tables need several requests for the key check, so every step continues from saved state. */
    public function testUniqueKeyCheckContinuesOverSeveralRequestsAndFindsEveryRepeat(): void
    {
        $wpdb = new MaintenanceKeyTableWpdb();
        $wpdb->uniqueRows = [
            ['Key_name' => 'name', 'Seq_in_index' => 1, 'Column_name' => 'slug', 'Sub_part' => null],
            ['Key_name' => 'number', 'Seq_in_index' => 1, 'Column_name' => 'term', 'Sub_part' => null],
        ];
        $storage = new FileStorage($this->baseDir . '/storage-unique-steps');
        $write = new ReflectionMethod(DatabaseBackupManager::class, 'writeProgressiveBackupPage');
        $check = new ReflectionMethod(DatabaseBackupManager::class, 'pagesRepeatUniqueKey');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
            $check->setAccessible(true);
        }
        $run = static function (string $id, ?callable $between = null) use ($check, $wpdb, $storage): array {
            $state = [];
            for ($requests = 1; $requests < 20; $requests++) {
                // Every request starts with a new object and only the saved state.
                $result = $check->invokeArgs(new DatabaseBackupManager($wpdb, $storage), [$id, 0, 'wp_options', false, &$state, 0.0]);
                $state = json_decode((string) json_encode($state), true);
                if ($result !== null) {
                    return [$result, $requests];
                }
                if ($between !== null) {
                    $between($requests);
                }
            }
            return [null, $requests];
        };
        $data = '';
        foreach ([
            'no repeat' => [[], false],
            'first index, far pages' => [[44 => ['slug' => 'S0', 'term' => 9999]], true],
            'second index, far pages' => [[44 => ['slug' => 'other', 'term' => 1]], true],
            'same value in different indexes' => [[44 => ['slug' => '1', 'term' => 9999]], false],
            'NULL values' => [[3 => ['slug' => null, 'term' => null], 44 => ['slug' => null, 'term' => null]], false],
        ] as $case => [$changed, $expected]) {
            $id = 'db-20261201-010204-' . md5($case);
            for ($page = 0; $page < 45; $page++) {
                self::assertTrue($write->invoke(new DatabaseBackupManager($wpdb, $storage), $id, 0, $page, [$changed[$page] ?? ['slug' => 's' . $page, 'term' => $page]], false));
            }
            [$result, $requests] = $run($id);
            self::assertSame($expected, $result, $case);
            self::assertGreaterThanOrEqual(3, $requests, $case);
        }

        // A changed definition means the copy is not proven, and a damaged step file is never accepted.
        $id = 'db-20261201-010204-' . md5('no repeat');
        $indexes = $wpdb->uniqueRows;
        self::assertSame([true, 2], $run($id, static function () use ($wpdb): void {
            $wpdb->uniqueRows = [];
        }));
        $wpdb->uniqueRows = $indexes;
        $this->expectExceptionMessage('unique keys of a database backup could not be verified');
        $run($id, function (int $request): void {
            if ($request === 2) {
                $files = $this->findPrivateFiles($this->baseDir . '/storage-unique-steps', '/-keys-000000\.bin$/');
                file_put_contents($files[0], substr((string) file_get_contents($files[0]), 0, -16));
            }
        });
    }

    public function testBackupSavesTheCopyBeforeTheKeyCheckAndNeverCompletesWithoutIt(): void
    {
        $wpdb = new MaintenanceKeyTableWpdb();
        $wpdb->restoreEngine = 'MyISAM';
        $wpdb->uniqueRows = [['Key_name' => 'number', 'Seq_in_index' => 1, 'Column_name' => 'term', 'Sub_part' => null]];
        $storage = new FileStorage($this->baseDir . '/storage-unique-job');
        $manager = new DatabaseBackupManager($wpdb, $storage);
        $directory = new ReflectionMethod($manager, 'progressiveBackupDataDirectory');
        if (PHP_VERSION_ID < 80100) {
            $directory->setAccessible(true);
        }
        $id = $manager->startProgressiveBackup(['wp_options'], 0, false, true)['backup_id'];
        // The key check cannot store its first step, so the job has to wait with its complete copy.
        $blocked = $directory->invoke($manager, $id) . '/table-000000-keys-000000.bin';
        mkdir($blocked, 0777, true);
        $advance = static function () use ($wpdb, $storage, $id): array {
            for ($i = 0; $i < 20; $i++) {
                $state = (new DatabaseBackupManager($wpdb, $storage))->runProgressiveBackupBatch($id, 500, 8);
                if (($state['status'] ?? '') !== 'running') {
                    break;
                }
            }
            return $state;
        };
        $state = $advance();
        self::assertSame(['paused', 700], [$state['status'], $state['rows_exported']]);
        rmdir($blocked);
        self::assertTrue($manager->resumeProgressiveBackup($id)['ok']);
        $reads = count(preg_grep('/^SELECT \* FROM/', $wpdb->resultQueries));
        $state = $advance();
        self::assertSame(['completed', 700], [$state['status'], $state['rows_exported']]);
        self::assertCount($reads, preg_grep('/^SELECT \* FROM/', $wpdb->resultQueries), 'The saved copy is not read again.');

        // A row that moves behind the cursor is captured twice. The check finds it and the table is copied again.
        $wpdb = new MaintenanceKeyTableWpdb();
        $wpdb->restoreEngine = 'MyISAM';
        $wpdb->uniqueRows = [['Key_name' => 'number', 'Seq_in_index' => 1, 'Column_name' => 'term', 'Sub_part' => null]];
        $moved = false;
        for ($page = 2; $page < 12; $page++) {
            $wpdb->beforePage[$page] = static function (MaintenanceKeyTableWpdb $db) use (&$moved): void {
                if (!$moved && preg_match('/`term` > /', (string) end($db->resultQueries)) === 1) {
                    unset($db->rows['b|00010']);
                    $db->rows['c|00010'] = ['slug' => 'c', 'term' => '10'];
                    $moved = true;
                }
            };
        }
        $created = (new DatabaseBackupManager($wpdb, new FileStorage($this->baseDir . '/storage-unique-moved')))->create(['wp_options'], 0, false);
        self::assertTrue($moved);
        self::assertSame('completed', $created['status']);
        $terms = array_column($this->readDatabaseBackupPayload($created['path'])['tables'][0]['rows'], 'term');
        self::assertCount(700, $terms);
        self::assertCount(700, array_unique($terms));

        $wpdb->last_error = 'The key list is unavailable';
        $failed = (new DatabaseBackupManager($wpdb, new FileStorage($this->baseDir . '/storage-unique-unknown')))->create(['wp_options'], 0, false);
        self::assertNotSame('completed', $failed['status'] ?? '');
    }

    /** @return list<string> */
    private function findPrivateFiles(string $directory, string $pattern): array
    {
        $files = [];
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($directory, \FilesystemIterator::SKIP_DOTS)) as $file) {
            if (preg_match($pattern, $file->getPathname()) === 1) {
                $files[] = $file->getPathname();
            }
        }
        sort($files);

        return $files;
    }

    public function testDatabaseBackupRestoreCapsRowInsertsAtOneThousand(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-batch-insert');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $manager = new DatabaseBackupManager($wpdb, $storage);

        $created = $manager->create(['wp_options'], 10);
        self::assertTrue($created['ok']);

        $path = (string) $created['path'];
        $payload = $this->readDatabaseBackupPayload($path);
        $payload['tables'][0]['rows'] = [];
        for ($index = 1; $index <= 1001; $index++) {
            $payload['tables'][0]['rows'][] = [
                'option_id' => $index,
                'option_name' => 'shieldx_restore_' . $index,
                'option_value' => 'value-' . $index,
                'autoload' => 'no',
            ];
        }
        $payload['rows_exported'] = $payload['tables'][0]['rows_exported'] = 1001;
        $this->resignDatabaseBackupPayload($manager, $payload);
        $this->writeDatabaseBackupPayload($path, $payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

        $restored = $manager->restore((string) $created['backup_id']);
        $insertQueries = array_values(array_filter($wpdb->queries, static function (string $query): bool {
            return stripos($query, 'INSERT INTO `wp_options`') !== false;
        }));

        self::assertTrue($restored['ok']);
        self::assertSame(1001, $restored['rows_restored']);
        self::assertCount(2, $insertQueries);
        self::assertStringContainsString('shieldx_restore_1000', $insertQueries[0]);
        self::assertStringContainsString('shieldx_restore_1001', $insertQueries[1]);
    }

    public function testDatabaseBackupRestoreAcceptsSignedBackupLargerThanDefaultJsonCap(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-stream-signature');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $manager = new DatabaseBackupManager($wpdb, $storage);

        $created = $manager->create(['wp_options'], 10);
        self::assertTrue($created['ok']);

        $path = (string) $created['path'];
        $payload = $this->readDatabaseBackupPayload($path);
        self::assertSame('hmac-sha256-stream-v1', (string) ($payload['signature']['alg'] ?? ''));
        $payload['tables'][0]['rows'][0]['option_value'] = str_repeat('x', 1048576 + 1024);
        $this->resignDatabaseBackupPayload($manager, $payload);
        $this->writeDatabaseBackupPayload($path, $payload, JSON_UNESCAPED_SLASHES);
        self::assertGreaterThan(1048576, strlen((string) json_encode($payload, JSON_UNESCAPED_SLASHES)));

        $restored = $manager->restore((string) $created['backup_id']);

        self::assertTrue($restored['ok']);
        self::assertNotEmpty($wpdb->inserted);
    }

    public function testDatabaseBackupRestoreFallsBackForTableClearWithoutIdentifierPlaceholders(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-quoted');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->supportsIdentifierPlaceholders = false;
        $manager = new DatabaseBackupManager($wpdb, $storage);

        $created = $manager->create(['wp_options'], 10);
        self::assertTrue($created['ok']);

        $restored = $manager->restore((string) $created['backup_id']);

        self::assertTrue($restored['ok']);
        self::assertContains('DELETE FROM `wp_options`', $wpdb->queries);
        self::assertNotContains('DELETE FROM %i /*ARGS:["wp_options"]*/', $wpdb->queries);
        self::assertCount(1, $wpdb->inserted);
    }

    public function testDatabaseBackupRestoreRejectsMultiStatementCreateSql(): void
    {
        $storage = new FileStorage($this->baseDir . '/storage-restore-ddl');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $manager = new DatabaseBackupManager($wpdb, $storage);

        $created = $manager->create(['wp_options'], 10);
        self::assertTrue($created['ok']);

        $path = (string) $created['path'];
        $payload = $this->readDatabaseBackupPayload($path);
        $payload['tables'][0]['create_sql'] = 'CREATE TABLE `wp_options` (`option_id` bigint unsigned NOT NULL); DROP TABLE `wp_users`';
        $this->resignDatabaseBackupPayload($manager, $payload);
        $this->writeDatabaseBackupPayload($path, $payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

        $restored = $manager->restore((string) $created['backup_id']);

        self::assertFalse($restored['ok']);
        self::assertSame([], array_values(array_filter($wpdb->queries, static function (string $query): bool {
            return stripos($query, 'DROP TABLE') !== false || stripos($query, 'DELETE FROM') !== false;
        })));
        self::assertSame([], $wpdb->inserted);
    }

    public function testRestorePointSnapshotsFilesAndDatabaseBackup(): void
    {
        $root = $this->baseDir . '/wordpress';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        file_put_contents($root . '/wp-config.php', 'original config');
        file_put_contents($root . '/wp-content/plugins/demo/demo.php', 'original plugin');

        $wpdb = new MaintenanceFakeWpdb();
        $manager = new RestorePointManager($storage, new DatabaseBackupManager($wpdb, $storage), $root, new RestorePointSettings([
            'allow_full_site_snapshots' => true,
        ]));
        $created = $manager->create('unit-test', [
            $root . '/wp-config.php',
            $root . '/wp-content/plugins/demo/demo.php',
        ], 7, true);

        self::assertTrue($created['ok']);
        self::assertSame(2, $created['files']);
        self::assertNotSame('', $created['database_backup_id']);
        self::assertMatchesRegularExpression('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', (string) $created['restore_id']);
        self::assertMatchesRegularExpression('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', (string) $created['database_backup_id']);
        $manifest = $this->restoreManifest((string) $created['path']);
        $filesByPath = [];
        foreach ((array) ($manifest['files'] ?? []) as $file) {
            if (is_array($file)) {
                $filesByPath[(string) ($file['relative_path'] ?? '')] = $file;
            }
        }
        self::assertArrayHasKey('wp-content/plugins/demo/demo.php', $filesByPath);
        self::assertSame('wp-content/plugins/demo/demo.php.shieldx-snapshot', $filesByPath['wp-content/plugins/demo/demo.php']['backup_relative_path'] ?? '');
        self::assertStringEndsWith('.shieldx-snapshot', (string) ($filesByPath['wp-content/plugins/demo/demo.php']['backup_path'] ?? ''));
        self::assertFileExists((string) $created['path'] . '/files/wp-content/plugins/demo/demo.php.shieldx-snapshot');
        file_put_contents($root . '/wp-config.php', 'changed config');
        unlink($root . '/wp-content/plugins/demo/demo.php');

        $restored = $manager->restore((string) $created['restore_id'], 7);

        self::assertTrue($restored['ok']);
        self::assertSame('original config', file_get_contents($root . '/wp-config.php'));
        self::assertSame('original plugin', file_get_contents($root . '/wp-content/plugins/demo/demo.php'));
        self::assertNotEmpty($wpdb->queries);
        self::assertNotEmpty($wpdb->inserted);
    }

    public function testLocalRestorePointResultRejectsTamperedManifest(): void
    {
        $root = $this->baseDir . '/wordpress-local-result-hmac';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/themes/demo', 0777, true);
        file_put_contents($root . '/wp-content/themes/demo/functions.php', '<?php echo "original";');

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $created = $manager->create('unit-test', [$root . '/wp-content/themes/demo/functions.php'], 7, false);
        self::assertTrue($created['ok']);

        $manifestPath = (string) $created['path'] . '/manifest.json';
        $manifest = json_decode((string) file_get_contents($manifestPath), true);
        self::assertIsArray($manifest);
        $manifest['reason'] = 'tampered';
        file_put_contents($manifestPath, json_encode($manifest, JSON_UNESCAPED_SLASHES) . "\n");

        $result = $manager->localRestorePointResult((string) $created['restore_id']);

        self::assertFalse($result['ok']);
        self::assertSame('failed', $result['status']);
    }

    public function testDeletedCandidateDoesNotRecordLiveFileAsDeleted(): void
    {
        $root = $this->baseDir . '/wordpress-live-not-deleted';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/themes/demo', 0777, true);
        file_put_contents($root . '/wp-content/themes/demo/functions.php', '<?php echo "still here";');

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $manifest = [
            'file_index' => [],
            'files' => [],
            'truncated' => false,
        ];
        $method = new ReflectionMethod(RestorePointManager::class, 'captureDeletedFileCandidate');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $method->invokeArgs($manager, [
            'wp-content/themes/demo/functions.php',
            ['relative_path' => 'wp-content/themes/demo/functions.php', 'existed' => true],
            [$root],
            &$manifest,
        ]);

        self::assertSame([], $manifest['files']);
        self::assertSame([], $manifest['file_index']);
    }

    public function testRestorePointReplacesSymlinkTargetInsteadOfFollowingIt(): void
    {
        if (!function_exists('symlink')) {
            self::markTestSkipped('symlink() is not available.');
        }

        $root = $this->baseDir . '/wordpress-restore-symlink-target';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/themes/demo', 0777, true);
        $target = $root . '/wp-content/themes/demo/functions.php';
        $outside = $this->baseDir . '/outside-symlink-target.php';
        file_put_contents($target, '<?php echo "original";');
        file_put_contents($outside, 'outside');

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $created = $manager->create('unit-test', [$target], 7, false);
        self::assertTrue($created['ok']);

        unlink($target);
        if (!symlink($outside, $target)) {
            self::markTestSkipped('Could not create restore target symlink.');
        }

        $restored = $manager->restore((string) $created['restore_id'], 7, ['include_database' => false]);

        self::assertTrue($restored['ok']);
        self::assertFalse(is_link($target));
        self::assertSame('<?php echo "original";', file_get_contents($target));
        self::assertSame('outside', file_get_contents($outside));
    }

    public function testRestorePointSkipsSymlinkedSnapshotSources(): void
    {
        $root = $this->baseDir . '/wordpress-symlink-source';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        $outside = $this->baseDir . '/outside-secret.php';
        $link = $root . '/wp-content/plugins/demo/link.php';
        file_put_contents($outside, 'outside secret');

        if (!@symlink($outside, $link)) {
            self::markTestSkipped('File symlinks are not available in this environment.');
        }

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $created = $manager->create('symlink-source', [$link], 7, false);
        $manifest = $this->restoreManifest((string) $created['path']);

        self::assertTrue($created['ok']);
        self::assertSame(0, $created['files']);
        self::assertArrayNotHasKey('wp-content/plugins/demo/link.php', (array) $manifest['file_index']);
    }

    public function testRestorePointSkipsMediaByDefault(): void
    {
        $root = $this->baseDir . '/wordpress-file-types';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        mkdir($root . '/wp-content/uploads/2026/07', 0777, true);
        file_put_contents($root . '/wp-content/plugins/demo/demo.php', 'original plugin');
        file_put_contents($root . '/wp-content/uploads/2026/07/photo.jpg', 'image-bytes');
        file_put_contents($root . '/wp-content/uploads/2026/07/archive.zip', 'archive-bytes');

        $policy = new RestorePointSettings([
            'include_database' => false,
            'default_paths' => [$root . '/wp-content'],
        ]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $policy, new FileTypeSettings());
        $created = $manager->create('file-type-defaults', [], 7, false);
        $manifest = $this->restoreManifest((string) $created['path']);

        self::assertTrue($created['ok']);
        self::assertSame(1, $created['files']);
        self::assertArrayHasKey('wp-content/plugins/demo/demo.php', (array) $manifest['file_index']);
        self::assertArrayNotHasKey('wp-content/uploads/2026/07/photo.jpg', (array) $manifest['file_index']);
        self::assertArrayNotHasKey('wp-content/uploads/2026/07/archive.zip', (array) $manifest['file_index']);
    }

    public function testRestorePointDoesNotCaptureWpConfigWithoutFullSiteSnapshotOptIn(): void
    {
        $root = $this->baseDir . '/wordpress-config-policy';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        file_put_contents($root . '/wp-config.php', 'site secret');

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $created = $manager->create('config-policy', [$root . '/wp-config.php'], 7, false);
        $manifest = $this->restoreManifest((string) $created['path']);

        self::assertTrue($created['ok']);
        self::assertSame(0, $created['files']);
        self::assertArrayNotHasKey('wp-config.php', (array) $manifest['file_index']);
        self::assertNotContains($root . '/wp-config.php', $manager->defaultCriticalPaths());
    }

    public function testProgressiveFullBackupUsesCompleteRootWithBackupFileTypePolicy(): void
    {
        $root = $this->baseDir . '/wordpress-explicit-full';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        mkdir($root . '/wp-content/uploads/2026/07', 0777, true);
        file_put_contents($root . '/wp-config.php', 'site secret');
        file_put_contents($root . '/wp-content/plugins/demo/demo.php', 'original plugin');
        file_put_contents($root . '/wp-content/uploads/2026/07/photo.jpg', 'image-bytes');
        file_put_contents($root . '/wp-content/uploads/2026/07/archive.zip', 'archive-bytes');

        $manager = new RestorePointManager(
            $storage,
            new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage),
            $root,
            new RestorePointSettings(['include_database' => false]),
            new FileTypeSettings([
                FileTypeSettings::CONTEXT_BACKUP => array_merge(FileTypeSettings::defaultTypes(), ['jpg']),
            ])
        );
        $started = $manager->startProgressiveCreate('manual_full', [], 7, false, true);
        $completed = $started;
        for ($i = 0; $i < 10 && (string) ($completed['status'] ?? '') !== 'completed'; $i++) {
            $completed = $manager->runProgressiveCreateBatch((string) $started['restore_id'], 10, 2);
        }

        self::assertSame('completed', $completed['status']);
        self::assertSame(3, $completed['files']);
        self::assertSame('3 files captured', $completed['files_label']);
        self::assertStringContainsString('Full backup: captured 3 files', $completed['scope_label']);
        $manifest = $this->restoreManifest((string) $completed['path']);
        self::assertSame('full_root_policy', $manifest['file_export_mode']);
        self::assertSame('full_site', $manifest['snapshot_scope']);
        self::assertArrayHasKey('wp-config.php', (array) $manifest['file_index']);
        self::assertArrayHasKey('wp-content/plugins/demo/demo.php', (array) $manifest['file_index']);
        self::assertArrayHasKey('wp-content/uploads/2026/07/photo.jpg', (array) $manifest['file_index']);
        self::assertArrayNotHasKey('wp-content/uploads/2026/07/archive.zip', (array) $manifest['file_index']);
    }

    public function testProgressiveFullBackupUsesCompactPartBasedJobAndManifestState(): void
    {
        $root = $this->baseDir . '/wordpress-large-progressive';
        $pluginDirectory = $root . '/wp-content/plugins/demo';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($pluginDirectory, 0777, true);

        for ($index = 0; $index < 1200; $index++) {
            $fileName = sprintf('plugin-%04d-%s.php', $index, str_repeat('a', 96));
            file_put_contents($pluginDirectory . '/' . $fileName, '<?php return ' . $index . ';');
        }

        $manager = new RestorePointManager(
            $storage,
            new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage),
            $root,
            new RestorePointSettings(['include_database' => false])
        );
        $started = $manager->startProgressiveCreate('manual_full', [], 7, false, true);
        $restoreId = (string) $started['restore_id'];
        $firstBatch = $manager->runProgressiveCreateBatch($restoreId, 1000, 20);
        $jobPath = (string) $started['path'] . '/job.json';

        self::assertSame('running', $firstBatch['status']);
        self::assertFileExists($jobPath);
        self::assertLessThan(1048576, (int) filesize($jobPath));

        $completed = $firstBatch;
        for ($batch = 0; $batch < 5 && (string) ($completed['status'] ?? '') !== 'completed'; $batch++) {
            $completed = $manager->runProgressiveCreateBatch($restoreId, 1000, 20);
        }

        self::assertSame('completed', $completed['status']);
        self::assertSame(1200, $completed['files']);
        $manifestPath = (string) $completed['path'] . '/manifest.json';
        self::assertFileExists($manifestPath);
        self::assertLessThan(1048576, (int) filesize($manifestPath));
        $manifest = $this->restoreManifest((string) $completed['path']);
        self::assertSame('shieldx-restore-point-v2', $manifest['format']);
        self::assertNotEmpty($manifest['files_parts']);
        self::assertNotEmpty($manifest['file_index_parts']);
        self::assertDirectoryExists((string) $completed['path'] . '/parts');
        self::assertSame($restoreId, (string) ($manager->recent(1)[0]['restore_id'] ?? ''));
    }

    public function testProgressiveFullBackupProcessesDiskBackedTraversalQueue(): void
    {
        $root = $this->baseDir . '/wordpress-external-queue';
        $queueDirectory = $root . '/wp-content/plugins/queue-fixture';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($queueDirectory, 0777, true);

        for ($index = 0; $index < 10050; $index++) {
            file_put_contents($queueDirectory . '/queue-' . $index . '.php', '<?php return ' . $index . ';');
        }

        $manager = new RestorePointManager(
            $storage,
            new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage),
            $root,
            new RestorePointSettings(['include_database' => false])
        );
        $started = $manager->startProgressiveCreate('external-queue', [$queueDirectory], 7, false);
        $completed = $started;
        for ($batch = 0; $batch < 10 && (string) ($completed['status'] ?? '') === 'running'; $batch++) {
            $completed = $manager->runProgressiveCreateBatch((string) $started['restore_id'], 2500, 8);
        }

        self::assertSame('completed', $completed['status']);
        self::assertSame(10050, $completed['files']);
        self::assertSame(10050, $completed['files_processed']);
        self::assertSame(10050, $completed['files_total']);
    }

    public function testRestorePointIncludesMediaWhenBackupPolicyEnablesIt(): void
    {
        $root = $this->baseDir . '/wordpress-file-types-enabled';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        mkdir($root . '/wp-content/uploads/2026/07', 0777, true);
        file_put_contents($root . '/wp-content/plugins/demo/demo.php', 'original plugin');
        file_put_contents($root . '/wp-content/uploads/2026/07/photo.jpg', 'image-bytes');
        file_put_contents($root . '/wp-content/uploads/2026/07/archive.zip', 'archive-bytes');

        $policy = new RestorePointSettings([
            'include_database' => false,
            'default_paths' => [$root . '/wp-content'],
        ]);
        $fileTypes = new FileTypeSettings([
            FileTypeSettings::CONTEXT_BACKUP => array_merge(FileTypeSettings::defaultTypes(), ['jpg', 'zip']),
        ]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $policy, $fileTypes);
        $created = $manager->create('file-type-media-enabled', [], 7, false);
        $manifest = $this->restoreManifest((string) $created['path']);

        self::assertTrue($created['ok']);
        self::assertSame(3, $created['files']);
        self::assertArrayHasKey('wp-content/plugins/demo/demo.php', (array) $manifest['file_index']);
        self::assertArrayHasKey('wp-content/uploads/2026/07/photo.jpg', (array) $manifest['file_index']);
        self::assertArrayHasKey('wp-content/uploads/2026/07/archive.zip', (array) $manifest['file_index']);
    }

    /** @runInSeparateProcess @preserveGlobalState disabled */
    public function testOldRecoveryCannotStartANewIsolatedRestore(): void
    {
        define('SHIELDX_RECOVERY_VERSION', '2.0.105');
        $storage = new FileStorage($this->baseDir);
        $points = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage));
        $id = 'restore-20261217-120000-' . str_repeat('a', 32);
        $plan = $points->isolatedRestorePlan($id);
        self::assertFalse($plan['ok']);
        self::assertStringContainsString('2.0.106', $plan['message']);
        self::assertFalse($points->recoveryReady($id));
    }

    public function testIsolatedIncrementalRestorePlanUsesTargetSavedFileTypePolicy(): void
    {
        $root = $this->baseDir . '/wordpress-isolated-policy-chain';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        mkdir($root . '/wp-content/uploads/2026/07', 0777, true);
        file_put_contents($root . '/wp-content/plugins/demo/demo.php', '<?php return "base";');
        file_put_contents($root . '/wp-content/uploads/2026/07/photo.jpg', 'base-image');

        $settings = new RestorePointSettings([
            'default_paths' => [$root . '/wp-content'],
            'include_database' => true,
        ]);
        $withMedia = new RestorePointManager(
            $storage,
            new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage),
            $root,
            $settings,
            new FileTypeSettings([
                FileTypeSettings::CONTEXT_BACKUP => array_merge(FileTypeSettings::defaultTypes(FileTypeSettings::CONTEXT_BACKUP), ['jpg']),
            ])
        );
        $base = $withMedia->create('isolated-policy-base', [], 7, true);
        self::assertTrue($base['ok']);

        file_put_contents($root . '/wp-content/plugins/demo/demo.php', '<?php return "incremental";');
        $withoutMedia = new RestorePointManager(
            $storage,
            new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage),
            $root,
            $settings,
            new FileTypeSettings()
        );
        $incremental = $withoutMedia->create('isolated-policy-incremental', [], 7, true);
        self::assertTrue($incremental['ok']);

        $plan = $withoutMedia->isolatedRestorePlan((string) $incremental['restore_id']);
        $paths = array_map(static function (array $file): string {
            return (string) ($file['relative_path'] ?? '');
        }, (array) ($plan['files'] ?? []));

        self::assertTrue($plan['ok'], (string) ($plan['message'] ?? ''));
        self::assertTrue($plan['database']['included']);
        self::assertSame('complete', $plan['database']['row_export_mode']);
        self::assertGreaterThan(0, $plan['database']['table_count']);
        self::assertCount(2, $plan['manifest_chain']);
        self::assertContains('wp-content/plugins/demo/demo.php', $paths);
        self::assertNotContains('wp-content/uploads/2026/07/photo.jpg', $paths);
        self::assertNotContains('jpg', (array) ($plan['file_type_policy']['selected'] ?? []));
    }

    public static function restoreScopes(): array
    {
        return ['new capture' => [false], 'existing chain' => [true]];
    }

    private function restorePlanFixture(int $retention = 1, bool $wholeSite = false): array
    {
        $root = $this->baseDir . '/site';
        $target = $root . '/wp-content/plugins/demo';
        mkdir($target, 0777, true);
        $storage = new FileStorage($this->baseDir . '/backups');
        $storage->ensure();
        $wpdb = new MaintenanceFakeWpdb();
        $policy = new RestorePointSettings(['default_paths' => $wholeSite ? [] : [$target], 'retention_count' => $retention]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager($wpdb, $storage), $root, $policy);
        return [$manager, $target, $wpdb];
    }

    private function requirePermissionChecks(string $path): void
    {
        clearstatcache();
        if (is_readable($path)) {
            self::markTestSkipped('Requires file permissions to be enforced.');
        }
    }

    public function testUnreadableFileIsNamedAndTheSamePointCompletesAfterPermissionsAreFixed(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        file_put_contents($target . '/one.php', 'one');
        file_put_contents($target . '/storage-write.php', 'locked');
        chmod($target . '/storage-write.php', 0000);
        try {
            $this->requirePermissionChecks($target . '/storage-write.php');
            $job = $manager->create('manual', [], 7, true, true);
            self::assertSame('paused', $job['status']);
            foreach (['message', 'paused_reason'] as $field) {
                self::assertStringContainsString('cannot read wp-content/plugins/demo/storage-write.php', $job[$field]);
                self::assertStringContainsString('permissions', $job[$field]);
                self::assertStringNotContainsString('storage becomes available', $job[$field]);
            }
            self::assertSame([], $manager->completedLocalManifest($job['restore_id']));
        } finally {
            chmod($target . '/storage-write.php', 0600);
        }
        self::assertSame('running', $manager->resumeProgressiveCreate($job['restore_id'])['status']);
        $done = $manager->runProgressiveCreateBatch($job['restore_id']);
        self::assertSame('completed', $done['status']);
        self::assertSame(2, $done['files']);
        file_put_contents($target . '/storage-write.php', 'changed');
        self::assertTrue($manager->restore($job['restore_id'], 7, ['include_database' => false])['ok']);
        self::assertSame('locked', file_get_contents($target . '/storage-write.php'));
    }

    public function testStoppedBatchFromTheDiskQueueLosesNoFilesWhenItResumes(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        // The disk queue is read from the end of the listing. The PHP files are reached in the second batch.
        for ($i = 0; $i < 10010; ++$i) {
            touch($target . '/' . ($i < 2600 ? 'z' : 'a') . $i . '.jpg');
        }
        foreach (['x', 'y', 'yy'] as $name) {
            file_put_contents($target . '/' . $name . '.php', $name);
        }
        mkdir($target . '/yyy');
        file_put_contents($target . '/yyy/deep.php', 'deep');
        $previous = $GLOBALS['wp_filesystem'] ?? null;
        $GLOBALS['wp_filesystem'] = new class {
            public $full = true;
            public function copy($source, $destination, $overwrite, $mode): bool
            {
                if ($this->full && basename($source) === 'y.php') {
                    // What PHP reports for a full disk.
                    @trigger_error('copy(): write of 8192 bytes failed with errno=28 No space left on device');
                    return false;
                }
                return (new \ShieldX_Test_Filesystem())->copy($source, $destination, $overwrite, $mode);
            }
            public function put_contents($path, $contents, $mode = false): bool
            {
                return (new \ShieldX_Test_Filesystem())->put_contents($path, $contents, $mode);
            }
        };
        try {
            $job = $manager->startProgressiveCreate('manual', [], 7, false, true);
            while ($job['status'] === 'running') {
                $job = $manager->runProgressiveCreateBatch($job['restore_id'], 2500, 20);
            }
            self::assertSame('paused', $job['status'], $job['message']);
            $GLOBALS['wp_filesystem']->full = false;
            $job = $manager->resumeProgressiveCreate($job['restore_id']);
            while ($job['status'] === 'running') {
                $job = $manager->runProgressiveCreateBatch($job['restore_id'], 2500, 20);
            }
        } finally {
            $GLOBALS['wp_filesystem'] = $previous;
        }
        self::assertSame('completed', $job['status']);
        $files = array_column($manager->completedLocalManifest($job['restore_id'])['files'], 'relative_path');
        sort($files);
        self::assertSame([
            'wp-content/plugins/demo/x.php', 'wp-content/plugins/demo/y.php',
            'wp-content/plugins/demo/yy.php', 'wp-content/plugins/demo/yyy/deep.php',
        ], $files);
    }

    public function testDiskQueuePausedByAnEarlierVersionFailsInsteadOfLosingFiles(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        file_put_contents($target . '/one.php', 'one');
        $job = $manager->startProgressiveCreate('manual', [], 7, false, true);
        $id = $job['restore_id'];
        $read = new \ReflectionMethod($manager, 'readRestoreJob');
        $write = new \ReflectionMethod($manager, 'writeRestoreJob');
        if (PHP_VERSION_ID < 80100) {
            $read->setAccessible(true);
            $write->setAccessible(true);
        }
        // Version 2.7.13 saved the queue without its size.
        $state = ['status' => 'paused', 'phase' => 'files', 'pending_paths' => [], 'pending_paths_external' => true,
            'pending_queue_path' => $job['path'] . '/pending.paths.jsonl', 'pending_queue_entries' => 1] + $read->invoke($manager, $id);
        file_put_contents($state['pending_queue_path'], json_encode($target . '/one.php') . "\n");
        self::assertTrue($write->invoke($manager, $id, $state));

        $resumed = $manager->resumeProgressiveCreate($id);
        self::assertSame('failed', $resumed['status']);
        self::assertStringContainsString('Start a new restore point', $resumed['message']);
        self::assertSame('failed', $manager->runProgressiveCreateBatch($id)['status']);
        self::assertSame([], $manager->completedLocalManifest($id));

        // The same job with a recorded size is complete and continues.
        clearstatcache();
        self::assertTrue($write->invoke($manager, $id, ['pending_queue_size' => filesize($state['pending_queue_path'])] + $state));
        self::assertSame('running', $manager->resumeProgressiveCreate($id)['status']);
        self::assertSame('completed', $manager->runProgressiveCreateBatch($id)['status']);
    }

    public function testResumedPointUsesTheCurrentStorageFolder(): void
    {
        [$manager, $target, $wpdb] = $this->restorePlanFixture();
        // A base with more than 1,000 files uses an index on disk.
        for ($i = 0; $i < 1010; ++$i) {
            file_put_contents($target . '/base' . $i . '.php', (string) $i);
        }
        self::assertSame('completed', $manager->create('manual', [], 7, false)['status']);
        for ($i = 0; $i < 600; ++$i) {
            file_put_contents($target . '/more' . $i . '.php', (string) $i);
        }
        $job = $manager->startProgressiveCreate('manual', [], 7, false);
        for ($batch = 0; $batch < 300 && $job['status'] === 'running' && $job['files'] === 0; ++$batch) {
            $job = $manager->runProgressiveCreateBatch($job['restore_id'], 100, 20);
        }
        self::assertSame('running', $job['status']);
        self::assertGreaterThan(0, $job['files']);
        self::assertStringContainsString('/backups/', $this->restoreJob($manager, $job['restore_id'])['base_file_index_path']);

        rename($this->baseDir . '/backups', $this->baseDir . '/moved');
        $storage = new FileStorage($this->baseDir . '/moved');
        $storage->ensure();
        $policy = new RestorePointSettings(['default_paths' => [$target], 'retention_count' => 10]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager($wpdb, $storage), $this->baseDir . '/site', $policy);
        for ($batch = 0; $batch < 300 && $job['status'] === 'running'; ++$batch) {
            $job = $manager->runProgressiveCreateBatch($job['restore_id'], 100, 20);
        }
        self::assertSame('completed', $job['status'], $job['message']);
        self::assertDirectoryDoesNotExist($this->baseDir . '/backups');
        file_put_contents($target . '/more5.php', 'changed');
        self::assertTrue($manager->restore($job['restore_id'], 7, ['include_database' => false])['ok']);
        self::assertSame('5', file_get_contents($target . '/more5.php'));
    }

    private function restoreJob(RestorePointManager $manager, string $id): array
    {
        $read = new \ReflectionMethod($manager, 'readRestoreJob');
        if (PHP_VERSION_ID < 80100) {
            $read->setAccessible(true);
        }

        return $read->invoke($manager, $id);
    }

    public function testFileDeletedDuringCopyIsRecordedAsAbsentAndDoesNotStopTheBackup(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        file_put_contents($target . '/gone.php', 'old');
        file_put_contents($target . '/kept.php', 'kept');
        $previous = $GLOBALS['wp_filesystem'] ?? null;
        $GLOBALS['wp_filesystem'] = new class {
            public function copy($source, $destination, $overwrite, $mode): bool
            {
                if (basename($source) === 'gone.php') {
                    file_put_contents($destination, 'ol');
                    unlink($source);
                    return false;
                }
                return (new \ShieldX_Test_Filesystem())->copy($source, $destination, $overwrite, $mode);
            }
            public function put_contents($path, $contents, $mode = false): bool
            {
                return (new \ShieldX_Test_Filesystem())->put_contents($path, $contents, $mode);
            }
        };
        try {
            $point = $manager->create('manual', [], 7, true, true);
        } finally {
            $GLOBALS['wp_filesystem'] = $previous;
        }
        self::assertSame('completed', $point['status'], $point['message']);
        $existed = array_column($manager->completedLocalManifest($point['restore_id'])['files'], 'existed', 'relative_path');
        self::assertFalse($existed['wp-content/plugins/demo/gone.php']);
        self::assertTrue($existed['wp-content/plugins/demo/kept.php']);
        self::assertFileDoesNotExist($point['path'] . '/files/wp-content/plugins/demo/gone.php.shieldx-snapshot');
        self::assertTrue($manager->recoveryReady($point['restore_id']));
    }

    private function createLatinName(string $path, bool $directory = false): void
    {
        if (!($directory ? @mkdir($path) : @file_put_contents($path, 'latin') !== false)
            || !in_array(basename($path), (array) scandir(dirname($path)), true)) {
            self::markTestSkipped('Requires a filesystem that keeps names as bytes.');
        }
    }

    public function testNameThatIsNotUtf8IsReportedInsteadOfSavedWrong(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        for ($i = 0; $i < 25; ++$i) {
            file_put_contents($target . '/a' . $i . '.php', 'x');
        }
        $this->createLatinName($target . "/r\xE9sum\xE9", true);
        file_put_contents($target . "/r\xE9sum\xE9/index.php", 'deep');
        // The name is carried over between small batches here.
        $job = $manager->startProgressiveCreate('manual', [], 7, false, true);
        while ($job['status'] === 'running') {
            $job = $manager->runProgressiveCreateBatch($job['restore_id'], 10, 5);
        }
        self::assertSame('failed', $job['status']);
        self::assertStringContainsString('wp-content/plugins/demo/r\\xE9sum\\xE9/index.php', $job['message']);
        self::assertStringContainsString('Rename', $job['message']);
        self::assertSame([], $manager->completedLocalManifest($job['restore_id']));
        self::assertNotFalse(json_encode($job));
    }

    public function testExcludedFilesWithOldNamesDoNotStopTheBackup(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        for ($i = 0; $i < 25; ++$i) {
            file_put_contents($target . '/a' . $i . '.php', 'x');
        }
        $this->createLatinName($target . "/r\xE9sum\xE9", true);
        file_put_contents($target . "/r\xE9sum\xE9/caf\xE9.jpg", 'image');
        file_put_contents($target . "/caf\u{e9}.php", 'utf8');
        $job = $manager->startProgressiveCreate('manual', [], 7, false, true);
        while ($job['status'] === 'running') {
            $job = $manager->runProgressiveCreateBatch($job['restore_id'], 10, 5);
        }
        self::assertSame('completed', $job['status'], $job['message']);
        $files = $manager->completedLocalManifest($job['restore_id'])['files'];
        self::assertCount(26, $files);
        self::assertSame([true], array_values(array_unique(array_column($files, 'existed'))));
        self::assertTrue($manager->restore($job['restore_id'], 7, ['include_database' => false])['ok']);
        self::assertSame('image', file_get_contents($target . "/r\xE9sum\xE9/caf\xE9.jpg"));
    }

    public function testOrdinaryPointHoldsTheWholeSiteAndRepairsABrokenPlugin(): void
    {
        [$manager, $target] = $this->restorePlanFixture(3, true);
        $theme = $this->baseDir . '/site/wp-content/themes/plain';
        mkdir($theme, 0777, true);
        file_put_contents($this->baseDir . '/site/wp-config.php', 'secret');
        file_put_contents($target . '/one.php', 'healthy');
        file_put_contents($theme . '/functions.php', 'old theme');
        $first = $manager->create('manual');
        self::assertTrue($first['ok'], $first['message']);
        $manifest = $this->restoreManifest($first['path']);
        self::assertSame('full_site', $manifest['snapshot_scope']);
        self::assertSame(['wp-content/plugins/demo/one.php', 'wp-content/themes/plain/functions.php'], array_keys($manifest['file_index']));
        self::assertTrue($manager->recoveryReady($first['restore_id']));

        file_put_contents($theme . '/functions.php', 'new theme');
        $second = $manager->create('scheduled_restore_point');
        $manifest = $this->restoreManifest($second['path']);
        self::assertSame($first['restore_id'], $manifest['base_restore_id']);
        self::assertSame(['wp-content/themes/plain/functions.php'], array_column($manifest['files'], 'relative_path'));

        file_put_contents($target . '/one.php', '<?php broken');
        self::assertTrue($manager->restore($second['restore_id'], 7, ['include_database' => false])['ok']);
        self::assertSame('healthy', file_get_contents($target . '/one.php'));
        self::assertSame('new theme', file_get_contents($theme . '/functions.php'));
    }

    public function testOldPointWithOnlyCriticalFilesIsNotAFullBackup(): void
    {
        [$manager, $target] = $this->restorePlanFixture(3, true);
        file_put_contents($this->baseDir . '/site/index.php', 'original');
        file_put_contents($target . '/one.php', 'plugin');
        $storage = new FileStorage($this->baseDir . '/backups');
        $old = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $this->baseDir . '/site',
            new RestorePointSettings(['default_paths' => $manager->defaultCriticalPaths()]));
        $point = $old->create('scheduled_restore_point');
        // Version 2.7.16 marked these few files as the full site.
        $manifest = ['snapshot_scope' => 'full_site'] + $this->restoreManifest($point['path']);
        $write = new ReflectionMethod($manager, 'writeManifest');
        if (PHP_VERSION_ID < 80100) {
            $write->setAccessible(true);
        }
        self::assertTrue($write->invoke($manager, $point['restore_id'], $manifest));

        self::assertSame('important_files', $manager->recent(1)[0]['snapshot_scope']);
        self::assertSame('important_files', $manager->details($point['restore_id'])['snapshot_scope']);
        self::assertFalse($manager->recoveryReady($point['restore_id']));
        $full = $manager->create('manual');
        self::assertSame('', $this->restoreManifest($full['path'])['base_restore_id']);
        self::assertTrue($manager->recoveryReady($full['restore_id']));
        file_put_contents($this->baseDir . '/site/index.php', 'broken');
        self::assertTrue($manager->restore($point['restore_id'], 7, ['include_database' => false])['ok']);
        self::assertSame('original', file_get_contents($this->baseDir . '/site/index.php'));
    }

    /** Issue 1373: a new kind of file needs a new baseline, and a restore never touches kinds that are not in the point. */
    public function testAddedFileTypeStartsANewBaselineAndRestoreKeepsOtherKinds(): void
    {
        [, $target, $wpdb] = $this->restorePlanFixture(3, true);
        $storage = new FileStorage($this->baseDir . '/backups');
        $make = function (array $types) use ($storage, $wpdb): RestorePointManager {
            return new RestorePointManager($storage, new DatabaseBackupManager($wpdb, $storage), $this->baseDir . '/site',
                new RestorePointSettings(['retention_count' => 9]), new FileTypeSettings(['backup' => $types]));
        };
        foreach (['a.php', 'style.css', 'photo.jpg', 'gone.jpg'] as $name) {
            file_put_contents($target . '/' . $name, 'first ' . $name);
        }
        $old = $make(FileTypeSettings::defaultTypes())->create('manual', [], 7, false);
        $new = $make(FileTypeSettings::defaultTypes('backup'));
        $full = $new->create('manual', [], 7, false);
        $manifest = $this->restoreManifest($full['path']);
        self::assertSame('full', $manifest['snapshot_mode']);
        self::assertContains('css', $manifest['file_type_policy']['selected']);
        file_put_contents($target . '/style.css', 'second');
        $next = $new->create('manual', [], 7, false);
        self::assertSame($full['restore_id'], $this->restoreManifest($next['path'])['base_restore_id']);

        // The older point does not know the stylesheet or the pictures, so its restore leaves them alone.
        foreach ([[$old, 'second'], [$full, 'first style.css'], [$next, 'second']] as [$point, $style]) {
            file_put_contents($target . '/a.php', 'broken');
            file_put_contents($target . '/photo.jpg', 'edited');
            self::assertTrue($new->restore($point['restore_id'], 7, ['include_database' => false])['ok']);
            self::assertSame(['first a.php', $style, 'edited', 'first gone.jpg'], array_map(static function (string $name) use ($target): string {
                return (string) file_get_contents($target . '/' . $name);
            }, ['a.php', 'style.css', 'photo.jpg', 'gone.jpg']));
        }
        self::assertNotContains('css', $new->listedPoint($old['restore_id'])['file_types']);
        self::assertStringContainsString('CSS', RestorePointManager::coverageNotice($new->listedPoint($old['restore_id'])));
        self::assertStringNotContainsString('CSS', RestorePointManager::coverageNotice($new->details($next['restore_id'])));
    }

    /** Issue 1373: a copy without wp-content is not a full site point. */
    public function testSiteWithContentOutsideTheMainFolderIsNotCalledAFullSitePoint(): void
    {
        mkdir($this->baseDir . '/html', 0777, true);
        mkdir($this->baseDir . '/shared/plugins/demo', 0777, true);
        file_put_contents($this->baseDir . '/html/index.php', 'front');
        file_put_contents($this->baseDir . '/shared/plugins/demo/demo.php', 'demo');
        $base = str_replace('\\', '/', (string) realpath($this->baseDir));
        $contents = [$base . '/shared' => ['index.php']];
        if (@symlink($base . '/shared', $base . '/html/wp-content')) {
            $contents[$base . '/html/wp-content'] = ['index.php'];
        }
        foreach ($contents as $content => $files) {
            $output = [];
            exec(implode(' ', array_map('escapeshellarg', [PHP_BINARY, dirname(__DIR__) . '/fixtures/outside-content-site.php', $base, $content])) . ' 2>&1', $output, $code);
            self::assertSame(0, $code, implode("\n", $output));
            $seen = json_decode((string) end($output), true);
            self::assertSame([$content], $seen['outside'], implode("\n", $output));
            foreach (['default', 'full'] as $kind) {
                self::assertSame('important_files', $seen[$kind]['scope']);
                self::assertSame('important_files', $seen[$kind]['old'], 'A point of 2.7.16 has the wrong name.');
                self::assertSame([true, true, false], $seen[$kind]['whole'], 'Also a point of 2.7.16 has the whole site folder.');
                self::assertStringContainsString('not a full site backup', $seen[$kind]['message']);
                self::assertStringContainsString($content, $seen[$kind]['notice']);
            }
            self::assertSame($files, $seen['full']['files']);
            self::assertSame('important_files', $seen['catalog']);
            self::assertSame('full_site', $seen['elsewhere'], 'Another folder says nothing about this site.');
        }
        @unlink($this->baseDir . '/html/wp-content');
    }

    public static function spaceScenarios(): array
    {
        return ['known before the copy' => [0], 'found during the copy' => [3]];
    }

    /** @dataProvider spaceScenarios */
    public function testSiteThatDoesNotFitIsSavedUnderAnHonestName(int $roomyAnswers): void
    {
        [$manager, $target] = $this->restorePlanFixture(3, true);
        file_put_contents($this->baseDir . '/site/index.php', 'front');
        for ($i = 0; $i < 30; ++$i) {
            file_put_contents($target . '/f' . $i . '.php', str_repeat('x', 100));
        }
        $answers = 0;
        $GLOBALS['shieldx_test_filter_callbacks']['shieldx_backup_free_bytes'] = [['callback' => static function () use (&$answers, $roomyAnswers): int {
            return ++$answers <= $roomyAnswers ? PHP_INT_MAX : 1000000;
        }, 'accepted_args' => 1]];
        try {
            $small = $manager->create('scheduled_restore_point');
        } finally {
            unset($GLOBALS['shieldx_test_filter_callbacks']['shieldx_backup_free_bytes']);
        }
        self::assertSame('completed', $small['status'], $small['message']);
        self::assertTrue($small['space_limited']);
        self::assertStringContainsString('Not enough free disk space', $small['message']);
        $manifest = $this->restoreManifest($small['path']);
        self::assertSame('important_files', $manifest['snapshot_scope']);
        self::assertFalse($manifest['whole_folder']);
        self::assertNotEmpty($manifest['database_backup']['backup_id']);
        self::assertSame(['front'], array_map('file_get_contents', array_values(array_filter(array_map(static function (array $file) use ($small): string {
            return $file['backup_path'] === '' ? '' : $small['path'] . '/files/' . $file['backup_path'];
        }, $manifest['files'])))));
        self::assertDirectoryDoesNotExist($small['path'] . '/files/wp-content/plugins');
        self::assertFalse($manager->recoveryReady($small['restore_id']));

        $full = $manager->create('scheduled_restore_point');
        self::assertFalse($full['space_limited']);
        self::assertTrue($this->restoreManifest($full['path'])['whole_folder']);
        self::assertTrue($manager->recoveryReady($full['restore_id']));
    }

    public function testExplicitFullBackupIsNeverReplacedByASmallOne(): void
    {
        [$manager, $target] = $this->restorePlanFixture(3, true);
        file_put_contents($target . '/one.php', 'plugin');
        $GLOBALS['shieldx_test_filter_callbacks']['shieldx_backup_free_bytes'] = [['callback' => static function (): int { return 0; }, 'accepted_args' => 1]];
        try {
            $full = $manager->create('manual_full', [], 7, true, true);
        } finally {
            unset($GLOBALS['shieldx_test_filter_callbacks']['shieldx_backup_free_bytes']);
        }
        self::assertSame('full_site', $this->restoreManifest($full['path'])['snapshot_scope']);
        self::assertFalse($full['space_limited']);
    }

    public function testScheduledRunUsesItsTimeAndReportsAFullDisk(): void
    {
        $GLOBALS['shieldx_test_options'] = $GLOBALS['shieldx_test_cron_events'] = $GLOBALS['shieldx_test_cron_mutations'] = $GLOBALS['shieldx_test_transients'] = [];
        try {
            [$manager, $target] = $this->restorePlanFixture(3, true);
            for ($i = 0; $i < 1200; ++$i) {
                file_put_contents($target . '/f' . $i . '.php', 'x');
            }
            $settings = new ScheduledRestorePointSettings(['enabled' => true, 'include_database' => false]);
            $run = (new ScheduledRestorePointRunner($manager, $settings))->run(false);
            self::assertSame('completed', $run['status']);
            self::assertSame(1200, $run['files']);
            self::assertSame(0, $run['warning_count']);

            file_put_contents($target . '/f1.php', 'changed');
            $GLOBALS['shieldx_test_filter_callbacks']['shieldx_backup_free_bytes'] = [['callback' => static function (): int { return 1000; }, 'accepted_args' => 1]];
            $run = (new ScheduledRestorePointRunner($manager, $settings))->run(false);
            self::assertSame('completed', $run['status']);
            self::assertSame(1, $run['warning_count']);
            self::assertStringContainsString('Not enough free disk space', $run['warning_details'][0]);
        } finally {
            unset($GLOBALS['shieldx_test_filter_callbacks']['shieldx_backup_free_bytes'], $GLOBALS['shieldx_test_options'],
                $GLOBALS['shieldx_test_cron_events'], $GLOBALS['shieldx_test_cron_mutations'], $GLOBALS['shieldx_test_transients']);
        }
    }

    /** @return array{0:FileStorage,1:callable} A real storage folder, and a writer for signed test points. */
    private function changePointFixture(): array
    {
        $_SERVER['DOCUMENT_ROOT'] = rtrim((string) ABSPATH, '/');
        define('SHIELDX_STORAGE_DIR', $this->baseDir . '/shield-x-data');
        $GLOBALS['wpdb'] = new class () {
            public $options = 'wp_options';
            public $prefix = 'wp_';
            public $dbname = 'test';
            public $last_error = '';
            public function prepare(string $query, ...$args): string
            {
                return $query;
            }
            public function get_var(string $query): string
            {
                return '1';
            }
            public function __call(string $name, array $arguments)
            {
                return [];
            }
        };
        $GLOBALS['shieldx_test_options'] = $GLOBALS['shieldx_test_transients'] = [];
        mkdir($this->baseDir, 0700, true);
        $storage = FileStorage::fromWordPress();
        $storage->ensure();
        $write = function (string $id, array $extra) use ($storage): void {
            $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage));
            $method = new ReflectionMethod($manager, 'writeManifest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            self::assertTrue($method->invoke($manager, $id, $extra + ['restore_id' => $id, 'snapshot_mode' => 'full', 'base_restore_id' => '']));
        };
        return [$storage, $write];
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testUpdatePointsNeverUseUpTheNumberOfFullBackups(): void
    {
        [$storage, $write] = $this->changePointFixture();
        // One fixed time: the names are used again after the cleanup, which can be in the next second.
        $now = time();
        $day = static function (int $age, string $letter) use ($now): string {
            return 'restore-' . gmdate('Ymd-His', $now - $age * 86400) . '-' . str_repeat($letter, 32);
        };
        $full = ['snapshot_scope' => 'full_site', 'full_root_export' => true, 'files_count' => 5];
        foreach ([90, 80, 70] as $age) {
            $write($day($age, 'a'), $full);
        }
        for ($age = 1; $age <= 25; ++$age) {
            $write($day($age, 'b'), ['snapshot_scope' => 'setup_changes', 'snapshot_mode' => 'targeted', 'scope_status' => 'sealed', 'scope_events' => ['status' => 'unchanged']]);
        }
        $count = static function (string $letter) use ($storage): int {
            return count(glob($storage->baseDir() . '/restore-points/restore-*-' . str_repeat($letter, 32)));
        };
        $prune = static function (array $policy) use ($storage): void {
            $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage), '', new RestorePointSettings($policy));
            $method = new ReflectionMethod($manager, 'enforceRetention');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $method->invoke($manager);
        };
        $prune(['retention_mode' => 'unlimited']);
        self::assertSame([3, 25], [$count('a'), $count('b')]);
        $prune(['retention_mode' => 'count', 'retention_count' => 2]);
        self::assertSame([2, 20], [$count('a'), $count('b')]);
        self::assertDirectoryExists($storage->baseDir() . '/restore-points/' . $day(1, 'b'));
        self::assertDirectoryDoesNotExist($storage->baseDir() . '/restore-points/' . $day(25, 'b'));
    }

    /**
     * Issue 1374: whatever the limit is, the newest usable point of everything stays, with the points that it needs.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testLocalLimitAlwaysLeavesTheNewestUsablePoints(): void
    {
        require_once dirname(__DIR__) . '/fixtures/retention-inventories.php';
        [$storage] = $this->changePointFixture();
        $root = $this->baseDir . '/wordpress';
        $demo = $root . '/wp-content/plugins/demo';
        mkdir($demo, 0777, true);
        file_put_contents($demo . '/one.php', 'one');
        $manager = static function (array $policy) use ($storage, $root): RestorePointManager {
            return new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, new RestorePointSettings($policy));
        };
        $call = static function (RestorePointManager $on, string $method, ...$arguments) {
            $reflection = new ReflectionMethod($on, $method);
            if (PHP_VERSION_ID < 80100) {
                $reflection->setAccessible(true);
            }
            return $reflection->invokeArgs($on, $arguments);
        };
        $samples = [];
        foreach (['site' => $root, 'small' => $demo] as $kind => $path) {
            foreach ([false, true] as $database) {
                $made = $manager(['include_database' => $database, 'default_paths' => [$path]])->create($kind, [], 7, $database, $kind === 'site');
                self::assertTrue($made['ok'], $made['message']);
                $samples[$kind][(int) $database] = [$made['restore_id'], $this->restoreManifest($made['path'])];
                // Without it, the next sample is a full copy too.
                is_dir($this->baseDir . '/samples') || mkdir($this->baseDir . '/samples');
                rename($made['path'], $this->baseDir . '/samples/' . $made['restore_id']);
            }
        }
        // Up to 2.7.16 a small point was marked as a full site.
        $samples['old'] = $samples['small'];
        $samples['database'] = $samples['space'] = $samples['selected'] = $samples['small'];
        $samples['folder'] = $samples['site'];
        $points = $storage->baseDir() . '/restore-points/';
        $call($manager([]), 'removePath', $points);
        foreach (shieldx_test_retention_inventories(['site', 'folder', 'small', 'space', 'selected', 'old', 'database', 'change'], ['cut', 'failed', 'pending'], 160) as $name => [$policy, $list, $left]) {
            mkdir($points, 0700, true);
            $ids = [];
            foreach ($list as $key => [$age]) {
                $ids[$key] = 'restore-' . gmdate('Ymd-His', time() - (int) ($age * 86400)) . '-' . md5($key);
            }
            foreach ($list as $key => [$age, $kind, $database, $base, $state]) {
                $id = $ids[$key];
                if ($kind === 'change') {
                    $manifest = ['snapshot_scope' => 'setup_changes', 'snapshot_mode' => 'targeted', 'scope_status' => 'sealed', 'scope_events' => ['status' => 'unchanged']];
                } else {
                    [$sample, $manifest] = $samples[$kind][(int) $database];
                    $manifest = json_decode(str_replace($sample, $id, (string) json_encode($manifest)), true);
                    $manifest = ['truncated' => $state === 'cut', 'snapshot_mode' => $base === '' ? 'full' : 'incremental', 'base_restore_id' => $base === '' ? '' : $ids[$base],
                        'created_us' => ''] + $manifest;
                    if ($kind === 'old') {
                        $manifest['snapshot_scope'] = 'full_site';
                    }
                    $manifest = (['folder' => ['snapshot_scope' => 'important_files', 'folders_outside' => ['/srv/uploads']],
                        'space' => ['space_limited' => ['free_bytes' => 9]], 'selected' => ['snapshot_scope' => 'selected_paths']][$kind] ?? []) + $manifest;
                    if (!$database) {
                        // Up to 2.7.16 these facts were not recorded.
                        unset($manifest['whole_folder'], $manifest['site_proof']);
                    }
                    if ($kind === 'database') {
                        $manifest = ['files' => [], 'hashes_count' => 0, 'files_count' => 0] + $manifest;
                    }
                    foreach ($manifest['files'] as $file) {
                        $target = $points . $id . '/files/' . $file['backup_relative_path'];
                        is_dir(dirname($target)) || mkdir(dirname($target), 0700, true);
                        copy($this->baseDir . '/samples/' . $sample . '/files/' . $file['backup_relative_path'], $target);
                    }
                }
                $manifest = ['restore_id' => $id] + $manifest;
                unset($manifest['manifest_hmac']);
                if (in_array($state, ['failed', 'pending'], true)) {
                    is_dir($points . $id) || mkdir($points . $id, 0700, true);
                    $job = ['restore_id' => $id, 'status' => $state === 'failed' ? 'failed' : 'running', 'manifest' => $manifest];
                    $job['job_checksum'] = $call($manager([]), 'jobChecksum', $job);
                    file_put_contents($storage->sensitiveFile($points . $id . '/job.json', true), json_encode($job, JSON_UNESCAPED_SLASHES));
                } else {
                    self::assertTrue($call($manager([]), 'writeManifest', $id, $manifest));
                }
            }
            $on = $manager($policy);
            $call($on, 'pruneByRetentionPolicy');
            $kept = array_keys(array_filter($ids, static function (string $id) use ($points): bool {
                return is_dir($points . $id);
            }));
            sort($kept);
            self::assertSame([], array_diff(shieldx_test_retention_best($list), $kept), 'The best copy is gone. ' . $name . ' ' . json_encode([$policy, $list]));
            self::assertSame($left, $kept, $name . ' ' . json_encode([$policy, $list]));
            $call($on, 'removePath', $points);
        }
        // Damaged copies never replace a good older point.
        $now = time();
        $day = static function (int $age) use ($now): string {
            return 'restore-' . gmdate('Ymd-His', $now - $age * 86400) . '-' . str_repeat((string) ($age % 10), 32);
        };
        [$sample, $manifest] = $samples['small'][0];
        foreach ([44, 43, 42] as $age) {
            $file = $manifest['files'][0]['backup_relative_path'];
            mkdir(dirname($points . $day($age) . '/files/' . $file), 0700, true);
            file_put_contents($points . $day($age) . '/files/' . $file, $age === 42 ? 'damaged' : file_get_contents($this->baseDir . '/samples/' . $sample . '/files/' . $file));
            $copy = json_decode(str_replace($sample, $day($age), (string) json_encode($manifest)), true);
            unset($copy['manifest_hmac']);
            self::assertTrue($call($manager([]), 'writeManifest', $day($age), $copy));
        }
        $call($manager(['retention_mode' => 'days', 'retention_days' => 30]), 'pruneByRetentionPolicy');
        self::assertSame([false, true, true], array_map(static function (int $age) use ($points, $day): bool {
            return is_dir($points . $day($age));
        }, [44, 43, 42]));
    }

    /** One finished package capture with an encrypted copy, as an update leaves it. */
    private function storedCapture(FileStorage $storage, string $id, int $age, array $extra = []): string
    {
        $key = (string) wp_salt('auth');
        $source = \ShieldX\Support\WordPressPaths::root() . '/composer.json';
        $snapshots = new \ShieldX\Maintenance\TargetedFileSnapshot($storage, dirname($source), $key);
        $snapshot = $snapshots->start('composer.json')['id'];
        while ($snapshots->step($snapshot)['status'] !== 'ready') {
            continue;
        }
        $snapshots->pinUpdateManifest($snapshot, $id);
        $jobs = new \ShieldX\Storage\ResumableJobStore($storage);
        $directory = $storage->baseDir() . '/jobs-v2/native-package/' . hash('sha256', $id);
        self::assertNotEmpty($jobs->start('native-package', $id, $extra + ['status' => 'completed', 'phase' => 'verified', 'items_completed' => 1,
            'binding' => 'shieldx_package_capture_x' . $id, 'chain' => str_repeat('a', 64), 'old' => 'demo', 'new' => 'demo', 'file' => null,
            'scope' => ['base' => 'wp-content/plugins', 'label' => 'plugin/demo']]));
        $record = \ShieldX\Support\CryptoBox::protect(wp_json_encode(['index' => 0, 'snapshot' => $snapshot]), $key, 'package/' . $id . '/0');
        file_put_contents($directory . '/entry-0', $record);
        // Age the signed state the way the store writes it.
        $state = $jobs->read('native-package', $id);
        $state['updated_at'] = gmdate('c', time() - $age);
        $sign = new ReflectionMethod($jobs, 'stateChecksum');
        $save = new ReflectionMethod($jobs, 'writeState');
        if (PHP_VERSION_ID < 80100) {
            $sign->setAccessible(true);
            $save->setAccessible(true);
        }
        $state['checksum'] = $sign->invoke($jobs, $state);
        self::assertTrue($save->invoke($jobs, 'native-package', $id, $state));
        self::assertDirectoryExists($storage->baseDir() . '/restore-points/targeted-files/' . $snapshot);
        return $snapshot;
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testDeletedUpdatePointRemovesItsEncryptedCopiesOnlyWhenUnused(): void
    {
        [$storage, $write] = $this->changePointFixture();
        $capture = 'update-' . str_repeat('1', 32);
        $snapshot = $this->storedCapture($storage, $capture, 60);
        $copies = $storage->baseDir() . '/restore-points/targeted-files/' . $snapshot;
        $job = $storage->baseDir() . '/jobs-v2/native-package/' . hash('sha256', $capture);
        $ids = [];
        foreach (['a', 'b'] as $letter) {
            $ids[] = $id = 'restore-20261201-000000-' . str_repeat($letter, 32);
            $write($id, ['snapshot_scope' => 'setup_changes', 'snapshot_mode' => 'targeted', 'scope_status' => 'sealed', 'scope_events' => ['status' => 'unchanged'],
                'scope_package_update' => ['package' => 'plugin/demo', 'stream' => ['job_id' => $capture]]]);
        }
        update_option('shieldx_native_package_point_' . $capture, $ids[1]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage));
        $size = $manager->recent(5)[0]['encrypted_bytes'];
        self::assertGreaterThan(filesize(\ShieldX\Support\WordPressPaths::root() . '/composer.json'), $size);

        self::assertTrue($manager->deleteById($ids[0])['ok']);
        self::assertDirectoryExists($copies);
        update_option('shieldx_setup_scope_restore', ['restore_id' => 'other', 'status' => 'paused']);
        self::assertFalse($manager->cleanupUnusedCopies()['ok']);
        delete_option('shieldx_setup_scope_restore');

        $deleted = $manager->deleteById($ids[1]);
        self::assertTrue($deleted['ok'], $deleted['message']);
        self::assertGreaterThanOrEqual($size, $deleted['deleted_bytes']);
        self::assertDirectoryDoesNotExist($copies);
        self::assertDirectoryDoesNotExist($job);
        self::assertFalse(get_option('shieldx_native_package_point_' . $capture));
    }

    /**
     * Issue 1423: small changes that are newer do not turn an older backup of the site into a missing one.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testOverviewFindsTheSiteBackupBehindManySmallChanges(): void
    {
        [$storage, $write] = $this->changePointFixture();
        for ($day = 10; $day < 19; $day++) {
            $write('restore-202612' . $day . '-000000-' . str_repeat('c', 32), ['snapshot_scope' => 'setup_changes', 'snapshot_mode' => 'targeted',
                'scope_status' => 'sealed', 'scope_events' => ['status' => 'unchanged'], 'files_count' => 2]);
        }
        $page = new \ShieldX\Admin\AdminPage((new \ReflectionClass(\ShieldX\Core\Plugin::class))->newInstanceWithoutConstructor());
        $find = new ReflectionMethod($page, 'sitePoints');
        if (PHP_VERSION_ID < 80100) {
            $find->setAccessible(true);
        }
        $found = static function (array $changes = []) use ($storage, $page, $find): array {
            $recent = (new RestorePointManager($storage, new DatabaseBackupManager(null, $storage)))->recent(8);
            self::assertCount(8, $recent);
            return array_column($find->invoke($page, array_merge($changes, $recent)), 'restore_id');
        };
        $id = static function (string $day, string $letter): string {
            return 'restore-202612' . $day . '-000000-' . str_repeat($letter, 32);
        };
        self::assertSame([], $found());
        $write($id('01', 'a'), ['snapshot_scope' => 'full_site', 'full_root_export' => true, 'files_count' => 5]);
        self::assertSame([$id('01', 'a')], $found());
        $write($id('02', 'b'), ['snapshot_scope' => 'important_files', 'files_count' => 5]);
        self::assertSame([$id('01', 'a')], $found(), 'A list of folders that the owner chose is not a backup of the site.');
        self::assertSame([$id('01', 'a')], $found([['snapshot_scope' => 'important_files']]));
        $write($id('03', 'd'), ['snapshot_scope' => 'important_files', 'space_limited' => ['free_bytes' => 9], 'files_count' => 5]);
        self::assertSame($id('03', 'd'), $found()[0]);
        $write($id('04', 'e'), ['snapshot_scope' => 'important_files', 'folders_outside' => ['/srv/uploads'], 'files_count' => 5]);
        self::assertSame($id('04', 'e'), $found()[0]);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testCleanupRemovesOnlyProvablyUnusedUpdateCopies(): void
    {
        [$storage, $write] = $this->changePointFixture();
        $gone = 'restore-20261201-000000-' . str_repeat('c', 32);
        $kept = 'restore-20261202-000000-' . str_repeat('d', 32);
        $captures = [];
        foreach (['orphan' => 3 * 86400, 'recent' => 3600, 'unlinked' => 3 * 86400, 'unfinished' => 3 * 86400, 'used' => 90 * 86400] as $name => $age) {
            $id = 'update-' . md5($name);
            $snapshot = $this->storedCapture($storage, $id, $age, $name === 'unfinished' ? ['status' => 'running'] : []);
            $captures[$name] = $storage->baseDir() . '/restore-points/targeted-files/' . $snapshot;
            if ($name !== 'unlinked') {
                update_option('shieldx_native_package_point_' . $id, $gone);
            }
        }
        $write($kept, ['snapshot_scope' => 'setup_changes', 'snapshot_mode' => 'targeted', 'scope_status' => 'sealed', 'scope_events' => ['status' => 'unchanged'],
            'scope_package_update' => ['package' => 'plugin/demo', 'stream' => ['job_id' => 'update-' . md5('used')]]]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage));
        // A download from Drive can install copies before its restore point is visible.
        $download = $storage->baseDir() . '/restore-points/.scope-download-' . $gone;
        mkdir($download);
        $manager->cleanupUnusedCopies();
        self::assertDirectoryExists($captures['orphan']);
        rmdir($download);

        $result = $manager->cleanupUnusedCopies();
        self::assertSame(1, $result['captures']);
        self::assertDirectoryDoesNotExist($captures['orphan']);
        foreach (['recent', 'unlinked', 'unfinished', 'used'] as $name) {
            self::assertDirectoryExists($captures[$name], $name);
        }
    }

    /** @return array<int,array<string,mixed>> */
    private function storedPoints(RestorePointManager $manager): array
    {
        $points = [];
        foreach (FileStorage::restoreManifests($manager->restoreDirectory()) as $file) {
            $points[basename(dirname($file))] = json_decode((string) file_get_contents($file), true);
        }
        return $points;
    }

    public function testCountRetentionStartsNewChainsSoOldPointsExpire(): void
    {
        [$manager, $target] = $this->restorePlanFixture(3);
        $modes = [];
        for ($i = 1; $i <= 10; ++$i) {
            file_put_contents($target . '/one.php', 'version ' . $i);
            $last = $manager->create('scheduled_restore_point');
            self::assertTrue($last['ok']);
            $points = $this->storedPoints($manager);
            $modes[] = $points[$last['restore_id']]['snapshot_mode'];
            self::assertGreaterThanOrEqual(min($i, 3), count($points));
            self::assertLessThanOrEqual(5, count($points));
            foreach ($points as $point) {
                self::assertTrue($point['base_restore_id'] === '' || isset($points[$point['base_restore_id']]));
            }
        }
        self::assertSame(['full', 'incremental', 'incremental', 'full'], array_slice($modes, 0, 4));
        self::assertCount(4, $points);
        file_put_contents($target . '/one.php', 'live');
        $ids = array_keys($points);
        self::assertTrue($manager->restore($manager->recent(3)[2]['restore_id'], 7, ['include_database' => false])['ok']);
        self::assertSame('version 8', file_get_contents($target . '/one.php'));
        self::assertContains($last['restore_id'], $ids);
    }

    public function testNewFullPointThatIsNotFinishedKeepsTheOldChain(): void
    {
        [$manager, $target] = $this->restorePlanFixture(2, true);
        for ($i = 0; $i < 25; ++$i) {
            file_put_contents($target . '/a' . $i . '.php', 'x');
        }
        $manager->create('scheduled_restore_point');
        $second = $manager->create('scheduled_restore_point');
        $job = $manager->startProgressiveCreate('scheduled_restore_point');
        for ($i = 0; $i < 20 && $job['files'] < 10; ++$i) {
            $job = $manager->runProgressiveCreateBatch($job['restore_id'], 10, 5);
        }
        self::assertSame('running', $job['status']);
        self::assertCount(2, $this->storedPoints($manager));
        self::assertTrue($manager->recoveryReady($second['restore_id']));
        // A second ordinary point still finds the finished chain and leaves the running capture alone.
        self::assertTrue($manager->create('manual')['ok']);
        self::assertDirectoryExists($job['path']);
        while ($job['status'] === 'running') {
            $job = $manager->runProgressiveCreateBatch($job['restore_id'], 10, 5);
        }
        self::assertSame('completed', $job['status']);
        self::assertTrue($manager->recoveryReady($job['restore_id']));
    }

    public function testDayRetentionStartsNewChainWhenTheFirstPointIsTooOld(): void
    {
        foreach ([30 => 'incremental', 3 => 'full'] as $days => $expected) {
            $root = $this->baseDir . '/days-' . $days;
            $target = $root . '/wp-content/plugins/demo';
            mkdir($target, 0777, true);
            file_put_contents($target . '/one.php', 'one');
            $storage = new FileStorage($root . '-backups');
            $storage->ensure();
            $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root,
                new RestorePointSettings(['default_paths' => [$target], 'retention_mode' => 'days', 'retention_days' => $days]));
            $first = $manager->create('scheduled_restore_point');
            $manifest = $manager->completedLocalManifest($first['restore_id']);
            $old = 'restore-' . gmdate('Ymd-His', time() - 10 * 86400) . substr($first['restore_id'], 23);
            rename($first['path'], dirname($first['path']) . '/' . $old);
            $write = new ReflectionMethod($manager, 'writeManifest');
            if (PHP_VERSION_ID < 80100) {
                $write->setAccessible(true);
            }
            unset($manifest['manifest_hmac']);
            self::assertTrue($write->invoke($manager, $old, ['restore_id' => $old] + $manifest));
            $next = $manager->create('scheduled_restore_point');
            self::assertTrue($next['ok']);
            $points = $this->storedPoints($manager);
            self::assertSame($expected, $points[$next['restore_id']]['snapshot_mode']);
            self::assertSame($expected === 'incremental', isset($points[$old]));
        }
    }

    /** @return array<string,mixed> */
    private function failedCaptureFixture(RestorePointManager $manager, string $target): array
    {
        if (!is_dir($target . '/zz')) {
            mkdir($target . '/zz');
        }
        chmod($target . '/zz', 0000);
        try {
            $this->requirePermissionChecks($target . '/zz');
            $job = $manager->create('scheduled_restore_point');
        } finally {
            chmod($target . '/zz', 0700);
        }
        self::assertSame('failed', $job['status']);
        self::assertDirectoryExists($job['path']);
        return $job;
    }

    public function testFailedPartialCopiesAreRemovedButUnfinishedOnesAreKept(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        file_put_contents($target . '/one.php', 'one');
        $base = $manager->create('first');
        file_put_contents($target . '/one.php', 'two');
        $running = $manager->startProgressiveCreate('scheduled_restore_point');
        $first = $this->failedCaptureFixture($manager, $target);
        $second = $this->failedCaptureFixture($manager, $target);
        self::assertDirectoryDoesNotExist($first['path']);
        self::assertDirectoryExists($running['path']);

        // Never remove a copy while a worker holds it, or while the scheduler still points at it.
        $databases = new DatabaseBackupManager(null, new FileStorage($this->baseDir . '/backups'));
        $lock = $databases->openCaptureLock($second['restore_id']);
        self::assertFalse($manager->deleteById($second['restore_id'])['ok']);
        $databases->closeCaptureLock($lock, $second['restore_id'], false);
        self::assertTrue($manager->saveScheduledCheckpoint(['restore_id' => $second['restore_id']]));
        $third = $this->failedCaptureFixture($manager, $target);
        self::assertDirectoryExists($second['path']);
        self::assertTrue($manager->clearScheduledCheckpoint());

        self::assertTrue($manager->deleteById($second['restore_id'])['ok']);
        self::assertDirectoryDoesNotExist($second['path']);
        self::assertFalse($manager->deleteById($running['restore_id'])['ok']);
        $done = $manager->create('manual', [], 7, true, true);
        self::assertTrue($done['ok']);
        self::assertDirectoryDoesNotExist($third['path']);
        self::assertDirectoryExists($running['path']);
        // The running capture still needs this base.
        self::assertDirectoryExists($base['path']);
        while ($running['status'] === 'running') {
            $running = $manager->runProgressiveCreateBatch($running['restore_id']);
        }
        self::assertSame('completed', $running['status']);
    }

    public function testDateCleanupRemovesFailedCaptureWhoseBaseIsGone(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        file_put_contents($target . '/one.php', 'one');
        $base = $manager->create('first');
        $failed = $this->failedCaptureFixture($manager, $target);
        self::assertTrue($manager->deleteById($base['restore_id'])['ok']);
        // It is newer than the date, so it stays, and it does not block cleanup of other points.
        self::assertTrue($manager->deleteBeforeDate(gmdate('Y-m-d'))['ok']);
        self::assertDirectoryExists($failed['path']);
        self::assertTrue($manager->create('manual')['ok']);
        self::assertDirectoryDoesNotExist($failed['path']);
    }

    public function testTemporaryCleanupSkipsFoldersThatCannotBeOpened(): void
    {
        $storage = new FileStorage($this->baseDir . '/store');
        $storage->ensure();
        $root = $this->baseDir . '/site';
        mkdir($root);
        $settings = new LogRotationSettings();
        $rotator = new LogRotator($storage, $settings, null, $root);
        foreach (['a', 'm', 'z'] as $name) {
            mkdir($root . '/' . $name);
            touch($root . '/' . $name . '/old.tmp', time() - 90000);
        }
        mkdir($root . '/z/locked');
        $modes = [$root . '/m' => 0000, $root . '/z/locked' => 0600];
        array_map('chmod', array_keys($modes), $modes);
        try {
            $this->requirePermissionChecks($root . '/m');
            $preview = $rotator->previewTemporaryFiles();
            self::assertFalse($preview['truncated']);
            self::assertSame(2, $preview['candidate_files']);
            self::assertSame(2, $preview['unreadable_directories']);
            self::assertStringContainsString('2 folders could not be read', $preview['message']);
            $result = $rotator->cleanupTemporaryFiles();
            self::assertSame('completed_with_warnings', $result['status']);
            self::assertSame(2, $result['deleted_files']);
            self::assertSame(2, $result['unreadable_directories']);
            self::assertStringContainsString('2 folders could not be read', $result['message']);
            self::assertStringNotContainsString('Run it again', $result['message']);
            self::assertSame([], $result['cursor']);
        } finally {
            foreach ($modes as $path => $mode) {
                chmod($path, 0700);
            }
        }
        self::assertSame(1, $rotator->cleanupTemporaryFiles()['deleted_files']);
    }

    public function testQueuedBackupFilesCannotBecomeDeletionsAfterPermissionLoss(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        for ($i = 0; $i < 21; ++$i) {
            file_put_contents($target . '/item-' . $i . '.php', 'old');
        }
        $first = $manager->create('manual', [], 7, true, true);
        $job = $manager->startProgressiveCreate('scheduled_restore_point');
        for ($i = 0; $i < 12 && $job['status'] === 'running' && $job['files'] < 10; ++$i) {
            $job = $manager->runProgressiveCreateBatch($job['restore_id'], 10, 2);
        }
        self::assertSame(10, $job['files']);
        try {
            chmod($target, 0000);
            clearstatcache();
            if (is_readable($target)) {
                self::markTestSkipped('Requires directory permissions to be enforced.');
            }
            $job = $manager->runProgressiveCreateBatch($job['restore_id'], 10, 2);
            self::assertSame('failed', $job['status']);
            self::assertEmpty($manager->completedLocalManifest($job['restore_id']));
        } finally {
            chmod($target, 0700);
        }
        self::assertTrue($manager->recoveryReady($first['restore_id']));
    }

    public function testRestoreRequiresDirectorySearchPermissionBeforeTransaction(): void
    {
        [$manager, $target, $wpdb] = $this->restorePlanFixture();
        file_put_contents($target . '/one.php', 'old');
        $point = $manager->create('first');
        file_put_contents($target . '/one.php', 'live');
        try {
            chmod($target, 0666);
            clearstatcache();
            if (DIRECTORY_SEPARATOR !== '/' || is_executable($target)) {
                self::markTestSkipped('Requires POSIX directory search permission checks.');
            }
            $wpdb->queries = [];
            self::assertFalse($manager->manualRestoreSummary($point['restore_id'])['ok']);
            $result = $manager->restore($point['restore_id']);
            self::assertFalse($result['ok']);
            self::assertTrue($result['database']['skipped']);
            self::assertNotContains('START TRANSACTION', $wpdb->queries);
        } finally {
            chmod($target, 0700);
        }
        self::assertSame('live', file_get_contents($target . '/one.php'));
    }

    public function testRestoreRequiresCompleteSelectionBeforeTransaction(): void
    {
        [$manager, $target, $wpdb] = $this->restorePlanFixture();
        $path = 'wp-content/plugins/demo/one.php';
        file_put_contents($target . '/one.php', 'old');
        $point = $manager->create('first');
        file_put_contents($target . '/one.php', 'live');
        foreach ([[], ['absent.php'], [$path, 'absent.php'], [$path, '../invalid.php']] as $selection) {
            $wpdb->queries = [];
            $result = $manager->restore($point['restore_id'], 7, ['file_paths' => $selection]);
            self::assertFalse($result['ok']);
            self::assertTrue($result['database']['skipped']);
            self::assertNotContains('START TRANSACTION', $wpdb->queries);
            self::assertSame('live', file_get_contents($target . '/one.php'));
        }
        self::assertTrue($manager->restore($point['restore_id'], 7, ['include_files' => false, 'file_paths' => []])['ok']);
        self::assertTrue($manager->restore($point['restore_id'], 7, ['file_paths' => [$path, $path]])['ok']);
        self::assertSame('old', file_get_contents($target . '/one.php'));
    }

    public function testConsecutiveDotsWorkAcrossSnapshotAndRestore(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        $relative = 'wp-content/plugins/demo/report..json';
        $file = $target . '/report..json';
        file_put_contents($file, 'original');
        $first = $manager->create('first');
        self::assertTrue($manager->previewFile($first['restore_id'], $relative)['ok']);
        $child = $manager->create('second');
        $id = $child['restore_id'];
        self::assertSame([$relative], $manager->progressiveRestoreBatchPlan($id)['file_paths']);
        self::assertTrue($manager->manualRestoreSummary($id, 'local')['ok']);
        file_put_contents($file, 'live');
        self::assertTrue($manager->restore($id, 7, ['file_paths' => [$relative]])['ok']);
        self::assertSame('original', file_get_contents($file));
        file_put_contents($file, 'live');
        self::assertTrue($manager->restoreManualFullSite($id, 7, 'local')['ok']);
        self::assertSame('original', file_get_contents($file));
    }

    public function testDatabaseRequestCannotSucceedWithoutTablesOrArchive(): void
    {
        [$manager, $target, $wpdb] = $this->restorePlanFixture(4);
        $path = $target . '/one.php';
        file_put_contents($path, 'saved');
        $full = $manager->create('full', [], 7, true, true);
        $files = $manager->create('files', [], 7, false, true);
        file_put_contents($path, 'live');
        foreach ([
            [$full, ['include_files' => false, 'table_names' => []]],
            [$full, ['table_names' => ['wp_options', 'wp_stale']]],
            [$full, ['table_names' => ['wp_options', 'bad name']]],
            [$files, ['include_files' => false]],
            [$files, ['include_database' => true]],
            [$files, ['table_names' => ['wp_options']]],
        ] as [$point, $options]) {
            $wpdb->queries = [];
            $result = $manager->restore($point['restore_id'], 7, $options);
            self::assertFalse($result['ok']);
            self::assertFalse($result['database']['ok']);
            self::assertNotContains('START TRANSACTION', $wpdb->queries);
            self::assertSame('live', file_get_contents($path));
        }
        self::assertTrue($manager->restore($files['restore_id'])['ok']);
        self::assertSame('saved', file_get_contents($path));
    }

    /** The page header must not read a whole backup on every page. A restore still does. */
    public function testPageStatusRemembersTheLastCompleteCheck(): void
    {
        [$manager, $target] = $this->restorePlanFixture(3, true);
        file_put_contents($target . '/one.php', 'original');
        $point = $manager->create('first', [], 7, true, true);
        $id = $point['restore_id'];
        self::assertTrue($manager->recoveryStatus($id));
        $file = $point['path'] . '/files/' . $manager->completedLocalManifest($id)['files'][0]['backup_path'];
        file_put_contents($file, 'modified');
        self::assertTrue($manager->recoveryStatus($id));
        self::assertFalse($manager->recoveryReady($id));
        // The complete check also corrects what the page shows.
        self::assertFalse($manager->recoveryStatus($id));
        file_put_contents($file, 'original');
        self::assertTrue($manager->recoveryReady($id));
        self::assertTrue($manager->recoveryStatus($id));
        self::assertTrue($manager->recoveryPageStatus($id));
        self::assertFalse($manager->recoveryPageStatus('restore-20260101-000000-' . str_repeat('a', 32)));
        // Drive keeps no empty folders. A point without changed files is still complete.
        unlink($target . '/one.php');
        file_put_contents($target . '/two.php', 'two');
        $second = $manager->create('second');
        $third = $manager->create('third');
        self::assertSame('incremental', $this->restoreManifest($third['path'])['snapshot_mode']);
        self::assertSame([], array_map('basename', glob($third['path'] . '/files/*')));
        if (is_dir($third['path'] . '/files') && $third['path'] !== '') {
            rmdir($third['path'] . '/files');
        }
        self::assertDirectoryDoesNotExist($third['path'] . '/files');
        self::assertTrue($manager->recoveryReady($third['restore_id']));
        self::assertTrue($manager->recoveryStatus($third['restore_id']));
        self::assertTrue($manager->recoveryStatus($second['restore_id']));
        $archive = dirname($point['path'], 2) . '/db-backups/' . $point['database_backup_id'] . '.zip';
        self::assertFileExists($archive);
        file_put_contents($archive, 'damaged');
        self::assertFalse($manager->recoveryStatus($id));
        unlink($archive);
        self::assertFalse($manager->recoveryStatus($id));
        self::assertFalse($manager->recoveryStatus('restore-20260101-000000-' . str_repeat('a', 32)));
    }

    public function testRetentionVerifiesReplacementBeforePruningHealthyPoint(): void
    {
        [$manager, $target] = $this->restorePlanFixture(2);
        file_put_contents($target . '/one.php', 'original');
        $first = $manager->create('first', [], 7, true, true);
        $damaged = $manager->create('second', [], 7, true, true);
        $manifest = $manager->completedLocalManifest($damaged['restore_id']);
        file_put_contents($damaged['path'] . '/files/' . $manifest['files'][0]['backup_path'], 'modified');
        self::assertFalse($manager->recoveryReady($damaged['restore_id']));
        unlink($target . '/one.php');
        $manager->create('scheduled_restore_point');
        self::assertTrue($manager->recoveryReady($first['restore_id']));
        file_put_contents($target . '/one.php', 'new');
        $replacement = $manager->create('replacement', [], 7, true, true);
        self::assertTrue($manager->recoveryReady($replacement['restore_id']));
        self::assertDirectoryDoesNotExist($first['path']);
    }

    /** @runInSeparateProcess @preserveGlobalState disabled */
    public function testRetentionDoesNotRequireCurrentRecoveryRuntime(): void
    {
        define('SHIELDX_RECOVERY_VERSION', '2.0.105');
        [$manager, $target] = $this->restorePlanFixture(2);
        file_put_contents($target . '/one.php', 'original');
        $first = $manager->create('manual', [], 7, true, true);
        $manager->create('limited', [$target], 7, false);
        unlink($target . '/one.php');
        $manager->create('scheduled_restore_point');
        self::assertTrue($manager->manualRestoreSummary($first['restore_id'])['ok']);
        self::assertFalse($manager->recoveryReady($first['restore_id']));
        self::assertFalse($manager->isolatedRestorePlan($first['restore_id'])['ok']);
    }

    public function testLimitedPointCannotReplaceLastRecoveryReadyBackup(): void
    {
        [$manager, $target] = $this->restorePlanFixture(1);
        file_put_contents($target . '/one.php', 'original');
        $first = $manager->create('manual', [], 7, true, true);
        $limited = $manager->create('selected', [$target], 7, false);
        self::assertFalse($manager->recoveryReady($limited['restore_id']));
        unlink($target . '/one.php');
        $empty = $manager->create('scheduled_restore_point');
        self::assertSame(0, $empty['files']);
        self::assertTrue($manager->recoveryReady($first['restore_id']));
        file_put_contents($target . '/one.php', 'new');
        $replacement = $manager->create('manual', [], 7, true, true);
        self::assertTrue($manager->recoveryReady($replacement['restore_id']));
        self::assertDirectoryDoesNotExist($first['path']);
    }

    public function testFilePlanFailurePrecedesDatabaseRestore(): void
    {
        [$manager, $target, $wpdb] = $this->restorePlanFixture();
        file_put_contents($target . '/one.php', 'old');
        $manager->create('first');
        $child = $manager->create('second');
        $manifest = $this->restoreManifest($child['path']);
        self::assertSame('incremental', $manifest['snapshot_mode']);
        // A signed index names an existing file that no generation supplied.
        $relative = 'wp-content/plugins/demo/missing.php';
        $manifest['file_index'][$relative] = ['relative_path' => $relative, 'existed' => true];
        ++$manifest['indexed_files_count'];
        $write = new ReflectionMethod($manager, 'writeManifest');
        $write->setAccessible(true);
        self::assertTrue($write->invoke($manager, $child['restore_id'], $manifest));
        file_put_contents($target . '/one.php', 'live');
        $wpdb->queries = [];
        $result = $manager->restore($child['restore_id'], 7, ['restore_source' => 'local']);
        self::assertNotContains('START TRANSACTION', $wpdb->queries);
        self::assertNotContains('COMMIT', $wpdb->queries);
        self::assertFalse($result['ok']);
        self::assertTrue($result['database']['skipped']);
        self::assertSame('live', file_get_contents($target . '/one.php'));
        self::assertSame([], glob($manager->restoreDirectory() . '/.restore-chain-index-*'));
        self::assertFalse($manager->manualRestoreSummary($child['restore_id'])['ok']);
        self::assertFalse($manager->isolatedRestorePlan($child['restore_id'])['ok']);
        self::assertFalse($manager->recoveryReady($child['restore_id']));
    }

    public function testFilePlanRejectsBlockedDestinationBeforeDatabaseChanges(): void
    {
        [$manager, $target, $wpdb] = $this->restorePlanFixture();
        file_put_contents($target . '/one.php', 'old');
        $first = $manager->create('first');
        unlink($target . '/one.php');
        mkdir($target . '/one.php');
        $wpdb->queries = [];
        $result = $manager->restore($first['restore_id'], 7, ['restore_source' => 'local']);
        self::assertFalse($result['ok']);
        self::assertNotContains('START TRANSACTION', $wpdb->queries);
        self::assertTrue($result['database']['skipped']);
        self::assertDirectoryExists($target . '/one.php');
    }

    public function testIncrementalRestoreWithLimitedOpenFiles(): void
    {
        [$manager, $target, $wpdb] = $this->restorePlanFixture();
        for ($i = 0; $i < 700; ++$i) {
            file_put_contents($target . '/f' . $i . '.json', (string) $i);
        }
        $manager->create('first');
        file_put_contents($target . '/f0.json', 'child');
        $child = $manager->create('second');
        self::assertSame('incremental', $this->restoreManifest($child['path'])['snapshot_mode']);
        $id = $child['restore_id'];
        self::assertCount(700, $manager->isolatedRestorePlan($id)['files']);
        file_put_contents($target . '/f0.json', 'live');
        file_put_contents($target . '/f699.json', 'live');
        $wpdb->queries = [];
        $result = $manager->restore($id, 7, ['restore_source' => 'local']);
        self::assertTrue($result['ok']);
        self::assertContains('COMMIT', $wpdb->queries);
        self::assertSame(700, $result['files_restored']);
        self::assertSame('child', file_get_contents($target . '/f0.json'));
        self::assertSame('699', file_get_contents($target . '/f699.json'));
        self::assertSame([], glob($manager->restoreDirectory() . '/.restore-chain-index-*'));
    }

    public function testUnreadableSubdirectoryCannotPublishAPartialBackup(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        file_put_contents($target . '/one.php', 'visible');
        mkdir($target . '/sub');
        file_put_contents($target . '/sub/two.php', 'required');
        $first = $manager->create('first', [], 7, true, true);
        try {
            chmod($target . '/sub', 0000);
            clearstatcache();
            if (is_readable($target . '/sub')) {
                self::markTestSkipped('Requires a user subject to directory permissions.');
            }
            $result = $manager->create('scheduled_restore_point');
            self::assertSame('failed', $result['status']);
            self::assertStringContainsString('directory', $result['message']);
            self::assertStringContainsString('wp-content/plugins/demo/sub', $result['message']);
            self::assertEmpty($manager->completedLocalManifest($result['restore_id']));
        } finally {
            chmod($target . '/sub', 0700);
        }
        self::assertTrue($manager->recoveryReady($first['restore_id']));
    }

    public function testEmptyCaptureCannotDisplaceTheLastFileBackup(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        file_put_contents($this->baseDir . '/site/index.php', 'original');
        $first = $manager->create('manual', [], 7, true, true);
        self::assertTrue($manager->recoveryReady($first['restore_id']));
        for ($i = 0; $i < 2; ++$i) {
            $empty = $manager->create('scheduled_restore_point');
            self::assertSame(0, $empty['files']);
            self::assertTrue($manager->recoveryReady($first['restore_id']));
        }
        file_put_contents($target . '/one.php', 'new');
        $replacement = $manager->create('scheduled_restore_point', [], 7, true, true);
        self::assertTrue($manager->recoveryReady($replacement['restore_id']));
        self::assertDirectoryDoesNotExist($first['path']);
    }

    /** @dataProvider restoreScopes */
    public function testNarrowerScheduledScopeDoesNotInheritAnEarlierFullRoot(bool $legacy): void
    {
        $root = $this->baseDir . '/scope';
        $storage = new FileStorage($this->baseDir . '/scope-storage');
        $storage->ensure();
        $dir = $root . '/wp-content/plugins/demo';
        mkdir($dir, 0777, true);
        file_put_contents($dir . '/one.php', 'included');
        file_put_contents($root . '/wp-config.php', 'old config');
        file_put_contents($root . '/outside.php', 'old file');
        $settings = new RestorePointSettings(['default_paths' => [$dir]]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $settings);
        $full = $manager->create('manual', [], 7, true, true);
        self::assertTrue($full['ok']);
        file_put_contents($root . '/wp-config.php', 'new config');
        file_put_contents($root . '/outside.php', 'new file');
        $narrow = $manager->create('scheduled_restore_point', [], 7, true);
        if ($legacy) {
            // Simulate a previously signed child that had a broader baseline.
            $manifest = $this->restoreManifest($narrow['path']);
            unset($manifest['capture_scope_sha256']);
            $manifest['snapshot_mode'] = 'incremental';
            $manifest['base_restore_id'] = $full['restore_id'];
            $write = new ReflectionMethod($manager, 'writeManifest');
            $write->setAccessible(true);
            self::assertTrue($write->invoke($manager, $narrow['restore_id'], $manifest));
            $child = $narrow;
        } else {
            self::assertEmpty($this->restoreManifest($narrow['path'])['base_restore_id']);
            $child = $manager->create('scheduled_restore_point', [], 7, true);
            self::assertSame($narrow['restore_id'], $this->restoreManifest($child['path'])['base_restore_id']);
        }
        $plan = $manager->isolatedRestorePlan($child['restore_id']);
        self::assertCount(2, $plan['manifest_chain']);
        self::assertSame(['wp-content/plugins/demo/one.php'], array_column($plan['files'], 'relative_path'));
        file_put_contents($dir . '/one.php', 'changed');
        self::assertTrue($manager->restore($child['restore_id'], 7, ['include_database' => false])['ok']);
        self::assertSame('included', file_get_contents($dir . '/one.php'));
        self::assertSame('new config', file_get_contents($root . '/wp-config.php'));
        self::assertSame('new file', file_get_contents($root . '/outside.php'));
    }

    public function testEqualSizeAndTimestampDoNotHideIncrementalChanges(): void
    {
        $root = $this->baseDir . '/same-time';
        $storage = new FileStorage($this->baseDir . '/same-time-storage');
        $storage->ensure();
        mkdir($root, 0777, true);
        $policy = new RestorePointSettings(['default_paths' => [$root]]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $policy);
        $stamp = time() - 3600;
        foreach (['old', 'new'] as $content) {
            foreach (['options.json', 'code.inc'] as $name) {
                file_put_contents($root . '/' . $name, $content);
                touch($root . '/' . $name, $stamp);
            }
            $point = $manager->create('scheduled_restore_point', [], 7, false);
            self::assertTrue($point['ok']);
        }
        $manifest = $this->restoreManifest($point['path']);
        self::assertSame('incremental', $manifest['snapshot_mode']);
        self::assertSame(2, $manifest['files_count']);
        foreach ($manifest['files'] as $file) {
            self::assertSame(hash('sha256', 'new'), $file['hash']);
        }
        $same = $manager->create('scheduled_restore_point', [], 7, false);
        self::assertSame(0, $this->restoreManifest($same['path'])['files_count']);
    }

    public function testSelectiveRestoreRequiresIdleRecoveryAndAnExclusiveInventoryLock(): void
    {
        $root = $this->baseDir . '/busy';
        $storage = new FileStorage($this->baseDir . '/busy-storage');
        $storage->ensure();
        mkdir($root . '/vault/jobs', 0777, true);
        file_put_contents($root . '/item.php', 'original');
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $id = $manager->create('selected', [$root . '/item.php'], 7, false)['restore_id'];
        $options = ['restore_source' => 'local', 'include_database' => false, 'file_paths' => ['item.php']];
        file_put_contents($root . '/item.php', 'isolated');
        $old = get_option('shieldx_recovery_settings', null);
        update_option('shieldx_recovery_settings', ['vault_dir' => $root . '/vault']);
        try {
            file_put_contents($root . '/vault/jobs/.active', 'active');
            self::assertFalse($manager->restore($id, 7, $options)['ok']);
            unlink($root . '/vault/jobs/.active');
            $blocked = $manager->withRestorePreparation(static function () use ($manager, $id, $options): array {
                return $manager->restore($id, 7, $options);
            });
            self::assertTrue($blocked['busy']);
            self::assertSame('isolated', file_get_contents($root . '/item.php'));
            self::assertTrue($manager->restore($id, 7, $options)['ok']);
            self::assertSame('original', file_get_contents($root . '/item.php'));
        } finally {
            if ($old === null) {
                delete_option('shieldx_recovery_settings');
            } else {
                update_option('shieldx_recovery_settings', $old);
            }
        }
    }

    public function testDirectRestoreVerifiesTheTemporaryFileBeforeRename(): void
    {
        $root = $this->baseDir . '/direct-copy';
        $storage = new FileStorage($this->baseDir . '/copy-storage');
        $storage->ensure();
        mkdir($root, 0777, true);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $source = $root . '/snapshot';
        $target = $root . '/file.php';
        file_put_contents($source, 'changed');
        file_put_contents($target, 'live');
        $method = new ReflectionMethod($manager, 'copyWithTemporaryWrite');
        $method->setAccessible(true);
        $entry = ['hash' => hash('sha256', 'correct'), 'size' => 7];
        self::assertFalse($method->invoke($manager, $source, $target, $entry));
        self::assertSame('live', file_get_contents($target));
        self::assertSame([], glob($root . '/shieldx-restore-*'));
        file_put_contents($source, 'correct');
        self::assertTrue($method->invoke($manager, $source, $target, $entry));
        self::assertSame('correct', file_get_contents($target));
    }

    public function testSelectedRestorePreservesExistingFileModes(): void
    {
        if (DIRECTORY_SEPARATOR !== '/') {
            self::markTestSkipped('Requires POSIX file modes.');
        }
        $root = $this->baseDir . '/modes';
        $storage = new FileStorage($this->baseDir . '/mode-storage');
        $storage->ensure();
        mkdir($root, 0777, true);
        $file = $root . '/test.php';
        file_put_contents($file, 'saved');
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $id = $manager->create('modes', [$file], 7, false)['restore_id'];
        foreach ([0644, 0640, 0600] as $mode) {
            file_put_contents($file, 'changed');
            chmod($file, $mode);
            self::assertTrue($manager->restore($id, 7, ['include_database' => false])['ok']);
            clearstatcache(true, $file);
            self::assertSame($mode, fileperms($file) & 0777);
            self::assertSame('saved', file_get_contents($file));
        }
    }

    /** @dataProvider recreatedFileModes */
    #[\PHPUnit\Framework\Attributes\DataProvider('recreatedFileModes')]
    public function testRestoreRecreatesDeletedFilesWithSafePermissions(string $name, int $mode, bool $recorded, int $expected): void
    {
        if (DIRECTORY_SEPARATOR !== '/') {
            self::markTestSkipped('Requires POSIX file modes.');
        }
        $root = $this->baseDir . '/deleted-modes';
        $storage = new FileStorage($this->baseDir . '/deleted-mode-storage');
        $storage->ensure();
        mkdir($root, 0777, true);
        $file = $root . '/' . $name;
        file_put_contents($file, 'saved');
        chmod($file, $mode);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, new RestorePointSettings(['allow_full_site_snapshots' => true]));
        $created = $manager->create('modes', [$file], 7, false);
        $id = $created['restore_id'];
        if (!$recorded) {
            $manifest = $this->restoreManifest((string) $created['path']);
            unset($manifest['files'][0]['mode']);
            $write = new ReflectionMethod($manager, 'writeManifest');
            if (PHP_VERSION_ID < 80100) {
                $write->setAccessible(true);
            }
            self::assertTrue($write->invoke($manager, $id, $manifest));
        }
        $plan = $manager->isolatedRestorePlan($id);
        self::assertSame($expected, $plan['files'][0]['missing_mode']);
        self::assertSame(0, $plan['files'][0]['mode'], 'An existing file keeps its live permissions.');
        unlink($file);
        self::assertTrue($manager->restore($id, 7, ['include_database' => false])['ok']);
        clearstatcache(true, $file);
        self::assertSame($expected, fileperms($file) & 07777);
    }

    public static function recreatedFileModes(): array
    {
        return [
            'readable image' => ['photo.php', 0644, true, 0644],
            'group file' => ['shared.php', 0640, true, 0640],
            'unsafe bits are dropped' => ['open.php', 06777, true, 0775],
            'private configuration stays private' => ['wp-config.php', 0600, true, 0600],
            'older point' => ['old.php', 0644, false, 0644],
            'older point with configuration' => ['wp-config.php', 0644, false, 0600],
        ];
    }

    public function testRestorePointNamesTheLinksItDidNotFollow(): void
    {
        $root = $this->baseDir . '/linked-site';
        $storage = new FileStorage($this->baseDir . '/linked-storage');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        mkdir($this->baseDir . '/shared', 0777, true);
        file_put_contents($root . '/wp-content/plugins/demo/demo.php', '<?php');
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $created = $manager->create('links', [$root . '/wp-content'], 7, false);
        self::assertSame('Restore point created.', $created['message']);
        self::assertSame(0, $manager->details($created['restore_id'])['skipped_links_count']);

        if (!@symlink($this->baseDir . '/shared', $root . '/wp-content/uploads') || !@symlink($this->baseDir . '/shared', $root . '/wp-content/mu-plugins')) {
            self::markTestSkipped('Symlinks are not available in this environment.');
        }
        foreach ([[$root . '/wp-content'], [$root . '/wp-content/uploads', $root . '/wp-content/mu-plugins']] as $paths) {
            $created = $manager->create('links', $paths, 7, false);
            self::assertTrue($created['ok']);
            self::assertStringContainsString('2 symbolic links were not followed', $created['message']);
            $detail = $manager->details($created['restore_id']);
            self::assertSame(2, $detail['skipped_links_count']);
            self::assertEqualsCanonicalizing(['wp-content/uploads', 'wp-content/mu-plugins'], $detail['skipped_links']);
        }
    }

    public function testSiteRootDoesNotDependOnTheRequestType(): void
    {
        $core = rtrim(str_replace('\\', '/', ABSPATH), '/');
        $folder = basename($core);
        $script = $_SERVER['SCRIPT_FILENAME'] ?? '';
        foreach ([
            ['http://example.test', 'http://example.test', '/srv/wp-cron.php', $core],
            ['http://example.test/blog', 'http://example.test/blog', '/srv/wp-cron.php', $core],
            ['http://example.test', 'https://example.test/' . $folder . '/', '/srv/other.php', dirname($core)],
            ['http://example.test/sub', 'http://example.test/sub/' . $folder, '', dirname($core)],
            ['http://example.test', 'http://example.test/alias', '/srv/site/alias/wp-cron.php', '/srv/site'],
            ['http://example.test', 'http://example.test/alias', '/usr/bin/wp', $core],
        ] as [$home, $site, $running, $expected]) {
            $GLOBALS['shieldx_test_options']['home'] = $home;
            $GLOBALS['shieldx_test_options']['siteurl'] = $site;
            $_SERVER['SCRIPT_FILENAME'] = $running;
            self::assertSame($expected, \ShieldX\Support\WordPressPaths::siteRoot(), $home . ' ' . $site);
        }
        $_SERVER['SCRIPT_FILENAME'] = $script;
        unset($GLOBALS['shieldx_test_options']['home'], $GLOBALS['shieldx_test_options']['siteurl']);
    }

    /** A point saved relative to another folder would overwrite the wrong files. */
    public function testRestoreRefusesFilesSavedRelativeToAnotherFolder(): void
    {
        $root = $this->baseDir . '/own-folder';
        $storage = new FileStorage($this->baseDir . '/own-folder-storage');
        $storage->ensure();
        mkdir($root . '/wp', 0777, true);
        file_put_contents($root . '/index.php', 'site');
        file_put_contents($root . '/wp/index.php', 'core');
        $wpdb = new MaintenanceFakeWpdb();
        $database = new DatabaseBackupManager($wpdb, $storage);
        $manager = new RestorePointManager($storage, $database, $root);
        $inner = new RestorePointManager($storage, $database, $root . '/wp');

        $wrong = $inner->create('folder', [$root . '/wp/index.php'], 7, true)['restore_id'];
        $wpdb->queries = [];
        $result = $manager->restore($wrong, 7, []);
        self::assertFalse($result['ok']);
        self::assertSame(['restore_root'], $result['file_errors']);
        self::assertSame([], $wpdb->queries);
        self::assertSame('site', file_get_contents($root . '/index.php'));
        self::assertSame(['restore_root'], $manager->isolatedRestorePlan($wrong)['file_errors']);
        self::assertSame(['restore_root'], $manager->manualRestoreSummary($wrong)['file_errors']);
        self::assertSame(['restore_root'], $manager->progressiveRestoreBatchPlan($wrong)['file_errors']);
        self::assertTrue($manager->restore($wrong, 7, ['include_files' => false])['ok'], 'Its database remains restorable.');

        // Controls: the same folder, and a site that moved to an unrelated path.
        $created = $manager->create('folder', [$root . '/index.php'], 7, false);
        file_put_contents($root . '/index.php', 'changed');
        self::assertTrue($manager->restore($created['restore_id'], 7, ['include_database' => false])['ok']);
        self::assertSame('site', file_get_contents($root . '/index.php'));
        rename($root, $this->baseDir . '/moved');
        file_put_contents($this->baseDir . '/moved/index.php', 'changed');
        $moved = new RestorePointManager($storage, $database, $this->baseDir . '/moved');
        self::assertTrue($moved->restore($created['restore_id'], 7, ['include_database' => false])['ok']);
        self::assertSame('site', file_get_contents($this->baseDir . '/moved/index.php'));

        $mixes = new ReflectionMethod($manager, 'manifestMixesRoots');
        if (PHP_VERSION_ID < 80100) {
            $mixes->setAccessible(true);
        }
        mkdir($this->baseDir . '/moved/wp/wp-admin');
        foreach ([['wp/wp-admin/a.php', false], ['wp-admin/a.php', true], ['index.php', false]] as [$path, $expected]) {
            $manifest = ['site_url' => function_exists('site_url') ? site_url() : '', 'files' => [['relative_path' => $path, 'existed' => true]]];
            self::assertSame($expected, $mixes->invoke($moved, $manifest, $this->baseDir . '/moved', $this->baseDir . '/moved/wp'));
        }
    }

    /** A linked WordPress folder gives a web request and the command line different, unrelated roots. */
    public function testRestoreRefusesTheRootOfTheOtherRequestTypeInBothDirections(): void
    {
        $core = rtrim(str_replace('\\', '/', (string) realpath(ABSPATH)), '/');
        $web = $this->baseDir . '/linked-web';
        mkdir($web . '/plain/alias', 0777, true);
        if (!@symlink($core, $web . '/alias')) {
            self::markTestSkipped('Symbolic links are not available.');
        }
        $storage = new FileStorage($this->baseDir . '/linked-storage');
        $storage->ensure();
        $database = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $check = new ReflectionMethod(RestorePointManager::class, 'restoreRootError');
        if (PHP_VERSION_ID < 80100) {
            $check->setAccessible(true);
        }
        $GLOBALS['shieldx_test_options']['home'] = 'http://example.test';
        $GLOBALS['shieldx_test_options']['siteurl'] = 'http://example.test/alias';
        try {
            foreach ([
                'command line point in a web request' => [$web, $core, false],
                'web point on the command line' => [$core, $web, false],
                'same web root' => [$web, $web, true],
                'same command line root' => [$core, $core, true],
                'site moved from another path' => [$web, '/srv/earlier/site', true],
                'folder with its own copy' => [$core, $web . '/plain', true],
            ] as $case => [$root, $saved, $allowed]) {
                $error = $check->invoke(new RestorePointManager($storage, $database, $root), [['root' => $saved, 'root_checked' => true]]);
                self::assertSame($allowed, $error === '', $case);
            }
        } finally {
            unset($GLOBALS['shieldx_test_options']['home'], $GLOBALS['shieldx_test_options']['siteurl']);
            @unlink($web . '/alias') || @rmdir($web . '/alias');
        }
    }

    public function testIsolatedPlanNamesTheWordPressFolder(): void
    {
        $root = $this->baseDir . '/core-plan';
        mkdir($root, 0777, true);
        file_put_contents($root . '/index.php', 'x');
        $storage = new FileStorage($this->baseDir . '/core-plan-storage');
        $storage->ensure();
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $plan = $manager->isolatedRestorePlan($manager->create('core', [$root . '/index.php'], 7, false)['restore_id']);
        self::assertSame(rtrim(str_replace('\\', '/', ABSPATH), '/'), $plan['core_root']);
        self::assertSame(str_replace('\\', '/', $root), $plan['site_root']);
    }

    public function testRestorePointStopsWhenItsFolderChangesBetweenBatches(): void
    {
        $root = $this->baseDir . '/changing-root';
        $storage = new FileStorage($this->baseDir . '/changing-storage');
        $storage->ensure();
        mkdir($root . '/wp', 0777, true);
        file_put_contents($root . '/wp/index.php', 'core');
        $database = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        foreach ([[$root, 'failed'], [$root . '/wp', 'completed']] as [$next, $status]) {
            $job = (new RestorePointManager($storage, $database, $root . '/wp'))->startProgressiveCreate('folder', [$root . '/wp'], 7, false);
            $job = (new RestorePointManager($storage, $database, $next))->runProgressiveCreateBatch($job['restore_id']);
            self::assertSame($status, $job['status']);
        }
    }

    public function testIsolatedPlanLeavesRuntimeLogsAlone(): void
    {
        $root = $this->baseDir . '/log-plan';
        $storage = new FileStorage($this->baseDir . '/log-plan-storage');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        foreach (['error_log', 'wp-content/debug.log', 'wp-content/plugins/demo/error_log', 'wp-content/plugins/demo/error_log.php', 'wp-content/plugins/demo/history.log'] as $file) {
            file_put_contents($root . '/' . $file, 'x');
        }
        $types = new FileTypeSettings([FileTypeSettings::CONTEXT_BACKUP => array_keys(FileTypeSettings::labels())]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, null, $types);
        $id = $manager->create('logs', [$root], 7, false)['restore_id'];
        $paths = array_column($manager->isolatedRestorePlan($id)['files'], 'relative_path');
        self::assertEqualsCanonicalizing(['wp-content/plugins/demo/error_log.php', 'wp-content/plugins/demo/history.log'], $paths);
        self::assertCount(5, $manager->details($id)['files'], 'The logs stay in the backup.');
    }

    public function testSelectiveLocalRestoreDoesNotRequireUnrelatedSnapshots(): void
    {
        $root = $this->baseDir . '/selective-local';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        $dir = $root . '/wp-content/plugins/demo';
        mkdir($dir, 0777, true);
        file_put_contents($dir . '/a.php', 'original');
        file_put_contents($dir . '/b.php', 'unrelated');
        $wpdb = new MaintenanceFakeWpdb();
        $db = new DatabaseBackupManager($wpdb, $storage);
        $manager = new RestorePointManager($storage, $db, $root);
        $point = $manager->create('selected', [$dir . '/a.php', $dir . '/b.php'], 7, true);
        self::assertTrue($point['ok']);
        $id = $point['restore_id'];
        $files = array_column($this->restoreManifest($point['path'])['files'], null, 'relative_path');
        $a = 'wp-content/plugins/demo/a.php';
        $b = 'wp-content/plugins/demo/b.php';
        unlink($point['path'] . '/files/' . $files[$b]['backup_path']);
        file_put_contents($dir . '/a.php', 'changed');
        $options = ['restore_source' => 'local', 'include_database' => false];
        self::assertFalse($manager->restore($id, 7, $options)['ok']);
        self::assertFalse($manager->restore($id, 7, $options + ['file_paths' => [$a, $b]])['ok']);
        self::assertSame('changed', file_get_contents($dir . '/a.php'));
        self::assertTrue($manager->restore($id, 7, $options + ['file_paths' => [$a]])['ok']);
        self::assertSame('original', file_get_contents($dir . '/a.php'));
        $tables = ['restore_source' => 'local', 'include_files' => false, 'table_names' => ['wp_options']];
        self::assertTrue($manager->restore($id, 7, $tables)['ok']);
        $wpdb->restoreEngine = 'MyISAM';
        $wpdb->queries = [];
        self::assertFalse($manager->restore($id, 7, $tables)['ok']);
        self::assertNotContains('START TRANSACTION', $wpdb->queries);
        self::assertNotContains('DELETE FROM %i /*ARGS:["wp_options"]*/', $wpdb->queries);
    }

    public function testMissingRestoreDirectoryCanReleaseOnlyAnInactiveBlockedTransfer(): void
    {
        $points = $this->checkpointFixtures()[1][2];
        $runner = new ScheduledRestorePointRunner($points, new ScheduledRestorePointSettings());
        $id = 'restore-20261216-010203-' . str_repeat('b', 32);
        $hook = ScheduledRestorePointRunner::HOOK;
        $queue = \ShieldX\Maintenance\ScheduledTransferQueue::class;
        self::assertTrue($queue::captured($hook, $id, [
            'remote_status' => 'failed', 'transfer_blocked' => true, 'database_backup_id' => 'linked',
        ]));
        update_option(ScheduledRestorePointRunner::PROGRESS_OPTION, ['restore_id' => $id]);
        self::assertFalse($runner->cancelBlockedUpload($id)['ok']);
        delete_option(ScheduledRestorePointRunner::PROGRESS_OPTION);
        self::assertTrue($runner->cancelBlockedUpload($id)['ok']);
        self::assertArrayNotHasKey($id, $queue::pending($hook));
    }

    public function testBlockedUploadRemainsProtectedUntilCanceledWithoutDeletingFiles(): void
    {
        $root = $this->baseDir . '/blocked-transfer';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        file_put_contents($root . '/index.php', 'content');
        $points = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $point = $points->create('blocked-upload', [$root . '/index.php'], 7, false);
        self::assertTrue($point['ok']);
        $hook = ScheduledRestorePointRunner::HOOK;
        $id = $point['restore_id'];
        $runner = new ScheduledRestorePointRunner($points, new ScheduledRestorePointSettings());
        $queue = \ShieldX\Maintenance\ScheduledTransferQueue::class;
        $mode = \ShieldX\Maintenance\BackupStorageSettings::fromWordPress();
        $previous = $mode->mode();
        self::assertTrue($mode->save(['mode' => 'google']));
        $failure = ['remote_status' => 'failed', 'destination' => $queue::captureDestination()];
        self::assertFalse($queue::damaged($failure + ['due' => time() + 900]));
        self::assertTrue($queue::captured($hook, $id, $failure));
        self::assertFalse($runner->cancelBlockedUpload($id)['ok']);
        self::assertTrue($queue::captured($hook, $id, $failure + ['transfer_blocked' => true]));
        self::assertTrue($queue::pending($hook)[$id]['blocked']);
        self::assertArrayNotHasKey('due', $queue::pending($hook)[$id]);
        self::assertFalse($points->deleteById($id)['ok']);
        self::assertTrue($runner->cancelBlockedUpload($id)['ok']);
        self::assertArrayNotHasKey($id, $queue::pending($hook));
        self::assertFileExists($storage->restoreManifest($point['path']));
        self::assertFalse($runner->cancelBlockedUpload($id)['ok']);
        self::assertTrue($points->deleteById($id)['ok']);
        self::assertTrue($mode->save(['mode' => $previous]));
    }

    public function testRestorePointCanRestoreSelectedFilesAndTablesOnly(): void
    {
        $root = $this->baseDir . '/wordpress';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        file_put_contents($root . '/wp-config.php', 'original config');
        file_put_contents($root . '/wp-content/plugins/demo/demo.php', 'original plugin');

        $wpdb = new MaintenanceFakeWpdb();
        $manager = new RestorePointManager($storage, new DatabaseBackupManager($wpdb, $storage), $root, new RestorePointSettings([
            'allow_full_site_snapshots' => true,
        ]));
        $created = $manager->create('unit-test', [
            $root . '/wp-config.php',
            $root . '/wp-content/plugins/demo/demo.php',
        ], 7, true);
        self::assertTrue($created['ok']);

        file_put_contents($root . '/wp-config.php', 'changed config');
        file_put_contents($root . '/wp-content/plugins/demo/demo.php', 'changed plugin');

        $restored = $manager->restore((string) $created['restore_id'], 7, [
            'file_paths' => ['wp-config.php'],
            'include_database' => true,
            'table_names' => ['wp_options'],
        ]);

        self::assertTrue($restored['ok']);
        self::assertSame(1, $restored['files_restored']);
        self::assertSame(1, $restored['files_skipped']);
        self::assertSame('original config', file_get_contents($root . '/wp-config.php'));
        self::assertSame('changed plugin', file_get_contents($root . '/wp-content/plugins/demo/demo.php'));
        self::assertSame(1, $restored['database']['tables']);
        self::assertContains('START TRANSACTION', $wpdb->queries);
        self::assertContains('DELETE FROM %i /*ARGS:["wp_options"]*/', $wpdb->queries);
        self::assertContains('COMMIT', $wpdb->queries);
        self::assertNotContains('DELETE FROM %i /*ARGS:["wp_posts"]*/', $wpdb->queries);
        self::assertSame(['wp_options'], array_values(array_unique(array_map(static function (array $insert): string {
            return (string) $insert['table'];
        }, $wpdb->inserted))));
    }

    public function testRestorePointSkipsActiveShieldXPluginFiles(): void
    {
        $root = $this->baseDir . '/wordpress-self-restore';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/xerotact-shield-x-security/includes/Admin', 0777, true);
        file_put_contents($root . '/wp-config.php', 'original config');
        file_put_contents($root . '/wp-content/plugins/xerotact-shield-x-security/includes/Admin/AdminPage.php', 'original plugin code');

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, new RestorePointSettings([
            'allow_full_site_snapshots' => true,
        ]));
        $created = $manager->create('unit-test', [
            $root . '/wp-config.php',
            $root . '/wp-content/plugins/xerotact-shield-x-security/includes/Admin/AdminPage.php',
        ], 7, false);
        self::assertTrue($created['ok']);

        file_put_contents($root . '/wp-config.php', 'changed config');
        file_put_contents($root . '/wp-content/plugins/xerotact-shield-x-security/includes/Admin/AdminPage.php', 'current plugin code');

        $restored = $manager->restore((string) $created['restore_id'], 7);
        $manifest = $this->restoreManifest((string) $created['path']);

        self::assertTrue($restored['ok']);
        self::assertSame(1, $restored['files_restored']);
        self::assertSame(1, $restored['files_skipped']);
        self::assertSame(1, $restored['protected_files_skipped']);
        self::assertSame('original config', file_get_contents($root . '/wp-config.php'));
        self::assertSame('current plugin code', file_get_contents($root . '/wp-content/plugins/xerotact-shield-x-security/includes/Admin/AdminPage.php'));
        self::assertSame(['wp-content/plugins/xerotact-shield-x-security/includes/Admin/AdminPage.php'], $manifest['last_restore_protected_paths']);
    }

    public function testManualFullRestorePreflightAndRestorePreserveControlPaths(): void
    {
        $root = $this->baseDir . '/wordpress-manual-full-restore';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        mkdir($root . '/wp-content/plugins/xerotact-shield-x-security/includes/Admin', 0777, true);
        file_put_contents($root . '/wp-config.php', 'original config');
        file_put_contents($root . '/wp-content/plugins/demo/demo.php', 'original plugin');
        file_put_contents($root . '/wp-content/plugins/xerotact-shield-x-security/includes/Admin/AdminPage.php', 'original shieldx');

        $wpdb = new MaintenanceFakeWpdb();
        $manager = new RestorePointManager($storage, new DatabaseBackupManager($wpdb, $storage), $root, new RestorePointSettings([
            'allow_full_site_snapshots' => true,
        ]));
        $created = $manager->create('manual-full', [
            $root . '/wp-config.php',
            $root . '/wp-content/plugins/demo/demo.php',
            $root . '/wp-content/plugins/xerotact-shield-x-security/includes/Admin/AdminPage.php',
        ], 7, true);
        self::assertTrue($created['ok']);

        $summary = $manager->manualRestoreSummary((string) $created['restore_id']);
        self::assertTrue($summary['ok']);
        self::assertSame(2, $summary['files_total']);
        self::assertSame(1, $summary['protected_files']);
        self::assertTrue($summary['database']['included']);
        self::assertGreaterThan(0, $summary['database']['tables']);

        file_put_contents($root . '/wp-config.php', 'changed config');
        unlink($root . '/wp-content/plugins/demo/demo.php');
        file_put_contents($root . '/wp-content/plugins/xerotact-shield-x-security/includes/Admin/AdminPage.php', 'current shieldx');

        $restored = $manager->restoreManualFullSite((string) $created['restore_id'], 7);

        self::assertTrue($restored['ok']);
        self::assertSame('original config', file_get_contents($root . '/wp-config.php'));
        self::assertSame('original plugin', file_get_contents($root . '/wp-content/plugins/demo/demo.php'));
        self::assertSame('current shieldx', file_get_contents($root . '/wp-content/plugins/xerotact-shield-x-security/includes/Admin/AdminPage.php'));
        self::assertSame(1, $restored['protected_files_skipped']);
        self::assertNotEmpty($wpdb->inserted);
    }

    public function testSetupScopeIsNeverTreatedAsFullOrGenericRestore(): void
    {
        $root = $this->baseDir . '/wordpress-setup-scoped-restore';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        $target = $root . '/wp-content/plugins/demo/demo.php';
        file_put_contents($target, 'before');
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $created = $manager->create('setup-normal', [$target], 7, false);
        self::assertTrue($created['ok']);
        $manifest = $this->restoreManifest((string) $created['path']);
        $manifest['snapshot_scope'] = 'setup_changes';
        $writeManifest = new \ReflectionMethod(RestorePointManager::class, 'writeManifest');
        if (PHP_VERSION_ID < 80100) {
            $writeManifest->setAccessible(true);
        }
        self::assertTrue($writeManifest->invoke($manager, (string) $created['restore_id'], $manifest));
        file_put_contents($target, 'after');
        self::assertFalse($manager->restore((string) $created['restore_id'])['ok']);
        self::assertFalse($manager->manualRestoreSummary((string) $created['restore_id'])['ok']);
        self::assertFalse($manager->isolatedRestorePlan((string) $created['restore_id'])['ok']);
        self::assertSame('after', file_get_contents($target));
    }

    public function testManualFullRestorePreflightRejectsMissingOrTruncatedDatabaseBackup(): void
    {
        $root = $this->baseDir . '/wordpress-manual-full-database-preflight';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        file_put_contents($root . '/wp-content/plugins/demo/demo.php', 'original plugin');

        $databaseBackups = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $manager = new RestorePointManager($storage, $databaseBackups, $root, new RestorePointSettings([
            'allow_full_site_snapshots' => true,
        ]));
        $missingDatabase = $manager->create('manual-no-database', [$root . '/wp-content/plugins/demo/demo.php'], 7, false);
        self::assertTrue($missingDatabase['ok']);

        $missingSummary = $manager->manualRestoreSummary((string) $missingDatabase['restore_id']);
        self::assertFalse($missingSummary['ok']);
        self::assertStringContainsString('requires the complete database backup', (string) $missingSummary['message']);

        $complete = $manager->create('manual-truncated-database', [$root . '/wp-content/plugins/demo/demo.php'], 7, true);
        self::assertTrue($complete['ok']);
        $databaseBackup = $databaseBackups->backupById((string) $complete['database_backup_id']);
        self::assertIsArray($databaseBackup);
        $payload = $this->readDatabaseBackupPayload((string) $databaseBackup['_path']);
        $payload['tables'][0]['truncated'] = true;
        $this->resignDatabaseBackupPayload($databaseBackups, $payload);
        $this->writeDatabaseBackupPayload((string) $databaseBackup['_path'], $payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);

        $truncatedSummary = $manager->manualRestoreSummary((string) $complete['restore_id']);
        self::assertFalse($truncatedSummary['ok']);
        self::assertStringContainsString('unavailable or truncated', (string) $truncatedSummary['message']);
    }

    public function testManualFullRestorePreflightRejectsTruncatedManifest(): void
    {
        $root = $this->baseDir . '/wordpress-manual-full-manifest-preflight';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        file_put_contents($root . '/wp-content/plugins/demo/demo.php', 'original plugin');

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, new RestorePointSettings([
            'allow_full_site_snapshots' => true,
        ]));
        $created = $manager->create('manual-truncated-manifest', [$root . '/wp-content/plugins/demo/demo.php'], 7, true);
        self::assertTrue($created['ok']);

        $manifest = $this->restoreManifest((string) $created['path']);
        $manifest['truncated'] = true;
        $writeManifest = new ReflectionMethod(RestorePointManager::class, 'writeManifest');
        if (PHP_VERSION_ID < 80100) {
            $writeManifest->setAccessible(true);
        }
        $writeManifest->invoke($manager, (string) $created['restore_id'], $manifest);

        $summary = $manager->manualRestoreSummary((string) $created['restore_id']);

        self::assertFalse($summary['ok']);
        self::assertStringContainsString('integrity verification or were truncated', (string) $summary['message']);
    }

    public function testRestorePointLocalSourceDoesNotFallbackWhenLocalFilesAreMissing(): void
    {
        $root = $this->baseDir . '/wordpress-local-source';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        file_put_contents($root . '/wp-config.php', 'original config');

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, new RestorePointSettings([
            'allow_full_site_snapshots' => true,
        ]));
        $created = $manager->create('unit-test', [$root . '/wp-config.php'], 7, false);
        self::assertTrue($created['ok']);

        $this->removeDirectory($storage->baseDir() . '/restore-points/' . (string) $created['restore_id']);
        file_put_contents($root . '/wp-config.php', 'changed config');

        $restored = $manager->restore((string) $created['restore_id'], 7, [
            'restore_source' => 'local',
        ]);

        self::assertFalse($restored['ok']);
        self::assertSame('changed config', file_get_contents($root . '/wp-config.php'));
    }

    public function testManualRestoreLocalSourceRequiresTheDatabaseBackupToBeLocal(): void
    {
        $root = $this->baseDir . '/wordpress-manual-local-database-source';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        file_put_contents($root . '/wp-content/plugins/demo/demo.php', 'original plugin');

        $databaseBackups = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $manager = new RestorePointManager($storage, $databaseBackups, $root, new RestorePointSettings([
            'allow_full_site_snapshots' => true,
        ]));
        $created = $manager->create('manual-local-database', [$root . '/wp-content/plugins/demo/demo.php'], 7, true);
        self::assertTrue($created['ok']);

        $backup = $databaseBackups->backupById((string) $created['database_backup_id']);
        self::assertIsArray($backup);
        self::assertTrue(unlink((string) $backup['_path']));

        $summary = $manager->manualRestoreSummary((string) $created['restore_id'], 'local');

        self::assertFalse($summary['ok']);
        self::assertSame('Local restore point integrity verification failed.', $summary['message']);
    }

    public function testRestorePointTargetMatchingIsPathSegmentAware(): void
    {
        $root = $this->baseDir . '/wordpress';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-admin', 0777, true);
        mkdir($root . '/wp-admin2', 0777, true);
        file_put_contents($root . '/wp-admin/admin.php', 'real admin');
        file_put_contents($root . '/wp-admin2/backdoor.php', 'sibling directory');

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $created = $manager->create('segment-check', [$root . '/wp-admin'], 7, false);
        $manifest = $this->restoreManifest((string) $created['path']);
        $paths = array_map(static function (array $file): string {
            return (string) ($file['relative_path'] ?? '');
        }, (array) $manifest['files']);

        self::assertTrue($created['ok']);
        self::assertSame(['wp-admin/admin.php'], $paths);
    }

    public function testProgressiveRestorePointCompletionReturnsLocalResultForSeparateUpload(): void
    {
        $root = $this->baseDir . '/wordpress-progressive';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        if (!is_dir($root)) {
            mkdir($root, 0777, true);
        }
        file_put_contents($root . '/wp-config.php', 'stable config');

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, new RestorePointSettings([
            'allow_full_site_snapshots' => true,
        ]));
        $started = $manager->startProgressiveCreate('manual', [$root . '/wp-config.php'], 7, false);
        self::assertTrue($started['ok']);

        $completed = $manager->runProgressiveCreateBatch((string) $started['restore_id'], 10, 2);
        self::assertSame('completed', $completed['status']);
        self::assertSame('restore_point', $completed['type']);
        self::assertFileExists((string) $completed['path'] . '/manifest.json');

        $local = $manager->localRestorePointResult((string) $completed['restore_id']);
        self::assertTrue($local['ok']);
        self::assertSame($completed['restore_id'], $local['restore_id']);
        self::assertSame($completed['path'], $local['path']);
        self::assertSame('completed', $local['status']);
    }

    public function testCompletedRestorePointRecoveryRequiresAuthenticatedCompleteEvidence(): void
    {
        $root = $this->baseDir . '/wordpress-recovered-point';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        file_put_contents($root . '/wp-config.php', 'stable config');
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $started = $manager->startProgressiveCreate('setup', [$root . '/wp-config.php'], 7, false);
        $completed = $manager->runProgressiveCreateBatch((string) $started['restore_id'], 10, 2);
        $restoreId = (string) $completed['restore_id'];
        $manifestPath = (string) $completed['path'] . '/manifest.json';
        $manifest = $this->restoreManifest((string) $completed['path']);

        self::assertSame('completed', $manager->recoverCompletedProgressiveCreate($restoreId)['status']);
        self::assertFalse($manager->recoverCompletedProgressiveCreate($restoreId, true)['ok']);

        $sign = new ReflectionMethod(RestorePointManager::class, 'manifestHmac');
        @$sign->setAccessible(true);
        $writeManifest = static function (array $value) use ($sign, $manager, $manifestPath): void {
            $value['manifest_hmac'] = $sign->invoke($manager, $value);
            file_put_contents($manifestPath, wp_json_encode($value));
        };

        $truncated = $manifest;
        $truncated['truncated'] = true;
        $writeManifest($truncated);
        self::assertFalse($manager->recoverCompletedProgressiveCreate($restoreId)['ok']);

        $withDatabase = $manifest;
        $withDatabase['include_database'] = true;
        $withDatabase['database_backup'] = ['ok' => true, 'backup_id' => 'db-20261121-120000-0123456789abcdef0123456789abcdef'];
        $writeManifest($withDatabase);
        self::assertFalse($manager->recoverCompletedProgressiveCreate($restoreId, true)['ok']);

        $backupDirectory = $storage->baseDir() . '/db-backups';
        if (!is_dir($backupDirectory)) {
            mkdir($backupDirectory, 0777, true);
        }
        $archive = $backupDirectory . '/' . $withDatabase['database_backup']['backup_id'] . '.zip';
        file_put_contents($archive, 'archive');
        self::assertFalse($manager->localRestorePointResult($restoreId)['ok']);
        self::assertFalse($manager->recoverCompletedProgressiveCreate($restoreId, true)['ok']);
        $valid = (new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage))->create([], 0, false);
        $withDatabase['database_backup']['backup_id'] = $valid['backup_id'];
        $writeManifest($withDatabase);
        self::assertSame('completed', $manager->recoverCompletedProgressiveCreate($restoreId, true)['status']);

        $withDatabase['database_backup']['ok'] = false;
        $writeManifest($withDatabase);
        self::assertFalse($manager->recoverCompletedProgressiveCreate($restoreId, true)['ok']);

        $withDatabase['database_backup'] = ['ok' => true, 'backup_id' => '../invalid'];
        $writeManifest($withDatabase);
        self::assertFalse($manager->recoverCompletedProgressiveCreate($restoreId, true)['ok']);

        $wrongId = $manifest;
        $wrongId['restore_id'] = 'restore-20261121-120000-0123456789abcdef0123456789abcdef';
        $writeManifest($wrongId);
        self::assertFalse($manager->recoverCompletedProgressiveCreate($restoreId)['ok']);

        file_put_contents($manifestPath, '{"restore_id":"tampered"}');
        self::assertFalse($manager->recoverCompletedProgressiveCreate($restoreId)['ok']);
    }

    public function testProgressiveRestorePointCanForceFullSnapshotAfterBaseline(): void
    {
        $root = $this->baseDir . '/wordpress-progressive-full';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        if (!is_dir($root . '/wp-content/plugins/demo')) {
            mkdir($root . '/wp-content/plugins/demo', 0777, true);
        }
        file_put_contents($root . '/wp-config.php', 'stable config');
        file_put_contents($root . '/wp-content/plugins/demo/one.php', 'original one');

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, new RestorePointSettings([
            'allow_full_site_snapshots' => true,
            'default_paths' => [$root],
            'include_database' => false,
        ]));
        $baseline = $manager->create('baseline', [], 7, false);
        self::assertTrue($baseline['ok']);

        sleep(1);
        file_put_contents($root . '/wp-content/plugins/demo/one.php', 'changed one');
        file_put_contents($root . '/wp-content/plugins/demo/two.php', 'new two');

        $started = $manager->startProgressiveCreate('manual-full', [], 7, false, true);
        self::assertTrue($started['ok']);

        $completed = $started;
        for ($i = 0; $i < 10 && (string) ($completed['status'] ?? '') !== 'completed'; $i++) {
            $completed = $manager->runProgressiveCreateBatch((string) $started['restore_id'], 10, 2);
        }

        self::assertSame('completed', $completed['status']);
        $manifest = $this->restoreManifest((string) $completed['path']);
        self::assertSame('full', $manifest['snapshot_mode']);
        self::assertSame('', $manifest['base_restore_id']);
        self::assertSame(3, $manifest['hash_checks_count']);
    }

    public function testProgressiveFullRestorePointReturnsPreparationBeforeDatabaseDiscovery(): void
    {
        $root = $this->baseDir . '/wordpress-progressive-full-database-preparing';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        file_put_contents($root . '/wp-config.php', 'stable config');

        $manager = new RestorePointManager(
            $storage,
            new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage),
            $root,
            new RestorePointSettings([
                'allow_full_site_snapshots' => true,
                'default_paths' => [$root],
                'include_database' => true,
            ])
        );

        $started = $manager->startProgressiveCreate('manual_full', [], 7, true, true);

        self::assertTrue($started['ok']);
        self::assertSame('running', $started['status']);
        self::assertTrue($started['indeterminate']);
        self::assertSame('Preparing the complete database export before files are captured.', $started['stage_label']);
        self::assertSame('Database', $started['percent_label']);
        self::assertSame('Starting', $started['percent_value_label']);
        self::assertSame('Preparing database export', $started['files_label']);
        self::assertSame('Queued', $started['batches_label']);
        self::assertStringContainsString('preparing the complete database export', $started['scope_label']);

        $databaseReady = $manager->runProgressiveCreateBatch((string) $started['restore_id'], 10, 2);

        self::assertTrue($databaseReady['ok']);
        self::assertSame('running', $databaseReady['status']);
        self::assertTrue($databaseReady['indeterminate']);
        self::assertSame('Exporting database tables before files are captured.', $databaseReady['stage_label']);
        self::assertSame('Tables', $databaseReady['files_metric_label']);
        self::assertSame('Working', $databaseReady['percent_value_label']);
        self::assertSame('Rows', $databaseReady['batches_metric_label']);
        self::assertGreaterThan(0, $databaseReady['files_total']);
        self::assertStringContainsString('Database backup:', $databaseReady['scope_label']);
    }

    public function testProgressiveFullRestorePointUsesCompleteDatabaseExport(): void
    {
        $root = $this->baseDir . '/wordpress-progressive-full-database';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        file_put_contents($root . '/wp-config.php', 'stable config');

        $wpdb = new MaintenanceFakeWpdb();
        $wpdb->backupRows = [
            ['option_id' => 1, 'option_name' => 'siteurl', 'option_value' => 'http://example.test', 'autoload' => 'yes'],
            ['option_id' => 2, 'option_name' => 'home', 'option_value' => 'http://example.test', 'autoload' => 'yes'],
        ];
        $databaseBackups = new DatabaseBackupManager($wpdb, $storage);
        $manager = new RestorePointManager($storage, $databaseBackups, $root, new RestorePointSettings([
            'allow_full_site_snapshots' => true,
            'default_paths' => [$root],
            'include_database' => true,
        ]));

        $started = $manager->startProgressiveCreate('manual_full', [], 7, true, true);
        $completed = $started;
        for ($i = 0; $i < 10 && (string) ($completed['status'] ?? '') !== 'completed'; $i++) {
            $completed = $manager->runProgressiveCreateBatch((string) $started['restore_id'], 10, 2);
        }

        self::assertSame('completed', $completed['status']);
        $manifest = $this->restoreManifest((string) $completed['path']);
        self::assertSame(0, $manifest['database_backup']['warning_count']);

        $databaseBackup = $databaseBackups->backupById((string) $manifest['database_backup']['backup_id']);
        self::assertIsArray($databaseBackup);
        $payload = $this->readDatabaseBackupPayload((string) $databaseBackup['_path']);
        self::assertSame('complete', $payload['row_export_mode']);
        self::assertSame(0, $payload['max_rows_per_table']);
        self::assertCount(2, $payload['tables'][0]['rows']);
        self::assertFalse($payload['tables'][0]['truncated']);
    }

    public function testRecoveryAndIncrementalCaptureRejectDamagedAncestors(): void
    {
        $root = $this->baseDir . '/wordpress-verified-baseline';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        $target = $root . '/wp-content/plugins/demo';
        mkdir($target, 0777, true);
        $settings = new RestorePointSettings(['default_paths' => [$root], 'allow_full_site_snapshots' => true]);
        $database = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $manager = new RestorePointManager($storage, $database, $root, $settings);
        $empty = $manager->create('empty', [], 7, true);
        self::assertTrue($empty['ok']);
        self::assertFalse($manager->recoveryReady($empty['restore_id']));

        file_put_contents($target . '/demo.php', 'original');
        $first = $manager->create('first', [], 7, true);
        $child = $manager->create('unchanged', [], 7, true);
        $manifest = $this->restoreManifest($child['path']);
        self::assertSame('incremental', $manifest['snapshot_mode']);
        self::assertSame(0, $manifest['files_count']);
        self::assertTrue($manager->recoveryReady($child['restore_id']));
        $base = $this->restoreManifest($first['path']);
        $snapshot = $first['path'] . '/files/' . $base['files'][0]['backup_path'];
        file_put_contents($snapshot, 'modified');
        self::assertFalse($manager->recoveryReady($child['restore_id']));
        $fresh = $manager->create('fresh', [], 7, true);
        $manifest = $this->restoreManifest($fresh['path']);
        self::assertSame('full', $manifest['snapshot_mode']);
        self::assertSame('', $manifest['base_restore_id']);
        self::assertSame('modified', file_get_contents($snapshot));
        self::assertTrue($manager->recoveryReady($fresh['restore_id']));

        $reference = $manifest['database_backup'];
        $path = $reference['path'];
        self::assertSame(hash_file('sha256', $path), $reference['archive_sha256']);
        $sidecar = preg_replace('/\.zip$/', '.meta.json', $path);
        self::assertFileExists($sidecar);
        unlink($sidecar);
        self::assertTrue($manager->isolatedRestorePlan($fresh['restore_id'])['ok']);
        self::assertFileExists($sidecar);
        $bytes = file_get_contents($path);
        file_put_contents($path, substr($bytes, 0, -20) . str_repeat("\0", 20));
        self::assertFalse($manager->recoveryReady($fresh['restore_id']));
        self::assertFalse($manager->isolatedRestorePlan($fresh['restore_id'])['ok']);
    }

    public function testLargeIncrementalIndexResumesAndRejectsTamperedCheckpoint(): void
    {
        $root = $this->baseDir . '/wordpress-large-baseline-index';
        $target = $root . '/wp-content/plugins/demo';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($target, 0777, true);
        $names = [];
        for ($candidate = 0; count($names) < 1001; $candidate++) {
            $name = 'file-' . $candidate . '.php';
            $relative = 'wp-content/plugins/demo/' . $name;
            if (substr(hash('sha256', $relative), 0, 2) !== 'a2') {
                continue;
            }
            $names[] = $name;
            file_put_contents($target . '/' . $name, '<?php // unchanged');
        }
        $settings = new RestorePointSettings(['include_database' => false, 'default_paths' => [$target], 'allow_full_site_snapshots' => true]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $settings);
        $baseline = $manager->create('baseline', [], 7, false);
        self::assertTrue($baseline['ok']);
        unlink($target . '/' . $names[0]);

        $started = $manager->startProgressiveCreate('incremental', [], 7, false);
        self::assertTrue($started['ok']);
        self::assertSame('Preparing the incremental restore-point index.', $started['stage_label']);
        $first = $manager->runProgressiveCreateBatch((string) $started['restore_id'], 100, 8);
        self::assertSame('running', $first['status']);
        $jobFile = (string) $started['path'] . '/job.json';
        $job = json_decode((string) file_get_contents($jobFile), true);
        self::assertNotEmpty($job['verify_base']);
        self::assertSame(0, $job['base_index_written']);
        for ($batch = 0; $batch < 30 && !empty($job['verify_base']); $batch++) {
            $first = $manager->runProgressiveCreateBatch($started['restore_id'], 100, 8);
            self::assertSame('running', $first['status']);
            $job = json_decode((string) file_get_contents($jobFile), true);
        }
        self::assertGreaterThan(0, (int) $job['base_index_written']);
        self::assertLessThan(1001, (int) $job['base_index_written']);
        $buffer = reset($job['base_index_buffers']);
        self::assertIsArray($buffer);
        $bufferPath = (string) $started['path'] . '/' . $buffer['path'];
        file_put_contents($bufferPath, 'interrupted tail', FILE_APPEND);

        $completed = $first;
        $preparedParts = [];
        for ($iteration = 0; $iteration < 100 && ($completed['status'] ?? '') === 'running'; $iteration++) {
            $completed = $manager->runProgressiveCreateBatch((string) $started['restore_id'], 100, 8);
            if (is_file($jobFile)) {
                $checkpoint = json_decode((string) file_get_contents($jobFile), true);
                if (($checkpoint['phase'] ?? '') === 'files' && $preparedParts === []) {
                    $preparedParts = $checkpoint['base_file_index_parts'];
                    foreach ($preparedParts as $part) {
                        self::assertArrayHasKey('lookup_sha256', $part);
                        self::assertFileExists((string) $started['path'] . '/' . $part['path'] . '.idx');
                    }
                    // An unrelated malformed record must not be decoded while
                    // the indexed lookup seeks directly to the requested one.
                    $part = $preparedParts[0];
                    $partPath = (string) $started['path'] . '/' . $part['path'];
                    $original = (string) file_get_contents($partPath);
                    $lines = array_values(array_filter(explode("\n", $original), 'strlen'));
                    $lastRecord = json_decode((string) end($lines), true);
                    self::assertGreaterThan(1, count($lines));
                    $modified = $original;
                    $modified[0] = '!';
                    file_put_contents($partPath, $modified);
                    $part['sha256'] = hash('sha256', $modified);
                    try {
                        $probe = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $settings);
                        $indexedLookup = new \ReflectionMethod(RestorePointManager::class, 'lookupBaseFileIndex');
                        if (PHP_VERSION_ID < 80100) {
                            $indexedLookup->setAccessible(true);
                        }
                        $found = $indexedLookup->invoke($probe, (string) $started['path'] . '/base-index', [$part], (string) $lastRecord['relative_path']);
                        self::assertSame($lastRecord['relative_path'], $found['relative_path']);
                    } finally {
                        file_put_contents($partPath, $original);
                    }
                }
            }
        }
        self::assertSame('completed', $completed['status'], (string) ($completed['message'] ?? ''));
        self::assertNotEmpty($preparedParts);
        $manifest = $this->restoreManifest((string) $completed['path']);
        self::assertSame('incremental', $manifest['snapshot_mode']);
        self::assertSame(1, $manifest['files_count']);
        self::assertSame('deleted', $manifest['files'][0]['change_type']);

        $tampered = $manager->startProgressiveCreate('tampered', [], 7, false);
        $progress = $manager->runProgressiveCreateBatch((string) $tampered['restore_id'], 100, 8);
        self::assertSame('running', $progress['status']);
        $job = json_decode((string) file_get_contents((string) $tampered['path'] . '/job.json'), true);
        for ($batch = 0; $batch < 30 && !empty($job['verify_base']); $batch++) {
            $progress = $manager->runProgressiveCreateBatch($tampered['restore_id'], 100, 8);
            self::assertSame('running', $progress['status']);
            $job = json_decode((string) file_get_contents($tampered['path'] . '/job.json'), true);
        }
        $buffer = reset($job['base_index_buffers']);
        self::assertIsArray($buffer);
        $bufferPath = (string) $tampered['path'] . '/' . $buffer['path'];
        $contents = (string) file_get_contents($bufferPath);
        $contents[0] = $contents[0] === 'x' ? 'y' : 'x';
        file_put_contents($bufferPath, $contents);
        $failed = $manager->runProgressiveCreateBatch((string) $tampered['restore_id'], 100, 8);
        for ($iteration = 0; $iteration < 100 && ($failed['status'] ?? '') === 'running'; $iteration++) {
            $failed = $manager->runProgressiveCreateBatch((string) $tampered['restore_id'], 100, 8);
        }
        self::assertSame('failed', $failed['status']);
        self::assertStringContainsString('integrity', (string) $failed['message']);

        $indexCheck = $manager->startProgressiveCreate('index-tampered', [], 7, false);
        $indexJobFile = (string) $indexCheck['path'] . '/job.json';
        for ($iteration = 0; $iteration < 100; $iteration++) {
            $progress = $manager->runProgressiveCreateBatch((string) $indexCheck['restore_id'], 100, 8);
            self::assertSame('running', $progress['status']);
            $indexJob = json_decode((string) file_get_contents($indexJobFile), true);
            if (($indexJob['phase'] ?? '') === 'files') {
                break;
            }
        }
        self::assertSame('files', $indexJob['phase']);
        $indexParts = $indexJob['base_file_index_parts'];
        $indexPath = (string) $indexCheck['path'] . '/' . $indexParts[0]['path'] . '.idx';
        file_put_contents($indexPath, 'corrupted', FILE_APPEND);
        $fresh = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $settings);
        $indexFailure = $fresh->runProgressiveCreateBatch((string) $indexCheck['restore_id'], 100, 8);
        self::assertSame('failed', $indexFailure['status']);

        $sourceCheck = $manager->startProgressiveCreate('source-tampered', [], 7, false);
        $sourceJob = json_decode((string) file_get_contents((string) $sourceCheck['path'] . '/job.json'), true);
        $basePath = $storage->baseDir() . '/restore-points/' . $sourceJob['manifest']['base_restore_id'];
        $baseManifest = json_decode((string) file_get_contents($basePath . '/manifest.json'), true);
        self::assertNotEmpty($baseManifest['file_index_parts']);
        file_put_contents($basePath . '/' . $baseManifest['file_index_parts'][0]['path'], "tampered\n", FILE_APPEND);
        $freshCapture = $sourceCheck;
        for ($batch = 0; $batch < 40 && $freshCapture['status'] === 'running'; $batch++) {
            $freshCapture = $manager->runProgressiveCreateBatch($sourceCheck['restore_id'], 100, 8);
        }
        self::assertSame('completed', $freshCapture['status']);
        $replacement = $this->restoreManifest($freshCapture['path']);
        self::assertSame('full', $replacement['snapshot_mode']);
        self::assertSame('', $replacement['base_restore_id']);
        self::assertSame(1000, $replacement['files_count']);

        $lookup = new \ReflectionMethod(RestorePointManager::class, 'lookupBaseFileIndex');
        if (PHP_VERSION_ID < 80100) {
            $lookup->setAccessible(true);
        }
        $parts = array_fill(0, 65, ['bucket' => 162, 'bytes' => 1]);
        $limited = $lookup->invoke($manager, (string) $started['path'] . '/unused-index', $parts, 'wp-content/plugins/demo/' . $names[1]);
        self::assertTrue($limited['_storage_error']);
        self::assertStringContainsString('safe lookup limit', $limited['message']);
    }

    public function testOversizedSelectedAndClearlyCorruptManifestsDoNotHideValidBaseline(): void
    {
        $root = $this->baseDir . '/wordpress-large-unrelated-manifest';
        $target = $root . '/wp-content/plugins/demo';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($target, 0777, true);
        $file = $target . '/demo.php';
        file_put_contents($file, '<?php // stable');
        $settings = new RestorePointSettings(['include_database' => false, 'default_paths' => [$target], 'allow_full_site_snapshots' => true]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $settings);
        $baseline = $manager->create('baseline', [], 7, false);
        self::assertTrue($baseline['ok']);
        sleep(1);
        $selected = $manager->create('selected', [$file], 7, false);
        self::assertTrue($selected['ok']);
        file_put_contents((string) $selected['path'] . '/manifest.json', str_repeat(' ', 8388609), FILE_APPEND);

        $incremental = $manager->create('after-selected', [], 7, false);
        self::assertTrue($incremental['ok'], (string) ($incremental['message'] ?? ''));
        $manifest = $this->restoreManifest((string) $incremental['path']);
        self::assertSame('incremental', $manifest['snapshot_mode']);
        self::assertSame($baseline['restore_id'], $manifest['base_restore_id']);

        $corrupt = $storage->baseDir() . '/restore-points/restore-20991231-235959-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        mkdir($corrupt, 0777, true);
        file_put_contents($corrupt . '/manifest.json', 'not-json' . str_repeat(' ', 8388609));
        $afterCorrupt = $manager->startProgressiveCreate('after-corrupt', [], 7, false);
        self::assertTrue($afterCorrupt['ok'], (string) ($afterCorrupt['message'] ?? ''));

        file_put_contents($corrupt . '/manifest.json', '{' . str_repeat(' ', 8388609));
        $visible = glob($manager->restoreDirectory() . '/restore-*');
        $ambiguous = $manager->startProgressiveCreate('ambiguous', [], 7, false);
        self::assertFalse($ambiguous['ok']);
        self::assertStringContainsString('oversized', (string) $ambiguous['message']);
        self::assertSame($visible, glob($manager->restoreDirectory() . '/restore-*'));
    }

    public function testProgressiveIncrementalIgnoresLegacyFileCap(): void
    {
        $root = $this->baseDir . '/wordpress-progressive-truncated-incremental';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        file_put_contents($root . '/wp-config.php', 'stable config');
        file_put_contents($root . '/wp-content/plugins/demo/one.php', '<?php // one');
        file_put_contents($root . '/wp-content/plugins/demo/two.php', '<?php // two');

        $baselineSettings = new RestorePointSettings([
            'allow_full_site_snapshots' => true,
            'default_paths' => [$root],
            'include_database' => false,
            'max_files' => 100,
        ]);
        $baselineManager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $baselineSettings);
        $baseline = $baselineManager->create('baseline', [], 7, false);
        self::assertTrue($baseline['ok']);
        self::assertFalse($baseline['truncated']);

        sleep(1);
        file_put_contents($root . '/wp-content/plugins/demo/one.php', '<?php // changed one');
        file_put_contents($root . '/wp-content/plugins/demo/two.php', '<?php // changed two');

        $incrementalSettings = new RestorePointSettings([
            'allow_full_site_snapshots' => true,
            'default_paths' => [$root],
            'include_database' => false,
            'max_files' => 1,
        ]);
        $incrementalManager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $incrementalSettings);
        $started = $incrementalManager->startProgressiveCreate('manual-incremental', [], 7, false);
        self::assertTrue($started['ok']);

        $completed = $incrementalManager->runProgressiveCreateBatch((string) $started['restore_id'], 10, 2);

        self::assertSame('completed', $completed['status']);
        self::assertFalse($completed['truncated']);
        $manifest = $this->restoreManifest((string) $completed['path']);
        self::assertSame('incremental', $manifest['snapshot_mode']);
        self::assertFalse($manifest['truncated']);
        self::assertSame(2, $manifest['files_count']);
    }

    public function testManualDatabaseCaptureKeepsInitialLocalOrDriveChoice(): void
    {
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        $GLOBALS['shieldx_test_options'] = [];
        try {
            $storage = new FileStorage($this->baseDir . '/manual');
            $storage->ensure();
            $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
            $settings = \ShieldX\Maintenance\BackupStorageSettings::fromWordPress();
            $settings->save(['mode' => 'local']);
            $id = $manager->startProgressiveBackup()['backup_id'];
            $settings->save(['mode' => 'both']);
            $local = $manager->runProgressiveBackupBatch($id);
            self::assertSame('completed', $local['status']);
            self::assertSame('local', $local['remote_status'] ?? 'local');
            $google = \ShieldX\Maintenance\GoogleDriveSettings::fromWordPress();
            $google->saveOAuthCredentials('example.apps.example.test', 'fixture-only');
            $google->saveConnected('first', 'first@example.test', 'folder-a');
            $destination = \ShieldX\Maintenance\ScheduledTransferQueue::captureDestination();
            $id = $manager->startProgressiveBackup()['backup_id'];
            $google->saveConnected('second', 'second@example.test', 'folder-b');
            $paused = $manager->runProgressiveBackupBatch($id);
            self::assertSame('paused', $paused['remote_status']);
            self::assertSame($destination, $paused['destination']);
            self::assertSame(hash_file('sha256', $paused['path']), $paused['archive_sha256']);
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
            \ShieldX\Core\RequestCache::clear();
        }
    }

    /** Issue 1316: a restored options table brought back the lock and progress of the backup it came from. */
    public function testScheduledRunsStartANewBackupAfterADatabaseRestore(): void
    {
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        $GLOBALS['shieldx_test_options'] = [];
        try {
            $storage = new FileStorage($this->baseDir . '/after-restore');
            $storage->ensure();
            $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
            $runner = new ScheduledBackupRunner($manager, new ScheduledBackupSettings(['enabled' => true]));
            $finished = $runner->run();
            self::assertSame('completed', $finished['status']);
            update_option(ScheduledBackupRunner::PROGRESS_OPTION, ['backup_id' => $finished['backup_id'], 'forced' => false, 'destination' => '']);
            $next = $runner->run();
            self::assertSame('completed', $next['status']);
            self::assertNotSame($finished['backup_id'], $next['backup_id']);

            // Control: a job that did not finish continues, also when only its option is left.
            $open = $manager->startProgressiveBackup([], 0, false, true)['backup_id'];
            update_option(ScheduledBackupRunner::PROGRESS_OPTION, ['backup_id' => $open, 'forced' => false, 'destination' => '']);
            self::assertSame($open, $runner->run()['backup_id']);

            $root = $this->baseDir . '/after-restore-site';
            mkdir($root . '/wp-content/plugins/demo', 0777, true);
            file_put_contents($root . '/wp-content/plugins/demo/demo.php', '<?php // stable');
            $points = new RestorePointManager($storage, $manager, $root, new RestorePointSettings([
                'include_database' => false, 'default_paths' => [$root . '/wp-content/plugins/demo'],
            ]));
            $pointRunner = new ScheduledRestorePointRunner($points, new ScheduledRestorePointSettings(['enabled' => true, 'include_database' => false]));
            $run = static function () use ($pointRunner): array {
                for ($step = 0; $step < 20; $step++) {
                    $result = $pointRunner->run($step === 0);
                    if (($result['status'] ?? '') !== 'running') {
                        break;
                    }
                }
                return $result;
            };
            $first = $run();
            self::assertSame('completed', $first['status']);
            update_option(ScheduledRestorePointRunner::PROGRESS_OPTION, ['restore_id' => $first['restore_id'], 'forced' => false, 'destination' => '']);
            $second = $run();
            self::assertSame('completed', $second['status']);
            self::assertNotSame($first['restore_id'], $second['restore_id']);
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
        }
    }

    public function testRestoredOptionsTableKeepsTheCurrentUploadQueue(): void
    {
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        $queue = ScheduledBackupRunner::HOOK . '_transfers';
        $lock = 'shieldx_scheduled_backup_lock';
        $live = [$queue => ['pending' => ['db-live' => ['due' => 5]]], 'unrelated' => 'live'];
        $old = [
            $queue => ['pending' => ['db-old' => ['due' => 1]]],
            ScheduledRestorePointRunner::HOOK . '_verified_transfers' => ['restore-old' => []],
            ScheduledBackupRunner::PROGRESS_OPTION => ['backup_id' => 'db-old'],
            ScheduledRestorePointRunner::PROGRESS_OPTION => ['restore_id' => 'restore-old'],
            $lock => ['owner' => 'old', 'expires' => time() + 1800],
            'shieldx_scheduled_restore_point_lock' => ['owner' => 'old', 'expires' => time() + 1800],
            'unrelated' => 'restored',
        ];
        $manager = new DatabaseBackupManager(new class {
            public $options = 'wp_options';
        }, new FileStorage($this->baseDir . '/restored-options'));
        $method = new ReflectionMethod($manager, 'withLiveRunState');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $restore = static function (bool $ok) use ($old): callable {
            return static function () use ($old, $ok): array {
                $GLOBALS['shieldx_test_options'] = $old;
                return ['ok' => $ok];
            };
        };
        try {
            $GLOBALS['shieldx_test_options'] = $live;
            self::assertTrue($method->invoke($manager, [['name' => 'wp_options']], $restore(true))['ok']);
            self::assertEquals([$queue => $live[$queue], 'unrelated' => 'restored'], $GLOBALS['shieldx_test_options']);

            // Controls: other tables and failed restores change none of these options.
            $GLOBALS['shieldx_test_options'] = $live;
            $method->invoke($manager, [['name' => 'wp_posts']], $restore(true));
            self::assertSame($old, $GLOBALS['shieldx_test_options']);
            $GLOBALS['shieldx_test_options'] = $live;
            $method->invoke($manager, [['name' => 'wp_options']], $restore(false));
            self::assertSame($old, $GLOBALS['shieldx_test_options']);
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
        }
    }

    public function testScheduledDatabaseStoragePauseResumesAtNextRegularRun(): void
    {
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        $GLOBALS['shieldx_test_options'] = [];
        try {
            $storage = new FileStorage($this->baseDir . '/resume-on-schedule');
            $storage->ensure();
            $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
            $id = $manager->startProgressiveBackup([], 0, false, true)['backup_id'];
            $read = new ReflectionMethod($manager, 'readBackupJob');
            $write = new ReflectionMethod($manager, 'writeBackupJob');
            if (PHP_VERSION_ID < 80100) {
                $read->setAccessible(true);
                $write->setAccessible(true);
            }
            $job = $read->invoke($manager, $id);
            $job['status'] = 'paused';
            $job['paused_reason'] = 'Temporary disk error';
            self::assertTrue($write->invoke($manager, $id, $job));
            self::assertTrue($manager->saveScheduledCheckpoint(['backup_id' => $id, 'destination' => '']));
            $runner = new ScheduledBackupRunner($manager, new ScheduledBackupSettings(['enabled' => true]));
            self::assertSame('paused', $runner->run(false, true)['status']);
            $completed = $runner->run();
            self::assertSame('completed', $completed['status']);
            self::assertSame($id, $completed['backup_id']);
            self::assertSame([], $manager->scheduledCheckpoint());
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
        }
    }

    public function testLegacyScheduledJobDoesNotInheritCurrentDriveOrRunEmbeddedUpload(): void
    {
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        $GLOBALS['shieldx_test_options'] = [];
        try {
            $storage = new FileStorage($this->baseDir . '/old-worker');
            $storage->ensure();
            $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
            $started = $manager->startProgressiveBackup([], 0, true, true);
            $id = $started['backup_id'];
            update_option(ScheduledBackupRunner::PROGRESS_OPTION, ['backup_id' => $id, 'forced' => true]);
            \ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => 'both']);
            $runner = new ScheduledBackupRunner($manager, new ScheduledBackupSettings(['enabled' => true]));
            $result = $runner->run(false, true);
            self::assertSame($id, $result['backup_id']);
            self::assertSame('paused', $result['remote_status']);
            self::assertStringContainsString('no recorded Drive destination', $result['message']);
            self::assertTrue($result['local_exists']);
            self::assertSame([], \ShieldX\Maintenance\ScheduledTransferQueue::pending(ScheduledBackupRunner::HOOK));
            self::assertSame([], $manager->scheduledCheckpoint());
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
        }
    }

    public function testScheduledBatchRecoversOnlyTheMatchingSignedCompletedArchive(): void
    {
        $storage = new FileStorage($this->baseDir . '/stopped-worker');
        $storage->ensure();
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $id = $manager->startProgressiveBackup([], 0, false, true)['backup_id'];
        $captured = $manager->runProgressiveBackupBatch($id, 1000, 8, true);
        self::assertSame('completed', $captured['status']);
        // A repeated manual request after a lost answer finds the same verified archive.
        self::assertSame('completed', $manager->runProgressiveBackupBatch($id)['status']);
        $recovered = $manager->runProgressiveBackupBatch($id, 1000, 8, true);
        self::assertSame('completed', $recovered['status']);
        self::assertSame($captured['path'], $recovered['path']);
        self::assertSame($captured['rows_exported'], $recovered['rows_exported']);
        file_put_contents($captured['path'], 'incomplete');
        self::assertSame('failed', $manager->runProgressiveBackupBatch($id, 1000, 8, true)['status']);
        self::assertSame('failed', $manager->runProgressiveBackupBatch($id)['status']);
    }

    public function testRepeatedDatabaseBackupStepRecoversALostAnswerAndNeverRunsTwice(): void
    {
        $storage = new FileStorage($this->baseDir . '/repeated-database-step');
        $storage->ensure();
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $id = $manager->startProgressiveBackup([], 0, false)['backup_id'];
        $lockPath = $manager->backupJobDirectory() . '/' . $id . '.capture.lock';

        $worker = fopen($lockPath, 'c+b');
        self::assertTrue(flock($worker, LOCK_EX | LOCK_NB));
        $busy = $manager->runProgressiveBackupBatch($id);
        self::assertSame(['running', $id, true], [$busy['status'], $busy['backup_id'], $busy['ok']]);
        self::assertSame([], glob($manager->backupDirectory() . '/*.zip'));
        self::assertSame('running', $manager->resumeProgressiveBackup($id)['status']);
        // A stopped worker leaves the file but not the lock.
        fclose($worker);
        self::assertFileExists($lockPath);

        $first = $manager->runProgressiveBackupBatch($id);
        self::assertSame('completed', $first['status']);
        self::assertFileDoesNotExist($lockPath);
        $again = $manager->runProgressiveBackupBatch($id);
        foreach (['status', 'backup_id', 'path', 'rows_exported', 'table_count', 'integrity_checked', 'percent'] as $key) {
            self::assertSame($first[$key], $again[$key], $key);
        }

        // Another request still delivers the finished archive.
        $worker = fopen($lockPath, 'c+b');
        self::assertTrue(flock($worker, LOCK_EX | LOCK_NB));
        $busy = $manager->runProgressiveBackupBatch($id);
        self::assertSame(['running', 99], [$busy['status'], $busy['percent']]);
        fclose($worker);

        $bytes = (string) file_get_contents($first['path']);
        file_put_contents($first['path'], substr($bytes, 0, (int) (strlen($bytes) / 2)));
        self::assertSame('failed', $manager->runProgressiveBackupBatch($id)['status']);
        file_put_contents($first['path'], $bytes);
        self::assertSame('completed', $manager->runProgressiveBackupBatch($id)['status']);
        unlink($first['path']);
        $missing = $manager->runProgressiveBackupBatch($id);
        self::assertSame(['failed', 'Database backup job was not found.'], [$missing['status'], $missing['message']]);
        self::assertSame('failed', $manager->runProgressiveBackupBatch('db-20260101-000000-' . str_repeat('a', 32))['status']);
        self::assertSame([], glob($manager->backupJobDirectory() . '/*.capture.lock'));
    }

    public function testRepeatedDatabaseBackupStepFinishesItsOwnDriveDelivery(): void
    {
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        $GLOBALS['shieldx_test_options'] = [];
        try {
            $storage = new FileStorage($this->baseDir . '/repeated-delivery');
            $storage->ensure();
            $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
            \ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => 'both']);
            $google = \ShieldX\Maintenance\GoogleDriveSettings::fromWordPress();
            $google->saveOAuthCredentials('example.apps.example.test', 'fixture-only');
            $google->saveConnected('first', 'first@example.test', 'folder-a');
            $id = $manager->startProgressiveBackup()['backup_id'];
            $google->saveConnected('second', 'second@example.test', 'folder-b');
            $first = $manager->runProgressiveBackupBatch($id);
            self::assertSame('paused', $first['remote_status']);
            $again = $manager->runProgressiveBackupBatch($id);
            // The upload that is still due must not be reported as a finished local backup.
            foreach (['remote_status', 'destination', 'archive_sha256'] as $key) {
                self::assertSame($first[$key], $again[$key], $key);
            }
        } finally {
            $GLOBALS['shieldx_test_options'] = $previous;
            \ShieldX\Core\RequestCache::clear();
        }
    }

    public function testRepeatedRestorePointStepRecoversALostAnswerAndNeverRunsTwice(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        file_put_contents($target . '/one.php', 'original');
        $id = $manager->startProgressiveCreate('manual', [], 7, true, true)['restore_id'];
        $jobs = new ReflectionMethod($manager, 'readRestoreJob');
        if (PHP_VERSION_ID < 80100) {
            $jobs->setAccessible(true);
        }
        $databases = (new \ReflectionProperty($manager, 'databaseBackups'));
        if (PHP_VERSION_ID < 80100) {
            $databases->setAccessible(true);
        }
        $lockPath = $databases->getValue($manager)->backupJobDirectory() . '/' . $id . '.capture.lock';
        if (!is_dir(dirname($lockPath))) {
            mkdir(dirname($lockPath), 0700, true);
        }
        $worker = fopen($lockPath, 'c+b');
        self::assertTrue(flock($worker, LOCK_EX | LOCK_NB));
        $before = $jobs->invoke($manager, $id);
        $busy = $manager->runProgressiveCreateBatch($id);
        self::assertSame(['running', $id, true], [$busy['status'], $busy['restore_id'], $busy['ok']]);
        self::assertSame($before, $jobs->invoke($manager, $id));
        fclose($worker);

        for ($i = 0; $i < 50 && ($first = $manager->runProgressiveCreateBatch($id))['status'] === 'running'; ++$i) {
            continue;
        }
        self::assertSame('completed', $first['status']);
        self::assertFileDoesNotExist($lockPath);
        $again = $manager->runProgressiveCreateBatch($id);
        foreach (['status', 'restore_id', 'path', 'files', 'database_backup_id', 'message'] as $key) {
            self::assertSame($first[$key], $again[$key], $key);
        }

        $manifest = $manager->completedLocalManifest($id);
        $copy = $first['path'] . '/files/' . $manifest['files'][0]['backup_path'];
        $bytes = (string) file_get_contents($copy);
        file_put_contents($copy, 'damaged');
        self::assertSame('failed', $manager->runProgressiveCreateBatch($id)['status']);
        file_put_contents($copy, $bytes);
        self::assertSame('completed', $manager->runProgressiveCreateBatch($id)['status']);
        $missing = $manager->runProgressiveCreateBatch('restore-20260101-000000-' . str_repeat('a', 32));
        self::assertSame(['failed', 'Restore point job was not found.'], [$missing['status'], $missing['message']]);
    }

    public function testScheduledDatabaseBackupResumesAfterRefusedWriteAndCleanupContention(): void
    {
        $previous = $GLOBALS['shieldx_test_options'] ?? [];
        $GLOBALS['shieldx_test_options'] = [];
        $storage = new FileStorage($this->baseDir . '/database-schedule');
        $storage->ensure();
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $runner = new ScheduledBackupRunner($manager, new ScheduledBackupSettings(['enabled' => false]));
        try {
            $GLOBALS['shieldx_test_refused_writes'] = [ScheduledBackupRunner::PROGRESS_OPTION];
            $first = $runner->run(true);
            unset($GLOBALS['shieldx_test_refused_writes']);
            self::assertSame('paused', $first['status']);
            self::assertNotEmpty($first['backup_id']);
            self::assertSame($first['backup_id'], $manager->scheduledCheckpoint()['backup_id']);
            $lock = \ShieldX\Maintenance\CleanupVault::reserve($storage, true);
            try {
                $busy = $runner->run(false, true);
                self::assertSame('paused', $busy['status']);
                self::assertSame($first['backup_id'], $busy['backup_id']);
                self::assertTrue(get_option(ScheduledBackupRunner::PROGRESS_OPTION)['retry_continuation']);
            } finally {
                fclose($lock);
            }
            ScheduledBackupRunner::clearScheduled();
            self::assertSame($first['backup_id'], get_option(ScheduledBackupRunner::PROGRESS_OPTION)['backup_id']);
            $completed = $runner->run(false, true);
            self::assertSame('completed', $completed['status']);
            self::assertSame($first['backup_id'], $completed['backup_id']);
            self::assertSame([], $manager->scheduledCheckpoint());
            self::assertFalse(get_option(ScheduledBackupRunner::PROGRESS_OPTION, false));
        } finally {
            unset($GLOBALS['shieldx_test_refused_writes']);
            $GLOBALS['shieldx_test_options'] = $previous;
        }
    }

    public static function handoffCases(): array
    {
        return [[false], [true]];
    }

    /**
     * @dataProvider handoffCases
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testRejectedDatabaseQueueHandoffRetriesTheOriginalArchive(bool $exhaust): void
    {
        define('WPINC', 'wp-includes');
        define('SHIELDX_STORAGE_DIR', $this->baseDir . '/shield-x-data');
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_cron_events'] = [];
        \ShieldX\Core\RequestCache::clear();
        $storage = FileStorage::fromWordPress();
        $storage->ensure();
        $manager = new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage);
        $runner = new ScheduledBackupRunner($manager, new ScheduledBackupSettings(['enabled' => true]));
        self::assertTrue(\ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => 'both']));
        $hook = ScheduledBackupRunner::HOOK;
        $args = [ScheduledBackupRunner::CONTINUATION_ARG];
        $GLOBALS['shieldx_test_refused_writes'] = [$hook . '_transfers'];
        try {
            $result = $runner->run(true);
            if ($exhaust) {
                $id = $manager->scheduledCheckpoint()['backup_id'];
                for ($i = 0; $i < 3; ++$i) {
                    self::assertNotFalse(wp_next_scheduled($hook, $args));
                    wp_clear_scheduled_hook($hook, $args);
                    $runner->run(false, true);
                    self::assertSame($id, $manager->scheduledCheckpoint()['backup_id']);
                }
                ScheduledBackupRunner::retryContinuation();
                self::assertFalse(wp_next_scheduled($hook, $args));
                self::assertFalse($manager->scheduledCheckpoint()['retry_continuation']);
                self::assertSame('handoff_paused', $runner->run(false, true)['reason']);
                return;
            }
        } finally {
            unset($GLOBALS['shieldx_test_refused_writes']);
        }
        self::assertSame('paused', $result['status']);
        $checkpoint = $manager->scheduledCheckpoint();
        $id = $checkpoint['backup_id'];
        self::assertTrue($checkpoint['upload']);
        wp_clear_scheduled_hook($hook, $args);
        ScheduledBackupRunner::retryContinuation();
        self::assertNotFalse(wp_next_scheduled($hook, $args));
        $runner->run(false, true);
        $queue = \ShieldX\Maintenance\ScheduledTransferQueue::pending($hook);
        self::assertSame([$id], array_keys($queue));
        self::assertSame($checkpoint['archive_sha256'], $queue[$id]['archive_sha256']);
        self::assertSame($checkpoint['destination'], $queue[$id]['destination']);
    }

    /** @runInSeparateProcess @preserveGlobalState disabled */
    public function testDatabaseRepairHonorsStoppedCheckpointOverStaleOption(): void
    {
        define('WPINC', 'wp-includes');
        define('SHIELDX_STORAGE_DIR', $this->baseDir . '/shield-x-data');
        FileStorage::fromWordPress()->ensure();
        $manager = DatabaseBackupManager::fromWordPress();
        $state = ['backup_id' => 'db-20261217-010203-' . str_repeat('a', 32), 'forced' => true, 'upload' => true];
        $args = [ScheduledBackupRunner::CONTINUATION_ARG];
        wp_clear_scheduled_hook(ScheduledBackupRunner::HOOK, $args);
        update_option(ScheduledBackupRunner::PROGRESS_OPTION, $state + ['retry_continuation' => true]);
        self::assertTrue($manager->saveScheduledCheckpoint($state + ['retry_continuation' => false]));
        ScheduledBackupRunner::retryContinuation();
        self::assertFalse(wp_next_scheduled(ScheduledBackupRunner::HOOK, $args));
    }

    /** @runInSeparateProcess @preserveGlobalState disabled */
    public function testSiteRepairUsesTheSignedCheckpointWithoutRestartingPausedWork(): void
    {
        define('WPINC', 'wp-includes');
        define('SHIELDX_STORAGE_DIR', $this->baseDir . '/shield-x-data');
        $storage = FileStorage::fromWordPress();
        $storage->ensure();
        $manager = RestorePointManager::fromWordPress();
        $state = ['restore_id' => 'restore-20261217-100000-' . str_repeat('a', 32), 'forced' => true, 'upload' => true];
        $args = [ScheduledRestorePointRunner::PROGRESS_CONTINUATION_ARG];
        $hook = ScheduledRestorePointRunner::HOOK;
        delete_option(ScheduledRestorePointRunner::PROGRESS_OPTION);
        wp_clear_scheduled_hook($hook, $args);
        self::assertTrue($manager->saveScheduledCheckpoint($state + ['retry_continuation' => false]));
        ScheduledRestorePointRunner::retryContinuation();
        self::assertFalse(wp_next_scheduled($hook, $args));
        self::assertTrue($manager->saveScheduledCheckpoint($state + ['retry_continuation' => true]));
        ScheduledRestorePointRunner::retryContinuation();
        self::assertNotFalse(wp_next_scheduled($hook, $args));
    }

    /** @runInSeparateProcess @preserveGlobalState disabled */
    public function testSiteHandoffStopsAfterThreeRetriesAndKeepsOriginalPoint(): void
    {
        define('WPINC', 'wp-includes');
        define('SHIELDX_STORAGE_DIR', $this->baseDir . '/shield-x-data');
        FileStorage::fromWordPress()->ensure();
        $manager = RestorePointManager::fromWordPress();
        $runner = new ScheduledRestorePointRunner($manager, new ScheduledRestorePointSettings());
        $hook = ScheduledRestorePointRunner::HOOK;
        $args = [ScheduledRestorePointRunner::PROGRESS_CONTINUATION_ARG];
        $id = 'restore-20261216-010203-' . str_repeat('b', 32);
        $state = ['restore_id' => $id, 'forced' => true, 'upload' => true, 'destination' => 'original',
            'database_backup_id' => 'linked', 'retry_continuation' => true];
        self::assertTrue($manager->saveScheduledCheckpoint($state));
        $GLOBALS['shieldx_test_refused_writes'] = [$hook . '_transfers'];
        try {
            for ($n = 0; $n <= 3; ++$n) {
                wp_clear_scheduled_hook($hook, $args);
                self::assertSame('paused', $runner->run(false, true)['status']);
                ScheduledRestorePointRunner::retryContinuation();
                self::assertSame($n < 3, (bool) wp_next_scheduled($hook, $args));
            }
        } finally {
            unset($GLOBALS['shieldx_test_refused_writes']);
        }
        self::assertFalse($manager->scheduledCheckpoint()['retry_continuation']);
        self::assertSame($id, $manager->scheduledCheckpoint()['restore_id']);
        self::assertSame('linked', $manager->scheduledCheckpoint()['database_backup_id']);
        self::assertSame('failed', $runner->run(true)['status']);
        self::assertTrue(\ShieldX\Maintenance\ScheduledTransferQueue::pending($hook)[$id]['blocked']);
    }

    /** @runInSeparateProcess @preserveGlobalState disabled */
    public function testMissingManifestAtUploadHandoffKeepsTheSiteAndDatabasePinned(): void
    {
        define('SHIELDX_STORAGE_DIR', $this->baseDir . '/shield-x-data');
        $root = $this->baseDir . '/wordpress';
        $target = $root . '/wp-content/plugins/demo';
        mkdir($target, 0777, true);
        file_put_contents($target . '/example.php', 'content');
        $storage = FileStorage::fromWordPress();
        $storage->ensure();
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage),
            $root, new RestorePointSettings(['include_database' => true, 'default_paths' => [$target]]));
        $runner = new ScheduledRestorePointRunner($manager, new ScheduledRestorePointSettings(['enabled' => true, 'include_database' => true]));
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_cron_events'] = [];
        \ShieldX\Core\RequestCache::clear();
        self::assertTrue(\ShieldX\Maintenance\BackupStorageSettings::fromWordPress()->save(['mode' => 'both']));
        $queue = \ShieldX\Maintenance\ScheduledTransferQueue::class;
        $hook = ScheduledRestorePointRunner::HOOK;
        for ($step = 0; $step < 12; ++$step) {
            wp_clear_scheduled_hook($hook, ['progress']);
            $batch = $runner->run($step === 0, $step > 0);
            self::assertSame('running', $batch['status'], (string) ($batch['message'] ?? $batch['reason'] ?? ''));
            $state = $manager->scheduledCheckpoint();
            if (!empty($state['upload'])) { break; }
        }
        self::assertTrue($state['upload']);
        $id = $state['restore_id'];
        $database = $manager->localRestorePointResult($id)['database_backup_id'];
        self::assertNotEmpty($database);
        $file = $storage->restoreManifest($manager->restoreDirectory() . '/' . $id);
        rename($file, $file . '.hold');
        try {
            $GLOBALS['shieldx_test_refused_writes'] = [$hook . '_transfers'];
            $pause = $runner->run(false, true);
            self::assertSame('paused', $pause['status']);
            self::assertNotEmpty($pause['paused_reason']);
            self::assertSame($pause['paused_reason'], get_option(ScheduledRestorePointSettings::LAST_RUN_OPTION)['last_error']);
            self::assertSame($id, $manager->scheduledCheckpoint()['restore_id']);
            self::assertSame($id, get_option(ScheduledRestorePointRunner::PROGRESS_OPTION)['restore_id']);
            unset($GLOBALS['shieldx_test_refused_writes']);
            $result = $runner->run(false, true);
        } finally {
            unset($GLOBALS['shieldx_test_refused_writes']);
            rename($file . '.hold', $file);
        }
        self::assertSame('failed', $result['status']);
        $pending = $queue::pending($hook);
        self::assertArrayHasKey($id, $pending);
        self::assertTrue($pending[$id]['blocked']);
        self::assertSame($database, $pending[$id]['database_backup_id']);
        self::assertSame($state['destination'], $pending[$id]['destination']);
        self::assertArrayNotHasKey('due', $pending[$id]);
        self::assertSame([], $manager->scheduledCheckpoint());
        self::assertFalse($manager->deleteById($id)['ok']);
        self::assertTrue($runner->cancelBlockedUpload($id)['ok']);
        self::assertFileExists($file);
    }

    public function testScheduledRestorePointRunnerContinuesProgressiveJobAcrossCronRuns(): void
    {
        $previousOptions = $GLOBALS['shieldx_test_options'] ?? null;
        $previousCronEvents = $GLOBALS['shieldx_test_cron_events'] ?? null;
        $previousCronMutations = $GLOBALS['shieldx_test_cron_mutations'] ?? null;
        $previousTransients = $GLOBALS['shieldx_test_transients'] ?? null;

        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_cron_events'] = [];
        $GLOBALS['shieldx_test_cron_mutations'] = [];
        $GLOBALS['shieldx_test_transients'] = [];

        try {
            $root = $this->baseDir . '/wordpress-scheduled-restore-progressive';
            $target = $root . '/wp-content/plugins/demo';
            $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
            $storage->ensure();
            mkdir($target, 0777, true);
            for ($index = 0; $index < 2505; $index++) {
                file_put_contents($target . '/file-' . str_pad((string) $index, 4, '0', STR_PAD_LEFT) . '.php', '<?php // stable');
            }

            $manager = new RestorePointManager(
                $storage,
                new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage),
                $root,
                new RestorePointSettings([
                    'include_database' => false,
                    'default_paths' => [$target],
                ])
            );
            $settings = new ScheduledRestorePointSettings([
                'enabled' => true,
                'include_database' => false,
            ]);
            // Without extra time, a tick runs one batch of at most 2500 files.
            $runner = new ScheduledRestorePointRunner($manager, $settings, null, 0);

            $GLOBALS['shieldx_test_refused_writes'] = [ScheduledRestorePointRunner::PROGRESS_OPTION];
            try {
                $paused = $runner->run(false);
            } finally {
                unset($GLOBALS['shieldx_test_refused_writes']);
            }
            self::assertSame('paused', $paused['status']);
            self::assertSame($paused['restore_id'], $manager->scheduledCheckpoint()['restore_id']);
            self::assertArrayNotHasKey(ScheduledRestorePointRunner::PROGRESS_OPTION, $GLOBALS['shieldx_test_options']);
            self::assertEmpty($GLOBALS['shieldx_test_cron_mutations']);
            $first = $runner->run(false, true);

            self::assertSame('running', $first['status']);
            self::assertSame($paused['restore_id'], $first['restore_id']);
            self::assertArrayHasKey('shieldx_scheduled_restore_point_progress', $GLOBALS['shieldx_test_options']);
            self::assertNotEmpty(array_filter($GLOBALS['shieldx_test_cron_mutations'], static function (array $mutation): bool {
                return ($mutation['operation'] ?? '') === 'schedule_single'
                    && ($mutation['hook'] ?? '') === ScheduledRestorePointRunner::HOOK
                    && ($mutation['args'] ?? []) === ['progress'];
            }));

            ScheduledRestorePointRunner::clearScheduled();
            self::assertSame($first['restore_id'], get_option(ScheduledRestorePointRunner::PROGRESS_OPTION)['restore_id']);
            $second = $runner->run(false);

            self::assertSame('completed', $second['status']);
            self::assertSame(2505, $second['files']);
            self::assertSame($first['restore_id'], $second['restore_id']);
            self::assertSame([], $manager->scheduledCheckpoint());
            self::assertArrayNotHasKey('shieldx_scheduled_restore_point_progress', $GLOBALS['shieldx_test_options']);
        } finally {
            if ($previousOptions === null) {
                unset($GLOBALS['shieldx_test_options']);
            } else {
                $GLOBALS['shieldx_test_options'] = $previousOptions;
            }
            if ($previousCronEvents === null) {
                unset($GLOBALS['shieldx_test_cron_events']);
            } else {
                $GLOBALS['shieldx_test_cron_events'] = $previousCronEvents;
            }
            if ($previousCronMutations === null) {
                unset($GLOBALS['shieldx_test_cron_mutations']);
            } else {
                $GLOBALS['shieldx_test_cron_mutations'] = $previousCronMutations;
            }
            if ($previousTransients === null) {
                unset($GLOBALS['shieldx_test_transients']);
            } else {
                $GLOBALS['shieldx_test_transients'] = $previousTransients;
            }
        }
    }

    public function testRestorePointKeepsFilesCreatedAfterSnapshotDuringOverlayRestore(): void
    {
        $root = $this->baseDir . '/wordpress';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        $createdAfterSnapshot = $root . '/wp-content/plugins/demo/new-backdoor.php';

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $created = $manager->create('pre-dangerous-change', [$createdAfterSnapshot], 7, false);
        self::assertTrue($created['ok']);
        self::assertSame(1, $created['files']);

        file_put_contents($createdAfterSnapshot, '<?php system($_GET["cmd"]);');
        self::assertFileExists($createdAfterSnapshot);

        $restored = $manager->restore((string) $created['restore_id'], 7);

        self::assertTrue($restored['ok']);
        self::assertSame(0, $restored['files_restored']);
        self::assertSame(0, $restored['files_removed']);
        self::assertSame(1, $restored['files_skipped']);
        self::assertFileExists($createdAfterSnapshot);
        self::assertSame('<?php system($_GET["cmd"]);', file_get_contents($createdAfterSnapshot));
    }

    public function testProgressiveAndIsolatedRestorePlansExcludeDeletionMarkers(): void
    {
        $root = $this->baseDir . '/wordpress-overlay-restore';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        $captured = $root . '/wp-content/plugins/demo/captured.php';
        $missingAtBackup = $root . '/wp-content/plugins/demo/not-captured.php';
        file_put_contents($captured, '<?php return "captured";');

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $created = $manager->create('overlay-plan', [$captured, $missingAtBackup], 7, false);
        self::assertTrue($created['ok']);

        $batch = $manager->progressiveRestoreBatchPlan((string) $created['restore_id']);
        $isolated = $manager->isolatedRestorePlan((string) $created['restore_id']);
        $isolatedPaths = array_map(static function (array $file): string {
            return (string) ($file['relative_path'] ?? '');
        }, (array) ($isolated['files'] ?? []));

        self::assertTrue($batch['ok'], (string) ($batch['message'] ?? ''));
        self::assertSame(['wp-content/plugins/demo/captured.php'], $batch['file_paths']);
        self::assertSame(1, $batch['total_files']);
        self::assertTrue($isolated['ok'], (string) ($isolated['message'] ?? ''));
        self::assertSame(['wp-content/plugins/demo/captured.php'], $isolatedPaths);
    }

    public function testDefaultRestorePointsBecomeIncrementalAfterBaseline(): void
    {
        $root = $this->baseDir . '/wordpress';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        file_put_contents($root . '/wp-config.php', 'stable config');
        file_put_contents($root . '/wp-content/plugins/demo/one.php', 'original one');
        file_put_contents($root . '/wp-content/plugins/demo/two.php', 'original two');

        $policy = new RestorePointSettings([
            'include_database' => false,
            'default_paths' => [$root],
            'allow_full_site_snapshots' => true,
        ]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $policy);

        $baseline = $manager->create('baseline', [], 7, false);
        self::assertTrue($baseline['ok']);
        self::assertSame(3, $baseline['files']);
        self::assertSame('full', $this->restoreManifest((string) $baseline['path'])['snapshot_mode']);
        self::assertSame(3, $this->restoreManifest((string) $baseline['path'])['hash_checks_count']);

        sleep(1);
        file_put_contents($root . '/wp-content/plugins/demo/one.php', 'changed one');
        unlink($root . '/wp-content/plugins/demo/two.php');
        file_put_contents($root . '/wp-content/plugins/demo/three.php', 'new three');

        $incremental = $manager->create('incremental', [], 7, false);
        $incrementalManifest = $this->restoreManifest((string) $incremental['path']);
        $changes = [];
        foreach ((array) $incrementalManifest['files'] as $file) {
            if (is_array($file)) {
                $changes[(string) $file['relative_path']] = (string) $file['change_type'];
            }
        }

        self::assertTrue($incremental['ok']);
        self::assertSame(3, $incremental['files']);
        self::assertSame('incremental', $incrementalManifest['snapshot_mode']);
        self::assertSame($baseline['restore_id'], $incrementalManifest['base_restore_id']);
        self::assertSame(3, $incrementalManifest['metadata_checked_count']);
        self::assertSame(0, $incrementalManifest['metadata_skipped_count']);
        self::assertSame(3, $incrementalManifest['hash_checks_count']);
        self::assertSame([
            'wp-content/plugins/demo/one.php' => 'modified',
            'wp-content/plugins/demo/three.php' => 'new',
            'wp-content/plugins/demo/two.php' => 'deleted',
        ], $changes);
        self::assertArrayHasKey('wp-config.php', (array) $incrementalManifest['file_index']);
        self::assertArrayNotHasKey('wp-config.php', $changes);

        sleep(1);
        $noChanges = $manager->create('no-changes', [], 7, false);
        $noChangesManifest = $this->restoreManifest((string) $noChanges['path']);

        self::assertTrue($noChanges['ok']);
        self::assertSame(0, $noChanges['files']);
        self::assertSame('incremental', $noChangesManifest['snapshot_mode']);
        self::assertSame($incremental['restore_id'], $noChangesManifest['base_restore_id']);
        self::assertSame(4, $noChangesManifest['indexed_files_count']);
        self::assertSame(3, $noChangesManifest['metadata_checked_count']);
        self::assertSame(0, $noChangesManifest['metadata_skipped_count']);
        self::assertSame(3, $noChangesManifest['hash_checks_count']);

        sleep(1);
        $forcedFull = $manager->create('forced-full', [], 7, false, true);
        $forcedFullManifest = $this->restoreManifest((string) $forcedFull['path']);

        self::assertTrue($forcedFull['ok']);
        self::assertSame(3, $forcedFull['files']);
        self::assertSame('full', $forcedFullManifest['snapshot_mode']);
        self::assertSame('', $forcedFullManifest['base_restore_id']);
        self::assertSame(3, $forcedFullManifest['hash_checks_count']);
    }

    public function testFullSiteRestorePointIgnoresSelectedPathManifestAsBaseline(): void
    {
        $root = $this->baseDir . '/wordpress';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        file_put_contents($root . '/wp-config.php', 'stable config');
        file_put_contents($root . '/wp-content/plugins/demo/one.php', 'original one');
        file_put_contents($root . '/wp-content/plugins/demo/two.php', 'original two');

        $policy = new RestorePointSettings([
            'include_database' => false,
            'default_paths' => [$root],
            'allow_full_site_snapshots' => true,
        ]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $policy);

        $baseline = $manager->create('baseline', [], 7, false);
        self::assertTrue($baseline['ok']);

        $selected = $manager->create('selected-only', [$root . '/wp-content/plugins/demo/one.php'], 7, false);
        $selectedManifest = $this->restoreManifest((string) $selected['path']);
        self::assertSame('selected_paths', $selectedManifest['snapshot_scope']);
        self::assertSame(1, $selectedManifest['indexed_files_count']);

        $full = $manager->create('full-again', [], 7, false);
        $fullManifest = $this->restoreManifest((string) $full['path']);

        self::assertTrue($full['ok']);
        self::assertSame('incremental', $fullManifest['snapshot_mode']);
        self::assertSame($baseline['restore_id'], $fullManifest['base_restore_id']);
        self::assertSame(0, $fullManifest['metadata_skipped_count']);
        self::assertSame(3, $fullManifest['hash_checks_count']);
        self::assertSame(0, $full['files']);
    }

    public function testRestorePointRejectsTamperedManifest(): void
    {
        $root = $this->baseDir . '/wordpress';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        file_put_contents($root . '/wp-config.php', 'original config');
        $outside = $this->baseDir . '/outside-secret.txt';
        file_put_contents($outside, 'outside secret');

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, new RestorePointSettings([
            'allow_full_site_snapshots' => true,
        ]));
        $created = $manager->create('unit-test', [$root . '/wp-config.php'], 7, false);
        self::assertTrue($created['ok']);

        file_put_contents($root . '/wp-config.php', 'changed config');
        $manifestPath = (string) $created['path'] . '/manifest.json';
        $manifest = json_decode((string) file_get_contents($manifestPath), true);
        self::assertIsArray($manifest);
        $manifest['files'][0]['backup_path'] = $outside;
        file_put_contents($manifestPath, json_encode($manifest, JSON_PRETTY_PRINT) . "\n");

        $restored = $manager->restore((string) $created['restore_id'], 7);

        self::assertFalse($restored['ok']);
        self::assertSame('Restore point was not found.', $restored['message']);
        self::assertSame('changed config', file_get_contents($root . '/wp-config.php'));
    }

        public function testRestorePointAbortsBeforeWritingWhenSnapshotHashDoesNotMatch(): void
    {
        $root = $this->baseDir . '/wordpress-snapshot-integrity';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        $config = $root . '/wp-config.php';
        $plugin = $root . '/wp-content/plugins/demo/demo.php';
        file_put_contents($config, 'original config');
        file_put_contents($plugin, 'original plugin');

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, new RestorePointSettings([
            'allow_full_site_snapshots' => true,
        ]));
        $created = $manager->create('snapshot-integrity', [$config, $plugin], 7, false);
        self::assertTrue($created['ok']);

        file_put_contents($config, 'changed config');
        file_put_contents($plugin, 'changed plugin');
        $manifest = $this->restoreManifest((string) $created['path']);
        $pluginEntry = [];
        foreach ((array) ($manifest['files'] ?? []) as $file) {
            if (is_array($file) && (string) ($file['relative_path'] ?? '') === 'wp-content/plugins/demo/demo.php') {
                $pluginEntry = $file;
                break;
            }
        }
        self::assertNotEmpty($pluginEntry);
        $snapshot = (string) $created['path'] . '/files/' . (string) $pluginEntry['backup_path'];
        file_put_contents($snapshot, 'tampered snapshot');

        $restored = $manager->restore((string) $created['restore_id'], 7, ['include_database' => false]);

        self::assertFalse($restored['ok']);
        self::assertStringContainsString('integrity verification', $restored['message']);
        self::assertSame(['wp-content/plugins/demo/demo.php'], $restored['file_errors']);
        self::assertSame('changed config', file_get_contents($config));
            self::assertSame('changed plugin', file_get_contents($plugin));
        }

        public function testProgressiveRestoreBatchPlanVerifiesEachRequestedSliceBeforeWrites(): void
        {
            $root = $this->baseDir . '/wordpress-progressive-restore-plan';
            $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
            $storage->ensure();
            mkdir($root . '/wp-content/plugins/demo', 0777, true);
            $first = $root . '/wp-content/plugins/demo/first.php';
            $second = $root . '/wp-content/plugins/demo/second.php';
            file_put_contents($first, 'first original');
            file_put_contents($second, 'second original');

            $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, new RestorePointSettings([
                'allow_full_site_snapshots' => true,
            ]));
            $created = $manager->create('progressive-restore-plan', [$first, $second], 7, false);
            self::assertTrue($created['ok']);

            $firstPlan = $manager->progressiveRestoreBatchPlan((string) $created['restore_id'], 0, 1);
            self::assertTrue($firstPlan['ok']);
            self::assertSame(2, $firstPlan['total_files']);
            self::assertCount(1, $firstPlan['file_paths']);
            self::assertFalse($firstPlan['has_database']);

            $manifest = $this->restoreManifest((string) $created['path']);
            $firstEntry = (array) ((array) ($manifest['files'] ?? []))[0];
            $snapshot = (string) $created['path'] . '/files/' . (string) ($firstEntry['backup_path'] ?? '');
            file_put_contents($snapshot, 'tampered snapshot');

            $invalidPlan = $manager->progressiveRestoreBatchPlan((string) $created['restore_id'], 0, 1);
            self::assertFalse($invalidPlan['ok']);
            self::assertSame([(string) ($firstEntry['relative_path'] ?? '')], $invalidPlan['file_errors']);
        }

    public function testRestorePointPreviewKeepsTheFullHashButCapsPreviewMemory(): void
    {
        $root = $this->baseDir . '/wordpress-preview-cap';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        $plugin = $root . '/wp-content/plugins/demo/large.php';
        $contents = "<?php\n" . str_repeat('A', 300 * 1024);
        file_put_contents($plugin, $contents);

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $created = $manager->create('preview-cap', [$plugin], 7, false);
        self::assertTrue($created['ok']);

        $preview = $manager->previewFile((string) $created['restore_id'], 'wp-content/plugins/demo/large.php');

        self::assertTrue($preview['ok']);
        self::assertSame(hash('sha256', $contents), $preview['hash']);
        self::assertSame(262144, strlen((string) $preview['contents']));
    }

    public function testRestorePointDetailsPageKeepsLargeManifestsBounded(): void
    {
        $root = $this->baseDir . '/wordpress-details-page';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);

        for ($index = 1; $index <= 40; $index++) {
            file_put_contents(
                $root . '/wp-content/plugins/demo/file-' . str_pad((string) $index, 2, '0', STR_PAD_LEFT) . '.php',
                '<?php return ' . $index . ';'
            );
        }

        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $created = $manager->create('details-page', [$root . '/wp-content/plugins/demo'], 7, false);
        self::assertTrue($created['ok']);

        $fullDetail = $manager->details((string) $created['restore_id']);
        $detail = $manager->details((string) $created['restore_id'], 2, 15, 'plugins/demo/file-');

        self::assertIsArray($fullDetail);
        self::assertIsArray($detail);
        self::assertTrue($detail['files_paginated']);
        self::assertSame(40, $detail['files_total']);
        self::assertSame(40, $detail['files_matched']);
        self::assertSame(2, $detail['file_page']);
        self::assertSame(3, $detail['file_total_pages']);
        self::assertCount(15, $detail['files']);
        self::assertSame(
            array_column(array_slice($fullDetail['files'], 15, 15), 'relative_path'),
            array_column($detail['files'], 'relative_path')
        );
    }

    public function testRestoreManifestHmacStreamsTheLegacyCanonicalPayload(): void
    {
        $root = $this->baseDir . '/wordpress-manifest-hmac';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root);
        $manifest = [
            'restore_id' => 'restore-20260810-120000-0123456789abcdef0123456789abcdef',
            'files' => [
                [
                    'relative_path' => 'wp-content/plugins/demo/alpha.php',
                    'metadata' => ['size' => 42, 'readable' => true, 'note' => null],
                ],
                [
                    'relative_path' => 'wp-content/uploads/cafÃƒÆ’Ã‚Â©/example.json',
                    'metadata' => ['readable' => false, 'size' => 0],
                ],
            ],
            'nested' => ['zeta' => ['two', 'one'], 'alpha' => 'value/with/slashes'],
            'manifest_hmac' => str_repeat('f', 64),
        ];

        $keyMethod = new ReflectionMethod(RestorePointManager::class, 'manifestHmacKey');
        $keyMethod->setAccessible(true);
        $key = (string) $keyMethod->invoke($manager);
        $legacyManifest = $manifest;
        unset($legacyManifest['manifest_hmac']);
        $legacyPayload = wp_json_encode($this->legacyCanonicalizeRestoreManifest($legacyManifest), JSON_UNESCAPED_SLASHES);
        self::assertIsString($legacyPayload);
        $expected = hash_hmac('sha256', $legacyPayload, $key);

        $hmacMethod = new ReflectionMethod(RestorePointManager::class, 'manifestHmac');
        $hmacMethod->setAccessible(true);

        self::assertSame($expected, $hmacMethod->invoke($manager, $manifest));
        self::assertStringContainsString('hash_init(', $this->methodBody($hmacMethod));
        self::assertStringNotContainsString('canonicalizeForHmac(', $this->methodBody($hmacMethod));
    }

    public function testChangedCopyCannotReplaceTheLastValidRestorePoint(): void
    {
        $root = $this->baseDir . '/wordpress';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        $dir = $root . '/wp-content/plugins/demo';
        mkdir($dir, 0777, true);
        $source = $dir . '/one.php';
        file_put_contents($source, 'old');
        $policy = new RestorePointSettings(['retention_count' => 1, 'default_paths' => [$dir]]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $policy);
        $first = $manager->create('before-change', [], 7, true, true);
        self::assertTrue($manager->recoveryReady($first['restore_id']));
        $previous = $GLOBALS['wp_filesystem'] ?? null;
        $fixture = new class {
            public $source;
            public $changed = false;
            public function copy($source, $destination, $overwrite, $mode): bool
            {
                $copied = (new \ShieldX_Test_Filesystem())->copy($source, $destination, $overwrite, $mode);
                if ($source === $this->source) {
                    // The site file stays the same, but the storage keeps other bytes.
                    file_put_contents($destination, 'bad');
                    $this->changed = true;
                }
                return $copied;
            }
            public function put_contents($path, $contents, $mode = false): bool
            {
                return (new \ShieldX_Test_Filesystem())->put_contents($path, $contents, $mode);
            }
        };
        $fixture->source = $source;
        $GLOBALS['wp_filesystem'] = $fixture;
        try {
            $second = $manager->create('during-change', [], 7, true, true);
        } finally {
            $GLOBALS['wp_filesystem'] = $previous;
        }
        self::assertTrue($fixture->changed);
        self::assertFalse($second['ok']);
        self::assertStringContainsString('Start a new restore point', $second['message']);
        self::assertStringContainsString('wp-content/plugins/demo/one.php changed', $second['message']);
        self::assertEmpty($manager->completedLocalManifest($second['restore_id']));
        self::assertTrue($manager->recoveryReady($first['restore_id']));
    }

    /** @return array<string,mixed> */
    private function pointManifest(RestorePointManager $manager, array $point): array
    {
        self::assertSame('completed', $point['status'], (string) $point['message']);
        $manifest = $manager->completedLocalManifest($point['restore_id']);
        self::assertNotSame([], $manifest);
        return $manifest;
    }

    /** @param callable(string,string,callable):bool $copy */
    private function withCopy(callable $copy, callable $work)
    {
        $previous = $GLOBALS['wp_filesystem'] ?? null;
        $GLOBALS['wp_filesystem'] = new class($copy) {
            private $copy;
            public function __construct(callable $copy)
            {
                $this->copy = $copy;
            }
            public function copy($source, $destination, $overwrite, $mode): bool
            {
                return ($this->copy)($source, $destination, static function () use ($source, $destination, $overwrite, $mode): bool {
                    return (new \ShieldX_Test_Filesystem())->copy($source, $destination, $overwrite, $mode);
                });
            }
            public function put_contents($path, $contents, $mode = false): bool
            {
                return (new \ShieldX_Test_Filesystem())->put_contents($path, $contents, $mode);
            }
        };
        try {
            return $work();
        } finally {
            $GLOBALS['wp_filesystem'] = $previous;
        }
    }

    /** Issue 1410: a file that is written all the time must not stop every backup. */
    public function testFileThatKeepsChangingIsSavedAsCopiedAndNamed(): void
    {
        [$manager, $target] = $this->restorePlanFixture(5);
        file_put_contents($target . '/live.txt', 'start');
        file_put_contents($target . '/still.php', 'still');
        $copies = 0;
        $grow = function (string $source, string $destination, callable $copy) use (&$copies): bool {
            if (basename($source) === 'live.txt') {
                ++$copies;
                file_put_contents($source, 'line ' . $copies . "\n", FILE_APPEND);
                $done = $copy();
                file_put_contents($source, 'after ' . $copies . "\n", FILE_APPEND);
                return $done;
            }
            return $copy();
        };
        $point = $this->withCopy($grow, static function () use ($manager): array {
            return $manager->create('manual', [], 7, false);
        });
        $manifest = $this->pointManifest($manager, $point);
        self::assertSame(3, $copies);
        self::assertStringContainsString('1 file changed while it was copied', $point['message']);
        self::assertStringContainsString('wp-content/plugins/demo/live.txt', $point['message']);
        $files = array_column($manifest['files'], null, 'relative_path');
        $live = $files['wp-content/plugins/demo/live.txt'];
        $stored = $manager->restoreDirectory() . '/' . $point['restore_id'] . '/files/' . $live['backup_path'];
        self::assertTrue($live['changed_during_copy']);
        self::assertSame([filesize($stored), hash_file('sha256', $stored)], [$live['size'], $live['hash']]);
        self::assertSame($live['hash'], $manifest['file_index']['wp-content/plugins/demo/live.txt']['hash']);
        self::assertArrayNotHasKey('changed_during_copy', $files['wp-content/plugins/demo/still.php']);
        self::assertSame(1, $manager->details($point['restore_id'])['file_notes']['changed']['count']);
        self::assertStringContainsString('live.txt', RestorePointManager::coverageNotice($manager->recent(1)[0]));
        self::assertTrue($manager->localRestorePointResult($point['restore_id'])['ok']);

        // A single change is only a reason to copy the file again.
        $once = 0;
        $point = $this->withCopy(static function (string $source, string $destination, callable $copy) use (&$once): bool {
            if (basename($source) === 'live.txt' && ++$once === 1) {
                file_put_contents($source, 'final');
            }
            return $copy();
        }, static function () use ($manager): array {
            return $manager->create('manual', [], 7, false);
        });
        self::assertSame([], RestorePointManager::fileNotes($this->pointManifest($manager, $point)));
        file_put_contents($target . '/live.txt', 'broken');
        self::assertTrue($manager->restore($point['restore_id'], 7, ['include_database' => false])['ok']);
        self::assertSame('final', file_get_contents($target . '/live.txt'));

        // A backup for an update must be exact, so it still stops.
        $copies = 0;
        $strict = $this->withCopy($grow, static function () use ($manager, $target): array {
            return $manager->create('update', [$target], 7, false, false, true);
        });
        self::assertSame('failed', $strict['status']);
    }

    /** Issue 1410: turning a type off, or an update that does so, is not a deletion. */
    public function testServerLogAndArchivesLeaveTheBackupWithoutBeingRecordedAsDeleted(): void
    {
        [$manager, $target] = $this->restorePlanFixture(5);
        foreach (['error_log' => 'log', 'old.tgz' => 'archive', 'a.php' => 'code'] as $name => $body) {
            file_put_contents($target . '/' . $name, $body);
        }
        // 2.8.0 saved these files as "other". Its next point sees them in the list of the point before.
        $index = new ReflectionMethod($manager, 'captureDeletedFileCandidate');
        if (PHP_VERSION_ID < 80100) {
            $index->setAccessible(true);
        }
        $manifest = ['restore_id' => 'x', 'files' => [], 'file_index' => []];
        unlink($target . '/old.tgz');
        foreach (['error_log', 'old.tgz'] as $name) {
            $arguments = ['wp-content/plugins/demo/' . $name, ['existed' => true], [$target], &$manifest];
            $index->invokeArgs($manager, $arguments);
        }
        self::assertSame([[], []], [$manifest['files'], $manifest['file_index']]);
        $saved = $this->pointManifest($manager, $manager->create('manual', [], 7, false));
        self::assertSame(['wp-content/plugins/demo/a.php'], array_column($saved['files'], 'relative_path'));

        // A 2.8.0 point can have only such files. Recovery still accepts them.
        self::assertTrue($manager->hasRecoveryFiles(['file_type_policy' => ['selected' => ['other']],
            'file_index' => ['v.mkv' => ['relative_path' => 'v.mkv', 'existed' => true]]]));
        self::assertTrue($manager->hasRecoveryFiles(['file_type_policy' => ['selected' => ['zip']],
            'file_index' => ['a.7z' => ['relative_path' => 'a.7z', 'existed' => true]]]));
    }

    /** Issue 1411: the copy gets a short name, and the site file gets its own name back. */
    public function testLongFileNamesAreBackedUpAndRestoredUnderTheirOwnName(): void
    {
        [$manager, $target] = $this->restorePlanFixture(5);
        $long = str_repeat('l', 251) . '.php';
        $utf8 = str_repeat("\u{4e2d}", 80) . '.php';
        file_put_contents($target . '/' . $long, 'long');
        file_put_contents($target . '/' . $utf8, 'utf8');
        $first = $manager->create('manual', [], 7, false);
        $manifest = $this->pointManifest($manager, $first);
        self::assertSame(['', 2], [RestorePointManager::fileNotice($manifest), $manifest['files_count']]);
        foreach ($manifest['files'] as $file) {
            self::assertLessThanOrEqual(222, strlen(basename($file['backup_path'])));
        }
        file_put_contents($target . '/' . $long, 'changed');
        unlink($target . '/' . $utf8);
        self::assertTrue($manager->restore($first['restore_id'], 7, ['include_database' => false])['ok']);
        self::assertSame(['long', 'utf8'], [file_get_contents($target . '/' . $long), file_get_contents($target . '/' . $utf8)]);
    }

    /** Issue 1411: version 2.8.0 left the point paused at this file. The next try must finish it. */
    public function testPausedPointWithALongFileNameContinues(): void
    {
        [$manager, $target] = $this->restorePlanFixture();
        $long = str_repeat('l', 251) . '.php';
        file_put_contents($target . '/' . $long, 'long');
        $job = $manager->startProgressiveCreate('scheduled_restore_point', [], 0, false);
        $read = new ReflectionMethod($manager, 'readRestoreJob');
        $write = new ReflectionMethod($manager, 'writeRestoreJob');
        if (PHP_VERSION_ID < 80100) {
            $read->setAccessible(true);
            $write->setAccessible(true);
        }
        $saved = $read->invoke($manager, $job['restore_id']);
        $saved['status'] = 'paused';
        $saved['paused_reason'] = 'Could not persist a restore point file snapshot.';
        self::assertTrue($write->invoke($manager, $job['restore_id'], $saved));
        self::assertSame('running', $manager->resumeProgressiveCreate($job['restore_id'])['status']);
        $manifest = $this->pointManifest($manager, $manager->runProgressiveCreateBatch($job['restore_id']));
        self::assertSame(['wp-content/plugins/demo/' . $long], array_column($manifest['files'], 'relative_path'));
    }

    /** Issue 1411: one file that cannot be copied is named, and the backup of all other files is finished. */
    public function testFileThatCannotBeCopiedIsNamedAndDoesNotStopTheBackup(): void
    {
        [$manager, $target] = $this->restorePlanFixture(5);
        file_put_contents($target . '/bad.php', 'bad');
        file_put_contents($target . '/good.php', 'good');
        $refuse = static function (string $source, string $destination, callable $copy): bool {
            return basename($source) !== 'bad.php' && strpos(basename($source), 'many') !== 0 && $copy();
        };
        $create = static function () use ($manager): array {
            return $manager->create('manual', [], 7, false);
        };
        $point = $this->withCopy($refuse, $create);
        $manifest = $this->pointManifest($manager, $point);
        self::assertSame(['wp-content/plugins/demo/good.php'], array_column($manifest['files'], 'relative_path'));
        self::assertArrayNotHasKey('wp-content/plugins/demo/bad.php', $manifest['file_index']);
        self::assertStringContainsString('1 file could not be copied', $point['message']);
        self::assertStringContainsString('wp-content/plugins/demo/bad.php', $point['message']);
        self::assertStringNotContainsString('space', $point['message']);
        self::assertSame([], glob($manager->restoreDirectory() . '/' . $point['restore_id'] . '/files/.write-test-*'));

        // The next point saves it, and many such files mean a problem with the storage.
        $manifest = $this->pointManifest($manager, $create());
        self::assertSame(['wp-content/plugins/demo/bad.php'], array_column($manifest['files'], 'relative_path'));
        for ($i = 0; $i < 25; ++$i) {
            file_put_contents($target . '/many' . $i . '.php', 'x');
        }
        $failed = $this->withCopy($refuse, $create);
        self::assertSame('failed', $failed['status']);
        self::assertStringContainsString('More than 20 files could not be copied', $failed['message']);
    }

    /** Issue 1412: names are kept exactly, also in the change-only point after an update from 2.8.0. */
    public function testNamesWithSpacesAndBackslashesAreExactOrNamed(): void
    {
        if (DIRECTORY_SEPARATOR !== '/') {
            self::markTestSkipped('Windows does not allow these names.');
        }
        [$manager, $target] = $this->restorePlanFixture(9);
        $base = 'wp-content/plugins/demo/';
        file_put_contents($target . '/plain.php', 'plain');
        $this->pointManifest($manager, $manager->create('manual', [], 7, false));
        mkdir($target . '/ dir ');
        $names = [' first.txt', 'last.txt ', 'plain.php ', ' dir /in  side.txt '];
        foreach ($names as $name) {
            file_put_contents($target . '/' . $name, 'body of ' . $name);
        }
        mkdir($target . '/sub');
        file_put_contents($target . '/sub/file.php', 'right');
        file_put_contents($target . '/sub\\file.php', 'wrong');
        file_put_contents($target . '/photo\\1.jpg', 'left out by its type');
        $second = $manager->create('manual', [], 7, false);
        $manifest = $this->pointManifest($manager, $second);
        self::assertSame('incremental', $manifest['snapshot_mode']);
        $saved = array_column($manifest['files'], 'hash', 'relative_path');
        $expected = [$base . 'sub/file.php' => hash('sha256', 'right')];
        foreach ($names as $name) {
            $expected[$base . $name] = hash('sha256', 'body of ' . $name);
        }
        ksort($saved);
        ksort($expected);
        self::assertSame($expected, $saved);
        self::assertSame(['name' => ['count' => 1, 'paths' => [$base . 'sub\\file.php']]], RestorePointManager::fileNotes($manifest));
        self::assertStringContainsString('backslash', $second['message']);
        self::assertSame(['wp-content/plugins/demo/last.txt '], array_column(
            $manager->details($second['restore_id'], 1, 10, 'last.txt')['files'], 'relative_path'));
        self::assertTrue($manager->previewFile($second['restore_id'], $base . ' first.txt')['ok']);

        foreach ($names as $name) {
            unlink($target . '/' . $name);
        }
        $deleted = $this->pointManifest($manager, $manager->create('manual', [], 7, false));
        self::assertCount(4, array_filter($deleted['files'], static function (array $file): bool {
            return $file['change_type'] === 'deleted';
        }));
        self::assertTrue($manager->restore($second['restore_id'], 7, ['include_database' => false, 'file_paths' => [$base . 'last.txt ']])['ok']);
        self::assertSame('body of last.txt ', file_get_contents($target . '/last.txt '));
        self::assertFileDoesNotExist($target . '/last.txt');
        self::assertTrue($manager->restore($second['restore_id'], 7, ['include_database' => false])['ok']);
        foreach ($names as $name) {
            self::assertSame('body of ' . $name, file_get_contents($target . '/' . $name));
        }
        self::assertSame('plain', file_get_contents($target . '/plain.php'));
        self::assertSame('wrong', file_get_contents($target . '/sub\\file.php'));
    }

    public function testRestorePointIgnoresLegacyCapsAndPreservesRetention(): void
    {
        $root = $this->baseDir . '/wordpress';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        file_put_contents($root . '/wp-content/plugins/demo/one.php', 'one');
        file_put_contents($root . '/wp-content/plugins/demo/two.php', str_repeat('x', 1048577));

        $policy = new RestorePointSettings([
            'include_database' => false,
            'max_files' => 1,
            'max_bytes' => 1048576,
            'retention_count' => 1,
            'default_paths' => [$root],
        ]);
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $policy);

        $first = $manager->create('policy-one', [], 7, true);
        self::assertSame(['max_files' => 0, 'max_bytes' => 0], $this->restoreManifest($first['path'])['limits']);
        sleep(1);
        $second = $manager->create('policy-two', [], 7, true, true);
        $recent = $manager->recent(5);

        self::assertTrue($first['ok']);
        self::assertTrue($second['ok']);
        self::assertSame(2, $first['files']);
        self::assertSame(1048580, $first['bytes_exported']);
        self::assertSame('', $first['database_backup_id']);
        self::assertFalse($first['truncated']);
        self::assertCount(1, $recent);
        self::assertSame($second['restore_id'], $recent[0]['restore_id']);
    }

    /**
     * Issue 1373: the site folder together with paths inside it is still the complete site.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testSiteFolderWithPathsInsideItIsACompleteBackup(): void
    {
        [$storage] = $this->changePointFixture();
        $root = $this->baseDir . '/wordpress';
        mkdir($root . '/wp-content/plugins/demo', 0777, true);
        file_put_contents($root . '/index.php', 'site');
        file_put_contents($root . '/wp-content/plugins/demo/one.php', 'one');
        $real = str_replace('\\', '/', (string) realpath($root));
        $paths = [$real, $real . '/wp-content', $real . '/index.php'];
        $saved = ['default_paths' => $paths, 'include_database' => false];
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $real, new RestorePointSettings($saved));
        $made = $manager->create('nested', [], 7, false);
        $manifest = $this->restoreManifest($made['path']);
        self::assertSame(['full_site', 'full_site', 2], [$manifest['snapshot_scope'], RestorePointManager::effectiveScope($manifest), $made['files']]);

        // Version 2.7.16 kept every path in the hash, and marked every point as a full site.
        sort($paths, SORT_STRING);
        $manifest['capture_scope_sha256'] = hash('sha256', "0\0" . implode("\0", $paths));
        self::assertSame('important_files', RestorePointManager::effectiveScope($manifest));
        update_option(RestorePointSettings::OPTION_NAME, $saved);
        \ShieldX\Core\RequestCache::clear();
        self::assertSame('full_site', RestorePointManager::effectiveScope($manifest));
        $manifest['capture_scope_sha256'] = hash('sha256', "0\0" . $paths[1]);
        self::assertSame('important_files', RestorePointManager::effectiveScope($manifest));
    }

    /**
     * Issue 1380: the private folders of other network sites are not part of a backup, and an older one never restores them.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testNetworkBackupLeavesOutThePrivateFoldersOfOtherSites(): void
    {
        eval('namespace { function is_multisite() { return defined("SHIELDX_TEST_NETWORK"); } }');
        [$storage] = $this->changePointFixture();
        $root = $this->baseDir . '/wordpress';
        $id = str_repeat('a', 32);
        $private = ['wp-content/uploads/.shield-x-' . $id . '/addons/state.txt', 'wp-content/uploads/sites/2/.shield-x-' . $id . '/addons/state.txt',
            'wp-content/uploads/sites/3/.shield-x/shadow/index.php', 'wp-content/blogs.dir/4/files/.shield-x-' . $id . '/state.txt', 'shield-x-storage/logs/state.txt'];
        $public = ['wp-content/uploads/sites/2/photo.txt', 'wp-content/uploads/sites/2/.shield-x-notes/a.txt', 'wp-content/themes/demo/.shield-x/a.txt', 'wp-content/themes/shield-x-storage/a.txt'];
        foreach (array_merge($private, $public) as $file) {
            is_dir(dirname($root . '/' . $file)) || mkdir(dirname($root . '/' . $file), 0777, true);
            file_put_contents($root . '/' . $file, 'old');
        }
        $manager = static function () use ($storage, $root): RestorePointManager {
            return new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root,
                new RestorePointSettings(['default_paths' => [$root], 'include_database' => false]), new \ShieldX\Core\FileTypeSettings(['backup' => ['php', 'txt']]));
        };
        $files = function (array $made): array {
            self::assertTrue($made['ok'], $made['message']);
            $names = array_column(array_filter($this->restoreManifest($made['path'])['files'], static function (array $file): bool {
                return !empty($file['existed']);
            }), 'relative_path');
            sort($names);
            return $names;
        };
        sort($public);
        $all = array_merge($private, $public);
        sort($all);
        // A point from before this rule holds everything.
        $old = $manager()->create('old', [], 7, false, true);
        self::assertSame($all, $files($old));
        define('SHIELDX_TEST_NETWORK', true);
        sleep(1);
        self::assertSame($public, $files($manager()->create('new', [], 7, false, true)));

        foreach ($all as $file) {
            file_put_contents($root . '/' . $file, 'now');
        }
        unlink($root . '/' . $private[1]);
        $plan = $manager()->isolatedRestorePlan($old['restore_id']);
        self::assertTrue($plan['ok'], (string) ($plan['message'] ?? ''));
        $planned = array_column($plan['files'], 'relative_path');
        sort($planned);
        self::assertSame($public, $planned);
        $restored = $manager()->restore($old['restore_id'], 7, ['database' => false]);
        self::assertTrue($restored['ok'], $restored['message']);
        foreach ($public as $file) {
            self::assertSame('old', file_get_contents($root . '/' . $file), $file);
        }
        foreach ([0, 2, 3, 4] as $index) {
            self::assertSame('now', file_get_contents($root . '/' . $private[$index]), $private[$index]);
        }
        self::assertFileDoesNotExist($root . '/' . $private[1]);
    }

    public function testCaptureContinuesPastFormerFileAndByteCaps(): void
    {
        $root = $this->baseDir . '/uncapped';
        $storage = new FileStorage($root . '/wp-content/uploads/.shield-x');
        $storage->ensure();
        $target = $root . '/wp-content/plugins/demo';
        mkdir($target, 0777, true);
        file_put_contents($target . '/next.php', 'next');
        $filesRoot = $storage->baseDir() . '/restore-points/test/files';
        mkdir($filesRoot, 0777, true);
        $settings = new RestorePointSettings(['max_files' => 100000, 'max_bytes' => 2147483648]);
        self::assertSame(0, $settings->maxFiles());
        self::assertSame(0, $settings->maxBytes());
        $manager = new RestorePointManager($storage, new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage), $root, $settings);
        // Seed counters at the former thresholds without allocating a 2 GiB fixture.
        $manifest = ['files' => array_fill(0, 100000, []), 'bytes_exported' => 2147483648, 'file_index' => [], 'truncated' => false];
        $capture = new ReflectionMethod(RestorePointManager::class, 'captureFile');
        $deleted = new ReflectionMethod(RestorePointManager::class, 'captureDeletedFileCandidate');
        if (PHP_VERSION_ID < 80100) {
            $capture->setAccessible(true);
            $deleted->setAccessible(true);
        }
        $capture->invokeArgs($manager, [$target . '/next.php', $filesRoot, &$manifest]);
        self::assertFalse($manifest['truncated']);
        self::assertSame('shieldx-restore-point-v2', $manifest['format']);
        self::assertSame([], $manifest['files']);
        self::assertNotEmpty($manifest['files_parts']);
        self::assertSame(100001, array_sum(array_map(static function (array $part): int {
            return (int) ($part['items'] ?? 0);
        }, $manifest['files_parts'])));
        self::assertSame(2147483652, $manifest['bytes_exported']);
        $nextRecord = null;
        foreach ($manifest['files_parts'] as $part) {
            self::assertIsArray($part);
            self::assertFileExists(dirname($filesRoot) . '/' . $part['path']);
            foreach (file(dirname($filesRoot) . '/' . $part['path'], FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
                $record = json_decode((string) $line, true);
                if (is_array($record) && ($record['relative_path'] ?? '') === 'wp-content/plugins/demo/next.php') {
                    $nextRecord = $record;
                    break 2;
                }
            }
        }
        self::assertIsArray($nextRecord);
        self::assertFileExists($filesRoot . '/' . $nextRecord['backup_path']);
        self::assertSame('next', file_get_contents($filesRoot . '/' . $nextRecord['backup_path']));
        $deleted->invokeArgs($manager, ['wp-content/plugins/demo/deleted.php', ['existed' => true], [$target], &$manifest]);
        self::assertFalse($manifest['truncated']);
        self::assertCount(1, $manifest['files']);
        self::assertSame('deleted', $manifest['files'][0]['change_type']);
    }

    public function testRestoreHelpersDoNotRelaxHostManagedPermissions(): void
    {
        foreach (['copyWithTemporaryWrite', 'deleteWithTemporaryWrite'] as $methodName) {
            $method = new ReflectionMethod(RestorePointManager::class, $methodName);
            $body = $this->methodBody($method);

            self::assertStringNotContainsString('chmod(', $body, $methodName . ' must not chmod restore targets.');
            self::assertStringContainsString('is_writable($parent)', $body);
            self::assertStringContainsString('is_writable($target)', $body);
        }
    }

    /**
     * @return array<string,mixed>
     */
    private function writeFile(string $path, string $contents): void
    {
        $directory = dirname($path);
        if (!is_dir($directory)) {
            mkdir($directory, 0777, true);
        }

        file_put_contents($path, $contents);
    }

    /**
     * @return array<string,mixed>
     */
    private function restoreManifest(string $restorePointPath): array
    {
        $manifest = json_decode((string) file_get_contents($restorePointPath . '/manifest.json'), true);

        self::assertIsArray($manifest);

        return $manifest;
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    private function legacyCanonicalizeRestoreManifest($value)
    {
        if (!is_array($value)) {
            return $value;
        }

        $keys = array_keys($value);
        $isList = empty($keys) || $keys === range(0, count($value) - 1);
        if (!$isList) {
            ksort($value);
        }

        foreach ($value as $key => $item) {
            $value[$key] = $this->legacyCanonicalizeRestoreManifest($item);
        }

        return $value;
    }

    private function writeSignedDatabaseFixture(DatabaseBackupManager $manager, string $path, string $id): void
    {
        $payload = ['backup_id' => $id, 'format' => 'shieldx-db-json-v1', 'tables' => []];
        $sign = new \ReflectionMethod(DatabaseBackupManager::class, 'signPayload');
        if (PHP_VERSION_ID < 80100) {
            $sign->setAccessible(true);
        }
        $payload['signature'] = ['alg' => 'hmac-sha256', 'value' => $sign->invoke($manager, $payload)];
        $this->writeDatabaseBackupPayload($path, $payload);
    }

    /**
     * @return array<string,mixed>
     */
    private function readDatabaseBackupPayload(string $path): array
    {
        if (substr($path, -4) !== '.zip') {
            $payload = json_decode((string) file_get_contents($path), true);
            self::assertIsArray($payload);

            return $payload;
        }

        self::assertTrue(class_exists('\ZipArchive'));
        $zip = new \ZipArchive();
        self::assertTrue($zip->open($path) === true);
        $entry = basename($path, '.zip') . '.json';
        $contents = $zip->getFromName($entry);
        $zip->close();
        self::assertIsString($contents);

        $payload = json_decode($contents, true);
        self::assertIsArray($payload);

        return $payload;
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function writeDatabaseBackupPayload(string $path, array $payload, int $jsonOptions = 0): void
    {
        $json = json_encode($payload, $jsonOptions);
        self::assertIsString($json);
        $json .= "\n";

        if (substr($path, -4) !== '.zip') {
            file_put_contents($path, $json);
            return;
        }

        self::assertTrue(class_exists('\ZipArchive'));
        $temporaryJson = tempnam(dirname($path), 'shieldx-test-db-json-');
        self::assertIsString($temporaryJson);
        file_put_contents($temporaryJson, $json);

        $zip = new \ZipArchive();
        self::assertTrue($zip->open($path, \ZipArchive::CREATE | \ZipArchive::OVERWRITE) === true);
        self::assertTrue($zip->addFile($temporaryJson, basename($path, '.zip') . '.json'));
        self::assertTrue($zip->close());
        unlink($temporaryJson);
    }

    private function removeDirectory(string $path): void
    {
        if (!is_dir($path)) {
            return;
        }

        $items = scandir($path);
        self::assertIsArray($items);
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }

            $child = $path . DIRECTORY_SEPARATOR . $item;
            if (is_dir($child) && !is_link($child)) {
                $this->removeDirectory($child);
            } else {
                unlink($child);
            }
        }

        rmdir($path);
    }

    private function methodBody(ReflectionMethod $method): string
    {
        $lines = file((string) $method->getFileName());

        self::assertIsArray($lines);

        return implode('', array_slice($lines, $method->getStartLine() - 1, $method->getEndLine() - $method->getStartLine() + 1));
    }

    /**
     * @param array<int,string> $queries
     */
    private function firstQueryIndex(array $queries, string $needle): int
    {
        foreach ($queries as $index => $query) {
            if (strpos($query, $needle) !== false) {
                return (int) $index;
            }
        }

        return -1;
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function resignDatabaseBackupPayload(DatabaseBackupManager $manager, array &$payload): void
    {
        $signature = isset($payload['signature']) && is_array($payload['signature']) ? $payload['signature'] : [];
        $methodName = (string) ($signature['alg'] ?? '') === 'hmac-sha256-stream-v1'
            ? 'signPayloadInDocumentOrder'
            : 'signPayload';
        $method = new ReflectionMethod($manager, $methodName);
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $payload['signature']['value'] = (string) $method->invoke($manager, $payload);
    }

    public function testBadRotationSwitchPreservesCleanup(): void
    {
        $settings = new LogRotationSettings();
        self::assertTrue($settings->save(['enabled' => true]));
        foreach (['typo', null, ''] as $flag) {
            self::assertFalse($settings->save(['enabled' => $flag]));
            self::assertTrue($settings->all()['enabled']);
        }
    }

    public function testBooleanCannotBecomeRestoreDirectory(): void
    {
        $settings = new RestorePointSettings();
        self::assertTrue($settings->save(['default_paths' => ['themes']]));
        self::assertFalse($settings->save(['default_paths' => ['plugins', true]]));
        self::assertSame(['themes'], $settings->defaultPaths([]));
    }
}

final class MaintenanceFakeWpdb
{
    public $failCommit = false;
    public $connectionId = '1';
    public $pageReadError = false;
    public $last_error = '';
    /** @var string */
    public $prefix = 'wp_';

    /** @var array<int,string> */
    public $queries = [];

    /** @var array<int,array{table:string,data:array<string,mixed>}> */
    public $inserted = [];

    /** @var array<int,int|bool> */
    public $queryResults = [];

    /** @var bool */
    public $supportsIdentifierPlaceholders = true;

    public $restoreEngine = 'InnoDB';

    /** @var array<int,string> */
    public $capabilityChecks = [];

    /** @var int */
    public $backupRowsDelayMicroseconds = 0;

    /** @var string */
    public $createSuffix = '';

    /** @var array<int,array<string,mixed>>|null */
    public $backupRows;

    /** @var array<int,array<string,mixed>> */
    public $primaryKeyRows = [];

    /** @var array<int,array<string,mixed>> */
    public $primaryKeyColumnRows = [];

    /** @var array<int,string> */
    public $resultQueries = [];

    /** @var array<int,array<string,mixed>>|null */
    public $fullTablesRows;
    public $fullColumnRows = [];
    public $restoreTriggers = [];
    public $restoreKeys = [];

    public function esc_like(string $text): string
    {
        return addcslashes($text, '%_\\');
    }

    /**
     * @param mixed ...$args
     */
    public function prepare(string $query, ...$args): string
    {
        return $query . ' /*ARGS:' . json_encode($args) . '*/';
    }

    public function has_cap(string $capability): bool
    {
        $this->capabilityChecks[] = $capability;

        return $capability === 'identifier_placeholders' && $this->supportsIdentifierPlaceholders;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function get_results(string $query, string $format): array
    {
        $this->resultQueries[] = $query;
        if (stripos($query, 'information_schema.TRIGGERS') !== false) {
            return $this->restoreTriggers;
        }
        if (stripos($query, 'information_schema.KEY_COLUMN_USAGE') !== false) {
            return $this->restoreKeys;
        }
        if (stripos($query, 'SHOW FULL COLUMNS FROM') !== false) {
            return $this->fullColumnRows;
        }
        if (stripos($query, 'SHOW KEYS FROM') !== false) {
            return $this->primaryKeyRows;
        }

        if (stripos($query, 'SHOW COLUMNS FROM') !== false) {
            return $this->primaryKeyColumnRows;
        }

        if (stripos($query, 'SHOW FULL TABLES LIKE') !== false) {
            if (is_array($this->fullTablesRows)) {
                return $this->fullTablesRows;
            }

            return [
                [
                    'Tables_in_wordpress' => 'wp_options',
                    'Table_type' => 'BASE TABLE',
                ],
                [
                    'Tables_in_wordpress' => 'wp_posts',
                    'Table_type' => 'BASE TABLE',
                ],
                [
                    'Tables_in_wordpress' => 'wp_shieldx_events',
                    'Table_type' => 'BASE TABLE',
                ],
            ];
        }

        if (stripos($query, 'SELECT * FROM `wp_options`') !== false || stripos($query, 'SELECT * FROM %i') !== false) {
            if ($this->pageReadError) {
                $this->last_error = 'Simulated database read error';
                return [];
            }
            if ($this->backupRowsDelayMicroseconds > 0) {
                usleep($this->backupRowsDelayMicroseconds);
            }

            if (is_array($this->backupRows)) {
                $offset = 0;
                $limit = count($this->backupRows);
                $cursor = null;
                if (preg_match_all('/\/\*ARGS:(.*?)\*\//', $query, $matches) > 0) {
                    $last = end($matches[1]);
                    $arguments = is_string($last) ? json_decode($last, true) : null;
                    if (stripos($query, ' WHERE `option_id` > %s') !== false && is_array($arguments) && count($arguments) >= 2) {
                        $cursor = (int) $arguments[count($arguments) - 2];
                        $limit = max(1, (int) $arguments[count($arguments) - 1]);
                    } elseif (is_array($arguments) && count($arguments) >= 2) {
                        $offset = max(0, (int) $arguments[count($arguments) - 2]);
                        $limit = max(1, (int) $arguments[count($arguments) - 1]);
                    }
                }

                if ($cursor !== null) {
                    $afterCursor = array_values(array_filter($this->backupRows, static function (array $row) use ($cursor): bool {
                        return (int) ($row['option_id'] ?? 0) > $cursor;
                    }));

                    return array_slice($afterCursor, 0, $limit);
                }

                return array_slice($this->backupRows, $offset, $limit);
            }

            return [
                [
                    'option_id' => 1,
                    'option_name' => 'siteurl',
                    'option_value' => 'http://example.test',
                    'autoload' => 'yes',
                ],
            ];
        }

        return [
            [
                'TABLE_NAME' => 'wp_options',
                'ENGINE' => 'InnoDB',
                'TABLE_ROWS' => 12,
                'DATA_LENGTH' => 2048,
                'INDEX_LENGTH' => 1024,
                'DATA_FREE' => 0,
                'UPDATE_TIME' => '2026-06-20 00:00:00',
            ],
            [
                'table_name' => 'wp_posts',
                'engine' => 'InnoDB',
                'table_rows' => 50,
                'data_length' => 3072,
                'index_length' => 0,
                'data_free' => 128,
                'update_time' => '2026-06-20 00:00:00',
            ],
            [
                'table_name' => 'wp_shieldx_events',
                'engine' => 'InnoDB',
                'table_rows' => 5,
                'data_length' => 256,
                'index_length' => 256,
                'data_free' => 0,
                'update_time' => '2026-06-20 00:00:00',
            ],
        ];
    }

    public function get_var(string $query): string
    {
        if ($query === 'SELECT CONNECTION_ID()') {
            return $this->connectionId;
        }
        return 'wordpress';
    }

    /**
     * @return array<int,string>
     */
    public function get_col(string $query): array
    {
        return ['wp_options', 'wp_posts', 'wp_shieldx_events'];
    }

    /**
     * @return array<string,string>
     */
    public function get_row(string $query, string $format): array
    {
        if (stripos($query, 'SELECT COUNT(*) AS record_count') !== false) {
            return ['record_count' => 0];
        }
        if (stripos($query, 'SHOW TABLE STATUS WHERE Name =') !== false) {
            return ['Engine' => $this->restoreEngine];
        }
        if (stripos($query, 'SHOW CREATE TABLE `wp_options`') !== false) {
            return [
                'Table' => 'wp_options',
                'Create Table' => 'CREATE TABLE `wp_options` (`option_id` bigint unsigned NOT NULL)' . $this->createSuffix,
            ];
        }

        return [];
    }

    /**
     * @param mixed $query
     */
    public function query($query)
    {
        $query = (string) $query;
        $this->queries[] = $query;
        if ($query === 'COMMIT' && $this->failCommit) {
            return false;
        }
        if (preg_match('/^INSERT INTO `?([A-Za-z0-9_]+)`?/i', $query, $match) === 1) {
            $this->inserted[] = [
                'table' => (string) $match[1],
                'data' => [],
            ];
        }

        if (!empty($this->queryResults)) {
            return array_shift($this->queryResults);
        }

        return true;
    }

    /**
     * @param array<string,mixed> $data
     */
    public function insert(string $table, array $data): bool
    {
        $this->inserted[] = [
            'table' => $table,
            'data' => $data,
        ];

        return true;
    }

}

/** One table with the key (slug, term) that understands the tuple cursor. */
final class MaintenanceKeyTableWpdb
{
    public $prefix = 'wp_';
    public $charset = 'utf8mb4';
    public $last_error = '';
    public $restoreEngine = 'InnoDB';
    public $changing = false;
    public $rows = [];
    public $queries = [];
    public $resultQueries = [];
    public $beforePage = [];
    public $uniqueRows = [];
    public $primaryKeyRows = [
        ['Key_name' => 'PRIMARY', 'Seq_in_index' => 1, 'Column_name' => 'slug'],
        ['Key_name' => 'PRIMARY', 'Seq_in_index' => 2, 'Column_name' => 'term'],
    ];
    private $pages = 0;
    private $checks = 0;

    public function __construct()
    {
        for ($term = 1; $term <= 700; $term++) {
            $this->rows[sprintf('b|%05d', $term)] = ['slug' => 'b', 'term' => (string) $term];
        }
    }

    public function esc_like(string $text): string
    {
        return $text;
    }

    public function has_cap(string $capability): bool
    {
        return false;
    }

    public function prepare(string $query, ...$args): string
    {
        return $query . ' /*ARGS:' . json_encode($args) . '*/';
    }

    public function query($query)
    {
        $this->queries[] = (string) $query;

        return true;
    }

    public function get_var(string $query): string
    {
        return '1';
    }

    public function get_col(string $query): array
    {
        return ['wp_options'];
    }

    public function get_row(string $query, $format = null): array
    {
        if (strpos($query, 'CHECKSUM TABLE') === 0) {
            return ['Checksum' => $this->changing ? (string) ++$this->checks : '7'];
        }
        if (strpos($query, 'SHOW TABLE STATUS') === 0) {
            return ['Engine' => $this->restoreEngine];
        }

        return ['Create Table' => 'CREATE TABLE `wp_options` (`slug` varchar(20) NOT NULL, `term` int NOT NULL)'];
    }

    public function get_results(string $query, $format = null): array
    {
        $this->resultQueries[] = $query;
        if (stripos($query, 'SHOW FULL TABLES') !== false) {
            return [['Tables_in_wordpress' => 'wp_options', 'Table_type' => 'BASE TABLE']];
        }
        if (stripos($query, 'COLUMNS FROM') !== false) {
            return [
                ['Field' => 'slug', 'Type' => 'varchar(20)', 'Collation' => 'utf8mb4_unicode_ci', 'Extra' => ''],
                ['Field' => 'term', 'Type' => 'int', 'Collation' => null, 'Extra' => ''],
            ];
        }
        if (stripos($query, 'SHOW KEYS') !== false) {
            return strpos($query, '<>') !== false ? $this->uniqueRows : $this->primaryKeyRows;
        }
        if (strpos($query, 'SELECT * FROM `wp_options`') !== 0) {
            return [];
        }
        $this->pages++;
        if (isset($this->beforePage[$this->pages])) {
            $this->beforePage[$this->pages]($this);
        }
        ksort($this->rows);
        if (preg_match("/AND `term` > ([0-9]+)\\).* LIMIT ([0-9]+)/", $query, $match) === 1) {
            preg_match("/`slug` > _utf8mb4 X'([0-9a-f]+)'/", $query, $slug);
            $after = sprintf('%s|%05d', hex2bin($slug[1]), $match[1]);

            return array_slice(array_values(array_filter($this->rows, static function (string $key) use ($after): bool {
                return strcmp($key, $after) > 0;
            }, ARRAY_FILTER_USE_KEY)), 0, (int) $match[2]);
        }
        preg_match('/ARGS:\[([0-9]+),([0-9]+)\]/', $query, $match);

        return array_slice(array_values($this->rows), (int) $match[1], (int) $match[2]);
    }
}
