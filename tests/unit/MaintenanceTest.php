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
use ShieldX\Maintenance\ScheduledRestorePointRunner;
use ShieldX\Maintenance\ScheduledRestorePointSettings;
use ShieldX\Security\AuditLogger;
use ShieldX\Storage\FileStorage;

final class MaintenanceTest extends TestCase
{
    /** @var string */
    private $baseDir;

    protected function setUp(): void
    {
        $this->baseDir = sys_get_temp_dir() . '/shieldx-maintenance-test-' . bin2hex(random_bytes(6));
        $GLOBALS['shieldx_test_actions'] = [];
    }

    protected function tearDown(): void
    {
        (new FileStorage($this->baseDir))->remove();
        unset($GLOBALS['shieldx_test_actions']);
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
            $result = (new LogRotator($storage, $settings, $wpdb, $this->baseDir))->rotate(true);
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
        self::assertStringContainsString(gmdate('Y-m-d H:i:s', time() - (365 * 86400)), $wpdb->queries[1]);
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
        foreach ($wpdb->queries as $query) {
            self::assertStringContainsString('DELETE FROM wp_shieldx_scans WHERE started_at < %s LIMIT 1000', $query);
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
            ['nested/waf.log', 'wp-content/debug.log', 'wp-content/plugins/demo/logs/activity.txt', 'wp-content/wflogs/events.json', 'error_log', '2026-01-01.log', 'logs/debug.log'],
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

        $orphanId = 'db-' . gmdate('Ymd-His', time() + 86400) . '-cccccccccccccccccccccccccccccccc';
        $orphanMetadataPath = $directory . '/' . $orphanId . '.meta.json';
        file_put_contents($orphanMetadataPath, '{"backup_id":"' . $orphanId . '"}');

        $result = (new DatabaseBackupManager(new MaintenanceFakeWpdb(), $storage))->deleteBeforeDate(gmdate('Y-m-d', time()));

        self::assertTrue($result['ok']);
        self::assertSame(0, $result['deleted_backups']);
        self::assertSame(1, $result['deleted_files']);
        self::assertFileDoesNotExist($orphanMetadataPath);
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
        file_put_contents($oldPath . '/manifest.json', '{"restore_id":"' . $oldId . '"}');
        file_put_contents($oldPath . '/files/wp-content/plugins/demo/demo.php.shieldx-snapshot', 'snapshot');
        file_put_contents($cutoffPath . '/manifest.json', '{"restore_id":"' . $cutoffId . '"}');
        file_put_contents($newPath . '/manifest.json', '{"restore_id":"' . $newId . '"}');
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
            file_put_contents($restorePath . '/manifest.json', '{"restore_id":"' . $restoreId . '"}');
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
        file_put_contents($directory . '/' . $baseId . '/manifest.json', wp_json_encode([
            'restore_id' => $baseId,
            'snapshot_mode' => 'full',
            'base_restore_id' => '',
        ]));
        file_put_contents($directory . '/' . $oldUnrelatedId . '/manifest.json', wp_json_encode([
            'restore_id' => $oldUnrelatedId,
            'snapshot_mode' => 'full',
            'base_restore_id' => '',
        ]));
        file_put_contents($directory . '/' . $incrementalId . '/manifest.json', wp_json_encode([
            'restore_id' => $incrementalId,
            'snapshot_mode' => 'incremental',
            'base_restore_id' => $baseId,
        ]));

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
            file_put_contents($restorePath . '/manifest.json', '{"restore_id":"' . $restoreId . '"}');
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
            file_put_contents($restorePath . '/manifest.json', wp_json_encode([
                'restore_id' => $restoreId,
                'snapshot_mode' => 'full',
                'base_restore_id' => '',
            ]));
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
        file_put_contents($basePath . '/manifest.json', wp_json_encode([
            'restore_id' => $baseId,
            'snapshot_mode' => 'full',
            'base_restore_id' => '',
        ]));
        file_put_contents($incrementalPath . '/manifest.json', wp_json_encode([
            'restore_id' => $incrementalId,
            'snapshot_mode' => 'incremental',
            'base_restore_id' => $baseId,
        ]));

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
        ];
        $manager = new DatabaseBackupManager($wpdb, $storage);
        $method = new ReflectionMethod(DatabaseBackupManager::class, 'discoverTables');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertSame(['wp_options'], $method->invoke($manager));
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
                FileTypeSettings::CONTEXT_BACKUP => array_merge(FileTypeSettings::defaultTypes(), ['jpg']),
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
        self::assertSame('Local restore point files are not available.', $summary['message']);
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
        file_put_contents($backupDirectory . '/' . $withDatabase['database_backup']['backup_id'] . '.zip', 'archive');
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
        $sourceFailed = $manager->runProgressiveCreateBatch((string) $sourceCheck['restore_id'], 100, 8);
        self::assertSame('failed', $sourceFailed['status']);
        self::assertStringContainsString('integrity', (string) $sourceFailed['message']);

        $lookup = new \ReflectionMethod(RestorePointManager::class, 'lookupBaseFileIndex');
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
        $ambiguous = $manager->startProgressiveCreate('ambiguous', [], 7, false);
        self::assertFalse($ambiguous['ok']);
        self::assertStringContainsString('oversized', (string) $ambiguous['message']);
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
            for ($index = 0; $index < 505; $index++) {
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
            $runner = new ScheduledRestorePointRunner($manager, $settings);

            $first = $runner->run(false);

            self::assertSame('running', $first['status']);
            self::assertArrayHasKey('shieldx_scheduled_restore_point_progress', $GLOBALS['shieldx_test_options']);
            self::assertNotEmpty(array_filter($GLOBALS['shieldx_test_cron_mutations'], static function (array $mutation): bool {
                return ($mutation['operation'] ?? '') === 'schedule_single'
                    && ($mutation['hook'] ?? '') === ScheduledRestorePointRunner::HOOK
                    && ($mutation['args'] ?? []) === ['progress'];
            }));

            $second = $runner->run(false);

            self::assertSame('completed', $second['status']);
            self::assertSame(505, $second['files']);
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
            'default_paths' => [$root . '/wp-content/plugins/demo'],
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
        $payload['signature']['value'] = (string) $method->invoke($manager, $payload);
    }
}

final class MaintenanceFakeWpdb
{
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

    /** @var array<int,string> */
    public $capabilityChecks = [];

    /** @var int */
    public $backupRowsDelayMicroseconds = 0;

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
        if (stripos($query, 'SHOW TABLE STATUS WHERE Name =') !== false) {
            return ['Engine' => 'InnoDB'];
        }
        if (stripos($query, 'SHOW CREATE TABLE `wp_options`') !== false) {
            return [
                'Table' => 'wp_options',
                'Create Table' => 'CREATE TABLE `wp_options` (`option_id` bigint unsigned NOT NULL)',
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
