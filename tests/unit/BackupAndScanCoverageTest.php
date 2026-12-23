<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\DatabaseTableReporter;
use ShieldX\Maintenance\GoogleDriveClient;
use ShieldX\Maintenance\GoogleDriveSettings;
use ShieldX\Scanner\DatabaseScanner;
use ShieldX\Scanner\ProgressiveDatabaseScanner;
use ShieldX\Security\UserProfiler;
use ShieldX\Storage\FileStorage;
use ShieldX\WPCLI\DatabaseCommand;

final class WP_CLI
{
    public static function error(string $message): void
    {
        throw new InvalidArgumentException($message);
    }
}

function get_user_meta($id, $key, $single)
{
    return $GLOBALS['privacy_meta'][$id][$key] ?? '';
}

function update_user_meta($id, $key, $value)
{
    $GLOBALS['privacy_meta'][$id][$key] = $value;
    return true;
}

final class BackupAndScanCoverageTest extends TestCase
{
    private function invoke($object, string $name, ...$args)
    {
        $method = new ReflectionMethod($object, $name);
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        return $method->invoke($object, ...$args);
    }

    public function testCompositeKeyCannotBeReducedToAnIntegerCursor(): void
    {
        $db = new class {
            public $prefix = 'wp_';
            public function prepare($sql, ...$args) { return $sql; }
            public function esc_like($s) { return $s; }
            public function get_results($sql)
            {
                if (strpos($sql, 'SHOW FULL TABLES') === 0) {
                    return [
                        ['Tables_in_demo' => 'wp_posts', 'Table_type' => 'BASE TABLE'],
                        ['Tables_in_demo' => 'wp_sales-data', 'Table_type' => 'BASE TABLE'],
                    ];
                }
                return strpos($sql, 'SHOW KEYS') === 0
                    ? [['Column_name' => 'parent_id', 'Seq_in_index' => 1], ['Column_name' => 'part-no', 'Seq_in_index' => 2]]
                    : [['Type' => 'bigint']];
            }
        };
        $manager = new DatabaseBackupManager($db, new FileStorage(sys_get_temp_dir()));
        self::assertSame('', $this->invoke($manager, 'tableNumericPrimaryKeyColumn', 'wp_posts'));
        self::assertSame(' ORDER BY `parent_id`, `part-no`', $this->invoke($manager, 'tableOrderBySql', 'wp_posts'));
        self::assertSame(['part-no' => 2], $this->invoke($manager, 'cleanRestoreRow', ['part-no' => 2]));
        self::assertSame([], $this->invoke($manager, 'discoverTables'));
    }

    public function testBlankCliSelectionsDoNotExpandToAll(): void
    {
        $command = (new ReflectionClass(DatabaseCommand::class))->newInstanceWithoutConstructor();
        foreach (['paths', 'tables'] as $key) {
            self::assertSame([], $this->invoke($command, 'selection', [], $key));
            self::assertSame(['a', 'b'], $this->invoke($command, 'selection', [$key => 'a, b'], $key));
            foreach (['', ' , ', 'a,,b', '0', true] as $value) {
                try {
                    $this->invoke($command, 'selection', [$key => $value], $key);
                    self::fail('Invalid selection was accepted');
                } catch (InvalidArgumentException $e) {
                    self::assertStringContainsString('--' . $key, $e->getMessage());
                }
            }
        }
    }

    public function testErasureInvalidatesOnlyTheAffectedUsersQueuedVisits(): void
    {
        $db = new class {
            public $prefix = 'wp_';
            public $ids = [];
            public function update(...$args) { return 1; }
            public function insert($table, $row) { $this->ids[] = $row['user_id']; return true; }
            public function get_var($sql) { return 'wp_shieldx_user_events'; }
            public function query($sql) { return 1; }
            public function prepare($sql, ...$args) { return $sql; }
            public function esc_like($s) { return $s; }
        };
        UserProfiler::saveSettings(true);
        $worker = new UserProfiler($db);
        foreach ([7, 8] as $id) {
            $GLOBALS['shieldx_test_current_user_id'] = $id;
            $worker->recordRequest(['method' => 'POST', 'uri' => '/test']);
        }
        (new UserProfiler($db))->erasePersonalDataForUser(7);
        $worker->flush();
        self::assertSame([8], $db->ids);
    }

    public function testDrivePollDeadlineAndExpiry(): void
    {
        $calls = 0;
        $settings = new GoogleDriveSettings([
            'oauth_client_id' => 'test', 'oauth_client_secret' => 'secret', 'status' => 'pending',
            'device_code' => 'fixture', 'device_interval' => 25, 'device_expires_at' => gmdate('c', time() + 120),
        ]);
        $client = new GoogleDriveClient($settings, static function () use (&$calls) {
            ++$calls;
            return ['code' => 400, 'body' => '{"error":"slow_down"}'];
        });
        $manager = new BackupStorageManager(new FileStorage(sys_get_temp_dir()), null, $settings, $client);
        self::assertSame('slow_down', $manager->completeGoogleAuth()['status']);
        self::assertSame(30, $settings->pendingSummary()['interval']);
        self::assertSame('authorization_pending', $manager->completeGoogleAuth()['status']);
        $settings->save(['device_expires_at' => gmdate('c', time() - 10)]);
        self::assertSame('expired_token', $manager->completeGoogleAuth()['status']);
        self::assertSame('', $settings->deviceCode());
        self::assertSame(1, $calls);
    }

    public function testSummaryIncludesTablesBeyondTheDisplayCap(): void
    {
        $db = new class {
            public $prefix = 'wp_';
            public function prepare($sql, ...$args) { return $sql; }
            public function get_results($sql)
            {
                $rows = array_fill(0, 80, ['table_name' => 'wp_large', 'data_length' => 10]);
                $rows[] = ['table_name' => 'wp_shieldx_events', 'data_length' => 4];
                return $rows;
            }
            public function get_row($sql)
            {
                TestCase::assertStringNotContainsString('LIMIT', $sql);
                return ['tables_count' => 81, 'data_bytes' => 804, 'shieldx_total_bytes' => 4];
            }
        };
        $report = (new DatabaseTableReporter($db))->report();
        self::assertCount(80, $report['tables']);
        self::assertSame(81, $report['totals']['tables']);
        self::assertSame(804, $report['totals']['total_bytes']);
        self::assertSame(4, $report['totals']['shieldx_total_bytes']);
    }

    public function testUnavailableFullReadRemainsPartialAcrossPhases(): void
    {
        $db = new class {
            public $prefix = 'wp_', $posts = 'wp_posts', $postmeta = 'wp_postmeta', $users = 'wp_users';
            public $usermeta = 'wp_usermeta', $options = 'wp_options', $comments = 'wp_comments', $last_error = '';
            public function prepare($sql, ...$args) { return $sql; }
            public function get_results($sql)
            {
                return strpos($sql, 'FROM wp_posts') !== false && strpos($sql, 'ID >') !== false
                    ? [['ID' => 81, 'scan_bytes' => 20123, 'post_type' => 'post']] : [];
            }
        };
        $scanner = new DatabaseScanner($db, []);
        $progress = new ProgressiveDatabaseScanner($scanner);
        $state = $progress->start('deep');
        for ($i = 0; $i < 10 && $state['status'] === 'running'; ++$i) {
            $state = $progress->step($state)['state'];
        }
        foreach ([$scanner->scan(), $progress->result($state)] as $result) {
            self::assertSame('partial', $result['status']);
            self::assertSame(1, $result['unread_rows']);
            self::assertSame(0, $result['items_scanned']);
        }
    }
}
