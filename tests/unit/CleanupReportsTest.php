<?php

declare(strict_types=1);

namespace ShieldX\Maintenance {
    function get_current_blog_id(): int { return 1; }
    function current_datetime(): \DateTimeImmutable { return new \DateTimeImmutable(); }
}

namespace ShieldX\Tests {

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\CleanupReports;
use ShieldX\Maintenance\DatabaseCleanup;
use ShieldX\Storage\FileStorage;

final class CleanupReportsTest extends TestCase
{
    public function testRefusedWriteLeavesContinuationIntact(): void
    {
        update_option(CleanupReports::OPTION, ['cadence' => 'weekly']);
        wp_schedule_single_event(time() + 30, CleanupReports::HOOK);
        $GLOBALS['shieldx_test_refused_writes'] = [CleanupReports::OPTION];
        try {
            CleanupReports::configure('off', false);
            self::fail('Expected schedule failure');
        } catch (\RuntimeException $error) {
            self::assertSame('database', $error->getMessage());
            self::assertNotFalse(wp_next_scheduled(CleanupReports::HOOK));
        } finally {
            unset($GLOBALS['shieldx_test_refused_writes']);
        }
        CleanupReports::configure('off', false);
        self::assertSame('off', CleanupReports::settings()['cadence']);
    }

    public function testMissingJobDoesNotSkipTheNextWeek(): void
    {
        define('SHIELDX_STORAGE_DIR', sys_get_temp_dir() . '/shieldx-cleanup-' . bin2hex(random_bytes(6)));
        $GLOBALS['wpdb'] = (object) ['prefix' => 'wp_'];
        update_option(CleanupReports::OPTION, ['cadence' => 'weekly', 'job' => str_repeat('a', 32), 'due' => time() - 60]);
        try {
            CleanupReports::tick();
            self::assertSame('', CleanupReports::settings()['job']);
            self::assertLessThanOrEqual(time() + 3600, CleanupReports::settings()['due']);
            self::assertSame([], DatabaseCleanup::history());
        } finally {
            FileStorage::fromWordPress()->remove();
        }
    }
}
}
