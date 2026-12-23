<?php

declare(strict_types=1);

namespace {
    function _get_cron_array(): array
    {
        return $GLOBALS['shieldx_scan_rows'] ?? [];
    }

    function wp_get_scheduled_event($hook, $args = [], $timestamp = null)
    {
        return $GLOBALS['shieldx_test_scan_event'] ?? false;
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Core\SchedulerBridge;
    use ShieldX\Core\SetupModeManager;

    final class SetupScanTimingTest extends TestCase
    {
        public function testDuplicateScanRaisesWarning(): void
        {
            add_filter(SchedulerBridge::ACTIVE_FILTER, static fn() => true);
            $GLOBALS['shieldx_test_scan_event'] = (object) ['schedule' => false, 'timestamp' => time() + 10];
            $GLOBALS['shieldx_scan_rows'] = [time() + 60 => [\ShieldX\Scanner\ScheduledScanRunner::HOOK => [
                ['schedule' => 'twicedaily', 'args' => ['file'], 'interval' => 43200],
            ]]];
            $GLOBALS['shieldx_scan_rows'][time() + 120] = reset($GLOBALS['shieldx_scan_rows']);
            try {
                $state = (new SetupModeManager())->apply('extreme', ['create_restore_point' => false]);
                self::assertNotEmpty(preg_grep('/Multiple recurring file scans/', $state['warnings']));
            } finally {
                unset($GLOBALS['shieldx_scan_rows'], $GLOBALS['shieldx_test_scan_event']);
            }
        }

        public function testRecurrenceNameCannotHideIncorrectScanTiming(): void
        {
            add_filter(SchedulerBridge::ACTIVE_FILTER, static fn() => true);
            foreach ([[43200, 60, 0], [86400, 60, 3], [43200, 604800, 3]] as [$seconds, $delay, $expected]) {
                $GLOBALS['shieldx_test_scan_event'] = (object) [
                    'schedule' => 'twicedaily', 'timestamp' => time() + $delay, 'interval' => $seconds,
                ];
                $state = (new SetupModeManager())->apply('extreme', ['create_restore_point' => false]);
                self::assertCount($expected, preg_grep('/selected profile/', $state['warnings']));
            }
        }

        public function testContinuationDoesNotHideRecurringScan(): void
        {
            add_filter(SchedulerBridge::ACTIVE_FILTER, static fn() => true);
            $GLOBALS['shieldx_test_scan_event'] = (object) ['schedule' => false, 'timestamp' => time() + 10];
            $GLOBALS['shieldx_scan_rows'] = [time() + 60 => [\ShieldX\Scanner\ScheduledScanRunner::HOOK => [
                ['schedule' => 'twicedaily', 'args' => ['file'], 'interval' => 43200],
            ]]];
            try {
                $state = (new SetupModeManager())->apply('extreme', ['create_restore_point' => false]);
                self::assertEmpty(preg_grep('/No recurring file scan/', $state['warnings']));
            } finally {
                unset($GLOBALS['shieldx_scan_rows'], $GLOBALS['shieldx_test_scan_event']);
            }
        }
    }
}
