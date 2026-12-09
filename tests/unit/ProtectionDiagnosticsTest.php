<?php

declare(strict_types=1);

namespace {
    if (!function_exists('maybe_serialize')) {
        function maybe_serialize($value) { return is_array($value) || is_object($value) ? serialize($value) : $value; }
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Core\SetupModeJob;
    use ShieldX\Maintenance\SetupScopeRestore;
    use ShieldX\Security\RateLimitOptionStore;

    final class ProtectionDiagnosticsTest extends TestCase
    {
        private $previous;

        protected function setUp(): void
        {
            $this->previous = $GLOBALS['wpdb'] ?? null;
            $GLOBALS['wpdb'] = new class {
                public $dbname = 'test';
                public $options = 'wp_options';
                public $last_error = '';
                public $result;
                public function prepare($sql, ...$args) { return $sql; }
                public function get_var($sql) { return $this->result; }
                public function get_row($sql, $format) { return $this->result; }
            };
        }

        protected function tearDown(): void
        {
            $GLOBALS['wpdb'] = $this->previous;
        }

        public function testBothLockConsumersClearEarlierFailureDetails(): void
        {
            $job = new SetupModeJob();
            $restore = new SetupScopeRestore();
            foreach ([
                [null, 'Lost connection for private-account', 'The database connection was lost'],
                ['0', '', 'Another setup operation is running'],
                [null, '', 'lock'],
            ] as [$result, $error, $expected]) {
                delete_option('shieldx_setup_scope_lock_retry');
                $GLOBALS['wpdb']->result = $result;
                $GLOBALS['wpdb']->last_error = $error;
                $message = $job->start('normal', false, 1)['message'];
                self::assertStringContainsString($expected, $message);
                self::assertStringNotContainsString('private-account', $message);
                if ($result === null) {
                    self::assertStringContainsString('hosting provider', $message);
                }
                $state = ['restore_id' => 'fixture', 'status' => 'running', 'phase' => 'prepare', 'message' => 'Preparing'];
                update_option(SetupScopeRestore::OPTION, $state);
                self::assertSame($message, $restore->step()['message']);
                self::assertSame($message, $restore->status()['message']);
                self::assertSame($state, get_option(SetupScopeRestore::OPTION));
                self::assertNotFalse(wp_next_scheduled(SetupScopeRestore::HOOK));
                foreach (['resume', 'acknowledge'] as $action) {
                    try {
                        $restore->$action();
                        self::fail('A user action requires the setup lock.');
                    } catch (\RuntimeException $failure) {
                        self::assertSame($message, $failure->getMessage());
                    }
                }
                update_option(SetupScopeRestore::CLEANUP_OPTION, ['fixture' => []]);
                $restore->cleanupStageBatch();
                self::assertNotFalse(wp_next_scheduled(SetupScopeRestore::CLEANUP_HOOK));
            }
        }

        public function testPersistentFailureStopsWithoutChangingTheCheckpoint(): void
        {
            $key = 'shieldx_setup_scope_lock_retry';
            delete_option($key);
            $checkpoint = ['restore_id' => 'retry-fixture', 'status' => 'running', 'phase' => 'prepare'];
            update_option(SetupScopeRestore::OPTION, $checkpoint);
            $restore = new SetupScopeRestore();
            $GLOBALS['wpdb']->result = null;
            for ($attempt = 1; $attempt <= 5; $attempt++) {
                wp_clear_scheduled_hook(SetupScopeRestore::HOOK);
                $result = $restore->step();
                self::assertSame('unavailable', $result['lock_failure']);
                $retry = get_option($key);
                self::assertSame($attempt, $retry['attempt']);
                if ($attempt < 5) {
                    $delay = [10, 30, 90, 270][$attempt - 1];
                    self::assertEqualsWithDelta(time() + $delay, $retry['next'], 2);
                    $restore->step();
                    self::assertSame($retry, get_option($key));
                    $retry['next'] = time() - 1;
                    update_option($key, $retry);
                }
            }
            self::assertFalse(wp_next_scheduled(SetupScopeRestore::HOOK));
            self::assertSame('uncertain', $restore->step()['status']);
            self::assertSame('paused', $restore->acknowledge()['status']);
            self::assertSame($checkpoint, get_option(SetupScopeRestore::OPTION));
            $GLOBALS['wpdb']->result = '1';
            self::assertSame('running', $restore->resume()['status']);
            self::assertFalse(get_option($key));
            self::assertNotFalse(wp_next_scheduled(SetupScopeRestore::HOOK));
        }

        public function testUnexpectedDriverObjectIsRejectedAsInvalidSettings(): void
        {
            $GLOBALS['wpdb']->result = (object) ['option_name' => 'wrong'];
            $this->expectException(\RuntimeException::class);
            $this->expectExceptionMessage('stored rate settings are invalid');
            RateLimitOptionStore::read();
        }

        public function testConflictCarriesPlainTextForNonHtmlConsumers(): void
        {
            $GLOBALS['wpdb']->result = ['option_name' => 'fixture<&>'];
            $this->expectException(\ShieldX\Security\RateLimitOptionConflict::class);
            $this->expectExceptionMessage('fixture<&>');
            RateLimitOptionStore::read();
        }
    }
}
