<?php

declare(strict_types=1);

namespace {
    if (!function_exists('wp_set_option_autoload')) {
        function wp_set_option_autoload($name, $autoload): bool
        {
            $GLOBALS['shieldx_test_autoload_calls'][] = [$name, $autoload];
            return true;
        }
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Security\UserProfiler;

    final class SetupProfilerAutoloadTest extends TestCase
    {
        public function testScopedSetupRecordsAutoloadMutation(): void
        {
            $GLOBALS['shieldx_test_options'] = [];
            $GLOBALS['shieldx_test_autoload_calls'] = [];
            $calls = [];
            UserProfiler::saveSettings(true, null, static function (string $phase, string $name) use (&$calls): void {
                $calls[] = [$phase, $name];
            });
            self::assertSame([
                ['begin', UserProfiler::OPTION_NAME],
                ['complete', UserProfiler::OPTION_NAME],
            ], $calls);
            self::assertSame([[UserProfiler::OPTION_NAME, true]], $GLOBALS['shieldx_test_autoload_calls']);
        }

        public function testFailedReceiptPreventsAutoloadWrite(): void
        {
            $GLOBALS['shieldx_test_options'] = [];
            $GLOBALS['shieldx_test_autoload_calls'] = [];
            try {
                UserProfiler::saveSettings(true, null, static function (): void {
                    throw new \RuntimeException('Receipt unavailable.');
                });
                self::fail('The failed receipt must propagate.');
            } catch (\RuntimeException $error) {
                self::assertSame('Receipt unavailable.', $error->getMessage());
            }
            self::assertSame([], $GLOBALS['shieldx_test_autoload_calls']);
        }
    }
}
