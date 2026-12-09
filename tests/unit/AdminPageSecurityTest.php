<?php

declare(strict_types=1);

namespace {
    if (!function_exists('get_userdata')) {
        function get_userdata($userId)
        {
            return $GLOBALS['shieldx_test_users'][(int) $userId] ?? false;
        }
    }

    if (!function_exists('wp_check_password')) {
        function wp_check_password($password, $hash, $userId = ''): bool
        {
            return (string) $password === (string) $hash;
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ReflectionClass;
    use ReflectionMethod;
    use ShieldX\Admin\AdminPage;

    final class AdminPageSecurityTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_users'] = [
                7 => (object) [
                    'user_pass' => 'correct-password',
                ],
            ];
            $GLOBALS['shieldx_test_current_user_id'] = 7;
            $GLOBALS['shieldx_test_session_token'] = 'admin-session';
            $GLOBALS['shieldx_test_transients'] = [];
        }

        protected function tearDown(): void
        {
            unset(
                $GLOBALS['shieldx_test_users'],
                $GLOBALS['shieldx_test_current_user_id'],
                $GLOBALS['shieldx_test_session_token'],
                $GLOBALS['shieldx_test_transients']
            );
        }

        public function testDisableTwoFactorPasswordCheckRequiresCurrentPassword(): void
        {
            self::assertFalse($this->passwordMatches(7, ''));
            self::assertFalse($this->passwordMatches(7, 'wrong-password'));
            self::assertFalse($this->passwordMatches(99, 'correct-password'));
            self::assertTrue($this->passwordMatches(7, 'correct-password'));
        }

        /**
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testCurrentUserCapabilityDecisionIsCachedForTheRequest(): void
        {
            $GLOBALS['shieldx_test_current_user_can'] = true;
            $method = new ReflectionMethod(AdminPage::class, 'currentUserCanManageShieldX');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertTrue((bool) $method->invoke(null));
            $GLOBALS['shieldx_test_current_user_can'] = false;
            self::assertTrue((bool) $method->invoke(null));
        }

        public function testHardeningRedirectDoesNotExposeFilesystemDetailsInUrl(): void
        {
            $source = file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
            self::assertIsString($source);

            $start = strpos($source, 'public function saveHardeningSettings(): void');
            $end = strpos($source, 'public function saveLockdownSettings(): void', $start);
            self::assertIsInt($start);
            self::assertIsInt($end);
            $methodSource = substr($source, $start, $end - $start);

            self::assertStringContainsString('redirectHardeningSaveError($message', $methodSource);
            self::assertStringContainsString("AdminFlashNotice::store('shieldx_hardening_error', \$message);", $methodSource);
            self::assertStringContainsString("'shieldx_hardening_error' => '1'", $methodSource);
            self::assertStringNotContainsString('rawurlencode($message', $methodSource);
        }

        public function testFileRouteTokenConcealsProtectedPathAndRejectsTampering(): void
        {
            $page = (new ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            $tokenMethod = new ReflectionMethod(AdminPage::class, 'fileRouteToken');
            $pathMethod = new ReflectionMethod(AdminPage::class, 'fileRoutePathFromToken');
            if (PHP_VERSION_ID < 80100) {
                $tokenMethod->setAccessible(true);
                $pathMethod->setAccessible(true);
            }

            $token = (string) $tokenMethod->invoke($page, 'wp-config.php');

            self::assertNotSame('', $token);
            self::assertStringNotContainsString('wp-config.php', $token);
            self::assertSame('wp-config.php', $pathMethod->invoke($page, $token));
            $tampered = ($token[0] === 'a' ? 'b' : 'a') . substr($token, 1);
            self::assertSame('', $pathMethod->invoke($page, $tampered));
        }

        private function passwordMatches(int $userId, string $password): bool
        {
            $page = (new ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
            $method = new ReflectionMethod(AdminPage::class, 'currentUserPasswordMatches');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            return (bool) $method->invoke($page, $userId, $password);
        }
    }
}
