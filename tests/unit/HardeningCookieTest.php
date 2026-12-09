<?php

declare(strict_types=1);

namespace {
    if (!function_exists('is_ssl')) {
        function is_ssl(): bool
        {
            return !empty($GLOBALS['shieldx_test_is_ssl']);
        }
    }
}

namespace ShieldX\Security {
    if (!function_exists(__NAMESPACE__ . '\\headers_sent')) {
        function headers_sent(&$filename = null, &$line = null): bool
        {
            $filename = null;
            $line = null;

            return !empty($GLOBALS['shieldx_test_headers_sent']);
        }
    }

    if (!function_exists(__NAMESPACE__ . '\\setcookie')) {
        function setcookie($name, $value = '', array $options = []): bool
        {
            $GLOBALS['shieldx_test_setcookies'][] = [
                'name' => (string) $name,
                'value' => (string) $value,
                'options' => $options,
            ];

            return (bool) ($GLOBALS['shieldx_test_setcookie_result'] ?? true);
        }
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Security\Hardening;
    use ShieldX\Security\HardeningSettings;
    use ShieldX\Security\HumanChallenge;
    use ShieldX\Security\HumanChallengeSettings;

    final class HardeningCookieTest extends TestCase
    {
        protected function setUp(): void
        {
            unset($GLOBALS['shieldx_test_headers_sent'], $GLOBALS['shieldx_test_setcookies'], $GLOBALS['shieldx_test_setcookie_result'], $GLOBALS['shieldx_test_is_ssl']);
            $_COOKIE = [];
            unset($_SERVER['HTTP_X_FORWARDED_PROTO'], $_SERVER['HTTPS'], $_SERVER['SERVER_PORT']);
        }

        protected function tearDown(): void
        {
            unset($GLOBALS['shieldx_test_headers_sent'], $GLOBALS['shieldx_test_setcookies'], $GLOBALS['shieldx_test_setcookie_result'], $GLOBALS['shieldx_test_is_ssl']);
            $_COOKIE = [];
            unset($_SERVER['HTTP_X_FORWARDED_PROTO'], $_SERVER['HTTPS'], $_SERVER['SERVER_PORT']);
        }

        public function testAccessCookieDoesNotMutateCurrentRequestWhenHeadersAlreadySent(): void
        {
            $_COOKIE = [];
            $GLOBALS['shieldx_test_headers_sent'] = true;

            Hardening::setAccessCookie(new HardeningSettings([
                'admin_gate_key' => 'private-entry',
            ]));

            self::assertArrayNotHasKey(Hardening::cookieName(), $_COOKIE);
            self::assertSame([], $GLOBALS['shieldx_test_setcookies'] ?? []);
        }

        public function testAccessCookieMutatesCurrentRequestOnlyAfterSetCookieSucceeds(): void
        {
            $_COOKIE = [];

            Hardening::setAccessCookie(new HardeningSettings([
                'admin_gate_key' => 'private-entry',
            ]));

            self::assertSame(Hardening::cookieValue('private-entry'), $_COOKIE[Hardening::cookieName()] ?? '');
            self::assertSame(Hardening::cookieName(), $GLOBALS['shieldx_test_setcookies'][0]['name'] ?? '');
            self::assertSame('Lax', $GLOBALS['shieldx_test_setcookies'][0]['options']['samesite'] ?? '');
        }

        public function testAccessCookieDoesNotMutateCurrentRequestWhenSetCookieFails(): void
        {
            $_COOKIE = [];
            $GLOBALS['shieldx_test_setcookie_result'] = false;

            Hardening::setAccessCookie(new HardeningSettings([
                'admin_gate_key' => 'private-entry',
            ]));

            self::assertArrayNotHasKey(Hardening::cookieName(), $_COOKIE);
            self::assertSame(Hardening::cookieName(), $GLOBALS['shieldx_test_setcookies'][0]['name'] ?? '');
        }

        public function testAccessCookieUsesStrictSameSiteOnlyOnHttpsWhenEnabled(): void
        {
            $_COOKIE = [];
            $GLOBALS['shieldx_test_is_ssl'] = true;

            Hardening::setAccessCookie(new HardeningSettings([
                'admin_gate_key' => 'private-entry',
                'admin_gate_strict_cookie' => true,
            ]));

            self::assertTrue($GLOBALS['shieldx_test_setcookies'][0]['options']['secure'] ?? false);
            self::assertSame('Strict', $GLOBALS['shieldx_test_setcookies'][0]['options']['samesite'] ?? '');
        }

        public function testAccessCookieUsesSecureFlagBehindHttpsProxy(): void
        {
            $_COOKIE = [];
            $_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';

            Hardening::setAccessCookie(new HardeningSettings([
                'admin_gate_key' => 'private-entry',
                'admin_gate_strict_cookie' => true,
            ]));

            self::assertTrue($GLOBALS['shieldx_test_setcookies'][0]['options']['secure'] ?? false);
            self::assertSame('Strict', $GLOBALS['shieldx_test_setcookies'][0]['options']['samesite'] ?? '');
        }

        public function testHumanChallengeCookieUsesSecureFlagBehindHttpsProxy(): void
        {
            $_COOKIE = [];
            $_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
            $challenge = new HumanChallenge(new HumanChallengeSettings());
            $method = new \ReflectionMethod(HumanChallenge::class, 'setPassCookie');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $method->invoke($challenge, [
                'ip' => '203.0.113.10',
                'user_agent' => 'Mozilla',
                'uri' => '/checkout',
            ], ['SX-WAF-TEST'], '/checkout');

            self::assertTrue($GLOBALS['shieldx_test_setcookies'][0]['options']['secure'] ?? false);
            self::assertSame('Lax', $GLOBALS['shieldx_test_setcookies'][0]['options']['samesite'] ?? '');
        }
    }
}
