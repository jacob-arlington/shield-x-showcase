<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\TwoFactor;

final class TwoFactorTest extends TestCase
{
    protected function setUp(): void
    {
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_transients'] = [];
    }

    public function testTotpMatchesRfcVectorForSha1SixDigits(): void
    {
        $secret = TwoFactor::base32Encode('12345678901234567890');

        self::assertSame('287082', TwoFactor::totp($secret, 59));
        self::assertTrue(TwoFactor::verifyTotp($secret, '287082', 59, 0));
        self::assertFalse(TwoFactor::verifyTotp($secret, '000000', 59, 0));
    }

    public function testRecoveryCodesCanBeHashedAndVerified(): void
    {
        $codes = TwoFactor::generateRecoveryCodes(2);

        self::assertCount(2, $codes);
        self::assertMatchesRegularExpression('/^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$/', $codes[0]);

        $hash = TwoFactor::hashRecoveryCode($codes[0]);

        self::assertTrue(TwoFactor::verifyRecoveryCode(strtolower(str_replace('-', ' ', $codes[0])), $hash));
        self::assertFalse(TwoFactor::verifyRecoveryCode($codes[1], $hash));
    }

    public function testOtpAuthUriContainsIssuerAccountAndSecret(): void
    {
        $uri = TwoFactor::otpauthUri('SHIELD-X Test', 'admin@example.test', 'JBSW Y3DP');

        self::assertStringStartsWith('otpauth://totp/', $uri);
        self::assertStringContainsString('secret=JBSWY3DP', $uri);
        self::assertStringContainsString('issuer=SHIELD-X%20Test', $uri);
    }

    public function testInvalidBase32SecretsFailClosedWithoutSilentTruncation(): void
    {
        self::assertSame('JBSWY3DP', TwoFactor::normalizeSecret('JBSW-Y3DP'));
        self::assertSame('', TwoFactor::normalizeSecret('JBSW!Y3DP'));
        self::assertSame('', TwoFactor::base32Decode('J'));
        self::assertSame('', TwoFactor::hotp('JBSW!Y3DP', 1));
        self::assertFalse(TwoFactor::verifyTotp('JBSW!Y3DP', '000000', 59, 0));
    }

    public function testNonNumericTotpCodeFailsClosedWithoutTypeError(): void
    {
        $secret = 'JBSWY3DPEHPK3PXP';

        self::assertFalse(TwoFactor::verifyTotp($secret, 'letters-only', 59, 0));
        self::assertFalse(TwoFactor::verifyTotpOnce($secret, 'letters-only', 'login:7', 59, 0));
    }

    public function testTotpOnceRejectsReplayInSameScope(): void
    {
        $secret = 'JBSWY3DPEHPK3PXP';
        $code = TwoFactor::totp($secret, 59);

        self::assertTrue(TwoFactor::verifyTotpOnce($secret, $code, 'login:7', 59, 0));
        self::assertFalse(TwoFactor::verifyTotpOnce($secret, $code, 'login:7', 59, 0));
        self::assertTrue(TwoFactor::verifyTotpOnce($secret, $code, 'emergency:7', 59, 0));
    }

    public function testTotpReplayGuardFailsClosedForActiveLockAndRecoversExpiredLock(): void
    {
        $secret = 'JBSWY3DPEHPK3PXP';
        $code = TwoFactor::totp($secret, 59);
        $counter = intdiv(59, 30);
        $fingerprint = hash('sha256', TwoFactor::normalizeSecret($secret) . '|' . $code . '|' . (string) $counter);
        $key = 'shieldx_totp_used_' . hash('sha256', 'login:7|' . $fingerprint);
        $lockKey = 'shieldx_totp_lock_' . hash('sha256', $key);

        $GLOBALS['shieldx_test_options'][$lockKey] = [
            'token' => 'another-request',
            'until' => time() + 60,
        ];
        self::assertFalse(TwoFactor::verifyTotpOnce($secret, $code, 'login:7', 59, 0));

        $GLOBALS['shieldx_test_options'][$lockKey]['until'] = time() - 1;
        self::assertTrue(TwoFactor::verifyTotpOnce($secret, $code, 'login:7', 59, 0));
    }

    /**
     * Issue 1447: a code that was used on one site of a network must not work again on another site.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testIssue1447UsedCodesCountForTheWholeNetwork(): void
    {
        eval('namespace {
            function is_multisite() { return true; }
            function get_main_site_id() { return 1; }
            function is_main_site() { return $GLOBALS["sx_blog"] === 1; }
            function switch_to_blog($id) { $GLOBALS["sx_stack"][] = $GLOBALS["sx_blog"]; $GLOBALS["sx_sites"][$GLOBALS["sx_blog"]] = $GLOBALS["shieldx_test_transients"] ?? []; $GLOBALS["sx_blog"] = $id; $GLOBALS["shieldx_test_transients"] = $GLOBALS["sx_sites"][$id] ?? []; }
            function restore_current_blog() { switch_to_blog(array_pop($GLOBALS["sx_stack"])); array_pop($GLOBALS["sx_stack"]); }
        }');
        $GLOBALS['sx_blog'] = 1;
        $GLOBALS['sx_stack'] = [];
        $GLOBALS['shieldx_test_transients'] = [];
        $secret = 'JBSWY3DPEHPK3PXP';
        $code = TwoFactor::totp($secret);
        self::assertTrue(TwoFactor::verifyTotpOnce($secret, $code, 'totp:7'));
        switch_to_blog(2);
        self::assertFalse(TwoFactor::verifyTotpOnce($secret, $code, 'totp:7'));
        self::assertSame(2, $GLOBALS['sx_blog']);
    }
}
