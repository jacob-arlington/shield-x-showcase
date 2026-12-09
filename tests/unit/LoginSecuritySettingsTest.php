<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\LoginSecurity;
use ShieldX\Security\LoginSecuritySettings;

final class LoginSecuritySettingsTest extends TestCase
{
    public function testDefaultsKeepAdminTwoFactorOptional(): void
    {
        $settings = new LoginSecuritySettings([
            'recovery_email' => 'owner@example.test',
        ]);

        self::assertTrue($settings->enabled());
        self::assertSame([], $settings->twoFactorRequiredRoles());
        self::assertFalse($settings->magicLoginEnabled());
        self::assertSame('owner@example.test', $settings->recoveryEmail());
        self::assertSame('', LoginSecuritySettings::defaultRecoveryEmail());
        self::assertSame('pending', $settings->all()['magic_login_email_status']);
        self::assertSame('', $settings->all()['magic_login_email_error']);
        self::assertSame('', $settings->all()['last_magic_login_email_sent_at']);
    }

    public function testInvalidEmailIsRejected(): void
    {
        $settings = new LoginSecuritySettings([
            'recovery_email' => 'not an email',
        ]);

        self::assertSame('', $settings->recoveryEmail());
    }

    public function testOwnerRecoveryTokenHashMatchesOriginalTokenOnly(): void
    {
        $settings = new LoginSecuritySettings([
            'recovery_email' => 'owner@example.test',
        ]);
        $token = $settings->rotateOwnerRecoveryToken(LoginSecuritySettings::hashOwnerRecoveryIp('203.0.113.9'));

        self::assertTrue($settings->ownerRecoveryTokenAvailable());
        self::assertTrue($settings->matchesOwnerRecoveryToken($token, '203.0.113.9'));
        self::assertFalse($settings->matchesOwnerRecoveryToken($token, '203.0.113.10'));
        self::assertFalse($settings->matchesOwnerRecoveryToken('different'));
        $settings->markOwnerRecoveryTokenUsed();
        self::assertFalse($settings->ownerRecoveryTokenAvailable());
        self::assertFalse($settings->matchesOwnerRecoveryToken($token, '203.0.113.9'));
    }

    public function testEmergencyRecoveryTokenCanBeMatchedAndRotated(): void
    {
        $settings = new LoginSecuritySettings([
            'recovery_email' => 'owner@example.test',
        ]);
        $token = $settings->rotateEmergencyRecoveryToken();

        self::assertSame($token, $settings->emergencyRecoveryToken());
        self::assertNotSame($token, (string) $settings->all()['emergency_recovery_token']);
        self::assertTrue($settings->matchesEmergencyRecoveryToken($token));
        self::assertFalse($settings->matchesEmergencyRecoveryToken('different'));
    }

    public function testEmergencyHashWithoutCreationTimeDoesNotMatch(): void
    {
        $token = 'fedcba9876543210fedcba9876543210';
        $settings = new LoginSecuritySettings([
            'recovery_email' => 'owner@example.test',
            'emergency_recovery_token_hash' => LoginSecuritySettings::hashEmergencyRecoveryToken($token),
        ]);

        self::assertSame('', $settings->emergencyRecoveryToken());
        self::assertSame('', $settings->ensureEmergencyRecoveryToken());
        self::assertFalse($settings->matchesEmergencyRecoveryToken($token));
    }

    public function testEmergencyRecoverySummaryRedactsTokenizedUrl(): void
    {
        if (!function_exists('openssl_encrypt') || !function_exists('openssl_decrypt')) {
            self::markTestSkipped('OpenSSL is required for encrypted emergency recovery token storage.');
        }

        $settings = new LoginSecuritySettings([
            'recovery_email' => 'owner@example.test',
        ]);
        $token = $settings->rotateEmergencyRecoveryToken();
        $summary = (new LoginSecurity($settings))->summary();

        self::assertNotSame('', $token);
        self::assertArrayNotHasKey('emergency_recovery_url', $summary);
        self::assertArrayNotHasKey('emergency_recovery_token', $summary);
        self::assertArrayNotHasKey('emergency_recovery_token_hash', $summary);
        self::assertArrayNotHasKey('owner_recovery_token_hash', $summary);
        self::assertTrue($summary['emergency_recovery_url_redacted']);
        self::assertTrue($summary['emergency_recovery_available']);
        self::assertTrue($settings->matchesEmergencyRecoveryToken($token));
        self::assertFalse($settings->matchesEmergencyRecoveryToken($token . 'bad'));
        self::assertNotSame($token, (string) $settings->all()['emergency_recovery_token']);

        $settings->markEmergencyRecoveryUsed();
        self::assertFalse($settings->matchesEmergencyRecoveryToken($token));
    }
}
