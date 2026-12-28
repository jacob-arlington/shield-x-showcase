<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\RateLimitSettings;

final class RateLimitSettingsTest extends TestCase
{
    public function testDefaultSettingsEnableRequestMonitoringAndLoginProtection(): void
    {
        $settings = new RateLimitSettings();
        $all = $settings->all();

        self::assertTrue($settings->requestRateEnabled());
        self::assertSame('log_only', $settings->requestRateMode());
        self::assertSame(120, $settings->requestLimit());
        self::assertSame(60, $settings->requestWindowSeconds());
        self::assertTrue($settings->loginProtectionEnabled());
        self::assertSame(5, $settings->loginFailureLimit());
        self::assertArrayHasKey('login_lockout_seconds', $all);
        self::assertFalse($settings->limitsCartRefreshesEarly());
        self::assertFalse((new RateLimitSettings(['request_limit' => 60]))->all()['limit_cart_refreshes_early'], 'Settings saved by an older version keep the old behavior.');
    }

    public function testInvalidValuesAreBoundedAndModeFallsBackToLogOnly(): void
    {
        $settings = new RateLimitSettings([
            'request_rate_mode' => 'block_everything',
            'request_limit' => 1,
            'request_window_seconds' => 999999,
            'burst_limit' => 1,
            'login_failure_limit' => 1,
            'login_window_seconds' => 10,
            'login_lockout_seconds' => 60,
        ]);

        self::assertSame('log_only', $settings->requestRateMode());
        self::assertSame(10, $settings->requestLimit());
        self::assertSame(3600, $settings->requestWindowSeconds());
        self::assertSame(5, $settings->burstLimit());
        self::assertSame(2, $settings->loginFailureLimit());
        self::assertSame(60, $settings->loginWindowSeconds());
        self::assertSame(60, $settings->loginLockoutSeconds());
    }

    public function testLoginLockoutIsNotShorterThanFailureWindow(): void
    {
        $settings = new RateLimitSettings([
            'login_window_seconds' => 3600,
            'login_lockout_seconds' => 60,
        ]);

        self::assertSame(3600, $settings->loginWindowSeconds());
        self::assertSame(3600, $settings->loginLockoutSeconds());
    }

    public function testSettingsImportAcceptsEveryRateSetting(): void
    {
        $accepted = (new \ReflectionClass(\ShieldX\Core\SettingsPortability::class))->getConstant('RATE_FIELDS');

        self::assertSame(array_keys((new RateLimitSettings())->all()), $accepted);
    }
}
