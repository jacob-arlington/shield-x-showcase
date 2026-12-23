<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\EmergencyRecoveryThrottle;
use ShieldX\Security\EmergencyRecoveryThrottleStorageUnavailableException;

final class EmergencyRecoveryThrottleTest extends TestCase
{
    /** @var string */
    private $throttleDir;

    protected function setUp(): void
    {
        $this->throttleDir = sys_get_temp_dir() . '/shieldx-recovery-throttle-test-' . bin2hex(random_bytes(4));
        $GLOBALS['shieldx_test_transients'] = [];
    }

    protected function tearDown(): void
    {
        $blockedStore = $this->throttleDir . '/blocked-store';
        if (is_file($blockedStore)) {
            unlink($blockedStore);
        }

        if (is_dir($this->throttleDir)) {
            $files = glob($this->throttleDir . '/*.json');
            foreach (is_array($files) ? $files : [] as $file) {
                if (is_file($file)) {
                    unlink($file);
                }
            }

            rmdir($this->throttleDir);
        }

        unset($GLOBALS['shieldx_test_transients']);
    }

    public function testRepeatedFailuresLockRecoveryAttempts(): void
    {
        $throttle = new EmergencyRecoveryThrottle($this->throttleDir, true);
        $token = '0123456789abcdef0123456789abcdef';
        $ip = '203.0.113.10';
        $identifier = 'admin@example.test';

        for ($attempt = 0; $attempt < 4; $attempt++) {
            $result = $throttle->recordFailure($token, $ip, $identifier);
            self::assertFalse($result['locked']);
        }

        $result = $throttle->recordFailure($token, $ip, $identifier);

        self::assertTrue($result['locked']);
        self::assertSame('identifier', $result['reason']);
        self::assertGreaterThan(0, $result['retry_after']);
        self::assertTrue($throttle->assess($token, $ip, $identifier)['locked']);
    }

    public function testSuccessfulVerificationClearsFailureCounters(): void
    {
        $throttle = new EmergencyRecoveryThrottle($this->throttleDir, true);
        $token = 'abcdefabcdefabcdefabcdefabcdef12';
        $ip = '203.0.113.11';
        $identifier = 'owner@example.test';

        $throttle->recordFailure($token, $ip, $identifier);
        $throttle->recordFailure($token, $ip, $identifier);
        $throttle->recordSuccess($token, $ip, $identifier);

        self::assertFalse($throttle->assess($token, $ip, $identifier)['locked']);
    }

    public function testFileCountersAreSharedAcrossInstances(): void
    {
        $first = new EmergencyRecoveryThrottle($this->throttleDir, true);
        $second = new EmergencyRecoveryThrottle($this->throttleDir, true);
        $token = 'fedcfedcfedcfedcfedcfedcfedc1234';
        $ip = '203.0.113.12';
        $identifier = 'locked@example.test';

        for ($attempt = 0; $attempt < 4; $attempt++) {
            self::assertFalse($first->recordFailure($token, $ip, $identifier)['locked']);
        }

        $locked = $second->recordFailure($token, $ip, $identifier);

        self::assertTrue($locked['locked']);
        self::assertSame('identifier', $locked['reason']);
        self::assertGreaterThan(0, $locked['retry_after']);
        self::assertNotSame([], glob($this->throttleDir . '/*.json') ?: []);

        $second->recordSuccess($token, $ip, $identifier);

        self::assertFalse($first->assess($token, $ip, $identifier)['locked']);
    }

    public function testFileStoreFailureFailsClosedWithoutTransientFallback(): void
    {
        $throttle = new EmergencyRecoveryThrottle($this->blockedFileStore(), true);

        try {
            $throttle->assess(
                '4567890abcdef1234567890abcdef123',
                '203.0.113.14',
                'unavailable@example.test'
            );
            self::fail('A recovery throttle without its file store must fail closed.');
        } catch (EmergencyRecoveryThrottleStorageUnavailableException $error) {
            self::assertSame('Emergency recovery rate-limit storage is unavailable.', $error->getMessage());
        }

        self::assertSame([], $GLOBALS['shieldx_test_transients']);
    }

    private function blockedFileStore(): string
    {
        if (!is_dir($this->throttleDir)) {
            mkdir($this->throttleDir, 0777, true);
        }

        $blockedStore = $this->throttleDir . '/blocked-store';
        file_put_contents($blockedStore, 'not a directory');

        return $blockedStore;
    }
}
