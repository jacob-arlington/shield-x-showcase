<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use ShieldX\Core\Plugin;

final class EmergencyRecoverySecurityTest extends TestCase
{
    protected function tearDown(): void
    {
        $_POST = [];
        unset($GLOBALS['shieldx_test_valid_nonces']);
    }

    public function testRecoveryActionsRequireSessionBoundNonce(): void
    {
        $plugin = Plugin::instance();
        $sessionToken = 'session-token-for-recovery-actions';
        $nonceAction = $this->invokePrivate($plugin, 'recoveryActionNonceAction', [$sessionToken]);

        $_POST = [
            'shieldx_recovery_nonce' => 'bad-nonce',
            'shieldx_recovery_actions' => ['waf_log_only'],
        ];
        $GLOBALS['shieldx_test_valid_nonces'] = [
            (string) $nonceAction => 'good-nonce',
        ];

        self::assertSame([], $this->invokePrivate($plugin, 'postedRecoveryActions', [$sessionToken]));

        $_POST['shieldx_recovery_nonce'] = 'good-nonce';
        $_POST['shieldx_recovery_actions'] = ['waf_log_only', '../bad-action', 'clear_lockouts'];

        self::assertSame(
            ['waf_log_only', 'clear_lockouts'],
            $this->invokePrivate($plugin, 'postedRecoveryActions', [$sessionToken])
        );
    }

    /**
     * @param array<int,mixed> $args
     * @return mixed
     */
    private function invokePrivate(object $object, string $methodName, array $args = [])
    {
        $method = new ReflectionMethod($object, $methodName);
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        return $method->invokeArgs($object, $args);
    }
}
