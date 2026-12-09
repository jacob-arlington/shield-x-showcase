<?php

declare(strict_types=1);

namespace {
    if (!function_exists('get_current_blog_id')) {
        function get_current_blog_id(): int { return 1; }
    }
}

namespace ShieldXRecovery {
    final class RecoveryRepository
    {
        public static function fromWordPress(): self { return new self(); }
        public function vaultDir(): string { return $GLOBALS['shieldx_init_test_vault']; }
        public function secret(): string { return str_repeat('a', 64); }
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Maintenance\TargetedMutationFence;
    use ShieldX\Storage\FileStorage;

    final class TargetedStorageInitializationTest extends TestCase
    {
        /** @runInSeparateProcess */
        public function testAuthorizedInitializationDoesNotReplaceMissingFence(): void
        {
            if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) {
                self::markTestSkipped('Durable initialization requires POSIX sync.');
            }
            $base = sys_get_temp_dir() . '/shield-x-init-' . bin2hex(random_bytes(8));
            $storage = new FileStorage($base);
            $storage->ensure();
            mkdir($base . '/vault', 0700);
            $GLOBALS['shieldx_init_test_vault'] = $base . '/vault';
            $GLOBALS['shieldx_test_current_user_can'] = true;
            $GLOBALS['wpdb'] = (object) ['options' => 'wp_options'];
            define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
            define('SHIELDX_STORAGE_DIR', $base);
            define('SHIELDX_RECOVERY_DIR', dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/');
            define('DB_NAME', 'setup_init_fixture');
            FileStorage::clearRuntimeCache();
            try {
                self::assertSame('initialized', TargetedMutationFence::initializeFromWordPress()['status']);
                self::assertSame('already_initialized', TargetedMutationFence::initializeFromWordPress()['status']);
                $files = glob($base . '/restore-points/targeted-fences/*.fence');
                self::assertCount(1, $files);
                unlink($files[0]);
                try {
                    TargetedMutationFence::initializeFromWordPress();
                    self::fail('A missing fence must not be silently recreated.');
                } catch (\RuntimeException $error) {
                    self::assertStringContainsString('partially initialized', $error->getMessage());
                }
                self::assertFileDoesNotExist($files[0]);
                $GLOBALS['shieldx_test_current_user_can'] = false;
                $this->expectException(\RuntimeException::class);
                TargetedMutationFence::initializeFromWordPress();
            } finally {
                $storage->remove();
                unset($GLOBALS['shieldx_init_test_vault'], $GLOBALS['shieldx_test_current_user_can'], $GLOBALS['wpdb']);
                FileStorage::clearRuntimeCache();
            }
        }
    }
}
