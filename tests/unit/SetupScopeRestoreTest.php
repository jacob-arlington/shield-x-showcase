<?php

declare(strict_types=1);

namespace {
    if (!function_exists('user_can')) {
        function user_can($user, $capability): bool
        {
            return (int) $user > 0 && (string) $capability === 'manage_options';
        }
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Core\SetupModeJob;
    use ShieldX\Maintenance\DatabaseBackupManager;
    use ShieldX\Maintenance\RestorePointManager;
    use ShieldX\Maintenance\SetupScopeRestore;
    use ShieldX\Storage\FileStorage;

    final class SetupScopeRestoreTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_options'] = [];
            $GLOBALS['shieldx_test_cron_events'] = [];
            $GLOBALS['wpdb'] = new class {
                public $options = 'wp_options';
                public $dbname = 'test';
                public function prepare($query, ...$args) { return $query; }
                public function get_var($query) { return '1'; }
            };
        }

        protected function tearDown(): void
        {
            unset($GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_cron_events'], $GLOBALS['wpdb']);
        }

        public function testInterruptedMutationRequiresReviewRatherThanAutomaticRetry(): void
        {
            $GLOBALS['shieldx_test_options'][SetupScopeRestore::OPTION] = [
                'status' => 'running', 'phase' => 'options_applying',
                'restore_id' => 'restore-20261121-120000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                'user_id' => 1,
            ];
            $job = new SetupScopeRestore();
            self::assertSame('uncertain', $job->step()['status']);
            self::assertSame('uncertain', $job->step()['status']);
            self::assertSame('', $job->acknowledge()['status']);
        }

        /** @runInSeparateProcess */
        public function testExperimentalRestoreCannotMutateWithoutItsQuarantineIdentity(): void
        {
            define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
            $GLOBALS['shieldx_test_options'][SetupScopeRestore::OPTION] = [
                'status' => 'running', 'phase' => 'options',
                'restore_id' => 'restore-20261121-120000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                'user_id' => 1,
            ];
            $result = (new SetupScopeRestore())->step();
            self::assertSame('failed', $result['status']);
            self::assertStringContainsString('quarantine', $result['message']);
            self::assertSame('options', $result['phase']);
        }

        public function testRestoreCannotStartWhileAnotherSetupIsActive(): void
        {
            $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = ['status' => 'running'];
            $this->expectException(\RuntimeException::class);
            (new SetupScopeRestore())->start('restore-20261121-120000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'local', 1);
        }

        public function testDeletionPreservesScopedPointWhenSetupLockIsBusy(): void
        {
            $GLOBALS['wpdb'] = new class {
                public $options = 'wp_options';
                public $dbname = 'test';
                public function prepare($query, ...$args) { return $query; }
                public function get_var($query) { return '0'; }
            };
            $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-scope-delete-' . bin2hex(random_bytes(8)));
            $storage->ensure();
            $root = $storage->baseDir() . '/restore-points';
            $directory = $root . '/restore-20261121-120000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
            mkdir($directory, 0700, true);
            file_put_contents($directory . '/manifest.json', 'preserve');
            try {
                $manager = new RestorePointManager($storage, new DatabaseBackupManager(null, $storage));
                $delete = new \ReflectionMethod(RestorePointManager::class, 'deleteScopedRestoreDirectory');
                if (PHP_VERSION_ID < 80100) {
                    $delete->setAccessible(true);
                }
                $result = $delete->invoke($manager, $directory, $root, ['snapshot_scope' => 'setup_changes']);
                self::assertFalse($result['ok']);
                self::assertFileExists($directory . '/manifest.json');
            } finally {
                $storage->remove();
            }
        }
    }
}
