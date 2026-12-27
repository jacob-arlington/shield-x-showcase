<?php

declare(strict_types=1);

namespace {
    if (!function_exists('maybe_serialize')) {
        function maybe_serialize($value) { return is_array($value) || is_object($value) ? serialize($value) : $value; }
    }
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
    use ShieldX\Maintenance\GoogleDriveClient;
    use ShieldX\Maintenance\GoogleDriveSettings;
    use ShieldX\Maintenance\RestorePointManager;
    use ShieldX\Maintenance\SetupScopeJournal;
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
                public $busy = false;
                public function get_var($query) { return $this->busy ? '0' : '1'; }
            };
        }

        protected function tearDown(): void
        {
            unset($GLOBALS['shieldx_test_refused_single_events'], $GLOBALS['shieldx_test_refused_writes'], $GLOBALS['shieldx_test_refused_deletes']);
            unset($GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_cron_events'], $GLOBALS['wpdb']);
        }

        public function testRestoreSchedulingFailureCanResumeFromTheSavedPhase(): void
        {
            $job = new SetupScopeRestore();
            $GLOBALS['shieldx_test_refused_single_events'] = [SetupScopeRestore::HOOK];
            self::assertSame('paused', $job->start('restore-20261212-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'google', 1)['status']);
            self::assertSame('paused', $job->status()['status']);
            self::assertFalse(wp_next_scheduled(SetupScopeRestore::HOOK));
            unset($GLOBALS['shieldx_test_refused_single_events']);
            self::assertSame('running', $job->resume()['status']);
            self::assertNotFalse(wp_next_scheduled(SetupScopeRestore::HOOK));
            self::assertSame('prepare', $job->status()['phase']);
        }

        public function testRefusedRetryWriteStopsSchedulingWithoutChangingWorkerState(): void
        {
            $job = new SetupScopeRestore();
            $state = $job->start('restore-20261212-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'google', 1);
            wp_clear_scheduled_hook(SetupScopeRestore::HOOK);
            $GLOBALS['wpdb']->busy = true;
            $GLOBALS['shieldx_test_refused_writes'] = [SetupScopeRestore::RETRY_OPTION];
            self::assertSame('paused', $job->step()['status']);
            self::assertSame($state, get_option(SetupScopeRestore::OPTION));
            self::assertFalse(wp_next_scheduled(SetupScopeRestore::HOOK));
        }

        public function testFailedRetryReviewAndClearCannotClaimProgress(): void
        {
            $job = new SetupScopeRestore();
            $state = $job->start('restore-20261212-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'google', 1);
            update_option(SetupScopeRestore::RETRY_OPTION, [
                'checkpoint' => hash('sha256', maybe_serialize($state)), 'next' => 0,
                'reason' => 'contention', 'message' => 'Review the lock.',
            ]);
            $GLOBALS['shieldx_test_refused_writes'] = [SetupScopeRestore::RETRY_OPTION];
            self::assertSame('uncertain', $job->acknowledge()['status']);
            self::assertSame('uncertain', $job->resume()['status']);
            unset($GLOBALS['shieldx_test_refused_writes']);
            self::assertSame('paused', $job->acknowledge()['status']);
            $GLOBALS['shieldx_test_refused_deletes'] = [SetupScopeRestore::RETRY_OPTION];
            self::assertSame('paused', $job->resume()['status']);
            self::assertSame('paused', $job->status()['status']);
            unset($GLOBALS['shieldx_test_refused_deletes']);
            self::assertSame('running', $job->resume()['status']);
            self::assertFalse(get_option(SetupScopeRestore::RETRY_OPTION));
        }

        public function testFailedRestoreAcknowledgementKeepsReviewRequired(): void
        {
            $job = new SetupScopeRestore();
            update_option(SetupScopeRestore::OPTION, ['phase' => 'options_applying', 'status' => 'uncertain']);
            $GLOBALS['shieldx_test_refused_deletes'] = [SetupScopeRestore::OPTION];
            self::assertSame('uncertain', $job->acknowledge()['status']);
            self::assertSame('uncertain', $job->status()['status']);
        }

        public function testCleanupDoesNotReportSuccessWhenQueueWriteFails(): void
        {
            $GLOBALS['shieldx_test_refused_writes'] = [SetupScopeRestore::CLEANUP_OPTION];
            $this->expectException(\RuntimeException::class);
            $this->expectExceptionMessage('cleanup queue');
            SetupScopeRestore::scheduleStageCleanup('restore-20261212-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
        }

        public function testRefusedEarlierCleanupLeavesExistingWorkerScheduled(): void
        {
            $later = time() + 1800;
            wp_schedule_single_event($later, SetupScopeRestore::CLEANUP_HOOK);
            $GLOBALS['shieldx_test_refused_single_events'] = [SetupScopeRestore::CLEANUP_HOOK];
            $id = 'restore-20261212-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
            SetupScopeRestore::scheduleStageCleanup($id);
            self::assertTrue(SetupScopeRestore::cleanupPending($id));
            self::assertSame($later, wp_next_scheduled(SetupScopeRestore::CLEANUP_HOOK));
        }

        public function testRefusedFirstCleanupLeavesVisiblePendingWork(): void
        {
            $id = 'restore-20261212-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
            $GLOBALS['shieldx_test_refused_single_events'] = [SetupScopeRestore::CLEANUP_HOOK];
            SetupScopeRestore::scheduleStageCleanup($id);
            self::assertTrue(SetupScopeRestore::cleanupPending($id));
            self::assertNotEmpty(SetupScopeRestore::cleanupStatus($id)['cleanup_message']);
            unset($GLOBALS['shieldx_test_refused_single_events']);
            SetupScopeRestore::scheduleStageCleanup($id);
            self::assertNotFalse(wp_next_scheduled(SetupScopeRestore::CLEANUP_HOOK));
            self::assertSame('', SetupScopeRestore::cleanupStatus($id)['cleanup_message']);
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

        public static function cleanupCases(): array
        {
            return [['verified'], ['wrong_sha'], ['missing_sha'], ['missing_manifest'], ['upgrade'], ['changed'], ['md5_only']];
        }

        /** @dataProvider cleanupCases */
        public function testCleanupRequiresFreshMetadataForTheEntirePlan(string $case): void
        {
            $GLOBALS['shieldx_test_google_client_id'] = 'client-id.apps.googleusercontent.com';
            $GLOBALS['shieldx_test_google_client_secret'] = 'test-secret';
            try {
                $plan = [];
                foreach (['manifest.json', 'setup-scope.receipt', 'database.zip'] as $i => $name) {
                    $id = 'file-' . $i;
                    $plan[] = ['name' => $name, 'id' => $id, 'size' => strlen($id),
                        'algorithm' => 'sha256', 'hash' => hash('sha256', $id), 'md5' => md5($id)];
                }
                $legacy = $plan;
                $legacy[2]['algorithm'] = 'md5';
                $legacy[2]['hash'] = $legacy[2]['md5'];
                if ($case === 'md5_only') { $plan = $legacy; }
                $reads = [];
                $settings = new GoogleDriveSettings(['status' => GoogleDriveSettings::STATUS_CONNECTED, 'refresh_token' => 'test', 'root_folder_id' => 'root']);
                $drive = new GoogleDriveClient($settings, static function ($method, $url) use ($case, &$reads): array {
                    if (strpos($url, 'oauth2.googleapis.com') !== false) {
                        return ['code' => 200, 'body' => '{"access_token":"test","expires_in":3600}'];
                    }
                    $id = basename(parse_url($url, PHP_URL_PATH));
                    $reads[] = $id;
                    if ($case === 'missing_manifest' && $id === 'file-0' && count($reads) > 3) {
                        return ['code' => 404, 'body' => '{}'];
                    }
                    $record = ['id' => $id, 'size' => strlen($id), 'md5Checksum' => md5($id), 'sha256Checksum' => hash('sha256', $id)];
                    if ($id === 'file-2') {
                        if ($case === 'wrong_sha') { $record['sha256Checksum'] = str_repeat('0', 64); }
                        if (in_array($case, ['missing_sha', 'md5_only'], true)) { unset($record['sha256Checksum']); }
                    }
                    return ['code' => 200, 'body' => json_encode($record)];
                }, 5, 1);
                $job = new SetupScopeRestore();
                $verify = new \ReflectionMethod($job, 'verifyCleanupPlan');
                if (PHP_VERSION_ID < 80100) { $verify->setAccessible(true); }
                $state = [];
                if ($case === 'changed' || $case === 'upgrade') {
                    if ($case === 'changed') { $legacy[2]['id'] = 'other'; }
                    $state = ['index' => 2, 'plan_hash' => hash('sha256', wp_json_encode($legacy))];
                }
                if (in_array($case, ['wrong_sha', 'missing_sha', 'missing_manifest', 'changed'], true)) {
                    $this->expectException(\RuntimeException::class);
                    $this->expectExceptionMessage($case === 'changed' ? 'catalog changed' : 'unavailable or has changed');
                }
                for ($i = 1; $i <= 3; ++$i) {
                    $state = $verify->invoke($job, $plan, $state, $drive);
                    self::assertSame($i, $state['index']);
                    self::assertSame(hash('sha256', wp_json_encode($plan)), $state['plan_hash']);
                }
                self::assertNull($verify->invoke($job, $plan, $state, $drive));
                self::assertSame(['file-0', 'file-1', 'file-2', 'file-0', 'file-1', 'file-2'], $reads);
            } finally {
                unset($GLOBALS['shieldx_test_google_client_id'], $GLOBALS['shieldx_test_google_client_secret']);
            }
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

        /** @runInSeparateProcess */
        public function testBrowserCheckContinuesOnlyTheRestoreThatAskedForIt(): void
        {
            define('SHIELDX_STORAGE_DIR', sys_get_temp_dir() . '/shield-x-browser-check-' . bin2hex(random_bytes(8)));
            FileStorage::clearRuntimeCache();
            $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
            $GLOBALS['shieldx_test_current_user_can'] = true;
            $GLOBALS['shieldx_test_valid_nonces'] = ['restore-check' => 'valid'];
            $GLOBALS['shieldx_test_transients'] = [];
            $storage = FileStorage::fromWordPress();
            $storage->ensure();
            $id = 'restore-20261212-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
            $rules = "# BEGIN SHIELD-X HARDENING ROOT RULES\nOptions -Indexes\n# END SHIELD-X HARDENING ROOT RULES";
            $job = new SetupScopeRestore();
            try {
                mkdir($storage->baseDir() . '/restore-points/' . $id, 0700, true);
                $journal = new SetupScopeJournal($storage, wp_salt('auth'));
                $file = ['kind' => 'root', 'state' => ['fragment' => $rules]];
                $journal->create($id, ['file.root' => $file]);
                $journal->begin($id, 'file.root', $file, ['kind' => 'root', 'state' => ['fragment' => '']]);
                $journal->complete($id, 'file.root', ['kind' => 'root', 'state' => ['fragment' => '']]);
                $journal->seal($id);

                $failed = ['restore_id' => $id, 'source' => 'local', 'user_id' => 1, 'status' => 'failed', 'phase' => 'preflight', 'message' => ''];
                foreach ([$failed, ['phase' => 'options_applying', 'browser_check' => true] + $failed, ['status' => 'completed', 'browser_check' => true] + $failed] as $state) {
                    update_option(SetupScopeRestore::OPTION, $state);
                    try {
                        $job->prepareBrowserCheck('restore-check', 'valid');
                        self::fail('Expected no browser check for this state.');
                    } catch (\RuntimeException $error) {
                        self::assertStringContainsString('No restore is waiting', $error->getMessage());
                    }
                }

                update_option(SetupScopeRestore::OPTION, $failed + ['browser_check' => true]);
                self::assertFalse($job->prepareBrowserCheck('restore-check', 'wrong')['ok']);
                $prepared = $job->prepareBrowserCheck('restore-check', 'valid');
                self::assertTrue($prepared['ok']);
                try {
                    $job->confirmBrowserCheck('hp-' . str_repeat('0', 32), 'restore-check', 'valid');
                    self::fail('Expected an unknown browser job to be refused.');
                } catch (\RuntimeException $error) {
                    self::assertSame('failed', $job->status()['status']);
                }

                update_option(SetupModeJob::OPTION, ['status' => 'running']);
                try {
                    $job->confirmBrowserCheck($prepared['job_id'], 'restore-check', 'valid');
                    self::fail('Expected a pending setup to block the restore.');
                } catch (\RuntimeException $error) {
                    self::assertStringContainsString('pending setup', $error->getMessage());
                }
                delete_option(SetupModeJob::OPTION);

                $state = $job->confirmBrowserCheck($prepared['job_id'], 'restore-check', 'valid');
                self::assertSame(['running', 'preflight', hash('sha256', $rules)], [$state['status'], $state['phase'], $state['browser_checked_rules']]);
                self::assertArrayNotHasKey('browser_check', $state);
                self::assertNotFalse(wp_next_scheduled(SetupScopeRestore::HOOK));
                self::assertSame([], glob(ABSPATH . 'shieldx-config-check-*') ?: []);
            } finally {
                foreach (glob(ABSPATH . 'shieldx-config-check-*') ?: [] as $left) {
                    array_map('unlink', [$left . '/.htaccess', $left . '/index.php']);
                    rmdir($left);
                }
                $storage->remove();
            }
        }

        public function testRestoreCannotStartWhileAnotherSetupIsActive(): void
        {
            $GLOBALS['shieldx_test_options'][SetupModeJob::OPTION] = ['status' => 'running'];
            $this->expectException(\RuntimeException::class);
            (new SetupScopeRestore())->start('restore-20261121-120000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'local', 1);
        }

        /** @runInSeparateProcess */
        public function testCleanupRetainsFailedStageAndProcessesOtherReadyPoints(): void
        {
            $directory = sys_get_temp_dir() . '/shield-x-cleanup-queue-' . bin2hex(random_bytes(8));
            define('SHIELDX_STORAGE_DIR', $directory);
            FileStorage::clearRuntimeCache();
            $storage = FileStorage::fromWordPress();
            self::assertSame($directory, $storage->baseDir());
            $storage->ensure();
            try {
                $manager = RestorePointManager::fromWordPress();
                $ready = $manager->createSetupRestorePoint('normal', 1, ['settings' => []], 'retain')['restore_id'];
                $journal = new SetupScopeJournal($storage, wp_salt('auth'));
                $journal->confirmUnchanged($ready, 'settings', []);
                $journal->seal($ready);
                $manager->finalizeSetupRestorePoint($ready);

                $missing = 'restore-20261212-000000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
                // A pre-upgrade remote-only entry with an existing verification cursor.
                $cursor = ['index' => 2, 'plan_hash' => str_repeat('a', 64)];
                update_option(SetupScopeRestore::CLEANUP_OPTION, [$missing => $cursor]);
                $worker = new SetupScopeRestore();
                $worker->cleanupStageBatch();
                $failed = get_option(SetupScopeRestore::CLEANUP_OPTION)[$missing];
                self::assertSame(1, $failed['attempt']);
                self::assertSame('remote_backup', $failed['error']);
                self::assertSame($cursor, array_intersect_key($failed, $cursor));
                self::assertEqualsWithDelta(time() + 60, $failed['retry_at'], 2);
                self::assertEquals($failed['retry_at'], wp_next_scheduled(SetupScopeRestore::CLEANUP_HOOK));
                self::assertStringContainsString($missing, SetupScopeRestore::cleanupStatus($missing)['cleanup_message']);

                SetupScopeRestore::scheduleStageCleanup($ready);
                self::assertLessThan($failed['retry_at'], wp_next_scheduled(SetupScopeRestore::CLEANUP_HOOK));
                $worker->cleanupStageBatch();
                self::assertFalse(SetupScopeRestore::cleanupPending($ready));
                self::assertSame($failed, get_option(SetupScopeRestore::CLEANUP_OPTION)[$missing]);
                $worker->cleanupStageBatch();
                self::assertSame($failed, get_option(SetupScopeRestore::CLEANUP_OPTION)[$missing]);

                $failed['retry_at'] = time() - 1;
                update_option(SetupScopeRestore::CLEANUP_OPTION, [$missing => $failed]);
                $worker->cleanupStageBatch();
                $retried = get_option(SetupScopeRestore::CLEANUP_OPTION)[$missing];
                self::assertSame(2, $retried['attempt']);
                self::assertEqualsWithDelta(time() + 300, $retried['retry_at'], 2);
            } finally {
                $storage->remove();
            }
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
