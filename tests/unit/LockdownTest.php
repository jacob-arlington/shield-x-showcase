<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\Plugin;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Security\AuditLogger;
use ShieldX\Security\Hardening;
use ShieldX\Security\Lockdown;
use ShieldX\Security\LockdownSettings;
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\FilesystemAdapter;

final class LockdownTest extends TestCase
{
    /** @var string */
    private $rootDir;

    /** @var string */
    private $workspace;

    protected function setUp(): void
    {
        $GLOBALS['shieldx_test_current_user_can'] = true;
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_valid_nonces'] = [
            'shieldx_test_lockdown_apply' => 'valid-lockdown-nonce',
            'shieldx_test_lockdown_force_revert' => 'valid-force-revert-nonce',
        ];
        $this->workspace = sys_get_temp_dir() . '/shieldx-lockdown-' . bin2hex(random_bytes(6));
        $this->rootDir = $this->workspace . '/tenant-document-root';
        $this->makeDirectory($this->rootDir . '/wp-admin/includes');
        $this->makeDirectory($this->rootDir . '/wp-includes/js/tinymce/langs');
        $this->makeDirectory($this->rootDir . '/wp-includes/theme-compat');
        $this->makeDirectory($this->rootDir . '/wp-content/uploads');
        $this->makeDirectory($this->rootDir . '/wp-content/cache');
        $this->makeDirectory($this->rootDir . '/wp-content/upgrade');
        $this->makeDirectory($this->rootDir . '/wp-content/plugins');
        $this->makeDirectory($this->rootDir . '/wp-content/themes');
        file_put_contents($this->rootDir . '/wp-admin/includes/update.php', "<?php\n");
        file_put_contents($this->rootDir . '/wp-config.php', "<?php\n");
        file_put_contents($this->rootDir . '/.htaccess', "# existing rules\n");
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['shieldx_test_current_user_can'], $GLOBALS['shieldx_test_valid_nonces'], $GLOBALS['shieldx_test_options']);
        (new FileStorage($this->rootDir . '/wp-content/uploads/.shieldx'))->remove();
        $this->removePath($this->workspace);
    }

    public function testPreviewIncludesDirectAccessAndNoExecActions(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings());
        $preview = $lockdown->preview([
            'read_only_enabled' => false,
            'no_exec_enabled' => true,
            'directory_index_off' => true,
        ]);

        $types = array_map(static function (array $action): string {
            return (string) $action['type'];
        }, $preview['actions']);

        self::assertContains('write_root_protect_stub', $types);
        self::assertNotContains('security_headers', $types);
        self::assertNotContains('runtime_constant', $types);
        self::assertSame(4, $preview['summary']['no_exec_dirs']);
    }

    public function testDisabledReadOnlyStatusIsProspectiveEvenWhenPathsLookReadOnly(): void
    {
        foreach ([
            $this->rootDir . '/wp-admin',
            $this->rootDir . '/wp-admin/includes',
            $this->rootDir . '/wp-includes',
            $this->rootDir . '/wp-includes/js',
            $this->rootDir . '/wp-includes/js/tinymce',
            $this->rootDir . '/wp-includes/js/tinymce/langs',
            $this->rootDir . '/wp-includes/theme-compat',
            $this->rootDir . '/wp-content/plugins',
            $this->rootDir . '/wp-content/themes',
        ] as $directory) {
            chmod($directory, 0555);
        }
        chmod($this->rootDir . '/wp-admin/includes/update.php', 0444);
        chmod($this->rootDir . '/wp-config.php', 0444);

        $status = $this->lockdown(new LockdownSettings(['enabled' => false]))->status();
        $readOnlyActions = array_values(array_filter((array) $status['preview']['actions'], static function ($action): bool {
            return is_array($action) && (string) ($action['type'] ?? '') === 'chmod_readonly';
        }));

        // The fixture deliberately uses its own root while WP_PLUGIN_DIR can
        // point at the test runner's global WordPress path. This check is
        // about a disabled Lockdown remaining prospective, not a fixed count
        // of host-specific targets.
        self::assertNotEmpty($readOnlyActions);
        self::assertSame(['will_apply'], array_values(array_unique(array_column($readOnlyActions, 'status'))));
    }

    public function testPermissionChangesAllowOnlyStrictChildrenOfTheConfiguredRoot(): void
    {
        $child = $this->rootDir . '/wp-config.php';

        self::assertTrue(FilesystemAdapter::permissionChangeAllowed($child, $this->rootDir));
        self::assertFalse(FilesystemAdapter::permissionChangeAllowed($this->rootDir, $this->rootDir));
        self::assertFalse(FilesystemAdapter::permissionChangeAllowed($this->workspace, $this->rootDir));
    }

    public function testNoExecBlocksExecutablePathInfo(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings([
            'enabled' => true,
            'policy' => [
                'no_exec_enabled' => true,
            ],
        ]));

        $decision = $lockdown->assessRequest([
            'uri' => '/wp-content/uploads/shell.php/x.jpg',
        ]);

        self::assertSame('lockdown_no_exec_path', $decision['reason']);
    }

    public function testPermissionFixRootScopeExcludesTheWordPressRootDirectory(): void
    {
        $method = new \ReflectionMethod(Lockdown::class, 'permissionFixRootTargets');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $targets = $method->invoke($this->lockdown(new LockdownSettings()));

        self::assertIsArray($targets);
        self::assertNotContains($this->rootDir, $targets);
        self::assertContains($this->rootDir . '/.htaccess', $targets);
    }

    public function testReadOnlyTargetsExcludeFilesAlongsideTheWordPressRoot(): void
    {
        $outsideConfig = $this->workspace . '/wp-config.php';
        file_put_contents($outsideConfig, "<?php\n");
        $method = new \ReflectionMethod(Lockdown::class, 'readOnlyTargets');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $targets = $method->invoke($this->lockdown(new LockdownSettings()), ['read_only_enabled' => true]);

        self::assertIsArray($targets);
        self::assertNotContains($outsideConfig, $targets);
    }

    public function testKillswitchRequiresSignedMarkerInProtectedStorage(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings(['enabled' => true]));
        $path = $lockdown->killswitchPath();
        $this->makeDirectory(dirname($path));

        self::assertStringEndsWith('/wp-content/uploads/.shieldx/lockdown/disable.json', str_replace('\\', '/', $path));
        self::assertFalse($lockdown->killswitchActive());

        file_put_contents($path, "{}\n");
        self::assertFalse($lockdown->killswitchActive());

        $marker = $lockdown->killswitchMarker();
        self::assertStringContainsString('"action": "disable_lockdown"', $marker);
        file_put_contents($path, $marker);

        self::assertTrue($lockdown->killswitchActive());
        $status = $lockdown->status();
        self::assertFalse($status['enabled']);
        self::assertSame($path, $status['killswitch_path']);
        self::assertSame($marker, $status['killswitch_marker']);
    }

    public function testApplyWritesMarkedBlocksAndRevertRemovesOnlyLockdownChanges(): void
    {
        $settings = new LockdownSettings();
        $lockdown = $this->lockdown($settings);

        $result = $lockdown->apply([
            'read_only_enabled' => true,
            'no_exec_enabled' => true,
            'directory_index_off' => true,
        ], true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce');

        self::assertTrue($result['ok']);
        self::assertFileExists($lockdown->manifestPath());

        $rootHtaccess = (string) file_get_contents($this->rootDir . '/.htaccess');
        $uploadsHtaccess = (string) file_get_contents($this->rootDir . '/wp-content/uploads/.htaccess');

        self::assertStringContainsString('# existing rules', $rootHtaccess);
        self::assertStringContainsString('RewriteRule ^wp-admin/includes/ - [F,L]', $rootHtaccess);
        self::assertStringContainsString("<IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n  </IfModule>", $rootHtaccess);
        self::assertStringContainsString('SHIELD-X LOCKDOWN NO-EXEC', $uploadsHtaccess);
        self::assertStringNotContainsString('Options -Indexes', $uploadsHtaccess);
        self::assertStringNotContainsString('Options -ExecCGI', $uploadsHtaccess);
        self::assertSame('0444', $this->permission($this->rootDir . '/wp-admin/includes/update.php'));
        self::assertSame('0555', $this->permission($this->rootDir . '/wp-admin/includes'));

        $afterPreview = $lockdown->preview();
        $statusByType = [];
        foreach ($afterPreview['actions'] as $action) {
            $statusByType[(string) $action['type']][] = (string) $action['status'];
        }

        self::assertNotContains('will_apply', $statusByType['chmod_readonly']);

        $revert = $lockdown->revert(true);

        self::assertTrue($revert['ok']);
        self::assertFileDoesNotExist($lockdown->manifestPath());
        self::assertFileDoesNotExist($this->rootDir . '/wp-content/uploads/.htaccess');
        self::assertSame("# existing rules\n", (string) file_get_contents($this->rootDir . '/.htaccess'));
        self::assertSame('0644', $this->permission($this->rootDir . '/wp-admin/includes/update.php'));
        self::assertSame('0755', $this->permission($this->rootDir . '/wp-admin/includes'));
    }

    public function testScopedRestorePreservesPreexistingBlockAndMixedModes(): void
    {
        $file = $this->rootDir . '/wp-admin/includes/update.php';
        $rootRules = $this->rootDir . '/.htaccess';
        $uploadsRules = $this->rootDir . '/wp-content/uploads/.htaccess';
        chmod($file, 0640);
        chmod($rootRules, 0600);
        $preexisting = "# BEGIN SHIELD-X LOCKDOWN NO-EXEC\ncustom pre-existing block\n# END SHIELD-X LOCKDOWN NO-EXEC\n";
        file_put_contents($uploadsRules, $preexisting);
        $lockdown = $this->lockdown(new LockdownSettings());
        $before = $lockdown->captureSetupState();
        $applied = $lockdown->apply([
            'read_only_enabled' => true,
            'no_exec_enabled' => true,
            'directory_index_off' => true,
        ], true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true, 16777216);
        self::assertTrue($applied['ok'], (string) ($applied['message'] ?? ''));
        $after = $lockdown->captureSetupState(true);
        file_put_contents($rootRules, file_get_contents($rootRules) . "# unrelated later rule\n");
        $stages = [];
        $receipt = static function (string $stage) use (&$stages): void { $stages[] = $stage; };
        $preflight = $lockdown->restoreSetupState($before, $after, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true);
        self::assertTrue($preflight['ok']);
        $result = $lockdown->restoreSetupState($before, $after, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', false, $receipt);
        self::assertTrue($result['ok']);
        self::assertSame(['begin', 'complete'], $stages);
        self::assertSame('0640', $this->permission($file));
        self::assertSame('0600', $this->permission($rootRules));
        self::assertStringContainsString('# unrelated later rule', file_get_contents($rootRules));
        self::assertStringNotContainsString('SHIELD-X LOCKDOWN ROOT PROTECT', file_get_contents($rootRules));
        self::assertSame($preexisting, file_get_contents($uploadsRules));
        self::assertFileDoesNotExist($lockdown->manifestPath());
    }

    public function testScopedLockdownRestoreRejectsLaterModeChangeBeforeWrites(): void
    {
        $file = $this->rootDir . '/wp-admin/includes/update.php';
        $lockdown = $this->lockdown(new LockdownSettings());
        $before = $lockdown->captureSetupState();
        $applied = $lockdown->apply([
            'read_only_enabled' => true,
            'no_exec_enabled' => true,
            'directory_index_off' => true,
        ], true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true, 16777216);
        self::assertTrue($applied['ok']);
        $after = $lockdown->captureSetupState(true);
        chmod($file, 0640);
        $rootBefore = file_get_contents($this->rootDir . '/.htaccess');
        try {
            $lockdown->restoreSetupState($before, $after, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true);
            self::fail('Expected a changed mode to block restore.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('changed after setup', $error->getMessage());
        }
        self::assertSame($rootBefore, file_get_contents($this->rootDir . '/.htaccess'));
        self::assertFileExists($lockdown->manifestPath());
    }

    public function testScopedRestoreKeepsPreviouslyAppliedLockdown(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings());
        $applied = $lockdown->apply(['read_only_enabled' => false, 'no_exec_enabled' => true], true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce');
        self::assertTrue($applied['ok']);
        $before = $lockdown->captureSetupState();
        $second = $lockdown->apply(null, true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true);
        self::assertSame('already_applied', $second['status']);
        $after = $lockdown->captureSetupState(true);
        $result = $lockdown->restoreSetupState($before, $after, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce');
        self::assertSame(0, $result['changed']);
        self::assertFileExists($lockdown->manifestPath());
    }

    public function testScopedLockdownRestoreRejectsChangedBlockAndTamperedReceipt(): void
    {
        $file = $this->rootDir . '/wp-admin/includes/update.php';
        $rootRules = $this->rootDir . '/.htaccess';
        $lockdown = $this->lockdown(new LockdownSettings());
        $before = $lockdown->captureSetupState();
        $applied = $lockdown->apply([
            'read_only_enabled' => true,
            'no_exec_enabled' => true,
            'directory_index_off' => true,
        ], true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true, 16777216);
        self::assertTrue($applied['ok']);
        $after = $lockdown->captureSetupState(true);
        $altered = $after;
        $altered['manifest']['setup_restore']['version'] = 2;
        try {
            $lockdown->restoreSetupState($before, $altered, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true);
            self::fail('Expected a modified manifest to be rejected.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('invalid or incomplete', $error->getMessage());
        }
        $rules = file_get_contents($rootRules);
        file_put_contents($rootRules, str_replace('SHIELD-X LOCKDOWN ROOT PROTECT', 'SHIELD-X MODIFIED ROOT PROTECT', $rules));
        $changed = file_get_contents($rootRules);
        try {
            $lockdown->restoreSetupState($before, $after, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true);
            self::fail('Expected a changed lockdown block to block restore.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('changed after setup', $error->getMessage());
        }
        self::assertSame($changed, file_get_contents($rootRules));
        self::assertSame('0444', $this->permission($file));
    }

    public function testScopedLockdownRestoreRequiresDurableReceipt(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings());
        $before = $lockdown->captureSetupState();
        self::assertTrue($lockdown->apply(['read_only_enabled' => false, 'no_exec_enabled' => true], true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true, 16777216)['ok']);
        $after = $lockdown->captureSetupState(true);
        try {
            $lockdown->restoreSetupState($before, $after, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce');
            self::fail('Expected the missing restore journal to block the write.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('journal is required', $error->getMessage());
        }
        self::assertFileExists($lockdown->manifestPath());
        self::assertFileExists($this->rootDir . '/wp-content/uploads/.htaccess');
    }

    public function testScopedLockdownPreflightProjectsHardeningFileModes(): void
    {
        $config = $this->rootDir . '/wp-config.php';
        file_put_contents($config, "<?php\ndefine('DISALLOW_FILE_EDIT', false);\nrequire_once ABSPATH . 'wp-settings.php';\n");
        chmod($config, 0600);
        $content = $this->rootDir . '/wp-content';
        $filesBefore = Hardening::captureSetupFileState($this->rootDir, $content);
        $fileReceipt = static function (): void {};
        self::assertTrue(Hardening::syncFileEditConfig(true, $config, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', $fileReceipt)['ok']);
        $filesAfter = Hardening::captureSetupFileState($this->rootDir, $content);
        $lockdown = $this->lockdown(new LockdownSettings());
        $lockdownBefore = $lockdown->captureSetupState();
        $applied = $lockdown->apply([
            'read_only_enabled' => true,
            'no_exec_enabled' => false,
            'directory_index_off' => false,
        ], true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true, 16777216);
        self::assertTrue($applied['ok']);
        $lockdownAfter = $lockdown->captureSetupState(true);
        $plan = $lockdown->restoreSetupState($lockdownBefore, $lockdownAfter, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true);
        $filePlan = Hardening::restoreSetupFileState($filesBefore, $filesAfter, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', $this->rootDir, $content, null, null, true, $plan['projected_modes']);
        self::assertTrue($filePlan['ok']);
        $lockReceipt = static function (): void {};
        self::assertTrue($lockdown->restoreSetupState($lockdownBefore, $lockdownAfter, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', false, $lockReceipt)['ok']);
        self::assertTrue(Hardening::restoreSetupFileState($filesBefore, $filesAfter, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', $this->rootDir, $content, null, $fileReceipt)['ok']);
        self::assertSame('0600', $this->permission($config));
    }

    public function testScopedLockdownPreflightProjectsNewFileRemoval(): void
    {
        $content = $this->rootDir . '/wp-content';
        $filesBefore = Hardening::captureSetupFileState($this->rootDir, $content);
        self::assertFalse($filesBefore['uploads']['state']['exists']);
        $lockdown = $this->lockdown(new LockdownSettings());
        $before = $lockdown->captureSetupState();
        self::assertTrue($lockdown->apply([
            'read_only_enabled' => false,
            'no_exec_enabled' => true,
            'directory_index_off' => false,
        ], true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true, 16777216)['ok']);
        $after = $lockdown->captureSetupState(true);
        $plan = $lockdown->restoreSetupState($before, $after, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true);
        $hash = $filesBefore['uploads']['path_hash'];
        self::assertSame(['exists' => false, 'mode' => null], $plan['projected_states'][$hash]);
        self::assertFileExists($content . '/uploads/.htaccess');
        self::assertTrue($lockdown->restoreSetupState($before, $after, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', false, static function (): void {})['ok']);
        self::assertFileDoesNotExist($content . '/uploads/.htaccess');
    }

    public function testScopedLockdownRejectsInsufficientReceiptBudgetBeforeChanges(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings());
        $file = $this->rootDir . '/wp-admin/includes/update.php';
        $mode = $this->permission($file);
        $rootRules = file_get_contents($this->rootDir . '/.htaccess');
        $result = $lockdown->apply([
            'read_only_enabled' => true,
            'no_exec_enabled' => true,
            'directory_index_off' => true,
        ], true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true, 1024);
        self::assertFalse($result['ok']);
        self::assertSame('setup_backup_too_large', $result['status']);
        self::assertFileDoesNotExist($lockdown->manifestPath());
        self::assertSame($mode, $this->permission($file));
        self::assertSame($rootRules, file_get_contents($this->rootDir . '/.htaccess'));
        self::assertFileDoesNotExist($this->rootDir . '/wp-content/uploads/.htaccess');
    }

    public function testScopedLockdownBudgetCountsLargePathSets(): void
    {
        $method = new \ReflectionMethod(Lockdown::class, 'setupManifestBudget');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $paths = [];
        for ($i = 0; $i < 25000; $i++) {
            $paths[] = $this->rootDir . '/wp-content/plugins/example/path-' . $i . '.php';
        }
        $estimate = $method->invoke($this->lockdown(new LockdownSettings()), ['managed_blocks' => []], $paths);
        self::assertGreaterThan(16777216, $estimate);
    }

    public function testScopedLockdownBudgetBoundsSerializedReceipt(): void
    {
        $method = new \ReflectionMethod(Lockdown::class, 'setupManifestBudget');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $paths = [
            $this->rootDir . '/wp-content/plugins/one.php',
            $this->rootDir . '/wp-content/plugins/two.php',
        ];
        $blockPath = $this->rootDir . '/wp-content/uploads/.htaccess';
        $manifest = [
            'perms' => [],
            'managed_blocks' => [$blockPath],
            'files_created' => [],
            'files_modified' => [],
            'setup_restore' => ['version' => 1, 'blocks' => [], 'permissions' => []],
        ];
        $bound = $method->invoke($this->lockdown(new LockdownSettings()), $manifest, $paths);
        foreach ($paths as $path) {
            $manifest['perms'][$path] = '0644';
            $manifest['setup_restore']['permissions'][$path] = ['before' => '0644', 'after' => '0444', 'path_hash' => str_repeat('a', 64)];
        }
        $manifest['files_created'][] = $blockPath;
        $manifest['files_modified'][] = ['path' => $blockPath, 'marker' => 'SHIELD-X LOCKDOWN NO-EXEC', 'before_hash' => str_repeat('a', 64)];
        $manifest['setup_restore']['blocks'][$blockPath] = [
            'marker' => 'SHIELD-X LOCKDOWN NO-EXEC',
            'before' => ['exists' => true, 'fragment' => '', 'mode' => '0644'],
            'after' => ['exists' => true, 'fragment' => str_repeat('x', 65536), 'mode' => '0444'],
            'path_hash' => str_repeat('a', 64),
        ];
        $receipt = ['present' => true, 'hmac' => str_repeat('a', 64), 'manifest' => $manifest];
        self::assertGreaterThan(strlen(serialize($receipt)), $bound);
    }

    public function testScopedRestoreVerifiesWordPressFilesystemChmodAndFallsBackSafely(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings());
        $before = $lockdown->captureSetupState();
        self::assertTrue($lockdown->apply([
            'read_only_enabled' => true,
            'no_exec_enabled' => false,
            'directory_index_off' => false,
        ], true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true, 16777216)['ok']);
        $after = $lockdown->captureSetupState(true);
        $directory = $this->rootDir . '/wp-admin';
        self::assertSame('0555', $this->permission($directory));
        $previousFilesystem = $GLOBALS['wp_filesystem'] ?? null;
        $GLOBALS['wp_filesystem'] = new class {
            public function chmod($path, $mode = false, $recursive = false): bool
            {
                unset($path, $mode, $recursive);
                return true;
            }

            public function delete($path, $recursive = false, $type = false): bool
            {
                unset($recursive, $type);
                return unlink($path);
            }
        };
        try {
            $result = $lockdown->restoreSetupState($before, $after, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', false, static function (): void {});
            self::assertTrue($result['ok']);
            self::assertSame('0755', $this->permission($directory));
        } finally {
            $GLOBALS['wp_filesystem'] = $previousFilesystem;
        }
    }

    public function testLargeSignedLockdownManifestRemainsReadable(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings());
        $manifest = ['version' => 1, 'padding' => str_repeat('x', 1048577)];
        $method = new \ReflectionMethod(Lockdown::class, 'hmac');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $manifest['hmac'] = $method->invoke($lockdown, $manifest);
        $this->makeDirectory(dirname($lockdown->manifestPath()));
        file_put_contents($lockdown->manifestPath(), wp_json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        self::assertGreaterThan(1048576, filesize($lockdown->manifestPath()));
        $loaded = $lockdown->manifest();
        self::assertIsArray($loaded);
        self::assertTrue($loaded['hmac_valid']);
        self::assertSame($manifest['padding'], $loaded['padding']);
    }

    public function testReapplyRestoresMissingManagedBlocksWithoutDuplicatingThem(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings([
            'policy' => [
                'read_only_enabled' => false,
                'no_exec_enabled' => true,
                'directory_index_off' => true,
                'disable_file_mods' => false,
                'allowlist' => [],
            ],
        ]));

        self::assertTrue($lockdown->apply(null, true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce')['ok']);

        file_put_contents($this->rootDir . '/.htaccess', "# existing rules\n");
        unlink($this->rootDir . '/wp-content/uploads/.htaccess');

        $result = $lockdown->reapply();
        $rootHtaccess = (string) file_get_contents($this->rootDir . '/.htaccess');
        $uploadsHtaccess = (string) file_get_contents($this->rootDir . '/wp-content/uploads/.htaccess');

        self::assertTrue($result['ok']);
        self::assertStringContainsString('SHIELD-X LOCKDOWN ROOT PROTECT', $rootHtaccess);
        self::assertSame(1, substr_count($rootHtaccess, 'BEGIN SHIELD-X LOCKDOWN ROOT PROTECT'));
        self::assertStringContainsString('SHIELD-X LOCKDOWN NO-EXEC', $uploadsHtaccess);
        self::assertSame(1, substr_count($uploadsHtaccess, 'BEGIN SHIELD-X LOCKDOWN NO-EXEC'));
        self::assertFileExists($lockdown->manifestPath());
    }

    public function testRevertRefusesTamperedManifest(): void
    {
        $settings = new LockdownSettings();
        $lockdown = $this->lockdown($settings);
        $result = $lockdown->apply([
            'read_only_enabled' => false,
            'no_exec_enabled' => true,
            'directory_index_off' => true,
        ], true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce');

        self::assertTrue($result['ok']);
        $manifestPath = $lockdown->manifestPath();
        $manifest = json_decode((string) file_get_contents($manifestPath), true);
        self::assertIsArray($manifest);
        $manifest['files_created'][] = $this->rootDir . '/wp-content/themes/other/.htaccess';
        file_put_contents($manifestPath, json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");

        $revert = $lockdown->revert(true);
        $status = $lockdown->status();

        self::assertFalse($revert['ok']);
        self::assertSame('invalid_manifest', $revert['status']);
        self::assertSame('manifest_corrupt', $status['recovery_probe']['status']);
        self::assertFileExists($manifestPath);
        self::assertStringContainsString('SHIELD-X LOCKDOWN ROOT PROTECT', (string) file_get_contents($this->rootDir . '/.htaccess'));
        self::assertTrue($settings->enabled());
    }

    public function testSecondApplyPreservesOriginalManifestAndModes(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings());
        $policy = [
            'read_only_enabled' => true,
            'no_exec_enabled' => false,
            'directory_index_off' => false,
        ];

        $first = $lockdown->apply($policy, true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce');
        self::assertTrue($first['ok']);
        $firstManifest = (string) file_get_contents($lockdown->manifestPath());

        $second = $lockdown->apply($policy, true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce');
        self::assertFalse($second['ok']);
        self::assertSame('already_applied', $second['status']);
        self::assertSame($firstManifest, (string) file_get_contents($lockdown->manifestPath()));

        $revert = $lockdown->revert(true);
        self::assertTrue($revert['ok']);
        self::assertSame('0644', $this->permission($this->rootDir . '/wp-config.php'));
        self::assertSame('0755', $this->permission($this->rootDir . '/wp-admin/includes'));
    }

    public function testForceRevertRemovesOnlyKnownArtifactsFromTamperedManifest(): void
    {
        $settings = new LockdownSettings();
        $lockdown = $this->lockdown($settings);
        $class = new \ReflectionClass(Plugin::class);
        $plugin = $class->newInstanceWithoutConstructor();
        $storage = new FileStorage($this->rootDir . '/wp-content/uploads/.shieldx');
        foreach (['lockdown' => $lockdown, 'logger' => new AuditLogger($storage)] as $name => $object) {
            $property = $class->getProperty($name);
            $property->setAccessible(true);
            $property->setValue($plugin, $object);
        }
        $GLOBALS['shieldx_test_options'][RestorePointSettings::OPTION_NAME] = ['enabled' => false];
        $applied = $plugin->applyLockdown([
            'read_only_enabled' => false,
            'no_exec_enabled' => true,
            'directory_index_off' => true,
        ], true, true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce');
        self::assertTrue($applied['ok']);
        self::assertStringContainsString('Automatic restore points are disabled', $applied['restore_point_warning']);

        $manifestPath = $lockdown->manifestPath();
        $manifest = json_decode((string) file_get_contents($manifestPath), true);
        self::assertIsArray($manifest);
        $manifest['hmac'] = 'tampered';
        file_put_contents($manifestPath, json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");

        $GLOBALS['shieldx_test_options'][RestorePointSettings::OPTION_NAME] = ['enabled' => true];
        $result = $plugin->forceRevertLockdownWithoutManifest(true, 'shieldx_test_lockdown_force_revert', 'valid-force-revert-nonce');

        self::assertTrue($result['ok']);
        self::assertSame('force_reverted', $result['status']);
        self::assertStringContainsString('without an automatic restore point', $result['restore_point_warning']);
        self::assertFileDoesNotExist($manifestPath);
        self::assertFileDoesNotExist($this->rootDir . '/wp-content/uploads/.htaccess');
        self::assertSame("# existing rules\n", (string) file_get_contents($this->rootDir . '/.htaccess'));
        self::assertFalse($settings->enabled());
    }

    public function testSetupLockdownPersistsStubIntentBeforeAnInterruptedWrite(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings());
        $previous = $GLOBALS['wp_filesystem'] ?? null;
        $filesystem = new class($lockdown) {
            public $observed;
            private $lockdown;

            public function __construct(Lockdown $lockdown)
            {
                $this->lockdown = $lockdown;
            }

            public function put_contents($path, $contents, $mode = false): bool
            {
                $this->observed = $this->lockdown->manifest();
                return false;
            }
        };
        $GLOBALS['wp_filesystem'] = $filesystem;
        $path = $this->rootDir . '/.htaccess';
        chmod($path, 0600);
        try {
            $result = $lockdown->apply([
                'read_only_enabled' => false,
                'no_exec_enabled' => false,
                'directory_index_off' => true,
            ], true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce', true, 1200000);

            self::assertSame('partial_rollback', $result['status']);
            self::assertTrue($filesystem->observed['hmac_valid']);
            $intent = $filesystem->observed['setup_restore']['pending_block'];
            self::assertSame($path, $intent['path']);
            self::assertSame(['exists' => true, 'fragment' => '', 'mode' => '0600'], $intent['before']);
            self::assertSame('0644', $intent['after']['mode']);
            self::assertStringContainsString('SHIELD-X LOCKDOWN ROOT PROTECT', $intent['after']['fragment']);
            self::assertSame($intent, $lockdown->manifest()['setup_restore']['pending_block']);
            self::assertSame("# existing rules\n", file_get_contents($path));
        } finally {
            $GLOBALS['wp_filesystem'] = $previous;
        }
    }

    public function testPermissionFixKeepsStrictModesAndActiveLockdownPaths(): void
    {
        $pluginFile = $this->rootDir . '/wp-content/plugins/example.php';
        file_put_contents($pluginFile, "<?php\n");
        chmod($pluginFile, 0600);

        $settings = new LockdownSettings();
        $lockdown = $this->lockdown($settings);
        $strict = $lockdown->fixPermissions(['plugins']);
        self::assertSame('0600', $this->permission($pluginFile));
        self::assertGreaterThan(0, (int) $strict['skipped_strict']);

        self::assertTrue($lockdown->apply([
            'read_only_enabled' => true,
            'no_exec_enabled' => false,
            'directory_index_off' => false,
        ], true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce')['ok']);
        self::assertSame('0444', $this->permission($pluginFile));

        $locked = $lockdown->fixPermissions(['plugins']);
        self::assertSame('0444', $this->permission($pluginFile));
        self::assertGreaterThan(0, (int) $locked['skipped_locked']);
    }

    public function testApacheCoverageIsExplicitlyUnverified(): void
    {
        $previous = $_SERVER['SERVER_SOFTWARE'] ?? null;
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';

        try {
            $preview = $this->lockdown(new LockdownSettings())->preview([
                'read_only_enabled' => false,
                'no_exec_enabled' => true,
                'directory_index_off' => false,
            ]);
            self::assertSame('htaccess_unverified', $preview['coverage']['exec_block']);
            self::assertStringNotContainsString('Full lockdown coverage', $preview['coverage']['message']);
        } finally {
            if ($previous === null) {
                unset($_SERVER['SERVER_SOFTWARE']);
            } else {
                $_SERVER['SERVER_SOFTWARE'] = $previous;
            }
        }
    }

    public function testApplyRequiresCapabilityAndNonceContext(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings());

        $missingContext = $lockdown->apply(null, true);
        self::assertFalse($missingContext['ok']);
        self::assertSame('security_check_failed', $missingContext['status']);
        self::assertSame('Missing security token context.', $missingContext['message']);
        self::assertFileDoesNotExist($lockdown->manifestPath());

        $GLOBALS['shieldx_test_current_user_can'] = false;
        $forbidden = $lockdown->apply(null, true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce');
        self::assertFalse($forbidden['ok']);
        self::assertStringContainsString('Administrator permission', $forbidden['message']);
        self::assertFileDoesNotExist($lockdown->manifestPath());
    }

    public function testApplyFallbackNonceReadsPostOnly(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings());
        $policy = [
            'read_only_enabled' => false,
            'no_exec_enabled' => true,
            'directory_index_off' => false,
        ];

        $_GET['_wpnonce'] = 'valid-lockdown-nonce';
        $_POST = [];

        $getOnly = $lockdown->apply($policy, true, 'shieldx_test_lockdown_apply');
        self::assertFalse($getOnly['ok']);
        self::assertSame('security_check_failed', $getOnly['status']);
        self::assertFileDoesNotExist($lockdown->manifestPath());

        $_GET = [];
        $_POST['_wpnonce'] = 'valid-lockdown-nonce';

        $postNonce = $lockdown->apply($policy, true, 'shieldx_test_lockdown_apply');
        self::assertTrue($postNonce['ok']);
        self::assertFileExists($lockdown->manifestPath());

        $_POST = [];
    }

    public function testNoExecSkipsSymlinkedDataDirectories(): void
    {
        $outside = sys_get_temp_dir() . '/shieldx-lockdown-outside-' . bin2hex(random_bytes(6));
        $uploads = $this->rootDir . '/wp-content/uploads';
        $this->removePath($uploads);
        $this->makeDirectory($outside);

        if (!@symlink($outside, $uploads)) {
            $this->removePath($outside);
            self::markTestSkipped('Directory symlinks are not available in this environment.');
        }

        $lockdown = $this->lockdown(new LockdownSettings());
        $preview = $lockdown->preview([
            'read_only_enabled' => false,
            'no_exec_enabled' => true,
            'directory_index_off' => false,
        ]);

        self::assertSame(3, $preview['summary']['no_exec_dirs']);
        $this->removePath($outside);
    }

    public function testReadOnlyApplyDoesNotFollowSymlinkedChildren(): void
    {
        $outside = sys_get_temp_dir() . '/shieldx-lockdown-linked-' . bin2hex(random_bytes(6));
        $outsideFile = $outside . '/outside.php';
        $pluginLink = $this->rootDir . '/wp-content/plugins/outside.php';
        $this->makeDirectory($outside);
        file_put_contents($outsideFile, "<?php\n");
        chmod($outsideFile, 0644);

        if (!@symlink($outsideFile, $pluginLink)) {
            $this->removePath($outside);
            self::markTestSkipped('The filesystem does not permit symbolic links.');
        }

        try {
            $result = $this->lockdown(new LockdownSettings())->apply([
                'read_only_enabled' => true,
                'no_exec_enabled' => false,
                'directory_index_off' => false,
            ], true, 'shieldx_test_lockdown_apply', 'valid-lockdown-nonce');

            self::assertTrue($result['ok']);
            self::assertSame('0644', $this->permission($outsideFile));
        } finally {
            @unlink($pluginLink);
            $this->removePath($outside);
        }
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testCliApplyAndReapplyRequireExplicitConfirmationAndCapability(): void
    {
        require_once __DIR__ . '/support/CliWriteGuardBootstrap.php';

        if (!defined('WP_CLI')) {
            define('WP_CLI', true);
        }
        putenv('SHIELDX_CLI_CONFIRM');

        $lockdown = $this->lockdown(new LockdownSettings());
        $policy = [
            'read_only_enabled' => false,
            'no_exec_enabled' => true,
            'directory_index_off' => true,
        ];

        try {
            $missingConfirmation = $lockdown->apply($policy, true);
            self::assertFalse($missingConfirmation['ok']);
            self::assertStringContainsString('SHIELDX_CLI_CONFIRM=yes', (string) ($missingConfirmation['message'] ?? ''));
            self::assertFileDoesNotExist($lockdown->manifestPath());

            putenv('SHIELDX_CLI_CONFIRM=yes');
            $GLOBALS['shieldx_test_current_user_can'] = false;
            $forbidden = $lockdown->apply($policy, true);
            self::assertFalse($forbidden['ok']);
            self::assertStringContainsString('administrator context', (string) ($forbidden['message'] ?? ''));
            self::assertFileDoesNotExist($lockdown->manifestPath());

            $GLOBALS['shieldx_test_current_user_can'] = true;
            $allowed = $lockdown->apply($policy, true);
            self::assertTrue($allowed['ok']);
            self::assertFileExists($lockdown->manifestPath());

            putenv('SHIELDX_CLI_CONFIRM');
            $blockedReapply = $lockdown->reapplyForAuthorizedRequest('shieldx_cli_lockdown_write');
            self::assertFalse($blockedReapply['ok']);
            self::assertSame('security_check_failed', $blockedReapply['status']);
            self::assertFileExists($lockdown->manifestPath());

            putenv('SHIELDX_CLI_CONFIRM=yes');
            $allowedReapply = $lockdown->reapplyForAuthorizedRequest('shieldx_cli_lockdown_write');
            self::assertTrue($allowedReapply['ok']);
            self::assertFileExists($lockdown->manifestPath());
        } finally {
            putenv('SHIELDX_CLI_CONFIRM');
        }
    }

    public function testAssessRequestBlocksDirectCoreAccessAndDataPhp(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings([
            'enabled' => true,
        ]));

        self::assertSame('block', $lockdown->assessRequest(['uri' => '/wp-includes/version.php'])['action']);
        self::assertSame('block', $lockdown->assessRequest([
            'uri' => '/safe',
            'path' => '/wp-includes/version.php',
        ])['action']);
        self::assertSame('lockdown_direct_core_access', $lockdown->assessRequest(['uri' => '/wp-admin/includes/update.php'])['reason']);
        self::assertSame('block', $lockdown->assessRequest(['uri' => '/wp-content/uploads/shell.php'])['action']);
        self::assertSame('allow', $lockdown->assessRequest(['uri' => '/wp-content/uploads/image.jpg'])['action']);
    }

    public function testAssessRequestAllowsWhileLockdownIsSuspended(): void
    {
        $settings = new LockdownSettings([
            'enabled' => true,
        ]);
        $lockdown = $this->lockdown($settings);
        $writer = new \ReflectionMethod(Lockdown::class, 'writeSuspendMarker');
        if (PHP_VERSION_ID < 80100) {
            $writer->setAccessible(true);
        }
        $writer->invoke($lockdown, [
            'enabled' => true,
            'policy' => $settings->policy(),
            'time' => time(),
        ]);

        $status = $lockdown->status();

        self::assertTrue($status['suspended']);
        self::assertFalse($status['enabled']);
        self::assertSame('allow', $lockdown->assessRequest(['uri' => '/wp-includes/version.php'])['action']);
        self::assertSame('allow', $lockdown->assessRequest(['uri' => '/wp-content/uploads/shell.php'])['action']);
    }

    public function testAllowlistBypassesDataDirectoryOnly(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings([
            'enabled' => true,
            'policy' => [
                'allowlist' => ['wp-content/uploads/safe'],
            ],
        ]));

        self::assertSame('allow', $lockdown->assessRequest(['uri' => '/wp-content/uploads/safe/tool.php'])['action']);
        self::assertSame('block', $lockdown->assessRequest(['uri' => '/wp-content/uploads/other/tool.php'])['action']);
        self::assertSame('block', $lockdown->assessRequest(['uri' => '/wp-content/uploads/unsafe/wp-content/uploads/safe/tool.php'])['action']);
        self::assertSame('block', $lockdown->assessRequest(['uri' => '/wp-includes/version.php'])['action']);
    }

    public function testProgressivePermissionFixProcessesSelectedScopeInBatches(): void
    {
        $pluginDir = $this->rootDir . '/wp-content/plugins/example-plugin';
        $this->makeDirectory($pluginDir);
        file_put_contents($pluginDir . '/example.php', "<?php\n");
        file_put_contents($pluginDir . '/readme.txt', "Example\n");
        @chmod($pluginDir, 0700);
        @chmod($pluginDir . '/example.php', 0600);
        @chmod($pluginDir . '/readme.txt', 0600);

        global $wp_filesystem;
        $previousFilesystem = $wp_filesystem ?? null;
        $wp_filesystem = new class {
            public function chmod($path, $mode, $recursive = false): bool
            {
                return chmod((string) $path, (int) $mode);
            }
        };

        try {
            $lockdown = $this->lockdown(new LockdownSettings());
            $job = $lockdown->startProgressivePermissionFix(['plugins']);

            self::assertSame('running', $job['status']);
            self::assertMatchesRegularExpression('/^pf-[a-f0-9]{24}$/', (string) $job['job_id']);

            $first = $lockdown->runProgressivePermissionFixBatch((string) $job['job_id'], 2, 10);

            self::assertSame('running', $first['status']);
            self::assertSame(2, $first['files_processed']);
            self::assertSame(1, $first['batches']);

            $second = $lockdown->runProgressivePermissionFixBatch((string) $job['job_id'], 10, 10);

            self::assertSame('completed', $second['status']);
            self::assertTrue($second['ok']);
            // Permission repair may remove unsafe bits, but it must never
            // weaken an intentionally stricter mode by adding bits.
            self::assertSame(0, $second['files']);
            self::assertSame(0, $second['directories']);
            // The containing plugins directory is already 0755; the stricter
            // plugin directory and files must remain unchanged.
            self::assertSame(1, $second['unchanged']);
            self::assertSame(3, $second['skipped']);
            self::assertSame(3, $second['skipped_strict']);
            self::assertSame(0, $second['failed_total']);
            self::assertSame('0700', $this->permission($pluginDir));
            self::assertSame('0600', $this->permission($pluginDir . '/example.php'));
            self::assertSame('0600', $this->permission($pluginDir . '/readme.txt'));
        } finally {
            if ($previousFilesystem === null) {
                unset($GLOBALS['wp_filesystem']);
            } else {
                $wp_filesystem = $previousFilesystem;
            }
        }
    }

    public function testProgressivePermissionFixRejectsTraversalJobId(): void
    {
        $result = $this->lockdown(new LockdownSettings())->runProgressivePermissionFixBatch('../../outside-job');

        self::assertFalse($result['ok']);
        self::assertSame('failed', $result['status']);
        self::assertSame('', $result['job_id']);
        self::assertStringContainsString('invalid identifier', (string) $result['message']);
    }

    public function testProgressivePermissionFixCheckpointsDiscoveryAndExpiresOldJobs(): void
    {
        $directory = $this->rootDir . '/wp-content/plugins/large-plugin';
        $this->makeDirectory($directory);
        for ($index = 0; $index < 120; $index++) {
            file_put_contents($directory . '/file-' . $index . '.php', "<?php\n");
        }

        $lockdown = $this->lockdown(new LockdownSettings());
        $job = $lockdown->startProgressivePermissionFix(['plugins']);
        $jobId = (string) $job['job_id'];
        $jobPath = $this->rootDir . '/wp-content/uploads/.shieldx/jobs/' . $jobId . '.json';

        $first = $lockdown->runProgressivePermissionFixBatch($jobId, 1, 10);
        self::assertSame('running', $first['status']);
        $checkpoint = json_decode((string) file_get_contents($jobPath), true);
        self::assertIsArray($checkpoint);
        self::assertArrayHasKey('discovery', $checkpoint);
        self::assertNotEmpty((array) ($checkpoint['discovery']['pending'] ?? []));

        $checkpoint['updated_at'] = gmdate('c', time() - 86401);
        file_put_contents($jobPath, json_encode($checkpoint, JSON_UNESCAPED_SLASHES) . "\n");
        $GLOBALS['shieldx_test_options']['shieldx_permission_fix_job_' . $jobId] = $checkpoint;
        $expired = $lockdown->runProgressivePermissionFixBatch($jobId, 1, 10);

        self::assertFalse($expired['ok']);
        self::assertSame('failed', $expired['status']);
        self::assertStringContainsString('has expired', (string) $expired['message']);
        self::assertFileDoesNotExist($jobPath);
    }

    public function testProgressivePermissionFixReportsInvalidJobData(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings());
        $job = $lockdown->startProgressivePermissionFix(['plugins']);
        $jobId = (string) $job['job_id'];
        $jobPath = $this->rootDir . '/wp-content/uploads/.shieldx/jobs/' . $jobId . '.json';

        file_put_contents($jobPath, "{\n");
        $GLOBALS['shieldx_test_options']['shieldx_permission_fix_job_' . $jobId] = '{';
        $result = $lockdown->runProgressivePermissionFixBatch($jobId, 1, 10);

        self::assertFalse($result['ok']);
        self::assertSame('failed', $result['status']);
        self::assertStringContainsString('contains invalid data', (string) $result['message']);
        self::assertFileDoesNotExist($jobPath);
    }

    public function testProgressivePermissionFixUsesDatabaseCheckpointWhenJobFileIsMissing(): void
    {
        $lockdown = $this->lockdown(new LockdownSettings());
        $job = $lockdown->startProgressivePermissionFix(['plugins']);
        $jobId = (string) $job['job_id'];
        $jobPath = $this->rootDir . '/wp-content/uploads/.shieldx/jobs/' . $jobId . '.json';

        self::assertFileExists($jobPath);
        unlink($jobPath);

        $result = $lockdown->runProgressivePermissionFixBatch($jobId, 1, 10);

        self::assertNotSame('failed', (string) $result['status']);
        self::assertNotSame('', (string) $result['job_id']);
    }

    public function testUpdateOperationDetectionRequiresCapabilityAndIgnoresRequestCookieMerge(): void
    {
        $originalPost = $_POST;
        $originalGet = $_GET;
        $originalRequest = $_REQUEST;

        try {
            $method = new \ReflectionMethod(Lockdown::class, 'isUpdateOperationRequest');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $_POST = [];
            $_GET = [];
            $_REQUEST = ['action' => 'update-plugin'];
            self::assertFalse($method->invoke($this->lockdown(new LockdownSettings())));

            $GLOBALS['shieldx_test_current_user_can'] = [];
            $_POST = ['action' => 'update-plugin'];
            $_GET = [];
            $_REQUEST = [];
            self::assertFalse($method->invoke($this->lockdown(new LockdownSettings())));

            $GLOBALS['shieldx_test_current_user_can'] = ['update_plugins' => true];
            self::assertTrue($method->invoke($this->lockdown(new LockdownSettings())));

            $_POST = [];
            $_GET = ['action2' => 'update-selected-themes'];
            self::assertFalse($method->invoke($this->lockdown(new LockdownSettings())));

            $GLOBALS['shieldx_test_current_user_can'] = ['update_themes' => true];
            self::assertTrue($method->invoke($this->lockdown(new LockdownSettings())));
        } finally {
            $_POST = $originalPost;
            $_GET = $originalGet;
            $_REQUEST = $originalRequest;
        }
    }

    private function lockdown(LockdownSettings $settings): Lockdown
    {
        $storage = new FileStorage($this->rootDir . '/wp-content/uploads/.shieldx');
        $storage->ensure();

        return new Lockdown($storage, $settings, $this->rootDir, $this->rootDir . '/wp-content');
    }

    private function makeDirectory(string $path): void
    {
        if (!is_dir($path)) {
            mkdir($path, 0755, true);
        }
    }

    private function removePath(string $path): void
    {
        if (!file_exists($path)) {
            return;
        }

        if (is_file($path) || is_link($path)) {
            @chmod($path, 0644);
            @unlink($path);
            return;
        }

        $items = scandir($path);
        if ($items === false) {
            return;
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }

            $this->removePath($path . '/' . $item);
        }

        @chmod($path, 0755);
        @rmdir($path);
    }

    private function permission(string $path): string
    {
        $perms = fileperms($path);

        return $perms === false ? '' : substr(sprintf('%o', $perms), -4);
    }
}
