<?php

declare(strict_types=1);

namespace {
    if (!defined('SHIELDX_RECOVERY_VERSION')) {
        define('SHIELDX_RECOVERY_VERSION', '1.1.5');
    }

    if (!defined('SHIELDX_RECOVERY_DIR')) {
        define('SHIELDX_RECOVERY_DIR', dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/');
    }

    if (!defined('SHIELDX_MANAGE_CAPABILITY')) {
        define('SHIELDX_MANAGE_CAPABILITY', 'manage_shieldx');
    }

    if (!function_exists('esc_html')) {
        function esc_html($text): string
        {
            return htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
        }
    }

    if (!function_exists('esc_attr')) {
        function esc_attr($text): string
        {
            return htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
        }
    }

    if (!function_exists('esc_url')) {
        function esc_url($url): string
        {
            return htmlspecialchars((string) $url, ENT_QUOTES, 'UTF-8');
        }
    }

    if (!function_exists('get_userdata')) {
        function get_userdata($userId)
        {
            return $GLOBALS['shieldx_test_users'][(int) $userId] ?? false;
        }
    }

    if (!function_exists('wp_check_password')) {
        function wp_check_password($password, $hash, $userId = ''): bool
        {
            return (string) $password === (string) $hash;
        }
    }

    if (!function_exists('wp_mail')) {
        function wp_mail($to, $subject, $message, $headers = '', $attachments = []): bool
        {
            $GLOBALS['shieldx_test_mail'][] = [
                'to' => $to,
                'subject' => $subject,
                'message' => $message,
                'headers' => $headers,
                'attachments' => $attachments,
            ];

            return (bool) ($GLOBALS['shieldx_test_mail_send_ok'] ?? true);
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldXRecovery\IsolatedRestoreCoordinator;
    use ShieldXRecovery\RecoveryCandidateService;
    use ShieldXRecovery\RecoveryInstaller;
    use ShieldXRecovery\RecoveryPlugin;
    use ShieldXRecovery\RecoveryRepository;

    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/includes/RecoveryRepository.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/includes/RecoveryInstaller.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/includes/IsolatedRestoreCoordinator.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/includes/RecoveryCandidateService.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/includes/RecoveryPlugin.php';

    final class RecoveryAddonTest extends TestCase
    {
        /** @var string */
        private $workspace;

        /** @var string */
        private $root;

        /** @var string */
        private $content;

        protected function setUp(): void
        {
            $this->workspace = sys_get_temp_dir() . '/shieldx-recovery-test-' . bin2hex(random_bytes(4));
            $this->root = $this->workspace . '/public_html';
            $this->content = $this->root . '/wp-content';
            mkdir($this->content . '/uploads', 0777, true);
            $GLOBALS['shieldx_test_options'] = [];
            $GLOBALS['shieldx_test_created_default_recovery_vault'] = '';
            $GLOBALS['shieldx_test_mail'] = [];
            $GLOBALS['shieldx_test_mail_send_ok'] = true;
        }

        protected function tearDown(): void
        {
            $defaultVault = (string) ($GLOBALS['shieldx_test_created_default_recovery_vault'] ?? '');
            if ($defaultVault !== '') {
                $this->removePath($defaultVault);
            }
            $this->removePath($this->workspace);
            unset($GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_created_default_recovery_vault'], $GLOBALS['shieldx_test_users'], $GLOBALS['shieldx_test_current_user_id'], $GLOBALS['shieldx_test_mail'], $GLOBALS['shieldx_test_mail_send_ok']);
        }

        public function testRegistersAsFolderLoadedAddon(): void
        {
            $addons = RecoveryPlugin::instance()->registerManifest([]);

            self::assertSame('shieldx-recovery', $addons[0]['id']);
            self::assertSame('SHIELD-X Recovery', $addons[0]['name']);
            self::assertSame('shield-x-recovery', $addons[0]['admin_page']);
            self::assertSame('lifebelt', $addons[0]['icon']);
            self::assertArrayNotHasKey('plugin_file', $addons[0]);
        }

        public function testDefaultVaultMovesOutsideDocumentRootAndWritesWebGuards(): void
        {
            $documentRoot = $this->workspace . '/document-root';
            $root = $documentRoot . '/wordpress';
            $content = $root . '/wp-content';
            mkdir($content . '/uploads', 0777, true);
            $hadDocumentRoot = array_key_exists('DOCUMENT_ROOT', $_SERVER);
            $previousDocumentRoot = $_SERVER['DOCUMENT_ROOT'] ?? null;
            $_SERVER['DOCUMENT_ROOT'] = $documentRoot;

            try {
                $vault = RecoveryInstaller::defaultVaultDir($root);
                self::assertFalse(RecoveryInstaller::isPathInsideDocumentRoot($vault));

                $repository = new RecoveryRepository($vault);
                self::assertTrue($repository->ensure());
                self::assertStringContainsString('Require all denied', (string) file_get_contents($vault . '/.htaccess'));
                self::assertStringContainsString('accessType="Deny"', (string) file_get_contents($vault . '/web.config'));
                self::assertStringContainsString('Silence is golden', (string) file_get_contents($vault . '/index.php'));

                $unsafe = new RecoveryRepository($documentRoot . '/unsafe-vault');
                $installer = new RecoveryInstaller($root, $content, SHIELDX_RECOVERY_DIR . 'templates', $unsafe);
                $result = $installer->validateVaultPath($unsafe->vaultDir());
                self::assertFalse($result['ok']);
                self::assertStringContainsString('outside the web document root', (string) $result['message']);
            } finally {
                if ($hadDocumentRoot) {
                    $_SERVER['DOCUMENT_ROOT'] = $previousDocumentRoot;
                } else {
                    unset($_SERVER['DOCUMENT_ROOT']);
                }
            }
        }

        public function testInstallerCreatesSignedVaultWithoutPuttingTokenInConfig(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller(
                $this->root,
                $this->content,
                SHIELDX_RECOVERY_DIR . 'templates',
                $repository,
                null,
                null,
                'https://example.test/wp-content/'
            );
            $result = $installer->install(['vault', 'runner', 'gateway', 'early_waf', 'mu'], ['last_run_at' => '2026-07-05T00:00:00+00:00']);

            self::assertTrue($result['ok']);
            self::assertFileExists($repository->vaultDir() . '/config.json');
            self::assertFileExists($repository->vaultDir() . '/bin/recovery.php');
            self::assertFileExists($repository->vaultDir() . '/bin/isolated-restore-engine.php');
            self::assertFileExists($this->content . '/shieldx-recovery-gateway.php');
            self::assertTrue($installer->installedRuntimeCurrent());
            $gateway = (string) file_get_contents($this->content . '/shieldx-recovery-gateway.php');
            $engine = (string) file_get_contents($repository->vaultDir() . '/bin/isolated-restore-engine.php');
            self::assertStringContainsString(
                '$vault = \'' . str_replace('\\', '/', $repository->vaultDir()) . '\';',
                $gateway
            );
            self::assertStringContainsString(
                "strpos(\$vault, '__SHIELDX_' . 'RECOVERY_VAULT__') === 0",
                $gateway
            );
            self::assertStringContainsString("if (\$exchangedSession !== '')", $gateway);
            self::assertStringContainsString("'secure' => true,", $gateway);
            self::assertStringNotContainsString('__SHIELDX_RECOVERY_COOKIE_SECURE__', $gateway);
            self::assertStringContainsString("\$requestMethod !== 'POST' && \$requestMethod !== 'GET'", $gateway);
            self::assertStringContainsString("if (\$requestMethod === 'GET' && \$action !== 'open')", $gateway);
            self::assertStringContainsString("\$browserCredential = \$requestMethod === 'POST' ? shieldx_restore_gateway_text('browser_token') : '';", $gateway);
            self::assertStringContainsString("\$browserCredential = \$session;", $gateway);
            self::assertStringContainsString('exchangeBrowserToken($jobId, $browserCredential)', $gateway);
            self::assertStringContainsString('JSON_HEX_TAG', $gateway);
            self::assertStringContainsString('ignore_user_abort(true)', $gateway);
            self::assertStringContainsString('@set_time_limit(0)', $gateway);
            self::assertStringContainsString("@ini_set('memory_limit', '1024M')", $gateway);
            self::assertStringContainsString('shieldx_restore_gateway_runtime_error', $gateway);
            self::assertStringContainsString("if (\$format === 'json')", $gateway);
            self::assertStringContainsString('!is_file($enginePath) || !is_readable($enginePath)', $gateway);
            self::assertStringContainsString('id="work-label"', $gateway);
            self::assertStringContainsString('database_rescue_tables_processed', $gateway);
            self::assertStringContainsString("setAttribute('aria-valuenow'", $gateway);
            self::assertStringContainsString('id="retry"', $gateway);
            self::assertStringContainsString('Retrying automatically in ', $gateway);
            self::assertStringContainsString("window.addEventListener('online', retryNow)", $gateway);
            self::assertStringContainsString('throw interruptedRequest(', $gateway);
            self::assertStringContainsString('code >= 500', $gateway);
            self::assertStringContainsString("scheduleRetry('rollback')", $gateway);
            self::assertStringContainsString('Stop restore and exit maintenance', $gateway);
            self::assertStringContainsString('// SHIELD-X isolated restore: ', $engine);
            self::assertStringContainsString("'can_rollback' => \$canRollback", $engine);
            self::assertStringNotContainsString('__SHIELDX_RECOVERY_VAULT__', $gateway);
            self::assertSame(
                SHIELDX_RECOVERY_VERSION,
                $GLOBALS['shieldx_test_options'][RecoveryRepository::SETTINGS_OPTION]['runtime_version'] ?? ''
            );
            self::assertFileExists($repository->vaultDir() . '/early-waf.php');
            self::assertFileExists($this->content . '/mu-plugins/shieldx-recovery-boot.php');
            self::assertFileExists($repository->tokenPath());
            self::assertSame('.confirm-token', basename($repository->tokenPath()));
            self::assertFileDoesNotExist($repository->vaultDir() . '/confirm-token.txt');

            $config = (string) file_get_contents($repository->vaultDir() . '/config.json');
            $token = trim((string) file_get_contents($repository->tokenPath()));
            self::assertStringNotContainsString($token, $config);
            self::assertStringContainsString('signature', $config);

            $verified = RecoveryInstaller::verifiedConfig($repository->vaultDir() . '/config.json', $repository->secret());
            self::assertTrue($verified['ok']);
            self::assertSame($repository->vaultDir(), $verified['payload']['vault_dir']);
        }

        public function testIsolatedRuntimeRefreshPreservesPulseProfile(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);
            self::assertTrue($installer->install(['vault'], ['last_run_at' => 'keep-me'])['ok']);

            $result = $installer->ensureIsolatedRestoreRuntime();
            $state = $repository->readState();

            self::assertTrue($result['ok']);
            self::assertSame('keep-me', (string) ($state['pulse_profile']['last_run_at'] ?? ''));
            self::assertFileExists($repository->vaultDir() . '/bin/recovery.php');
            self::assertFileExists($repository->vaultDir() . '/bin/isolated-restore-engine.php');
            self::assertFileExists($this->content . '/shieldx-recovery-gateway.php');
        }

        public function testIsolatedGatewayRequiresTheRestoredSiteOrigin(): void
        {
            $reflection = new \ReflectionClass(IsolatedRestoreCoordinator::class);
            $coordinator = $reflection->newInstanceWithoutConstructor();
            $sameOrigin = $reflection->getMethod('sameOrigin');
            $sameOrigin->setAccessible(true);

            self::assertTrue($sameOrigin->invoke(
                $coordinator,
                'https://example.test',
                'https://example.test/wp-content/shieldx-recovery-gateway.php'
            ));
            self::assertTrue($sameOrigin->invoke(
                $coordinator,
                'https://EXAMPLE.test:443',
                'https://example.test/wp-content/shieldx-recovery-gateway.php'
            ));
            self::assertFalse($sameOrigin->invoke(
                $coordinator,
                'https://example.test',
                'https://cdn.example.test/shieldx-recovery-gateway.php'
            ));
            self::assertFalse($sameOrigin->invoke(
                $coordinator,
                'https://example.test',
                'http://example.test/shieldx-recovery-gateway.php'
            ));
            self::assertFalse($sameOrigin->invoke(
                $coordinator,
                'https://example.test:8443',
                'https://example.test/shieldx-recovery-gateway.php'
            ));
        }

        public function testRefreshInstalledLayersCopiesLatestTemplatesWithoutEnablingNewLayers(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $oldTemplates = $this->writeRecoveryTemplates('old');
            $newTemplates = $this->writeRecoveryTemplates('new');
            $installer = new RecoveryInstaller($this->root, $this->content, $oldTemplates, $repository);
            self::assertTrue($installer->install(['vault', 'runner', 'early_waf', 'mu'], ['last_run_at' => 'keep-me'])['ok']);

            $refreshInstaller = new RecoveryInstaller($this->root, $this->content, $newTemplates, $repository);
            self::assertFalse($refreshInstaller->installedRuntimeCurrent());
            $result = $refreshInstaller->refreshInstalledLayers();

            self::assertTrue($result['ok']);
            self::assertSame('refreshed', $result['status']);
            self::assertSame(['vault', 'early_waf', 'runner', 'mu'], $result['refreshed']);
            self::assertSame("<?php // early new\n", (string) file_get_contents($repository->vaultDir() . '/early-waf.php'));
            self::assertSame("#!/usr/bin/env php\n<?php // runner new\n", (string) file_get_contents($repository->vaultDir() . '/bin/recovery.php'));
            self::assertSame("<?php // mu new\n", (string) file_get_contents($this->content . '/mu-plugins/shieldx-recovery-boot.php'));
            self::assertSame('keep-me', (string) ($repository->readState()['pulse_profile']['last_run_at'] ?? ''));
            self::assertTrue($refreshInstaller->installedRuntimeCurrent());

            $verified = RecoveryInstaller::verifiedConfig($repository->vaultDir() . '/config.json', $repository->secret());
            self::assertTrue($verified['ok']);
        }

        public function testGuidedInstallerRefreshesExistingRuntimeBeforeInstallingSelections(): void
        {
            $source = (string) file_get_contents(
                dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/includes/RecoveryPlugin.php'
            );
            $methodStart = strpos($source, 'public function installLayers(): void');
            $methodEnd = strpos($source, 'public function uninstallLayers(): void', $methodStart ?: 0);
            self::assertNotFalse($methodStart);
            self::assertNotFalse($methodEnd);
            $method = substr($source, (int) $methodStart, (int) $methodEnd - (int) $methodStart);

            self::assertStringContainsString('$refresh = $installer->refreshInstalledLayers();', $method);
            self::assertStringContainsString('$result = $installer->install($components, $pulseProfile);', $method);
            self::assertLessThan(
                strpos($method, '$result = $installer->install($components, $pulseProfile);'),
                strpos($method, '$refresh = $installer->refreshInstalledLayers();')
            );
        }

        public function testAdminRequestRefreshesInstalledRuntimeAfterModuleVersionChanges(): void
        {
            $source = (string) file_get_contents(
                dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/includes/RecoveryPlugin.php'
            );

            self::assertStringContainsString(
                "\$this->addAction('admin_init', [\$this, 'refreshInstalledRuntimeAfterUpdate'], 5);",
                $source
            );
            self::assertStringContainsString('public function refreshInstalledRuntimeAfterUpdate(): void', $source);
            self::assertStringContainsString("\$settings['runtime_version'] = \$version;", $source);
            self::assertStringContainsString('$installer = RecoveryInstaller::fromWordPress();', $source);
            self::assertStringContainsString('$installer->installedRuntimeCurrent()', $source);
            self::assertStringContainsString("(string) (\$result['status'] ?? '') !== 'refreshed'", $source);
        }

        public function testInstallerDoesNotMarkFailedRuntimeInstallationCurrent(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $templates = $this->writeRecoveryTemplates('incomplete');
            unlink($templates . '/bin/isolated-restore-engine.php.tpl');
            $installer = new RecoveryInstaller($this->root, $this->content, $templates, $repository);

            $result = $installer->install(['vault', 'runner', 'gateway']);

            self::assertFalse($result['ok']);
            self::assertFalse($installer->installedRuntimeCurrent());
            self::assertSame('', (string) ($GLOBALS['shieldx_test_options'][RecoveryRepository::SETTINGS_OPTION]['runtime_version'] ?? ''));
        }

        public function testInstallerDoesNotPersistStaleInstalledComponentState(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);

            self::assertTrue($installer->install(['vault', 'runner'])['ok']);

            $settings = get_option(RecoveryRepository::SETTINGS_OPTION, []);
            self::assertIsArray($settings);
            self::assertArrayNotHasKey('installed_components', $settings);
        }

        public function testRecoveryUserIniFilenameRejectsTraversalAndPathSeparators(): void
        {
            $method = new \ReflectionMethod(RecoveryInstaller::class, 'safeUserIniFilename');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertSame('.user.ini', $method->invoke(null, '../.user.ini'));
            self::assertSame('.user.ini', $method->invoke(null, 'nested/.user.ini'));
            self::assertSame('.user.ini', $method->invoke(null, 'nested\\.user.ini'));
            self::assertSame('custom.ini', $method->invoke(null, 'custom.ini'));
        }

        public function testConfiguredVaultOutsideDefaultLocationIsIgnored(): void
        {
            $GLOBALS['shieldx_test_options'][RecoveryRepository::SETTINGS_OPTION] = [
                'vault_dir' => $this->workspace . '/public_html/wp-content/uploads/shieldx-recovery',
            ];

            $repository = RecoveryRepository::fromWordPress();

            self::assertSame(
                RecoveryInstaller::defaultVaultDir((string) ABSPATH),
                $repository->vaultDir()
            );
        }

        public function testSummaryGeneratesMissingConfirmationTokenForReadyVault(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            self::assertTrue($repository->ensure());
            self::assertFileExists($repository->statePath());
            self::assertFileExists($repository->secretPath());
            self::assertFileDoesNotExist($repository->tokenPath());

            $summary = $repository->summary();
            $state = $repository->readState();

            self::assertTrue($summary['vault_ready']);
            self::assertTrue($summary['token_ready']);
            self::assertSame('********', $summary['token_redacted']);
            self::assertFileExists($repository->tokenPath());
            self::assertNotSame('', (string) ($state['confirm_token_hash'] ?? ''));
        }

        public function testInstallerUninstallsLayersAndPreservesSnapshotsByDefault(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);
            self::assertTrue($installer->install(['vault', 'runner', 'early_waf', 'mu'])['ok']);
            file_put_contents($repository->vaultDir() . '/snapshots/keep.txt', 'snapshot');

            $result = $installer->uninstall(false, true);
            $status = $installer->status();

            self::assertTrue($result['ok']);
            self::assertTrue($result['snapshots_preserved']);
            self::assertFalse($status['vault_ready']);
            self::assertFalse($status['runner_installed']);
            self::assertFalse($status['early_waf_installed']);
            self::assertFalse($status['mu_installed']);
            self::assertFileExists($repository->vaultDir() . '/snapshots/keep.txt');
        }

        public function testInstallerUninstallRemovesManagedAutoPrependBlocksBeforeDeletingEarlyWaf(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);
            self::assertTrue($installer->install(['vault', 'early_waf'])['ok']);

            $earlyWaf = $repository->vaultDir() . '/early-waf.php';
            file_put_contents($this->root . '/.htaccess', "RewriteEngine On\n# BEGIN SHIELD-X Recovery auto_prepend_file\nphp_value auto_prepend_file \"{$earlyWaf}\"\n# END SHIELD-X Recovery auto_prepend_file\n");
            file_put_contents($this->root . '/php.ini', "memory_limit = 256M\n; BEGIN SHIELD-X Recovery auto_prepend_file\nauto_prepend_file = \"{$earlyWaf}\"\n; END SHIELD-X Recovery auto_prepend_file\n");
            file_put_contents($this->root . '/.user.ini', "upload_max_filesize = 32M\n; BEGIN SHIELD-X Recovery auto_prepend_file\nauto_prepend_file = \"{$earlyWaf}\"\n; END SHIELD-X Recovery auto_prepend_file\n");

            $result = $installer->uninstall(false, true);

            self::assertTrue($result['ok']);
            self::assertFileDoesNotExist($earlyWaf);
            self::assertStringContainsString('RewriteEngine On', (string) file_get_contents($this->root . '/.htaccess'));
            self::assertStringContainsString('memory_limit = 256M', (string) file_get_contents($this->root . '/php.ini'));
            self::assertStringContainsString('upload_max_filesize = 32M', (string) file_get_contents($this->root . '/.user.ini'));
            foreach (['.htaccess', 'php.ini', '.user.ini'] as $configFile) {
                self::assertStringNotContainsString('SHIELD-X Recovery auto_prepend_file', (string) file_get_contents($this->root . '/' . $configFile));
            }
        }

        public function testUninstallingOnlyEarlyWafRemovesItsManagedAutoPrependBlock(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);
            self::assertTrue($installer->install(['vault', 'early_waf'])['ok']);

            $earlyWaf = $repository->vaultDir() . '/early-waf.php';
            file_put_contents($this->root . '/.user.ini', "; BEGIN SHIELD-X Recovery auto_prepend_file\nauto_prepend_file = \"{$earlyWaf}\"\n; END SHIELD-X Recovery auto_prepend_file\n");

            $result = $installer->uninstallComponent('early_waf');

            self::assertTrue($result['ok']);
            self::assertFileDoesNotExist($earlyWaf);
            self::assertStringNotContainsString('SHIELD-X Recovery auto_prepend_file', (string) file_get_contents($this->root . '/.user.ini'));
        }

        public function testUninstallingEarlyWafRemovesOnlyManagedCrLfBlocks(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);
            self::assertTrue($installer->install(['vault', 'early_waf'])['ok']);

            $earlyWaf = $repository->vaultDir() . '/early-waf.php';
            $contents = "upload_max_filesize = 32M\r\n; BEGIN SHIELD-X Recovery auto_prepend_file\r\nauto_prepend_file = \"{$earlyWaf}\"\r\n; END SHIELD-X Recovery auto_prepend_file\r\npost_max_size = 64M\r\n";
            file_put_contents($this->root . '/.user.ini', $contents);

            $result = $installer->uninstallComponent('early_waf');
            $updated = (string) file_get_contents($this->root . '/.user.ini');

            self::assertTrue($result['ok']);
            self::assertStringContainsString("upload_max_filesize = 32M\r\n", $updated);
            self::assertStringContainsString("post_max_size = 64M\r\n", $updated);
            self::assertStringNotContainsString('SHIELD-X Recovery auto_prepend_file', $updated);
            self::assertStringNotContainsString('early-waf.php', $updated);
        }

        public function testEarlyWafUninstallKeepsTheHelperWhenItsManagedConfigCannotBeSafelyEdited(): void
        {
            if (!function_exists('symlink')) {
                self::markTestSkipped('This platform does not support symlink safety testing.');
            }

            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);
            self::assertTrue($installer->install(['vault', 'early_waf'])['ok']);
            $earlyWaf = $repository->vaultDir() . '/early-waf.php';
            $linkedConfig = $this->workspace . '/linked-user.ini';
            file_put_contents($linkedConfig, "; BEGIN SHIELD-X Recovery auto_prepend_file\nauto_prepend_file = \"{$earlyWaf}\"\n; END SHIELD-X Recovery auto_prepend_file\n");
            if (!@symlink($linkedConfig, $this->root . '/.user.ini')) {
                self::markTestSkipped('The filesystem does not permit symlink safety testing.');
            }

            try {
                $result = $installer->uninstallComponent('early_waf');

                self::assertFalse($result['ok']);
                self::assertFileExists($earlyWaf);
            } finally {
                // Keep the generic recursive test cleanup from encountering a
                // dangling symlink after it removes the target first.
                @unlink($this->root . '/.user.ini');
            }
        }

        public function testInstallerUninstallsOnlyRequestedLayer(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);
            self::assertTrue($installer->install(['vault', 'runner', 'early_waf', 'mu'])['ok']);

            $result = $installer->uninstallComponent('runner');
            $status = $installer->status();

            self::assertTrue($result['ok']);
            self::assertSame('Independent PHP CLI runner uninstalled.', $result['message']);
            self::assertTrue($status['vault_ready']);
            self::assertFalse($status['runner_installed']);
            self::assertTrue($status['early_waf_installed']);
            self::assertTrue($status['mu_installed']);
        }

        public function testEarlyWafStatusRequiresPhpAutoPrependConfiguration(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);
            self::assertTrue($installer->install(['vault', 'early_waf'])['ok']);

            $inactive = $installer->status();
            self::assertTrue($inactive['early_waf_installed']);
            self::assertFalse($inactive['early_waf_active']);
            self::assertSame('', $inactive['early_waf_last_heartbeat_at']);
            self::assertFalse($inactive['early_waf_config_file_readable']);
            self::assertFalse($inactive['early_waf_config_line_found']);
            self::assertSame('Line not found', $inactive['early_waf_config_label']);

            file_put_contents($this->root . '/.user.ini', 'auto_prepend_file = "' . $repository->vaultDir() . '/early-waf.php"' . "\n");
            $pending = $installer->status();
            self::assertFalse($pending['early_waf_active']);
            self::assertTrue($pending['early_waf_config_file_readable']);
            self::assertTrue($pending['early_waf_config_line_found']);
            self::assertTrue($pending['early_waf_config_line_matches']);
            self::assertTrue($pending['early_waf_config_fix_available']);
            self::assertSame('Line found, not loaded', $pending['early_waf_config_label']);

            $activeInstaller = new RecoveryInstaller(
                $this->root,
                $this->content,
                SHIELDX_RECOVERY_DIR . 'templates',
                $repository,
                $repository->vaultDir() . '/early-waf.php'
            );
            $active = $activeInstaller->status();

            self::assertTrue($active['early_waf_installed']);
            self::assertTrue($active['early_waf_active']);
            self::assertSame($repository->vaultDir() . '/early-waf.php', $active['early_waf_configured_value']);
            self::assertSame('Active', $active['early_waf_config_label']);

            $heartbeat = [
                'time' => '2026-07-08T00:00:00+00:00',
                'timestamp' => 1783468800,
                'method' => 'GET',
                'path' => '/',
            ];
            $json = wp_json_encode($heartbeat, JSON_UNESCAPED_SLASHES);
            self::assertIsString($json);
            file_put_contents($repository->vaultDir() . '/early-waf-heartbeat.json', $json);

            $withHeartbeat = $activeInstaller->status();
            self::assertSame('2026-07-08T00:00:00+00:00', $withHeartbeat['early_waf_last_heartbeat_at']);
            self::assertSame('/', $withHeartbeat['early_waf_last_heartbeat_path']);
        }

        public function testInstallerWritesHtaccessWhenProbePassesFirst(): void
        {
            $methods = [];
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller(
                $this->root,
                $this->content,
                SHIELDX_RECOVERY_DIR . 'templates',
                $repository,
                null,
                static function (string $method) use (&$methods): bool {
                    $methods[] = $method;

                    return $method === 'htaccess';
                }
            );
            self::assertTrue($installer->install(['vault', 'early_waf'])['ok']);

            $result = $installer->writeAutoPrependConfigLine();
            $contents = (string) file_get_contents($this->root . '/.htaccess');

            self::assertTrue($result['ok']);
            self::assertSame(['htaccess'], $methods);
            self::assertStringContainsString('# BEGIN SHIELD-X Recovery auto_prepend_file', $contents);
            self::assertStringContainsString('php_value auto_prepend_file "' . $repository->vaultDir() . '/early-waf.php"', $contents);
            self::assertStringContainsString('# END SHIELD-X Recovery auto_prepend_file', $contents);
            self::assertFileDoesNotExist($this->root . '/php.ini');
            self::assertFileDoesNotExist($this->root . '/.user.ini');
        }

        public function testInstallerFallsBackToPhpIniWhenHtaccessProbeFails(): void
        {
            $methods = [];
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller(
                $this->root,
                $this->content,
                SHIELDX_RECOVERY_DIR . 'templates',
                $repository,
                null,
                static function (string $method) use (&$methods): bool {
                    $methods[] = $method;

                    return $method === 'php_ini';
                }
            );
            self::assertTrue($installer->install(['vault', 'early_waf'])['ok']);

            $result = $installer->writeAutoPrependConfigLine();
            $contents = (string) file_get_contents($this->root . '/php.ini');

            self::assertTrue($result['ok']);
            self::assertSame(['htaccess', 'php_ini'], $methods);
            self::assertFileDoesNotExist($this->root . '/.htaccess');
            self::assertStringContainsString('; BEGIN SHIELD-X Recovery auto_prepend_file', $contents);
            self::assertStringContainsString('auto_prepend_file = "' . $repository->vaultDir() . '/early-waf.php"', $contents);
            self::assertStringContainsString('; END SHIELD-X Recovery auto_prepend_file', $contents);
            self::assertFileDoesNotExist($this->root . '/.user.ini');
        }

        public function testInstallerAddsAutoPrependLineWhenUserIniLineIsMissing(): void
        {
            $methods = [];
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller(
                $this->root,
                $this->content,
                SHIELDX_RECOVERY_DIR . 'templates',
                $repository,
                null,
                static function (string $method) use (&$methods): bool {
                    $methods[] = $method;

                    return $method === 'user_ini';
                }
            );
            self::assertTrue($installer->install(['vault', 'early_waf'])['ok']);
            file_put_contents($this->root . '/.user.ini', "memory_limit = 256M\n");

            $status = $installer->status();
            self::assertSame('Line missing', $status['early_waf_config_label']);
            self::assertTrue($status['early_waf_config_fix_available']);

            $result = $installer->writeAutoPrependConfigLine();
            $contents = (string) file_get_contents($this->root . '/.user.ini');

            self::assertTrue($result['ok']);
            self::assertSame(['htaccess', 'php_ini', 'user_ini'], $methods);
            self::assertStringContainsString('; BEGIN SHIELD-X Recovery auto_prepend_file', $contents);
            self::assertStringContainsString('auto_prepend_file = "' . $repository->vaultDir() . '/early-waf.php"', $contents);
            self::assertStringContainsString('; END SHIELD-X Recovery auto_prepend_file', $contents);
            self::assertSame('Line found, not loaded', $installer->status()['early_waf_config_label']);
            self::assertTrue($installer->status()['early_waf_config_fix_available']);
        }

        public function testInstallerReplacesManagedCrLfAutoPrependBlockWithoutTreatingItAsUnmanaged(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller(
                $this->root,
                $this->content,
                SHIELDX_RECOVERY_DIR . 'templates',
                $repository,
                null,
                static function (string $method): bool {
                    return $method === 'user_ini';
                }
            );
            self::assertTrue($installer->install(['vault', 'early_waf'])['ok']);

            $earlyWaf = $repository->vaultDir() . '/early-waf.php';
            file_put_contents($this->root . '/.user.ini', "memory_limit = 256M\r\n; BEGIN SHIELD-X Recovery auto_prepend_file\r\nauto_prepend_file = \"{$earlyWaf}\"\r\n; END SHIELD-X Recovery auto_prepend_file\r\n");

            $result = $installer->writeAutoPrependConfigLine();
            $contents = (string) file_get_contents($this->root . '/.user.ini');

            self::assertTrue($result['ok']);
            self::assertStringContainsString('memory_limit = 256M', $contents);
            self::assertSame(1, substr_count($contents, '; BEGIN SHIELD-X Recovery auto_prepend_file'));
            self::assertSame(1, substr_count($contents, '; END SHIELD-X Recovery auto_prepend_file'));
        }

        public function testRecoveryTemplatesUseAtomicTemporaryReplacement(): void
        {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/includes/RecoveryInstaller.php');

            self::assertStringContainsString('writeFileAtomically($target, $contents, $mode)', $source);
            self::assertStringContainsString("tempnam(\$parent, '.shieldx-recovery-')", $source);
            self::assertStringContainsString('rename($temporary, $path)', $source);
        }

        public function testCoreUninstallHasAnIdempotentRecoveryTeardownSafetyNet(): void
        {
            $pluginSource = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/includes/RecoveryPlugin.php');
            $uninstallerSource = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Uninstaller.php');

            self::assertStringContainsString('uninstall(true, true)', $pluginSource);
            self::assertStringContainsString('self::teardownRecoveryLayers();', $uninstallerSource);
            self::assertStringContainsString('RecoveryInstaller::fromWordPress()->uninstall(true, true)', $uninstallerSource);
            self::assertStringContainsString("class_exists('\\\\ShieldXRecovery\\\\RecoveryInstaller')", $uninstallerSource);
        }

        public function testInstallerCreatesUserIniWhenFileIsMissingAndRootIsWritable(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller(
                $this->root,
                $this->content,
                SHIELDX_RECOVERY_DIR . 'templates',
                $repository,
                null,
                static function (string $method): bool {
                    return $method === 'user_ini';
                }
            );
            self::assertTrue($installer->install(['vault', 'early_waf'])['ok']);
            self::assertFileDoesNotExist($this->root . '/.user.ini');

            $status = $installer->status();
            self::assertSame('Line not found', $status['early_waf_config_label']);
            self::assertTrue($status['early_waf_config_fix_available']);

            $result = $installer->writeAutoPrependConfigLine();

            self::assertTrue($result['ok']);
            self::assertFileExists($this->root . '/.user.ini');
            self::assertStringContainsString('auto_prepend_file = "' . $repository->vaultDir() . '/early-waf.php"', (string) file_get_contents($this->root . '/.user.ini'));
        }

        public function testInstallerDoesNotWriteConfigWhenNoProbePasses(): void
        {
            $methods = [];
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller(
                $this->root,
                $this->content,
                SHIELDX_RECOVERY_DIR . 'templates',
                $repository,
                null,
                static function (string $method) use (&$methods): bool {
                    $methods[] = $method;

                    return false;
                }
            );
            self::assertTrue($installer->install(['vault', 'early_waf'])['ok']);

            $result = $installer->writeAutoPrependConfigLine();

            self::assertFalse($result['ok']);
            self::assertSame(['htaccess', 'php_ini', 'user_ini'], $methods);
            self::assertFileDoesNotExist($this->root . '/.htaccess');
            self::assertFileDoesNotExist($this->root . '/php.ini');
            self::assertFileDoesNotExist($this->root . '/.user.ini');
        }

        public function testInstallerExposesManualAutoPrependFallbackWithoutChangingHostConfig(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller(
                $this->root,
                $this->content,
                SHIELDX_RECOVERY_DIR . 'templates',
                $repository,
                null,
                static function (string $method): bool {
                    unset($method);

                    return false;
                }
            );
            self::assertTrue($installer->install(['vault', 'early_waf', 'runner'])['ok']);

            $status = $installer->status();

            self::assertSame($this->root . '/.user.ini', $status['manual_auto_prepend_path']);
            self::assertStringContainsString('; BEGIN SHIELD-X Recovery auto_prepend_file', (string) $status['manual_auto_prepend_block']);
            self::assertStringContainsString($repository->vaultDir() . '/early-waf.php', (string) $status['manual_auto_prepend_block']);
            self::assertFileDoesNotExist($this->root . '/.user.ini');
        }

        public function testInstallerDoesNotOverwriteDifferentAutoPrependLine(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);
            self::assertTrue($installer->install(['vault', 'early_waf'])['ok']);
            $original = "auto_prepend_file = \"/other/helper.php\"\n";
            file_put_contents($this->root . '/.user.ini', $original);

            $status = $installer->status();
            self::assertSame('Line points elsewhere', $status['early_waf_config_label']);
            self::assertFalse($status['early_waf_config_fix_available']);

            $result = $installer->writeAutoPrependUserIniLine();

            self::assertFalse($result['ok']);
            self::assertSame($original, (string) file_get_contents($this->root . '/.user.ini'));
        }

        public function testInstallerCanDeleteSnapshotsOnExplicitUninstall(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);
            self::assertTrue($installer->install(['vault', 'runner'])['ok']);
            file_put_contents($repository->vaultDir() . '/snapshots/delete.txt', 'snapshot');

            $result = $installer->uninstall(true, true);

            self::assertTrue($result['ok']);
            self::assertFalse($result['snapshots_preserved']);
            self::assertDirectoryDoesNotExist($repository->vaultDir());
        }

        public function testInstallerRejectsVaultInsideWordPressRoot(): void
        {
            $repository = new RecoveryRepository($this->root . '/shieldx-recovery');
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);

            $result = $installer->install(['vault']);

            self::assertFalse($result['ok']);
            self::assertStringContainsString('one level above', (string) $result['message']);
        }

        public function testInstallerRejectsVaultPathThatIsAFile(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            file_put_contents($repository->vaultDir(), 'not a directory');
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);

            $result = $installer->install(['vault']);

            self::assertFalse($result['ok']);
            self::assertStringContainsString('not a directory', (string) $result['message']);
        }

        public function testInstallerQuarantinesMalformedPrivateRuntimePathWithoutChangingParentPermissions(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            self::assertTrue(mkdir($repository->vaultDir(), 0750, true));
            self::assertSame(7, file_put_contents($repository->vaultDir() . '/bin', 'blocked'));
            $vaultModeBefore = fileperms($repository->vaultDir()) & 0777;
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);

            $result = $installer->install(['vault', 'runner', 'gateway']);

            self::assertTrue($result['ok'], (string) ($result['message'] ?? ''));
            self::assertSame($vaultModeBefore, fileperms($repository->vaultDir()) & 0777);
            self::assertDirectoryExists($repository->vaultDir() . '/bin');
            self::assertFileExists($repository->vaultDir() . '/bin/recovery.php');
            self::assertFileExists($repository->vaultDir() . '/bin/isolated-restore-engine.php');
            $quarantined = glob($repository->vaultDir() . '/bin-unavailable-*');
            self::assertIsArray($quarantined);
            self::assertCount(1, $quarantined);
            self::assertSame('blocked', file_get_contents((string) $quarantined[0]));
        }

        public function testRepositoryReplacesInvalidPrivateSecretWithoutChangingVaultPermissions(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            self::assertTrue(mkdir($repository->vaultDir(), 0750, true));
            self::assertSame(14, file_put_contents($repository->secretPath(), 'invalid-secret'));
            $vaultModeBefore = fileperms($repository->vaultDir()) & 0777;

            self::assertTrue($repository->ensure());

            self::assertSame($vaultModeBefore, fileperms($repository->vaultDir()) & 0777);
            self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $repository->secret());
            $quarantined = glob($repository->vaultDir() . '/secret-unavailable-*');
            self::assertIsArray($quarantined);
            self::assertCount(1, $quarantined);
            self::assertSame('invalid-secret', file_get_contents((string) $quarantined[0]));
        }

        public function testInstalledLayerOptionRendersCheckedDisabledState(): void
        {
            $html = $this->renderLayerOption('runner', 'Independent PHP CLI runner', true, false);

            self::assertStringContainsString('data-shieldx-recovery-layer="runner"', $html);
            self::assertStringContainsString('value="runner" checked disabled', $html);
            self::assertStringContainsString('Installed', $html);
            self::assertStringContainsString('form="shieldx-recovery-uninstall-runner"', $html);
            self::assertStringContainsString('Uninstall', $html);
        }

        public function testAvailableLayerOptionCanStayUnchecked(): void
        {
            $html = $this->renderLayerOption('early_waf', 'Early WAF auto_prepend_file helper', false, false);

            self::assertStringContainsString('data-shieldx-recovery-layer="early_waf"', $html);
            self::assertStringContainsString('value="early_waf"', $html);
            self::assertStringNotContainsString(' checked', $html);
            self::assertStringNotContainsString(' disabled', $html);
            self::assertStringContainsString('Available', $html);
        }

        public function testEarlyWafLayerOptionShowsActiveOrConfigurationNeeded(): void
        {
            $active = $this->renderLayerOption('early_waf', 'Early WAF auto_prepend_file helper', true, false, 'Active');
            $lineMissing = $this->renderLayerOption('early_waf', 'Early WAF auto_prepend_file helper', true, false, 'Line not found');
            $linePending = $this->renderLayerOption('early_waf', 'Early WAF auto_prepend_file helper', true, false, 'Line found, not loaded');

            self::assertStringContainsString('Active', $active);
            self::assertStringContainsString('Line not found', $lineMissing);
            self::assertStringContainsString('Line found, not loaded', $linePending);
        }

        public function testAutoPrependFixButtonRendersBeforeUninstallInEarlyWafRow(): void
        {
            $hiddenForm = $this->renderAutoPrependFixForm(['early_waf_config_fix_available' => false]);
            $visibleForm = $this->renderAutoPrependFixForm(['early_waf_config_fix_available' => true]);
            $row = $this->renderLayerOption(
                'early_waf',
                'Early WAF auto_prepend_file helper',
                true,
                false,
                'Line not found',
                true
            );
            $fixOffset = strpos($row, '>Try to fix<');
            $uninstallOffset = strpos($row, '>Uninstall<');

            self::assertSame('', $hiddenForm);
            self::assertStringContainsString('shieldx_recovery_fix_auto_prepend_config', $visibleForm);
            self::assertStringContainsString('id="shieldx-recovery-fix-auto-prepend"', $visibleForm);
            self::assertStringContainsString('Try to fix', $row);
            self::assertIsInt($fixOffset);
            self::assertIsInt($uninstallOffset);
            self::assertLessThan($uninstallOffset, $fixOffset);
        }

        public function testPulseHealthyMarksKnownGoodThenCriticalCreatesManualCandidate(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $repository->ensure();
            $service = new RecoveryCandidateService($repository, static function (): array {
                return [
                    [
                        'restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
                        'created_at' => '2026-07-05T01:00:00+00:00',
                    ],
                ];
            });

            $healthy = [
                'last_run_at' => '2026-07-05T01:05:00+00:00',
                'last_status' => 'completed',
                'anomalies' => [],
            ];
            $result = $service->syncPulseState($healthy);
            self::assertSame('known_good_marked', $result['status']);
            self::assertSame('restore-20260705-010000-aaaaaaaaaa', $repository->readState()['known_good']['restore_id']);

            $critical = [
                'last_run_at' => '2026-07-05T01:10:00+00:00',
                'last_status' => 'completed',
                'anomalies' => [
                    'website:home:availability' => [
                        'status' => 'open',
                        'severity' => 'critical',
                        'type' => 'availability',
                        'source' => 'website',
                        'path' => '/',
                        'message' => 'Availability check failed',
                        'opened_at' => '2026-07-05T01:09:00+00:00',
                        'sample' => [
                            'status_code' => 503,
                            'response_ms' => 1234,
                            'size_bytes' => 2048,
                            'body_truncated' => false,
                            'error' => 'Service unavailable',
                            'body' => 'must not be copied',
                            'headers' => ['Authorization: must not be copied'],
                        ],
                    ],
                ],
            ];
            $result = $service->syncPulseState($critical);

            self::assertSame('candidate_prepared', $result['status']);
            self::assertSame('manual_approval_required', $result['candidate']['scope']);
            self::assertSame('restore-20260705-010000-aaaaaaaaaa', $result['candidate']['restore_id']);
            self::assertSame([
                'status_code' => 503,
                'response_ms' => 1234,
                'size_bytes' => 2048,
                'body_truncated' => false,
                'error' => 'Service unavailable',
            ], $result['candidate']['pulse_anomalies'][0]['sample']);
        }

        public function testSetupChangesSnapshotIsNotSelectedAsFullRecoveryPoint(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $repository->ensure();
            $service = new RecoveryCandidateService($repository, static function (): array {
                return [
                    [
                        'restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
                        'created_at' => '2026-07-05T01:00:00+00:00',
                    ],
                    [
                        'restore_id' => 'restore-20260705-010500-bbbbbbbbbb',
                        'created_at' => '2026-07-05T01:05:00+00:00',
                        'snapshot_scope' => 'setup_changes',
                    ],
                ];
            });

            $result = $service->syncPulseState([
                'last_run_at' => '2026-07-05T01:10:00+00:00',
                'last_status' => 'completed',
                'anomalies' => [],
            ]);
            self::assertSame('known_good_marked', $result['status']);
            self::assertSame('restore-20260705-010000-aaaaaaaaaa', $repository->readState()['known_good']['restore_id']);
        }

        public function testRepeatedPulseForTheSameCandidateDoesNotReportANewPreparation(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $repository->ensure();
            $service = new RecoveryCandidateService($repository, static function (): array {
                return [[
                    'restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
                    'created_at' => '2026-07-05T01:00:00+00:00',
                ]];
            });
            $pulse = [
                'last_run_at' => '2026-07-05T01:10:00+00:00',
                'last_status' => 'completed',
                'anomalies' => [
                    'website:home:availability' => [
                        'status' => 'open',
                        'severity' => 'critical',
                        'type' => 'availability',
                        'source' => 'website',
                        'path' => '/',
                        'opened_at' => '2026-07-05T01:09:00+00:00',
                    ],
                ],
            ];

            $first = $service->syncPulseState($pulse);
            $second = $service->syncPulseState($pulse);

            self::assertSame('candidate_prepared', $first['status']);
            self::assertSame('candidate_already_prepared', $second['status']);
            self::assertSame($first['candidate']['candidate_id'], $second['candidate']['candidate_id']);
            self::assertCount(1, $repository->readState()['candidates']);
        }

        public function testHealthyPulseSupersedesStalePreparedCandidateAndUsesLatestKnownGood(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $repository->ensure();
            $state = $repository->readState();
            $state['known_good'] = [
                'restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
                'created_at' => '2026-07-05T01:00:00+00:00',
                'marked_at' => '2026-07-05T01:05:00+00:00',
            ];
            $state['candidates']['rc-old'] = [
                'candidate_id' => 'rc-old',
                'status' => 'prepared',
                'restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
                'pulse_anomalies' => [],
            ];
            $repository->writeState($state);
            $service = new RecoveryCandidateService($repository, static function (): array {
                return [
                    [
                        'restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
                        'created_at' => '2026-07-05T01:00:00+00:00',
                    ],
                    [
                        'restore_id' => 'restore-20260705-020000-bbbbbbbbbb',
                        'created_at' => '2026-07-05T02:00:00+00:00',
                    ],
                ];
            });

            $healthy = [
                'last_run_at' => '2026-07-05T02:05:00+00:00',
                'last_status' => 'completed',
                'anomalies' => [],
            ];
            $result = $service->syncPulseState($healthy);
            $state = $repository->readState();

            self::assertSame('known_good_marked', $result['status']);
            self::assertSame('restore-20260705-020000-bbbbbbbbbb', $state['known_good']['restore_id']);
            self::assertSame('superseded', $state['candidates']['rc-old']['status']);

            $critical = [
                'last_run_at' => '2026-07-05T02:10:00+00:00',
                'last_status' => 'completed',
                'anomalies' => [
                    'website:home:content_changed' => [
                        'status' => 'open',
                        'severity' => 'warning',
                        'type' => 'content_changed',
                        'source' => 'website',
                        'path' => '/',
                        'message' => 'Public HTML changed outside the learned baseline',
                        'opened_at' => '2026-07-05T02:09:00+00:00',
                    ],
                ],
            ];
            $result = $service->syncPulseState($critical);

            self::assertSame('candidate_prepared', $result['status']);
            self::assertSame('restore-20260705-020000-bbbbbbbbbb', $result['candidate']['restore_id']);
        }

        public function testContentChangePulseSignalCreatesManualCandidate(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $repository->ensure();
            $service = new RecoveryCandidateService($repository, static function (): array {
                return [
                    [
                        'restore_id' => 'restore-20260705-020000-bbbbbbbbbb',
                        'created_at' => '2026-07-05T02:00:00+00:00',
                    ],
                ];
            });

            $result = $service->syncPulseState([
                'last_run_at' => '2026-07-05T02:10:00+00:00',
                'last_status' => 'completed',
                'anomalies' => [
                    'website:login:content_changed' => [
                        'status' => 'open',
                        'severity' => 'warning',
                        'type' => 'content_changed',
                        'source' => 'website',
                        'path' => '/wp-login.php',
                        'message' => 'Public HTML changed outside the learned baseline',
                        'opened_at' => '2026-07-05T02:09:00+00:00',
                    ],
                ],
            ]);

            self::assertSame('candidate_prepared', $result['status']);
            self::assertSame('restore-20260705-020000-bbbbbbbbbb', $result['candidate']['restore_id']);
        }

        public function testCandidatePreparationRequiresKnownGoodRestorePoint(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $repository->ensure();
            $service = new RecoveryCandidateService($repository, static function (): array {
                return [];
            });

            $result = $service->syncPulseState([
                'last_run_at' => '2026-07-05T02:10:00+00:00',
                'last_status' => 'completed',
                'anomalies' => [
                    'website:login:content_changed' => [
                        'status' => 'open',
                        'severity' => 'warning',
                        'type' => 'content_changed',
                        'source' => 'website',
                        'path' => '/wp-login.php',
                        'message' => 'Public HTML changed outside the learned baseline',
                        'opened_at' => '2026-07-05T02:09:00+00:00',
                    ],
                ],
            ]);

            self::assertFalse($result['ok']);
            self::assertSame('no_known_good_restore_point', $result['status']);
            self::assertSame([], $repository->readState()['candidates']);
        }

        public function testCandidateEmptyStateExplainsMissingKnownGoodRestorePoint(): void
        {
            $html = $this->renderCandidates([
                'last_status' => 'recovery_needed_no_restore_point',
                'candidates' => [],
            ]);

            self::assertStringContainsString('Pulse found a recovery-worthy signal', $html);
            self::assertStringContainsString('no known-good restore point', $html);
            self::assertStringNotContainsString('shieldx_recovery_create_restore_point', $html);
            self::assertStringNotContainsString('Open Pulse', $html);
        }

        public function testCandidateEmptyStateExplainsRestorePointWaitingForCleanPulse(): void
        {
            $html = $this->renderCandidates([
                'last_status' => 'recovery_needed_no_restore_point',
                'candidates' => [],
            ], [
                'has_restore_point' => true,
                'has_known_good' => false,
                'latest_restore_id' => 'restore-20260707-032510-fb19506cdf',
                'known_good_restore_id' => '',
                'manager_available' => true,
            ]);

            self::assertStringContainsString('A restore point exists', $html);
            self::assertStringContainsString('not known-good yet', $html);
            self::assertStringContainsString('run Pulse again', $html);
        }

        public function testMissingRestorePointRequirementRendersInlineCreateAction(): void
        {
            $html = $this->renderRestorePointRequirement([
                'has_restore_point' => false,
                'has_known_good' => false,
                'latest_restore_id' => '',
                'known_good_restore_id' => '',
                'manager_available' => true,
            ], ['ready' => true]);

            self::assertStringContainsString('shieldx-recovery-restore-point-required', $html);
            self::assertStringContainsString('Create the first Recovery restore point', $html);
            self::assertStringContainsString('shieldx_recovery_create_restore_point', $html);
            self::assertStringContainsString('data-shieldx-backup-progress-form', $html);
        }

        public function testRestorePointRequirementShowsWaitingForPulseState(): void
        {
            $html = $this->renderRestorePointRequirement([
                'has_restore_point' => true,
                'has_known_good' => false,
                'latest_restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
                'known_good_restore_id' => '',
                'manager_available' => true,
            ], ['ready' => true]);

            self::assertStringContainsString('Restore point created, waiting for clean Pulse', $html);
            self::assertStringContainsString('restore-20260705-010000-aaaaaaaaaa', $html);
            self::assertStringNotContainsString('shieldx_recovery_create_restore_point', $html);
        }

        public function testRestorePointRequirementShowsKnownGoodReadyState(): void
        {
            $html = $this->renderRestorePointRequirement([
                'has_restore_point' => true,
                'has_known_good' => true,
                'latest_restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
                'known_good_restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
                'manager_available' => true,
            ], ['ready' => true]);

            self::assertStringContainsString('Known-good restore point ready', $html);
            self::assertStringContainsString('restore-20260705-010000-aaaaaaaaaa', $html);
        }

        public function testStaleCandidateSuccessNoticeBecomesErrorWhenNoCandidateExists(): void
        {
            $feedback = $this->normalizedFeedback('Recovery candidate prepared.', '', [
                'last_status' => 'recovery_needed_no_restore_point',
                'candidates' => [],
            ]);

            self::assertSame('', $feedback['notice']);
            self::assertSame('Recovery found a Pulse failure, but no known-good restore point is available.', $feedback['error']);
        }

        public function testStaleNoKnownGoodErrorIsSuppressedWhenRestorePointExists(): void
        {
            $feedback = $this->normalizedFeedback('',
                'Recovery found a Pulse failure, but no known-good restore point is available.',
                [
                    'last_status' => 'recovery_needed_no_restore_point',
                    'candidates' => [],
                ],
                [
                    'has_restore_point' => true,
                    'has_known_good' => false,
                    'latest_restore_id' => 'restore-20260707-032510-fb19506cdf',
                    'known_good_restore_id' => '',
                    'manager_available' => true,
                ]
            );

            self::assertSame('', $feedback['notice']);
            self::assertSame('', $feedback['error']);
        }

        public function testRestoreRefusesWithoutConfirmationToken(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $repository->ensure();
            $repository->ensureConfirmationToken();
            $state = $repository->readState();
            $state['candidates']['rc-test'] = [
                'candidate_id' => 'rc-test',
                'status' => 'prepared',
                'restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
            ];
            $repository->writeState($state);

            $service = new RecoveryCandidateService($repository);

            $result = $service->restoreCandidate('rc-test', 'wrong-token');

            self::assertFalse($result['ok']);
            self::assertStringContainsString('token', strtolower((string) $result['message']));
        }

        public function testApprovedAdminRestoreDoesNotRequireConfirmationToken(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $repository->ensure();
            $state = $repository->readState();
            $state['candidates']['rc-test'] = [
                'candidate_id' => 'rc-test',
                'status' => 'prepared',
                'restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
            ];
            $repository->writeState($state);

            $coordinator = new class {
                /**
                 * @return array<string,mixed>
                 */
                public function start(string $restoreId, int $userId, string $source): array
                {
                    unset($restoreId, $userId, $source);

                    return [
                        'ok' => true,
                        'status' => 'running',
                        'phase' => 'preflight_files',
                        'job_id' => 'job-20260724-000000-' . str_repeat('a', 32),
                        'gateway_url' => 'https://example.test/wp-content/shieldx-recovery-gateway.php',
                        'browser_token' => str_repeat('b', 64),
                    ];
                }
            };
            $service = new RecoveryCandidateService($repository, null, $coordinator);

            $result = $service->restoreCandidateApproved('rc-test');

            self::assertTrue($result['ok']);
            self::assertSame('running', $result['status']);
            self::assertSame('restoring', $repository->readState()['candidates']['rc-test']['status'] ?? null);
        }

        public function testApprovedRestoreIsResumableAndCannotStartTwice(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $repository->ensure();
            $state = $repository->readState();
            $state['candidates']['rc-test'] = [
                'candidate_id' => 'rc-test',
                'status' => 'prepared',
                'restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
            ];
            $repository->writeState($state);

            $coordinator = new class {
                /** @var int */
                public $startCalls = 0;

                /** @var string */
                public $status = 'running';

                /**
                 * @return array<string,mixed>
                 */
                public function start(string $restoreId, int $userId, string $source): array
                {
                    unset($source);
                    $this->startCalls++;

                    return [
                        'ok' => true,
                        'status' => 'running',
                        'phase' => 'preflight_files',
                        'job_id' => 'job-20260724-000000-' . str_repeat('c', 32),
                        'restore_id' => $restoreId,
                        'gateway_url' => 'https://example.test/wp-content/shieldx-recovery-gateway.php',
                        'browser_token' => str_repeat('d', 64),
                        'files_total' => 2,
                        'files_processed' => 0,
                        'started_by' => $userId,
                    ];
                }

                /**
                 * @return array<string,mixed>
                 */
                public function status(string $jobId): array
                {
                    return [
                        'ok' => true,
                        'status' => $this->status,
                        'phase' => $this->status === 'completed' ? 'complete' : 'preflight_files',
                        'job_id' => $jobId,
                        'files_total' => 2,
                        'files_processed' => $this->status === 'completed' ? 2 : 0,
                    ];
                }
            };
            $service = new RecoveryCandidateService($repository, null, $coordinator);

            $hadWpdb = array_key_exists('wpdb', $GLOBALS);
            $previousWpdb = $GLOBALS['wpdb'] ?? null;
            try {
                $GLOBALS['wpdb'] = new class {
                    /** @var string */
                    public $options = 'wp_options';

                    /**
                     * @param array<string,string> $where
                     * @param array<int,string> $formats
                     */
                    public function delete(string $table, array $where, array $formats): int
                    {
                        unset($formats);
                        $key = (string) ($where['option_name'] ?? '');
                        $current = $GLOBALS['shieldx_test_options'][$key] ?? null;
                        $currentStored = is_array($current)
                            ? (function_exists('maybe_serialize') ? maybe_serialize($current) : serialize($current))
                            : '';
                        if ($table !== $this->options || $currentStored !== (string) ($where['option_value'] ?? '')) {
                            return 0;
                        }

                        unset($GLOBALS['shieldx_test_options'][$key]);

                        return 1;
                    }
                };

                $started = $service->startApprovedRestore('rc-test', 7);
                $duplicate = $service->startApprovedRestore('rc-test', 7);
                $coordinator->status = 'completed';
                $synced = $service->syncIsolatedRestores();
                $result = $synced['rc-test'] ?? [];

                self::assertTrue($started['ok']);
                self::assertSame('running', $started['status']);
                self::assertFalse($duplicate['ok']);
                self::assertSame('running', $duplicate['status']);
                self::assertSame('completed', $result['status']);
                self::assertSame('restored', $repository->readState()['candidates']['rc-test']['status']);
                self::assertSame(1, $coordinator->startCalls);
                self::assertSame(
                    'job-20260724-000000-' . str_repeat('c', 32),
                    $repository->readState()['restore_jobs']['rc-test']['isolated_job_id']
                );
            } finally {
                if ($hadWpdb) {
                    $GLOBALS['wpdb'] = $previousWpdb;
                } else {
                    unset($GLOBALS['wpdb']);
                }
            }
        }

        public function testApprovedRestoreLockUsesAnAtomicOptionClaim(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $repository->ensure();
            $service = new RecoveryCandidateService($repository);
            $acquire = new \ReflectionMethod(RecoveryCandidateService::class, 'acquireRestoreLock');
            $release = new \ReflectionMethod(RecoveryCandidateService::class, 'releaseRestoreLock');
            if (PHP_VERSION_ID < 80100) {
                $acquire->setAccessible(true);
                $release->setAccessible(true);
            }

            $hadWpdb = array_key_exists('wpdb', $GLOBALS);
            $previousWpdb = $GLOBALS['wpdb'] ?? null;
            try {
                $GLOBALS['wpdb'] = new class {
                    /** @var string */
                    public $options = 'wp_options';

                    /**
                     * @param array<string,string> $where
                     * @param array<int,string> $formats
                     */
                    public function delete(string $table, array $where, array $formats): int
                    {
                        unset($formats);
                        $key = (string) ($where['option_name'] ?? '');
                        $current = $GLOBALS['shieldx_test_options'][$key] ?? null;
                        $currentStored = is_array($current)
                            ? (function_exists('maybe_serialize') ? maybe_serialize($current) : serialize($current))
                            : '';
                        if ($table !== $this->options || $currentStored !== (string) ($where['option_value'] ?? '')) {
                            return 0;
                        }

                        unset($GLOBALS['shieldx_test_options'][$key]);

                        return 1;
                    }
                };

                $first = (string) $acquire->invoke($service, 'rc-test');
                $second = (string) $acquire->invoke($service, 'rc-test');
                $release->invoke($service, 'rc-test', $first);
                $third = (string) $acquire->invoke($service, 'rc-test');
                $release->invoke($service, 'rc-test', $third);

                self::assertNotSame('', $first);
                self::assertSame('', $second);
                self::assertNotSame('', $third);
            } finally {
                if ($hadWpdb) {
                    $GLOBALS['wpdb'] = $previousWpdb;
                } else {
                    unset($GLOBALS['wpdb']);
                }
            }
        }

        public function testRestoreLockReleaseCannotDeleteANewOwnerAfterItsRead(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            self::assertTrue($repository->ensure());

            $candidateId = 'rc-test';
            $lockKey = 'shieldx_recovery_restore_lock_' . substr(hash('sha256', $candidateId), 0, 32);
            $oldRecord = [
                'token' => 'expired-owner',
                'expires_at' => time() - 1,
            ];
            $newRecord = [
                'token' => 'new-owner',
                'expires_at' => time() + 900,
            ];
            $GLOBALS['shieldx_test_options'][$lockKey] = $oldRecord;

            $service = new RecoveryCandidateService($repository);
            $release = new \ReflectionMethod(RecoveryCandidateService::class, 'releaseRestoreLock');
            if (PHP_VERSION_ID < 80100) {
                $release->setAccessible(true);
            }

            $hadWpdb = array_key_exists('wpdb', $GLOBALS);
            $previousWpdb = $GLOBALS['wpdb'] ?? null;
            try {
                $GLOBALS['wpdb'] = new class($lockKey, $newRecord) {
                    /** @var string */
                    public $options = 'wp_options';

                    /** @var string */
                    private $key;

                    /** @var array<string,mixed> */
                    private $replacement;

                    /** @var int */
                    public $deleteCalls = 0;

                    /**
                     * @param array<string,mixed> $replacement
                     */
                    public function __construct(string $key, array $replacement)
                    {
                        $this->key = $key;
                        $this->replacement = $replacement;
                    }

                    /**
                     * @param array<string,string> $where
                     * @param array<int,string> $formats
                     */
                    public function delete(string $table, array $where, array $formats): int
                    {
                        unset($formats);
                        $this->deleteCalls++;
                        if ($table !== $this->options || ($where['option_name'] ?? '') !== $this->key) {
                            return 0;
                        }

                        // A different request claims the expired lock after this
                        // request inspected it but before the atomic DB predicate.
                        $GLOBALS['shieldx_test_options'][$this->key] = $this->replacement;
                        $current = $GLOBALS['shieldx_test_options'][$this->key];
                        $currentStored = function_exists('maybe_serialize') ? maybe_serialize($current) : serialize($current);
                        if ($currentStored !== (string) ($where['option_value'] ?? '')) {
                            return 0;
                        }

                        unset($GLOBALS['shieldx_test_options'][$this->key]);

                        return 1;
                    }
                };

                $release->invoke($service, $candidateId, (string) $oldRecord['token']);

                self::assertSame(1, $GLOBALS['wpdb']->deleteCalls);
                self::assertSame((string) $newRecord['token'], $GLOBALS['shieldx_test_options'][$lockKey]['token'] ?? '');
            } finally {
                if ($hadWpdb) {
                    $GLOBALS['wpdb'] = $previousWpdb;
                } else {
                    unset($GLOBALS['wpdb']);
                }
            }
        }

        public function testExpiredRestoreLockTakeoverCannotDeleteANewOwner(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            self::assertTrue($repository->ensure());

            $candidateId = 'rc-test';
            $lockKey = 'shieldx_recovery_restore_lock_' . substr(hash('sha256', $candidateId), 0, 32);
            $expired = [
                'token' => 'expired-owner',
                'expires_at' => time() - 1,
            ];
            $GLOBALS['shieldx_test_options'][$lockKey] = $expired;

            $firstService = new RecoveryCandidateService($repository);
            $secondService = new RecoveryCandidateService($repository);
            $acquire = new \ReflectionMethod(RecoveryCandidateService::class, 'acquireRestoreLock');
            if (PHP_VERSION_ID < 80100) {
                $acquire->setAccessible(true);
            }

            $hadWpdb = array_key_exists('wpdb', $GLOBALS);
            $previousWpdb = $GLOBALS['wpdb'] ?? null;
            $secondToken = '';
            try {
                $GLOBALS['wpdb'] = new class($lockKey, $expired) {
                    /** @var string */
                    public $options = 'wp_options';

                    /** @var string */
                    private $key;

                    /** @var array<string,mixed> */
                    private $expired;

                    /** @var callable|null */
                    private $afterDelete;

                    /**
                     * @param array<string,mixed> $expired
                     */
                    public function __construct(string $key, array $expired)
                    {
                        $this->key = $key;
                        $this->expired = $expired;
                        $this->afterDelete = null;
                    }

                    public function afterDelete(callable $callback): void
                    {
                        $this->afterDelete = $callback;
                    }

                    /**
                     * @param array<string,string> $where
                     * @param array<int,string> $formats
                     */
                    public function delete(string $table, array $where, array $formats): int
                    {
                        unset($formats);
                        $expected = function_exists('maybe_serialize') ? maybe_serialize($this->expired) : serialize($this->expired);
                        $current = $GLOBALS['shieldx_test_options'][$this->key] ?? null;
                        $currentStored = is_array($current)
                            ? (function_exists('maybe_serialize') ? maybe_serialize($current) : serialize($current))
                            : '';
                        if ($table !== $this->options
                            || ($where['option_name'] ?? '') !== $this->key
                            || ($where['option_value'] ?? '') !== $expected
                            || $currentStored !== $expected) {
                            return 0;
                        }

                        unset($GLOBALS['shieldx_test_options'][$this->key]);
                        if ($this->afterDelete !== null) {
                            $callback = $this->afterDelete;
                            $this->afterDelete = null;
                            $callback();
                        }

                        return 1;
                    }
                };
                $GLOBALS['wpdb']->afterDelete(function () use ($acquire, $secondService, $candidateId, &$secondToken): void {
                    $secondToken = (string) $acquire->invoke($secondService, $candidateId);
                });

                $firstToken = (string) $acquire->invoke($firstService, $candidateId);

                self::assertSame('', $firstToken);
                self::assertNotSame('', $secondToken);
                self::assertSame($secondToken, $GLOBALS['shieldx_test_options'][$lockKey]['token'] ?? '');
            } finally {
                if ($hadWpdb) {
                    $GLOBALS['wpdb'] = $previousWpdb;
                } else {
                    unset($GLOBALS['wpdb']);
                }
            }
        }

        public function testApproveRestoreHandsOffToTheIsolatedController(): void
        {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/includes/RecoveryPlugin.php');
            $start = strpos($source, 'public function approveRestore(): void');
            $end = strpos($source, 'public function createRestorePoint(): void', (int) $start);
            $method = is_int($start) && is_int($end) ? substr($source, $start, $end - $start) : '';
            $prepare = strpos($method, '$this->prepareLongAction();');
            $restore = strpos($method, 'startApprovedRestore');

            self::assertIsInt($prepare);
            self::assertIsInt($restore);
            self::assertLessThan($restore, $prepare);
            self::assertStringContainsString('renderIsolatedRestoreHandoff($result)', $method);
            self::assertStringNotContainsString('shieldx_recovery_continue_approved_restore', $source);
            self::assertStringContainsString('ignore_user_abort(true)', $source);
            self::assertStringContainsString('set_time_limit(0)', $source);
        }

        public function testRecoveryHandoffUsesAProtectedCookieRedirectInsteadOfGeneratedHtml(): void
        {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/includes/RecoveryPlugin.php');
            $start = strpos($source, 'private function renderIsolatedRestoreHandoff(array $result): void');
            $end = strpos($source, '    public function createRestorePoint(): void', (int) $start);
            $method = is_int($start) && is_int($end) ? substr($source, $start, $end - $start) : '';

            self::assertNotSame('', $method);
            self::assertStringContainsString("setcookie('shieldx_restore_session', \$browserToken", $method);
            self::assertStringContainsString("wp_safe_redirect(\$handoffUrl, 303, 'SHIELD-X')", $method);
            self::assertStringNotContainsString('<form id="shieldx-isolated-restore"', $method);
            self::assertStringNotContainsString('echo ', $method);
        }

        public function testNonJsProgressUsesMetaRefreshInsteadOfRedirectChains(): void
        {
            $method = new \ReflectionMethod(RecoveryPlugin::class, 'progressiveContinuationPage');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $html = (string) $method->invoke(RecoveryPlugin::instance(), 'admin-post.php?action=shieldx_recovery_continue_restore_point');

            self::assertStringContainsString('http-equiv="refresh"', $html);
            self::assertStringContainsString('Continue now', $html);
            self::assertStringNotContainsString('wp_safe_redirect', $html);
        }

        public function testRecoveryNoticesPreserveKnownLayerSuccessMessages(): void
        {
            $method = new \ReflectionMethod(RecoveryPlugin::class, 'noticeText');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertSame('Early WAF helper uninstalled.', $method->invoke(RecoveryPlugin::instance(), 'Early WAF helper uninstalled.'));
            self::assertSame('Recovery action completed.', $method->invoke(RecoveryPlugin::instance(), 'Unexpected query value.'));
        }

        public function testRollbackCandidateFormUsesCurrentAdminPassword(): void
        {
            $html = $this->renderCandidates([
                'candidates' => [
                    'rc-test' => [
                        'candidate_id' => 'rc-test',
                        'status' => 'prepared',
                        'restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
                        'created_at' => '2026-07-05T00:00:00+00:00',
                        'pulse_anomalies' => [
                            [
                                'source' => 'website',
                                'path' => '/',
                                'message' => 'Availability check failed',
                                'opened_at' => '2026-07-05T00:00:00+00:00',
                                'sample' => [
                                    'status_code' => 503,
                                    'response_ms' => 1234,
                                    'size_bytes' => 2048,
                                    'body_truncated' => false,
                                    'error' => 'Service unavailable',
                                ],
                            ],
                        ],
                    ],
                ],
            ]);

            self::assertStringContainsString('name="current_admin_password"', $html);
            self::assertStringContainsString('autocomplete="current-password"', $html);
            self::assertStringContainsString('Current admin password', $html);
            self::assertStringContainsString('Rollback', $html);
            self::assertStringContainsString('Availability check failed', $html);
            self::assertStringContainsString('HTTP 503', $html);
            self::assertStringContainsString('1234 ms', $html);
            self::assertStringContainsString('Service unavailable', $html);
            self::assertStringNotContainsString('confirm_token', $html);
            self::assertStringNotContainsString('Confirmation token', $html);
        }

        public function testAdminPasswordVerifierUsesCurrentUserPassword(): void
        {
            $GLOBALS['shieldx_test_current_user_id'] = 7;
            $GLOBALS['shieldx_test_users'] = [
                7 => (object) [
                    'user_pass' => 'correct-password',
                ],
            ];

            $method = new \ReflectionMethod(RecoveryPlugin::class, 'verifyCurrentAdminPassword');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertTrue((bool) $method->invoke(RecoveryPlugin::instance(), 'correct-password'));
            self::assertFalse((bool) $method->invoke(RecoveryPlugin::instance(), 'wrong-password'));
            self::assertFalse((bool) $method->invoke(RecoveryPlugin::instance(), ''));
        }

        public function testRollbackPasswordFailuresLockOnlyTheCurrentUserAndCanBeCleared(): void
        {
            $GLOBALS['shieldx_test_current_user_id'] = 7;
            $record = new \ReflectionMethod(RecoveryPlugin::class, 'recordRollbackPasswordFailure');
            $locked = new \ReflectionMethod(RecoveryPlugin::class, 'rollbackPasswordLocked');
            $clear = new \ReflectionMethod(RecoveryPlugin::class, 'clearRollbackPasswordFailures');
            $plugin = RecoveryPlugin::instance();

            $clear->invoke($plugin);
            $record->invoke($plugin);
            $record->invoke($plugin);
            self::assertFalse((bool) $locked->invoke($plugin));

            $record->invoke($plugin);
            self::assertTrue((bool) $locked->invoke($plugin));

            $GLOBALS['shieldx_test_current_user_id'] = 8;
            self::assertFalse((bool) $locked->invoke($plugin));

            $GLOBALS['shieldx_test_current_user_id'] = 7;
            $clear->invoke($plugin);
            self::assertFalse((bool) $locked->invoke($plugin));
        }

        public function testRollbackReadyEmailIsSentToAdminAndDeduped(): void
        {
            $defaultVault = RecoveryInstaller::defaultVaultDir((string) ABSPATH);
            if (is_dir($defaultVault)) {
                self::markTestSkipped('The shared default Recovery vault already exists.');
            }

            $GLOBALS['shieldx_test_created_default_recovery_vault'] = $defaultVault;
            $repository = new RecoveryRepository($defaultVault);
            self::assertTrue($repository->ensure());
            $state = $repository->readState();
            $state['candidates']['rc-test'] = [
                'candidate_id' => 'rc-test',
                'status' => 'prepared',
                'restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
                'created_at' => '2026-07-05T00:00:00+00:00',
                'pulse_anomalies' => [
                    [
                        'source' => 'website',
                        'path' => '/',
                        'message' => 'Availability check failed',
                        'opened_at' => '2026-07-05T00:00:00+00:00',
                        'sample' => [
                            'status_code' => 503,
                            'response_ms' => 1234,
                            'size_bytes' => 2048,
                            'body_truncated' => false,
                            'error' => 'Service unavailable',
                        ],
                    ],
                ],
            ];
            $repository->writeState($state);
            $GLOBALS['shieldx_test_options'][RecoveryRepository::SETTINGS_OPTION] = [
                'vault_dir' => $repository->vaultDir(),
            ];
            $GLOBALS['shieldx_test_options']['admin_email'] = 'admin@example.test';

            $result = [
                'status' => 'candidate_prepared',
                'candidate' => $state['candidates']['rc-test'],
            ];
            $method = new \ReflectionMethod(RecoveryPlugin::class, 'sendRollbackReadyEmail');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $method->invoke(RecoveryPlugin::instance(), $result);
            $method->invoke(RecoveryPlugin::instance(), $result);

            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
            self::assertSame('admin@example.test', $GLOBALS['shieldx_test_mail'][0]['to']);
            self::assertStringContainsString('rollback is ready', strtolower((string) $GLOBALS['shieldx_test_mail'][0]['subject']));
            self::assertStringContainsString('rc-test', (string) $GLOBALS['shieldx_test_mail'][0]['message']);
            self::assertStringContainsString('restore-20260705-010000-aaaaaaaaaa', (string) $GLOBALS['shieldx_test_mail'][0]['message']);
            self::assertStringContainsString('Availability check failed', (string) $GLOBALS['shieldx_test_mail'][0]['message']);
            self::assertStringContainsString('HTTP 503', (string) $GLOBALS['shieldx_test_mail'][0]['message']);
            self::assertStringContainsString('1234 ms', (string) $GLOBALS['shieldx_test_mail'][0]['message']);
            self::assertStringContainsString('No rollback has been performed.', (string) $GLOBALS['shieldx_test_mail'][0]['message']);
            self::assertStringNotContainsString('sxr-', (string) $GLOBALS['shieldx_test_mail'][0]['message']);

            $updated = $repository->readState();
            self::assertNotSame('', (string) ($updated['candidates']['rc-test']['admin_email_attempted_at'] ?? ''));
            self::assertNotSame('', (string) ($updated['candidates']['rc-test']['admin_email_sent_at'] ?? ''));
            self::assertSame('admin@example.test', $updated['candidates']['rc-test']['admin_email_to'] ?? null);
        }

        public function testStandaloneRunnerRefusesRestoreWithoutToken(): void
        {
            $repository = new RecoveryRepository(RecoveryInstaller::defaultVaultDir($this->root));
            $installer = new RecoveryInstaller($this->root, $this->content, SHIELDX_RECOVERY_DIR . 'templates', $repository);
            self::assertTrue($installer->install(['vault', 'runner'])['ok']);

            $state = $repository->readState();
            $state['candidates']['rc-test'] = [
                'candidate_id' => 'rc-test',
                'status' => 'prepared',
                'restore_id' => 'restore-20260705-010000-aaaaaaaaaa',
            ];
            $repository->writeState($state);

            $command = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($repository->vaultDir() . '/bin/recovery.php') . ' restore --candidate=rc-test --confirm=wrong 2>&1';
            $output = [];
            $code = 0;
            exec($command, $output, $code);

            self::assertSame(3, $code);
            self::assertStringContainsString('confirmation failed', strtolower(implode("\n", $output)));
        }

        private function removePath(string $path): void
        {
            if (!file_exists($path)) {
                return;
            }

            if (is_file($path) || is_link($path)) {
                unlink($path);
                return;
            }

            $items = scandir($path);
            if (is_array($items)) {
                foreach ($items as $item) {
                    if ($item !== '.' && $item !== '..') {
                        $this->removePath($path . DIRECTORY_SEPARATOR . $item);
                    }
                }
            }

            rmdir($path);
        }

        private function writeRecoveryTemplates(string $label): string
        {
            $templates = $this->workspace . '/templates-' . $label;
            mkdir($templates . '/bin', 0777, true);
            mkdir($templates . '/web', 0777, true);
            file_put_contents($templates . '/early-waf.php.tpl', "<?php // early {$label}\n");
            file_put_contents($templates . '/bin/recovery.php.tpl', "#!/usr/bin/env php\n<?php // runner {$label}\n");
            file_put_contents($templates . '/bin/isolated-restore-engine.php.tpl', "<?php // engine {$label}\n");
            file_put_contents($templates . '/web/recovery-gateway.php.tpl', "<?php // gateway {$label}\n");
            file_put_contents($templates . '/mu-bridge.php', "<?php // mu {$label}\n");

            return $templates;
        }

        private function renderLayerOption(string $value, string $label, bool $installed, bool $defaultSelected, ?string $stateLabel = null, bool $fixAvailable = false): string
        {
            $method = new \ReflectionMethod(RecoveryPlugin::class, 'renderLayerOption');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            ob_start();
            $method->invoke(RecoveryPlugin::instance(), $value, $label, $installed, $defaultSelected, $stateLabel, $fixAvailable);
            $html = ob_get_clean();

            return is_string($html) ? $html : '';
        }

        /**
         * @param array<string,mixed> $state
         */
        private function renderCandidates(array $state, array $restorePoint = []): string
        {
            $method = new \ReflectionMethod(RecoveryPlugin::class, 'renderCandidates');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            ob_start();
            $method->invoke(RecoveryPlugin::instance(), $state, $restorePoint);
            $html = ob_get_clean();

            return is_string($html) ? $html : '';
        }

        /**
         * @param array<string,mixed> $install
         */
        private function renderAutoPrependFixForm(array $install): string
        {
            $method = new \ReflectionMethod(RecoveryPlugin::class, 'renderAutoPrependFixForm');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            ob_start();
            $method->invoke(RecoveryPlugin::instance(), $install);
            $html = ob_get_clean();

            return is_string($html) ? $html : '';
        }

        /**
         * @param array{has_restore_point:bool,has_known_good:bool,latest_restore_id:string,known_good_restore_id:string,manager_available:bool} $restorePoint
         * @param array<string,mixed> $dependency
         */
        private function renderRestorePointRequirement(array $restorePoint, array $dependency): string
        {
            $method = new \ReflectionMethod(RecoveryPlugin::class, 'renderRestorePointRequirement');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            ob_start();
            $method->invoke(RecoveryPlugin::instance(), $restorePoint, $dependency);
            $html = ob_get_clean();

            return is_string($html) ? $html : '';
        }

        /**
         * @param array<string,mixed> $state
         * @param array<string,mixed> $restorePoint
         * @return array{notice:string,error:string}
         */
        private function normalizedFeedback(string $notice, string $error, array $state, array $restorePoint = []): array
        {
            $method = new \ReflectionMethod(RecoveryPlugin::class, 'normalizedFeedback');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $feedback = $method->invoke(RecoveryPlugin::instance(), $notice, $error, $state, $restorePoint);

            return is_array($feedback) ? $feedback : ['notice' => '', 'error' => ''];
        }
    }
}
