<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;

final class CodeQualityStaticTest extends TestCase
{
    public function testFirewallInspectsAfterCoreUserSetupAtInitPriorityZero(): void
    {
        self::assertStringContainsString("add_action('init', [\$this, 'inspectRequest'], 0);", $this->source('src/plugin/includes/Core/Plugin.php'));
    }

    public function testThemeDeleteAuditUsesOnlyPostDeleteHook(): void
    {
        $source = $this->source('src/plugin/includes/Core/Plugin.php');

        self::assertStringNotContainsString("add_action('delete_theme', [\$this, 'recordThemeDeleted']", $source);
        self::assertStringContainsString("add_action('deleted_theme', [\$this, 'recordThemeDeleted']", $source);
    }

    public function testPluginSingletonCannotBeClonedOrUnserialized(): void
    {
        $source = $this->source('src/plugin/includes/Core/Plugin.php');

        self::assertStringContainsString('private function __clone()', $source);
        self::assertStringContainsString('public function __wakeup(): void', $source);
    }

    public function testPluginServiceGetterReturnValuesAreNotDoubleCalled(): void
    {
        $source = $this->source('src/plugin/includes/Core/Plugin.php');

        self::assertStringNotContainsString('lockdownSettings()()', $source);
        self::assertStringContainsString('LockdownPolicyBackup::prepare($settings, $desired)', $source);
    }

    public function testPathDecodeHelperIsShared(): void
    {
        $files = [
            'src/plugin/includes/Core/Plugin.php',
            'src/plugin/includes/Security/Hardening.php',
            'src/plugin/includes/Security/Lockdown.php',
            'src/plugin/includes/Security/RateLimiter.php',
            'src/plugin/includes/Security/WafSettings.php',
        ];

        foreach ($files as $file) {
            self::assertStringNotContainsString('function decodePathTwice', $this->source($file));
        }
    }

    public function testReviewSensitivePathsUseWordPressPathHelper(): void
    {
        $main = $this->source('src/plugin/shield-x.php');
        self::assertStringNotContainsString('WP_PLUGIN_DIR', $main);
        self::assertStringNotContainsString('WP_CONTENT_DIR', $main);
        self::assertStringContainsString('dirname(plugin_dir_path(__FILE__))', $main);
        self::assertStringContainsString('wp_upload_dir(null, false)', $main);

        $helper = $this->source('src/plugin/includes/Support/WordPressPaths.php');
        self::assertStringContainsString('final class WordPressPaths', $helper);
        self::assertStringContainsString('get_home_path', $helper);
        self::assertStringContainsString('wp_upload_dir(null, false)', $helper);
        self::assertStringNotContainsString('WP_PLUGIN_DIR', $helper);
        self::assertStringNotContainsString('WP_CONTENT_DIR', $helper);

        foreach ([
            'src/plugin/includes/Database/SchemaInstaller.php',
            'src/plugin/includes/Scanner/CoreFileVerifier.php',
            'src/plugin/includes/Scanner/PluginFileVerifier.php',
            'src/plugin/includes/Scanner/VulnerabilityScanner.php',
            'src/plugin/includes/Security/WafSettings.php',
            'src/plugin/includes/Storage/FilesystemAdapter.php',
        ] as $file) {
            self::assertStringContainsString('WordPressPaths::adminIncludesPath', $this->source($file), $file);
        }
    }

    public function testDynamicModuleIncludesAreBoundToTrustedAddonDirectories(): void
    {
        $source = $this->source('src/plugin/includes/Core/AddonRegistry.php');

        self::assertStringContainsString('private function requireModuleFile', $source);
        self::assertStringContainsString('private function addonBaseDirectories', $source);
        self::assertStringContainsString('private function isAddonModulePath', $source);
        self::assertStringContainsString('private function companionAddonIds', $source);
        self::assertStringContainsString('basename($moduleFile) !== \'addon.php\'', $source);
        self::assertStringContainsString('self::requireVerifiedAddonFile(dirname($moduleFileRealPath), $moduleFileRealPath)', $source);
        self::assertStringNotContainsString('require_once $file;', $source);
        self::assertStringNotContainsString('private function requireLocalAddonFile', $source);
        self::assertStringNotContainsString('private function localAddonBaseDir', $source);
        self::assertStringNotContainsString('public function installLocalAddonZip', $source);
    }

    public function testAddonAdminCallbacksUseExplicitClassAllowList(): void
    {
        $source = $this->source('src/plugin/includes/Core/AddonRegistry.php');
        $validator = $this->methodBody($source, 'isAllowedAdminCallbackClass');

        self::assertStringContainsString('private const ALLOWED_ADMIN_CALLBACK_CLASSES', $source);
        foreach ([
            'ShieldXPulse\\\\PulsePlugin',
            'ShieldXRecovery\\\\RecoveryPlugin',
            'ShieldXScheduler\\\\SchedulerPlugin',
            'ShieldXUpdates\\\\UpdatesPlugin',
        ] as $class) {
            self::assertStringContainsString($class, $source);
        }
        self::assertStringContainsString('isset(self::ALLOWED_ADMIN_CALLBACK_CLASSES[$class])', $validator);
        self::assertStringNotContainsString('/^ShieldX(?:\\\\\\\\|[A-Za-z0-9_]+\\\\\\\\)/', $validator);
    }

    public function testReviewerFlaggedRequestInputsAreSanitizedBeforeUse(): void
    {
        $hardening = $this->source('src/plugin/includes/Security/Hardening.php');
        $lockdown = $this->source('src/plugin/includes/Security/Lockdown.php');
        $minimalWaf = $this->source('src/plugin/includes/Security/MinimalWaf.php');

        self::assertStringContainsString('$nonce = self::sanitizeText((string) $post[$key]);', $hardening);
        self::assertStringContainsString('self::sanitizeInputArray($_GET)', $hardening);
        self::assertStringContainsString('self::sanitizeInputArray($_COOKIE)', $hardening);
        self::assertStringNotContainsString("'query' => \$_GET", $hardening);

        self::assertStringContainsString('$nonce = $this->postText($key);', $lockdown);
        self::assertStringContainsString('$script = basename($this->serverText(\'SCRIPT_NAME\'));', $lockdown);
        self::assertStringContainsString('$server = strtolower($this->serverText(\'SERVER_SOFTWARE\'));', $lockdown);

        self::assertStringContainsString('wp_unslash($value)', $minimalWaf);
        self::assertStringContainsString('self::sanitizeRequestText', $minimalWaf);
    }

    public function testRequestFromGlobalsDoesNotLoadWafSettingsFromDatabase(): void
    {
        self::assertStringNotContainsString(
            '$settings = $settings ?: WafSettings::fromWordPress();',
            $this->source('src/plugin/includes/Security/MinimalWaf.php')
        );
    }

    public function testPrivateStorageWarnsWhenWebrootDenyFilesMayBeIgnored(): void
    {
        $storage = $this->source('src/plugin/includes/Storage/FileStorage.php');
        $plugin = $this->source('src/plugin/includes/Core/Plugin.php');
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');
        $readme = $this->source('src/plugin/readme.txt');

        self::assertStringContainsString('public function isInsideWebRoot()', $storage);
        self::assertStringContainsString('storageWebDenyRulesHonored', $plugin);
        self::assertStringContainsString('SHIELDX_STORAGE_DIR', $plugin);
        self::assertStringContainsString('$status[\'storage\'][\'warning\']', $admin);
        self::assertStringContainsString('outside-webroot', $readme);
    }

    public function testGoogleDriveDisconnectDoesNotUseInlineOnclick(): void
    {
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');
        $script = $this->source('src/plugin/assets/js/admin.js');

        self::assertStringNotContainsString('onclick="return confirm', $admin);
        self::assertStringContainsString('data-shieldx-confirm', $admin);
        self::assertStringContainsString('[data-shieldx-confirm]', $script);
    }

    public function testAdminScriptUsesWordPressI18nForFallbackStrings(): void
    {
        $loader = $this->source('src/plugin/includes/Admin/AdminPageLoader.php');
        $script = $this->source('src/plugin/assets/js/admin.js');

        self::assertStringContainsString("'wp-i18n'", $loader);
        self::assertStringContainsString("wp_set_script_translations('shield-x-admin'", $loader);
        self::assertStringContainsString('window.wp && window.wp.i18n', $script);
        self::assertStringContainsString("wpI18n.__(text, 'xerotact-shield-x-security')", $script);
        self::assertStringContainsString("sprintf(__('%d selected items.')", $script);
    }

    public function testHardeningBrowserPreflightUsesReliableCloudflareChallengeSignal(): void
    {
        $script = $this->source('src/plugin/assets/js/admin.js');

        self::assertStringContainsString("response.headers.get('cf-mitigated')", $script);
        self::assertStringContainsString("var cloudflarePage = cfMitigated.toLowerCase() === 'challenge'", $script);
        self::assertStringContainsString('var cloudflareFailure = cloudflarePage;', $script);
        self::assertStringNotContainsString('cloudflareEdge && !response.ok', $script);
        self::assertStringContainsString("cloudflareFailure\n                ? 'data-shieldx-hardening-preflight-cloudflare'", $script);
    }

    public function testLicenseStatusIconChecksStoredKeyWithoutActivationInput(): void
    {
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');

        self::assertStringContainsString('$statusCheckFormId = \'shieldx-license-status-check-form\';', $admin);
        self::assertStringContainsString('$showActivationForm = $statusKey !== LicenseSettings::STATUS_ACTIVE && !$hasStoredKey;', $admin);
        self::assertStringContainsString('$showStatusCheck = $hasStoredKey;', $admin);
        self::assertStringContainsString('form="<?php echo esc_attr($statusCheckFormId); ?>" class="shieldx-license-icon-button"', $admin);
        self::assertStringContainsString('<input type="hidden" name="action" value="shieldx_validate_license">', $admin);
        self::assertStringNotContainsString('form="<?php echo esc_attr($activationFormId); ?>" class="shieldx-license-icon-button"', $admin);
    }

    public function testAddonStatusPanelDoesNotRenderLockedAddonTable(): void
    {
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');
        $start = strpos($admin, 'private function renderAddonStatusPanel');
        $end = strpos($admin, 'private function addonStatusSignal', $start === false ? 0 : (int) $start);
        $panel = ($start !== false && $end !== false) ? substr($admin, (int) $start, (int) $end - (int) $start) : '';

        self::assertStringNotContainsString('if (!$addonsUnlocked) {', $panel);
        self::assertStringNotContainsString('Activation required to run extension modules', $panel);
        self::assertStringNotContainsString('Waiting for activation', $panel);
        self::assertStringNotContainsString('data-shieldx-form-modal-open aria-controls="shieldx-license-modal"', $panel);
    }

    public function testAddonManagementUsesCompactScopedSpacing(): void
    {
        $css = $this->source('src/plugin/assets/css/admin.css');
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');

        self::assertStringContainsString('.shieldx-metrics + .shieldx-addon-management', $css);
        self::assertStringContainsString('.shieldx-addon-management + .shieldx-addon-install', $css);
        self::assertStringContainsString('.shieldx-addon-management .shieldx-inline-actions {', $css);
        self::assertStringContainsString('.shieldx-addon-management .shieldx-rule-table-wrap > table thead th:last-child', $css);
        self::assertStringContainsString('text-align: right;', $css);
        self::assertStringContainsString('justify-content: flex-end;', $css);
        self::assertStringContainsString('margin-top: 0;', $css);
        self::assertStringContainsString('.shieldx-addon-management .button.button-small', $css);
        self::assertStringContainsString('min-height: 36px;', $css);
        self::assertStringContainsString('.shieldx-addon-management .shieldx-check-row--compact', $css);
        self::assertStringContainsString('private function renderInactiveExtensionsCatalog(bool $licenseActive = false)', $admin);
        self::assertStringContainsString('Private Extensions companion plugin is not active', $admin);
        self::assertStringContainsString('Activate SHIELD-X to use private extensions', $admin);
        self::assertStringContainsString('extension runtime, shortcuts, pages, and management controls stay unavailable', $admin);
        self::assertStringContainsString('SHIELD-X Updates', $admin);
        self::assertStringContainsString('.shieldx-extension-catalog', $css);
        self::assertStringContainsString('.shieldx-extension-card-grid', $css);
        self::assertStringNotContainsString('extensionCompatibilityItems', $admin);
        self::assertStringNotContainsString('.shieldx-extension-compatibility', $css);
    }

    public function testCoreAdminKeepsExtensionsManagementHidden(): void
    {
        $loader = $this->source('src/plugin/includes/Admin/AdminPageLoader.php');
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');
        $registry = $this->source('src/plugin/includes/Core/AddonRegistry.php');
        $css = $this->source('src/plugin/assets/css/admin.css');
        $overviewContentStart = strpos($admin, 'private function renderOverviewContent');
        $overviewContentEnd = strpos($admin, 'private function adminPageAjaxReady', $overviewContentStart === false ? 0 : (int) $overviewContentStart);
        $overviewContent = ($overviewContentStart !== false && $overviewContentEnd !== false) ? substr($admin, (int) $overviewContentStart, (int) $overviewContentEnd - (int) $overviewContentStart) : '';
        $overviewStart = strpos($admin, 'private function overviewAttentionCards');
        $overviewEnd = strpos($admin, 'private function overviewAttentionCard(', $overviewStart === false ? 0 : (int) $overviewStart);
        $overview = ($overviewStart !== false && $overviewEnd !== false) ? substr($admin, (int) $overviewStart, (int) $overviewEnd - (int) $overviewStart) : '';

        self::assertStringContainsString("add_submenu_page(null, __('Extensions'", $loader);
        self::assertStringContainsString("add_submenu_page(null, __('Extensions'", $admin);
        self::assertStringNotContainsString("add_submenu_page('shield-x', __('Extensions'", $loader);
        self::assertStringNotContainsString("add_submenu_page('shield-x', __('Extensions'", $admin);
        self::assertStringNotContainsString("'id' => 'shieldx-addons'", $loader);
        self::assertStringNotContainsString("'id' => 'shieldx-addons'", $admin);
        self::assertStringContainsString('$this->renderExtensionsHeaderAction($activePage);', $admin);
        self::assertStringContainsString('private function renderExtensionsHeaderAction(string $activePage): void', $admin);
        self::assertStringContainsString('shieldx-license-badge--idle shieldx-extensions-header-action', $admin);
        self::assertStringContainsString('admin.php?page=shield-x-addons', $admin);
        self::assertStringContainsString('foreach (AddonRegistry::fromWordPress()->headerActions($activePage) as $action)', $admin);
        self::assertStringContainsString('$modalId = (string) ($action[\'modal_id\'] ?? \'\');', $admin);
        self::assertStringContainsString('data-shieldx-form-modal-open', $admin);
        self::assertStringContainsString('shieldx-addon-status-table shieldx-table--compact', $admin);
        self::assertStringContainsString("__('Last update'", $admin);
        self::assertStringContainsString('private function addonLastUpdateTime(array $item, array $extension): string', $admin);
        self::assertStringContainsString("'updated_at' => \$this->fileModifiedAt", $registry);
        self::assertStringContainsString('.shieldx-addon-status-table .button.button-small', $css);
        self::assertStringNotContainsString('renderAddonsTitleControl', $admin);
        self::assertStringNotContainsString('renderProtectionModules', $admin);
        self::assertStringNotContainsString('Protection Modules', $admin);
        self::assertStringNotContainsString('renderSystemHealth($status)', $overviewContent);
        self::assertStringNotContainsString('shield-x-addons', $overview);
        self::assertStringNotContainsString('update_attention', $overview);
        self::assertStringNotContainsString('notification_problems', $overview);
        self::assertStringNotContainsString('addon_problems', $overview);
    }

    public function testMainPackageExcludesPrivateExtensionsAndGeneratesCompanionPackage(): void
    {
        $packageScript = $this->source('scripts/package-plugin.ps1');
        $submissionCheck = $this->source('scripts/submission-check.ps1');

        self::assertStringContainsString('$addonSourceRoot = Join-Path $pluginSource \'addons\'', $packageScript);
        self::assertStringContainsString('$extensionsSlug = \'xerotact-shield-x-extensions\'', $packageScript);
        self::assertStringContainsString('$extensionSources = @(Get-ChildItem -LiteralPath $addonSourceRoot -Directory', $packageScript);
        self::assertStringContainsString('$mainPackageAddonDir = Join-Path $pluginTarget \'addons\'', $packageScript);
        self::assertStringContainsString('Paid extension code must not be staged in the WordPress.org package.', $packageScript);
        self::assertStringContainsString('$mainPackageDistignore = Join-Path $pluginTarget \'.distignore\'', $packageScript);
        self::assertStringContainsString('Remove-Item -LiteralPath $mainPackageDistignore -Force', $packageScript);
        self::assertStringContainsString('Copy-Item -LiteralPath $addonSourceRoot -Destination (Join-Path $extensionsTarget \'addons\') -Recurse -Force', $packageScript);
        self::assertStringContainsString('LicenseManager::fromWordPress()->summaryForCurrentSession()', $packageScript);
        self::assertStringContainsString('LicenseSettings::fromWordPress()->summary()', $packageScript);
        self::assertStringContainsString('Private Extensions package includes all extensions, including Updates.', $packageScript);
        self::assertStringContainsString("scripts\\sync-docker-extensions.ps1", $packageScript);
        self::assertStringContainsString('-ExtensionsZip $extensionsZip -ExpectedVersion $packageVersion', $packageScript);
        self::assertStringContainsString('shieldx-updates', $packageScript);
        self::assertStringContainsString('shieldx-threat-intelligence', $packageScript);
        self::assertStringNotContainsString('function Get-AddonZipPath', $packageScript);
        self::assertStringNotContainsString('Add-AddonPackageSignature', $packageScript);
        self::assertStringNotContainsString('New-ZipFromDirectory -SourceDirectory $addonStage', $packageScript);

        foreach ([
            'addons/*',
            'Private Extensions package missing required extension',
            'installLocalAddonZip',
            'pre_set_site_transient_update_plugins',
            'dist\update-server\shield-x',
        ] as $expected) {
            self::assertStringContainsString($expected, $submissionCheck);
        }
        self::assertStringContainsString("Invoke-PowerShellScript 'scripts/verify-wordpress-org-package.ps1' @('-PluginCheckOnly')", $submissionCheck);
        self::assertStringContainsString('--exclude=assets/icons,assets/vendor/cap,addons', $submissionCheck);
        self::assertStringContainsString('Main SHIELD-X package POT must not reference private extension source files.', $submissionCheck);
        self::assertStringContainsString("Invoke-Step 'Package update server'", $submissionCheck);
        self::assertStringContainsString("Invoke-PowerShellScript 'scripts/package-update-server.ps1'", $submissionCheck);
        self::assertStringContainsString("Invoke-Step 'Validate update-server contents'", $submissionCheck);
        self::assertStringNotContainsString('shield-x_$packageVersion.zip.signatures.json', $submissionCheck);
        self::assertStringContainsString('Update-server package must contain exactly one signed add-on ZIP for $requiredExtensionId', $submissionCheck);
        self::assertStringContainsString('Update-server package is missing the signed WordPress.org core ZIP.', $submissionCheck);
    }

    public function testMainPackageIncludesCapSourceWithoutHeavyBuildArtifacts(): void
    {
        $packageScript = $this->source('scripts/package-plugin.ps1');
        $submissionCheck = $this->source('scripts/submission-check.ps1');
        $pluginReadme = $this->source('src/plugin/readme.txt');
        $rootReadme = $this->source('readme.txt');
        $submissionNotes = $this->source('SUBMISSION-NOTES.md');
        $rootLicense = $this->source('LICENSE');
        $pluginLicense = $this->source('src/plugin/LICENSE');
        $rootThirdParty = $this->source('THIRD_PARTY.txt');
        $pluginThirdParty = $this->source('src/plugin/THIRD_PARTY.txt');

        self::assertStringContainsString('$pluginThirdParty = Join-Path $pluginSource \'THIRD_PARTY.txt\'', $packageScript);
        self::assertStringContainsString('@(\'LICENSE\', \'THIRD_PARTY.txt\')', $packageScript);
        self::assertStringContainsString('$pluginSlug/THIRD_PARTY.txt', $submissionCheck);
        self::assertSame($rootLicense, $pluginLicense);
        self::assertStringContainsString('GNU GENERAL PUBLIC LICENSE', $rootLicense);
        self::assertStringContainsString('Version 3, 29 June 2007', $rootLicense);
        self::assertSame($rootThirdParty, $pluginThirdParty);
        self::assertStringContainsString('Cap.js browser challenge assets are licensed under Apache-2.0.', $rootThirdParty);
        self::assertStringContainsString('Iconoir SVG path data used by the SHIELD-X admin interface is licensed under the MIT License.', $rootThirdParty);
        self::assertStringNotContainsString('$mainPackageCapSourceDir = Join-Path $pluginTarget \'assets\vendor\cap\cap-widget-src\'', $packageScript);
        self::assertStringContainsString('$mainPackageCapWasmFiles = @(Get-ChildItem -LiteralPath (Join-Path $pluginTarget \'assets\vendor\cap\') -Filter \'cap_wasm_bg.wasm\'', $packageScript);
        self::assertStringContainsString('$capDevArtifacts = $names | Where-Object {', $submissionCheck);
        self::assertStringNotContainsString('assets/vendor/cap/cap-widget-src/*', $submissionCheck);
        self::assertStringContainsString('cap_wasm_bg.wasm', $submissionCheck);
        self::assertStringContainsString('Main SHIELD-X package must not bundle Cap.js wasm, map, or TypeScript build artifacts.', $submissionCheck);
        foreach ([
            '$pluginSlug/assets/vendor/cap/cap.min.js',
            '$pluginSlug/assets/vendor/cap/cap-widget-src/README.md',
            '$pluginSlug/assets/vendor/cap/cap-widget-src/package.json',
            '$pluginSlug/assets/vendor/cap/cap-widget-src/cap.js',
            '$pluginSlug/assets/vendor/cap/NOTICE.md',
            '$pluginSlug/assets/vendor/cap/LICENSE-APACHE-2.0.txt',
            '$pluginSlug/assets/vendor/cap/LICENSE-CAP-WIDGET.txt',
            '$pluginSlug/THIRD_PARTY.txt',
        ] as $required) {
            self::assertStringContainsString($required, $submissionCheck);
        }
        self::assertStringContainsString('Readable upstream `cap-widget` source is included under `assets/vendor/cap/cap-widget-src/` for reviewer verification.', $pluginReadme);
        self::assertStringContainsString('Readable upstream `cap-widget` source is included under `assets/vendor/cap/cap-widget-src/` for reviewer verification.', $rootReadme);
        self::assertStringContainsString('THIRD_PARTY.txt', $pluginReadme);
        self::assertStringContainsString('THIRD_PARTY.txt', $rootReadme);
        self::assertStringContainsString('readable upstream `cap-widget` source under `assets/vendor/cap/cap-widget-src/`', $submissionNotes);
    }

    public function testPhp74RuntimeFloorAvoidsCommonPhp8OnlySyntax(): void
    {
        $root = dirname(__DIR__, 2) . '/src/plugin';
        $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root));

        foreach ($files as $file) {
            if (!$file instanceof \SplFileInfo || !$file->isFile() || $file->getExtension() !== 'php') {
                continue;
            }

            $source = (string) file_get_contents($file->getPathname());
            $relative = str_replace('\\', '/', substr($file->getPathname(), strlen(dirname(__DIR__, 2)) + 1));

            self::assertDoesNotMatchRegularExpression('/\b(str_contains|str_starts_with|str_ends_with)\s*\(/', $source, $relative);
            self::assertDoesNotMatchRegularExpression('/\bmatch\s*\(/', $source, $relative);
            self::assertDoesNotMatchRegularExpression('/\benum\s+[A-Za-z_][A-Za-z0-9_]*/', $source, $relative);
            self::assertDoesNotMatchRegularExpression('/\breadonly\s+(class|public|protected|private|\$)/', $source, $relative);
            $this->assertNoNamedArgumentsSyntax($source, $relative);
        }
    }

    public function testSchemaInstallerGuardsIdentifierPlaceholderCompatibility(): void
    {
        $source = $this->source('src/plugin/includes/Database/SchemaInstaller.php');

        self::assertStringContainsString("method_exists(\$this->wpdb, 'has_cap')", $source);
        self::assertStringContainsString("has_cap('identifier_placeholders')", $source);
        self::assertStringContainsString("prepare('DROP TABLE IF EXISTS %i'", $source);
        self::assertStringContainsString("preg_match('/^[A-Za-z0-9_]+\$/', \$table)", $source);
        self::assertStringContainsString("DROP TABLE IF EXISTS `", $source);
    }

    public function testNotificationSettingsAdminSurfaceIsAddonOwned(): void
    {
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');
        $plugin = $this->source('src/plugin/includes/Core/Plugin.php');
        $addon = $this->source('src/plugin/addons/shieldx-notifications/includes/NotificationsPlugin.php');
        $manager = $this->source('src/plugin/includes/Core/NotificationManager.php');

        self::assertStringNotContainsString('public function saveNotificationSettings(): void', $admin);
        self::assertStringNotContainsString('private function renderNotificationSettingsModal(): void', $admin);
        self::assertStringNotContainsString("add_action('admin_post_shieldx_save_notification_settings', [\$adminPage, 'saveNotificationSettings'])", $plugin);
        self::assertStringContainsString("do_action('shieldx_admin_modals'", $admin);
        self::assertStringContainsString("public const ID = 'shieldx-notifications';", $addon);
        self::assertStringContainsString("admin_post_shieldx_save_notification_settings", $addon);
        self::assertStringContainsString("'modal_id' => self::MODAL_ID", $addon);
        self::assertStringContainsString("public const NOTIFICATIONS_ADDON_ID = 'shieldx-notifications';", $manager);
        self::assertStringContainsString('public static function notificationsAddonActive(): bool', $manager);
        self::assertStringContainsString('if (!self::notificationsAddonActive()) {', $manager);
    }

    public function testDirectScheduledNotificationMailersRespectNotificationsAddonGate(): void
    {
        foreach ([
            'src/plugin/includes/Scanner/ScheduledScanRunner.php',
            'src/plugin/includes/Maintenance/ScheduledBackupRunner.php',
            'src/plugin/includes/Maintenance/ScheduledRestorePointRunner.php',
        ] as $file) {
            $source = $this->source($file);

            self::assertStringContainsString('use ShieldX\Core\NotificationManager;', $source);
            self::assertStringContainsString('if (!NotificationManager::notificationsAddonActive() || !function_exists(\'wp_mail\')) {', $source);
        }
    }

    public function testActivationRecoveryEmailRespectsNotificationsAddonGate(): void
    {
        $source = $this->source('src/plugin/includes/Security/LoginSecurity.php');
        $method = $this->methodBody($source, 'sendActivationRecoveryEmail');

        self::assertStringContainsString('use ShieldX\Core\NotificationManager;', $source);
        self::assertStringContainsString('if (!NotificationManager::notificationsAddonActive()) {', $method);
        self::assertStringContainsString('return;', $method);
        self::assertStringContainsString('self::fromWordPress()->sendOwnerRecoveryEmail(true, \'activation\');', $method);
    }

    public function testAdminPostHandlersUseExplicitGuards(): void
    {
        $handlers = $this->adminPostHandlers();
        self::assertNotEmpty($handlers);

        $unguarded = [];
        foreach ($handlers as $handler) {
            $source = $this->source($handler['class_file']);
            $body = $this->methodBody($source, $handler['method']);

            $guarded =
                strpos($body, 'assertCanSave(') !== false
                || strpos($body, 'assertAdminAction(') !== false
                || strpos($body, 'assertCurrentUserCanManageUser(') !== false
                || (
                    strpos($body, 'denyUnauthorizedProgressiveRequest();') !== false
                    && strpos($body, 'canSaveWithNonce(') !== false
                    && strpos($body, 'assertCanSaveWithNonce(') !== false
                );

            if (!$guarded) {
                $unguarded[] = $handler['action'] . ' -> ' . $handler['method'];
            }
        }

        self::assertSame([], $unguarded);
    }

    public function testMainPluginDoesNotRegisterPublicNoprivTriggers(): void
    {
        foreach ([
            'src/plugin/includes/Core/Plugin.php',
            'src/plugin/addons/shieldx-pulse/includes/PulsePlugin.php',
            'src/plugin/addons/shieldx-recovery/includes/RecoveryPlugin.php',
            'src/plugin/addons/shieldx-notifications/includes/NotificationsPlugin.php',
        ] as $file) {
            $source = $this->source($file);

            self::assertStringNotContainsString("add_action('admin_post_nopriv_", $source, $file);
            self::assertStringNotContainsString("add_action('wp_ajax_nopriv_", $source, $file);
            self::assertStringNotContainsString('$this->addAction(\'admin_post_nopriv_', $source, $file);
            self::assertStringNotContainsString('$this->addAction(\'wp_ajax_nopriv_', $source, $file);
        }
    }

    public function testAdminPageAjaxIsAuthenticatedOnly(): void
    {
        $plugin = $this->source('src/plugin/includes/Core/Plugin.php');
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');

        self::assertStringContainsString("add_action('wp_ajax_shieldx_dashboard_overview', [\$adminPage, 'ajaxDashboardOverview'])", $plugin);
        self::assertStringContainsString("add_action('wp_ajax_shieldx_admin_page_content', [\$adminPage, 'ajaxAdminPageContent'])", $plugin);
        self::assertStringNotContainsString('wp_ajax_nopriv_shieldx_dashboard_overview', $plugin . $admin);
        self::assertStringNotContainsString('wp_ajax_nopriv_shieldx_admin_page_content', $plugin . $admin);
        self::assertStringContainsString('public function ajaxDashboardOverview(): void', $admin);
        self::assertStringContainsString('public function ajaxAdminPageContent(): void', $admin);
        self::assertStringContainsString("check_ajax_referer('shieldx_dashboard_overview')", $admin);
        self::assertStringContainsString("'html' => \$html", $admin);
        self::assertStringContainsString("sendAjaxAdminPageContent('', 'shieldx_admin_page_content')", $admin);
        self::assertStringContainsString('check_ajax_referer($nonceAction)', $admin);
        self::assertStringContainsString('currentUserCanManageShieldX()', $admin);
    }

    public function testAdminAjaxQueryContextDoesNotMutateGlobalGet(): void
    {
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');

        self::assertStringContainsString('private $ajaxQueryContext = [];', $admin);
        self::assertStringContainsString('array_key_exists($key, $this->ajaxQueryContext)', $admin);
        self::assertStringNotContainsString('$_GET[$key] =', $this->methodBody($admin, 'ajaxQueryContextFromPost'));
        self::assertStringNotContainsString('$_GET[\'page\'] = $page', $this->methodBody($admin, 'sendAjaxAdminPageContent'));
    }

    public function testAdminWriteFallbackNoncesReadPostOnly(): void
    {
        $hardening = $this->source('src/plugin/includes/Security/Hardening.php');
        $lockdown = $this->source('src/plugin/includes/Security/Lockdown.php');

        $hardeningRequestNonce = $this->methodBody($hardening, 'requestNonce');
        $lockdownAdminWriteGuard = $this->methodBody($lockdown, 'adminWriteGuard');

        self::assertStringContainsString('$post[$key]', $hardeningRequestNonce);
        self::assertStringNotContainsString('$_REQUEST[$key]', $hardeningRequestNonce);
        self::assertStringContainsString('$_POST[$key]', $lockdownAdminWriteGuard);
        self::assertStringContainsString('$this->postText($key)', $lockdownAdminWriteGuard);
        self::assertStringNotContainsString('$this->requestText($key)', $lockdownAdminWriteGuard);
    }

    public function testWordPressOrgReviewSecurityBoundariesRemainExplicit(): void
    {
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');
        $humanChallenge = $this->source('src/plugin/includes/Security/HumanChallenge.php');
        $lockdown = $this->source('src/plugin/includes/Security/Lockdown.php');
        $portability = $this->source('src/plugin/includes/Core/SettingsPortability.php');
        $rateLimiter = $this->source('src/plugin/includes/Security/RateLimiter.php');
        $loginSecurity = $this->source('src/plugin/includes/Security/LoginSecurity.php');
        $scheduledScan = $this->source('src/plugin/includes/Scanner/ScheduledScanRunner.php');
        $scanRepository = $this->source('src/plugin/includes/Scanner/ScanRepository.php');

        $uploadHandler = $this->methodBody($admin, 'uploadPluginPackage');
        self::assertLessThan(strpos($uploadHandler, "\$_FILES['plugin_package']"), strpos($uploadHandler, "assertCanSave('shieldx_upload_plugin_package')"));
        self::assertStringContainsString('sanitize_file_name($originalNameRaw)', $uploadHandler);
        self::assertStringContainsString('wp_handle_upload($upload, [', $uploadHandler);
        self::assertStringContainsString("'test_form' => false", $uploadHandler);
        self::assertStringContainsString("'mimes' => ['zip' => 'application/zip']", $uploadHandler);
        self::assertStringContainsString('wp_delete_file($managedUploadPath)', $uploadHandler);
        self::assertStringNotContainsString('is_uploaded_file(', $uploadHandler);

        $challengeRedeem = $this->methodBody($humanChallenge, 'serveLocalRedeem');
        $challengeVerify = $this->methodBody($humanChallenge, 'serveLocalSiteVerify');
        self::assertStringContainsString('$this->localRequestPayload()', $challengeRedeem);
        self::assertStringContainsString('get_transient($challengeKey)', $challengeRedeem);
        self::assertStringContainsString('delete_transient($challengeKey)', $challengeRedeem);
        self::assertStringContainsString('hash_equals($configuredSecret, $secret)', $challengeVerify);
        self::assertStringContainsString('$this->localValidateVerifyToken($response)', $challengeVerify);

        $lockdownRequest = $this->methodBody($lockdown, 'requestText');
        self::assertStringNotContainsString('$_REQUEST', $lockdownRequest);
        self::assertStringContainsString('$_POST[$key]', $lockdownRequest);
        self::assertStringContainsString('$_GET[$key]', $lockdownRequest);

        $settingsImport = $this->methodBody($portability, 'import');
        self::assertStringContainsString('current_user_can($capability)', $settingsImport);
        self::assertStringContainsString('$nonceAction !== self::IMPORT_NONCE_ACTION', $settingsImport);
        self::assertStringContainsString('wp_verify_nonce($nonce, self::IMPORT_NONCE_ACTION) === false', $settingsImport);

        self::assertStringContainsString("return 'shieldx_rl_state_' . \$scope;", $rateLimiter);
        self::assertStringContainsString("return 'shieldx_login_lock_' . substr(hash('sha256', \$key), 0, 40);", $loginSecurity);
        self::assertStringContainsString("private const LOCK_OPTION_PREFIX = 'shieldx_scheduled_scan_lease_';", $scheduledScan);

        self::assertStringContainsString("if (!in_array(\$name, self::TABLES, true))", $scanRepository);
        self::assertStringContainsString("\$this->wpdb->prepare(\$sql, \$tableName, ...\$args)", $scanRepository);
        self::assertStringContainsString("preg_match('/^[A-Za-z0-9_]+$/', \$identifier)", $scanRepository);
    }

    public function testScannerRuleAndContentBudgetsAreBounded(): void
    {
        $engine = $this->source('src/plugin/includes/Scanner/ScanRuleEngine.php');
        $scanner = $this->source('src/plugin/includes/Scanner/LocalScanner.php');

        self::assertStringContainsString('private const FILE_EVALUATION_BUDGET_SECONDS = 0.1;', $engine);
        self::assertStringContainsString('fileBudgetExceeded($deadline)', $engine);
        self::assertStringContainsString('private const MAX_CONTENT_BYTES_PER_RUN = 16777216;', $scanner);
        self::assertStringContainsString('$this->contentBytesRead + $bytesToRead', $scanner);
        self::assertStringContainsString('FilesystemIterator::CURRENT_AS_FILEINFO', $scanner);
        self::assertStringContainsString('Intentionally do not include FilesystemIterator::FOLLOW_SYMLINKS', $scanner);
    }

    public function testScannerTrustAndRecheckRouteNormalFilesBackToScannerResults(): void
    {
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');
        $trust = $this->methodBody($admin, 'trustScannerFile');
        $recheck = $this->methodBody($admin, 'recheckScannerFile');
        $redirect = $this->methodBody($admin, 'redirectFileRemediation');

        self::assertStringContainsString("redirectFileRemediation(\$result, 'shieldx_file_trusted')", $trust);
        self::assertStringContainsString("redirectFileRemediation(\$result, 'shieldx_file_rechecked')", $recheck);
        self::assertStringContainsString('ScannerRemediation::isProtectedQuarantinePath($path)', $redirect);
        self::assertStringContainsString('redirectProtectedFileAction($result, $successKey)', $redirect);
        self::assertStringContainsString('redirectScanRemediation($result, $successKey)', $redirect);
    }

    public function testSecurityReviewHardeningHasExplicitRegressionGuards(): void
    {
        $scanner = $this->source('src/plugin/includes/Scanner/LocalScanner.php');
        $backup = $this->source('src/plugin/includes/Maintenance/DatabaseBackupManager.php');
        $waf = $this->source('src/plugin/includes/Security/MinimalWaf.php');
        $hardening = $this->source('src/plugin/includes/Security/Hardening.php');
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');
        $plugin = $this->source('src/plugin/includes/Core/Plugin.php');
        $remediation = $this->source('src/plugin/includes/Scanner/DatabaseRemediation.php');
        $uninstaller = $this->source('src/plugin/includes/Core/Uninstaller.php');
        $license = $this->source('src/plugin/includes/Licensing/LicenseSettings.php');

        self::assertStringContainsString("preg_match('/^[a-f0-9]{32}$/', \$scanId)", $scanner);
        self::assertStringContainsString('JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR', $backup);
        self::assertStringContainsString('/[\\x00-\\x1F\\x7F\\x{2028}\\x{2029}]+/u', $waf);
        self::assertStringContainsString('static $nonce = null;', $hardening);
        self::assertStringContainsString("wp_unslash(\$post)", $hardening);
        self::assertStringContainsString('wp_send_json_error([\'message\' => $message], 403);', $admin);
        self::assertStringContainsString("header('X-Content-Type-Options: nosniff');", $plugin);
        self::assertStringNotContainsString('clean_cron_hooks', $remediation);
        self::assertStringContainsString('try {', $uninstaller);
        self::assertStringContainsString('SchemaInstaller::fromWordPress()->uninstall();', $uninstaller);
        self::assertStringContainsString('Intentionally immutable and not filterable', $license);
    }

    public function testHardeningRequestFastPathAvoidsUnneededGlobalQuerySanitization(): void
    {
        $source = $this->source('src/plugin/includes/Security/Hardening.php');
        $enforce = $this->methodBody($source, 'enforceRequestHardening');
        $sensitive = $this->methodBody($source, 'isSensitiveFilePath');

        self::assertStringContainsString('$uri = self::serverText(\'REQUEST_URI\', true);', $enforce);
        self::assertStringContainsString('$inspectAuthors = $this->settings->blockAuthorScans() || $this->settings->blockUserEnumeration()', $enforce);
        self::assertStringContainsString('$inspectAuthors ? self::sanitizeInputArray($_GET) : []', $enforce);
        self::assertStringContainsString('[^/]*?\\.', $sensitive);
    }

    public function testWafRuleMetadataAvoidsThirdPartyUpstreamLabels(): void
    {
        $source = $this->source('src/plugin/includes/Security/MinimalWaf.php');

        self::assertStringNotContainsString('upstream', $source);
        self::assertStringNotContainsString('source_url', $source);
        self::assertStringNotContainsString('outloop', strtolower($source));
        self::assertStringNotContainsString('crowdsec', strtolower($source));
        self::assertStringContainsString('rule_family', $source);
        self::assertStringContainsString('SHIELD-X managed, AppSec ruleset', $source);
    }

    public function testWpCliLockdownSupportsJsonFormat(): void
    {
        $source = $this->source('src/plugin/includes/WPCLI/LockdownCommand.php');

        self::assertStringContainsString('$json = CommandOutput::isJson($assocArgs);', $source);
        self::assertStringContainsString('CommandOutput::writeJson([', $source);
        self::assertStringNotContainsString('private static function writeJson(array $payload): void', $source);
        self::assertStringContainsString("'command' =>", $source);
    }

    public function testWpCliStatusCommandsSupportJsonFormat(): void
    {
        self::assertStringContainsString(
            'final class CommandOutput',
            $this->source('src/plugin/includes/WPCLI/CommandOutput.php')
        );

        foreach ([
            'src/plugin/includes/WPCLI/StatusCommand.php',
            'src/plugin/includes/WPCLI/WafCommand.php',
            'src/plugin/includes/WPCLI/ScanCommand.php',
            'src/plugin/includes/WPCLI/LogCommand.php',
            'src/plugin/includes/WPCLI/DatabaseCommand.php',
        ] as $file) {
            $source = $this->source($file);
            self::assertStringContainsString('--format=<format>', $source, $file);
            self::assertStringContainsString('CommandOutput::isJson($assocArgs)', $source, $file);
            self::assertStringContainsString('CommandOutput::writeJson([', $source, $file);
        }
    }

    public function testWpCliCommandsRequireAdministratorContext(): void
    {
        $gate = $this->source('src/plugin/includes/WPCLI/AdminGate.php');
        self::assertStringContainsString('SHIELDX_MANAGE_CAPABILITY', $gate);
        self::assertStringContainsString('current_user_can($capability)', $gate);
        self::assertStringContainsString('require an administrator context', $gate);

        foreach ([
            'src/plugin/includes/WPCLI/StatusCommand.php',
            'src/plugin/includes/WPCLI/WafCommand.php',
            'src/plugin/includes/WPCLI/ScanCommand.php',
            'src/plugin/includes/WPCLI/LogCommand.php',
            'src/plugin/includes/WPCLI/LockdownCommand.php',
            'src/plugin/includes/WPCLI/DatabaseCommand.php',
        ] as $file) {
            self::assertStringContainsString('AdminGate::requireManageOptions();', $this->source($file), $file);
        }
    }

    public function testWpCliCommandsDeclareSynopsis(): void
    {
        foreach ([
            'src/plugin/includes/WPCLI/StatusCommand.php',
            'src/plugin/includes/WPCLI/WafCommand.php',
            'src/plugin/includes/WPCLI/ScanCommand.php',
            'src/plugin/includes/WPCLI/LogCommand.php',
            'src/plugin/includes/WPCLI/LockdownCommand.php',
            'src/plugin/includes/WPCLI/DatabaseCommand.php',
        ] as $file) {
            self::assertStringContainsString('@synopsis', $this->source($file), $file);
        }
    }

    public function testPluginPackageIncludesSecurityPolicy(): void
    {
        self::assertFileExists(dirname(__DIR__, 2) . '/src/plugin/SECURITY.md');
        $policy = $this->source('src/plugin/SECURITY.md');

        self::assertStringContainsString('Reporting a vulnerability', $policy);
        self::assertStringContainsString('## Supported versions', $policy);
        self::assertStringContainsString('| SHIELD-X 1.0.x | Yes |', $policy);
        self::assertStringContainsString('## Response targets', $policy);
        self::assertStringContainsString('## Disclosure coordination', $policy);
        self::assertStringContainsString('## Safe harbor', $policy);
        self::assertStringContainsString('## Out of scope', $policy);
    }

    public function testDisableAdminTwoFactorHandlerHasLayeredAdminGates(): void
    {
        $source = $this->source('src/plugin/includes/Admin/AdminPage.php');
        $start = strpos($source, 'public function disableAdminTwoFactor(): void');
        $end = strpos($source, 'public function requestTwoFactorReset(): void', $start === false ? 0 : (int) $start);
        $handler = ($start !== false && $end !== false) ? substr($source, (int) $start, (int) $end - (int) $start) : '';

        self::assertStringContainsString("postedInt('shieldx_target_user_id'", $handler);
        self::assertStringContainsString("assertCanSave('shieldx_disable_admin_2fa_' . (string) \$targetUserId)", $handler);
        self::assertStringContainsString('targetUserCanManageOptions($targetUserId)', $handler);
        self::assertStringContainsString('currentUserCanEditTargetUser($targetUserId)', $handler);
        self::assertStringContainsString('isTwoFactorEnabled($targetUserId)', $handler);
        self::assertStringContainsString('disableForUser($targetUserId)', $handler);
    }

    public function testPluginReliesOnWordPressOrgTextdomainAutoload(): void
    {
        $plugin = $this->source('src/plugin/shield-x.php');
        $bootstrap = $this->source('src/plugin/includes/Core/Plugin.php');
        self::assertStringContainsString('Tested up to: 7.2', $this->source('src/plugin/readme.txt'));
        self::assertStringNotContainsString('Tested up to:', $plugin);
        self::assertStringContainsString('Text Domain: xerotact-shield-x-security', $plugin);
        self::assertStringContainsString('Domain Path: /languages', $plugin);
        self::assertStringContainsString('define(\'SHIELDX_TEXT_DOMAIN\', \'xerotact-shield-x-security\')', $plugin);
        self::assertStringNotContainsString("add_action('init', [\$this, 'loadTextdomain'], 0)", $bootstrap);
        self::assertStringNotContainsString('load_plugin_textdomain(', $bootstrap);
    }

    public function testShieldXUsesDedicatedManageCapability(): void
    {
        $plugin = $this->source('src/plugin/shield-x.php');
        $activator = $this->source('src/plugin/includes/Core/Activator.php');
        $uninstaller = $this->source('src/plugin/includes/Core/Uninstaller.php');
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');

        self::assertStringContainsString('define(\'SHIELDX_MANAGE_CAPABILITY\', \'manage_shieldx\')', $plugin);
        self::assertStringContainsString("'map_meta_cap'", $plugin);
        self::assertStringContainsString("return ['manage_options'];", $plugin);
        self::assertStringContainsString('grantAdministratorCapability', $activator);
        self::assertStringContainsString('add_cap((string) SHIELDX_MANAGE_CAPABILITY)', $activator);
        self::assertStringContainsString('removeAdministratorCapability', $uninstaller);
        self::assertStringContainsString('remove_cap((string) SHIELDX_MANAGE_CAPABILITY)', $uninstaller);
        self::assertStringContainsString('private static function manageCapability(): string', $admin);
        self::assertStringContainsString('currentUserCanManageShieldX', $admin);
        self::assertStringContainsString('$capability = self::manageCapability();', $admin);
    }

    public function testHardeningCliWritesRequireExplicitEnvironmentConfirmation(): void
    {
        $source = $this->source('src/plugin/includes/Security/Hardening.php');

        self::assertStringContainsString("getenv('SHIELDX_CLI_CONFIRM') === 'yes'", $source);
        self::assertStringContainsString('WP-CLI hardening file changes require SHIELDX_CLI_CONFIRM=yes', $source);
        self::assertStringContainsString('WP-CLI hardening file changes require an administrator context.', $source);
    }

    public function testLockdownCliWritesUseScopedConfirmation(): void
    {
        $guard = $this->source('src/plugin/includes/Security/Lockdown.php');
        $command = $this->source('src/plugin/includes/WPCLI/LockdownCommand.php');

        self::assertStringContainsString("getenv('SHIELDX_CLI_CONFIRM') === 'yes'", $guard);
        self::assertStringContainsString('WP-CLI lockdown changes require an administrator context.', $guard);
        self::assertStringContainsString('withCliWriteAuthorization', $command);
        self::assertStringContainsString("putenv('SHIELDX_CLI_CONFIRM=yes')", $command);
        self::assertStringContainsString('finally', $command);
        self::assertStringContainsString("putenv('SHIELDX_CLI_CONFIRM')", $command);
        self::assertStringContainsString('reapplyLockdownForAuthorizedRequest', $command);
    }

    public function testLockdownPolicyPreviewAndAggressiveCliKeepPersistenceIntentional(): void
    {
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');
        $handler = $this->methodBody($admin, 'saveLockdownSettings');
        $preview = strpos($handler, "if (\$action === 'preview')");
        $save = strpos($handler, '$this->plugin->saveLockdownPolicy($policy);');

        self::assertNotFalse($preview);
        self::assertNotFalse($save);
        self::assertGreaterThan($preview, $save);
        self::assertStringContainsString('$this->storeLockdownPreviewPolicy($policy);', $handler);
        self::assertStringContainsString("if (\$action === 'save') {", $handler);
        self::assertStringContainsString("\$this->plugin->applyLockdown(\$policy, \$this->postFlag('lockdown_confirm'), true", $handler);

        $command = $this->source('src/plugin/includes/WPCLI/LockdownCommand.php');
        self::assertStringContainsString('$status = $this->plugin->lockdownStatus();', $command);
        self::assertStringContainsString('array_replace($savedPolicy, [', $command);

        $plugin = $this->source('src/plugin/includes/Core/Plugin.php');
        $apply = $this->methodBody($plugin, 'applyLockdown');
        $revert = $this->methodBody($plugin, 'revertLockdown');
        $forceRevert = $this->methodBody($plugin, 'forceRevertLockdownWithoutManifest');
        self::assertStringNotContainsString('createRuntimeRestorePoint(', $apply);
        self::assertStringContainsString('$setupBudgetBytes, $runtimeScoped', $apply);
        $scopedApply = $this->methodBody($this->source('src/plugin/includes/Security/Lockdown.php'), 'applyWithAuthorization');
        self::assertLessThan(strpos($scopedApply, '$this->persistManifest($manifest)'), strpos($scopedApply, 'LockdownActivationBackup::prepare('));
        self::assertStringContainsString('LockdownChangeBackup::apply(', $revert);
        self::assertStringNotContainsString('createRuntimeRestorePoint(', $revert);
        self::assertStringContainsString('withLockdownRestorePointWarning($result, $this->automaticRestorePointDisabledWarning())', $revert);
        $scoped = $this->methodBody($this->source('src/plugin/includes/Maintenance/LockdownChangeBackup.php'), 'apply');
        self::assertLessThan(strpos($scoped, '->changeScopedLockdownState('), strpos($scoped, 'ScopedChangeBackup::prepareSingleHostFile('));
        self::assertStringContainsString('LockdownChangeBackup::apply(', $this->methodBody($plugin, 'reapplyLockdown'));
        self::assertStringContainsString("'restore_point_warning'", $plugin);
        self::assertStringNotContainsString('createRuntimeRestorePoint(', $forceRevert);
        self::assertStringContainsString('Emergency Lockdown force revert runs without an automatic restore point.', $forceRevert);
        self::assertStringContainsString("if (\$action === 'force_revert')", $handler);
        self::assertStringContainsString('lockdown_force_revert_confirm', $admin);
        self::assertStringContainsString('forceRevertAvailable', $admin);

        $setup = $this->source('src/plugin/includes/Core/SetupModeManager.php');
        self::assertStringNotContainsString('LockdownSettings::fromWordPress()->savePolicy($policy);', $this->methodBody($setup, 'applyLockdownPolicy'));
    }

    public function testRateLimiterDoesNotWriteFileStateWhenItsExclusiveLockFails(): void
    {
        $source = $this->source('src/plugin/includes/Security/RateLimiter.php');
        $method = $this->methodBody($source, 'withStateFile');
        $failureGuard = strpos($method, 'if (!$locked)');
        $fallback = strpos($method, 'return $this->withFallbackState(', $failureGuard === false ? 0 : $failureGuard);
        $truncate = strpos($method, 'ftruncate($handle, 0);');

        self::assertNotFalse($failureGuard);
        self::assertNotFalse($fallback);
        self::assertNotFalse($truncate);
        self::assertLessThan($truncate, $fallback);
    }

    public function testSettingsPortabilityIsClearlySiteBound(): void
    {
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');
        $readme = $this->source('src/plugin/readme.txt');
        $portability = $this->source('src/plugin/includes/Core/SettingsPortability.php');

        self::assertStringContainsString('X-ShieldX-Notice: site-bound-export', $admin);
        self::assertStringContainsString('Site-bound export', $admin);
        self::assertStringContainsString('not portable to another WordPress install', $admin);
        self::assertStringContainsString('Can I move SHIELD-X settings to another site?', $readme);
        self::assertStringContainsString('can only be restored on the same WordPress site', $readme);
        self::assertStringContainsString("'hmac-sha256-site-v2'", $portability);
        self::assertStringContainsString('get_current_blog_id', $portability);
    }

    public function testCustomAdvisoryFeedDnsResolutionIsCachedBriefly(): void
    {
        $source = $this->source('src/plugin/includes/Scanner/VulnerabilityScanner.php');

        self::assertStringContainsString('private const FEED_DNS_CACHE_SECONDS = 60;', $source);
        self::assertStringContainsString('publicFeedHostAddresses($host)', $source);
        self::assertStringContainsString('get_transient($cacheKey)', $source);
        self::assertStringContainsString('set_transient($cacheKey, [\'addresses\' => $addresses], self::FEED_DNS_CACHE_SECONDS)', $source);
    }

    public function testReputationFeedUrlsAreHttpsOnly(): void
    {
        $settings = $this->source('src/plugin/includes/Security/WafSettings.php');
        $feed = $this->source('src/plugin/includes/Security/ReputationFeed.php');
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');
        $privacy = $this->source('src/plugin/includes/Core/Plugin.php');

        self::assertStringContainsString('return ReputationFeed::sanitizeUrl($url);', $settings);
        self::assertStringContainsString("\$scheme !== 'https'", $feed);
        self::assertStringContainsString('resolvePublicFeedIp($url)', $feed);
        self::assertStringContainsString('CURLOPT_RESOLVE', $feed);
        self::assertStringContainsString("'reject_unsafe_urls' => true", $feed);
        self::assertStringContainsString('Public HTTPS JSON only.', $admin);
        self::assertStringContainsString('public HTTPS URL', $privacy);
    }

    public function testReputationFeedRefreshIsScheduledAndStrictlyParsed(): void
    {
        $feed = $this->source('src/plugin/includes/Security/ReputationFeed.php');
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');
        $plugin = $this->source('src/plugin/includes/Core/Plugin.php');
        $deactivator = $this->source('src/plugin/includes/Core/Deactivator.php');
        $uninstaller = $this->source('src/plugin/includes/Core/Uninstaller.php');

        self::assertStringContainsString("public const HOOK = 'shieldx_reputation_feed_refresh';", $feed);
        self::assertStringContainsString('wp_schedule_single_event', $feed);
        self::assertStringContainsString('public static function runScheduled(): void', $feed);
        self::assertStringContainsString("\$next['reputation_last_status'] = 'completed';", $feed);
        self::assertStringContainsString('strlen($body) > self::MAX_RESPONSE_BYTES', $feed);
        self::assertStringContainsString('schemaError($decoded)', $feed);
        self::assertStringContainsString("add_action(ReputationFeed::HOOK, [ReputationFeed::class, 'runScheduled'])", $plugin);
        self::assertStringContainsString('ReputationFeed::scheduleRefresh()', $admin);
        self::assertStringNotContainsString('ReputationFeed::refresh($reputationFeedUrl)', $admin);
        self::assertStringContainsString('ReputationFeed::clearScheduled();', $deactivator);
        self::assertStringContainsString('ReputationFeed::clearScheduled();', $uninstaller);
    }

    public function testWafSettingsSavePreservesRuntimeStateAndRejectsAmbiguousHitActions(): void
    {
        $admin = $this->source('src/plugin/includes/Admin/AdminPage.php');

        self::assertStringContainsString("'reputation_last_attempt' => \$reputationFeedUrl !== '' ? (int) (\$current['reputation_last_attempt'] ?? 0) : 0", $admin);
        self::assertStringContainsString("'reputation_last_status' => \$reputationFeedUrl !== '' ? (string) (\$current['reputation_last_status'] ?? '') : ''", $admin);
        self::assertStringContainsString("if (!in_array(\$hitAction, ['allow', 'block'], true))", $admin);
        self::assertStringContainsString('removeCurrentWafClientIpMatchesFromList($ipBlocklist, $currentClient)', $admin);
        self::assertStringContainsString("\$current['country_blocklist'] = [];", $admin);
        self::assertStringContainsString("\$current['hostname_blocklist'] = [];", $admin);
    }

    public function testUserProfilerCookieAndGoogleOauthSecretStorageAreHardened(): void
    {
        $profiler = $this->source('src/plugin/includes/Security/UserProfiler.php');
        $google = $this->source('src/plugin/includes/Maintenance/GoogleDriveSettings.php');

        self::assertStringContainsString("'samesite' => 'Lax'", $profiler);
        self::assertStringContainsString("'oauth_client_secret' => self::protectSecret(\$clientSecret)", $google);
        self::assertStringContainsString("'oauth_client_secret' => self::isProtectedSecret(\$oauthClientSecret) ? \$oauthClientSecret : self::protectSecret(\$oauthClientSecret)", $google);
        self::assertStringContainsString('CryptoBox::protect($secret, self::encryptionKey())', $google);
        self::assertStringContainsString("wp_salt('auth') . '|shieldx-google-drive-encryption'", $google);
    }

    public function testProgressiveDatabaseBackupDoesNotPrettyPrintFinalPayload(): void
    {
        $source = $this->source('src/plugin/includes/Maintenance/DatabaseBackupManager.php');

        self::assertStringContainsString('private function completeProgressiveBackup(array $job): array', $source);
        self::assertStringContainsString('wp_json_encode($payload, JSON_UNESCAPED_SLASHES)', $source);
        self::assertStringNotContainsString('wp_json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)', $source);
    }

    public function testClientIpCacheKeyIgnoresUnsupportedClientIpHeader(): void
    {
        $source = $this->source('src/plugin/includes/Security/MinimalWaf.php');
        $methodStart = strpos($source, 'public static function clientIpFromServer');
        $methodEnd = strpos($source, 'public static function browserFromUserAgent');
        $method = $methodStart !== false && $methodEnd !== false
            ? substr($source, $methodStart, $methodEnd - $methodStart)
            : '';

        self::assertStringNotContainsString('HTTP_X_CLIENT_IP', $method);
    }

    public function testOnlyStaticAssetInspectionBypassRunsBeforeRequestHydration(): void
    {
        $source = $this->source('src/plugin/includes/Core/Plugin.php');
        $methodStart = strpos($source, 'public function inspectRequest(): void');
        $methodEnd = strpos($source, 'private function isTrustedAdminRequest', $methodStart === false ? 0 : (int) $methodStart);
        $method = ($methodStart !== false && $methodEnd !== false) ? substr($source, (int) $methodStart, (int) $methodEnd - (int) $methodStart) : '';

        $earlyBypass = strpos($method, "self::isEarlyStaticAssetBypassUri(\$this->serverText('REQUEST_URI'))");
        $cronBypass = strpos($method, "function_exists('wp_doing_cron') && wp_doing_cron()");
        $requestHydration = strpos($method, 'MinimalWaf::requestFromGlobals');

        self::assertIsInt($earlyBypass);
        self::assertFalse($cronBypass);
        self::assertIsInt($requestHydration);
        self::assertLessThan($requestHydration, $earlyBypass);
        self::assertStringContainsString('private static function isEarlyStaticAssetBypassUri(string $uri): bool', $source);
        self::assertStringNotContainsString("self::isWordPressUpdateRequest(\$basename, \$uri)", $source);
    }

    public function testOptionalRequestServicesAreNotConstructedOnTheDefaultPath(): void
    {
        $source = $this->source('src/plugin/includes/Core/Plugin.php');
        $methodStart = strpos($source, 'public function inspectRequest(): void');
        $methodEnd = strpos($source, 'private function isTrustedAdminRequest', $methodStart === false ? 0 : (int) $methodStart);
        $method = ($methodStart !== false && $methodEnd !== false) ? substr($source, (int) $methodStart, (int) $methodEnd - (int) $methodStart) : '';

        self::assertStringContainsString('self::hasHumanChallengeSubmission() && $this->humanChallenge()->maybeHandleChallengeSubmission($request)', $method);
        self::assertStringContainsString('if (UserProfiler::enabled()) {', $method);
        self::assertStringContainsString('$this->userProfiler()->recordRequest($request);', $method);
        self::assertStringContainsString('private static function hasHumanChallengeSubmission(): bool', $source);
    }

    public function testBase64ExpansionSkipsImpossibleShortSurfaces(): void
    {
        $source = $this->source('src/plugin/includes/Security/MinimalWaf.php');
        $methodStart = strpos($source, 'private static function appendBase64Expansions');
        $methodEnd = strpos($source, 'private static function isMostlyText', $methodStart === false ? 0 : (int) $methodStart);
        $method = ($methodStart !== false && $methodEnd !== false) ? substr($source, (int) $methodStart, (int) $methodEnd - (int) $methodStart) : '';

        self::assertStringContainsString('if (strlen($content) < 16) {', $method);
        self::assertStringContainsString("/(?:^|[^A-Za-z0-9+\\/_-])([A-Za-z0-9+\\/_-]{16,512}={0,2})(?=\$|[^A-Za-z0-9+\\/_-])/", $method);
    }

    public function testDatabaseRestoreCommandsHaveExtraDestructiveAdminGate(): void
    {
        $gate = $this->source('src/plugin/includes/WPCLI/AdminGate.php');
        $command = $this->source('src/plugin/includes/WPCLI/DatabaseCommand.php');

        self::assertStringContainsString('public static function requireDestructiveDatabaseRestore(): void', $gate);
        self::assertMatchesRegularExpression('/(?:method_exists|is_callable)\s*\(/', $gate);
        self::assertStringContainsString('check_admin', $gate);
        self::assertStringContainsString('AdminGate::requireDestructiveDatabaseRestore();', $command);
    }

    public function testManualRestoreCliKeepsItsTypedConfirmationAndCoreOnlyContract(): void
    {
        $command = $this->source('src/plugin/includes/WPCLI/DatabaseCommand.php');

        self::assertStringContainsString("case 'restore-point-manual':", $command);
        self::assertStringContainsString('AdminGate::requireDestructiveDatabaseRestore();', $command);
        self::assertStringContainsString('ManualRestoreConfirmation::error($assocArgs, ManualRestoreConfirmation::DANGER_PHRASE)', $command);
        self::assertStringContainsString('fgets(STDIN, 256)', $command);
        self::assertStringContainsString('in_array($restoreSource, [\'auto\', \'local\', \'google\'], true)', $command);
        self::assertStringContainsString('$restorePoints->manualRestoreSummary($restoreId, $restoreSource)', $command);
        self::assertStringContainsString('$restorePoints->restoreManualFullSite(', $command);
        self::assertStringContainsString('This core-only restore has no resume or rollback.', $command);
    }

    public function testAdminGateCookieTtlIsFilterable(): void
    {
        $source = $this->source('src/plugin/includes/Security/Hardening.php');

        self::assertStringContainsString("apply_filters('shieldx_admin_gate_cookie_ttl'", $source);
        self::assertStringContainsString('$ttl = max(300, $ttl);', $source);
    }

    public function testSecurityHeadersUseSingleLastWordHook(): void
    {
        $source = $this->source('src/plugin/includes/Security/Hardening.php');

        self::assertSame(1, substr_count($source, "add_action('send_headers', [\$this, 'sendSecurityHeaders']"));
        self::assertStringContainsString("add_action('send_headers', [\$this, 'sendSecurityHeaders'], PHP_INT_MAX);", $source);
    }

    public function testAuditLoggerRotatesOversizedLogsInsteadOfBlanking(): void
    {
        $source = $this->source('src/plugin/includes/Security/AuditLogger.php');

        self::assertStringContainsString('$rotated = $this->generationPath($file, 1, true);', $source);
        self::assertStringContainsString('$this->moveFile($file, $rotated)', $source);
        self::assertStringContainsString('WP_Filesystem', $source);
        self::assertStringContainsString('if (@rename($source, $destination))', $source);
        self::assertStringContainsString('return @unlink($source);', $source);
        self::assertStringContainsString('@file_put_contents($rotated, $contents, LOCK_EX);', $source);
        self::assertStringContainsString('if (is_int($written) && $written === strlen($contents))', $source);
        self::assertStringContainsString("@file_put_contents(\$file, '', LOCK_EX);", $source);
    }

    public function testCapVendorVerificationScriptExists(): void
    {
        $source = $this->source('scripts/verify-cap-vendor.ps1');
        $distignore = $this->source('.distignore');

        self::assertStringContainsString('cap-widget', $source);
        self::assertStringContainsString('CAP_MIN_PATCHED_SHA256', $source);
        self::assertStringNotContainsString('@cap.js/wasm', $source);
        self::assertStringNotContainsString('CAP_WASM_SHA256', $source);
        self::assertFileDoesNotExist(dirname(__DIR__, 2) . '/src/plugin/assets/vendor/cap/cap_wasm_bg.wasm');
        self::assertSame([], $this->findFilesNamed('cap_wasm_bg.wasm'));
        self::assertStringNotContainsString('src/plugin/assets/vendor/cap/cap-widget-src/', $distignore);
        self::assertStringContainsString('src/plugin/assets/vendor/cap/**/cap_wasm_bg.wasm', $distignore);
    }

    public function testJsonDecodeRunsThroughSupportHelper(): void
    {
        $files = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator(dirname(__DIR__, 2) . '/src/plugin/includes', \FilesystemIterator::SKIP_DOTS)
        );
        $direct = [];
        foreach ($files as $file) {
            if (!$file instanceof \SplFileInfo || !$file->isFile() || $file->getExtension() !== 'php') {
                continue;
            }

            $relative = str_replace('\\', '/', substr($file->getPathname(), strlen(dirname(__DIR__, 2)) + 1));
            $source = (string) file_get_contents($file->getPathname());
            if ($relative !== 'src/plugin/includes/Support/Json.php' && strpos($source, 'json_decode(') !== false) {
                $direct[] = $relative;
            }
        }

        self::assertSame([], $direct);
        self::assertStringContainsString('json_decode($json, true)', $this->source('src/plugin/includes/Support/Json.php'));
    }

    public function testProductionDiagnosticsUseCentralErrorLogWrapper(): void
    {
        $root = dirname(__DIR__, 2);
        $scanRoots = [
            $root . '/src/plugin/includes',
            $root . '/src/plugin/addons',
        ];
        $direct = [];
        foreach ($scanRoots as $scanRoot) {
            $files = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($scanRoot, \FilesystemIterator::SKIP_DOTS)
            );
            foreach ($files as $file) {
                if (!$file instanceof \SplFileInfo || !$file->isFile() || $file->getExtension() !== 'php') {
                    continue;
                }

                $relative = str_replace('\\', '/', substr($file->getPathname(), strlen($root) + 1));
                if ($relative === 'src/plugin/includes/Support/ErrorLog.php') {
                    continue;
                }

                $source = (string) file_get_contents($file->getPathname());
                if (preg_match('/\berror_log\s*\(/', $source) === 1) {
                    $direct[] = $relative;
                }
            }
        }

        sort($direct);
        self::assertSame([], $direct);
        self::assertStringContainsString('final class ErrorLog', $this->source('src/plugin/includes/Support/ErrorLog.php'));
        self::assertStringContainsString('WordPress.PHP.DevelopmentFunctions.error_log_error_log', $this->source('src/plugin/includes/Support/ErrorLog.php'));
    }

    public function testAdminChangeShadowScannerDoesNotHookFileEditorPosts(): void
    {
        $source = $this->source('src/plugin/includes/Maintenance/AdminChangeShadowScanner.php');
        $plugin = $this->source('src/plugin/includes/Core/Plugin.php');

        self::assertStringNotContainsString('wp_ajax_edit-theme-plugin-file', $source);
        self::assertStringNotContainsString('watchClassicFileEditorPost', $source);
        self::assertStringNotContainsString('beforeAjaxFileEdit', $source);
        self::assertStringNotContainsString('edit-theme-plugin-file', $source);
        self::assertStringNotContainsString('watchClassicFileEditorPost', $plugin);
    }

    public function testBundledCapWidgetKeepsVisibleUpstreamCredit(): void
    {
        $source = $this->source('src/plugin/assets/vendor/cap/cap.min.js');
        $challenge = $this->source('src/plugin/includes/Security/HumanChallenge.php');

        self::assertStringContainsString('document.createElement("a"),this.#n.className="credits"', $source);
        self::assertStringContainsString('setAttribute("href","https://trycap.dev")', $source);
        self::assertStringContainsString('this.#s.appendChild(this.#n)', $source);
        self::assertStringNotContainsString('document.createElement("span"),this.#n.className="credits",this.#n.hidden=!0', $source);
        self::assertStringNotContainsString('CAP_DISABLE_WIDGET_REF', $challenge);
    }

    public function testRecoveryExtensionIsPackagedOnlyInPrivateCompanionPlugin(): void
    {
        $package = $this->source('scripts/package-plugin.ps1');
        $submissionCheck = $this->source('scripts/submission-check.ps1');

        self::assertStringContainsString('$addonSourceRoot = Join-Path $pluginSource \'addons\'', $package);
        self::assertStringContainsString('$extensionsSlug = \'xerotact-shield-x-extensions\'', $package);
        self::assertStringContainsString('Copy-Item -LiteralPath $addonSourceRoot -Destination (Join-Path $extensionsTarget \'addons\') -Recurse -Force', $package);
        self::assertStringNotContainsString('src\\private-plugins', $package);
        self::assertStringNotContainsString('Get-PrivatePluginZipPath', $package);
        self::assertStringNotContainsString('Get-AddonZipPath', $package);
        self::assertFileExists(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/addon.php');
        self::assertStringContainsString('$requiredExtensionIds = @(', $submissionCheck);
        self::assertStringContainsString('shieldx-recovery', $submissionCheck);
        self::assertStringContainsString('WordPress.org package must not bundle private extension/add-on package artifacts.', $submissionCheck);
    }

    public function testPrivateUpdatesModuleAndFeedAreExcludedFromWordPressOrgPackage(): void
    {
        $package = $this->source('scripts/package-plugin.ps1');
        $submissionCheck = $this->source('scripts/submission-check.ps1');
        $feed = $this->source('scripts/update-server/version.php');
        $packageUpdateServer = $this->source('scripts/package-update-server.ps1');
        $artifactVerifier = $this->source('scripts/verify-update-server-artifact.php');
        $liveVerifier = $this->source('scripts/verify-update-server-live.ps1');

        self::assertFileExists(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-updates/addon.php');
        self::assertFileExists(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-threat-intelligence/addon.php');
        self::assertStringNotContainsString('$updateServerSource = Join-Path $root \'scripts\update-server\'', $package);
        self::assertStringNotContainsString('$updateServerTarget = Join-Path $dist \'update-server\shield-x\'', $package);
        self::assertStringNotContainsString('shieldx-update-secret.php', $package);
        self::assertStringNotContainsString('shield-x_$mainPackageVersion.zip', $package);
        self::assertStringContainsString('$extensionsZipName = "$extensionsSlug.zip"', $submissionCheck);
        self::assertStringContainsString('shieldx-updates', $submissionCheck);
        self::assertStringContainsString('shieldx-threat-intelligence', $submissionCheck);
        self::assertStringContainsString('dist\update-server\shield-x', $submissionCheck);
        self::assertStringNotContainsString('shield-x_$packageVersion.zip.signature.json', $submissionCheck);
        self::assertStringContainsString('Update-server package is missing the signed WordPress.org core ZIP.', $submissionCheck);
        self::assertStringContainsString('Update-server package contains an unsupported artifact', $submissionCheck);
        self::assertStringNotContainsString('$addonVersionedPackages', $submissionCheck);
        self::assertStringNotContainsString('"$($_.Name)_$($addonVersionMatch.Groups[1].Value).zip"', $submissionCheck);
        self::assertStringContainsString('SHIELDX_UPDATE_LICENSE_API', $feed);
        self::assertStringContainsString('SHIELDX_UPDATE_LICENSE_ACTIVATION_API', $feed);
        self::assertStringContainsString('shieldx_update_main_package_signature', $feed);
        self::assertStringContainsString('package_signature', $feed);
        self::assertStringNotContainsString('package_signatures', $feed);
        self::assertStringContainsString('wckm-api=activate_key', $feed);
        self::assertStringContainsString('shieldx_update_signed_url', $feed);
        self::assertStringNotContainsString('shieldx_update_product_icons', $feed);
        self::assertStringContainsString('shieldx_update_folder_protected', $feed);
        self::assertStringContainsString('$PackageSigningPrivateKey', $packageUpdateServer);
        self::assertStringContainsString('sign-main-package.php', $packageUpdateServer);
        self::assertStringContainsString('shield-x-app-icon-128.png', $packageUpdateServer);
        self::assertStringContainsString('shield-x-app-icon-256.png', $packageUpdateServer);
        self::assertStringNotContainsString('NextSigningPrivateKey', $packageUpdateServer);
        self::assertStringNotContainsString('.signatures.json', $packageUpdateServer);
        self::assertStringContainsString('verify-update-server-artifact.php', $packageUpdateServer);
        self::assertStringContainsString('shieldx_verify_update_server_artifact', $artifactVerifier);
        self::assertStringContainsString('Update-server main package signature is missing or invalid.', $artifactVerifier);
        self::assertStringContainsString('shieldx_verify_update_icon', $artifactVerifier);
        self::assertStringNotContainsString('signature_algorithm', $artifactVerifier);
        self::assertStringNotContainsString("'addon_versions'", $liveVerifier);
        self::assertStringContainsString("'server_build'", $liveVerifier);
        self::assertStringContainsString('$expectedCoreVersion', $liveVerifier);
        self::assertStringContainsString('$requiredIconFiles', $liveVerifier);
        self::assertStringNotContainsString("'main_package_withheld'", $liveVerifier);
        self::assertStringContainsString('C:\\WordPress', $this->source('scripts/update-server/README.md'));
    }

    public function testSchedulerExtensionIsPackagedOnlyInPrivateCompanionPlugin(): void
    {
        $submissionCheck = $this->source('scripts/submission-check.ps1');

        self::assertFileExists(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-scheduler/addon.php');
        self::assertFileExists(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-scheduler/includes/SchedulerPlugin.php');
        self::assertFileExists(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-scheduler/assets/scheduler-admin.js');
        self::assertStringContainsString('shieldx-scheduler', $submissionCheck);
        self::assertStringContainsString('Private Extensions package missing required extension', $submissionCheck);
        self::assertStringContainsString('WordPress.org package must not bundle private extension/add-on package artifacts.', $submissionCheck);
        self::assertStringNotContainsString('$addonVersionedPackages', $submissionCheck);
        self::assertStringNotContainsString('"$($_.Name)_$($addonVersionMatch.Groups[1].Value).zip"', $submissionCheck);
    }

    public function testCoreFallbackSchedulesMaintenanceWhileAddonTasksUseSchedulerBridge(): void
    {
        $plugin = $this->source('src/plugin/includes/Core/Plugin.php');
        $activator = $this->source('src/plugin/includes/Core/Activator.php');
        $deactivator = $this->source('src/plugin/includes/Core/Deactivator.php');
        $uninstaller = $this->source('src/plugin/includes/Core/Uninstaller.php');
        $portability = $this->source('src/plugin/includes/Core/SettingsPortability.php');
        $setup = $this->source('src/plugin/includes/Core/SetupModeManager.php');
        $scanRunner = $this->source('src/plugin/includes/Scanner/ScheduledScanRunner.php');
        $backupRunner = $this->source('src/plugin/includes/Maintenance/ScheduledBackupRunner.php');
        $restoreRunner = $this->source('src/plugin/includes/Maintenance/ScheduledRestorePointRunner.php');
        $reputationFeed = $this->source('src/plugin/includes/Security/ReputationFeed.php');

        self::assertStringContainsString('add_filter(SchedulerBridge::TASKS_FILTER', $plugin);
        self::assertStringContainsString("add_action('init', [Activator::class, 'runDeferredActivationTasks'], 20)", $plugin);
        self::assertStringContainsString('SchedulerBridge::refresh();', $activator);
        self::assertStringContainsString('scheduleCoreFallbacks', $activator);
        self::assertStringContainsString("wp_schedule_event(time() + 300, 'hourly', 'shieldx_hourly_maintenance')", $activator);
        self::assertStringContainsString("wp_schedule_event(time() + 900, 'daily', 'shieldx_temp_cleanup')", $activator);
        self::assertStringContainsString("wp_clear_scheduled_hook('shieldx_temp_cleanup')", $deactivator);
        self::assertStringContainsString("Lockdown::fromWordPress()->revert(true, 'deactivated')", $deactivator);
        self::assertStringContainsString("wp_clear_scheduled_hook('shieldx_temp_cleanup')", $uninstaller);
        self::assertStringContainsString('SchedulerBridge::refresh();', $portability);
        self::assertStringContainsString('SchedulerBridge::refresh();', $setup);
        self::assertStringContainsString('!SchedulerBridge::active() && !get_option(\ShieldX\Core\Activator::CORE_SCAN_SCHEDULES)', $scanRunner);
        self::assertStringContainsString('if (!SchedulerBridge::active())', $backupRunner);
        self::assertStringContainsString('if (!SchedulerBridge::active())', $restoreRunner);
        self::assertStringContainsString('if (!SchedulerBridge::active())', $reputationFeed);
        self::assertStringContainsString('ScheduledScanRunner::ensureScheduled($this->scanSettings', $this->methodBody($plugin, 'clearCoreSchedulesWhenSchedulerInactive'));
        self::assertStringNotContainsString('ScheduledBackupRunner::ensureScheduled($this->backupSettings', $plugin);
        self::assertStringNotContainsString('ScheduledRestorePointRunner::ensureScheduled($this->restorePointScheduleSettings', $plugin);
        self::assertStringNotContainsString("wp_clear_scheduled_hook('shieldx_hourly_maintenance');\n            wp_clear_scheduled_hook('shieldx_temp_cleanup');", $plugin);
    }

    public function testBundledModuleSchedulesExposeSchedulerTasksAndKeepFallback(): void
    {
        $pulse = $this->source('src/plugin/addons/shieldx-pulse/includes/PulsePlugin.php');

        self::assertStringContainsString('registerSchedulerTasks', $pulse);
        self::assertStringContainsString('addon.pulse.run', $pulse);
        self::assertStringContainsString('schedulerControlsTask', $pulse);
    }

    public function testAdminBootstrapDefersRemoteValidationAndSchedulerReconciliation(): void
    {
        $plugin = $this->source('src/plugin/includes/Core/Plugin.php');
        $scheduler = $this->source('src/plugin/addons/shieldx-scheduler/includes/SchedulerPlugin.php');
        $pulse = $this->source('src/plugin/addons/shieldx-pulse/includes/PulsePlugin.php');
        $license = $this->source('src/plugin/includes/Licensing/LicenseManager.php');
        $coordinator = $this->source('src/plugin/includes/Core/UpdateCoordinator.php');

        $boot = $this->methodBody($plugin, 'boot');
        $maintenance = $this->methodBody($plugin, 'maintenance');
        $coreTasks = $this->methodBody($plugin, 'registerSchedulerTasks');
        $sessionValidation = $this->methodBody($plugin, 'validateCurrentAdminSession');
        $pulseTasks = $this->methodBody($pulse, 'registerSchedulerTasks');
        $constructor = $this->methodBody($coordinator, '__construct');

        self::assertStringNotContainsString('validateForCurrentLoad()', $boot);
        self::assertStringNotContainsString('function validateForCurrentLoad', $license);
        self::assertStringContainsString("add_action('admin_init', [\$this, 'validateCurrentAdminSession'], 5)", $boot);
        self::assertStringContainsString('currentShieldXAdminPage()', $sessionValidation);
        self::assertStringContainsString('validateForCurrentSession()', $sessionValidation);
        self::assertStringContainsString("do_action('shieldx_admin_session_check'", $sessionValidation);
        self::assertStringContainsString('function validateForCurrentSession', $license);
        self::assertStringContainsString('SESSION_CACHE_PREFIX', $license);
        self::assertStringContainsString('validateIfDue()', $maintenance);
        self::assertStringContainsString("add_action('init', [\$this, 'maybeReconcileCoreSchedules']", $boot);
        self::assertStringNotContainsString("add_action('init', [\$this, 'clearCoreSchedulesWhenSchedulerInactive']", $boot);
        self::assertStringContainsString("[SchedulerBridge::class, 'selfHeal']", $boot);
        self::assertStringNotContainsString('LogRotator::fromWordPress()->status()', $coreTasks);
        self::assertStringNotContainsString('ScheduledScanRunner::scheduleState()', $coreTasks);
        self::assertStringNotContainsString('ScheduledBackupRunner::scheduleState()', $coreTasks);
        self::assertStringNotContainsString('ScheduledRestorePointRunner::scheduleState()', $coreTasks);
        self::assertStringNotContainsString('statusSummary()', $pulseTasks);
        self::assertStringNotContainsString("addAction('init', [\$this, 'ensureScheduled']", $scheduler);
        self::assertStringContainsString('SchedulerBridge::SELF_HEAL_ACTION', $scheduler);
        self::assertStringNotContainsString("addAction('init', [\$this, 'ensureScheduledOnLoad']", $pulse);
        self::assertStringNotContainsString('RestorePointManager::fromWordPress()', $constructor);
    }

    public function testRestorePointPreviewStreamsSnapshotOnce(): void
    {
        $source = $this->source('src/plugin/includes/Maintenance/RestorePointManager.php');
        $preview = $this->methodBody($source, 'previewFile');

        self::assertStringContainsString('readSnapshotPreview($backupPath)', $preview);
        self::assertStringContainsString('self::PREVIEW_MAX_BYTES', $source);
        self::assertStringNotContainsString('hash_update($context, $chunk)', $source);
        self::assertStringNotContainsString('file_get_contents($backupPath)', $preview);
        self::assertStringNotContainsString('hash_file(\'sha256\', $backupPath)', $preview);
    }

    public function testRecoveryStandaloneHelpersAreStoredAsNonExecutableTemplates(): void
    {
        $root = dirname(__DIR__, 2);
        $installer = $this->source('src/plugin/addons/shieldx-recovery/includes/RecoveryInstaller.php');
        $submissionCheck = $this->source('scripts/submission-check.ps1');

        self::assertFileDoesNotExist($root . '/src/plugin/addons/shieldx-recovery/templates/early-waf.php');
        self::assertFileDoesNotExist($root . '/src/plugin/addons/shieldx-recovery/templates/bin/recovery.php');
        self::assertFileExists($root . '/src/plugin/addons/shieldx-recovery/templates/early-waf.php.tpl');
        self::assertFileExists($root . '/src/plugin/addons/shieldx-recovery/templates/bin/recovery.php.tpl');
        self::assertStringContainsString('copyTemplate(\'early-waf.php.tpl\', $this->repository->vaultDir() . \'/early-waf.php\')', $installer);
        self::assertStringContainsString('copyTemplate(\'bin/recovery.php.tpl\', $this->repository->vaultDir() . \'/bin/recovery.php\')', $installer);
        self::assertStringContainsString('shieldx-recovery', $submissionCheck);
        self::assertStringNotContainsString('Main SHIELD-X package must not bundle Recovery add-on files or runner.', $submissionCheck);
    }

    public function testWordPressLoadedCodeUsesWpJsonEncode(): void
    {
        $root = dirname(__DIR__, 2) . '/src/plugin';
        $templateRoot = str_replace('\\', '/', $root . '/addons/shieldx-recovery/templates');
        $files = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS)
        );

        foreach ($files as $file) {
            if (!$file instanceof \SplFileInfo || !$file->isFile() || $file->getExtension() !== 'php') {
                continue;
            }

            $path = str_replace('\\', '/', $file->getPathname());
            if (strpos($path, $templateRoot . '/') === 0) {
                continue;
            }

            $source = (string) file_get_contents($file->getPathname());
            self::assertDoesNotMatchRegularExpression('/(?<!wp_)json_encode\s*\(/', $source, $path);
        }
    }

    public function testWordPressPathDiscoveryDoesNotGuessDirectoryDepths(): void
    {
        $root = dirname(__DIR__, 2) . '/src/plugin';
        $templateRoot = str_replace('\\', '/', $root . '/addons/shieldx-recovery/templates');
        $patterns = [
            '/dirname\s*\(\s*__DIR__\s*,\s*[34]\s*\)/',
            '/dirname\s*\(\s*SHIELDX_PLUGIN_DIR\s*,\s*2\s*\)/',
            '/dirname\s*\(\s*\(string\)\s*SHIELDX_PLUGIN_DIR\s*,\s*2\s*\)/',
            '/dirname\s*\(\s*rtrim\s*\(\s*\$pluginDir\b/',
            '/\$root\s*\.\s*[\'"]\/wp-content[\'"]/',
            '/\$this->rootPath\s*\(\s*\)\s*\.\s*[\'"]\/wp-content[\'"]/',
            '/rtrim\s*\(\s*\$root\s*,\s*[\'"]\/\\\\\\\\[\'"]\s*\)\s*\.\s*[\'"]\/wp-content[\'"]/',
        ];
        $files = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS)
        );

        foreach ($files as $file) {
            if (!$file instanceof \SplFileInfo || !$file->isFile() || $file->getExtension() !== 'php') {
                continue;
            }

            $path = str_replace('\\', '/', $file->getPathname());
            if (strpos($path, $templateRoot . '/') === 0) {
                continue;
            }

            $source = (string) file_get_contents($file->getPathname());
            foreach ($patterns as $pattern) {
                self::assertDoesNotMatchRegularExpression($pattern, $source, $path . ' matched ' . $pattern);
            }
        }
    }

    public function testOverviewReadinessCardUsesConcreteAttentionItems(): void
    {
        $source = $this->source('src/plugin/includes/Admin/AdminPage.php');

        self::assertStringContainsString('private function readinessReport(array $status, ?array $setup = null): array', $source);
        self::assertStringNotContainsString('private function readinessScore', $source);
        self::assertStringContainsString('SHIELD-X Readiness', $source);
        self::assertStringNotContainsString("esc_html__('Site Health'", $source);
        self::assertStringContainsString("_n('item needs review', 'items need review'", $source);
        self::assertStringContainsString("array_slice(array_map('strval', \$items), 0, 3)", $source);
    }

    public function testRetiredMuAndAutoPrependAreNotSetupItems(): void
    {
        $source = $this->source('src/plugin/includes/Admin/AdminPage.php');
        $stepsStart = strpos($source, '$steps = [');
        $advancedStart = strpos($source, '$advanced = [');
        $firstIncompleteStart = strpos($source, '$firstIncomplete', $advancedStart === false ? 0 : $advancedStart);

        self::assertIsInt($stepsStart);
        self::assertIsInt($advancedStart);
        self::assertIsInt($firstIncompleteStart);

        $stepsBlock = substr($source, (int) $stepsStart, (int) $advancedStart - (int) $stepsStart);
        $advancedBlock = substr($source, (int) $advancedStart, (int) $firstIncompleteStart - (int) $advancedStart);

        self::assertStringNotContainsString("'mu-helper'", $stepsBlock);
        self::assertStringNotContainsString("'mu-helper'", $advancedBlock);
        self::assertStringNotContainsString("'auto-prepend'", $stepsBlock);
        self::assertStringNotContainsString("'auto-prepend'", $advancedBlock);
        self::assertStringNotContainsString("'shield-x-system' => ['system', 'mu-helper', 'auto-prepend']", $source);
    }

    public function testWordPressOrgSubmissionReadmeDisclosuresStayCurrent(): void
    {
        $source = $this->source('src/plugin/readme.txt');
        $plugin = $this->source('src/plugin/shield-x.php');
        self::assertSame(1, preg_match('/^\s*\*\s*Version:\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$/m', $plugin, $match));
        $version = (string) $match[1];

        self::assertStringContainsString('Stable tag: ' . $version, $source);
        self::assertStringContainsString('= ' . $version . ' =', $source);
        self::assertStringContainsString('automatically re-checks its status at most once per day and once per admin session', $source);
        self::assertStringContainsString('registers with the WordPress personal-data export and erasure tools', $source);
        self::assertStringContainsString('Delete all SHIELD-X data when WordPress deletes the plugin', $source);
        self::assertStringNotContainsString('Notifications, Pulse, Recovery, Scheduler, and Updates', $source);
        self::assertStringContainsString('Upload the `xerotact-shield-x-security` directory', $source);
        self::assertStringNotContainsString('Upload the `shield-x` directory', $source);
    }

    public function testSecurityCenterHeaderShowsRuntimePluginVersion(): void
    {
        $source = $this->source('src/plugin/includes/Admin/AdminPage.php');

        self::assertStringContainsString("defined('SHIELDX_VERSION')", $source);
        self::assertStringContainsString('shieldx-kicker-version', $source);
        self::assertStringContainsString("esc_html('v' . (string) SHIELDX_VERSION)", $source);
    }

    public function testLicenseSupportModalExplainsFreeCoreAndPaidAddons(): void
    {
        $source = $this->source('src/plugin/includes/Admin/AdminPage.php');

        self::assertStringContainsString('there are never any limits on what you can do with the free version', $source);
        self::assertStringContainsString('By purchasing a license, you help fund SHIELD-X development. In return, you receive access to our add-ons and priority support.', $source);
        foreach ([
            'Notifications',
            'Pulse',
            'Recovery',
            'Scheduler',
            'Protected Updates',
            'AI Assistant (coming soon)',
            'Priority VIP Support',
            'Future Releases',
        ] as $upgradeBenefit) {
            self::assertStringContainsString($upgradeBenefit, $source);
        }
        self::assertStringContainsString('Receive protected add-on updates directly inside WordPress.', $source);
        self::assertStringNotContainsString('never any limits or limitations', $source);
        self::assertStringNotContainsString("esc_html__('Support SHIELD-X'", $source);
        self::assertStringContainsString('shieldx-license-support-card', $source);
        self::assertStringContainsString("esc_html__('Add-ons'", $source);
        self::assertStringContainsString("esc_html__('License benefits'", $source);
        self::assertStringContainsString('shieldx-license-support-groups', $source);
        self::assertStringContainsString('shieldx-license-support-group-heading', $source);
        self::assertStringContainsString("esc_html__('Optional capabilities'", $source);
        self::assertStringContainsString("esc_html__('Included with your license'", $source);
    }

    public function testWordPressOrgPackageScriptEnforcesSubmissionExclusions(): void
    {
        $source = $this->source('scripts/package-plugin.ps1');

        self::assertStringContainsString('function Assert-MainPackageExclusions', $source);
        self::assertStringContainsString('function Assert-MainZipExclusions', $source);
        foreach (['addons', 'security-review', '.tmp', 'screenshot', 'tests', 'scripts', '.git', '.github', '.claude'] as $forbiddenRoot) {
            self::assertStringContainsString("'$forbiddenRoot'", $source);
        }
        foreach (['docker-compose.yml', 'compose.yml', '.gitignore', '.gitattributes'] as $forbiddenFile) {
            self::assertStringContainsString("'$forbiddenFile'", $source);
        }
        self::assertStringContainsString("'*-fix-list.md'", $source);
    }

    public function testDockerToolingPreservesAssignedRuntimeIdentityAndWordPressRootDirectory(): void
    {
        $entrypoint = $this->source('docker/wordpress/php8.3-apache/docker-entrypoint.sh');
        $compose = $this->source('docker-compose.yml');

        self::assertStringNotContainsString('chown "$user:$group" .', $entrypoint);
        self::assertDoesNotMatchRegularExpression('/^\s*user:\s*["\']?(?:0|33|root|www-data)/mi', $compose);

        foreach ([
            'scripts/submission-check-wordpress-org.ps1',
            'scripts/verify-wordpress-org-package.ps1',
            'scripts/test-playwright-release.ps1',
            'scripts/sync-docker-extensions.ps1',
            'scripts/seed-ai-triage-fixtures.ps1',
            'tests/e2e/shieldx-db-backup-restore-smoke.spec.js',
            'tests/e2e/shieldx-admin.spec.js',
        ] as $path) {
            $source = $this->source($path);
            self::assertStringNotContainsString('--user 0', $source, $path);
            self::assertStringNotContainsString('--user 33', $source, $path);
            self::assertStringNotContainsString('-u www-data', $source, $path);
            self::assertStringNotContainsString('-u root', $source, $path);
        }
    }

    public function testUninstallerCoversSubmissionReviewCleanupResidue(): void
    {
        $source = $this->source('src/plugin/includes/Core/Uninstaller.php');
        $deactivator = $this->source('src/plugin/includes/Core/Deactivator.php');

        foreach ([
            'shieldx_scanner_ignored_path_hashes',
            'shieldx_audit_database_tables_cache_version',
            'shieldx_scheduled_scan_lease_',
            'shieldx_overview_disabled_cards',
            'shieldx_overview_disabled_cards_initialized',
            'shieldx_admin_review_flag',
        ] as $cleanupKey) {
            self::assertStringContainsString($cleanupKey, $source);
        }
        $purgeOptionsStart = strpos($source, 'private const PURGE_OPTION_NAMES = [');
        $purgeOptionsEnd = strpos($source, '];', (int) $purgeOptionsStart);
        $purgeOptions = substr($source, (int) $purgeOptionsStart, (int) $purgeOptionsEnd - (int) $purgeOptionsStart);
        self::assertGreaterThan(
            strpos($purgeOptions, 'AdminChangeShadowScanner::RECENT_OPTION'),
            strpos($purgeOptions, "'shieldx_audit_database_tables_cache_version'")
        );
        self::assertStringContainsString('isNetworkUninstall', $source);
        self::assertStringContainsString('switch_to_blog($siteId)', $source);
        self::assertStringContainsString('restore_current_blog()', $source);
        self::assertStringContainsString('wp_clear_scheduled_hook(NotificationManager::DIGEST_CRON_HOOK)', $deactivator);
        self::assertStringContainsString('wp_clear_scheduled_hook(UserProfiler::CLEANUP_CRON_HOOK)', $deactivator);
    }

    private function source(string $relativePath): string
    {
        $source = file_get_contents(dirname(__DIR__, 2) . '/' . $relativePath);

        return is_string($source) ? $source : '';
    }

    private function methodBody(string $source, string $method): string
    {
        $pattern = '/\\bfunction\\s+' . preg_quote($method, '/') . '\\s*\\([^)]*\\)(?:\\s*:\\s*[^\\{]+)?\\s*\\{/';
        self::assertSame(1, preg_match($pattern, $source, $match, PREG_OFFSET_CAPTURE), 'Unable to find method ' . $method);

        $start = (int) $match[0][1];
        $next = preg_match('/\\n\\s*(?:public|private|protected)\\s+function\\s+/m', $source, $nextMatch, PREG_OFFSET_CAPTURE, $start + 1)
            ? (int) $nextMatch[0][1]
            : strlen($source);

        return substr($source, $start, $next - $start);
    }

    /**
     * @return array<int,array{action:string,method:string,class_file:string}>
     */
    private function adminPostHandlers(): array
    {
        $sources = [
            [
                'registration_file' => 'src/plugin/includes/Core/Plugin.php',
                'class_file' => 'src/plugin/includes/Admin/AdminPage.php',
                'pattern' => '/add_action\\(\'admin_post_([^\']+)\', \\[\\$adminPage, \'([^\']+)\'\\]\\)/',
            ],
            [
                'registration_file' => 'src/plugin/addons/shieldx-pulse/includes/PulsePlugin.php',
                'class_file' => 'src/plugin/addons/shieldx-pulse/includes/PulsePlugin.php',
                'pattern' => '/\\$this->addAction\\(\'admin_post_([^\']+)\', \\[\\$this, \'([^\']+)\'\\]\\)/',
            ],
            [
                'registration_file' => 'src/plugin/addons/shieldx-recovery/includes/RecoveryPlugin.php',
                'class_file' => 'src/plugin/addons/shieldx-recovery/includes/RecoveryPlugin.php',
                'pattern' => '/\\$this->addAction\\(\'admin_post_([^\']+)\', \\[\\$this, \'([^\']+)\'\\]\\)/',
            ],
            [
                'registration_file' => 'src/plugin/addons/shieldx-notifications/includes/NotificationsPlugin.php',
                'class_file' => 'src/plugin/addons/shieldx-notifications/includes/NotificationsPlugin.php',
                'pattern' => '/\\$this->addAction\\(\'admin_post_([^\']+)\', \\[\\$this, \'([^\']+)\'\\]\\)/',
            ],
        ];

        $handlers = [];
        foreach ($sources as $sourceConfig) {
            $source = $this->source($sourceConfig['registration_file']);
            preg_match_all($sourceConfig['pattern'], $source, $matches, PREG_SET_ORDER);
            foreach ($matches as $match) {
                $handlers[] = [
                    'action' => 'admin_post_' . (string) $match[1],
                    'method' => (string) $match[2],
                    'class_file' => $sourceConfig['class_file'],
                ];
            }
        }

        return $handlers;
    }

    /**
     * @return array<int,string>
     */
    private function findFilesNamed(string $filename): array
    {
        $root = dirname(__DIR__, 2);
        $matches = [];
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::LEAVES_ONLY,
            \RecursiveIteratorIterator::CATCH_GET_CHILD
        );

        foreach ($iterator as $file) {
            if ($file instanceof \SplFileInfo && $file->isFile() && $file->getFilename() === $filename) {
                $matches[] = str_replace('\\', '/', substr($file->getPathname(), strlen($root) + 1));
            }
        }

        sort($matches);

        return $matches;
    }

    private function assertNoNamedArgumentsSyntax(string $source, string $relative): void
    {
        $tokens = token_get_all($source);
        $parenDepth = 0;
        $callDepths = [];
        $pendingCall = false;
        $count = count($tokens);

        for ($i = 0; $i < $count; $i++) {
            $token = $tokens[$i];
            $text = is_array($token) ? (string) $token[1] : (string) $token;
            $id = is_array($token) ? (int) $token[0] : null;

            if ($id !== null && in_array($id, [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }

            if ($id === T_STRING || $id === T_VARIABLE) {
                $next = $this->nextSignificantTokenText($tokens, $i + 1);
                if ($next === '(') {
                    $pendingCall = true;
                }

                $previous = $this->previousSignificantTokenText($tokens, $i - 1);
                if (!empty($callDepths) && $next === ':' && in_array($previous, ['(', ','], true)) {
                    self::fail(sprintf('%s contains PHP 8 named argument syntax near `%s:`.', $relative, $text));
                }
            }

            if ($text === '(') {
                $parenDepth++;
                if ($pendingCall) {
                    $callDepths[] = $parenDepth;
                }
                $pendingCall = false;
                continue;
            }

            if ($text === ')') {
                if (!empty($callDepths) && end($callDepths) === $parenDepth) {
                    array_pop($callDepths);
                }
                $parenDepth = max(0, $parenDepth - 1);
                $pendingCall = false;
                continue;
            }

            if (!in_array($text, ['\\', '->', '::'], true)) {
                $pendingCall = false;
            }
        }
    }

    /**
     * @param array<int,mixed> $tokens
     */
    private function nextSignificantTokenText(array $tokens, int $index): string
    {
        $count = count($tokens);
        for ($i = $index; $i < $count; $i++) {
            $token = $tokens[$i];
            $text = is_array($token) ? (string) $token[1] : (string) $token;
            $id = is_array($token) ? (int) $token[0] : null;
            if ($id !== null && in_array($id, [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }

            return $text;
        }

        return '';
    }

    /**
     * @param array<int,mixed> $tokens
     */
    private function previousSignificantTokenText(array $tokens, int $index): string
    {
        for ($i = $index; $i >= 0; $i--) {
            $token = $tokens[$i];
            $text = is_array($token) ? (string) $token[1] : (string) $token;
            $id = is_array($token) ? (int) $token[0] : null;
            if ($id !== null && in_array($id, [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }

            return $text;
        }

        return '';
    }
}
