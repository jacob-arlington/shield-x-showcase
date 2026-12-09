<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Admin\AdminPage;
use ShieldX\Admin\AdminPageLoader;
use ShieldX\Core\AddonRegistry;
use ShieldX\Core\Plugin;
use ShieldX\Core\RequestCache;
use ShieldX\Licensing\LicenseSettings;

final class AdminPagePerformanceTest extends TestCase
{
    protected function setUp(): void
    {
        RequestCache::clear();
        $GLOBALS['shieldx_test_filter_callbacks'] = [];
        $GLOBALS['shieldx_test_options'] = [
            LicenseSettings::OPTION_NAME => [
                'status' => LicenseSettings::STATUS_ACTIVE,
            ],
        ];
        $this->resetDatabaseTablesCacheInvalidationState();
        $this->resetRegistryRuntime();
    }

    protected function tearDown(): void
    {
        $this->resetDatabaseTablesCacheInvalidationState();
        $this->resetRegistryRuntime();
        RequestCache::clear();
        unset(
            $GLOBALS['shieldx_test_filter_callbacks'],
            $GLOBALS['shieldx_test_options'],
            $GLOBALS['shieldx_test_current_user_can'],
            $GLOBALS['shieldx_test_current_user_id'],
            $GLOBALS['shieldx_test_session_token'],
            $GLOBALS['shieldx_test_transients']
        );
    }

    public function testEnqueueBailsBeforeAddonRegistryOnUnrelatedAdminHook(): void
    {
        $submenuCalls = 0;
        add_filter('shieldx_admin_submenus', static function (array $submenus) use (&$submenuCalls): array {
            $submenuCalls++;

            return $submenus;
        });

        $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();
        $page = new AdminPageLoader($plugin);
        $page->enqueue('plugins.php');

        self::assertSame(0, $submenuCalls);
    }

    public function testSetupShowsUnknownBackupStatusAsReviewAndAcceptsRestorePoint(): void
    {
        $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();
        $page = new AdminPage($plugin);
        $method = new \ReflectionMethod(AdminPage::class, 'setupAssistant');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $status = ['maintenance' => ['database_backups' => ['recent' => [], 'classification_incomplete' => true]]];
        $setup = $method->invoke($page, $status);
        $steps = array_column($setup['steps'], null, 'id');
        self::assertFalse($steps['restore-point']['complete']);
        self::assertSame('Review backups', $steps['restore-point']['state']);

        $status['maintenance']['restore_points'] = ['recent' => [['restore_id' => 'restore-example']]];
        $setup = $method->invoke($page, $status);
        $steps = array_column($setup['steps'], null, 'id');
        self::assertTrue($steps['restore-point']['complete']);
        self::assertSame('Backup available', $steps['restore-point']['state']);
    }

    public function testOverviewShowsUnknownBackupStatusAsReview(): void
    {
        $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();
        $page = new AdminPage($plugin);
        $method = new \ReflectionMethod(AdminPage::class, 'overviewAttentionCards');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $status = ['maintenance' => ['database_backups' => ['recent' => [], 'classification_incomplete' => true]]];
        $cards = $method->invoke($page, $status, ['open' => 0, 'percent' => 0, 'items' => []]);
        $cards = array_column($cards, null, 'id');

        self::assertSame('Review backup protection', $cards['backup_protection']['title']);
        self::assertSame('Review', $cards['backup_protection']['value']);
    }

    public function testOverviewAcceptsFreshConfirmedBackupWhenOlderArchivesNeedReview(): void
    {
        $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();
        $page = new AdminPage($plugin);
        $method = new \ReflectionMethod(AdminPage::class, 'overviewAttentionCards');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $cases = [
            'fresh complete' => [gmdate('c'), true, 'Backup protection', false],
            'stale complete' => [gmdate('c', time() - 8 * 86400), true, 'Review backup protection', true],
            'fresh incomplete' => [gmdate('c'), false, 'Review backup protection', true],
            'invalid date' => ['invalid', true, 'Review backup protection', true],
        ];
        foreach ($cases as $label => [$createdAt, $complete, $title, $active]) {
            $status = ['maintenance' => ['database_backups' => [
                'recent' => [['created_at' => $createdAt, 'metadata_complete' => $complete]],
                'classification_incomplete' => true,
            ]]];
            $cards = array_column($method->invoke($page, $status, ['open' => 0, 'percent' => 0, 'items' => []]), null, 'id');
            self::assertSame($title, $cards['backup_protection']['title'], $label);
            self::assertSame($active, $cards['backup_protection']['is_active'], $label);
        }
    }

    public function testVirtualPatchScreenLoadsSharedAdminAssets(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPageLoader.php');

        self::assertStringContainsString("'admin_page_shield-x-virtual-patches'", $source);
    }

    public function testForeignNoticeSuppressionUsesWordPressHookRemovalApi(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPageLoader.php');
        $methodStart = strpos($source, 'private function suppressForeignNoticeHook(string $hook): void');
        $methodEnd = strpos($source, '    /**', (int) $methodStart);

        self::assertNotFalse($methodStart);
        self::assertNotFalse($methodEnd);
        $method = substr($source, (int) $methodStart, (int) $methodEnd - (int) $methodStart);

        self::assertStringContainsString('$removals = [];', $method);
        self::assertStringContainsString("remove_action(\$hook, \$removal['callback'], \$removal['priority']);", $method);
        self::assertStringNotContainsString('unset($wp_filter[$hook]->callbacks', $method);
    }

    public function testRestorePointAdminHandlerContainsUnexpectedRuntimeFailures(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $methodStart = strpos($source, 'public function restoreRestorePoint(): void');
        $methodEnd = strpos($source, '    /**', (int) $methodStart);

        self::assertNotFalse($methodStart);
        self::assertNotFalse($methodEnd);
        $method = substr($source, (int) $methodStart, (int) $methodEnd - (int) $methodStart);

        self::assertStringContainsString('$this->executeRestoreRestorePoint($restoreId, $isolatedRestoreStarted);', $method);
        self::assertStringContainsString('catch (\Throwable $error)', $method);
        self::assertStringContainsString('$this->failRestoreActionSafely($error, $restoreId, $isolatedRestoreStarted);', $method);
        self::assertStringContainsString('private function failRestoreActionSafely(', $method);
        self::assertStringContainsString("'shieldx_restore_action_failed' => \$failureState", $method);
        self::assertStringContainsString('The isolated full restore could not start safely. No live files were changed.', $method);
        self::assertStringContainsString('The selected restore could not be completed safely. No additional file changes were made.', $method);
    }

    public function testIsolatedRestoreHandoffRedirectsWithoutRenderingOptimizerVisibleHtml(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $methodStart = strpos($source, 'private function renderIsolatedRestoreHandoff(array $result): void');
        $methodEnd = strpos($source, '    public function deleteRestorePointsBefore(): void', (int) $methodStart);

        self::assertNotFalse($methodStart);
        self::assertNotFalse($methodEnd);
        $method = substr($source, (int) $methodStart, (int) $methodEnd - (int) $methodStart);

        self::assertStringContainsString("setcookie('shieldx_restore_session', \$browserToken", $method);
        self::assertStringContainsString("'httponly' => true", $method);
        self::assertStringContainsString("'samesite' => 'Strict'", $method);
        self::assertStringContainsString("'restore_action' => 'open'", $method);
        self::assertStringContainsString("wp_safe_redirect(\$handoffUrl, 303, 'SHIELD-X')", $method);
        self::assertStringNotContainsString('<form id="shieldx-isolated-restore"', $method);
        self::assertStringNotContainsString('echo ', $method);
    }

    public function testBackupAdminPagesAllowSlowValidResponsesToFinish(): void
    {
        $script = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/assets/js/admin.js');

        self::assertStringContainsString("page === 'shield-x-backup' || page === 'shield-x-backup-restore' ? 120000 : 60000", $script);
        self::assertStringContainsString('}, requestTimeout);', $script);
    }

    public function testDashboardWidgetUsesTheAggregateTimelinePath(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $methodStart = strpos($source, 'public function ajaxDashboardOverview(): void');
        $methodEnd = strpos($source, '    public function ajaxOverviewCardVisibility(): void', (int) $methodStart);

        self::assertNotFalse($methodStart);
        self::assertNotFalse($methodEnd);
        $method = substr($source, (int) $methodStart, (int) $methodEnd - (int) $methodStart);

        self::assertStringContainsString('$timeline->dashboardActivitySummary()', $method);
        self::assertStringNotContainsString('$timeline->summary(250)', $method);
        self::assertStringNotContainsString('$timeline->dailyActivitySummary(365)', $method);
    }

    public function testAddonSubmenuRegistrationValidatesCallbacksAtTheWordPressBoundary(): void
    {
        foreach (['AdminPage.php', 'AdminPageLoader.php'] as $file) {
            $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/' . $file);

            self::assertStringContainsString("\$callback = \$submenu['callback'] ?? null;", $source, $file);
            self::assertStringContainsString('if (!is_callable($callback)) {', $source, $file);
            self::assertStringContainsString('self::logInvalidAddonSubmenuCallback(', $source, $file);
            self::assertStringContainsString('\\ShieldX\\Support\\ErrorLog::write(sprintf(', $source, $file);
        }
    }

    public function testCoreAdminPagesBailToAsyncShellBeforeStatusGathering(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $pages = [
            'renderOverview' => 'shield-x',
            'renderSetup' => 'shield-x-setup',
            'renderAddons' => 'shield-x-addons',
            'renderWaf' => 'shield-x-waf',
            'renderWafAccess' => 'shield-x-waf-access',
            'renderLoginSecurity' => 'shield-x-login-security',
            'renderScan' => 'shield-x-scan',
            'renderBackup' => 'shield-x-backup',
            'renderRestorePoint' => 'shield-x-backup-restore',
            'renderHardening' => 'shield-x-hardening',
            'renderLockdown' => 'shield-x-lockdown',
            'renderActivity' => 'shield-x-activity',
            'renderLogRotation' => 'shield-x-log-rotation',
            'renderSystem' => 'shield-x-system',
        ];

        foreach ($pages as $method => $page) {
            $methodOffset = strpos($source, 'public function ' . $method . '(): void');
            self::assertNotFalse($methodOffset, $method);
            $shellOffset = strpos($source, "renderAsyncPageShell('" . $page . "')", (int) $methodOffset);
            $statusOffset = strpos($source, '$status = $this->statusForPage();', (int) $methodOffset);

            self::assertNotFalse($shellOffset, $method);
            self::assertNotFalse($statusOffset, $method);
            self::assertLessThan($statusOffset, $shellOffset, $method);
        }
    }

    public function testSetupAsyncContentLoadsStatusForCompletionMetrics(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $methodStart = strpos($source, 'public function renderSetup(): void');
        $methodEnd = strpos($source, '    public function renderAddons(): void', (int) $methodStart);

        self::assertNotFalse($methodStart);
        self::assertNotFalse($methodEnd);
        $method = substr($source, (int) $methodStart, (int) $methodEnd - (int) $methodStart);

        self::assertStringContainsString('$status = $this->statusForPage();', $method);
        self::assertStringNotContainsString('$this->renderingAjaxContent ? [] : $this->statusForPage();', $method);
    }

    public function testCoreAdminPagesRenderRelevantSkeletonRegions(): void
    {
        $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
        $method = new \ReflectionMethod(AdminPage::class, 'renderPageSpecificSkeleton');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $expectedRegions = [
            'shield-x-setup' => 'setup-hero',
            'shield-x-addons' => 'table',
            'shield-x-waf' => 'events',
            'shield-x-waf-access' => 'access-summary',
            'shield-x-login-security' => 'metrics',
            'shield-x-scan' => 'selector',
            'shield-x-backup' => 'metrics',
            'shield-x-backup-restore' => 'detail',
            'shield-x-hardening' => 'options',
            'shield-x-lockdown' => 'panel-grid',
            'shield-x-activity' => 'table',
            'shield-x-log-rotation' => 'panel',
            'shield-x-system' => 'selector',
        ];

        foreach ($expectedRegions as $adminPage => $region) {
            ob_start();
            $method->invoke($page, $adminPage);
            $html = (string) ob_get_clean();

            self::assertStringContainsString('data-shieldx-skeleton-layout="' . str_replace('shield-x-', '', $adminPage) . '"', $html, $adminPage);
            self::assertStringContainsString('data-shieldx-skeleton-region="' . $region . '"', $html, $adminPage);
        }
    }

    public function testSettingsPortabilityNoticeUsesBalancedVerticalSpacing(): void
    {
        $styles = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/assets/css/admin.css');

        self::assertStringContainsString('#shieldx-settings-portability .shieldx-alert {', $styles);
        self::assertStringContainsString('margin: 0 0 16px;', $styles);
        self::assertStringContainsString('#shieldx-settings-portability .shieldx-alert p {', $styles);
        self::assertStringContainsString('margin: 0;', $styles);
    }

    public function testOverviewPostureCardUsesTheReportedAttentionCount(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $methodStart = strpos($source, 'private function overviewAttentionCards(');
        $methodEnd = strpos($source, 'private function overviewAttentionCard(', (int) $methodStart);

        self::assertNotFalse($methodStart);
        self::assertNotFalse($methodEnd);
        $method = substr($source, (int) $methodStart, (int) $methodEnd - (int) $methodStart);

        self::assertStringContainsString(
            "\$posture = isset(\$status['posture']) && is_array(\$status['posture']) ? \$status['posture'] : [];",
            $method
        );
        self::assertStringContainsString("(int) (\$posture['attention'] ?? 0)", $method);
        self::assertStringContainsString("\$dbBackupStale ? __('Backup protection missing'", $method);
        self::assertStringContainsString(": __('Backup protection'", $method);
        self::assertStringContainsString("\$restorePointStale ? __('Restore point missing'", $method);
        self::assertStringContainsString(": __('Restore point protection'", $method);
    }

    public function testEmergencyRecoveryPanelUsesTheRuntimeRecoveryPath(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $methodStart = strpos($source, 'private function renderEmergencyRecoveryPanel(');
        $methodEnd = strpos($source, 'private function storeRevealedEmergencyRecoveryToken(', (int) $methodStart);

        self::assertNotFalse($methodStart);
        self::assertNotFalse($methodEnd);
        $methods = substr($source, (int) $methodStart, (int) $methodEnd - (int) $methodStart);

        self::assertStringContainsString("home_url('/index.php?shieldx_recovery=1')", $methods);
    }

    public function testAjaxLoaderRestoresAddonHeaderActions(): void
    {
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $script = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/assets/js/admin.js');

        self::assertStringContainsString('data-shieldx-header-actions', $admin);
        self::assertStringContainsString("'header_actions_html' => \$headerActionsHtml", $admin);
        self::assertStringContainsString('renderAddonHeaderActions($page, $this->asyncPageShellStatus())', $admin);
        self::assertStringContainsString('function replaceServerHtml(container, html)', $script);
        self::assertStringContainsString('template.innerHTML = html;', $script);
        self::assertStringContainsString('container.replaceChildren(template.content);', $script);
        self::assertStringContainsString('replaceServerHtml(headerActions, payload.data.header_actions_html);', $script);
        self::assertStringContainsString('replaceServerHtml(container, payload.data.html);', $script);
        self::assertStringContainsString('replaceServerHtml(container, html);', $script);
        self::assertStringNotContainsString('headerActions.innerHTML = payload.data.header_actions_html;', $script);
        self::assertStringNotContainsString('container.innerHTML = payload.data.html;', $script);
        self::assertStringNotContainsString('container.innerHTML = html;', $script);
        self::assertStringContainsString('target.replaceWith(replacement);', $script);
        self::assertStringNotContainsString('target.outerHTML = replacement.outerHTML;', $script);
        self::assertStringContainsString("data-shieldx-admin-page-loaded", $script);
    }

    public function testAjaxLoaderHasABoundedRetryableFailurePath(): void
    {
        $script = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/assets/js/admin.js');

        self::assertStringContainsString('function loadAdminPageContent(container)', $script);
        self::assertStringContainsString('window.AbortController', $script);
        self::assertStringContainsString('controller.abort();', $script);
        self::assertStringContainsString('window.clearTimeout(deadline);', $script);
        self::assertStringContainsString("data-shieldx-admin-page-request", $script);
        self::assertStringContainsString("__('Try again')", $script);
        self::assertStringContainsString('loadAdminPageContent(container);', $script);
    }

    public function testHardeningHtaccessPreflightUsesAuthenticatedBrowserFallbackWithoutLoopback(): void
    {
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $loader = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPageLoader.php');
        $plugin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');
        $hardening = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Security/Hardening.php');
        $script = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/assets/js/admin.js');

        self::assertStringContainsString(
            "add_action('wp_ajax_shieldx_prepare_hardening_preflight', [\$adminPage, 'ajaxPrepareHardeningPreflight'])",
            $plugin
        );
        self::assertStringContainsString('$this->page()->ajaxPrepareHardeningPreflight();', $loader);
        self::assertStringContainsString('data-shieldx-hardening-preflight-nonce', $admin);
        self::assertStringContainsString("check_ajax_referer('shieldx_prepare_hardening_preflight')", $admin);
        self::assertStringContainsString('Hardening::prepareBrowserHtaccessPreflight(', $admin);
        self::assertStringContainsString('Hardening::consumeBrowserHtaccessPreflight(', $admin);
        self::assertStringContainsString('function initHardeningBrowserPreflight(scope)', $script);
        self::assertStringContainsString("cache: 'no-store'", $script);
        self::assertStringContainsString("response.headers.get('cf-ray')", $script);
        self::assertStringContainsString("probeLabel === 'data' && response.status === 403 && tokenMatched", $script);
        self::assertStringContainsString('window.location.origin + parsed.pathname + parsed.search', $script);
        self::assertStringContainsString("jobField.name = 'shieldx_htaccess_browser_job';", $script);
        self::assertStringContainsString("cancelData.append('cancel_job_id', jobId);", $script);
        self::assertStringContainsString("'Cache-Control' => 'no-cache, no-store, max-age=0'", $hardening);
        self::assertStringContainsString("private const HTACCESS_SANDBOX_INDEX = 'index.php';", $hardening);
        self::assertStringContainsString('ErrorDocument 403 "shield-x htaccess preflight ', $hardening);
        self::assertStringNotContainsString('127.0.0.1', $script);
        self::assertStringContainsString(
            "if (!defined('WP_ENVIRONMENT_TYPE') || (string) WP_ENVIRONMENT_TYPE !== 'local'",
            $hardening
        );

        $consumeOffset = strpos($admin, 'Hardening::consumeBrowserHtaccessPreflight(');
        $restoreOffset = strpos($admin, 'ScopedChangeBackup::prepare(', (int) $consumeOffset);
        self::assertNotFalse($consumeOffset);
        self::assertNotFalse($restoreOffset);
        self::assertLessThan($restoreOffset, $consumeOffset);
    }

    public function testAjaxLoaderPreservesRestorePointDetailContext(): void
    {
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $allowedContextStart = strpos($admin, 'private const ALLOWED_AJAX_CONTEXT_KEYS = [');
        $allowedContextEnd = strpos($admin, '];', (int) $allowedContextStart);

        self::assertNotFalse($allowedContextStart);
        self::assertNotFalse($allowedContextEnd);

        $allowedContext = substr($admin, (int) $allowedContextStart, (int) $allowedContextEnd - (int) $allowedContextStart);
        foreach ([
            'shieldx_restore_created',
            'shieldx_restore_view',
            'shieldx_restore_preview',
            'shieldx_restore_file_search',
            'shieldx_restore_file_page',
        ] as $key) {
            self::assertStringContainsString("'" . $key . "'", $allowedContext, $key);
        }
    }

    public function testAjaxLoaderPreservesScannerReviewContext(): void
    {
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $allowedContextStart = strpos($admin, 'private const ALLOWED_AJAX_CONTEXT_KEYS = [');
        $allowedContextEnd = strpos($admin, '];', (int) $allowedContextStart);

        self::assertNotFalse($allowedContextStart);
        self::assertNotFalse($allowedContextEnd);

        $allowedContext = substr($admin, (int) $allowedContextStart, (int) $allowedContextEnd - (int) $allowedContextStart);
        foreach ([
            'shieldx_core_compare',
            'shieldx_plugin_compare',
            'shieldx_shadow_compare',
            'shieldx_shadow_scan',
            'shieldx_review_file',
            'shieldx_vuln_review',
            'shieldx_protected_file',
        ] as $key) {
            self::assertStringContainsString("'" . $key . "'", $allowedContext, $key);
        }
    }

    public function testFileReviewCloseUrlRemovesBothTokenizedAndLegacyReviewRoutes(): void
    {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Static source inspection regression test.
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $methodStart = strpos($source, 'private function closeFileReviewUrl(): string');
        $methodEnd = strpos($source, '    private function coreCompareUrl(', (int) $methodStart);

        self::assertNotFalse($methodStart);
        self::assertNotFalse($methodEnd);
        $method = substr($source, (int) $methodStart, (int) $methodEnd - (int) $methodStart);

        self::assertStringContainsString("['shieldx_review_file', 'shieldx_review_file_token']", $method);
        self::assertStringContainsString("'shield-x-scan'", $method);
        self::assertStringContainsString("'#shieldx-file-review'", $method);
    }

    public function testAjaxLoaderPreservesSanitizedShieldXAndFilterContext(): void
    {
        $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
        $method = new \ReflectionMethod(AdminPage::class, 'ajaxQueryContextFromPost');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Test setup snapshots the superglobal before invoking the private sanitizer.
        $previousPost = $_POST;
        $_POST['context'] = [
            'shieldx_future_detail' => '<b>review</b>',
            's' => 'blocked IP',
            'source' => 'waf',
            'status' => 'blocked',
            'unrelated_parameter' => 'discarded',
            'action' => 'discarded',
            'page' => 'discarded',
            'shieldx_nested' => ['discarded'],
        ];

        try {
            $context = $method->invoke($page);
        } finally {
            $_POST = $previousPost;
        }

        self::assertSame([
            'shieldx_future_detail' => 'review',
            's' => 'blocked IP',
            'source' => 'waf',
            'status' => 'blocked',
        ], $context);
    }

    public function testLogRotationRunRedirectPreservesWarningsWithoutTodayLogControls(): void
    {
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $methodStart = strpos($admin, 'public function saveLogRotationSettings(): void');
        $methodEnd = strpos($admin, 'public function scanLogRotationFiles(): void', (int) $methodStart);

        self::assertNotFalse($methodStart);
        self::assertNotFalse($methodEnd);
        $method = substr($admin, (int) $methodStart, (int) $methodEnd - (int) $methodStart);

        self::assertStringNotContainsString('rotate_today_logs', $method);
        self::assertStringNotContainsString('log_rotate_today_logs', $admin);
        self::assertStringNotContainsString("__('Today logs'", $admin);
        self::assertStringContainsString('startProgressiveLogRotation()', $method);
        self::assertStringContainsString('runProgressiveLogRotationBatch($jobId)', $method);
        self::assertStringContainsString('name="rotate_file"', $admin);
        self::assertStringContainsString('data-shieldx-log-file-rotate', $admin);
        self::assertStringContainsString("Iconoir::svg('clock-rotate-right'", $admin);
        self::assertStringContainsString('name="rotate_now"', $admin);
        self::assertStringContainsString('Rotate all now', $admin);
        $script = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/assets/js/admin.js');
        self::assertStringContainsString("submitter.name === 'rotate_now'", $script);
        self::assertStringContainsString("'shieldx_log_rotation_status' => \$status", $admin);
        self::assertStringContainsString("'shieldx_log_rotation_failed_files'", $admin);
        self::assertStringContainsString("'shieldx_log_rotation_deleted_files'", $admin);
        self::assertStringContainsString("'shieldx_log_rotation_deleted_rows'", $admin);
        self::assertStringNotContainsString("'shieldx_log_rotation_scan_truncated'", $method);
        self::assertStringContainsString('logRotationCompletionUrl($result)', $method);
        self::assertStringContainsString("['shieldx_log_rotation_saved' => '1']", $method);

        $toastStart = strpos($admin, 'private const TOAST_QUERY_KEYS = [');
        $toastEnd = strpos($admin, '];', (int) $toastStart);
        self::assertNotFalse($toastStart);
        self::assertNotFalse($toastEnd);
        $toastKeys = substr($admin, (int) $toastStart, (int) $toastEnd - (int) $toastStart);
        foreach ([
            'shieldx_log_rotation_status',
            'shieldx_log_rotation_failed_files',
            'shieldx_log_rotation_deleted_files',
            'shieldx_log_rotation_deleted_rows',
        ] as $key) {
            self::assertStringContainsString("'" . $key . "'", $toastKeys, $key);
        }

        $noticeStart = strpos($admin, '<?php if ($logRotationRun) : ?>');
        $noticeEnd = strpos($admin, '<?php if ($tempCleanupRun) : ?>', (int) $noticeStart);
        self::assertNotFalse($noticeStart);
        self::assertNotFalse($noticeEnd);
        $notice = substr($admin, (int) $noticeStart, (int) $noticeEnd - (int) $noticeStart);
        self::assertStringContainsString("\$logRotationStatus !== 'completed'", $notice);
        self::assertStringNotContainsString('$logRotationScanTruncated', $notice);
        self::assertStringContainsString('All eligible logs were already cleared, so nothing needed removal.', $notice);
    }

    public function testLogRotationProgressShowsDiscoveryWorkWhileTheScanIsRunning(): void
    {
        $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
        $method = new \ReflectionMethod(AdminPage::class, 'logRotationProgressPayload');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $progress = $method->invoke($page, [
            'status' => 'running',
            'phase' => 'scan',
            'items_completed' => 15,
            'items_total' => null,
            'scan_entries' => 22201,
            'deleted_files' => 0,
            'deleted_rows' => 0,
            'failed_files' => 0,
        ]);

        self::assertTrue($progress['indeterminate']);
        self::assertSame('Working', $progress['percent_value_label']);
        self::assertStringContainsString('15 log files discovered', $progress['files_label']);
        self::assertStringContainsString('22201 entries checked', $progress['files_label']);
        self::assertStringContainsString('short batches', $progress['stage_label']);
    }

    public function testDatabaseBackupCleanupRequiresConfirmationAndDoesNotExportTheDatabase(): void
    {
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $methodStart = strpos($admin, 'public function deleteDatabaseBackupsBefore(): void');
        $methodEnd = strpos($admin, 'public function continueBackup(): void', (int) $methodStart);

        self::assertNotFalse($methodStart);
        self::assertNotFalse($methodEnd);
        $method = substr($admin, (int) $methodStart, (int) $methodEnd - (int) $methodStart);

        $confirmation = strpos($method, "postedText('confirm_delete_database_backups', '') !== '1'");
        $cleanup = strpos($method, '$backupManager->deleteConfirmedBackupsBefore($beforeDate)');
        self::assertNotFalse($confirmation);
        self::assertNotFalse($cleanup);
        self::assertLessThan($cleanup, $confirmation);
        self::assertStringNotContainsString('$backupManager->create(', $method);
    }

    public function testRestorePointCleanupReportsRetainedProgressiveJobs(): void
    {
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $methodStart = strpos($admin, 'public function deleteRestorePointsBefore(): void');
        $methodEnd = strpos($admin, 'public function deleteDatabaseBackupsBefore(): void', (int) $methodStart);

        self::assertNotFalse($methodStart);
        self::assertNotFalse($methodEnd);
        $method = substr($admin, (int) $methodStart, (int) $methodEnd - (int) $methodStart);
        self::assertStringContainsString("\$result['skipped_restore_points']", $method);
        self::assertStringContainsString("'shieldx_restore_points_skipped' => (string) \$skippedRestorePoints", $method);
        self::assertStringContainsString("'shieldx_restore_points_skipped'", $admin);
        self::assertStringContainsString('%d in-progress restore point was kept.', $admin);
    }

    public function testRestorePointContentsUsesDedicatedHiddenRouteAndRetainsItsContext(): void
    {
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $loader = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPageLoader.php');
        $plugin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');

        foreach ([$admin, $loader] as $source) {
            self::assertStringContainsString("'shield-x-backup-restore', [\$this, 'renderRestorePoint']", $source);
        }

        self::assertStringContainsString('public function renderRestorePoint(): void', $admin);
        self::assertStringContainsString("renderAsyncPageShell('shield-x-backup-restore')", $admin);
        $restoreMethodStart = strpos($admin, 'public function renderRestorePoint(): void');
        $restoreMethodEnd = strpos($admin, 'public function renderWaf(): void', (int) $restoreMethodStart);
        self::assertNotFalse($restoreMethodStart);
        self::assertNotFalse($restoreMethodEnd);
        $restoreMethod = substr($admin, (int) $restoreMethodStart, (int) $restoreMethodEnd - (int) $restoreMethodStart);
        self::assertStringContainsString("wp_raise_memory_limit('admin')", $restoreMethod);
        self::assertStringContainsString("\$status = \$this->renderingAjaxContent ? [] : \$this->statusForPage();", $restoreMethod);
        self::assertStringContainsString("'shield-x-backup-restore' => 'renderRestorePoint'", $admin);
        self::assertStringContainsString("'admin_page_shield-x-backup-restore'", $loader);
        self::assertStringContainsString("'shield-x_page_shield-x-backup-restore'", $loader);
        self::assertStringContainsString('$this->page()->renderRestorePoint();', $loader);

        self::assertStringContainsString(
            "['page' => 'shield-x-backup-restore', 'shieldx_restore_view' => \$restoreId]",
            $admin
        );
        self::assertStringContainsString(
            "renderRestorePointDetails(\$restorePointDetail, \$restorePointViewId, \$restorePointPreview, \$restorePointPreviewPath, 'shield-x-backup-restore', false)",
            $admin
        );
        self::assertStringContainsString("\$this->sanitizeRestorePointId(\$this->queryText('shieldx_restore_created'))", $admin);
        self::assertStringContainsString('admin_url(\'admin.php?page=shield-x-backup#shieldx-restore-points\')', $admin);
        self::assertStringContainsString("__('Back to Backup', 'xerotact-shield-x-security')", $admin);
        self::assertStringContainsString("\$activePage !== 'shield-x-backup-restore'", $admin);

        foreach ([
            'renderRestorePointFileControls($restoreId, $fileSearch, $filePage, $fileTotalPages, $fileMatched, $fileTotal, $restoreFileFormId, $pageSlug, $filesPaginated)',
            'renderRestorePointFileTable($visibleFiles, $restoreId, $previewPath, true, $fileSearch, $filePage, $restoreFileFormId, $pageSlug)',
            'renderRestorePointFilePreview($restorePointPreview, $previewPath, $pageSlug)',
            "'page' => \$pageSlug",
        ] as $context) {
            self::assertStringContainsString($context, $admin);
        }

        $restoreStatusStart = strpos($plugin, "case 'shield-x-backup-restore':");
        self::assertNotFalse($restoreStatusStart);
        $restoreStatus = substr($plugin, (int) $restoreStatusStart, 160);
        self::assertStringContainsString("return ['restore_points' => true];", $restoreStatus);
    }

    public function testAdminPagesUsePageScopedStatusInsteadOfTheFullStatusDocument(): void
    {
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $plugin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');

        self::assertStringContainsString("return \$this->plugin->adminStatus(\$this->queryKey('page', 'shield-x'));", $admin);
        self::assertStringContainsString('public function adminStatus(string $page): array', $plugin);
        self::assertStringContainsString('private static function adminStatusSections(string $page): array', $plugin);
        self::assertStringContainsString('$scanner = $this->scanner()->summary(false);', $plugin);
        self::assertStringNotContainsString('$this->scanner()->summary(!in_array(', $plugin);
    }

    public function testDeferredScanScopeCardsDoNotPresentUnknownCountsAsZero(): void
    {
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');

        self::assertStringContainsString("\$hasFileCount = array_key_exists('file_count', \$scope);", $admin);
        self::assertStringContainsString("__('File count calculated when scan starts', 'xerotact-shield-x-security')", $admin);
    }

    public function testLockdownPermissionScopesSkipFileCounts(): void
    {
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $start = strpos($admin, 'public function renderLockdown(): void');
        $end = strpos($admin, 'public function renderActivity(): void', (int) $start);

        self::assertNotFalse($start);
        self::assertNotFalse($end);
        $renderLockdown = substr($admin, (int) $start, (int) $end - (int) $start);

        self::assertStringContainsString('LocalScanner::fromWordPress()->availableScopes(false)', $renderLockdown);
        self::assertStringNotContainsString('LocalScanner::fromWordPress()->availableScopes()', $renderLockdown);
    }

    public function testDashboardWidgetRendersTrendDataWithoutASecondAjaxRoundTrip(): void
    {
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $loader = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPageLoader.php');
        $script = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/assets/js/admin.js');
        $dashboardLoader = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/assets/js/dashboard-widget-loader.js');

        $widgetStart = strpos($admin, 'public function renderDashboardSecurityTrendsWidget');
        $widgetEnd = strpos($admin, 'public function suppressForeignAdminNotices', (int) $widgetStart);
        $widgetRenderer = substr($admin, (int) $widgetStart, (int) $widgetEnd - (int) $widgetStart);

        self::assertNotFalse($widgetStart);
        self::assertNotFalse($widgetEnd);

        self::assertStringContainsString('data-shieldx-dashboard-widget-content', $admin);
        self::assertStringContainsString('data-shieldx-dashboard-widget-ready="1"', $widgetRenderer);
        self::assertStringContainsString('dashboardActivitySummary(365, false)', $widgetRenderer);
        self::assertStringNotContainsString('Loading security trends', $widgetRenderer);
        self::assertStringNotContainsString('data-shieldx-dashboard-widget-url', $widgetRenderer);
        self::assertStringContainsString('$this->page()->renderDashboardSecurityTrendsWidget($adminCss, $adminScript);', $loader);
        self::assertStringContainsString("check_ajax_referer('shieldx_dashboard_overview')", $admin);
        self::assertStringContainsString('initDashboardWidgetContent', $script);
        self::assertStringContainsString("formData.append('action', 'shieldx_dashboard_overview')", $script);
        self::assertStringContainsString("'shield-x-dashboard-widget-loader'", $loader);
        self::assertStringContainsString('data-shieldx-dashboard-widget-css', $admin);
        self::assertStringContainsString('data-shieldx-dashboard-widget-script', $admin);
        self::assertStringContainsString('dashboardWidgetAssetUrl', $loader);
        self::assertStringContainsString('window.IntersectionObserver', $dashboardLoader);
        self::assertStringContainsString('loadAdminScript', $dashboardLoader);
        self::assertStringContainsString('function isSameOriginUrl(url)', $dashboardLoader);
        self::assertStringContainsString('new window.URL(url, window.location.href)', $dashboardLoader);
        self::assertStringContainsString('parsed.origin === window.location.origin', $dashboardLoader);
        self::assertStringContainsString('if (!isSameOriginUrl(url)) {', $dashboardLoader);
        self::assertStringContainsString('if (existing || !isSameOriginUrl(url)) {', $dashboardLoader);
        self::assertStringContainsString('document.head.appendChild(style);', $dashboardLoader);
        self::assertStringContainsString('loadAdminScript();', $dashboardLoader);
        self::assertStringNotContainsString('style.onload = loadAdminScript;', $dashboardLoader);

        $layoutFunction = strpos($dashboardLoader, 'function initDashboardWidgetLayout()');
        $layoutCall = strpos($dashboardLoader, 'initDashboardWidgetLayout();', (int) $layoutFunction);
        $intersectionObserver = strpos($dashboardLoader, 'if (window.IntersectionObserver)');

        self::assertIsInt($layoutFunction);
        self::assertIsInt($layoutCall);
        self::assertIsInt($intersectionObserver);
        self::assertLessThan($intersectionObserver, $layoutCall);
        self::assertStringNotContainsString('function initDashboardWidgetLayout()', $script);
    }

    public function testDashboardWidgetOrderMovesUnsupportedPlacementBackToNormal(): void
    {
        $loader = (new \ReflectionClass(AdminPageLoader::class))->newInstanceWithoutConstructor();
        $order = [
            'normal' => 'dashboard_site_health,dashboard_activity',
            'side' => 'dashboard_quick_press',
            'legacy' => 'other_box,shieldx_security_trends',
        ];

        self::assertSame([
            'normal' => 'dashboard_site_health,dashboard_activity,shieldx_security_trends',
            'side' => 'dashboard_quick_press',
            'legacy' => 'other_box',
        ], $loader->normalizeDashboardWidgetOrder($order));
    }

    public function testDashboardWidgetOrderPreservesValidPlacementWhileRemovingInvalidDuplicate(): void
    {
        $loader = (new \ReflectionClass(AdminPageLoader::class))->newInstanceWithoutConstructor();
        $order = [
            'normal' => 'dashboard_site_health',
            'column3' => 'shieldx_security_trends,other_box',
            'legacy' => 'shieldx_security_trends',
        ];

        self::assertSame([
            'normal' => 'dashboard_site_health',
            'column3' => 'shieldx_security_trends,other_box',
            'legacy' => '',
        ], $loader->normalizeDashboardWidgetOrder($order));
        self::assertFalse($loader->normalizeDashboardWidgetOrder(false));
    }

    public function testDashboardWidgetAssetsRequireTheFullSiteOrigin(): void
    {
        $method = new \ReflectionMethod(AdminPageLoader::class, 'isSameOriginUrl');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertTrue((bool) $method->invoke(null, 'https://example.test/wp-content/plugins/shield-x/admin.js', 'https://example.test/'));
        self::assertTrue((bool) $method->invoke(null, 'https://example.test:443/wp-content/plugins/shield-x/admin.js', 'https://example.test/'));
        self::assertFalse((bool) $method->invoke(null, 'https://cdn.example.test/shield-x/admin.js', 'https://example.test/'));
        self::assertFalse((bool) $method->invoke(null, 'http://example.test/wp-content/plugins/shield-x/admin.js', 'https://example.test/'));
        self::assertFalse((bool) $method->invoke(null, 'https://example.test:8443/wp-content/plugins/shield-x/admin.js', 'https://example.test/'));
        self::assertFalse((bool) $method->invoke(null, '/wp-content/plugins/shield-x/admin.js', 'https://example.test/'));
    }

    public function testOverviewLoadingSkeletonKeepsSpaceBelowTheSectionNavigation(): void
    {
        $css = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/assets/css/admin.css');

        self::assertStringContainsString('[data-shieldx-admin-page-content] > .shieldx-overview-loading:first-child', $css);
        self::assertStringContainsString('margin-top: 18px;', $css);
    }

    public function testAdminPageLoaderKeepsTheHeavyRendererBehindExplicitCallbacks(): void
    {
        $plugin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');
        $loader = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPageLoader.php');
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');

        self::assertStringContainsString('final class AdminPageLoader', $loader);
        self::assertStringContainsString('use ShieldX\\Admin\\AdminPageLoader;', $plugin);
        self::assertStringContainsString('$adminPage = new AdminPageLoader($this);', $plugin);
        self::assertStringNotContainsString('$adminPage = new AdminPage($this);', $plugin);
        self::assertStringContainsString('private function page(): AdminPage', $loader);
        self::assertSame(1, substr_count($loader, 'new AdminPage('));
        self::assertStringNotContainsString('public function enqueue(string $hook): void', $admin);
        self::assertStringContainsString('private const TOAST_QUERY_KEYS = [', $admin);
        self::assertStringContainsString('return self::TOAST_QUERY_KEYS;', $admin);

        preg_match_all('~\[\$adminPage, \'([A-Za-z0-9_]+)\'\]~', $plugin, $matches);
        foreach ($matches[1] as $method) {
            self::assertStringContainsString('public function ' . $method . '(', $loader, $method);
        }

        $registerOffset = strpos($loader, 'public function register(): void');
        $dashboardOffset = strpos($loader, 'public function registerDashboardWidgets(): void');
        $enqueueOffset = strpos($loader, 'public function enqueue(string $hook): void');
        $noticesOffset = strpos($loader, 'public function suppressForeignAdminNotices(): void');

        self::assertNotFalse($registerOffset);
        self::assertNotFalse($dashboardOffset);
        self::assertNotFalse($enqueueOffset);
        self::assertNotFalse($noticesOffset);
        self::assertStringNotContainsString('$this->page()', substr($loader, (int) $registerOffset, (int) $dashboardOffset - (int) $registerOffset));
        self::assertStringNotContainsString('$this->page()', substr($loader, (int) $enqueueOffset, (int) $noticesOffset - (int) $enqueueOffset));
        self::assertStringContainsString('[$this, \'renderOverview\']', $loader);
        self::assertStringContainsString('[$this, \'renderDashboardSecurityTrendsWidget\']', $loader);
    }

    public function testPluginBootRegistersAdminRequestHandlersOnlyForAdminOrCli(): void
    {
        $plugin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');
        $firstHandler = "add_action('wp_ajax_shieldx_dashboard_overview', [\$adminPage, 'ajaxDashboardOverview']);";
        $lastHandler = "add_action('admin_post_shieldx_confirm_2fa_reset', [\$adminPage, 'confirmTwoFactorReset']);";
        $firstHandlerOffset = strpos($plugin, $firstHandler);
        $lastHandlerOffset = strpos($plugin, $lastHandler);
        $guardStart = strrpos(substr($plugin, 0, (int) $firstHandlerOffset), 'if (self::isAdminOrCli()) {');
        $guardEnd = strpos($plugin, "\n        }\n        add_action('rest_api_init'", (int) $lastHandlerOffset);

        self::assertNotFalse($firstHandlerOffset);
        self::assertNotFalse($lastHandlerOffset);
        self::assertNotFalse($guardStart);
        self::assertNotFalse($guardEnd);
        self::assertLessThan($firstHandlerOffset, $guardStart);
        self::assertGreaterThan($lastHandlerOffset, $guardEnd);

        $guardedHandlers = substr($plugin, (int) $guardStart, (int) $guardEnd - (int) $guardStart);
        self::assertStringContainsString($firstHandler, $guardedHandlers);
        self::assertStringContainsString($lastHandler, $guardedHandlers);
    }

    public function testPluginBootDoesNotForceAddonManifestDiscovery(): void
    {
        $plugin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');
        $bootOffset = strpos($plugin, 'public function boot(): void');
        $bootstrapOffset = strpos($plugin, 'public function bootstrapAddonRequestHooks(): void', (int) $bootOffset);
        $adminAuditOffset = strpos($plugin, 'public function registerAdminAuditHooks(): void', (int) $bootstrapOffset);

        self::assertNotFalse($bootOffset);
        self::assertNotFalse($bootstrapOffset);
        self::assertNotFalse($adminAuditOffset);

        $boot = substr($plugin, (int) $bootOffset, (int) $bootstrapOffset - (int) $bootOffset);
        $bootstrap = substr($plugin, (int) $bootstrapOffset, (int) $adminAuditOffset - (int) $bootstrapOffset);

        self::assertStringContainsString('UserProfiler::registerHooks();', $boot);

        self::assertStringNotContainsString('AddonRegistry::fromWordPress()->manifests();', $boot);
        self::assertStringContainsString("add_action('init', [\$this, 'bootstrapAddonRequestHooks'], -9);", $boot);
        self::assertStringContainsString("add_action('admin_init', [\$this, 'bootstrapAddonRequestHooks'], 0);", $boot);
        self::assertStringContainsString('if (!$this->isShieldXAdminDispatchRequest()) {', $bootstrap);
        self::assertStringContainsString('AddonRegistry::fromWordPress()->manifests();', $bootstrap);
        self::assertStringContainsString('NotificationManager::fromWordPress()->register();', $plugin);
    }

    public function testPluginConstructorDefersHeavyServiceConstruction(): void
    {
        $plugin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');
        $constructorOffset = strpos($plugin, 'private function __construct()');
        $cloneOffset = strpos($plugin, 'private function __clone()', (int) $constructorOffset);

        self::assertNotFalse($constructorOffset);
        self::assertNotFalse($cloneOffset);

        $constructor = substr($plugin, (int) $constructorOffset, (int) $cloneOffset - (int) $constructorOffset);

        self::assertStringContainsString('RequestCache::registerOptionInvalidationHooks();', $constructor);
        self::assertStringNotContainsString('FileStorage::fromWordPress()', $constructor);
        self::assertStringNotContainsString('EnvironmentDetector::fromWordPress()', $constructor);
        self::assertStringNotContainsString('WafSettings::fromWordPress()', $constructor);
        self::assertStringNotContainsString('new MinimalWaf(', $constructor);
        self::assertStringNotContainsString('LoginSecurity::fromWordPress', $constructor);
        self::assertStringNotContainsString('HumanChallenge::fromWordPress', $constructor);
        self::assertStringContainsString('private function storage(): FileStorage', $plugin);
        self::assertStringContainsString('private function waf(): MinimalWaf', $plugin);
        self::assertStringContainsString('private function loginSecurity(): LoginSecurity', $plugin);
        self::assertStringContainsString('private function humanChallenge(): HumanChallenge', $plugin);
    }

    public function testOnlyStaticAssetsCanBypassBeforeRequestHydration(): void
    {
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $method = new \ReflectionMethod(Plugin::class, 'isEarlyStaticAssetBypassUri');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $GLOBALS['shieldx_test_current_user_can'] = true;
        self::assertFalse((bool) $method->invoke(null, '/wp-cron.php?doing_wp_cron=1'));
        self::assertFalse((bool) $method->invoke(null, '/wp-admin/admin.php?page=shield-x-backup'));
        self::assertFalse((bool) $method->invoke(null, '/wp-admin/admin-ajax.php?action=heartbeat'));
        self::assertFalse((bool) $method->invoke(null, '/wp-admin/admin-post.php?action=shieldx_save_waf_settings'));
        self::assertFalse((bool) $method->invoke(null, '/wp-admin/update-core.php'));
        self::assertTrue((bool) $method->invoke(null, '/tests/fixtures/wp-content/themes/inspection/style.css?ver=1'));
        self::assertTrue((bool) $method->invoke(null, '/tests/fixtures/wp-content/themes/inspection/style.css?v=2.0.170'));
        self::assertFalse((bool) $method->invoke(null, '/tests/fixtures/wp-content/themes/inspection/style.css?ver=1&payload=%3Cscript%3E'));
        self::assertFalse((bool) $method->invoke(null, '/wp-content/plugins/example/admin.js?file=../../wp-config.php'));
        self::assertFalse((bool) $method->invoke(null, '/tests/fixtures/wp-content/themes/inspection/style.css?ver=1%26payload%3Dtest'));
        self::assertFalse((bool) $method->invoke(null, '/?s=%3Cscript%3Ealert(1)%3C/script%3E'));

        $GLOBALS['shieldx_test_current_user_can'] = false;
        self::assertFalse((bool) $method->invoke(null, '/wp-admin/admin.php?page=shield-x-backup'));
    }

    public function testAdminDisplayCachesDoNotShareSessionLicenseState(): void
    {
        $plugin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');
        $loader = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPageLoader.php');

        self::assertStringContainsString('PLUGIN_FILESYSTEM_NOTICE_CACHE_TTL_SECONDS = 300', $plugin);
        self::assertStringContainsString('DATABASE_TABLES_CACHE_TTL_SECONDS = 3600', $plugin);
        self::assertStringContainsString('LicenseManager::fromWordPress()->summaryForCurrentSession()', $loader);
        self::assertStringNotContainsString('shieldx_toolbar_license_summary', $loader);
    }

    public function testDatabaseTableTransientUsesANewVersionAfterAnyOptionChange(): void
    {
        $GLOBALS['shieldx_test_options']['shieldx_audit_database_tables_cache_version'] = 3;
        $GLOBALS['shieldx_test_transients']['shieldx_audit_database_tables_cache'] = [
            'value' => ['wp_posts'],
            'expires' => time() + 60,
        ];
        $method = new \ReflectionMethod(Plugin::class, 'databaseTablesCacheKey');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $instanceProperty = new \ReflectionProperty(Plugin::class, 'instance');
        $cacheProperty = new \ReflectionProperty(Plugin::class, 'databaseTablesCache');
        if (PHP_VERSION_ID < 80100) {
            $instanceProperty->setAccessible(true);
            $cacheProperty->setAccessible(true);
        }
        $previousInstance = $instanceProperty->getValue();
        $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();
        $cacheProperty->setValue($plugin, ['wp_posts']);
        $instanceProperty->setValue(null, $plugin);

        try {
            self::assertSame('shieldx_audit_database_tables_cache_v3', $method->invoke(null));
            Plugin::invalidateDatabaseTablesCacheForOptionChange('shieldx_unrelated_option');

            self::assertSame(4, $GLOBALS['shieldx_test_options']['shieldx_audit_database_tables_cache_version']);
            self::assertSame('shieldx_audit_database_tables_cache_v4', $method->invoke(null));
            self::assertArrayNotHasKey('shieldx_audit_database_tables_cache', $GLOBALS['shieldx_test_transients']);
            self::assertNull($cacheProperty->getValue($plugin));
        } finally {
            $instanceProperty->setValue(null, $previousInstance);
        }
    }

    public function testInvalidationAfterReadingRebuiltOrSharedTables(): void
    {
        $type = new \ReflectionClass(Plugin::class);
        $plugin = $type->newInstanceWithoutConstructor();
        $instance = $type->getProperty('instance');
        $read = $type->getMethod('currentDatabaseTables');
        if (PHP_VERSION_ID < 80100) {
            $instance->setAccessible(true);
            $read->setAccessible(true);
        }
        $original = $instance->getValue();
        $db = $GLOBALS['wpdb'] ?? null;
        $key = 'shieldx_audit_database_tables_cache_version';
        try {
            $instance->setValue(null, $plugin);
            $GLOBALS['wpdb'] = new class {
                public $prefix = 'wp_';
                public function prepare($sql, $value) { return $sql; }
                public function get_col($sql) { return ['wp_posts']; }
            };
            $GLOBALS['shieldx_test_options'][$key] = 20;
            Plugin::invalidateDatabaseTablesCacheForOptionChange('first');
            self::assertSame(['wp_posts'], $read->invoke($plugin));
            Plugin::invalidateDatabaseTablesCacheForOptionChange('second');
            self::assertSame(22, get_option($key));
            set_transient('shieldx_audit_database_tables_cache_v22', ['wp_shared'], 60);
            self::assertSame(['wp_shared'], $read->invoke($plugin));
            Plugin::invalidateDatabaseTablesCacheForOptionChange('third');
            self::assertSame(23, get_option($key));
            self::assertSame(['wp_posts'], $read->invoke($plugin));
        } finally {
            $GLOBALS['wpdb'] = $db;
            $instance->setValue(null, $original);
        }
    }

    public function testDatabaseTableCacheInvalidationIgnoresItsOwnTransientsAndCoalescesOtherChanges(): void
    {
        $GLOBALS['shieldx_test_options']['shieldx_audit_database_tables_cache_version'] = 7;

        Plugin::invalidateDatabaseTablesCacheForOptionChange('_transient_shieldx_audit_database_tables_cache_v7');
        Plugin::invalidateDatabaseTablesCacheForOptionChange('_transient_timeout_shieldx_audit_database_tables_cache_v7');
        self::assertSame(7, $GLOBALS['shieldx_test_options']['shieldx_audit_database_tables_cache_version']);

        Plugin::invalidateDatabaseTablesCacheForOptionChange('shieldx_first_changed_option');
        Plugin::invalidateDatabaseTablesCacheForOptionChange('shieldx_second_changed_option');

        self::assertSame(8, $GLOBALS['shieldx_test_options']['shieldx_audit_database_tables_cache_version']);
    }

    public function testAddonRuntimeDiscoverySkipsDisplayOnlyHeaderCollection(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/AddonRegistry.php');
        $start = strpos($source, 'private function discoverLocalAddons(');
        $end = strpos($source, 'private function normalizeManifest(', (int) $start);
        $method = substr($source, (int) $start, (int) $end - (int) $start);

        self::assertStringContainsString('$this->moduleDefinitions(false)', $method);
    }

    public function testAdminAssetVersionsAvoidPerRequestContentHashing(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPageLoader.php');
        $start = strpos($source, 'private function assetVersion(');
        $end = strpos($source, 'private function assetPath(', (int) $start);
        $method = substr($source, (int) $start, (int) $end - (int) $start);

        self::assertStringNotContainsString('md5_file(', $method);
        self::assertStringContainsString('filemtime(', $method);
        self::assertStringContainsString('SHIELDX_VERSION', $method);
    }

    public function testSetupAddonPanelKeepsSpacingAfterSetupPanels(): void
    {
        $css = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/assets/css/admin.css');

        self::assertStringContainsString('.shieldx-setup-progress + .shieldx-addon-status', $css);
        self::assertStringContainsString('.shieldx-setup-modes ~ .shieldx-addon-status', $css);
    }

    public function testSetupModeReviewSeparatesManagedAndPreservedSettings(): void
    {
        $page = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');

        self::assertStringContainsString('$manager->preview((string) $mode)', $page);
        self::assertStringContainsString("__('Will change', 'xerotact-shield-x-security')", $page);
        self::assertStringContainsString("__('Will preserve', 'xerotact-shield-x-security')", $page);
        self::assertStringContainsString('shieldx-setup-mode-preview-group', $page);
        self::assertStringContainsString('shieldx-setup-mode-warnings', $page);
        self::assertStringContainsString('Setup leaves existing visitor history in place and does not include it in this restore point.', $page);
        self::assertStringContainsString('Normal retention, manual deletion, and privacy cleanup still apply.', $page);
        self::assertStringContainsString('If initial preparation fails, setup will not start.', $page);
        self::assertStringContainsString('If finalization is interrupted, review the setup status before retrying.', $page);
        self::assertStringContainsString('After setup, SHIELD-X uploads the finalized restore point to Google Drive when restore points are enabled.', $page);
        self::assertStringNotContainsString('uploads the restore point to Google Drive before applying setup', $page);
    }

    public function testProfilerUiDisclosesSamplingAndAuthenticatedCollection(): void
    {
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $plugin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');

        self::assertStringContainsString('Anonymous front-end GET requests are sampled', $admin);
        self::assertStringContainsString("__('Recorded visits'", $admin);
        self::assertStringContainsString("__('Recorded URLs'", $admin);
        self::assertStringNotContainsString("__('Recorded URL trails'", $admin);
        self::assertStringContainsString('$profilerSchemaWarning', $admin);
        self::assertStringContainsString('user_profiler_table_missing', $admin);
        self::assertStringContainsString('The User Profiler database table is missing.', $admin);
        self::assertStringContainsString("__('Visitor cookie lifetime'", $admin);
        self::assertStringContainsString("__('Anonymous GET sampling'", $admin);
        self::assertStringContainsString('authenticated front-end requests and non-GET requests are recorded at the full rate', $plugin);
        self::assertStringContainsString('Automated user agents are not filtered', $plugin);
        self::assertStringContainsString('referrer with its query string redacted', $plugin);
    }

    public function testOfficialPluginCompareRequiresAnExplicitTrustDecisionAndOffersGuardedEditing(): void
    {
        $admin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Admin/AdminPage.php');
        $plugin = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');
        $pluginFlowStart = strpos($admin, "if (\$pluginComparePath !== '') {");
        $pluginFlowEnd = strpos($admin, "\n        \$this->openPage('shield-x-scan'", (int) $pluginFlowStart);
        $pluginFlow = $pluginFlowStart === false || $pluginFlowEnd === false
            ? ''
            : substr($admin, (int) $pluginFlowStart, (int) $pluginFlowEnd - (int) $pluginFlowStart);

        self::assertStringNotContainsString('resolveVerifiedCoreFileIssues', $pluginFlow);
        self::assertStringContainsString("__('Trust current file', 'xerotact-shield-x-security')", $admin);
        self::assertStringContainsString("__('Keep untrusted', 'xerotact-shield-x-security')", $admin);
        self::assertStringContainsString('shieldx_save_compared_plugin_file', $admin);
        self::assertStringContainsString('name="replacement_content"', $admin);
        self::assertStringContainsString('name="expected_file_hash"', $admin);
        self::assertStringContainsString('saveComparedPluginFile', $admin);
        self::assertStringContainsString('ScannerRemediation::fromWordPress()->replaceCurrentTextFile(', $admin);
        self::assertStringContainsString("add_action('admin_post_shieldx_save_compared_plugin_file', [\$adminPage, 'saveComparedPluginFile']);", $plugin);
    }

    private function resetRegistryRuntime(): void
    {
        RequestCache::forget(AddonRegistry::class);
        foreach (['discovered', 'loaded', 'loadedSources'] as $propertyName) {
            $property = new \ReflectionProperty(AddonRegistry::class, $propertyName);
            if (PHP_VERSION_ID < 80100) {
                $property->setAccessible(true);
            }
            $property->setValue(null, $propertyName === 'discovered' ? false : []);
        }
    }

    private function resetDatabaseTablesCacheInvalidationState(): void
    {
        $class = new \ReflectionClass(Plugin::class);
        if (!$class->hasProperty('databaseTablesCacheInvalidatedThisRequest')) {
            return;
        }

        $property = $class->getProperty('databaseTablesCacheInvalidatedThisRequest');
        if (PHP_VERSION_ID < 80100) {
            $property->setAccessible(true);
        }
        $property->setValue(null, false);
    }
}
