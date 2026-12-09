<?php

declare(strict_types=1);

namespace ShieldXRecovery;

use ShieldX\Core\AddonRegistry;
use ShieldX\Core\EmailTemplate;
use ShieldX\Support\AdminFlashNotice;

defined('ABSPATH') || exit;

final class RecoveryPlugin
{
    public const ID = 'shieldx-recovery';
    public const PAGE = 'shield-x-recovery';
    private const NONCE_INSTALL = 'shieldx_recovery_install_layers';
    private const NONCE_UNINSTALL = 'shieldx_recovery_uninstall_layers';
    private const NONCE_FIX_AUTO_PREPEND = 'shieldx_recovery_fix_auto_prepend';
    private const NONCE_PREPARE = 'shieldx_recovery_prepare_candidate';
    private const NONCE_RESTORE = 'shieldx_recovery_approve_restore';
    private const NONCE_OPEN_ACTIVE_RESTORE = 'shieldx_recovery_open_active_restore';
    private const NONCE_CREATE_RESTORE_POINT = 'shieldx_recovery_create_restore_point';
    private const ROLLBACK_READY_EMAIL_LOCK_SECONDS = 300;
    private const FLASH_QUERY_KEYS = [
        'shieldx_recovery',
        'shieldx_recovery_error',
    ];

    /** @var self|null */
    private static $instance;

    /** @var bool */
    private $booted = false;

    public static function instance(): self
    {
        if (!self::$instance) {
            self::$instance = new self();
        }

        return self::$instance;
    }

    public function boot(): void
    {
        if ($this->booted) {
            return;
        }

        $this->booted = true;
        $this->addFilter('shieldx_addons', [$this, 'registerManifest']);
        $this->addFilter('shieldx_admin_submenus', [$this, 'registerSubmenu']);
        $this->addFilter('shieldx_admin_header_actions', [$this, 'registerHeaderAction'], 10, 3);
        $this->addFilter('shieldx_status_extensions', [$this, 'registerStatusExtension']);
        $this->addFilter('shieldx_notification_events', [$this, 'registerNotificationEvents']);
        $this->addAction('shieldx_pulse_run_completed', [$this, 'handlePulseRun'], 10, 3);
        $this->addAction('admin_post_shieldx_recovery_install_layers', [$this, 'installLayers']);
        $this->addAction('admin_post_shieldx_recovery_uninstall_layers', [$this, 'uninstallLayers']);
        $this->addAction('admin_post_shieldx_recovery_fix_auto_prepend_config', [$this, 'fixAutoPrependConfig']);
        $this->addAction('admin_post_shieldx_recovery_prepare_candidate', [$this, 'prepareCandidate']);
        $this->addAction('admin_post_shieldx_recovery_approve_restore', [$this, 'approveRestore']);
        $this->addAction('admin_post_shieldx_recovery_open_active_restore', [$this, 'openActiveRestore']);
        $this->addAction('admin_post_shieldx_recovery_create_restore_point', [$this, 'createRestorePoint']);
        $this->addAction('admin_post_shieldx_recovery_continue_restore_point', [$this, 'continueRestorePoint']);
        $this->addAction('admin_init', [$this, 'refreshInstalledRuntimeAfterUpdate'], 5);
        $this->addAction('shieldx_addon_activated', [$this, 'activate']);
        $this->addAction('shieldx_addon_deactivated', [$this, 'deactivate']);
        $this->addAction('shieldx_addon_uninstalled', [$this, 'uninstall']);
    }

    /**
     * @param array<int,array<string,mixed>> $addons
     * @return array<int,array<string,mixed>>
     */
    public function registerManifest(array $addons): array
    {
        $manifest = [
            'id' => self::ID,
            'name' => 'SHIELD-X Recovery',
            'version' => defined('SHIELDX_RECOVERY_VERSION') ? (string) SHIELDX_RECOVERY_VERSION : '2.0.101',
            'min_shieldx_version' => '1.0.1',
            'addon_api_version' => 1,
            'admin_page' => self::PAGE,
            'capability' => $this->capability(),
            'icon' => 'lifebelt',
            'status_provider' => [$this, 'statusSummary'],
        ];
        $manifest['signature'] = AddonRegistry::signManifest($manifest);
        $addons[] = $manifest;

        return $addons;
    }

    /**
     * @param array<int,array<string,mixed>> $submenus
     * @return array<int,array<string,mixed>>
     */
    public function registerSubmenu(array $submenus): array
    {
        $submenus[] = [
            'parent_slug' => 'shield-x',
            'page_title' => 'SHIELD-X Recovery',
            'menu_title' => 'Recovery',
            'capability' => $this->capability(),
            'menu_slug' => self::PAGE,
            'callback' => [$this, 'renderPage'],
            'position' => 59,
        ];

        return $submenus;
    }

    /**
     * @param array<int,array<string,mixed>> $actions
     * @param array<string,array<string,mixed>> $manifests
     * @return array<int,array<string,mixed>>
     */
    public function registerHeaderAction(array $actions, string $activePage, array $manifests): array
    {
        if (!isset($manifests[self::ID])) {
            return $actions;
        }

        $summary = $this->statusSummary();
        $actions[] = [
            'id' => self::ID,
            'label' => 'SHIELD-X Recovery',
            'href' => $this->adminUrl('admin.php?page=' . self::PAGE),
            'icon' => 'lifebelt',
            'active' => $activePage === self::PAGE,
            'warning' => (int) ($summary['open_candidates'] ?? 0) > 0 || !empty($summary['locked']) || !$this->restorePointState($summary)['has_restore_point'],
            'notice' => false,
            'priority' => 25,
            'screen_reader_text' => 'SHIELD-X Recovery',
        ];

        return $actions;
    }

    /**
     * @param array<string,array<string,mixed>> $extensions
     * @return array<string,array<string,mixed>>
     */
    public function registerStatusExtension(array $extensions): array
    {
        $extensions[self::ID] = $this->statusSummary();

        return $extensions;
    }

    /**
     * @param array<string,array<string,mixed>> $events
     * @return array<string,array<string,mixed>>
     */
    public function registerNotificationEvents(array $events): array
    {
        $events['recovery.candidate_prepared'] = [
            'label' => 'Recovery candidate prepared',
            'group' => 'SHIELD-X Recovery',
            'description' => 'Pulse detected a critical failure and Recovery prepared a manual rollback candidate.',
            'critical' => true,
            'noisy' => false,
            'profiles' => ['normal', 'extreme', 'panic'],
        ];
        $events['recovery.restore_applied'] = [
            'label' => 'Recovery restore applied',
            'group' => 'SHIELD-X Recovery',
            'description' => 'A Recovery candidate was manually approved and restored.',
            'critical' => true,
            'noisy' => false,
            'profiles' => ['normal', 'extreme', 'panic'],
        ];

        return $events;
    }

    /**
     * @return array<string,mixed>
     */
    public function statusSummary(): array
    {
        RecoveryCandidateService::fromWordPress()->syncIsolatedRestores();
        $summary = RecoveryRepository::fromWordPress()->summary();
        $dependency = $this->dependencyStatus();

        return array_merge($summary, [
            'locked' => !$dependency['ready'],
            'dependency_status' => $dependency,
            'last_run_at' => (string) ($summary['last_pulse_at'] ?? ''),
            'open_anomalies' => (int) ($summary['open_candidates'] ?? 0),
        ]);
    }

    public function activate(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) !== self::ID) {
            return;
        }

        RecoveryRepository::fromWordPress()->ensure();
    }

    public function deactivate(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) !== self::ID) {
            return;
        }

        // Runtime hooks stop when the module is disabled; vault data is preserved.
    }

    public function uninstall(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) !== self::ID) {
            return;
        }

        // Core uninstall must remove every Recovery-owned bridge, preload
        // block, and private vault even when the license is no longer active.
        RecoveryInstaller::fromWordPress()->uninstall(true, true);
        if (function_exists('delete_option')) {
            delete_option(RecoveryRepository::SETTINGS_OPTION);
        }
    }

    /**
     * @param array<string,mixed> $settings
     */
    public function handlePulseRun(array $results, array $state, array $settings): void
    {
        unset($results, $settings);
        if (!$this->dependencyStatus()['ready']) {
            return;
        }

        $result = RecoveryCandidateService::fromWordPress()->syncPulseState($state);
        if ((string) ($result['status'] ?? '') === 'candidate_prepared' && function_exists('do_action')) {
            $this->safeDoAction('shieldx_audit_event', 'critical', 'recovery.candidate_prepared', [
                'candidate_id' => (string) ($result['candidate']['candidate_id'] ?? ''),
                'restore_id' => (string) ($result['candidate']['restore_id'] ?? ''),
            ], ['time' => gmdate('c')]);
        }
        $this->sendRollbackReadyEmail($result);
    }

    public function installLayers(): void
    {
        $this->assertAdminAction(self::NONCE_INSTALL);
        $components = $this->postedArray('components');
        $pulseProfile = $this->pulseProfile();
        $installer = RecoveryInstaller::fromWordPress();
        $refresh = $installer->refreshInstalledLayers();
        if (empty($refresh['ok'])) {
            $this->redirect($refresh);
            return;
        }

        $result = $installer->install($components, $pulseProfile);
        if (!empty($result['ok']) && (string) ($refresh['status'] ?? '') === 'refreshed') {
            $result['message'] = 'Selected Recovery layers installed and existing Recovery runtime files refreshed.';
        }

        $this->redirect($result);
    }

    public function refreshInstalledRuntimeAfterUpdate(): void
    {
        if (!function_exists('get_option') || !function_exists('update_option')) {
            return;
        }
        if (function_exists('current_user_can') && !current_user_can($this->capability())) {
            return;
        }

        $settings = get_option(RecoveryRepository::SETTINGS_OPTION, []);
        if (!is_array($settings) || empty($settings['vault_dir'])) {
            return;
        }

        $version = defined('SHIELDX_RECOVERY_VERSION') ? (string) SHIELDX_RECOVERY_VERSION : '2.0.101';
        $installedVersion = isset($settings['runtime_version']) && is_scalar($settings['runtime_version'])
            ? trim((string) $settings['runtime_version'])
            : '';
        $installer = RecoveryInstaller::fromWordPress();
        if ($installedVersion !== '' && hash_equals($version, $installedVersion) && $installer->installedRuntimeCurrent()) {
            return;
        }

        $result = $installer->refreshInstalledLayers();
        if (
            empty($result['ok'])
            || (string) ($result['status'] ?? '') !== 'refreshed'
            || !$installer->installedRuntimeCurrent()
        ) {
            return;
        }

        $settings = get_option(RecoveryRepository::SETTINGS_OPTION, []);
        $settings = is_array($settings) ? $settings : [];
        $settings['runtime_version'] = $version;
        update_option(RecoveryRepository::SETTINGS_OPTION, $settings, false);
    }

    public function uninstallLayers(): void
    {
        $this->assertAdminAction(self::NONCE_UNINSTALL);
        $component = $this->postedText('component');
        $result = RecoveryInstaller::fromWordPress()->uninstallComponent($component, false);
        if (!empty($result['ok']) && $component === 'vault' && function_exists('delete_option')) {
            delete_option(RecoveryRepository::SETTINGS_OPTION);
        }

        $this->redirect($result);
    }

    public function fixAutoPrependConfig(): void
    {
        $this->assertAdminAction(self::NONCE_FIX_AUTO_PREPEND);
        $result = RecoveryInstaller::fromWordPress()->writeAutoPrependConfigLine();

        $this->redirect($result);
    }

    public function prepareCandidate(): void
    {
        $this->assertAdminAction(self::NONCE_PREPARE);
        $result = RecoveryCandidateService::fromWordPress()->prepareFromPulse();
        $this->sendRollbackReadyEmail($result);

        $this->redirect($result);
    }

    public function approveRestore(): void
    {
        $this->assertAdminAction(self::NONCE_RESTORE);
        $candidateId = $this->postedText('candidate_id');
        $password = $this->postedSecret('current_admin_password');
        try {
            if ($this->rollbackPasswordLocked()) {
                $this->wipeSecret($password);
                $this->redirect(['ok' => false, 'message' => 'Too many failed password attempts. Try again in 5 minutes.']);
            }

            if (!$this->verifyCurrentAdminPassword($password)) {
                $this->recordRollbackPasswordFailure();
                $this->wipeSecret($password);
                $this->redirect(['ok' => false, 'message' => 'Current admin password did not match.']);
            }

            $this->clearRollbackPasswordFailures();
            $this->wipeSecret($password);
            $this->prepareLongAction();
            $result = RecoveryCandidateService::fromWordPress()->startApprovedRestore(
                $candidateId,
                function_exists('get_current_user_id') ? (int) get_current_user_id() : 0
            );

            if (!empty($result['ok']) && (string) ($result['status'] ?? '') === 'running') {
                $this->renderIsolatedRestoreHandoff($result);
            }

            $this->redirect($result);
        } finally {
            $this->wipeSecret($password);
        }
    }

    public function openActiveRestore(): void
    {
        $this->assertAdminAction(self::NONCE_OPEN_ACTIVE_RESTORE);
        $candidateId = $this->postedText('candidate_id');
        $password = $this->postedSecret('current_admin_password');
        try {
            if ($this->rollbackPasswordLocked()) {
                $this->wipeSecret($password);
                $this->redirect(['ok' => false, 'message' => 'Too many failed password attempts. Try again in 5 minutes.']);
            }

            if (!$this->verifyCurrentAdminPassword($password)) {
                $this->recordRollbackPasswordFailure();
                $this->wipeSecret($password);
                $this->redirect(['ok' => false, 'message' => 'Current admin password did not match.']);
            }

            $this->clearRollbackPasswordFailures();
            $this->wipeSecret($password);
            $result = RecoveryCandidateService::fromWordPress()->openActiveRestore(
                $candidateId,
                function_exists('get_current_user_id') ? (int) get_current_user_id() : 0
            );

            if (!empty($result['ok']) && (string) ($result['browser_token'] ?? '') !== '') {
                $this->renderIsolatedRestoreHandoff($result);
            }

            $this->redirect($result);
        } finally {
            $this->wipeSecret($password);
        }
    }

    /**
     * @param array<string,mixed> $result
     */
    private function renderIsolatedRestoreHandoff(array $result): void
    {
        $gatewayUrl = (string) ($result['gateway_url'] ?? '');
        $jobId = (string) ($result['job_id'] ?? '');
        $browserToken = (string) ($result['browser_token'] ?? '');
        if ($gatewayUrl === '' || $jobId === '' || $browserToken === '') {
            return;
        }

        if (headers_sent()) {
            throw new \RuntimeException('The isolated Recovery handoff could not set its protected browser credential.');
        }

        $gatewayPath = function_exists('wp_parse_url')
            ? (string) wp_parse_url($gatewayUrl, PHP_URL_PATH)
            : (string) parse_url($gatewayUrl, PHP_URL_PATH);
        if ($gatewayPath === '' || $gatewayPath[0] !== '/') {
            throw new \RuntimeException('The isolated Recovery gateway path is invalid.');
        }

        $gatewayScheme = function_exists('wp_parse_url')
            ? (string) wp_parse_url($gatewayUrl, PHP_URL_SCHEME)
            : (string) parse_url($gatewayUrl, PHP_URL_SCHEME);
        $secure = strtolower($gatewayScheme) === 'https';
        if (!setcookie('shieldx_restore_session', $browserToken, [
            'expires' => time() + 900,
            'path' => $gatewayPath,
            'secure' => $secure,
            'httponly' => true,
            'samesite' => 'Strict',
        ])) {
            throw new \RuntimeException('The isolated Recovery handoff credential could not be protected.');
        }

        if (function_exists('nocache_headers')) {
            nocache_headers();
        }
        header('Referrer-Policy: no-referrer');
        $handoffUrl = add_query_arg([
            'restore_action' => 'open',
            'job_id' => $jobId,
        ], $gatewayUrl);
        if (!wp_safe_redirect($handoffUrl, 303, 'SHIELD-X')) {
            throw new \RuntimeException('The isolated Recovery gateway redirect was rejected.');
        }
        exit;
    }

    public function createRestorePoint(): void
    {
        $this->assertAdminAction(self::NONCE_CREATE_RESTORE_POINT);

        if (!class_exists('\\ShieldX\\Maintenance\\RestorePointManager')) {
            $this->progressiveFailure('SHIELD-X restore point manager is not available.');
        }

        $this->prepareLongAction();
        $result = \ShieldX\Maintenance\RestorePointManager::fromWordPress()->startProgressiveCreate(
            'recovery_initial_baseline',
            [],
            function_exists('get_current_user_id') ? (int) get_current_user_id() : 0,
            true
        );
        $restoreId = (string) ($result['restore_id'] ?? '');
        if (empty($result['ok']) || (string) ($result['status'] ?? '') === 'failed' || $restoreId === '') {
            $this->progressiveFailure((string) ($result['message'] ?? 'Recovery restore point could not be started.'), $result);
        }

        $payload = [
            'ok' => true,
            'status' => (string) ($result['status'] ?? 'running'),
            'scan_id' => $restoreId,
            'progress' => $this->restorePointProgressPayload($result),
            'next_url' => $this->continueRestorePointUrl($restoreId, $this->isProgressiveAjax()),
        ];

        $this->progressiveRespond($payload, $payload['next_url']);
    }

    public function continueRestorePoint(): void
    {
        $restoreId = strtolower($this->requestText('restore_id'));
        if ($restoreId === '' || preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) !== 1) {
            $this->progressiveFailure('The Recovery restore point session is invalid.', [], 400);
        }

        $this->assertAdminAction('shieldx_recovery_continue_restore_point_' . $restoreId);

        if (!class_exists('\\ShieldX\\Maintenance\\RestorePointManager')) {
            $this->progressiveFailure('SHIELD-X restore point manager is not available.');
        }

        $this->prepareLongAction();
        $result = \ShieldX\Maintenance\RestorePointManager::fromWordPress()->runProgressiveCreateBatch($restoreId);
        $status = (string) ($result['status'] ?? 'failed');

        if ($status === 'completed') {
            $this->markLatestRestorePointFromPulse();
            $payload = [
                'ok' => true,
                'status' => 'completed',
                'scan_id' => $restoreId,
                'progress' => $this->restorePointProgressPayload($result),
                'redirect_url' => $this->adminUrl('admin.php?page=' . self::PAGE . '&shieldx_recovery=' . AdminFlashNotice::flag('shieldx_recovery', 'Recovery restore point created.')),
            ];
            $this->progressiveRespond($payload, $payload['redirect_url']);
        }

        if ($status === 'failed') {
            $this->progressiveFailure((string) ($result['message'] ?? 'Recovery restore point failed.'), $result);
        }

        $payload = [
            'ok' => true,
            'status' => 'running',
            'scan_id' => $restoreId,
            'progress' => $this->restorePointProgressPayload($result),
            'next_url' => $this->continueRestorePointUrl($restoreId, $this->isProgressiveAjax()),
        ];

        $this->progressiveRespond($payload, $payload['next_url']);
    }

    public function renderPage(): void
    {
        if (function_exists('current_user_can') && !current_user_can($this->capability())) {
            wp_die('You do not have permission to manage SHIELD-X Recovery.');
        }

        $dependency = $this->dependencyStatus();
        $repository = RecoveryRepository::fromWordPress();
        $state = $repository->readState();
        $summary = $this->statusSummary();
        $restorePointState = $this->restorePointState($summary);
        $installer = RecoveryInstaller::fromWordPress();
        $install = $installer->status();
        $installable = empty($install['vault_ready'])
            || empty($install['runner_installed'])
            || empty($install['isolated_engine_installed'])
            || empty($install['gateway_installed'])
            || empty($install['early_waf_installed'])
            || empty($install['mu_installed']);
        $notice = $this->requestText('shieldx_recovery');
        $error = $this->requestText('shieldx_recovery_error');
        $feedback = $this->normalizedFeedback($notice, $error, $state, $restorePointState);
        $notice = $feedback['notice'];
        $error = $feedback['error'];
        ?>
        <div class="wrap shieldx-admin shieldx-recovery-page" data-shieldx-admin data-shieldx-toast-query-keys="<?php echo esc_attr((string) wp_json_encode(['shieldx_recovery', 'shieldx_recovery_error'])); ?>">
            <header class="shieldx-header">
                <div>
                    <span class="shieldx-kicker"><?php echo esc_html('Disaster recovery'); ?></span>
                    <h1 class="shieldx-title-row">
                        <span><?php echo esc_html('SHIELD-X Recovery'); ?></span>
                        <span class="<?php echo esc_attr('shieldx-status-pill shieldx-status-pill--' . (!empty($dependency['ready']) ? 'good' : 'warn')); ?>">
                            <?php echo esc_html(!empty($dependency['ready']) ? 'Ready' : 'Locked'); ?>
                        </span>
                    </h1>
                    <p><?php echo esc_html('Prepares manual rollback candidates from Pulse signals and installs optional out-of-webroot recovery layers.'); ?></p>
                </div>
                <div class="shieldx-header-meta">
                    <a class="shieldx-header-button shieldx-header-button--icon" href="<?php echo esc_url($this->adminUrl('admin.php?page=shield-x')); ?>" title="<?php echo esc_attr('Back to Overview'); ?>">
                        <span class="dashicons dashicons-arrow-left-alt2" aria-hidden="true"></span>
                        <span class="shieldx-screen-reader-text"><?php echo esc_html('Back to Overview'); ?></span>
                    </a>
                </div>
            </header>

            <?php if ($notice !== '') : ?>
                <div class="notice notice-success is-dismissible"><p><?php echo esc_html($this->noticeText($notice)); ?></p></div>
            <?php endif; ?>
            <?php if ($error !== '') : ?>
                <div class="notice notice-error is-dismissible"><p><?php echo esc_html($error); ?></p></div>
            <?php endif; ?>
            <?php if (empty($dependency['ready'])) : ?>
                <div class="notice notice-warning">
                    <p><strong><?php echo esc_html('Recovery is locked.'); ?></strong> <?php echo esc_html((string) ($dependency['message'] ?? 'Activate SHIELD-X and Pulse first.')); ?></p>
                </div>
            <?php endif; ?>

            <section class="shieldx-metrics" aria-label="<?php echo esc_attr('Recovery summary'); ?>">
                <?php $this->metric('Vault', !empty($summary['vault_ready']) ? 'Ready' : 'Not installed', !empty($summary['vault_ready']) ? 'good' : 'warn'); ?>
                <?php $this->metric('Known good', (string) ($summary['known_good_restore_id'] ?? '') !== '' ? (string) $summary['known_good_restore_id'] : 'None', (string) ($summary['known_good_restore_id'] ?? '') !== '' ? 'good' : 'warn'); ?>
                <?php $this->metric('Candidates', (string) (int) ($summary['open_candidates'] ?? 0), (int) ($summary['open_candidates'] ?? 0) > 0 ? 'warn' : 'info'); ?>
                <?php $this->metric('CLI token', !empty($summary['token_ready']) ? 'Generated' : 'Missing', !empty($summary['token_ready']) ? 'good' : 'warn'); ?>
            </section>

            <?php $this->renderRestorePointRequirement($restorePointState, $dependency); ?>

            <section class="shieldx-grid shieldx-grid--two">
                <article class="shieldx-panel shieldx-panel--full shieldx-recovery-installer-panel">
                    <div class="shieldx-section-title">
                        <div>
                            <span class="shieldx-kicker"><?php echo esc_html('Guided installer'); ?></span>
                            <h2><?php echo esc_html('Recovery layers'); ?></h2>
                        </div>
                    </div>
                    <form method="post" action="<?php echo esc_url($this->adminUrl('admin-post.php')); ?>" class="shieldx-settings-form shieldx-recovery-installer-form">
                        <?php $this->nonceField(self::NONCE_INSTALL); ?>
                        <input type="hidden" name="action" value="shieldx_recovery_install_layers">
                        <?php $this->renderLayerOption('vault', 'Recovery vault above WordPress root', !empty($install['vault_ready']), true); ?>
                        <?php $this->renderLayerOption('runner', 'Independent PHP CLI runner', !empty($install['runner_installed']), true); ?>
                        <?php $this->renderLayerOption(
                            'gateway',
                            'Standalone browser restore controller',
                            !empty($install['gateway_installed']) && !empty($install['isolated_engine_installed']),
                            true
                        ); ?>
                        <?php $this->renderLayerOption(
                            'early_waf',
                            'Early WAF auto_prepend_file helper',
                            !empty($install['early_waf_installed']),
                            false,
                            !empty($install['early_waf_installed']) ? (string) ($install['early_waf_config_label'] ?? 'Line not found') : 'Available',
                            !empty($install['early_waf_config_fix_available'])
                        ); ?>
                        <?php $this->renderLayerOption('mu', 'MU recovery bridge', !empty($install['mu_installed']), false); ?>
                        <?php $this->submitButton($installable ? 'Install selected layers' : 'All layers installed', !$installable); ?>
                    </form>
                    <?php $this->renderAutoPrependFixForm($install); ?>
                    <?php $this->renderAutoPrependManualFallback($install); ?>
                    <?php $this->renderLayerUninstallForms($install); ?>
                    <?php $autoPrependLine = (string) (($install['early_waf_config_method'] ?? '') === 'htaccess' ? ($install['htaccess_line'] ?? '') : ($install['user_ini_line'] ?? '')); ?>
                    <dl class="shieldx-detail-list shieldx-recovery-details">
                        <?php $this->detail('Vault path', (string) ($install['vault_dir'] ?? '')); ?>
                        <?php $this->detail('CLI command', (string) ($install['cli_command'] ?? '')); ?>
                        <?php $this->detail('auto_prepend line', $autoPrependLine); ?>
                        <?php $this->detail('auto_prepend status', (string) ($install['early_waf_config_message'] ?? (!empty($install['early_waf_active']) ? 'Active' : 'Not active'))); ?>
                        <?php $this->detail('Config method', (string) ($install['early_waf_config_method_label'] ?? 'Auto-detect')); ?>
                        <?php $this->detail('Config file checked', (string) ($install['early_waf_config_file_path'] ?? '')); ?>
                        <?php $this->detail('PHP configured value', (string) ($install['early_waf_configured_value'] ?? '') !== '' ? (string) $install['early_waf_configured_value'] : 'Not configured'); ?>
                        <?php $this->detail('Early WAF heartbeat', (string) ($install['early_waf_last_heartbeat_at'] ?? '') !== '' ? (string) $install['early_waf_last_heartbeat_at'] : 'Not seen yet'); ?>
                    </dl>
                </article>

                <article class="shieldx-panel shieldx-panel--full">
                    <div class="shieldx-section-title">
                        <div>
                            <span class="shieldx-kicker"><?php echo esc_html('Manual recovery'); ?></span>
                            <h2><?php echo esc_html('Rollback candidates'); ?></h2>
                        </div>
                    </div>
                    <form method="post" action="<?php echo esc_url($this->adminUrl('admin-post.php')); ?>">
                        <?php $this->nonceField(self::NONCE_PREPARE); ?>
                        <input type="hidden" name="action" value="shieldx_recovery_prepare_candidate">
                        <button type="submit" class="button button-primary" <?php disabled(empty($dependency['ready'])); ?>><?php echo esc_html('Prepare from Pulse'); ?></button>
                    </form>
                    <?php $this->renderCandidates($state, $restorePointState); ?>
                </article>
            </section>
            <?php $this->renderProgressModal(); ?>
        </div>
        <?php
    }

    /**
     * @return array<string,mixed>
     */
    private function dependencyStatus(): array
    {
        $licenseReady = true;
        if (class_exists('\\ShieldX\\Licensing\\LicenseManager')) {
            $summary = \ShieldX\Licensing\LicenseManager::fromWordPress()->summaryForCurrentSession();
            $status = \ShieldX\Licensing\LicenseSettings::sanitizeStatus((string) ($summary['status'] ?? 'inactive'));
            $licenseReady = $status === \ShieldX\Licensing\LicenseSettings::STATUS_ACTIVE;
        } elseif (class_exists('\\ShieldX\\Licensing\\LicenseSettings')) {
            $summary = \ShieldX\Licensing\LicenseSettings::fromWordPress()->summary();
            $status = \ShieldX\Licensing\LicenseSettings::sanitizeStatus((string) ($summary['status'] ?? 'inactive'));
            $licenseReady = $status === \ShieldX\Licensing\LicenseSettings::STATUS_ACTIVE;
        }

        if (!$licenseReady) {
            return ['ready' => false, 'message' => 'Activate SHIELD-X before enabling Recovery.'];
        }

        if (!class_exists('\\ShieldXPulse\\PulseRepository')) {
            return ['ready' => false, 'message' => 'Install and enable SHIELD-X Pulse before Recovery can prepare candidates.'];
        }

        return ['ready' => true, 'message' => 'Recovery dependencies are ready.'];
    }

    /**
     * @return array<string,mixed>
     */
    private function pulseProfile(): array
    {
        if (!class_exists('\\ShieldXPulse\\PulseRepository')) {
            return [];
        }

        $state = \ShieldXPulse\PulseRepository::fromWordPress()->readState();

        return [
            'last_run_at' => (string) ($state['last_run_at'] ?? ''),
            'last_status' => (string) ($state['last_status'] ?? ''),
        ];
    }

    /**
     * @param array<string,mixed> $summary
     * @return array{has_restore_point:bool,has_known_good:bool,latest_restore_id:string,known_good_restore_id:string,manager_available:bool}
     */
    private function restorePointState(array $summary = []): array
    {
        $knownGood = (string) ($summary['known_good_restore_id'] ?? '');
        $latest = '';
        $available = class_exists('\\ShieldX\\Maintenance\\RestorePointManager');
        if ($available) {
            $items = \ShieldX\Maintenance\RestorePointManager::fromWordPress()->recent(1);
            $first = isset($items[0]) && is_array($items[0]) ? $items[0] : [];
            $latest = (string) ($first['restore_id'] ?? '');
        }

        return [
            'has_restore_point' => $latest !== '' || $knownGood !== '',
            'has_known_good' => $knownGood !== '',
            'latest_restore_id' => $latest,
            'known_good_restore_id' => $knownGood,
            'manager_available' => $available,
        ];
    }

    /**
     * @param array{has_restore_point:bool,has_known_good:bool,latest_restore_id:string,known_good_restore_id:string,manager_available:bool} $restorePoint
     * @param array<string,mixed> $dependency
     */
    private function renderRestorePointRequirement(array $restorePoint, array $dependency): void
    {
        $stateClass = !empty($restorePoint['has_known_good']) ? 'is-ready' : (!empty($restorePoint['has_restore_point']) ? 'needs-pulse' : 'needs-attention');
        echo '<section id="shieldx-recovery-restore-point-required" class="' . esc_attr('shieldx-recovery-baseline ' . $stateClass) . '">';
        if (!empty($restorePoint['has_known_good'])) {
            $label = (string) ($restorePoint['known_good_restore_id'] !== '' ? $restorePoint['known_good_restore_id'] : $restorePoint['latest_restore_id']);
            echo '<div><span class="shieldx-kicker">' . esc_html('Recovery baseline') . '</span><h2>' . esc_html('Known-good restore point ready') . '</h2>';
            echo '<p>' . esc_html('Recovery has a clean restore point baseline and can prepare rollback candidates when Pulse detects a failure.') . '</p></div>';
            echo '<code>' . esc_html($label !== '' ? $label : 'available') . '</code>';
            echo '</section>';
            return;
        }
        if (!empty($restorePoint['has_restore_point'])) {
            $label = (string) ($restorePoint['latest_restore_id'] !== '' ? $restorePoint['latest_restore_id'] : $restorePoint['known_good_restore_id']);
            echo '<div><span class="shieldx-kicker">' . esc_html('Recovery baseline') . '</span><h2>' . esc_html('Restore point created, waiting for clean Pulse') . '</h2>';
            echo '<p>' . esc_html('A restore point exists, but Pulse still has an open signal. Resolve or accept the Pulse signal, then run Pulse again so Recovery can mark a known-good baseline.') . '</p></div>';
            echo '<code>' . esc_html($label !== '' ? $label : 'available') . '</code>';
            echo '</section>';
            return;
        }

        echo '<div><span class="shieldx-kicker">' . esc_html('Action needed') . '</span><h2>' . esc_html('Create the first Recovery restore point') . '</h2>';
        echo '<p>' . esc_html('Recovery cannot prepare rollback candidates until at least one restore point exists. Create it here, then Pulse can mark a clean run as known-good.') . '</p></div>';
        $this->renderCreateRestorePointForm('baseline', empty($dependency['ready']) || empty($restorePoint['manager_available']));
        echo '</section>';
    }

    /**
     * @param array<string,mixed> $state
     * @param array{has_restore_point:bool,has_known_good:bool,latest_restore_id:string,known_good_restore_id:string,manager_available:bool} $restorePoint
     */
    private function renderCandidates(array $state, array $restorePoint = []): void
    {
        $candidates = isset($state['candidates']) && is_array($state['candidates']) ? array_reverse($state['candidates']) : [];
        if ($candidates === []) {
            $this->renderCandidateEmptyState($state, $restorePoint);
            return;
        }

        echo '<div class="shieldx-rule-table-wrap"><table class="widefat striped"><thead><tr>';
        foreach (['Candidate', 'Restore point', 'Status', 'Reason', 'Action'] as $head) {
            echo '<th>' . esc_html($head) . '</th>';
        }
        echo '</tr></thead><tbody>';
        foreach ($candidates as $candidate) {
            if (!is_array($candidate)) {
                continue;
            }
            $id = (string) ($candidate['candidate_id'] ?? '');
            echo '<tr>';
            echo '<td><code>' . esc_html($id) . '</code><br><span class="shieldx-muted">' . esc_html((string) ($candidate['created_at'] ?? '')) . '</span></td>';
            echo '<td><code>' . esc_html((string) ($candidate['restore_id'] ?? '')) . '</code></td>';
            echo '<td>' . esc_html((string) ($candidate['status'] ?? 'prepared')) . '</td>';
            echo '<td>';
            $failureSummaries = $this->candidateFailureSummaries($candidate);
            foreach ($failureSummaries as $index => $failureSummary) {
                if ($index > 0) {
                    echo '<br>';
                }
                echo '<span class="shieldx-muted">' . esc_html($failureSummary) . '</span>';
            }
            echo '</td>';
            echo '<td>';
            $candidateActions = [];
            if (function_exists('apply_filters')) {
                $filtered = apply_filters('shieldx_recovery_candidate_actions', $candidateActions, $candidate, 'recovery_candidate');
                $candidateActions = is_array($filtered) ? $filtered : $candidateActions;
            }
            foreach ($candidateActions as $candidateAction) {
                if (!is_array($candidateAction) || empty($candidateAction['url']) || empty($candidateAction['label'])) {
                    continue;
                }
                echo '<a class="' . esc_attr((string) ($candidateAction['class'] ?? 'button button-small')) . '" href="' . esc_url((string) $candidateAction['url']) . '">' . esc_html((string) $candidateAction['label']) . '</a>';
            }
            if ((string) ($candidate['status'] ?? '') === 'prepared') {
                echo '<form method="post" action="' . esc_url($this->adminUrl('admin-post.php')) . '" class="shieldx-inline-action-form">';
                $this->nonceField(self::NONCE_RESTORE);
                echo '<input type="hidden" name="action" value="shieldx_recovery_approve_restore">';
                echo '<input type="hidden" name="candidate_id" value="' . esc_attr($id) . '">';
                echo '<input type="password" name="current_admin_password" value="" autocomplete="current-password" placeholder="' . esc_attr('Current admin password') . '" aria-label="' . esc_attr('Current admin password') . '">';
                echo '<button type="submit" class="button button-small shieldx-button-warning">' . esc_html('Rollback') . '</button>';
                echo '</form>';
            } elseif ((string) ($candidate['status'] ?? '') === 'restoring') {
                echo '<form method="post" action="' . esc_url($this->adminUrl('admin-post.php')) . '" class="shieldx-inline-action-form">';
                $this->nonceField(self::NONCE_OPEN_ACTIVE_RESTORE);
                echo '<input type="hidden" name="action" value="shieldx_recovery_open_active_restore">';
                echo '<input type="hidden" name="candidate_id" value="' . esc_attr($id) . '">';
                echo '<input type="password" name="current_admin_password" value="" autocomplete="current-password" placeholder="' . esc_attr('Current admin password') . '" aria-label="' . esc_attr('Current admin password') . '">';
                echo '<button type="submit" class="button button-small button-primary">' . esc_html('Open active restore') . '</button>';
                echo '<span class="shieldx-muted">' . esc_html('Re-authentication replaces the existing Recovery controller session.') . '</span>';
                echo '</form>';
            } else {
                echo '<span class="shieldx-muted">' . esc_html('No action') . '</span>';
            }
            echo '</td></tr>';
        }
        echo '</tbody></table></div>';
    }

    /**
     * @param array<string,mixed> $state
     * @param array{has_restore_point?:bool,has_known_good?:bool,latest_restore_id?:string,known_good_restore_id?:string,manager_available?:bool} $restorePoint
     */
    private function renderCandidateEmptyState(array $state, array $restorePoint = []): void
    {
        echo '<div class="shieldx-recovery-candidate-empty">';
        echo '<p class="shieldx-empty">' . esc_html($this->candidateEmptyMessage($state, $restorePoint)) . '</p>';
        echo '</div>';
    }

    private function renderCreateRestorePointForm(string $context, bool $disabled): void
    {
        $formId = 'shieldx-recovery-create-restore-point-' . (string) preg_replace('/[^a-z0-9_-]/i', '', $context);
        echo '<form id="' . esc_attr($formId) . '" method="post" action="' . esc_url($this->adminUrl('admin-post.php')) . '" class="shieldx-recovery-create-restore-form" data-shieldx-backup-progress-form data-shieldx-progress-poll-delay="150" data-shieldx-progress-refresh-selector="#shieldx-recovery-restore-point-required" data-shieldx-progress-refresh-url="' . esc_url($this->adminUrl('admin.php?page=' . self::PAGE)) . '" data-shieldx-progress-running-title="' . esc_attr('Creating Recovery restore point') . '" data-shieldx-progress-running-intro="' . esc_attr('SHIELD-X is creating a restore point in small batches without leaving Recovery.') . '" data-shieldx-progress-complete-title="' . esc_attr('Recovery restore point ready') . '" data-shieldx-progress-complete-intro="' . esc_attr('The restore point was created. Recovery can use it after Pulse confirms a clean state.') . '" data-shieldx-progress-result-label="' . esc_attr('Back to Recovery') . '">';
        $this->nonceField(self::NONCE_CREATE_RESTORE_POINT);
        echo '<input type="hidden" name="action" value="shieldx_recovery_create_restore_point">';
        echo '<button type="submit" class="button button-primary" data-shieldx-backup-progress-button data-running-label="' . esc_attr('Creating restore point...') . '"' . ($disabled ? ' disabled' : '') . '>' . esc_html('Create restore point') . '</button>';
        echo '</form>';
    }

    /**
     * @param array<string,mixed> $install
     */
    private function renderAutoPrependFixForm(array $install): void
    {
        if (empty($install['early_waf_config_fix_available'])) {
            return;
        }

        echo '<form id="' . esc_attr($this->autoPrependFixFormId()) . '" method="post" action="' . esc_url($this->adminUrl('admin-post.php')) . '" class="shieldx-hidden-form shieldx-recovery-auto-prepend-fix">';
        $this->nonceField(self::NONCE_FIX_AUTO_PREPEND);
        echo '<input type="hidden" name="action" value="shieldx_recovery_fix_auto_prepend_config">';
        echo '</form>';
    }

    /**
     * A site can deliberately block loopback HTTP or redirect it through an
     * external edge. In that case automatic probing must stay fail-closed, but
     * the administrator still needs a safe host-side route to finish setup.
     *
     * @param array<string,mixed> $install
     */
    private function renderAutoPrependManualFallback(array $install): void
    {
        if (empty($install['early_waf_installed']) || !empty($install['early_waf_active'])) {
            return;
        }

        $path = (string) ($install['manual_auto_prepend_path'] ?? '');
        $block = (string) ($install['manual_auto_prepend_block'] ?? '');
        $command = (string) ($install['cli_command'] ?? '');
        if ($path === '' || $block === '') {
            return;
        }

        echo '<div class="notice notice-info shieldx-recovery-manual-auto-prepend">';
        echo '<p><strong>' . esc_html('Loopback fallback') . '</strong> ' . esc_html('If the safe loopback probe is blocked or redirected by your host, SHIELD-X leaves PHP configuration unchanged. An administrator with host access can add this exact managed block manually, then verify the Recovery vault from the host shell.') . '</p>';
        echo '<p><strong>' . esc_html('Target file') . ':</strong> <code>' . esc_html($path) . '</code></p>';
        echo '<pre><code>' . esc_html($block) . '</code></pre>';
        if ($command !== '') {
            echo '<p><strong>' . esc_html('CLI check') . ':</strong> <code>' . esc_html($command) . '</code></p>';
        }
        echo '</div>';
    }

    /**
     * @param array<string,mixed> $state
     * @param array{has_restore_point?:bool,has_known_good?:bool,latest_restore_id?:string,known_good_restore_id?:string,manager_available?:bool} $restorePoint
     */
    private function candidateEmptyMessage(array $state, array $restorePoint = []): string
    {
        $status = (string) ($state['last_status'] ?? '');
        if ($status === 'recovery_needed_no_restore_point') {
            if (!empty($restorePoint['has_restore_point']) && empty($restorePoint['has_known_good'])) {
                return 'A restore point exists, but it is not known-good yet. Resolve or accept the open Pulse signal, then run Pulse again before preparing rollback candidates.';
            }

            return 'Pulse found a recovery-worthy signal, but no known-good restore point is available yet.';
        }

        if ($status === 'no_recovery_needed' || $status === 'healthy') {
            return 'No recovery candidate needed right now.';
        }

        return 'No recovery candidates prepared yet.';
    }

    private function renderProgressModal(): void
    {
        ?>
        <div
            class="shieldx-scan-modal"
            data-shieldx-scan-modal
            data-running-title="<?php echo esc_attr('Creating Recovery restore point'); ?>"
            data-running-intro="<?php echo esc_attr('SHIELD-X is creating a restore point in small batches.'); ?>"
            data-complete-title="<?php echo esc_attr('Recovery restore point ready'); ?>"
            data-complete-intro="<?php echo esc_attr('The restore point finished.'); ?>"
            data-failed-title="<?php echo esc_attr('Restore point stopped'); ?>"
            data-failed-intro="<?php echo esc_attr('SHIELD-X could not finish the Recovery restore point.'); ?>"
            data-result-label="<?php echo esc_attr('Back to Recovery'); ?>"
            data-back-label="<?php echo esc_attr('Back to Recovery'); ?>"
            data-default-scope="<?php echo esc_attr('Recovery restore point'); ?>"
            data-request-error="<?php echo esc_attr('Restore point request failed.'); ?>"
            data-json-error="<?php echo esc_attr('SHIELD-X expected a JSON restore point response.'); ?>"
            data-timeout-error="<?php echo esc_attr('Restore point took too long. Please try again.'); ?>"
            data-failure-title="<?php echo esc_attr('Failed step'); ?>"
            data-failure-title-plural="<?php echo esc_attr('Failed steps'); ?>"
            hidden
        >
            <div class="shieldx-scan-modal-backdrop" data-shieldx-scan-modal-hide></div>
            <section class="shieldx-scan-modal-card" role="dialog" aria-modal="true" aria-labelledby="shieldx-scan-modal-title" aria-describedby="shieldx-scan-modal-intro">
                <button type="button" class="shieldx-modal-close" data-shieldx-scan-modal-hide aria-label="<?php echo esc_attr('Hide restore point progress'); ?>">
                    <span aria-hidden="true">&times;</span>
                </button>
                <h2 id="shieldx-scan-modal-title" data-shieldx-scan-modal-title><?php echo esc_html('Creating Recovery restore point'); ?></h2>
                <p id="shieldx-scan-modal-intro" class="shieldx-muted" data-shieldx-scan-modal-intro><?php echo esc_html('SHIELD-X is creating a restore point in small batches.'); ?></p>
                <p class="shieldx-scan-modal-stage" data-shieldx-scan-modal-stage hidden></p>
                <div class="shieldx-scan-modal-bar" role="progressbar" aria-label="<?php echo esc_attr('Restore point progress'); ?>" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" data-shieldx-scan-modal-progressbar>
                    <span data-shieldx-scan-modal-fill></span>
                </div>
                <div class="shieldx-scan-modal-meta">
                    <span><small data-shieldx-scan-modal-percent-label><?php echo esc_html('Progress'); ?></small><strong data-shieldx-scan-modal-percent>0%</strong></span>
                    <span><small data-shieldx-scan-modal-files-label><?php echo esc_html('Files'); ?></small><strong data-shieldx-scan-modal-files>0 / 0</strong></span>
                    <span><small data-shieldx-scan-modal-batches-label><?php echo esc_html('Captured'); ?></small><strong data-shieldx-scan-modal-batches>0</strong></span>
                </div>
                <p class="shieldx-scan-modal-scope" data-shieldx-scan-modal-scope><?php echo esc_html('Recovery restore point'); ?></p>
                <div class="shieldx-scan-modal-details" data-shieldx-scan-modal-details hidden></div>
                <p class="shieldx-scan-modal-error" data-shieldx-scan-modal-error hidden></p>
                <div class="shieldx-modal-actions">
                    <a class="button button-primary" href="#" data-shieldx-scan-modal-result hidden><?php echo esc_html('Back to Recovery'); ?></a>
                    <a class="button" href="#" data-shieldx-scan-modal-continue><?php echo esc_html('Continue now'); ?></a>
                    <button type="button" class="button" data-shieldx-scan-modal-hide><?php echo esc_html('Hide'); ?></button>
                </div>
            </section>
        </div>
        <?php
    }

    private function capability(): string
    {
        return defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options';
    }

    private function assertAdminAction(string $nonceAction): void
    {
        if (function_exists('current_user_can') && !current_user_can($this->capability())) {
            wp_die('You do not have permission to manage SHIELD-X Recovery.');
        }
        if (function_exists('check_admin_referer')) {
            check_admin_referer($nonceAction);
        }
    }

    /**
     * @return array<int,string>
     */
    private function postedArray(string $key): array
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Callers verify the action nonce before reading POST data.
        if (!isset($_POST[$key])) {
            return [];
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Sanitized after wp_unslash below; callers verify the action nonce before reading POST data.
        $raw = $_POST[$key];
        $value = function_exists('wp_unslash') ? wp_unslash($raw) : $raw;
        $items = is_array($value) ? $value : [$value];

        return array_values(array_filter(array_map([$this, 'cleanText'], $items)));
    }

    private function postedText(string $key): string
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Callers verify the action nonce before reading POST data.
        if (!isset($_POST[$key])) {
            return '';
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Sanitized after wp_unslash below; callers verify the action nonce before reading POST data.
        $raw = $_POST[$key];
        $value = function_exists('wp_unslash') ? wp_unslash($raw) : $raw;

        return $this->cleanText(is_scalar($value) ? (string) $value : '');
    }

    private function postedSecret(string $key): string
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Callers verify the action nonce before reading POST data.
        if (!isset($_POST[$key])) {
            return '';
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Password is unslashed, never stored or logged, and passed directly to wp_check_password().
        $raw = $_POST[$key];
        $value = function_exists('wp_unslash') ? wp_unslash($raw) : $raw;

        return is_scalar($value) ? (string) $value : '';
    }

    private function verifyCurrentAdminPassword(string $password): bool
    {
        if ($password === '' || !function_exists('get_current_user_id') || !function_exists('get_userdata') || !function_exists('wp_check_password')) {
            return false;
        }

        $userId = (int) get_current_user_id();
        if ($userId <= 0) {
            return false;
        }

        $user = get_userdata($userId);
        if (!is_object($user) || !isset($user->user_pass)) {
            return false;
        }

        return (bool) wp_check_password($password, (string) $user->user_pass, $userId);
    }

    private function rollbackPasswordLocked(): bool
    {
        if (!function_exists('get_transient')) {
            return false;
        }

        try {
            $state = get_transient($this->rollbackFailureKey());
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X Recovery rollback throttle read failed: ' . $error->getMessage());

            return true;
        }
        if (!is_array($state)) {
            return false;
        }

        return (int) ($state['count'] ?? 0) >= 3 && (int) ($state['locked_until'] ?? 0) > time();
    }

    private function recordRollbackPasswordFailure(): void
    {
        if (!function_exists('get_transient') || !function_exists('set_transient')) {
            return;
        }

        try {
            $state = get_transient($this->rollbackFailureKey());
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X Recovery rollback throttle read failed: ' . $error->getMessage());

            return;
        }
        $state = is_array($state) ? $state : [];
        $first = (int) ($state['first_at'] ?? time());
        if ($first < time() - 600) {
            $first = time();
            $count = 0;
        } else {
            $count = (int) ($state['count'] ?? 0);
        }

        $count++;
        try {
            set_transient($this->rollbackFailureKey(), [
                'first_at' => $first,
                'count' => $count,
                'locked_until' => $count >= 3 ? time() + 300 : 0,
            ], 600);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X Recovery rollback throttle write failed: ' . $error->getMessage());
        }
    }

    private function clearRollbackPasswordFailures(): void
    {
        if (!function_exists('delete_transient')) {
            return;
        }

        try {
            delete_transient($this->rollbackFailureKey());
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X Recovery rollback throttle delete failed: ' . $error->getMessage());
        }
    }

    private function rollbackFailureKey(): string
    {
        $userId = function_exists('get_current_user_id') ? (int) get_current_user_id() : 0;

        return 'shieldx_recovery_rollback_fail_' . max(0, $userId);
    }

    private function wipeSecret(string &$secret): void
    {
        if (function_exists('sodium_memzero')) {
            sodium_memzero($secret);
            return;
        }

        $secret = '';
    }

    private function acquireRollbackReadyEmailLock(string $candidateId): string
    {
        if (!function_exists('add_option')) {
            return '';
        }

        $lockKey = $this->rollbackReadyEmailLockKey($candidateId);
        try {
            $token = bin2hex(random_bytes(16));
        } catch (\Exception $exception) {
            unset($exception);
            $token = hash('sha256', uniqid('shieldx-recovery-email-', true));
        }

        $record = [
            'token' => $token,
            'expires_at' => time() + self::ROLLBACK_READY_EMAIL_LOCK_SECONDS,
        ];
        if (add_option($lockKey, $record, '', 'no')) {
            return $token;
        }

        if (!function_exists('get_option') || !function_exists('delete_option')) {
            return '';
        }

        $existing = get_option($lockKey, []);
        if (!is_array($existing) || (int) ($existing['expires_at'] ?? 0) >= time()) {
            return '';
        }

        // add_option() is the atomic claim. Deleting only an expired lease lets
        // a crashed worker recover without allowing two active owners.
        delete_option($lockKey);

        return add_option($lockKey, $record, '', 'no') ? $token : '';
    }

    private function releaseRollbackReadyEmailLock(string $candidateId, string $token): void
    {
        if ($token === '' || !function_exists('get_option') || !function_exists('delete_option')) {
            return;
        }

        $record = get_option($this->rollbackReadyEmailLockKey($candidateId), []);
        if (is_array($record) && hash_equals((string) ($record['token'] ?? ''), $token)) {
            delete_option($this->rollbackReadyEmailLockKey($candidateId));
        }
    }

    private function rollbackReadyEmailLockKey(string $candidateId): string
    {
        return 'shieldx_recovery_rollback_ready_' . substr(hash('sha256', $candidateId), 0, 32);
    }

    /**
     * @param array<string,mixed> $result
     */
    private function sendRollbackReadyEmail(array $result): void
    {
        $prepared = isset($result['result']) && is_array($result['result']) ? $result['result'] : $result;
        if ((string) ($prepared['status'] ?? '') !== 'candidate_prepared' || empty($prepared['candidate']) || !is_array($prepared['candidate'])) {
            return;
        }

        $candidate = $prepared['candidate'];
        $candidateId = (string) ($candidate['candidate_id'] ?? '');
        if ($candidateId === '' || !function_exists('wp_mail')) {
            return;
        }

        $lockToken = $this->acquireRollbackReadyEmailLock($candidateId);
        if ($lockToken === '') {
            return;
        }

        try {
            $repository = RecoveryRepository::fromWordPress();
            $state = $repository->readState();
            $storedCandidate = isset($state['candidates'][$candidateId]) && is_array($state['candidates'][$candidateId]) ? $state['candidates'][$candidateId] : $candidate;
            if ((string) ($storedCandidate['admin_email_sent_at'] ?? '') !== '') {
                return;
            }

            $recipient = $this->adminEmail();
            if ($recipient === '') {
                return;
            }

            if (!isset($state['candidates']) || !is_array($state['candidates'])) {
                $state['candidates'] = [];
            }
            $storedCandidate['admin_email_attempted_at'] = gmdate('c');
            $storedCandidate['admin_email_to'] = $recipient;
            $state['candidates'][$candidateId] = $storedCandidate;
            if (!$repository->writeState($state)) {
                return;
            }

            $subject = 'SHIELD-X Recovery rollback is ready';
            $message = $this->rollbackReadyEmailBody($storedCandidate);
            $headers = class_exists(EmailTemplate::class) ? EmailTemplate::headers() : ['Content-Type: text/html; charset=UTF-8'];
            try {
                $sent = wp_mail($recipient, $subject, $message, $headers);
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X Recovery rollback email failed: ' . $error->getMessage());

                return;
            }
            if (!$sent) {
                return;
            }

            $storedCandidate['admin_email_sent_at'] = gmdate('c');
            $state['candidates'][$candidateId] = $storedCandidate;
            $repository->writeState($state);
        } finally {
            $this->releaseRollbackReadyEmailLock($candidateId, $lockToken);
        }
    }

    /**
     * @param array<string,mixed> $candidate
     */
    private function rollbackReadyEmailBody(array $candidate): string
    {
        $details = [
            'Candidate' => (string) ($candidate['candidate_id'] ?? ''),
            'Restore point' => (string) ($candidate['restore_id'] ?? ''),
            'Created' => (string) ($candidate['created_at'] ?? gmdate('c')),
        ];
        foreach ($this->candidateFailureSummaries($candidate) as $index => $failureSummary) {
            $details['Failure ' . ($index + 1)] = $failureSummary;
        }
        $recoveryUrl = $this->adminUrl('admin.php?page=' . self::PAGE);

        if (class_exists(EmailTemplate::class)) {
            $content = EmailTemplate::paragraphs([
                'Pulse detected a recovery-worthy failure and SHIELD-X Recovery prepared a manual rollback candidate.',
                'No rollback has been performed. Review the recorded failure before deciding whether a manual restore is necessary.',
                'If the live site is confirmed unhealthy, approve rollback from the Recovery screen with your current admin password.',
            ]);
            $content .= EmailTemplate::details($details);
            $content .= EmailTemplate::button('Review Recovery', $recoveryUrl);

            return EmailTemplate::render('SHIELD-X Recovery rollback is ready', $content, 'A Recovery rollback candidate is ready for manual review.');
        }

        return '<p>Pulse detected a recovery-worthy failure and SHIELD-X Recovery prepared a manual rollback candidate.</p>'
            . '<p>No rollback has been performed. Review the recorded failure before deciding whether a manual restore is necessary.</p>'
            . '<p>Candidate: ' . htmlspecialchars($details['Candidate'], ENT_QUOTES, 'UTF-8') . '</p>'
            . '<p>Restore point: ' . htmlspecialchars($details['Restore point'], ENT_QUOTES, 'UTF-8') . '</p>'
            . $this->fallbackFailureDetails($candidate)
            . '<p><a href="' . htmlspecialchars($recoveryUrl, ENT_QUOTES, 'UTF-8') . '">Review Recovery</a></p>';
    }

    /**
     * @param array<string,mixed> $candidate
     * @return array<int,string>
     */
    private function candidateFailureSummaries(array $candidate): array
    {
        $anomalies = isset($candidate['pulse_anomalies']) && is_array($candidate['pulse_anomalies']) ? $candidate['pulse_anomalies'] : [];
        $summaries = [];
        foreach ($anomalies as $anomaly) {
            if (!is_array($anomaly)) {
                continue;
            }

            $parts = [];
            $message = trim((string) ($anomaly['message'] ?? $anomaly['type'] ?? 'Pulse anomaly'));
            if ($message !== '') {
                $parts[] = $message;
            }
            $source = trim((string) ($anomaly['source'] ?? 'pulse'));
            $path = trim((string) ($anomaly['path'] ?? ''));
            $parts[] = trim($source . ' ' . $path);

            $sample = isset($anomaly['sample']) && is_array($anomaly['sample']) ? $anomaly['sample'] : [];
            $statusCode = (int) ($sample['status_code'] ?? 0);
            if ($statusCode > 0) {
                $parts[] = 'HTTP ' . $statusCode;
            }
            $responseMs = (int) ($sample['response_ms'] ?? 0);
            if ($responseMs > 0) {
                $parts[] = $responseMs . ' ms';
            }
            $sizeBytes = (int) ($sample['size_bytes'] ?? 0);
            if ($sizeBytes > 0) {
                $parts[] = $sizeBytes . ' bytes';
            }
            if (!empty($sample['body_truncated'])) {
                $parts[] = 'response truncated';
            }
            $error = trim((string) ($sample['error'] ?? ''));
            if ($error !== '') {
                $parts[] = 'Error: ' . $error;
            }
            $openedAt = trim((string) ($anomaly['opened_at'] ?? ''));
            if ($openedAt !== '') {
                $parts[] = 'Opened ' . $openedAt;
            }

            $summaries[] = implode(' | ', array_filter($parts, static function (string $part): bool {
                return $part !== '';
            }));
            if (count($summaries) >= 5) {
                break;
            }
        }

        return $summaries !== [] ? $summaries : ['No failure details were recorded.'];
    }

    /**
     * @param array<string,mixed> $candidate
     */
    private function fallbackFailureDetails(array $candidate): string
    {
        $html = '';
        foreach ($this->candidateFailureSummaries($candidate) as $index => $failureSummary) {
            $html .= '<p>Failure ' . ($index + 1) . ': ' . htmlspecialchars($failureSummary, ENT_QUOTES, 'UTF-8') . '</p>';
        }

        return $html;
    }

    private function adminEmail(): string
    {
        $email = function_exists('get_option') ? (string) get_option('admin_email', '') : '';
        $email = trim($email);
        if ($email === '') {
            return '';
        }

        if (function_exists('sanitize_email')) {
            $email = (string) sanitize_email($email);
        }

        if ($email === '') {
            return '';
        }

        if (function_exists('is_email')) {
            return is_email($email) ? $email : '';
        }

        return filter_var($email, FILTER_VALIDATE_EMAIL) ? $email : '';
    }

    private function requestText(string $key): string
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Admin notices are read-only and sanitized before output.
        if (!isset($_GET[$key])) {
            return '';
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Sanitized after wp_unslash below; admin notices are read-only.
        $raw = $_GET[$key];
        $value = function_exists('wp_unslash') ? wp_unslash($raw) : $raw;
        $value = is_scalar($value) ? (string) $value : '';
        if (in_array($key, self::FLASH_QUERY_KEYS, true)) {
            return $value === '1' ? AdminFlashNotice::consume($key) : '';
        }

        return $this->cleanText($value);
    }

    private function cleanText(string $value): string
    {
        $value = trim($value);

        return function_exists('sanitize_text_field') ? sanitize_text_field($value) : preg_replace('/[^\P{C}\t\r\n]/u', '', $value);
    }

    /**
     * @param array<string,mixed> $result
     */
    private function redirect(array $result): void
    {
        $key = !empty($result['ok']) ? 'shieldx_recovery' : 'shieldx_recovery_error';
        $message = (string) ($result['message'] ?? (!empty($result['ok']) ? 'done' : 'error'));
        AdminFlashNotice::store($key, $message);
        $url = $this->adminUrl('admin.php?page=' . self::PAGE . '&' . $key . '=1');
        if (function_exists('wp_safe_redirect')) {
            wp_safe_redirect($url);
            exit;
        }
    }

    private function noticeText(string $notice): string
    {
        if (strpos($notice, 'SHIELD-X Recovery') === 0 || strpos($notice, 'Recovery') === 0) {
            return $notice;
        }

        if (in_array($notice, [
            'Selected Recovery layers installed.',
            'Recovery vault uninstalled.',
            'Independent PHP CLI runner uninstalled.',
            'Early WAF helper uninstalled.',
            'MU recovery bridge uninstalled.',
            'No recovery candidate needed; latest restore point was marked known good.',
            'No recovery candidate needed; no candidate-worthy Pulse signal is open.',
        ], true)) {
            return $notice;
        }

        return 'Recovery action completed.';
    }

    /**
     * @param array<string,mixed> $state
     * @param array{has_restore_point?:bool,has_known_good?:bool,latest_restore_id?:string,known_good_restore_id?:string,manager_available?:bool} $restorePoint
     * @return array{notice:string,error:string}
     */
    private function normalizedFeedback(string $notice, string $error, array $state, array $restorePoint = []): array
    {
        $candidates = isset($state['candidates']) && is_array($state['candidates']) ? $state['candidates'] : [];
        if ($error === '' && $notice === 'Recovery candidate prepared.' && $candidates === [] && (string) ($state['last_status'] ?? '') === 'recovery_needed_no_restore_point') {
            return [
                'notice' => '',
                'error' => 'Recovery found a Pulse failure, but no known-good restore point is available.',
            ];
        }
        if ($error === 'Recovery found a Pulse failure, but no known-good restore point is available.' && !empty($restorePoint['has_restore_point']) && empty($restorePoint['has_known_good'])) {
            return ['notice' => '', 'error' => ''];
        }

        return ['notice' => $notice, 'error' => $error];
    }

    private function continueRestorePointUrl(string $restoreId, bool $ajax = false): string
    {
        $query = [
            'action' => 'shieldx_recovery_continue_restore_point',
            'restore_id' => $restoreId,
            '_wpnonce' => function_exists('wp_create_nonce') ? wp_create_nonce('shieldx_recovery_continue_restore_point_' . $restoreId) : '',
        ];
        if ($ajax) {
            $query['shieldx_ajax_progress'] = '1';
        }

        return function_exists('add_query_arg')
            ? add_query_arg($query, $this->adminUrl('admin-post.php'))
            : $this->adminUrl('admin-post.php?action=' . rawurlencode($query['action']) . '&restore_id=' . rawurlencode($restoreId) . '&_wpnonce=' . rawurlencode((string) $query['_wpnonce']) . ($ajax ? '&shieldx_ajax_progress=1' : ''));
    }

    /**
     * @param array<string,mixed> $result
     * @return array<string,mixed>
     */
    private function restorePointProgressPayload(array $result): array
    {
        $status = (string) ($result['status'] ?? 'running');
        $filesProcessed = max(0, (int) ($result['files_processed'] ?? 0));
        $filesTotal = max(1, (int) ($result['files_total'] ?? max(1, $filesProcessed)));
        $filesLabel = (string) ($result['files_label'] ?? '');
        if ($filesLabel === '') {
            $filesLabel = $filesProcessed . ' / ' . $filesTotal;
        }

        return [
            'status' => $status,
            'percent' => max(0, min(100, (int) ($result['percent'] ?? ($status === 'completed' ? 100 : 0)))),
            'indeterminate' => !empty($result['indeterminate']),
            'stage_label' => (string) ($result['scope_label'] ?? ''),
            'title_label' => $status === 'completed' ? 'Recovery restore point ready' : 'Creating Recovery restore point',
            'intro_label' => $status === 'completed'
                ? 'The restore point was created. Recovery can use it after Pulse confirms a clean state.'
                : 'SHIELD-X is creating a restore point in small batches without leaving Recovery.',
            'percent_label' => 'Build',
            'files_metric_label' => 'Files',
            'batches_metric_label' => 'Captured',
            'files_processed' => $filesProcessed,
            'files_total' => $filesTotal,
            'files_label' => $filesLabel,
            'batches' => max(0, (int) ($result['batches'] ?? 0)),
            'batches_label' => (string) ($result['batches_label'] ?? ''),
            'scope_label' => (string) ($result['scope_label'] ?? 'Recovery restore point'),
        ];
    }

    /**
     * @param array<string,mixed> $result
     */
    private function progressiveFailure(string $message, array $result = [], int $statusCode = 400): void
    {
        $payload = [
            'ok' => false,
            'status' => 'failed',
            'error' => $message,
            'progress' => $this->restorePointProgressPayload(array_merge($result, ['status' => 'failed', 'message' => $message])),
            'redirect_url' => $this->adminUrl('admin.php?page=' . self::PAGE . '&shieldx_recovery_error=' . AdminFlashNotice::flag('shieldx_recovery_error', $message)),
        ];

        $this->progressiveRespond($payload, $payload['redirect_url'], $statusCode);
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function progressiveRespond(array $payload, string $redirectUrl, int $statusCode = 200): void
    {
        if ($this->isProgressiveAjax()) {
            if (function_exists('nocache_headers')) {
                nocache_headers();
            }
            if (function_exists('wp_send_json')) {
                wp_send_json($payload, $statusCode);
                exit;
            }

            http_response_code($statusCode);
            header('Content-Type: application/json; charset=UTF-8');
            echo wp_json_encode($payload);
            exit;
        }

        if ((string) ($payload['status'] ?? '') === 'running' && $redirectUrl !== '') {
            if (function_exists('nocache_headers')) {
                nocache_headers();
            }
            if (!headers_sent()) {
                header('Content-Type: text/html; charset=UTF-8');
            }

            // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- The continuation page escapes its URL before composing the fixed HTML document.
            echo $this->progressiveContinuationPage($redirectUrl);
            exit;
        }

        if (function_exists('wp_safe_redirect')) {
            wp_safe_redirect($redirectUrl);
            exit;
        }
    }

    private function progressiveContinuationPage(string $redirectUrl): string
    {
        $url = function_exists('esc_url') ? esc_url($redirectUrl) : htmlspecialchars($redirectUrl, ENT_QUOTES, 'UTF-8');

        return '<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=' . $url . '"><title>SHIELD-X Recovery</title></head><body>'
            . '<p>SHIELD-X Recovery is continuing in a small batch. <a href="' . $url . '">Continue now</a></p>'
            . '</body></html>';
    }

    private function isProgressiveAjax(): bool
    {
        $hasProgressFlag = $this->postedText('shieldx_ajax_progress') === '1' || $this->requestText('shieldx_ajax_progress') === '1';
        if (!$hasProgressFlag) {
            return $this->progressiveHeaderWantsJson();
        }

        return $this->progressiveHeaderWantsJson() || $this->progressiveAcceptsJson();
    }

    private function progressiveHeaderWantsJson(): bool
    {
        if (!isset($_SERVER['HTTP_X_SHIELDX_PROGRESS']) || !is_scalar($_SERVER['HTTP_X_SHIELDX_PROGRESS'])) {
            return false;
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Header is unslashed and sanitized before comparison.
        $header = function_exists('wp_unslash') ? wp_unslash($_SERVER['HTTP_X_SHIELDX_PROGRESS']) : $_SERVER['HTTP_X_SHIELDX_PROGRESS'];

        return $this->cleanText(is_scalar($header) ? (string) $header : '') === '1';
    }

    private function progressiveAcceptsJson(): bool
    {
        if (!isset($_SERVER['HTTP_ACCEPT']) || !is_scalar($_SERVER['HTTP_ACCEPT'])) {
            return false;
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Header is unslashed and sanitized before content negotiation.
        $accept = function_exists('wp_unslash') ? wp_unslash($_SERVER['HTTP_ACCEPT']) : $_SERVER['HTTP_ACCEPT'];

        return strpos(strtolower($this->cleanText(is_scalar($accept) ? (string) $accept : '')), 'application/json') !== false;
    }

    private function prepareLongAction(): void
    {
        if (function_exists('wp_raise_memory_limit')) {
            wp_raise_memory_limit('admin');
        }

        if (function_exists('ignore_user_abort')) {
            ignore_user_abort(true);
        }

        if (function_exists('set_time_limit')) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- Explicit Recovery batches must finish safely even when the browser disconnects.
            set_time_limit(0);
        }
    }

    private function markLatestRestorePointFromPulse(): void
    {
        if (!class_exists('\\ShieldXPulse\\PulseRepository')) {
            return;
        }

        $pulseState = \ShieldXPulse\PulseRepository::fromWordPress()->readState();
        RecoveryCandidateService::fromWordPress()->syncPulseState(is_array($pulseState) ? $pulseState : []);
    }

    private function addAction(string $hook, callable $callback, int $priority = 10, int $acceptedArgs = 1): void
    {
        if (function_exists('add_action')) {
            add_action($hook, $callback, $priority, $acceptedArgs);
        }
    }

    private function addFilter(string $hook, callable $callback, int $priority = 10, int $acceptedArgs = 1): void
    {
        if (function_exists('add_filter')) {
            add_filter($hook, $callback, $priority, $acceptedArgs);
        }
    }

    private function adminUrl(string $path): string
    {
        return function_exists('admin_url') ? admin_url($path) : $path;
    }

    private function nonceField(string $action): void
    {
        if (function_exists('wp_nonce_field')) {
            wp_nonce_field($action);
        }
    }

    private function renderLayerOption(string $value, string $label, bool $installed, bool $defaultSelected, ?string $stateLabel = null, bool $fixAvailable = false): void
    {
        $checked = $installed || $defaultSelected;
        $class = 'shieldx-check-row shieldx-recovery-layer-option';
        if ($installed) {
            $class .= ' shieldx-recovery-layer-option--installed';
        }
        $inputId = 'shieldx-recovery-layer-' . (string) preg_replace('/[^a-z0-9_-]/i', '', $value);

        echo '<div class="' . esc_attr($class) . '" data-shieldx-recovery-layer="' . esc_attr($value) . '">';
        echo '<input id="' . esc_attr($inputId) . '" type="checkbox" name="components[]" value="' . esc_attr($value) . '"' . ($checked ? ' checked' : '') . ($installed ? ' disabled' : '') . '>';
        echo '<label for="' . esc_attr($inputId) . '">' . esc_html($label) . '</label>';
        echo '<span class="shieldx-recovery-layer-actions">';
        echo '<strong class="shieldx-recovery-layer-state">' . esc_html($stateLabel ?: ($installed ? 'Installed' : 'Available')) . '</strong>';
        if ($value === 'early_waf' && $fixAvailable) {
            echo '<button type="submit" form="' . esc_attr($this->autoPrependFixFormId()) . '" class="button button-small">' . esc_html('Try to fix') . '</button>';
        }
        if ($installed) {
            echo '<button type="submit" form="' . esc_attr($this->layerUninstallFormId($value)) . '" class="button button-small shieldx-button-danger" data-shieldx-confirm="' . esc_attr('Uninstall this SHIELD-X Recovery layer?') . '">' . esc_html('Uninstall') . '</button>';
        }
        echo '</span>';
        echo '</div>';
    }

    /**
     * @param array<string,mixed> $install
     */
    private function renderLayerUninstallForms(array $install): void
    {
        $layers = [
            'vault' => !empty($install['vault_ready']),
            'runner' => !empty($install['runner_installed']),
            'gateway' => !empty($install['gateway_installed']),
            'early_waf' => !empty($install['early_waf_installed']),
            'mu' => !empty($install['mu_installed']),
        ];

        foreach ($layers as $component => $installed) {
            if (!$installed) {
                continue;
            }
            echo '<form id="' . esc_attr($this->layerUninstallFormId($component)) . '" method="post" action="' . esc_url($this->adminUrl('admin-post.php')) . '" class="shieldx-hidden-form">';
            $this->nonceField(self::NONCE_UNINSTALL);
            echo '<input type="hidden" name="action" value="shieldx_recovery_uninstall_layers">';
            echo '<input type="hidden" name="component" value="' . esc_attr($component) . '">';
            echo '</form>';
        }
    }

    private function layerUninstallFormId(string $component): string
    {
        return 'shieldx-recovery-uninstall-' . (string) preg_replace('/[^a-z0-9_-]/i', '', $component);
    }

    private function autoPrependFixFormId(): string
    {
        return 'shieldx-recovery-fix-auto-prepend';
    }

    private function submitButton(string $label, bool $disabled = false): void
    {
        echo '<div class="shieldx-recovery-install-actions"><button type="submit" class="button button-primary"' . ($disabled ? ' disabled' : '') . '>' . esc_html($label) . '</button></div>';
    }

    private function metric(string $label, string $value, string $tone): void
    {
        echo '<article class="' . esc_attr('shieldx-metric shieldx-metric--' . $tone) . '"><span>' . esc_html($label) . '</span><strong>' . esc_html($value) . '</strong></article>';
    }

    private function detail(string $label, string $value): void
    {
        echo '<dt>' . esc_html($label) . '</dt><dd><code>' . esc_html($value) . '</code></dd>';
    }

    /**
     * @param mixed ...$args
     */
    private function safeDoAction(string $hook, ...$args): void
    {
        if (!function_exists('do_action')) {
            return;
        }

        try {
            do_action($hook, ...$args);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X Recovery action %s failed: %s', $hook, $error->getMessage()));
        }
    }

}
