<?php

declare(strict_types=1);

namespace ShieldXUpdates;

use ShieldX\Core\AddonRegistry;
use ShieldX\Core\SchedulerBridge;
use ShieldX\Licensing\LicenseManager;
use ShieldX\Licensing\LicenseSettings;
use ShieldX\Support\AdminFlashNotice;
use ShieldX\Support\Json;
use ShieldX\Support\RuntimeCacheInvalidator;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- Updates admin output is escaped through local helpers or wp_kses before echoing.
// phpcs:disable WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Admin POST handlers verify nonces centrally before reading values.

final class UpdatesPlugin
{
    public const ID = 'shieldx-updates';
    public const PAGE = 'shield-x-updates';
    public const DEFAULT_FEED_URL = 'https://xerotact.com/update-server/shield-x/version.php';
    private const DEFAULT_MAIN_PLUGIN_ICON_URLS = [
        '1x' => 'https://xerotact.com/update-server/shield-x/shield-x-app-icon-128.png',
        '2x' => 'https://xerotact.com/update-server/shield-x/shield-x-app-icon-256.png',
    ];
    public const CRON_HOOK = 'shieldx_updates_run';
    public const SETTINGS_OPTION = 'shieldx_updates_settings';
    public const STATE_OPTION = 'shieldx_updates_state';

    private const NONCE_SAVE = 'shieldx_updates_save';
    private const NONCE_CHECK = 'shieldx_updates_check';
    private const NONCE_RUN = 'shieldx_updates_run';
    private const NONCE_RUN_PRODUCT = 'shieldx_updates_run_product';
    private const FEED_CACHE_SECONDS = 21600;
    private const FAILED_FEED_CACHE_SECONDS = 300;
    private const MAX_FEED_BYTES = 1048576;
    private const SESSION_CHECK_PREFIX = 'shieldx_updates_session_';
    private const SESSION_CHECK_TTL_SECONDS = 604800;
    private const FLASH_QUERY_KEYS = [
        'shieldx_updates_notice',
        'shieldx_updates_error',
    ];

    /** @var self|null */
    private static $instance;

    /** @var bool */
    private $booted = false;

    /** @var callable|null */
    private $httpPost;

    /** @var callable|null */
    private $downloader;

    /** @var callable|null */
    private $licenseValidator;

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
        $this->addFilter('pre_set_site_transient_update_plugins', [$this, 'injectPluginUpdate']);
        $this->addFilter('plugins_api', [$this, 'pluginInfo'], 20, 3);
        $this->addFilter('auto_update_plugin', [$this, 'allowAutomaticMainUpdate'], 20, 2);
        $this->addFilter('upgrader_pre_download', [$this, 'validatePackageDownloadLicense'], 10, 4);
        $this->addAction('shieldx_admin_session_check', [$this, 'checkForCurrentAdminSession']);
        $this->addAction('clear_auth_cookie', [$this, 'clearSessionFeedCheck']);
        if (class_exists(SchedulerBridge::class)) {
            $this->addFilter(SchedulerBridge::TASKS_FILTER, [$this, 'registerSchedulerTasks']);
            $this->addFilter(SchedulerBridge::TASK_DISPLAY_FILTER, [$this, 'hydrateSchedulerTaskDisplay']);
            $this->addAction(SchedulerBridge::SELF_HEAL_ACTION, [$this, 'maybeSelfHealScheduled']);
        }
        $this->addAction(self::CRON_HOOK, [$this, 'runScheduled']);
        $this->addAction('admin_post_shieldx_updates_save', [$this, 'saveSettings']);
        $this->addAction('admin_post_shieldx_updates_check', [$this, 'checkNow']);
        $this->addAction('admin_post_shieldx_updates_run', [$this, 'runNow']);
        $this->addAction('admin_post_shieldx_updates_run_product', [$this, 'runProductNow']);
        $this->addAction('shieldx_addon_activated', [$this, 'activate']);
        $this->addAction('shieldx_addon_deactivated', [$this, 'deactivate']);
        $this->addAction('shieldx_addon_uninstalled', [$this, 'uninstall']);
    }

    /**
     * Test seam for feed requests.
     */
    public function setHttpPost(?callable $httpPost): void
    {
        $this->httpPost = $httpPost;
    }

    /**
     * Test seam for package downloads.
     */
    public function setDownloader(?callable $downloader): void
    {
        $this->downloader = $downloader;
    }

    public function setLicenseValidator(?callable $validator): void
    {
        $this->licenseValidator = $validator;
    }

    /**
     * @param array<int,array<string,mixed>> $addons
     * @return array<int,array<string,mixed>>
     */
    public function registerManifest(array $addons): array
    {
        $manifest = [
            'id' => self::ID,
            'name' => 'SHIELD-X Updates',
            'version' => defined('SHIELDX_UPDATES_VERSION') ? (string) SHIELDX_UPDATES_VERSION : '2.0.82',
            'min_shieldx_version' => '1.0.1',
            'addon_api_version' => 1,
            'admin_page' => self::PAGE,
            'capability' => $this->capability(),
            'icon' => 'clock-rotate-right',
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
            'page_title' => 'SHIELD-X Updates',
            'menu_title' => 'Updates',
            'capability' => $this->capability(),
            'menu_slug' => self::PAGE,
            'callback' => [$this, 'renderPage'],
            'position' => 60,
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
        $updates = (int) ($summary['updates_available'] ?? 0);
        $actions[] = [
            'id' => self::ID,
            'label' => 'SHIELD-X Updates',
            'href' => $this->adminUrl('admin.php?page=' . self::PAGE),
            'icon' => 'clock-rotate-right',
            'active' => $activePage === self::PAGE,
            'warning' => $updates > 0,
            'notice' => false,
            'priority' => 30,
            'screen_reader_text' => $updates > 0 ? sprintf('SHIELD-X Updates, %d updates available', $updates) : 'SHIELD-X Updates',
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
     * Injects a signed private-core update after WordPress.org has received the
     * same release package. The package is still installed by WordPress' native
     * updater; its live licence, hash, detached signature, and ZIP version are
     * checked again immediately before download.
     *
     * @param mixed $transient
     * @return mixed
     */
    public function injectPluginUpdate($transient)
    {
        if (!is_object($transient) || !$this->licenseActive()) {
            return $transient;
        }

        $product = $this->productFromFeed($this->fetchFeed(false), 'shield-x');
        if (!$this->productHasUpdate($product, $this->currentShieldXVersion())) {
            return $transient;
        }

        $signature = self::mainPackageSignature($product);
        $package = (string) ($product['download_url'] ?? '');
        if ($this->mainPluginSigningPublicKey() === '' || $signature === [] || $package === '') {
            return $transient;
        }

        if (!isset($transient->response) || !is_array($transient->response)) {
            $transient->response = [];
        }

        $basename = $this->mainPluginBasename();
        $transient->response[$basename] = (object) [
            'id' => $basename,
            'slug' => 'xerotact-shield-x-security',
            'plugin' => $basename,
            'new_version' => (string) ($product['version'] ?? ''),
            'url' => 'https://xerotact.com/shield-x',
            'package' => $package,
            'tested' => (string) ($product['tested'] ?? ''),
            'requires' => (string) ($product['requires'] ?? ''),
            'requires_php' => (string) ($product['requires_php'] ?? '7.4'),
            'icons' => self::mainPluginIcons((array) ($product['icons'] ?? [])),
        ];
        $transient->response[$basename]->shieldx_package_signature = $signature;

        return $transient;
    }

    /**
     * @param mixed $result
     * @param mixed $args
     * @return mixed
     */
    public function pluginInfo($result, string $action, $args)
    {
        if ($action !== 'plugin_information' || !$this->licenseActive()) {
            return $result;
        }

        $slug = is_object($args) && isset($args->slug) ? (string) $args->slug : '';
        if ($slug !== 'xerotact-shield-x-security') {
            return $result;
        }

        $product = $this->productFromFeed($this->fetchFeed(false), 'shield-x');
        if ($product === []) {
            return $result;
        }

        return (object) [
            'name' => 'Xerotact SHIELD-X Security',
            'slug' => 'xerotact-shield-x-security',
            'version' => (string) ($product['version'] ?? ''),
            'author' => 'Xerotact',
            'homepage' => 'https://xerotact.com/shield-x',
            'requires' => (string) ($product['requires'] ?? ''),
            'requires_php' => (string) ($product['requires_php'] ?? '7.4'),
            'download_link' => (string) ($product['download_url'] ?? ''),
            'icons' => self::mainPluginIcons((array) ($product['icons'] ?? [])),
            'sections' => [
                'description' => 'Signed SHIELD-X update package for licensed Xerotact customers.',
                'changelog' => (string) ($product['changelog'] ?? 'See Xerotact release notes for this update.'),
            ],
        ];
    }

    /**
     * @param mixed $update
     * @param mixed $item
     * @return mixed
     */
    public function allowAutomaticMainUpdate($update, $item)
    {
        if ($update === false || !$this->settings()['auto_updates'] || !$this->licenseActive()) {
            return $update;
        }

        $plugin = is_object($item) && isset($item->plugin) ? (string) $item->plugin : '';

        return $plugin === $this->mainPluginBasename() ? true : $update;
    }

    /**
     * Forces a live license check and validates the exact detached signature
     * before WordPress extracts a private core update package.
     *
     * @param mixed $reply
     * @param mixed $package
     * @param mixed $upgrader
     * @param mixed $hookExtra
     * @return mixed
     */
    public function validatePackageDownloadLicense($reply, $package, $upgrader = null, $hookExtra = [])
    {
        unset($upgrader);

        if ($reply !== false) {
            return $reply;
        }

        $packageUrl = is_scalar($package) ? self::sanitizePackageUrl((string) $package) : '';
        if ($packageUrl === '' || !$this->isMainPluginUpdateRequest($hookExtra)) {
            return $reply;
        }

        $license = $this->validateLicenseForUpdate();
        if (empty($license['ok']) || LicenseSettings::sanitizeStatus((string) ($license['status'] ?? '')) !== LicenseSettings::STATUS_ACTIVE) {
            return $this->mainPackageVerificationError((string) ($license['message'] ?? 'A live active SHIELD-X license check is required before private updates can run.'));
        }

        $cachedFeed = $this->cachedFeed();
        $feed = $this->fetchFeed(true);
        $product = !empty($feed['ok'])
            ? $this->productFromFeed($feed, 'shield-x')
            : $this->mainProductForPackageUrl($cachedFeed, $packageUrl);
        if ($product === []) {
            return $this->mainPackageVerificationError('The private SHIELD-X core package is not available in the update feed yet.');
        }

        $signature = self::mainPackageSignature($product);
        $publicKey = $this->mainPluginSigningPublicKey();
        if ($signature === [] || $publicKey === '') {
            return $this->mainPackageVerificationError('The private SHIELD-X package signing metadata is unavailable.');
        }

        $download = $this->downloadAndVerifyPackageUrl($packageUrl, $product);
        if (empty($download['ok'])) {
            return $this->mainPackageVerificationError((string) ($download['message'] ?? 'Package download verification failed.'));
        }

        $path = (string) ($download['path'] ?? '');
        $verification = $this->verifyMainPluginPackage($path, $product, $signature, $publicKey);
        if (!empty($verification['ok'])) {
            return $path;
        }

        $this->cleanupTemp($path);

        return $this->mainPackageVerificationError((string) ($verification['message'] ?? 'Package signature verification failed.'));
    }

    public function ensureScheduled(): void
    {
        if (!function_exists('wp_next_scheduled') || !function_exists('wp_schedule_event') || !function_exists('wp_clear_scheduled_hook')) {
            return;
        }

        if ($this->schedulerControlsTask('addon.updates.run')) {
            wp_clear_scheduled_hook(self::CRON_HOOK);
            return;
        }

        $scheduled = (bool) wp_next_scheduled(self::CRON_HOOK);
        if ($this->settings()['auto_updates'] && $this->licenseActive()) {
            if (!$scheduled) {
                wp_schedule_event(time() + 300, 'hourly', self::CRON_HOOK);
            }
            return;
        }

        if ($scheduled) {
            wp_clear_scheduled_hook(self::CRON_HOOK);
        }
    }

    public function maybeSelfHealScheduled(): void
    {
        $this->ensureScheduled();
    }

    public function runScheduled(): void
    {
        if (!$this->settings()['auto_updates'] || !$this->licenseActive()) {
            return;
        }

        $this->applyAddonUpdates(false);
    }

    /**
     * @param array<string,mixed> $manifest
     */
    public function activate(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) !== self::ID) {
            return;
        }

        if ($this->schedulerControlsTask('addon.updates.run')) {
            if (function_exists('wp_clear_scheduled_hook')) {
                wp_clear_scheduled_hook(self::CRON_HOOK);
            }
            $this->refreshScheduler();
            return;
        }

        $this->ensureScheduled();
    }

    /**
     * @param array<string,mixed> $manifest
     */
    public function deactivate(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) !== self::ID || !function_exists('wp_clear_scheduled_hook')) {
            return;
        }

        wp_clear_scheduled_hook(self::CRON_HOOK);
    }

    /**
     * @param array<string,mixed> $manifest
     */
    public function uninstall(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) !== self::ID) {
            return;
        }

        $this->deactivate($manifest);
        if (function_exists('delete_option')) {
            delete_option(self::SETTINGS_OPTION);
            delete_option(self::STATE_OPTION);
        }
    }

    public function saveSettings(): void
    {
        $this->assertCanSave(self::NONCE_SAVE);
        $settings = [
            'enabled' => $this->postedFlag('enabled'),
            'auto_updates' => $this->postedFlag('auto_updates'),
        ];
        $this->saveSettingsArray($settings);
        if ($this->schedulerControlsTask('addon.updates.run')) {
            wp_clear_scheduled_hook(self::CRON_HOOK);
            $this->refreshScheduler();
        } else {
            $this->ensureScheduled();
        }
        $this->redirect(['shieldx_updates_notice' => 'Settings saved.']);
    }

    public function checkNow(): void
    {
        $this->assertCanSave(self::NONCE_CHECK);
        $feed = $this->fetchFeed(true);
        $message = !empty($feed['ok']) ? 'Private update feed checked.' : (string) ($feed['message'] ?? 'Private update feed check failed.');
        $this->redirect([!empty($feed['ok']) ? 'shieldx_updates_notice' : 'shieldx_updates_error' => $message]);
    }

    public function runNow(): void
    {
        $this->assertCanSave(self::NONCE_RUN);
        $result = $this->applyAddonUpdates(true);
        $message = (string) ($result['message'] ?? 'Add-on update run completed.');
        $this->redirect([!empty($result['ok']) ? 'shieldx_updates_notice' : 'shieldx_updates_error' => $message]);
    }

    public function runProductNow(): void
    {
        $this->assertCanSave(self::NONCE_RUN_PRODUCT);
        $result = $this->applyProductUpdate($this->postedProductId('product_id'), true);
        $message = (string) ($result['message'] ?? 'Package update completed.');
        $this->redirect([!empty($result['ok']) ? 'shieldx_updates_notice' : 'shieldx_updates_error' => $message]);
    }

    public function renderPage(): void
    {
        if (function_exists('current_user_can') && !current_user_can($this->capability())) {
            if (function_exists('wp_die')) {
                wp_die(esc_html__('You do not have permission to view SHIELD-X Updates.', 'xerotact-shield-x-security'));
            }

            return;
        }

        $settings = $this->settings();
        $state = $this->state();
        $feed = isset($state['feed']) && is_array($state['feed']) ? $state['feed'] : $this->fetchFeed(false);
        $updates = $this->updatesForDisplay($this->availableUpdates($feed));
        $notice = $this->queryText('shieldx_updates_notice');
        $error = $this->queryText('shieldx_updates_error');
        ?>
        <div class="wrap shieldx-admin shieldx-updates-page" data-shieldx-admin>
            <header class="shieldx-header">
                <div>
                    <span class="shieldx-kicker"><?php echo esc_html__('Private updates', 'xerotact-shield-x-security'); ?></span>
                    <h1 class="shieldx-title-row">
                        <span><?php echo esc_html__('SHIELD-X Updates', 'xerotact-shield-x-security'); ?></span>
                        <span class="<?php echo esc_attr('shieldx-status-pill shieldx-status-pill--' . (!empty($feed['ok']) ? 'good' : 'warn')); ?>">
                            <?php echo esc_html(!empty($feed['ok']) ? __('Feed ready', 'xerotact-shield-x-security') : __('Feed locked', 'xerotact-shield-x-security')); ?>
                        </span>
                    </h1>
                    <p><?php echo esc_html__('Installs protected Xerotact add-on updates for licensed SHIELD-X sites.', 'xerotact-shield-x-security'); ?></p>
                </div>
                <div class="shieldx-header-meta">
                    <span class="shieldx-kicker"><?php echo esc_html__('Xerotact licensed feed', 'xerotact-shield-x-security'); ?></span>
                    <a class="shieldx-header-button shieldx-header-button--icon" href="<?php echo esc_url($this->adminUrl('admin.php?page=shield-x')); ?>" title="<?php echo esc_attr__('Back to Overview', 'xerotact-shield-x-security'); ?>">
                        <span class="dashicons dashicons-arrow-left-alt2" aria-hidden="true"></span>
                        <span class="shieldx-screen-reader-text"><?php echo esc_html__('Back to Overview', 'xerotact-shield-x-security'); ?></span>
                    </a>
                </div>
            </header>

            <?php if ($notice !== '') : ?>
                <div class="notice notice-success is-dismissible"><p><?php echo esc_html($notice); ?></p></div>
            <?php endif; ?>
            <?php if ($error !== '') : ?>
                <div class="notice notice-error is-dismissible"><p><?php echo esc_html($error); ?></p></div>
            <?php endif; ?>

            <section class="shieldx-metrics" aria-label="<?php echo esc_attr__('Updates summary', 'xerotact-shield-x-security'); ?>">
                <?php $this->metric('Feed', !empty($feed['ok']) ? 'Ready' : 'Locked', !empty($feed['ok']) ? 'good' : 'warn'); ?>
                <?php $this->metric('License', $this->licenseActive() ? 'Active' : 'Locked', $this->licenseActive() ? 'good' : 'warn'); ?>
                <?php $this->metric('Updates', (string) count($updates), count($updates) > 0 ? 'warn' : 'good'); ?>
                <?php $this->metric('Automatic', !empty($settings['auto_updates']) ? 'On' : 'Off', !empty($settings['auto_updates']) ? 'good' : 'idle'); ?>
                <?php $this->metric('Last check', $this->shortDate((string) ($state['last_checked_at'] ?? '')), 'info'); ?>
            </section>

            <div class="shieldx-shell">

                <section class="shieldx-panel shieldx-panel--full shieldx-updates-settings-panel">
                    <div class="shieldx-section-head">
                        <div>
                            <span><?php echo esc_html__('Settings', 'xerotact-shield-x-security'); ?></span>
                            <h2><?php echo esc_html__('Paid update channel', 'xerotact-shield-x-security'); ?></h2>
                        </div>
                    </div>
                    <form method="post" action="<?php echo esc_url($this->adminUrl('admin-post.php')); ?>" class="shieldx-settings-form shieldx-updates-settings-form">
                        <input type="hidden" name="action" value="shieldx_updates_save">
                        <?php $this->nonceField(self::NONCE_SAVE); ?>
                        <label class="shieldx-check shieldx-updates-check">
                            <input type="checkbox" name="enabled" value="1"<?php echo !empty($settings['enabled']) ? ' checked' : ''; ?>>
                            <span><?php echo esc_html__('Enable Xerotact private update checks', 'xerotact-shield-x-security'); ?></span>
                        </label>
                        <label class="shieldx-check shieldx-updates-check">
                            <input type="checkbox" name="auto_updates" value="1"<?php echo !empty($settings['auto_updates']) ? ' checked' : ''; ?>>
                            <span><?php echo esc_html__('Automatically apply paid add-on updates', 'xerotact-shield-x-security'); ?></span>
                        </label>
                        <p class="shieldx-updates-feed-url"><code><?php echo esc_html($this->feedUrl()); ?></code></p>
                        <p class="submit"><button type="submit" class="button button-primary"><?php echo esc_html__('Save settings', 'xerotact-shield-x-security'); ?></button></p>
                    </form>
                </section>

                <section class="shieldx-panel shieldx-panel--full">
                    <div class="shieldx-section-head shieldx-updates-version-head">
                        <div>
                            <span><?php echo esc_html__('Available packages', 'xerotact-shield-x-security'); ?></span>
                            <h2><?php echo esc_html__('Version status', 'xerotact-shield-x-security'); ?></h2>
                        </div>
                        <div class="shieldx-form-actions shieldx-updates-version-actions">
                            <form method="post" action="<?php echo esc_url($this->adminUrl('admin-post.php')); ?>">
                                <input type="hidden" name="action" value="shieldx_updates_check">
                                <?php $this->nonceField(self::NONCE_CHECK); ?>
                                <button type="submit" class="button"><?php echo esc_html__('Check for update', 'xerotact-shield-x-security'); ?></button>
                            </form>
                            <form method="post" action="<?php echo esc_url($this->adminUrl('admin-post.php')); ?>">
                                <input type="hidden" name="action" value="shieldx_updates_run">
                                <?php $this->nonceField(self::NONCE_RUN); ?>
                                <button type="submit" class="button button-primary"><?php echo esc_html__('Update all', 'xerotact-shield-x-security'); ?></button>
                            </form>
                        </div>
                    </div>
                    <?php $this->renderProductsTable($feed, $updates); ?>
                </section>

                <section class="shieldx-panel shieldx-panel--full">
                    <div class="shieldx-section-head">
                        <div>
                            <span><?php echo esc_html__('Update log', 'xerotact-shield-x-security'); ?></span>
                            <h2><?php echo esc_html__('Recent activity', 'xerotact-shield-x-security'); ?></h2>
                        </div>
                    </div>
                    <?php $this->renderLog($state); ?>
                </section>
            </div>
        </div>
        <?php
    }

    /**
     * @return array<string,mixed>
     */
    public function statusSummary(): array
    {
        $state = $this->state();
        $feed = isset($state['feed']) && is_array($state['feed']) ? $state['feed'] : [];
        $updates = $feed !== [] ? $this->updatesForDisplay($this->availableUpdates($feed)) : [];

        return [
            'enabled' => !empty($this->settings()['enabled']),
            'auto_updates' => !empty($this->settings()['auto_updates']),
            'license_active' => $this->licenseActive(),
            'feed_url' => $this->feedUrl(),
            'last_checked_at' => (string) ($state['last_checked_at'] ?? ''),
            'last_error' => (string) ($state['last_error'] ?? ''),
            'updates_available' => count($updates),
        ];
    }

    /**
     * @param array<int,array<string,mixed>> $tasks
     * @return array<int,array<string,mixed>>
     */
    public function registerSchedulerTasks(array $tasks): array
    {
        $settings = $this->settings();
        $tasks[] = [
            'id' => 'addon.updates.run',
            'module' => 'Updates',
            'label' => 'Private update checks',
            'description' => 'Checks and applies protected Xerotact add-on updates when automatic updates are enabled.',
            'hook' => self::CRON_HOOK,
            'args' => [],
            'enabled' => !empty($settings['auto_updates']) && $this->licenseActive(),
            'recurrence' => 'hourly',
            'min_custom_minutes' => 60,
            'custom_interval_minutes' => 60,
            'save_callback' => [$this, 'saveSchedulerTask'],
            'run_callback' => [$this, 'runSchedulerTask'],
            'clear_callback' => [$this, 'clearSchedulerTask'],
        ];

        return $tasks;
    }

    /**
     * @param array<int,array<string,mixed>> $tasks
     * @return array<int,array<string,mixed>>
     */
    public function hydrateSchedulerTaskDisplay(array $tasks): array
    {
        $summary = $this->statusSummary();

        foreach ($tasks as $index => $task) {
            if ((string) ($task['id'] ?? '') !== 'addon.updates.run') {
                continue;
            }

            $tasks[$index]['last_run_at'] = (string) ($summary['last_checked_at'] ?? '');
            $tasks[$index]['last_status'] = (string) ($summary['last_error'] ?? '') !== ''
                ? 'failed'
                : ((string) ($summary['last_checked_at'] ?? '') !== '' ? 'checked' : '');
        }

        return $tasks;
    }

    /**
     * @param array<string,mixed> $settings
     */
    public function saveSchedulerTask(string $taskId, array $settings): void
    {
        if ($taskId !== 'addon.updates.run') {
            return;
        }

        $current = $this->settings();
        $current['auto_updates'] = !empty($settings['enabled']);
        $this->saveSettingsArray($current);
    }

    public function runSchedulerTask(string $taskId): void
    {
        if ($taskId === 'addon.updates.run') {
            $this->runScheduled();
        }
    }

    public function clearSchedulerTask(string $taskId): void
    {
        if ($taskId === 'addon.updates.run' && function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook(self::CRON_HOOK);
        }
    }

    /**
     * @return array<string,mixed>
     */
    public function fetchFeed(bool $force = false): array
    {
        $settings = $this->settings();
        if (empty($settings['enabled'])) {
            return $this->emptyFeed('Private update checks are disabled.');
        }

        $license = LicenseSettings::fromWordPress();
        $licenseKey = $license->licenseKey();
        if (!$this->licenseActive($license) || $licenseKey === '') {
            return $this->emptyFeed($this->licenseGateMessage($license));
        }

        $state = $this->state();
        $checkedAt = strtotime((string) ($state['last_checked_at'] ?? ''));
        $cachedFeed = isset($state['feed']) && is_array($state['feed']) ? $state['feed'] : [];
        $cacheTtl = !empty($cachedFeed['ok']) ? self::FEED_CACHE_SECONDS : self::FAILED_FEED_CACHE_SECONDS;
        $versionInventoryHash = $this->versionInventoryHash();
        $cachedVersionInventoryHash = (string) ($state['version_inventory_hash'] ?? '');
        $cacheMatchesInstalledVersions = $versionInventoryHash !== '' && $cachedVersionInventoryHash !== '' && hash_equals($versionInventoryHash, $cachedVersionInventoryHash);
        if (!$force && $cacheMatchesInstalledVersions && $checkedAt !== false && (time() - $checkedAt) < $cacheTtl && $cachedFeed !== []) {
            return $cachedFeed;
        }

        $response = $this->requestFeed($licenseKey);
        if (empty($response['ok'])) {
            $feed = $this->emptyFeed((string) ($response['message'] ?? 'Private update feed request failed.'));
            $this->saveState([
                'last_checked_at' => gmdate('c'),
                'last_error' => (string) ($feed['message'] ?? ''),
                'feed' => $feed,
                'version_inventory_hash' => $versionInventoryHash,
            ]);
            $this->appendLog('Feed check failed: ' . (string) ($feed['message'] ?? 'unknown'));

            return $feed;
        }

        $feed = self::normalizeFeed((array) ($response['payload'] ?? []));
        if (empty($feed['ok'])) {
            $this->saveState([
                'last_checked_at' => gmdate('c'),
                'last_error' => (string) ($feed['message'] ?? 'Private update feed response was invalid.'),
                'feed' => $feed,
                'version_inventory_hash' => $versionInventoryHash,
            ]);
            $this->appendLog('Feed response rejected.');

            return $feed;
        }

        $this->saveState([
            'last_checked_at' => gmdate('c'),
            'last_error' => '',
            'feed' => $feed,
            'version_inventory_hash' => $versionInventoryHash,
        ]);
        $this->appendLog('Feed checked.');

        return $feed;
    }

    /**
     * Performs one real remote private-update feed check for each WordPress login session.
     *
     * The core plugin emits this action only when an authorized admin opens a
     * SHIELD-X page. A changed WordPress session token gets a new transient key,
     * so update entitlements are refreshed after the admin logs in again.
     *
     * @param array<string,mixed> $context
     */
    public function checkForCurrentAdminSession(array $context = []): void
    {
        unset($context);

        $sessionKey = $this->sessionFeedCheckCacheKey();
        if ($sessionKey === '') {
            return;
        }

        if (function_exists('get_transient') && get_transient($sessionKey)) {
            return;
        }

        $feed = $this->fetchFeed(true);
        if (!empty($feed['ok']) && function_exists('delete_site_transient')) {
            delete_site_transient('update_plugins');
        }
        if (function_exists('set_transient')) {
            set_transient($sessionKey, [
                'checked_at' => gmdate('c'),
                'ok' => !empty($feed['ok']),
                'message' => (string) ($feed['message'] ?? ''),
            ], !empty($feed['ok']) ? self::SESSION_CHECK_TTL_SECONDS : self::FAILED_FEED_CACHE_SECONDS);
        }
    }

    public function clearSessionFeedCheck(): void
    {
        global $wpdb;
        if (!is_object($wpdb) || !isset($wpdb->options) || !method_exists($wpdb, 'prepare') || !method_exists($wpdb, 'get_col')) {
            return;
        }

        $prefix = method_exists($wpdb, 'esc_like') ? $wpdb->esc_like('_transient_' . self::SESSION_CHECK_PREFIX) : '_transient_' . self::SESSION_CHECK_PREFIX;
        $timeoutPrefix = method_exists($wpdb, 'esc_like') ? $wpdb->esc_like('_transient_timeout_' . self::SESSION_CHECK_PREFIX) : '_transient_timeout_' . self::SESSION_CHECK_PREFIX;
        $rows = $wpdb->get_col($wpdb->prepare(
            "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s LIMIT 1000",
            $prefix . '%',
            $timeoutPrefix . '%'
        ));

        foreach ((array) $rows as $row) {
            $name = (string) $row;
            $transient = preg_replace('/^_transient_timeout_/', '', $name);
            $transient = preg_replace('/^_transient_/', '', is_string($transient) ? $transient : '');
            if (is_string($transient) && strpos($transient, self::SESSION_CHECK_PREFIX) === 0 && function_exists('delete_transient')) {
                delete_transient($transient);
            }
        }
    }

    /**
     * @param array<string,mixed>|null $feed
     * @return array<int,array<string,mixed>>
     */
    public function availableUpdates(?array $feed = null): array
    {
        $feed = $feed ?: $this->fetchFeed(false);
        $products = isset($feed['products']) && is_array($feed['products']) ? $feed['products'] : [];
        $installed = $this->installedVersions();
        $updates = [];

        foreach ($products as $id => $product) {
            $isMainPlugin = $id === 'shield-x';
            if (
                !is_string($id)
                || !is_array($product)
                || (string) ($product['type'] ?? '') !== ($isMainPlugin ? 'plugin' : 'addon')
                || !isset($installed[$id])
            ) {
                continue;
            }

            if ($this->productHasUpdate($product, (string) $installed[$id]) && !$this->requiresNewerShieldX($product)) {
                $product['id'] = $id;
                $product['installed_version'] = (string) $installed[$id];
                $updates[] = $product;
            }
        }

        usort($updates, static function (array $a, array $b): int {
            $aId = (string) ($a['id'] ?? '');
            $bId = (string) ($b['id'] ?? '');
            if ($aId === self::ID) {
                return 1;
            }
            if ($bId === self::ID) {
                return -1;
            }

            return strcmp($aId, $bId);
        });

        return $updates;
    }

    /**
     * @return array<string,mixed>
     */
    public function applyAddonUpdates(bool $force): array
    {
        $license = $this->validateLicenseForUpdate();
        if (empty($license['ok']) || LicenseSettings::sanitizeStatus((string) ($license['status'] ?? '')) !== LicenseSettings::STATUS_ACTIVE) {
            return ['ok' => false, 'message' => (string) ($license['message'] ?? 'A live active SHIELD-X license check is required before private updates can run.')];
        }

        $updates = array_values(array_filter($this->availableUpdates($this->fetchFeed($force)), static function (array $product): bool {
            return (string) ($product['id'] ?? '') !== 'shield-x';
        }));

        if ($updates === []) {
            $this->appendLog('No add-on updates available.');

            return ['ok' => true, 'message' => 'No add-on updates available.', 'updated' => 0, 'failed' => 0];
        }

        return $this->installAddonProducts($updates);
    }

    /**
     * @return array<string,mixed>
     */
    public function applyProductUpdate(string $id, bool $force): array
    {
        $license = $this->validateLicenseForUpdate();
        if (empty($license['ok']) || LicenseSettings::sanitizeStatus((string) ($license['status'] ?? '')) !== LicenseSettings::STATUS_ACTIVE) {
            return ['ok' => false, 'message' => (string) ($license['message'] ?? 'A live active SHIELD-X license check is required before private updates can run.')];
        }

        $id = self::sanitizeProductId($id);
        if ($id === '') {
            return ['ok' => false, 'message' => 'Update package was not recognized.'];
        }

        if ($id === 'shield-x') {
            return ['ok' => false, 'message' => 'Main SHIELD-X updates are installed from the WordPress Updates screen.'];
        }

        $feed = $this->fetchFeed($force);
        if (empty($feed['ok'])) {
            return ['ok' => false, 'message' => (string) ($feed['message'] ?? 'Private update feed is unavailable.')];
        }

        $products = isset($feed['products']) && is_array($feed['products']) ? $feed['products'] : [];
        $product = isset($products[$id]) && is_array($products[$id]) ? $products[$id] : [];
        if ($product === [] || (string) ($product['type'] ?? 'addon') !== 'addon') {
            return ['ok' => false, 'message' => 'Update package was not found in the private feed.'];
        }

        if ($this->requiresNewerShieldX($product)) {
            return ['ok' => false, 'message' => $this->compatibilityMessage($product)];
        }

        $installed = $this->installedVersions();
        if (isset($installed[$id]) && !$this->productHasUpdate($product, (string) $installed[$id])) {
            return ['ok' => true, 'message' => 'Package is already current.', 'updated' => 0, 'failed' => 0];
        }

        $product['id'] = $id;
        if (isset($installed[$id])) {
            $product['installed_version'] = (string) $installed[$id];
        }

        return $this->installAddonProducts([$product]);
    }

    /**
     * @param array<int,array<string,mixed>> $products
     * @return array<string,mixed>
     */
    private function installAddonProducts(array $products): array
    {
        $updated = 0;
        $failed = 0;
        $installed = $this->installedVersions();
        foreach ($products as $product) {
            $id = (string) ($product['id'] ?? '');
            if ($id === '' || $id === 'shield-x') {
                continue;
            }

            if ($this->requiresNewerShieldX($product)) {
                $failed++;
                $message = $this->compatibilityMessage($product);
                $this->appendLog('Update skipped for ' . $id . ': ' . $message);
                continue;
            }

            $verb = isset($installed[$id]) ? 'Updated' : 'Installed';
            $download = $this->downloadAndVerifyPackage($product);
            if (empty($download['ok'])) {
                $failed++;
                $this->appendLog('Update failed for ' . $id . ': ' . (string) ($download['message'] ?? 'download failed'));
                continue;
            }

            try {
                $result = $this->installExtensionZip((string) $download['path'], $id . '.zip', (string) ($product['version'] ?? ''));
            } finally {
                $this->cleanupTemp((string) $download['path']);
            }
            if (empty($result['ok'])) {
                $failed++;
                $this->appendLog('Update failed for ' . $id . ': ' . (string) ($result['message'] ?? 'install failed'));
                continue;
            }

            $recoveryRefresh = $this->refreshRecoveryVaultAfterAddonUpdate($id);
            if (empty($recoveryRefresh['ok'])) {
                $failed++;
                $this->appendLog('Update failed for ' . $id . ': ' . (string) ($recoveryRefresh['message'] ?? 'Recovery vault refresh failed.'));
                continue;
            }
            if ((string) ($recoveryRefresh['status'] ?? '') === 'refreshed') {
                $this->appendLog('Refreshed Recovery vault layers: ' . implode(', ', array_map('strval', (array) ($recoveryRefresh['refreshed'] ?? []))) . '.');
            }

            $updated++;
            $this->appendLog($verb . ' ' . $id . ' to ' . (string) ($product['version'] ?? 'unknown') . '.');
        }

        $message = sprintf('Add-on package actions complete. Completed: %d. Failed: %d.', $updated, $failed);
        $this->saveState([
            'last_update_at' => gmdate('c'),
            'last_update_result' => [
                'updated' => $updated,
                'failed' => $failed,
                'message' => $message,
            ],
        ]);

        return ['ok' => $failed === 0, 'message' => $message, 'updated' => $updated, 'failed' => $failed];
    }

    /**
     * @return array<string,mixed>
     */
    private function refreshRecoveryVaultAfterAddonUpdate(string $id): array
    {
        if ($id !== 'shieldx-recovery') {
            return ['ok' => true, 'status' => 'not_applicable'];
        }

        $this->loadRecoveryInstallerForRefresh();
        $installerClass = '\\ShieldXRecovery\\RecoveryInstaller';
        if (!class_exists($installerClass) || !method_exists($installerClass, 'fromWordPress')) {
            return [
                'ok' => false,
                'status' => 'failed',
                'message' => 'Recovery package installed but the Recovery vault refresh code is unavailable.',
            ];
        }

        try {
            $installer = $installerClass::fromWordPress();
            if (method_exists($installer, 'refreshInstalledLayers')) {
                return $installer->refreshInstalledLayers();
            }

            $status = method_exists($installer, 'status') ? $installer->status() : [];
            $components = self::recoveryRefreshComponentsFromStatus(is_array($status) ? $status : []);
            if ($components === []) {
                return [
                    'ok' => true,
                    'status' => 'skipped',
                    'message' => 'Recovery vault is not installed; no layers were refreshed.',
                    'refreshed' => [],
                ];
            }

            $result = method_exists($installer, 'install') ? $installer->install($components, []) : ['ok' => false, 'message' => 'Recovery installer cannot refresh layers.'];
            $result = is_array($result) ? $result : ['ok' => false, 'message' => 'Recovery installer returned an invalid refresh result.'];
            $result['status'] = !empty($result['ok']) ? 'refreshed' : 'failed';
            $result['refreshed'] = $components;
            if (!empty($result['ok'])) {
                $result['message'] = 'Installed Recovery layers refreshed from the latest add-on package.';
            }

            return $result;
        } catch (\Throwable $error) {
            return [
                'ok' => false,
                'status' => 'failed',
                'message' => 'Recovery package installed but installed vault layers could not be refreshed: ' . self::cleanText($error->getMessage()),
            ];
        }
    }

    private function loadRecoveryInstallerForRefresh(): void
    {
        if (class_exists('\\ShieldXRecovery\\RecoveryInstaller')) {
            return;
        }

        $baseDir = $this->extensionBaseDir();
        if ($baseDir === '') {
            return;
        }

        $recoveryDir = rtrim($baseDir, '/\\') . DIRECTORY_SEPARATOR . 'shieldx-recovery';
        foreach (['includes/RecoveryRepository.php', 'includes/RecoveryInstaller.php'] as $relative) {
            $path = $recoveryDir . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relative);
            if (is_readable($path)) {
                require_once $path;
            }
        }
    }

    /**
     * @param array<string,mixed> $status
     * @return array<int,string>
     */
    private static function recoveryRefreshComponentsFromStatus(array $status): array
    {
        $components = [];
        if (!empty($status['vault_ready'])) {
            $components[] = 'vault';
        }
        if (!empty($status['early_waf_installed'])) {
            $components[] = 'early_waf';
        }
        if (!empty($status['runner_installed'])) {
            $components[] = 'runner';
        }
        if (!empty($status['mu_installed'])) {
            $components[] = 'mu';
        }

        return $components;
    }

    /**
     * @param array<string,mixed> $payload
     * @return array<string,mixed>
     */
    public static function normalizeFeed(array $payload): array
    {
        if (empty($payload['ok'])) {
            return [
                'ok' => false,
                'message' => self::cleanText((string) ($payload['message'] ?? 'Private update feed rejected the request.')),
                'products' => [],
            ];
        }

        $products = [];
        foreach ((array) ($payload['products'] ?? []) as $key => $item) {
            if (!is_array($item)) {
                continue;
            }

            $id = self::sanitizeProductId((string) ($item['id'] ?? $key));
            $version = self::sanitizeVersion((string) ($item['version'] ?? ''));
            $sha256 = strtolower((string) ($item['sha256'] ?? ''));
            if ($id === '' || $version === '' || !preg_match('/^[a-f0-9]{64}$/', $sha256)) {
                continue;
            }

            $type = (string) ($item['type'] ?? ($id === 'shield-x' ? 'plugin' : 'addon'));
            $downloadUrl = self::sanitizePackageUrl((string) ($item['download_url'] ?? ''));
            $packageSignature = $id === 'shield-x' && isset($item['package_signature']) && is_array($item['package_signature'])
                ? self::mainPackageSignature(['sha256' => $sha256, 'package_signature' => $item['package_signature']])
                : [];
            if (($id === 'shield-x' && ($type !== 'plugin' || $downloadUrl === '' || $packageSignature === [])) || ($id !== 'shield-x' && $type !== 'addon')) {
                continue;
            }

            $products[$id] = [
                'id' => $id,
                'name' => self::cleanText((string) ($item['name'] ?? $id)),
                'type' => $id === 'shield-x' ? 'plugin' : 'addon',
                'version' => $version,
                'sha256' => $sha256,
                'size' => max(0, (int) ($item['size'] ?? 0)),
                'download_url' => $downloadUrl,
                'requires' => self::cleanText((string) ($item['requires'] ?? '')),
                'min_shieldx_version' => self::sanitizeVersion((string) ($item['min_shieldx_version'] ?? '')),
                'requires_php' => self::cleanText((string) ($item['requires_php'] ?? '7.4')),
                'tested' => self::cleanText((string) ($item['tested'] ?? '')),
                'changelog' => self::cleanText((string) ($item['changelog'] ?? '')),
            ];
            if ($id === 'shield-x') {
                $products[$id]['icons'] = self::mainPluginIcons((array) ($item['icons'] ?? []));
            }
            if ($packageSignature !== []) {
                $products[$id]['package_signature'] = $packageSignature;
            }
        }

        return [
            'ok' => true,
            'message' => self::cleanText((string) ($payload['message'] ?? '')),
            'generated_at' => self::cleanText((string) ($payload['generated_at'] ?? '')),
            'protected' => !empty($payload['protected']),
            'server_build' => self::sanitizeDiagnosticToken((string) ($payload['server_build'] ?? '')),
            'validation_code' => self::sanitizeDiagnosticToken((string) ($payload['validation_code'] ?? '')),
            'products' => $products,
        ];
    }

    public function feedUrl(): string
    {
        $url = defined('SHIELDX_UPDATES_FEED_URL') ? (string) SHIELDX_UPDATES_FEED_URL : self::DEFAULT_FEED_URL;
        if (function_exists('apply_filters')) {
            try {
                $url = (string) apply_filters('shieldx_updates_feed_url', $url);
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X Updates feed URL filter failed: ' . $error->getMessage());
            }
        }

        return self::sanitizeFeedUrl($url) ?: self::DEFAULT_FEED_URL;
    }

    private function sessionFeedCheckCacheKey(): string
    {
        $capability = defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options';
        if (function_exists('current_user_can') && !current_user_can($capability)) {
            return '';
        }

        $userId = function_exists('get_current_user_id') ? (int) get_current_user_id() : 0;
        $sessionToken = function_exists('wp_get_session_token') ? trim((string) wp_get_session_token()) : '';
        if ($userId <= 0 || $sessionToken === '') {
            return '';
        }

        $license = LicenseSettings::fromWordPress();
        $licenseKey = $license->licenseKey();
        if (!$this->licenseActive($license) || $licenseKey === '') {
            return '';
        }

        $versionInventory = $this->versionInventoryHash();

        return self::SESSION_CHECK_PREFIX . hash('sha256', (string) $userId . '|' . $sessionToken . '|' . hash('sha256', $licenseKey) . '|' . $this->feedUrl() . '|' . $versionInventory);
    }

    private function versionInventoryHash(): string
    {
        $versions = $this->installedVersions();
        ksort($versions);
        $encoded = function_exists('wp_json_encode') ? wp_json_encode($versions) : '';

        return is_string($encoded) && $encoded !== '' ? hash('sha256', $encoded) : '';
    }

    /**
     * @return array<string,bool>
     */
    public function settings(): array
    {
        $stored = function_exists('get_option') ? get_option(self::SETTINGS_OPTION, []) : [];
        $stored = is_array($stored) ? $stored : [];

        return [
            'enabled' => array_key_exists('enabled', $stored) ? !empty($stored['enabled']) : true,
            'auto_updates' => array_key_exists('auto_updates', $stored) ? !empty($stored['auto_updates']) : false,
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function state(): array
    {
        $stored = function_exists('get_option') ? get_option(self::STATE_OPTION, []) : [];
        if (!is_array($stored)) {
            $stored = [];
        }

        return array_merge([
            'last_checked_at' => '',
            'last_error' => '',
            'feed' => [],
            'version_inventory_hash' => '',
            'last_update_at' => '',
            'last_update_result' => [],
            'log' => [],
        ], $stored);
    }

    /**
     * @return array<string,string>
     */
    private function installedVersions(): array
    {
        $versions = [
            'shield-x' => defined('SHIELDX_VERSION') ? (string) SHIELDX_VERSION : '0.0.0',
        ];

        foreach (AddonRegistry::fromWordPress()->addonItems() as $addon) {
            $id = self::sanitizeProductId((string) ($addon['id'] ?? ''));
            $version = self::sanitizeVersion((string) ($addon['version'] ?? ''));
            $source = (string) ($addon['source'] ?? '');
            if ($id !== '' && $version !== '' && in_array($source, ['local_folder', 'bundled_module', 'private_extension'], true)) {
                $versions[$id] = $version;
            }
        }

        foreach ($this->installedExtensionVersionsFromDisk() as $id => $version) {
            $versions[$id] = $version;
        }

        // The Updates addon runs inside the private companion plugin, whose
        // version is separate from the individual extension manifests.
        if (defined('SHIELDX_EXTENSIONS_VERSION')) {
            $companionVersion = self::sanitizeVersion((string) SHIELDX_EXTENSIONS_VERSION);
            if ($companionVersion !== '') {
                $versions['shieldx-extensions'] = $companionVersion;
            }
        }

        if (!isset($versions[self::ID]) && defined('SHIELDX_UPDATES_VERSION')) {
            $versions[self::ID] = (string) SHIELDX_UPDATES_VERSION;
        }

        return $versions;
    }

    /**
     * The private companion remains in the version inventory so feed requests
     * and automatic update runs can maintain it. It is not a separate product
     * in the administrator-facing update UI.
     *
     * @param array<int,array<string,mixed>> $updates
     * @return array<int,array<string,mixed>>
     */
    private function updatesForDisplay(array $updates): array
    {
        return array_values(array_filter($updates, static function (array $update): bool {
            return self::isProductVisibleInAdmin((string) ($update['id'] ?? ''));
        }));
    }

    private static function isProductVisibleInAdmin(string $id): bool
    {
        return $id !== 'shieldx-extensions';
    }

    /**
     * @return array<string,string>
     */
    private function installedExtensionVersionsFromDisk(): array
    {
        $baseDir = $this->extensionBaseDir();
        if ($baseDir === '' || !is_dir($baseDir) || !is_readable($baseDir)) {
            return [];
        }

        $items = scandir($baseDir);
        if (!is_array($items)) {
            return [];
        }

        $versions = [];
        foreach ($items as $item) {
            $id = self::sanitizeProductId((string) $item);
            if ($item === '.' || $item === '..' || $id === '' || $id !== (string) $item) {
                continue;
            }

            $file = rtrim($baseDir, '/\\') . DIRECTORY_SEPARATOR . $id . DIRECTORY_SEPARATOR . 'addon.php';
            if (!is_readable($file)) {
                continue;
            }

            $headers = $this->extensionFileHeaders($file);
            $version = self::sanitizeVersion((string) ($headers['version'] ?? ''));
            if ($version !== '') {
                $versions[$id] = $version;
            }
        }

        return $versions;
    }

    /**
     * @return array<string,string>
     */
    private function extensionFileHeaders(string $file): array
    {
        $contents = file_get_contents($file, false, null, 0, 8192);
        if (!is_string($contents)) {
            return [];
        }

        $headers = [];
        foreach (['Version' => 'version', 'Module ID' => 'id', 'Add-on ID' => 'id'] as $label => $key) {
            if (preg_match('/^[ \t*#@]*' . preg_quote($label, '/') . ':\s*(.+)$/mi', $contents, $match)) {
                $headers[$key] = trim((string) $match[1]);
            }
        }

        return $headers;
    }

    /**
     * @param array<string,mixed> $license
     */
    private function licenseActive(?LicenseSettings $settings = null): bool
    {
        $settings = $settings ?: LicenseSettings::fromWordPress();
        $summary = $settings->summary();

        return LicenseSettings::sanitizeStatus((string) ($summary['status'] ?? '')) === LicenseSettings::STATUS_ACTIVE
            && $settings->licenseKey() !== '';
    }

    private function licenseGateMessage(LicenseSettings $settings): string
    {
        $summary = $settings->summary();
        if ($settings->status() === LicenseSettings::STATUS_ACTIVE && empty($summary['has_stored_key'])) {
            return 'The stored SHIELD-X license key is missing or unreadable. Re-enter the activation code to enable private updates.';
        }

        return 'An active SHIELD-X license is required for private updates.';
    }

    /**
     * @return array{ok:bool,status:string,message:string}
     */
    private function validateLicenseForUpdate(): array
    {
        if ($this->licenseValidator) {
            try {
                $result = call_user_func($this->licenseValidator);
            } catch (\Throwable $error) {
                return [
                    'ok' => false,
                    'status' => LicenseSettings::STATUS_ERROR,
                    'message' => 'Live SHIELD-X license validation failed: ' . $error->getMessage(),
                ];
            }
            if (is_array($result)) {
                $status = LicenseSettings::sanitizeStatus((string) ($result['status'] ?? LicenseSettings::STATUS_INACTIVE));

                return [
                    'ok' => array_key_exists('ok', $result) ? (bool) $result['ok'] : $status === LicenseSettings::STATUS_ACTIVE,
                    'status' => $status,
                    'message' => isset($result['message']) && is_scalar($result['message'])
                        ? (string) $result['message']
                        : ($status === LicenseSettings::STATUS_ACTIVE ? 'License validated.' : 'A live active SHIELD-X license check is required before private updates can run.'),
                ];
            }
        }

        if (!class_exists(LicenseManager::class)) {
            return [
                'ok' => false,
                'status' => LicenseSettings::STATUS_ERROR,
                'message' => 'SHIELD-X license manager is unavailable.',
            ];
        }

        return LicenseManager::fromWordPress()->validateForPrivilegedAction();
    }

    /**
     * @return array{ok:bool,message:string,payload:array<string,mixed>}
     */
    private function requestFeed(string $licenseKey): array
    {
        $userAgent = 'Xerotact-Updater/' . (defined('SHIELDX_UPDATES_VERSION') ? (string) SHIELDX_UPDATES_VERSION : '2.0.82');
        $body = [
            'key' => $licenseKey,
            'instance' => LicenseSettings::currentInstance(),
        ];
        $args = [
            'timeout' => 20,
            'redirection' => 0,
            'reject_unsafe_urls' => true,
            'sslverify' => true,
            // WordPress transports prioritize this canonical argument over the
            // same value in headers. Keep both to prevent WAF bot probes.
            'user-agent' => $userAgent,
            'headers' => [
                'Accept' => 'application/json',
                'User-Agent' => $userAgent,
            ],
            'body' => $body,
        ];

        if ($this->httpPost) {
            try {
                $response = call_user_func($this->httpPost, $this->feedUrl(), $args);
            } catch (\Throwable $error) {
                return ['ok' => false, 'message' => $this->redact($error->getMessage(), $licenseKey), 'payload' => []];
            }
        } elseif (function_exists('wp_remote_post')) {
            try {
                $response = wp_remote_post($this->feedUrl(), $args);
            } catch (\Throwable $error) {
                return ['ok' => false, 'message' => $this->redact($error->getMessage(), $licenseKey), 'payload' => []];
            }
        } else {
            return ['ok' => false, 'message' => 'WordPress HTTP API is unavailable.', 'payload' => []];
        }

        if (function_exists('is_wp_error') && is_wp_error($response)) {
            $message = method_exists($response, 'get_error_message') ? (string) $response->get_error_message() : 'Private update feed request failed.';

            return ['ok' => false, 'message' => $this->redact($message, $licenseKey), 'payload' => []];
        }

        $code = $this->responseCode($response);
        $rawBody = $this->responseBody($response);
        if ($code < 200 || $code >= 300) {
            $payload = Json::decodeArray($rawBody, self::MAX_FEED_BYTES);
            $message = is_array($payload) ? self::cleanText((string) ($payload['message'] ?? '')) : '';

            return [
                'ok' => false,
                'message' => $message !== '' ? $message : 'Private update feed returned HTTP ' . (string) $code . '.',
                'payload' => [],
            ];
        }

        $payload = Json::decodeArray($rawBody, self::MAX_FEED_BYTES);
        if (!is_array($payload)) {
            return ['ok' => false, 'message' => 'Private update feed response was not valid JSON.', 'payload' => []];
        }

        return ['ok' => true, 'message' => '', 'payload' => $payload];
    }

    /**
     * @param array<string,mixed> $product
     * @return array<string,mixed>
     */
    private function downloadAndVerifyPackage(array $product): array
    {
        $url = self::sanitizePackageUrl((string) ($product['download_url'] ?? ''));

        return $this->downloadAndVerifyPackageUrl($url, $product);
    }

    /**
     * @param array<string,mixed> $product
     * @return array<string,mixed>
     */
    private function downloadAndVerifyPackageUrl(string $url, array $product): array
    {
        $url = self::sanitizePackageUrl($url);
        $expectedHash = (string) ($product['sha256'] ?? '');
        $expectedSize = (int) ($product['size'] ?? 0);
        if ($url === '' || $expectedHash === '') {
            return ['ok' => false, 'message' => 'Package download metadata is incomplete.'];
        }
        if ($expectedSize <= 0) {
            return ['ok' => false, 'message' => 'Package size metadata missing.'];
        }

        if ($this->downloader) {
            try {
                $path = (string) call_user_func($this->downloader, $url, $product);
            } catch (\Throwable $error) {
                return ['ok' => false, 'message' => 'Package download failed: ' . $error->getMessage()];
            }
        } else {
            $path = $this->downloadUrl($url);
        }

        if ($path === '' || !is_readable($path)) {
            return ['ok' => false, 'message' => 'Package download failed.'];
        }

        $actualHash = hash_file('sha256', $path);
        $actualSize = filesize($path);
        if ($actualSize === false || (int) $actualSize <= 0) {
            $this->cleanupTemp($path);

            return ['ok' => false, 'message' => 'Package download was empty.'];
        }
        if (!is_string($actualHash) || strtolower($actualHash) !== strtolower($expectedHash)) {
            $this->cleanupTemp($path);

            return ['ok' => false, 'message' => 'Package hash verification failed.'];
        }

        if ((int) $actualSize !== $expectedSize) {
            $this->cleanupTemp($path);

            return ['ok' => false, 'message' => 'Package size verification failed.'];
        }

        return ['ok' => true, 'path' => $path];
    }

    private function downloadUrl(string $url): string
    {
        $url = self::sanitizePackageUrl($url);
        if ($url === '' || !function_exists('wp_remote_get') || !function_exists('wp_remote_retrieve_response_code')) {
            return '';
        }

        $path = tempnam(sys_get_temp_dir(), 'shieldx-update-');
        if (!is_string($path)) {
            return '';
        }

        try {
            $response = wp_remote_get($url, [
                'timeout' => 300,
                'redirection' => 0,
                'reject_unsafe_urls' => true,
                'sslverify' => true,
                'stream' => true,
                'filename' => $path,
                'user-agent' => 'Xerotact-Updater/' . (defined('SHIELDX_UPDATES_VERSION') ? (string) SHIELDX_UPDATES_VERSION : '2.0.82'),
            ]);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X Updates package download failed: ' . $error->getMessage());
            $this->cleanupTemp($path);

            return '';
        }
        if (function_exists('is_wp_error') && is_wp_error($response)) {
            $this->cleanupTemp($path);
            return '';
        }

        if ((int) wp_remote_retrieve_response_code($response) !== 200 || !is_readable($path)) {
            $this->cleanupTemp($path);
            return '';
        }

        return $path;
    }

    /**
     * @param mixed $hookExtra
     */
    private function isMainPluginUpdateRequest($hookExtra): bool
    {
        if (!is_array($hookExtra)) {
            return true;
        }

        $plugin = isset($hookExtra['plugin']) && is_scalar($hookExtra['plugin']) ? (string) $hookExtra['plugin'] : '';

        return $plugin === '' || $plugin === $this->mainPluginBasename();
    }

    /**
     * @param array<string,mixed> $product
     * @param array<string,string> $signature
     * @return array{ok:bool,message:string}
     */
    private function verifyMainPluginPackage(string $path, array $product, array $signature, string $publicKey): array
    {
        if ($path === '' || !is_readable($path)) {
            return ['ok' => false, 'message' => 'Package download could not be read for signature verification.'];
        }
        if (!function_exists('openssl_verify')) {
            return ['ok' => false, 'message' => 'OpenSSL signature verification is not available on this server.'];
        }

        $expectedHash = strtolower((string) ($product['sha256'] ?? ''));
        $actualHash = hash_file('sha256', $path);
        if (
            !preg_match('/^[a-f0-9]{64}$/', $expectedHash)
            || !is_string($actualHash)
            || !hash_equals($expectedHash, strtolower($actualHash))
        ) {
            return ['ok' => false, 'message' => 'Package signature metadata did not match the downloaded package.'];
        }

        $signatureBytes = base64_decode((string) ($signature['signature'] ?? ''), true);
        if (
            !isset($signature['payload_sha256'])
            || !hash_equals($expectedHash, (string) $signature['payload_sha256'])
            || !is_string($signatureBytes)
            || $signatureBytes === ''
        ) {
            return ['ok' => false, 'message' => 'Package signature metadata is invalid.'];
        }

        $parsedKey = openssl_pkey_get_public($publicKey);
        if ($parsedKey === false || openssl_verify($actualHash, $signatureBytes, $parsedKey, OPENSSL_ALGO_SHA256) !== 1) {
            return ['ok' => false, 'message' => 'Package signature verification failed.'];
        }

        return $this->verifyMainPluginPackageVersion($path, (string) ($product['version'] ?? ''));
    }

    /**
     * @return array{ok:bool,message:string}
     */
    private function verifyMainPluginPackageVersion(string $path, string $expectedVersion): array
    {
        $expectedVersion = self::sanitizeVersion($expectedVersion);
        if ($expectedVersion === '' || !class_exists('\ZipArchive')) {
            return ['ok' => false, 'message' => 'Main package version verification is not available on this server.'];
        }

        $archive = new \ZipArchive();
        if ($archive->open($path) !== true) {
            return ['ok' => false, 'message' => 'Downloaded main package is not a valid ZIP archive.'];
        }

        try {
            $contents = $archive->getFromName($this->mainPluginBasename());
            if (!is_string($contents) || !preg_match('/^\s*\*\s*Version:\s*([^\r\n]+)\s*$/mi', $contents, $match)) {
                return ['ok' => false, 'message' => 'Downloaded main package did not contain a readable version header.'];
            }

            if (self::sanitizeVersion((string) $match[1]) !== $expectedVersion) {
                return ['ok' => false, 'message' => 'Downloaded main package version did not match the signed update metadata.'];
            }
        } finally {
            $archive->close();
        }

        return ['ok' => true, 'message' => ''];
    }

    private function mainPluginBasename(): string
    {
        return defined('SHIELDX_PLUGIN_BASENAME') ? (string) SHIELDX_PLUGIN_BASENAME : 'xerotact-shield-x-security/shield-x.php';
    }

    private function mainPluginSigningPublicKey(): string
    {
        return $this->extensionSigningPublicKey();
    }

    /**
     * @return mixed
     */
    private function mainPackageVerificationError(string $message)
    {
        return class_exists('\WP_Error')
            ? new \WP_Error('shieldx_updates_package_verification_failed', self::cleanText($message))
            : false;
    }

    /**
     * @param array<string,mixed> $feed
     * @return array<string,mixed>
     */
    private function productFromFeed(array $feed, string $id): array
    {
        $products = isset($feed['products']) && is_array($feed['products']) ? $feed['products'] : [];
        $product = $products[$id] ?? [];

        return is_array($product) ? $product : [];
    }

    /**
     * @return array<string,mixed>
     */
    private function cachedFeed(): array
    {
        $state = $this->state();
        $feed = isset($state['feed']) && is_array($state['feed']) ? $state['feed'] : [];

        return $feed;
    }

    /**
     * @param array<string,mixed> $feed
     * @return array<string,mixed>
     */
    private function mainProductForPackageUrl(array $feed, string $packageUrl): array
    {
        if (empty($feed['ok']) || $packageUrl === '') {
            return [];
        }

        $product = $this->productFromFeed($feed, 'shield-x');
        if ($product === [] || self::mainPackageSignature($product) === []) {
            return [];
        }

        $downloadUrl = self::sanitizePackageUrl((string) ($product['download_url'] ?? ''));

        return $downloadUrl !== '' && hash_equals($downloadUrl, $packageUrl) ? $product : [];
    }

    /**
     * @param array<string,mixed> $product
     */
    private function requiresNewerShieldX(array $product): bool
    {
        $minimum = self::sanitizeVersion((string) ($product['min_shieldx_version'] ?? ''));
        if ($minimum === '') {
            return false;
        }

        return version_compare($this->currentShieldXVersion(), $minimum, '<');
    }

    /**
     * @param array<string,mixed> $product
     */
    private function compatibilityMessage(array $product): string
    {
        $minimum = self::sanitizeVersion((string) ($product['min_shieldx_version'] ?? ''));
        if ($minimum === '') {
            return 'Update SHIELD-X before installing this add-on package.';
        }

        return sprintf('Update SHIELD-X to %s or newer before installing this add-on package.', $minimum);
    }

    private function currentShieldXVersion(): string
    {
        return defined('SHIELDX_VERSION') ? self::sanitizeVersion((string) SHIELDX_VERSION) : '0.0.0';
    }

    /**
     * @param array<string,mixed> $product
     */
    private function productHasUpdate(array $product, string $installedVersion): bool
    {
        $version = (string) ($product['version'] ?? '');

        return $version !== '' && $installedVersion !== '' && version_compare($version, $installedVersion, '>');
    }

    /**
     * @param array<string,mixed> $updates
     */
    private function saveState(array $updates): void
    {
        $state = array_merge($this->state(), $updates);
        if (function_exists('update_option')) {
            update_option(self::STATE_OPTION, $state, false);
        }
    }

    /**
     * @param array<string,mixed> $settings
     */
    private function saveSettingsArray(array $settings): void
    {
        if (function_exists('update_option')) {
            update_option(self::SETTINGS_OPTION, [
                'enabled' => !empty($settings['enabled']),
                'auto_updates' => !empty($settings['auto_updates']),
            ], false);
        }
    }

    private function appendLog(string $message): void
    {
        $state = $this->state();
        $log = isset($state['log']) && is_array($state['log']) ? $state['log'] : [];
        array_unshift($log, [
            'time' => gmdate('c'),
            'message' => self::cleanText($message),
        ]);
        $state['log'] = array_slice($log, 0, 20);
        if (function_exists('update_option')) {
            update_option(self::STATE_OPTION, $state, false);
        }
    }

    private function responseCode($response): int
    {
        if (function_exists('wp_remote_retrieve_response_code')) {
            return (int) wp_remote_retrieve_response_code($response);
        }

        return (int) ($response['response']['code'] ?? $response['code'] ?? 0);
    }

    private function responseBody($response): string
    {
        if (function_exists('wp_remote_retrieve_body')) {
            $body = wp_remote_retrieve_body($response);

            return is_string($body) ? $body : '';
        }

        return is_array($response) && isset($response['body']) && is_string($response['body']) ? $response['body'] : '';
    }

    /**
     * @return array<string,mixed>
     */
    private function emptyFeed(string $message): array
    {
        return [
            'ok' => false,
            'message' => self::cleanText($message),
            'products' => [],
            'protected' => false,
        ];
    }

    private function assertCanSave(string $nonceAction): void
    {
        if (function_exists('current_user_can') && !current_user_can($this->capability())) {
            wp_die(esc_html__('You do not have permission to change SHIELD-X update settings.', 'xerotact-shield-x-security'));
        }

        if (function_exists('check_admin_referer')) {
            check_admin_referer($nonceAction);
        }
    }

    private function renderProductsTable(array $feed, array $updates): void
    {
        $feedOk = !empty($feed['ok']);
        $feedMessage = self::cleanText((string) ($feed['message'] ?? ''));
        $products = isset($feed['products']) && is_array($feed['products']) ? $feed['products'] : [];
        $products = array_filter($products, static function ($product, $id): bool {
            return is_array($product) && self::isProductVisibleInAdmin(self::sanitizeProductId((string) $id));
        }, ARRAY_FILTER_USE_BOTH);
        $installed = $this->installedVersions();
        foreach ($installed as $id => $version) {
            if (!self::isProductVisibleInAdmin($id)) {
                continue;
            }

            if (!isset($products[$id]) || !is_array($products[$id])) {
                $products[$id] = [
                    'id' => $id,
                    'name' => $id === 'shield-x' ? 'Xerotact SHIELD-X Security' : 'SHIELD-X ' . ucwords(str_replace('-', ' ', preg_replace('/^shieldx-/', '', $id) ?: $id)),
                    'version' => '',
                ];
            }
        }
        if ($products === []) {
            ?>
            <p class="shieldx-empty"><?php echo esc_html((string) ($feed['message'] ?? 'No private update metadata is available yet.')); ?></p>
            <?php
            return;
        }

        $updateIds = [];
        $updateMap = [];
        foreach ($updates as $update) {
            $updateId = (string) ($update['id'] ?? '');
            $updateIds[$updateId] = true;
            $updateMap[$updateId] = $update;
        }
        ?>
        <?php if (!$feedOk && $feedMessage !== '') : ?>
            <p class="shieldx-muted shieldx-updates-feed-message"><?php echo esc_html(sprintf('Private update feed: %s', $feedMessage)); ?></p>
        <?php endif; ?>
        <div class="shieldx-rule-table-wrap">
            <table class="widefat striped shieldx-updates-table">
                <thead>
                    <tr>
                        <th><?php echo esc_html__('Product', 'xerotact-shield-x-security'); ?></th>
                        <th><?php echo esc_html__('Installed', 'xerotact-shield-x-security'); ?></th>
                        <th><?php echo esc_html__('Latest', 'xerotact-shield-x-security'); ?></th>
                        <th><?php echo esc_html__('State', 'xerotact-shield-x-security'); ?></th>
                        <th><?php echo esc_html__('Action', 'xerotact-shield-x-security'); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($products as $id => $product) : ?>
                        <?php if (!is_array($product)) {
                            continue;
                        } ?>
                        <?php
                        $productId = self::sanitizeProductId((string) $id);
                        if ($productId === '' || !self::isProductVisibleInAdmin($productId)) {
                            continue;
                        }
                        $productType = (string) ($product['type'] ?? ($productId === 'shield-x' ? 'plugin' : 'addon'));
                        $installedVersion = (string) ($installed[$productId] ?? 'Not installed');
                        $isInstalled = isset($installed[$productId]);
                        $requiresNewerShieldX = $this->requiresNewerShieldX($product);
                        $isUpdate = isset($updateIds[$productId]);
                        $canInstall = !$isInstalled && $productType === 'addon' && !empty($product['download_url']) && !$requiresNewerShieldX;
                        $hasFeedVersion = (string) ($product['version'] ?? '') !== '';
                        $statusTone = ($isUpdate || $canInstall || $requiresNewerShieldX || !$feedOk || !$hasFeedVersion) ? 'warn' : 'good';
                        ?>
                        <tr>
                            <td><strong><?php echo esc_html((string) ($product['name'] ?? $productId)); ?></strong></td>
                            <td><?php echo esc_html($installedVersion); ?></td>
                            <td><?php echo esc_html((string) (($product['version'] ?? '') !== '' ? $product['version'] : '-')); ?></td>
                            <td>
                                <span class="<?php echo esc_attr('shieldx-status-pill shieldx-status-pill--' . $statusTone); ?>">
                                    <?php
                                    if ($requiresNewerShieldX) {
                                        echo esc_html__('Update SHIELD-X first', 'xerotact-shield-x-security');
                                    } elseif ($isUpdate) {
                                        echo esc_html__('Update available', 'xerotact-shield-x-security');
                                    } elseif ($canInstall) {
                                        echo esc_html__('Not installed', 'xerotact-shield-x-security');
                                    } elseif (!$feedOk) {
                                        echo esc_html__('Feed unavailable', 'xerotact-shield-x-security');
                                    } elseif (!$hasFeedVersion) {
                                        echo esc_html__('Not in feed', 'xerotact-shield-x-security');
                                    } else {
                                        echo esc_html__('Current', 'xerotact-shield-x-security');
                                    }
                                    ?>
                                </span>
                            </td>
                            <td>
                                <?php $this->renderProductAction($productId, $product, isset($updateMap[$productId]) ? $updateMap[$productId] : [], $isUpdate, $canInstall); ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php
    }

    /**
     * @param array<string,mixed> $product
     * @param array<string,mixed> $update
     */
    private function renderProductAction(string $id, array $product, array $update, bool $isUpdate, bool $canInstall): void
    {
        if ($this->requiresNewerShieldX($product)) {
            ?>
            <span class="shieldx-muted"><?php echo esc_html($this->compatibilityMessage($product)); ?></span>
            <?php
            return;
        }

        if ($id === 'shield-x' && $isUpdate) {
            ?>
            <a class="button" href="<?php echo esc_url($this->adminUrl('update-core.php')); ?>"><?php echo esc_html__('Update', 'xerotact-shield-x-security'); ?></a>
            <?php
            return;
        }

        if (!$isUpdate && !$canInstall) {
            ?>
            <span class="shieldx-muted"><?php echo esc_html__('No action', 'xerotact-shield-x-security'); ?></span>
            <?php
            return;
        }

        $productId = (string) (($update['id'] ?? '') !== '' ? $update['id'] : ($product['id'] ?? $id));
        ?>
        <form method="post" action="<?php echo esc_url($this->adminUrl('admin-post.php')); ?>" class="shieldx-row-action-form shieldx-updates-row-action">
            <input type="hidden" name="action" value="shieldx_updates_run_product">
            <input type="hidden" name="product_id" value="<?php echo esc_attr($productId); ?>">
            <?php $this->nonceField(self::NONCE_RUN_PRODUCT); ?>
            <button type="submit" class="button"><?php echo esc_html($canInstall && !$isUpdate ? __('Install', 'xerotact-shield-x-security') : __('Update', 'xerotact-shield-x-security')); ?></button>
        </form>
        <?php
    }

    /**
     * @param array<string,mixed> $state
     */
    private function renderLog(array $state): void
    {
        $log = isset($state['log']) && is_array($state['log']) ? $state['log'] : [];
        if ($log === []) {
            ?>
            <p class="shieldx-empty"><?php echo esc_html__('No update activity recorded yet.', 'xerotact-shield-x-security'); ?></p>
            <?php
            return;
        }
        ?>
        <div class="shieldx-rule-table-wrap">
            <table class="widefat striped">
                <thead>
                    <tr>
                        <th><?php echo esc_html__('Time', 'xerotact-shield-x-security'); ?></th>
                        <th><?php echo esc_html__('Message', 'xerotact-shield-x-security'); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($log as $entry) : ?>
                        <?php if (!is_array($entry)) {
                            continue;
                        } ?>
                        <tr>
                            <td><?php echo esc_html($this->shortDate((string) ($entry['time'] ?? ''))); ?></td>
                            <td><?php echo esc_html((string) ($entry['message'] ?? '')); ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php
    }

    private function metric(string $label, string $value, string $tone): void
    {
        ?>
        <article class="<?php echo esc_attr('shieldx-metric shieldx-metric--' . $tone); ?>">
            <div>
                <span><?php echo esc_html($label); ?></span>
                <strong><?php echo esc_html($value !== '' ? $value : '-'); ?></strong>
            </div>
        </article>
        <?php
    }

    private function capability(): string
    {
        return defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options';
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

    private function postedFlag(string $key): bool
    {
        if (!isset($_POST[$key])) {
            return false;
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The unslashed POST value is accepted only as a scalar exact-match boolean flag.
        $raw = function_exists('wp_unslash') ? wp_unslash($_POST[$key]) : $_POST[$key];

        return is_scalar($raw) && (string) $raw === '1';
    }

    private function postedProductId(string $key): string
    {
        if (!isset($_POST[$key])) {
            return '';
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The unslashed scalar POST value is validated by sanitizeProductId() below.
        $raw = function_exists('wp_unslash') ? wp_unslash($_POST[$key]) : $_POST[$key];
        $value = is_scalar($raw) ? (string) $raw : '';

        return self::sanitizeProductId($value);
    }

    private function queryText(string $key): string
    {
        if (!isset($_GET[$key])) {
            return '';
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The unslashed scalar query value is normalized and length-limited by cleanText() below.
        $raw = function_exists('wp_unslash') ? wp_unslash($_GET[$key]) : $_GET[$key];
        $value = is_scalar($raw) ? (string) $raw : '';
        if (in_array($key, self::FLASH_QUERY_KEYS, true)) {
            return $value === '1' ? AdminFlashNotice::consume($key) : '';
        }

        return self::cleanText($value);
    }

    /**
     * @param array<string,string> $query
     */
    private function redirect(array $query): void
    {
        $query = AdminFlashNotice::protectQuery($query, self::FLASH_QUERY_KEYS);
        $url = $this->adminUrl('admin.php?page=' . self::PAGE);
        if (function_exists('add_query_arg')) {
            $url = add_query_arg($query, $url);
        }

        if (function_exists('wp_safe_redirect')) {
            wp_safe_redirect($url);
            exit;
        }
    }

    private function cleanupTemp(string $path): void
    {
        if ($path !== '' && is_file($path)) {
            unlink($path);
        }
    }

    /**
     * Installs a signed private extension package into the private companion plugin.
     *
     * This intentionally lives in the private Updates extension rather than the
     * WordPress.org main plugin, so the public package has no executable add-on
     * install/update surface.
     *
     * @return array<string,mixed>
     */
    private function installExtensionZip(string $zipPath, string $expectedPackageName, string $expectedVersion = ''): array
    {
        $id = self::sanitizeProductId((string) preg_replace('/\.zip$/i', '', basename($expectedPackageName)));
        if ($id === '') {
            return ['ok' => false, 'message' => 'Extension package id was not recognized.'];
        }

        $baseDir = $this->extensionBaseDir();
        if ($baseDir === '') {
            return ['ok' => false, 'message' => 'Private extension directory is not available.'];
        }

        if (!class_exists('\\ZipArchive') || !is_readable($zipPath)) {
            return ['ok' => false, 'message' => 'Extension package could not be opened.'];
        }

        $archive = new \ZipArchive();
        if ($archive->open($zipPath) !== true) {
            return ['ok' => false, 'message' => 'Extension package is not a valid ZIP archive.'];
        }

        try {
            $validation = $this->validateExtensionZip($archive, $id, $expectedVersion);
            if (empty($validation['ok'])) {
                return $validation;
            }

            $tempDir = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'shieldx-extension-' . bin2hex(random_bytes(8));
            if (!mkdir($tempDir, 0700, true) && !is_dir($tempDir)) {
                return ['ok' => false, 'message' => 'Could not create temporary extension directory.'];
            }

            try {
                if (!$archive->extractTo($tempDir)) {
                    return ['ok' => false, 'message' => 'Could not extract extension package.'];
                }

                $sourceDir = $tempDir . DIRECTORY_SEPARATOR . $id;
                if (!is_dir($sourceDir) || !is_readable($sourceDir . DIRECTORY_SEPARATOR . 'addon.php')) {
                    return ['ok' => false, 'message' => 'Extension package did not contain the expected addon.php file.'];
                }

                if (!is_dir($baseDir) && !mkdir($baseDir, 0755, true) && !is_dir($baseDir)) {
                    return ['ok' => false, 'message' => 'Could not create private extension directory.'];
                }

                clearstatcache(true, $baseDir);
                $baseReal = realpath($baseDir);
                if (!is_string($baseReal)) {
                    return ['ok' => false, 'message' => 'Private extension directory could not be resolved.'];
                }

                $targetDir = rtrim($baseReal, '/\\') . DIRECTORY_SEPARATOR . $id;
                if (!$this->isPathInside($targetDir, $baseReal)) {
                    return ['ok' => false, 'message' => 'Extension target directory is invalid.'];
                }

                if (is_link($targetDir)) {
                    return ['ok' => false, 'message' => 'Extension target directory is invalid.'];
                }

                $stagingDir = rtrim($baseReal, '/\\') . DIRECTORY_SEPARATOR . '.' . $id . '-staging-' . bin2hex(random_bytes(8));
                if (!$this->isPathInside($stagingDir, $baseReal) || file_exists($stagingDir)) {
                    return ['ok' => false, 'message' => 'Could not prepare a private extension staging directory.'];
                }

                try {
                    // Copy and validate the candidate before moving an existing
                    // add-on. A failed copy therefore leaves the live version in
                    // place instead of deleting it first.
                    $this->copyDirectory($sourceDir, $stagingDir);
                    if (!$this->recordInstalledExtension($baseReal, $id)) {
                        return ['ok' => false, 'message' => 'Could not update the private extension registry.'];
                    }
                    $this->replaceExtensionDirectory($stagingDir, $targetDir, $baseReal, $id);
                    $stagingDir = '';
            RuntimeCacheInvalidator::invalidateDirectory($targetDir);
            \ShieldX\Core\RequestCache::clear();
            RuntimeCacheInvalidator::clearPluginUpdateCache();
                    clearstatcache();

                    return ['ok' => true, 'message' => 'Extension package installed.'];
                } finally {
                    if ($stagingDir !== '') {
                        $this->removeDirectory($stagingDir, $baseReal);
                    }
                }
            } finally {
                $this->removeDirectory($tempDir, sys_get_temp_dir());
            }
        } catch (\Throwable $error) {
            return ['ok' => false, 'message' => 'Extension package install failed: ' . self::cleanText($error->getMessage())];
        } finally {
            $archive->close();
        }
    }

    private function extensionBaseDir(): string
    {
        if (defined('SHIELDX_EXTENSIONS_DIR')) {
            return rtrim((string) SHIELDX_EXTENSIONS_DIR, '/\\') . DIRECTORY_SEPARATOR . 'addons';
        }

        if (defined('SHIELDX_ADDON_DIR')) {
            return rtrim((string) SHIELDX_ADDON_DIR, '/\\');
        }

        if (defined('SHIELDX_UPDATES_DIR')) {
            return dirname(rtrim((string) SHIELDX_UPDATES_DIR, '/\\'));
        }

        return '';
    }

    /**
     * Keep the active companion's add-on registry in sync with every verified
     * individual package install. The registry lets the companion load newly
     * installed add-ons without a hard-coded bootstrap list.
     */
    private function recordInstalledExtension(string $baseDir, string $id): bool
    {
        $baseReal = realpath($baseDir);
        if (!is_string($baseReal) || !is_dir($baseReal)) {
            return false;
        }

        $ids = $this->installedExtensionIds($baseReal);
        if (!in_array($id, $ids, true)) {
            $ids[] = $id;
        }
        sort($ids, SORT_STRING);

        $payloadData = [
            'schema' => 1,
            'addons' => array_values($ids),
        ];
        $payload = function_exists('wp_json_encode')
            ? wp_json_encode($payloadData, JSON_UNESCAPED_SLASHES)
            : call_user_func('json_encode', $payloadData, JSON_UNESCAPED_SLASHES);
        if (!is_string($payload)) {
            return false;
        }

        $path = rtrim($baseReal, '/\\') . DIRECTORY_SEPARATOR . '.shieldx-addons.json';

        return file_put_contents($path, $payload . "\n", LOCK_EX) !== false;
    }

    /**
     * @return array<int,string>
     */
    private function installedExtensionIds(string $baseDir): array
    {
        $path = rtrim($baseDir, '/\\') . DIRECTORY_SEPARATOR . '.shieldx-addons.json';
        $raw = is_readable($path) ? file_get_contents($path) : false;
        $decoded = Json::decodeArray($raw, 65536);
        $candidates = is_array($decoded) && isset($decoded['addons']) && is_array($decoded['addons'])
            ? $decoded['addons']
            : scandir($baseDir);
        $ids = [];
        foreach ((array) $candidates as $candidate) {
            $clean = self::sanitizeProductId((string) $candidate);
            if ($clean === '') {
                continue;
            }

            if (!is_array($decoded) || !isset($decoded['addons'])) {
                $file = rtrim($baseDir, '/\\') . DIRECTORY_SEPARATOR . $clean . DIRECTORY_SEPARATOR . 'addon.php';
                if (!is_file($file) || !is_readable($file)) {
                    continue;
                }
            }
            if (!in_array($clean, $ids, true)) {
                $ids[] = $clean;
            }
        }

        sort($ids, SORT_STRING);

        return $ids;
    }

    /**
     * @return array<string,mixed>
     */
    private function validateExtensionZip(\ZipArchive $archive, string $id, string $expectedVersion = ''): array
    {
        $signatureName = $id . '/shieldx-signature.json';
        $signatureRaw = $archive->getFromName($signatureName);
        if (!is_string($signatureRaw) || $signatureRaw === '') {
            return ['ok' => false, 'message' => 'Extension package signature is missing.'];
        }

        $publicKey = $this->extensionSigningPublicKey();
        if ($publicKey === '') {
            return ['ok' => false, 'message' => 'Extension signing key is not configured.'];
        }
        if (!function_exists('openssl_verify')) {
            return ['ok' => false, 'message' => 'OpenSSL signature verification is not available on this server.'];
        }

        $signature = Json::decodeArray($signatureRaw, 65536);
        if (!is_array($signature)) {
            return ['ok' => false, 'message' => 'Extension package signature is invalid.'];
        }

        $expectedPayloadHash = strtolower((string) ($signature['payload_sha256'] ?? ''));
        $signatureBytes = base64_decode((string) ($signature['signature'] ?? ''), true);
        if (!preg_match('/^[a-f0-9]{64}$/', $expectedPayloadHash) || !is_string($signatureBytes) || $signatureBytes === '') {
            return ['ok' => false, 'message' => 'Extension package signature is invalid.'];
        }

        $payloadEntries = [];
        for ($index = 0; $index < $archive->numFiles; $index++) {
            $stat = $archive->statIndex($index);
            $name = is_array($stat) ? (string) ($stat['name'] ?? '') : '';
            $normalized = str_replace('\\', '/', $name);
            if ($normalized === '' || substr($normalized, -1) === '/') {
                continue;
            }

            $parts = explode('/', $normalized);
            if ($parts[0] !== $id || in_array('..', $parts, true) || strpos($normalized, ':') !== false || strpos($normalized, '//') !== false) {
                return ['ok' => false, 'message' => 'Extension package contains an invalid path.'];
            }

            if ($normalized === $signatureName) {
                continue;
            }

            $contents = $archive->getFromIndex($index);
            if (!is_string($contents)) {
                return ['ok' => false, 'message' => 'Extension package contains an unreadable file.'];
            }

            $payloadEntries[$normalized] = $contents;
        }

        if (!isset($payloadEntries[$id . '/addon.php'])) {
            return ['ok' => false, 'message' => 'Extension package did not contain addon.php.'];
        }

        $expectedVersion = self::sanitizeVersion($expectedVersion);
        if ($expectedVersion === '' || !preg_match('/^[ \t*#@]*Version:\s*(.+)$/mi', $payloadEntries[$id . '/addon.php'], $versionMatch)) {
            return ['ok' => false, 'message' => 'Extension package did not contain a readable version header.'];
        }
        if (self::sanitizeVersion((string) $versionMatch[1]) !== $expectedVersion) {
            return ['ok' => false, 'message' => 'Extension package version did not match the signed update metadata.'];
        }

        if (array_key_exists('files', $signature)) {
            $signedFiles = $signature['files'];
            if (!is_array($signedFiles) || count($signedFiles) !== count($payloadEntries)) {
                return ['ok' => false, 'message' => 'Extension package signed file manifest is invalid.'];
            }
            foreach ($payloadEntries as $name => $contents) {
                $signedHash = isset($signedFiles[$name]) && is_string($signedFiles[$name])
                    ? strtolower(trim($signedFiles[$name]))
                    : '';
                if (preg_match('/^[a-f0-9]{64}$/', $signedHash) !== 1 || !hash_equals($signedHash, hash('sha256', $contents))) {
                    return ['ok' => false, 'message' => 'Extension package signed file manifest did not match its payload.'];
                }
            }
        }

        $actualPayloadHash = $this->extensionPayloadHash($payloadEntries);
        if (!hash_equals($expectedPayloadHash, $actualPayloadHash)) {
            return ['ok' => false, 'message' => 'Extension package payload verification failed.'];
        }

        $parsedKey = openssl_pkey_get_public($publicKey);
        if ($parsedKey !== false && openssl_verify($actualPayloadHash, $signatureBytes, $parsedKey, OPENSSL_ALGO_SHA256) === 1) {
            return ['ok' => true, 'message' => ''];
        }

        return ['ok' => false, 'message' => 'Extension package signature verification failed.'];
    }

    private function extensionSigningPublicKey(): string
    {
        $path = dirname(__DIR__) . '/keys/package-signing-public.pem';
        $key = is_file($path) && is_readable($path) ? file_get_contents($path) : '';
        $key = is_string($key) ? trim($key) : '';
        if (defined('SHIELDX_ADDON_SIGNING_PUBLIC_KEY')) {
            $configured = trim((string) SHIELDX_ADDON_SIGNING_PUBLIC_KEY);
            if ($configured !== '') {
                $key = $configured;
            }
        }
        return trim($key);
    }

    /**
     * @param array<string,string> $entries
     */
    private function extensionPayloadHash(array $entries): string
    {
        ksort($entries);
        $manifest = '';
        foreach ($entries as $name => $contents) {
            $manifest .= $name . "\0" . hash('sha256', $contents) . "\n";
        }

        return hash('sha256', $manifest);
    }

    private function isPathInside(string $path, string $base): bool
    {
        $base = rtrim(str_replace('\\', '/', $base), '/') . '/';
        $path = str_replace('\\', '/', $path);

        return strpos($path . '/', $base) === 0;
    }

    private function copyDirectory(string $source, string $target): void
    {
        if (!mkdir($target, 0755, true) && !is_dir($target)) {
            throw new \RuntimeException('Could not create extension target directory.');
        }

        $items = scandir($source);
        if (!is_array($items)) {
            throw new \RuntimeException('Could not read extension source directory.');
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }

            $sourcePath = $source . DIRECTORY_SEPARATOR . $item;
            $targetPath = $target . DIRECTORY_SEPARATOR . $item;
            if (is_link($sourcePath)) {
                throw new \RuntimeException('Extension package contains a symbolic link.');
            }

            if (is_dir($sourcePath)) {
                $this->copyDirectory($sourcePath, $targetPath);
            } elseif (is_file($sourcePath)) {
                if (!copy($sourcePath, $targetPath)) {
                    throw new \RuntimeException('Could not copy extension package file.');
                }
            }
        }
    }

    private function replaceExtensionDirectory(string $stagingDir, string $targetDir, string $baseDir, string $id): void
    {
        if (!is_dir($stagingDir) || is_link($stagingDir)) {
            throw new \RuntimeException('Could not prepare the extension package for installation.');
        }

        $previousDir = '';
        if (file_exists($targetDir)) {
            if (!is_dir($targetDir) || is_link($targetDir)) {
                throw new \RuntimeException('Existing extension directory is invalid.');
            }

            $previousDir = rtrim($baseDir, '/\\') . DIRECTORY_SEPARATOR . '.' . $id . '-previous-' . bin2hex(random_bytes(8));
            if (!$this->isPathInside($previousDir, $baseDir) || file_exists($previousDir)) {
                throw new \RuntimeException('Could not prepare the existing extension for replacement.');
            }

            if (!@rename($targetDir, $previousDir)) {
                throw new \RuntimeException('Could not preserve the existing extension before replacement.');
            }
        }

        if (!@rename($stagingDir, $targetDir)) {
            $restored = $previousDir === '' || (file_exists($previousDir) && !file_exists($targetDir) && @rename($previousDir, $targetDir));
            if (!$restored) {
                throw new \RuntimeException('Could not install the new extension package or restore the existing extension.');
            }

            throw new \RuntimeException('Could not install the new extension package. The existing extension was restored.');
        }

        if ($previousDir !== '' && file_exists($previousDir)) {
            $this->removeDirectory($previousDir, $baseDir);
        }
    }

    private function removeDirectory(string $path, string $base): void
    {
        $baseReal = realpath($base);
        if (!is_string($baseReal) || !$this->isPathInside($path, $baseReal)) {
            return;
        }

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
                    $this->removeDirectory($path . DIRECTORY_SEPARATOR . $item, $baseReal);
                }
            }
        }

        rmdir($path);
    }

    private function redact(string $message, string $licenseKey): string
    {
        $licenseKey = LicenseSettings::sanitizeLicenseKey($licenseKey);
        if ($licenseKey !== '') {
            $message = str_replace($licenseKey, LicenseSettings::maskLicenseKey($licenseKey), $message);
            $message = str_replace(rawurlencode($licenseKey), LicenseSettings::maskLicenseKey($licenseKey), $message);
        }

        return self::cleanText($message);
    }

    private function shortDate(string $date): string
    {
        if ($date === '') {
            return __('Never', 'xerotact-shield-x-security');
        }

        $timestamp = strtotime($date);
        if ($timestamp === false || $timestamp <= 0) {
            return self::cleanText($date);
        }

        return function_exists('wp_date') ? wp_date('Y-m-d H:i:s T', $timestamp) : gmdate('Y-m-d H:i:s \U\T\C', $timestamp);
    }

    private static function sanitizeProductId(string $id): string
    {
        $id = strtolower(trim($id));
        if ($id === 'shield-x') {
            return $id;
        }

        return preg_match('/^shieldx-[a-z0-9-]+$/', $id) === 1 ? $id : '';
    }

    private static function sanitizeVersion(string $version): string
    {
        $version = trim($version);

        return preg_match('/^[0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.\-]+)?$/', $version) === 1 ? $version : '';
    }

    private static function sanitizeDiagnosticToken(string $token): string
    {
        $token = strtolower(trim($token));

        return preg_match('/^[a-z0-9][a-z0-9._-]{0,63}$/', $token) === 1 ? $token : '';
    }

    /**
     * @param array<string,mixed> $product
     * @return array<string,string>
     */
    private static function mainPackageSignature(array $product): array
    {
        $signature = isset($product['package_signature']) && is_array($product['package_signature']) ? $product['package_signature'] : [];
        $expectedHash = strtolower((string) ($product['sha256'] ?? ''));
        $algorithm = strtolower(trim((string) ($signature['algorithm'] ?? '')));
        $payloadHash = strtolower(trim((string) ($signature['payload_sha256'] ?? '')));
        $encodedSignature = trim((string) ($signature['signature'] ?? ''));
        $signatureBytes = base64_decode($encodedSignature, true);

        if (
            $algorithm !== 'sha256-rsa'
            || !preg_match('/^[a-f0-9]{64}$/', $expectedHash)
            || !preg_match('/^[a-f0-9]{64}$/', $payloadHash)
            || !hash_equals($expectedHash, $payloadHash)
            || $encodedSignature === ''
            || strlen($encodedSignature) > 8192
            || !preg_match('/^[A-Za-z0-9+\/]+={0,2}$/', $encodedSignature)
            || !is_string($signatureBytes)
            || $signatureBytes === ''
        ) {
            return [];
        }

        return [
            'algorithm' => $algorithm,
            'payload_sha256' => $payloadHash,
            'signature' => $encodedSignature,
        ];
    }

    private static function sanitizeUrl(string $url): string
    {
        $url = trim($url);
        if ($url === '' || !filter_var($url, FILTER_VALIDATE_URL)) {
            return '';
        }

        if (function_exists('esc_url_raw')) {
            $url = (string) esc_url_raw($url, ['https']);
        } else {
            $url = filter_var($url, FILTER_SANITIZE_URL);
            $url = is_string($url) ? $url : '';
        }

        return self::isSafeUrl($url) ? $url : '';
    }

    private static function sanitizePackageUrl(string $url): string
    {
        $url = self::sanitizeUrl($url);
        if ($url === '') {
            return '';
        }

        $parts = self::urlParts($url);
        if (!is_array($parts)) {
            return '';
        }

        $host = strtolower(trim((string) ($parts['host'] ?? ''), "[] \t\n\r\0\x0B"));
        $path = (string) ($parts['path'] ?? '');

        return in_array($host, ['xerotact.com', 'www.xerotact.com'], true)
            && strpos($path, '/update-server/shield-x/') === 0
            ? $url
            : '';
    }

    /**
     * @param array<string,mixed> $icons
     * @return array{1x:string,2x:string}
     */
    private static function mainPluginIcons(array $icons): array
    {
        $safeIcons = [];
        foreach (self::DEFAULT_MAIN_PLUGIN_ICON_URLS as $size => $fallbackUrl) {
            $url = self::sanitizePackageUrl((string) ($icons[$size] ?? ''));
            $expectedPath = (string) (parse_url($fallbackUrl, PHP_URL_PATH) ?: '');
            $actualPath = (string) (parse_url($url, PHP_URL_PATH) ?: '');
            if ($url !== '' && $actualPath === $expectedPath) {
                $safeIcons[$size] = $url;
            }
        }

        return count($safeIcons) === count(self::DEFAULT_MAIN_PLUGIN_ICON_URLS)
            ? $safeIcons
            : self::DEFAULT_MAIN_PLUGIN_ICON_URLS;
    }

    private static function sanitizeFeedUrl(string $url): string
    {
        $url = self::sanitizeUrl($url);
        if ($url === '') {
            return '';
        }

        $parts = self::urlParts($url);
        if (!is_array($parts)) {
            return '';
        }

        $host = strtolower(trim((string) ($parts['host'] ?? ''), "[] \t\n\r\0\x0B"));
        $allowed = ['xerotact.com', 'www.xerotact.com'];

        return in_array($host, $allowed, true) ? $url : '';
    }

    private static function isSafeUrl(string $url): bool
    {
        $parts = self::urlParts($url);
        if (!is_array($parts)) {
            return false;
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = strtolower(trim((string) ($parts['host'] ?? ''), "[] \t\n\r\0\x0B"));
        if ($scheme !== 'https' || $host === '') {
            return false;
        }

        if (in_array($host, ['localhost', 'localhost.localdomain'], true)) {
            return false;
        }

        foreach (['.local', '.localhost', '.internal', '.home.arpa'] as $privateSuffix) {
            if (substr($host, -strlen($privateSuffix)) === $privateSuffix) {
                return false;
            }
        }

        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return self::isPublicIp($host);
        }

        return strpos($host, '.') !== false;
    }

    private static function isPublicIp(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    }

    /**
     * @return array<string,mixed>|false
     */
    private static function urlParts(string $url)
    {
        if (function_exists('wp_parse_url')) {
            $parts = wp_parse_url($url);

            return is_array($parts) ? $parts : false;
        }

        $parts = parse_url($url);

        return is_array($parts) ? $parts : false;
    }

    private static function cleanText(string $text): string
    {
        $text = function_exists('wp_strip_all_tags') ? wp_strip_all_tags($text) : (preg_replace('/<[^>]*>/', '', $text) ?: '');
        $text = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $text) ?: '';

        return trim(substr($text, 0, 500));
    }

    /**
     * @return array<string,array<string,bool>>
     */
    private function allowedIconSvg(): array
    {
        return [
            'svg' => [
                'class' => true,
                'aria-hidden' => true,
                'focusable' => true,
                'width' => true,
                'height' => true,
                'stroke-width' => true,
                'viewBox' => true,
                'fill' => true,
                'xmlns' => true,
            ],
            'path' => [
                'd' => true,
                'stroke' => true,
                'stroke-linecap' => true,
                'stroke-linejoin' => true,
                'stroke-width' => true,
                'fill' => true,
                'fill-rule' => true,
                'clip-rule' => true,
                'stroke-dasharray' => true,
            ],
        ];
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

    private function schedulerControlsTask(string $taskId): bool
    {
        return class_exists(SchedulerBridge::class) && SchedulerBridge::controlsTask($taskId);
    }

    private function refreshScheduler(): void
    {
        if (class_exists(SchedulerBridge::class)) {
            SchedulerBridge::refresh();
        }
    }
}
