<?php

declare(strict_types=1);

namespace ShieldXThreatIntelligence;

defined('ABSPATH') || exit;

use ShieldX\Core\AddonRegistry;
use ShieldX\Licensing\LicenseSettings;
use ShieldX\Security\VirtualPatchRepository;
use ShieldX\Security\VirtualPatchUpdateService;
use ShieldX\Security\VirtualPatchVersionMatcher;
use ShieldX\Support\AdminFlashNotice;

final class ThreatIntelligencePlugin
{
    public const ID = 'shieldx-threat-intelligence';
    public const PAGE = 'shield-x-threat-intelligence';
    public const CRON_HOOK = 'shieldx_threat_intelligence_update';
    public const CONTINUATION_HOOK = 'shieldx_threat_intelligence_continue';
    public const DEFAULT_FEED_URL = 'https://xerotact.com/update-server/shield-x/threat-intelligence.php';
    private const MAX_BUNDLE_BYTES = 1048576;
    private const MAX_CATALOG_BYTES = 262144;
    private const MAX_REPOSITORIES_PER_REQUEST = 10;
    private const WORK_TARGET_SECONDS = 8.0;
    private const PROGRESS_OPTION = 'shieldx_threat_intelligence_progress';
    private const LOCK_OPTION = 'shieldx_threat_intelligence_lock';
    private const NONCE_UPDATE = 'shieldx_threat_intelligence_update';

    /** @var self|null */
    private static $instance;

    /** @var bool */
    private $booted = false;

    /** @var callable|null */
    private $httpPost;

    /** @var callable|null */
    private $bundleProcessor;

    /** @var callable|null */
    private $catalogProcessor;

    /** @var callable|null */
    private $repositoryProcessor;

    /** @var callable|null */
    private $inventoryProvider;

    /** @var LicenseSettings|null */
    private $licenseSettings;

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
        add_filter('shieldx_addons', [$this, 'registerManifest']);
        add_filter('shieldx_admin_submenus', [$this, 'registerSubmenu']);
        add_filter('shieldx_admin_header_actions', [$this, 'registerHeaderAction'], 10, 3);
        add_filter('shieldx_status_extensions', [$this, 'registerStatusExtension']);
        add_filter('cron_schedules', [$this, 'cronSchedules']);
        add_action('init', [$this, 'ensureSchedule']);
        add_action(self::CRON_HOOK, [$this, 'runScheduled']);
        add_action(self::CONTINUATION_HOOK, [$this, 'continuePendingSync']);
        add_action('admin_post_shieldx_threat_intelligence_update', [$this, 'updateNow']);
        add_action('shieldx_addon_deactivated', [$this, 'deactivate']);
        add_action('shieldx_addon_uninstalled', [$this, 'uninstall']);
        add_action('upgrader_process_complete', [$this, 'queueInventorySync'], 20, 2);
        add_action('activated_plugin', [$this, 'queueInventorySync'], 20, 2);
        add_action('deactivated_plugin', [$this, 'queueInventorySync'], 20, 2);
        add_action('deleted_plugin', [$this, 'queueInventorySync'], 20, 2);
        add_action('switch_theme', [$this, 'queueInventorySync'], 20, 3);
    }

    /** @param callable|null $requester */
    public function setHttpPostForTests($requester): void
    {
        $this->httpPost = is_callable($requester) ? $requester : null;
    }

    /** @param callable|null $processor */
    public function setBundleProcessorForTests($processor): void
    {
        $this->bundleProcessor = is_callable($processor) ? $processor : null;
    }

    /** @param callable|null $processor */
    public function setCatalogProcessorForTests($processor): void
    {
        $this->catalogProcessor = is_callable($processor) ? $processor : null;
    }

    /** @param callable|null $processor */
    public function setRepositoryProcessorForTests($processor): void
    {
        $this->repositoryProcessor = is_callable($processor) ? $processor : null;
    }

    /** @param callable|null $provider */
    public function setInventoryProviderForTests($provider): void
    {
        $this->inventoryProvider = is_callable($provider) ? $provider : null;
    }

    public function setLicenseSettingsForTests(?LicenseSettings $settings): void
    {
        $this->licenseSettings = $settings;
    }

    /** @param array<int,array<string,mixed>> $addons
     * @return array<int,array<string,mixed>> */
    public function registerManifest(array $addons): array
    {
        $manifest = [
            'id' => self::ID,
            'name' => 'SHIELD-X Threat Intelligence',
            'version' => SHIELDX_THREAT_INTELLIGENCE_VERSION,
            'min_shieldx_version' => '2.0.160',
            'addon_api_version' => 1,
            'admin_page' => self::PAGE,
            'capability' => $this->capability(),
            'icon' => 'shield-search',
            'status_provider' => [$this, 'statusSummary'],
        ];
        $manifest['signature'] = AddonRegistry::signManifest($manifest);
        $addons[] = $manifest;

        return $addons;
    }

    /** @param array<int,array<string,mixed>> $submenus
     * @return array<int,array<string,mixed>> */
    public function registerSubmenu(array $submenus): array
    {
        $submenus[] = [
            'parent_slug' => 'shield-x',
            'page_title' => 'SHIELD-X Threat Intelligence',
            'menu_title' => 'Threat Intelligence',
            'capability' => $this->capability(),
            'menu_slug' => self::PAGE,
            'callback' => [$this, 'renderPage'],
            'position' => 58,
        ];

        return $submenus;
    }

    /** @param array<int,array<string,mixed>> $actions
     * @param array<string,array<string,mixed>> $manifests
     * @return array<int,array<string,mixed>> */
    public function registerHeaderAction(array $actions, string $activePage, array $manifests): array
    {
        if (!isset($manifests[self::ID])) {
            return $actions;
        }
        $summary = $this->statusSummary();
        $actions[] = [
            'id' => self::ID,
            'label' => 'SHIELD-X Threat Intelligence',
            'href' => admin_url('admin.php?page=' . self::PAGE),
            'icon' => 'shield-search',
            'active' => $activePage === self::PAGE,
            'warning' => (string) ($summary['status'] ?? '') === 'attention',
            'notice' => false,
            'priority' => 35,
            'screen_reader_text' => 'SHIELD-X Threat Intelligence, ' . (string) ($summary['label'] ?? 'status unavailable'),
        ];

        return $actions;
    }

    /** @param array<string,array<string,mixed>> $extensions
     * @return array<string,array<string,mixed>> */
    public function registerStatusExtension(array $extensions): array
    {
        $extensions[self::ID] = $this->statusSummary();

        return $extensions;
    }

    /** @return array<string,mixed> */
    public function statusSummary(): array
    {
        $repository = new VirtualPatchRepository();
        $state = $repository->catalogState();
        if ($state === []) {
            $state = $repository->feedState();
        }
        $verified = strtotime((string) ($state['verified_at'] ?? ''));
        $fresh = $verified !== false && time() - $verified < 86400;

        return [
            'status' => $fresh ? 'healthy' : 'attention',
            'label' => $fresh ? 'Definitions current' : 'Update required',
            'version' => (string) ($state['version'] ?? ''),
            'sequence' => (int) ($state['sequence'] ?? 0),
            'last_update_at' => (string) ($state['verified_at'] ?? ''),
            'last_error' => (string) ($state['last_error'] ?? ''),
            'next_check_at' => $this->nextCheck(),
            'repositories' => count($repository->installedRepositoryStates()),
            'pending_repositories' => count($this->pendingRepositoryIds()),
        ];
    }

    /** @param array<string,array<string,mixed>> $schedules
     * @return array<string,array<string,mixed>> */
    public function cronSchedules(array $schedules): array
    {
        $schedules['shieldx_six_hours'] = [
            'interval' => 21600,
            'display' => 'Every six hours',
        ];

        return $schedules;
    }

    public function ensureSchedule(): void
    {
        if (function_exists('wp_next_scheduled') && !wp_next_scheduled(self::CRON_HOOK)) {
            wp_schedule_event(time() + 300, 'shieldx_six_hours', self::CRON_HOOK);
        }
    }

    public function runScheduled(): void
    {
        $this->downloadAndApply();
    }

    public function continuePendingSync(): void
    {
        $this->downloadAndApply(true);
    }

    /** @param mixed ...$ignored */
    public function queueInventorySync(...$ignored): void
    {
        unset($ignored);
        (new VirtualPatchRepository())->invalidateCompiledRules();
        if (!function_exists('wp_next_scheduled') || !function_exists('wp_schedule_single_event')) {
            return;
        }
        if (!wp_next_scheduled(self::CONTINUATION_HOOK)) {
            wp_schedule_single_event(time() + 60, self::CONTINUATION_HOOK);
        }
    }

    public function updateNow(): void
    {
        if (!current_user_can($this->capability())) {
            wp_die(esc_html__('You are not allowed to perform this action.', 'xerotact-shield-x-security'));
        }
        check_admin_referer(self::NONCE_UPDATE);
        $result = $this->downloadAndApply();
        $noticeKey = !empty($result['ok']) ? 'shieldx_ti' : 'shieldx_ti_error';
        wp_safe_redirect(add_query_arg(
            $noticeKey,
            AdminFlashNotice::flag($noticeKey, (string) ($result['message'] ?? 'Update failed.')),
            admin_url('admin.php?page=' . self::PAGE)
        ));
        exit;
    }

    /** @return array<string,mixed> */
    public function downloadAndApply(bool $continue = false): array
    {
        if (!$this->acquireLock()) {
            return ['ok' => false, 'error_code' => 'busy', 'message' => 'A threat definition update is already running.'];
        }
        try {
            return $this->performDownloadAndApply($continue);
        } finally {
            $this->releaseLock();
        }
    }

    /** @return array<string,mixed> */
    private function performDownloadAndApply(bool $continue): array
    {
        $license = $this->licenseSettings ?: LicenseSettings::fromWordPress();
        $key = $license->licenseKey();
        if (!$license->isActive() || $key === '') {
            return $this->failure('A current SHIELD-X license is required for threat definitions.');
        }
        $repository = new VirtualPatchRepository();
        $service = new VirtualPatchUpdateService();
        $inventory = $this->installedInventory();
        $repository->reconcileInstalledComponents($inventory);
        $catalogEntries = [];
        $pending = $continue ? $this->progressState() : [];

        if ($continue && isset($pending['repository_ids']) && is_array($pending['repository_ids'])) {
            $catalogEntries = $repository->catalogEntries();
        } else {
            $download = $this->requestArtifact($key, ['resource' => 'catalog'], self::MAX_CATALOG_BYTES);
            if (!$download['ok']) {
                return $this->failure((string) $download['message']);
            }
            $body = (string) $download['body'];
            $decoded = json_decode($body, true);
            if (is_array($decoded) && (string) ($decoded['schema'] ?? '') === 'shieldx.virtual-patch-bundle.v1') {
                return $this->bundleProcessor
                    ? call_user_func($this->bundleProcessor, $body, self::ID)
                    : $service->processSignedBundle($body, self::ID);
            }
            $catalogResult = $this->catalogProcessor
                ? call_user_func($this->catalogProcessor, $body, self::ID)
                : $service->processSignedCatalog($body, self::ID);
            if (empty($catalogResult['ok'])) {
                $storedCatalog = $repository->catalogState();
                $storedExpiry = strtotime((string) ($storedCatalog['expires_at'] ?? ''));
                if ((string) ($catalogResult['error_code'] ?? '') !== 'replay'
                    || $repository->catalogEntries() === []
                    || $storedExpiry === false
                    || $storedExpiry <= time()) {
                    return $catalogResult;
                }
            }
            $catalogEntries = $repository->catalogEntries();
            if ($catalogEntries === [] && isset($catalogResult['catalog']['repositories']) && is_array($catalogResult['catalog']['repositories'])) {
                foreach ($catalogResult['catalog']['repositories'] as $entry) {
                    if (is_array($entry) && (string) ($entry['repository_id'] ?? '') !== '') {
                        $catalogEntries[(string) $entry['repository_id']] = $entry;
                    }
                }
            }
            $ids = $this->selectRepositories($catalogEntries, $repository->repositoryStates(), $inventory);
            $pending = [
                'catalog_sequence' => (int) ($catalogResult['catalog']['sequence'] ?? ($repository->catalogState()['sequence'] ?? 0)),
                'repository_ids' => $ids,
                'total' => count($ids),
                'completed' => 0,
                'started_at' => gmdate('c'),
                'last_error' => '',
            ];
            $this->saveProgressState($pending);
        }

        $repositoryIds = isset($pending['repository_ids']) && is_array($pending['repository_ids'])
            ? array_values(array_filter(array_map('strval', $pending['repository_ids'])))
            : [];
        $repositoryIds = array_values(array_filter(
            $repositoryIds,
            function (string $repositoryId) use ($catalogEntries, $inventory): bool {
                $entry = $catalogEntries[$repositoryId] ?? null;

                return is_array($entry) && $this->repositoryAppliesToInventory($repositoryId, $entry, $inventory);
            }
        ));
        $pending['repository_ids'] = $repositoryIds;
        if ($repositoryIds === []) {
            $this->clearProgressState();

            return ['ok' => true, 'error_code' => '', 'message' => 'Threat definitions are current.', 'summary' => ['repositories' => 0]];
        }

        $started = microtime(true);
        $processed = 0;
        $summary = ['repositories' => 0, 'installed' => 0, 'updated' => 0, 'revoked' => 0, 'superseded' => 0];
        while ($repositoryIds !== []
            && $processed < self::MAX_REPOSITORIES_PER_REQUEST
            && microtime(true) - $started < self::WORK_TARGET_SECONDS) {
            $repositoryId = (string) $repositoryIds[0];
            $entry = $catalogEntries[$repositoryId] ?? null;
            if (!is_array($entry)) {
                array_shift($repositoryIds);
                continue;
            }
            $download = $this->requestArtifact($key, [
                'resource' => 'repository',
                'repository_id' => $repositoryId,
            ], self::MAX_BUNDLE_BYTES);
            if (!$download['ok']) {
                $pending['repository_ids'] = $repositoryIds;
                $pending['last_error'] = (string) $download['message'];
                $this->saveProgressState($pending);

                return $this->failure((string) $download['message'], $repositoryId);
            }
            $result = $this->repositoryProcessor
                ? call_user_func($this->repositoryProcessor, (string) $download['body'], $entry, self::ID)
                : $service->processSignedRepositoryBundle((string) $download['body'], $entry, self::ID);
            if (empty($result['ok'])) {
                $pending['repository_ids'] = $repositoryIds;
                $pending['last_error'] = (string) ($result['message'] ?? 'A component definition update failed.');
                $this->saveProgressState($pending);

                return $result;
            }
            array_shift($repositoryIds);
            $processed++;
            $summary['repositories']++;
            foreach (['installed', 'updated', 'revoked', 'superseded'] as $keyName) {
                $summary[$keyName] += (int) ($result['summary'][$keyName] ?? 0);
            }
            $pending['completed'] = (int) ($pending['completed'] ?? 0) + 1;
            $pending['repository_ids'] = $repositoryIds;
            $pending['last_repository_id'] = $repositoryId;
            $pending['updated_at'] = gmdate('c');
            $this->saveProgressState($pending);
        }

        if ($repositoryIds !== []) {
            $this->queueInventorySync();

            return [
                'ok' => true,
                'error_code' => '',
                'message' => 'Threat definitions are updating in the background.',
                'summary' => $summary,
                'pending' => count($repositoryIds),
            ];
        }
        $this->clearProgressState();

        return [
            'ok' => true,
            'error_code' => '',
            'message' => 'Threat definitions were updated for installed components.',
            'summary' => $summary,
        ];
    }

    /**
     * @param array<string,string> $request
     * @return array{ok:bool,body:string,message:string}
     */
    private function requestArtifact(string $licenseKey, array $request, int $maximumBytes): array
    {
        $args = [
            'timeout' => 20,
            'redirection' => 0,
            'reject_unsafe_urls' => true,
            'sslverify' => true,
            'user-agent' => 'SHIELD-X-Threat-Intelligence/' . SHIELDX_THREAT_INTELLIGENCE_VERSION,
            'headers' => ['Accept' => 'application/json'],
            'body' => array_merge([
                'key' => $licenseKey,
                'instance' => LicenseSettings::currentInstance(),
            ], $request),
        ];
        try {
            $response = $this->httpPost
                ? call_user_func($this->httpPost, self::DEFAULT_FEED_URL, $args)
                : wp_remote_post(self::DEFAULT_FEED_URL, $args);
        } catch (\Throwable $error) {
            return ['ok' => false, 'body' => '', 'message' => 'The threat definition server could not be reached.'];
        }
        if (is_wp_error($response)) {
            return ['ok' => false, 'body' => '', 'message' => 'The threat definition server could not be reached.'];
        }
        $code = (int) wp_remote_retrieve_response_code($response);
        $body = (string) wp_remote_retrieve_body($response);
        if ($code < 200 || $code >= 300 || $body === '' || strlen($body) > $maximumBytes) {
            return ['ok' => false, 'body' => '', 'message' => 'The threat definition server returned an invalid response.'];
        }

        return ['ok' => true, 'body' => $body, 'message' => ''];
    }

    /**
     * @param array<string,array<string,mixed>> $catalogEntries
     * @param array<string,array<string,mixed>> $states
     * @param array{plugin:array<string,string>,theme:array<string,string>} $inventory
     * @return array<int,string>
     */
    private function selectRepositories(array $catalogEntries, array $states, array $inventory): array
    {
        $selected = [];
        foreach ($catalogEntries as $repositoryId => $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $repositoryId = (string) $repositoryId;
            $state = isset($states[$repositoryId]) && is_array($states[$repositoryId]) ? $states[$repositoryId] : [];
            if ((int) ($state['sequence'] ?? 0) === (int) ($entry['sequence'] ?? 0)
                && (string) ($state['sha256'] ?? '') === (string) ($entry['sha256'] ?? '')) {
                continue;
            }
            if ($this->repositoryAppliesToInventory($repositoryId, $entry, $inventory)) {
                $selected[] = $repositoryId;
            }
        }

        return $selected;
    }

    /**
     * @param array<string,mixed> $entry
     * @param array{plugin:array<string,string>,theme:array<string,string>} $inventory
     */
    private function repositoryAppliesToInventory(string $repositoryId, array $entry, array $inventory): bool
    {
        if ($repositoryId === 'platform') {
            return true;
        }
        $component = isset($entry['component']) && is_array($entry['component']) ? $entry['component'] : [];
        $type = (string) ($component['type'] ?? '');
        $slug = (string) ($component['slug'] ?? '');
        $version = isset($inventory[$type][$slug]) ? (string) $inventory[$type][$slug] : '';
        if ($version === '') {
            return false;
        }
        foreach ((array) ($entry['selectors'] ?? []) as $selector) {
            if (is_scalar($selector) && VirtualPatchVersionMatcher::matches($version, (string) $selector)) {
                return true;
            }
        }

        return false;
    }

    /** @return array{plugin:array<string,string>,theme:array<string,string>} */
    private function installedInventory(): array
    {
        if ($this->inventoryProvider) {
            $inventory = call_user_func($this->inventoryProvider);
            if (is_array($inventory)) {
                return [
                    'plugin' => isset($inventory['plugin']) && is_array($inventory['plugin']) ? $inventory['plugin'] : [],
                    'theme' => isset($inventory['theme']) && is_array($inventory['theme']) ? $inventory['theme'] : [],
                ];
            }
        }
        if (!function_exists('get_plugins') && defined('ABSPATH')) {
            $pluginApi = ABSPATH . 'wp-admin/includes/plugin.php';
            if (is_file($pluginApi)) {
                require_once $pluginApi;
            }
        }
        if (!function_exists('wp_get_themes') && defined('ABSPATH')) {
            $themeApi = ABSPATH . 'wp-admin/includes/theme.php';
            if (is_file($themeApi)) {
                require_once $themeApi;
            }
        }
        $inventory = ['plugin' => [], 'theme' => []];
        if (function_exists('get_plugins')) {
            foreach ((array) get_plugins() as $file => $metadata) {
                $directory = dirname((string) $file);
                $slug = $directory === '.' ? basename((string) $file, '.php') : $directory;
                if ($slug !== '' && is_array($metadata)) {
                    $inventory['plugin'][$slug] = (string) ($metadata['Version'] ?? '');
                }
            }
        }
        if (function_exists('wp_get_themes')) {
            foreach ((array) wp_get_themes() as $slug => $theme) {
                if (is_object($theme) && method_exists($theme, 'get')) {
                    $inventory['theme'][(string) $slug] = (string) $theme->get('Version');
                }
            }
        }
        if (function_exists('apply_filters')) {
            $filtered = apply_filters('shieldx_threat_intelligence_inventory', $inventory);
            if (is_array($filtered)) {
                $inventory = $filtered;
            }
        }

        return [
            'plugin' => isset($inventory['plugin']) && is_array($inventory['plugin']) ? $inventory['plugin'] : [],
            'theme' => isset($inventory['theme']) && is_array($inventory['theme']) ? $inventory['theme'] : [],
        ];
    }

    private function acquireLock(): bool
    {
        if (!function_exists('get_option') || !function_exists('add_option')) {
            return true;
        }
        $expires = (int) get_option(self::LOCK_OPTION, 0);
        if ($expires > 0 && $expires < time() && function_exists('delete_option')) {
            delete_option(self::LOCK_OPTION);
        }

        return add_option(self::LOCK_OPTION, time() + 120, '', 'no');
    }

    private function releaseLock(): void
    {
        if (function_exists('delete_option')) {
            delete_option(self::LOCK_OPTION);
        }
    }

    /** @return array<string,mixed> */
    private function progressState(): array
    {
        $value = function_exists('get_option') ? get_option(self::PROGRESS_OPTION, []) : [];

        return is_array($value) ? $value : [];
    }

    /** @param array<string,mixed> $state */
    private function saveProgressState(array $state): void
    {
        if (function_exists('update_option')) {
            update_option(self::PROGRESS_OPTION, $state, false);
        }
    }

    private function clearProgressState(): void
    {
        if (function_exists('delete_option')) {
            delete_option(self::PROGRESS_OPTION);
        }
    }

    /** @return array<int,string> */
    private function pendingRepositoryIds(): array
    {
        $state = $this->progressState();
        $ids = $state['repository_ids'] ?? [];

        return is_array($ids) ? array_values(array_map('strval', $ids)) : [];
    }

    public function renderPage(): void
    {
        if (!current_user_can($this->capability())) {
            wp_die(esc_html__('You are not allowed to access this page.', 'xerotact-shield-x-security'));
        }
        $summary = $this->statusSummary();
        $statusTone = (string) ($summary['status'] ?? '') === 'healthy' ? 'good' : 'warn';
        $updateUrl = wp_nonce_url(admin_url('admin-post.php?action=shieldx_threat_intelligence_update'), self::NONCE_UPDATE);
        ?>
        <div class="wrap shieldx-admin shieldx-threat-intelligence-page" data-shieldx-admin>
            <header class="shieldx-header">
                <div>
                    <span class="shieldx-kicker"><?php esc_html_e('Threat intelligence feed', 'xerotact-shield-x-security'); ?></span>
                    <h1 class="shieldx-title-row">
                        <span><?php esc_html_e('SHIELD-X Threat Intelligence', 'xerotact-shield-x-security'); ?></span>
                        <span class="<?php echo esc_attr('shieldx-status-pill shieldx-status-pill--' . $statusTone); ?>">
                            <?php echo esc_html((string) ($summary['label'] ?? __('Update required', 'xerotact-shield-x-security'))); ?>
                        </span>
                    </h1>
                    <p><?php esc_html_e('Signed Xerotact definitions update automatically every six hours. New patches start in monitor mode and never block traffic without administrator approval.', 'xerotact-shield-x-security'); ?></p>
                </div>
                <div class="shieldx-header-meta">
                    <a class="button button-primary" href="<?php echo esc_url($updateUrl); ?>"><?php esc_html_e('Update now', 'xerotact-shield-x-security'); ?></a>
                    <a class="shieldx-header-button shieldx-header-button--icon" href="<?php echo esc_url(admin_url('admin.php?page=shield-x')); ?>" title="<?php echo esc_attr__('Back to Overview', 'xerotact-shield-x-security'); ?>">
                        <span class="dashicons dashicons-arrow-left-alt2" aria-hidden="true"></span>
                        <span class="shieldx-screen-reader-text"><?php esc_html_e('Back to Overview', 'xerotact-shield-x-security'); ?></span>
                    </a>
                </div>
            </header>
            <?php foreach (['shieldx_ti_error' => 'error', 'shieldx_ti' => 'success'] as $noticeKey => $noticeTone) : ?>
                <?php $noticeMessage = AdminFlashNotice::consume($noticeKey); ?>
                <?php if ($noticeMessage !== '') : ?>
                    <div class="<?php echo esc_attr('notice notice-' . $noticeTone . ' is-dismissible'); ?>">
                        <p><?php echo esc_html($noticeMessage); ?></p>
                    </div>
                <?php endif; ?>
            <?php endforeach; ?>
            <div class="card" style="max-width:none">
                <h2><?php esc_html_e('Definition updates', 'xerotact-shield-x-security'); ?></h2>
                <table class="widefat striped"><tbody>
                    <tr><th><?php esc_html_e('Version', 'xerotact-shield-x-security'); ?></th><td><?php echo esc_html((string) ($summary['version'] ?: 'None')); ?></td></tr>
                    <tr><th><?php esc_html_e('Last verified', 'xerotact-shield-x-security'); ?></th><td><?php echo esc_html((string) ($summary['last_update_at'] ?: 'Never')); ?></td></tr>
                    <tr><th><?php esc_html_e('Next check', 'xerotact-shield-x-security'); ?></th><td><?php echo esc_html((string) ($summary['next_check_at'] ?: 'Pending')); ?></td></tr>
                    <tr><th><?php esc_html_e('Last failure', 'xerotact-shield-x-security'); ?></th><td><?php echo esc_html((string) ($summary['last_error'] ?: 'None')); ?></td></tr>
                    <tr><th><?php esc_html_e('Installed repositories', 'xerotact-shield-x-security'); ?></th><td><?php echo esc_html((string) (int) $summary['repositories']); ?></td></tr>
                    <tr><th><?php esc_html_e('Pending repositories', 'xerotact-shield-x-security'); ?></th><td><?php echo esc_html((string) (int) $summary['pending_repositories']); ?></td></tr>
                </tbody></table>
                <p>
                    <a class="button" href="<?php echo esc_url(admin_url('admin.php?page=shield-x-virtual-patches')); ?>"><?php esc_html_e('Review virtual patches', 'xerotact-shield-x-security'); ?></a>
                </p>
            </div>
        </div>
        <?php
    }

    /** @param array<string,mixed> $manifest */
    public function deactivate(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) === self::ID && function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook(self::CRON_HOOK);
            wp_clear_scheduled_hook(self::CONTINUATION_HOOK);
        }
    }

    /** @param array<string,mixed> $manifest */
    public function uninstall(array $manifest = []): void
    {
        $this->deactivate($manifest);
        $this->clearProgressState();
        $this->releaseLock();
        (new VirtualPatchRepository())->purge();
    }

    /** @return array<string,mixed> */
    private function failure(string $message, string $repositoryId = ''): array
    {
        (new VirtualPatchRepository())->recordFailure(
            ['message' => $message, 'error_code' => 'download_failed'],
            $repositoryId
        );

        return ['ok' => false, 'error_code' => 'download_failed', 'message' => $message];
    }

    private function nextCheck(): string
    {
        $next = function_exists('wp_next_scheduled') ? wp_next_scheduled(self::CRON_HOOK) : false;

        return is_int($next) && $next > 0 ? gmdate('c', $next) : '';
    }

    private function capability(): string
    {
        return defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options';
    }
}
