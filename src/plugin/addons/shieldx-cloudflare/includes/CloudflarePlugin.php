<?php

declare(strict_types=1);

namespace ShieldXCloudflare;

use ShieldX\Core\AddonRegistry;
use ShieldX\Admin\Iconoir;

defined('ABSPATH') || exit;

final class CloudflarePlugin
{
    public const ID = 'shieldx-cloudflare';
    public const PAGE = 'shield-x-cloudflare';
    public const CRON_HOOK = 'shieldx_cloudflare_drift_audit';
    private const PREVIEW_MAX_AGE = 900;
    private const NONCE_OAUTH_START = 'shieldx_cloudflare_oauth_start';
    private const NONCE_SAVE_ZONE = 'shieldx_cloudflare_save_zone';
    private const NONCE_PREPARE = 'shieldx_cloudflare_prepare';
    private const NONCE_APPLY = 'shieldx_cloudflare_apply';
    private const NONCE_REMOVE_CONTROL = 'shieldx_cloudflare_remove_control';
    private const NONCE_ROLLBACK = 'shieldx_cloudflare_rollback';
    private const NONCE_DISCONNECT = 'shieldx_cloudflare_disconnect';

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
        $this->addAction('admin_post_shieldx_cloudflare_oauth_start', [$this, 'startOAuth']);
        $this->addAction('admin_post_shieldx_cloudflare_oauth_callback', [$this, 'completeOAuth']);
        $this->addAction('wp_ajax_shieldx_cloudflare_save_zone', [$this, 'saveSelectedZone']);
        $this->addAction('wp_ajax_shieldx_cloudflare_prepare', [$this, 'prepareGuidedApply']);
        $this->addAction('admin_post_shieldx_cloudflare_apply', [$this, 'applyPreview']);
        $this->addAction('admin_post_shieldx_cloudflare_remove_control', [$this, 'removeControl']);
        $this->addAction('admin_post_shieldx_cloudflare_rollback', [$this, 'rollback']);
        $this->addAction('admin_post_shieldx_cloudflare_disconnect', [$this, 'disconnect']);
        $this->addAction('init', [$this, 'maybeScheduleDriftAudit']);
        $this->addAction(self::CRON_HOOK, [$this, 'runDriftAudit']);
        $this->addAction('shieldx_addon_deactivated', [$this, 'deactivate']);
        $this->addAction('shieldx_addon_uninstalled', [$this, 'uninstall']);
        $this->addAction('admin_enqueue_scripts', [$this, 'enqueueAssets']);
        (new CloudflareVirtualPatchAdapter())->register();
    }

    /**
     * @param array<int,array<string,mixed>> $addons
     * @return array<int,array<string,mixed>>
     */
    public function registerManifest(array $addons): array
    {
        $manifest = [
            'id' => self::ID,
            'name' => 'SHIELD-X Cloudflare',
            'version' => SHIELDX_CLOUDFLARE_VERSION,
            'min_shieldx_version' => '2.0.153',
            'addon_api_version' => 1,
            'admin_page' => self::PAGE,
            'capability' => $this->capability(),
            'icon' => 'cloud',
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
            'page_title' => 'SHIELD-X Cloudflare',
            'menu_title' => 'Cloudflare',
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
            'label' => 'SHIELD-X Cloudflare',
            'href' => $this->adminUrl('admin.php?page=' . self::PAGE),
            'icon' => 'cloud',
            'active' => $activePage === self::PAGE,
            'warning' => (string) ($summary['status'] ?? '') === 'attention',
            'notice' => false,
            'priority' => 36,
            'screen_reader_text' => (string) ($summary['label'] ?? 'SHIELD-X Cloudflare'),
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
        $events['cloudflare.connection_failed'] = [
            'label' => 'Cloudflare connection failed',
            'group' => 'SHIELD-X Cloudflare',
            'description' => 'SHIELD-X could not authenticate to Cloudflare or read the selected zone.',
            'critical' => true,
            'noisy' => false,
            'profiles' => ['normal', 'extreme', 'panic'],
        ];
        $events['cloudflare.apply_failed'] = [
            'label' => 'Cloudflare change failed',
            'group' => 'SHIELD-X Cloudflare',
            'description' => 'A reviewed Cloudflare change failed and SHIELD-X attempted to roll back completed changes.',
            'critical' => true,
            'noisy' => false,
            'profiles' => ['normal', 'extreme', 'panic'],
        ];
        $events['cloudflare.drift'] = [
            'label' => 'Cloudflare security drift',
            'group' => 'SHIELD-X Cloudflare',
            'description' => 'The selected Cloudflare zone no longer matches the reviewed SHIELD-X edge-security baseline.',
            'critical' => false,
            'noisy' => true,
            'profiles' => ['extreme', 'panic'],
        ];

        return $events;
    }

    /**
     * @return array<string,mixed>
     */
    public function statusSummary(): array
    {
        $settings = CloudflareSettings::fromWordPress();
        if (!$settings->connected()) {
            return ['status' => 'inactive', 'label' => 'Not connected', 'connected' => false, 'zone' => ''];
        }
        if (!$settings->hasSelectedZone()) {
            return ['status' => 'attention', 'label' => 'Select a zone', 'connected' => true, 'zone' => ''];
        }
        if (!$this->hasCurrentSiteZone($settings)) {
            return ['status' => 'attention', 'label' => 'Select this site\'s zone', 'connected' => true, 'zone' => ''];
        }
        $repository = CloudflareRepository::fromWordPress();
        $audit = $repository->latestAudit();
        $lastAudit = (string) ($audit['checked_at'] ?? '');

        return [
            'status' => $lastAudit !== '' ? 'healthy' : 'attention',
            'label' => $lastAudit !== '' ? 'Audited' : 'Audit required',
            'connected' => true,
            'zone' => $settings->zoneName(),
            'last_audit_at' => $lastAudit,
        ];
    }

    /**
     * @param mixed $hook
     */
    public function enqueueAssets($hook = null): void
    {
        unset($hook);
        $page = $this->requestQueryText('page', '');
        if ($page !== self::PAGE || !function_exists('wp_enqueue_script') || !function_exists('plugins_url')) {
            return;
        }
        $entry = defined('SHIELDX_CLOUDFLARE_DIR') ? SHIELDX_CLOUDFLARE_DIR . 'addon.php' : __DIR__ . '/../addon.php';
        $asset = defined('SHIELDX_CLOUDFLARE_DIR') ? SHIELDX_CLOUDFLARE_DIR . 'assets/cloudflare-guided-apply.js' : __DIR__ . '/../assets/cloudflare-guided-apply.js';
        $url = plugins_url('assets/cloudflare-guided-apply.js', $entry);
        $version = is_file($asset) ? (string) filemtime($asset) : SHIELDX_CLOUDFLARE_VERSION;
        wp_enqueue_script('shieldx-cloudflare-guided-apply', $url, [], $version, true);
    }

    public function startOAuth(): void
    {
        if (!$this->assertAdminAction(self::NONCE_OAUTH_START)) {
            return;
        }
        if (!CloudflareSettings::secretStorageReady()) {
            $this->redirect(['shieldx_cloudflare' => 'secret_storage_unavailable']);
        }

        $oauth = new CloudflareOAuth();
        $broker = new CloudflareOAuthBroker();
        if (!CloudflareOAuth::isConfigured() || empty($broker->config()['configured'])) {
            $this->auditEvent('warning', 'cloudflare.connection_failed', ['operation' => 'oauth_start']);
            $this->redirect(['shieldx_cloudflare' => 'oauth_unavailable']);
        }
        $authorization = $oauth->authorizationRequest($this->currentUserId(), $broker->callbackUrl());
        $start = $broker->startUrl($authorization, $this->oauthCallbackUrl());
        if (empty($authorization['ok']) || empty($start['ok']) || empty($start['url'])) {
            $this->auditEvent('warning', 'cloudflare.connection_failed', ['operation' => 'oauth_broker_start']);
            $this->redirect(['shieldx_cloudflare' => 'oauth_broker_unavailable']);
        }
        $this->auditEvent('info', 'cloudflare.oauth_started', []);
        $this->redirectExternal((string) $start['url']);
    }

    public function completeOAuth(): void
    {
        if (!$this->assertAdminCapability()) {
            return;
        }
        if (!CloudflareSettings::secretStorageReady()) {
            $this->redirect(['shieldx_cloudflare' => 'secret_storage_unavailable']);
        }

        $state = $this->requestQueryText('state', '');
        if ($this->requestQueryText('error', '') !== '') {
            $this->auditEvent('info', 'cloudflare.oauth_declined', []);
            $this->redirect(['shieldx_cloudflare' => 'oauth_declined']);
        }

        $handoff = $this->requestQueryText('handoff', '');
        $redeemed = (new CloudflareOAuthBroker())->redeem($handoff, $state);
        if (empty($redeemed['ok']) || empty($redeemed['code'])) {
            $this->auditEvent('warning', 'cloudflare.connection_failed', ['operation' => 'oauth_broker_redeem']);
            $this->redirect(['shieldx_cloudflare' => 'oauth_handoff_failed']);
        }
        $code = (string) $redeemed['code'];

        $oauth = new CloudflareOAuth();
        $consumed = $oauth->consumeAuthorizationState($state, $this->currentUserId());
        if (empty($consumed['ok']) || !isset($consumed['record']) || !is_array($consumed['record'])) {
            $this->auditEvent('warning', 'cloudflare.connection_failed', ['operation' => 'oauth_state']);
            $this->redirect(['shieldx_cloudflare' => 'oauth_state_invalid']);
        }

        $tokens = $oauth->exchangeAuthorizationCode($code, $consumed['record']);
        if (empty($tokens['ok']) || !isset($tokens['tokens']) || !is_array($tokens['tokens'])) {
            $this->auditEvent('warning', 'cloudflare.connection_failed', ['operation' => 'oauth_exchange']);
            $this->redirect(['shieldx_cloudflare' => 'oauth_exchange_failed']);
        }
        $accessToken = isset($tokens['tokens']['access_token']) ? (string) $tokens['tokens']['access_token'] : '';
        $zones = (new CloudflareApiClient($accessToken))->zones();
        if (empty($zones['ok']) || !isset($zones['result']) || !is_array($zones['result'])) {
            $this->auditEvent('warning', 'cloudflare.connection_failed', ['operation' => 'oauth_list_zones']);
            $this->redirect(['shieldx_cloudflare' => 'oauth_zones_failed']);
        }
        $siteZones = $this->currentSiteZones((array) $zones['result']);
        if ($siteZones === []) {
            $this->auditEvent('warning', 'cloudflare.connection_failed', ['operation' => 'oauth_match_site_zone']);
            $this->redirect(['shieldx_cloudflare' => 'site_zone_not_found']);
        }
        $stored = CloudflareSettings::connect([
            'connection_type' => 'oauth',
            'oauth_scope' => (string) ($tokens['tokens']['scope'] ?? ''),
            'access_token_expires_at' => (int) ($tokens['tokens']['expires_at'] ?? 0),
        ], $accessToken, (string) ($tokens['tokens']['refresh_token'] ?? ''));
        if (empty($stored['ok'])) {
            $this->auditEvent('warning', 'cloudflare.connection_failed', ['operation' => 'oauth_storage']);
            $this->redirect(['shieldx_cloudflare' => 'connection_storage_failed']);
        }
        $stored['settings']->withZones($siteZones);
        $this->auditEvent('info', 'cloudflare.connected', ['connection_type' => 'oauth', 'zones' => count($siteZones)]);
        $this->redirect(['shieldx_cloudflare' => 'oauth_connected']);
    }

    public function prepareGuidedApply(): void
    {
        if (!$this->assertAdminAjaxAction(self::NONCE_PREPARE)) {
            return;
        }

        try {
            $settings = CloudflareSettings::fromWordPress()->withSavedControls($this->postedArray('controls'));
            $selection = $this->selectCurrentSiteZone($settings, $this->postedText('zone_id', 32));
            if (empty($selection['ok']) || !isset($selection['settings'])) {
                $this->sendAjaxError('Choose this WordPress site\'s Cloudflare zone before reviewing changes.', 400);

                return;
            }
            $settings = $selection['settings'];
            $this->maybeScheduleDriftAudit();
            $this->auditEvent('info', 'cloudflare.settings_saved', ['zone_id' => $settings->zoneId(), 'guided_apply' => true]);

            $fresh = $this->fetchAudit($settings);
            if (empty($fresh['ok']) || !isset($fresh['audit']) || !is_array($fresh['audit'])) {
                $this->auditEvent('warning', 'cloudflare.connection_failed', ['operation' => 'guided_audit', 'zone_id' => $settings->zoneId()]);
                $this->sendAjaxError((string) ($fresh['message'] ?? 'Cloudflare audit failed. No remote settings or rules were changed.'), 502);

                return;
            }
            $repository = CloudflareRepository::fromWordPress();
            if (!$repository->saveAudit($fresh['audit'])) {
                $this->sendAjaxError('SHIELD-X could not save the read-only Cloudflare audit.', 500);

                return;
            }
            $this->auditEvent('info', 'cloudflare.audited', ['zone_id' => $settings->zoneId(), 'guided_apply' => true]);

            $preview = CloudflarePolicy::preview($fresh['audit'], $settings);
            if (!$repository->savePreview($preview)) {
                $this->sendAjaxError('SHIELD-X could not save the Cloudflare preview.', 500);

                return;
            }
            $this->auditEvent('info', 'cloudflare.preview_created', ['zone_id' => $settings->zoneId(), 'changes' => count((array) ($preview['changes'] ?? [])), 'guided_apply' => true]);
            $this->sendAjaxSuccess($this->previewForGuidedModal($preview));
        } catch (\Throwable $error) {
            $this->auditEvent('warning', 'cloudflare.connection_failed', ['operation' => 'guided_prepare']);
            $this->sendAjaxError('SHIELD-X could not prepare a Cloudflare review. No remote settings or rules were changed.', 500);
        }
    }

    /**
     * Saves an administrator's selected site zone without reading or changing
     * any remote Cloudflare setting or rule.
     */
    public function saveSelectedZone(): void
    {
        if (!$this->assertAdminAjaxAction(self::NONCE_SAVE_ZONE)) {
            return;
        }

        $settings = CloudflareSettings::fromWordPress();
        if (!$settings->connected()) {
            $this->sendAjaxError('Connect Cloudflare before selecting a zone.', 400);

            return;
        }

        $selection = $this->selectCurrentSiteZone($settings, $this->postedText('zone_id', 32));
        if (empty($selection['ok']) || !isset($selection['settings'])) {
            $this->sendAjaxError('Choose the Cloudflare zone that covers this WordPress site.', 400);

            return;
        }

        $settings = $selection['settings'];
        $this->auditEvent('info', 'cloudflare.settings_saved', [
            'zone_id' => $settings->zoneId(),
            'zone_selected' => true,
        ]);
        $this->sendAjaxSuccess([
            'zone_id' => $settings->zoneId(),
            'zone_name' => $settings->zoneName(),
        ]);
    }

    public function applyPreview(): void
    {
        if (!$this->assertAdminAction(self::NONCE_APPLY)) {
            return;
        }

        try {
        if (!$this->postedFlag('confirm_apply')) {
            $this->redirect(['shieldx_cloudflare' => 'apply_confirmation_required']);
        }
        $settings = CloudflareSettings::fromWordPress();
        $repository = CloudflareRepository::fromWordPress();
        $preview = $repository->latestPreview();
        if (!$this->previewIsFresh($preview, $settings)) {
            $this->redirect(['shieldx_cloudflare' => 'preview_expired']);
        }
        $fresh = $this->fetchAudit($settings);
        if (empty($fresh['ok']) || !hash_equals((string) ($preview['fingerprint'] ?? ''), CloudflarePolicy::fingerprint($fresh['audit']))) {
            $repository->saveAudit(isset($fresh['audit']) && is_array($fresh['audit']) ? $fresh['audit'] : []);
            $this->redirect(['shieldx_cloudflare' => 'preview_stale']);
        }
        $selected = array_fill_keys($this->postedTextArray('changes', 120), true);
        $changes = [];
        foreach ((array) ($preview['changes'] ?? []) as $change) {
            if (is_array($change) && isset($selected[(string) ($change['id'] ?? '')])) {
                $changes[] = $change;
            }
        }
        if ($changes === []) {
            $this->redirect(['shieldx_cloudflare' => 'no_changes_selected']);
        }
        $snapshot = [
            'zone_id' => $settings->zoneId(),
            'preview_id' => (string) ($preview['id'] ?? ''),
            'summary' => count($changes) . ' reviewed Cloudflare change(s)',
            'operations' => [],
        ];
        $stored = $repository->createSnapshot($snapshot);
        if (empty($stored['ok'])) {
            $this->redirect(['shieldx_cloudflare' => 'snapshot_failed']);
        }
        $snapshot = $repository->snapshot((string) $stored['id']);
        $client = $this->apiClient($settings);
        foreach ($changes as $change) {
            $result = $client->applyChange($settings->zoneId(), $change);
            $operation = !empty($result['ok']) ? $this->operationFromChange($change, $result) : [];
            if ($operation === []) {
                $snapshot['status'] = 'failed';
                $snapshot['failure'] = (string) ($result['message'] ?? 'Cloudflare rejected a reviewed change.');
                $snapshot['operations'] = $this->rollbackOperations($client, $settings->zoneId(), (array) ($snapshot['operations'] ?? []));
                $snapshot['status'] = $this->hasRollbackFailure((array) $snapshot['operations']) ? 'rollback_failed' : 'rolled_back';
                $repository->saveSnapshot($snapshot);
                $this->auditEvent('warning', 'cloudflare.apply_failed', ['zone_id' => $settings->zoneId(), 'snapshot_id' => (string) $stored['id'], 'message' => (string) ($snapshot['failure'] ?? '')]);
                $this->redirect([
                    'shieldx_cloudflare' => $snapshot['status'] === 'rollback_failed' ? 'rollback_failed' : 'apply_failed',
                    'shieldx_cloudflare_snapshot' => (string) $stored['id'],
                ]);
            }
            $snapshot['operations'][] = $operation;
            $repository->saveSnapshot($snapshot);
        }
        $snapshot['status'] = 'applied';
        $repository->saveSnapshot($snapshot);
        $freshAfter = $this->fetchAudit($settings);
        if (!empty($freshAfter['ok'])) {
            $repository->saveAudit($freshAfter['audit']);
        }
        $this->auditEvent('info', 'cloudflare.applied', ['zone_id' => $settings->zoneId(), 'snapshot_id' => (string) $stored['id'], 'changes' => count($changes)]);
        $this->redirect(['shieldx_cloudflare' => 'applied']);
        } catch (\Throwable $error) {
            $this->auditEvent('warning', 'cloudflare.apply_failed', [
                'zone_id' => isset($settings) ? $settings->zoneId() : '',
                'message' => 'An unexpected local error stopped the reviewed Cloudflare apply request.',
            ]);
            $this->redirect(['shieldx_cloudflare' => 'apply_failed']);
        }
    }

    public function removeControl(): void
    {
        if (!$this->assertAdminAction(self::NONCE_REMOVE_CONTROL)) {
            return;
        }

        try {
            $settings = CloudflareSettings::fromWordPress();
            $repository = CloudflareRepository::fromWordPress();
            if (!$this->hasCurrentSiteZone($settings)) {
                $this->redirect(['shieldx_cloudflare' => 'control_remove_unavailable']);
            }
            $fresh = $this->fetchAudit($settings);
            if (empty($fresh['ok']) || !isset($fresh['audit']) || !is_array($fresh['audit'])) {
                $this->redirect(['shieldx_cloudflare' => 'control_remove_unavailable']);
            }
            $repository->saveAudit($fresh['audit']);
            $controlId = $this->postedText('control_id', 120);
            $controls = $this->activeControls($fresh['audit'], $repository);
            if (!isset($controls[$controlId])) {
                $this->redirect(['shieldx_cloudflare' => 'control_remove_unavailable']);
            }
            $control = $controls[$controlId];
            $snapshot = [
                'zone_id' => $settings->zoneId(),
                'summary' => 'Removed SHIELD-X Cloudflare control: ' . (string) $control['label'],
                'operations' => [(array) $control['operation']],
            ];
            $stored = $repository->createSnapshot($snapshot);
            if (empty($stored['ok'])) {
                $this->redirect(['shieldx_cloudflare' => 'snapshot_failed']);
            }
            $snapshot = $repository->snapshot((string) $stored['id']);
            $result = $this->apiClient($settings)->applyChange($settings->zoneId(), (array) $control['change']);
            if (empty($result['ok'])) {
                $snapshot['status'] = 'failed';
                $snapshot['failure'] = (string) ($result['message'] ?? 'Cloudflare rejected the SHIELD-X control removal.');
                $repository->saveSnapshot($snapshot);
                $this->auditEvent('warning', 'cloudflare.apply_failed', [
                    'zone_id' => $settings->zoneId(),
                    'snapshot_id' => (string) $stored['id'],
                    'operation' => 'remove_control',
                    'control_id' => $controlId,
                ]);
                $this->redirect(['shieldx_cloudflare' => 'control_remove_failed', 'shieldx_cloudflare_snapshot' => (string) $stored['id']]);
            }
            $snapshot['operations'][0]['result'] = 'applied';
            $snapshot['status'] = 'applied';
            $repository->saveSnapshot($snapshot);
            $freshAfter = $this->fetchAudit($settings);
            if (!empty($freshAfter['ok']) && isset($freshAfter['audit']) && is_array($freshAfter['audit'])) {
                $repository->saveAudit($freshAfter['audit']);
            }
            $this->auditEvent('info', 'cloudflare.control_removed', [
                'zone_id' => $settings->zoneId(),
                'snapshot_id' => (string) $stored['id'],
                'control_id' => $controlId,
            ]);
            $this->redirect(['shieldx_cloudflare' => 'control_removed']);
        } catch (\Throwable $error) {
            $this->auditEvent('warning', 'cloudflare.apply_failed', ['operation' => 'remove_control']);
            $this->redirect(['shieldx_cloudflare' => 'control_remove_failed']);
        }
    }

    public function rollback(): void
    {
        if (!$this->assertAdminAction(self::NONCE_ROLLBACK)) {
            return;
        }
        $settings = CloudflareSettings::fromWordPress();
        $repository = CloudflareRepository::fromWordPress();
        $snapshot = $repository->snapshot($this->postedText('snapshot_id', 80));
        if (!$this->hasCurrentSiteZone($settings) || $snapshot === [] || (string) ($snapshot['zone_id'] ?? '') !== $settings->zoneId()) {
            $this->redirect(['shieldx_cloudflare' => 'rollback_unavailable']);
        }
        $client = $this->apiClient($settings);
        $snapshot['operations'] = $this->rollbackOperations($client, $settings->zoneId(), (array) ($snapshot['operations'] ?? []));
        $snapshot['status'] = $this->hasRollbackFailure((array) $snapshot['operations']) ? 'rollback_failed' : 'rolled_back';
        $repository->saveSnapshot($snapshot);
        $freshAfter = $this->fetchAudit($settings);
        if (!empty($freshAfter['ok']) && isset($freshAfter['audit']) && is_array($freshAfter['audit'])) {
            $repository->saveAudit($freshAfter['audit']);
        }
        $this->auditEvent($snapshot['status'] === 'rolled_back' ? 'info' : 'warning', 'cloudflare.rollback', ['zone_id' => $settings->zoneId(), 'snapshot_id' => (string) ($snapshot['id'] ?? ''), 'ok' => $snapshot['status'] === 'rolled_back']);
        $this->redirect([
            'shieldx_cloudflare' => $snapshot['status'],
            'shieldx_cloudflare_snapshot' => (string) ($snapshot['id'] ?? ''),
        ]);
    }

    public function disconnect(): void
    {
        if (!$this->assertAdminAction(self::NONCE_DISCONNECT)) {
            return;
        }
        $settings = CloudflareSettings::fromWordPress();
        $this->auditEvent('info', 'cloudflare.disconnected', ['zone_id' => $settings->zoneId()]);
        CloudflareSettings::disconnect();
        CloudflareRepository::fromWordPress()->remove();
        $this->clearScheduled();
        $this->redirect(['shieldx_cloudflare' => 'disconnected']);
    }

    public function maybeScheduleDriftAudit(): void
    {
        $settings = CloudflareSettings::fromWordPress();
        if (!$settings->driftEnabled() || !$settings->connected() || !$this->hasCurrentSiteZone($settings)) {
            $this->clearScheduled();

            return;
        }
        if (function_exists('wp_next_scheduled') && function_exists('wp_schedule_event') && !wp_next_scheduled(self::CRON_HOOK)) {
            wp_schedule_event(time() + 300, 'daily', self::CRON_HOOK);
        }
    }

    public function runDriftAudit(): void
    {
        $settings = CloudflareSettings::fromWordPress();
        if (!$settings->driftEnabled() || !$settings->connected() || !$this->hasCurrentSiteZone($settings)) {
            return;
        }
        $result = $this->runAudit(false);
        if (empty($result['ok'])) {
            $this->auditEvent('warning', 'cloudflare.connection_failed', ['operation' => 'drift_audit', 'zone_id' => $settings->zoneId()]);

            return;
        }
        $preview = CloudflarePolicy::preview((array) $result['audit'], $settings);
        if (!empty($preview['changes'])) {
            $this->auditEvent('warning', 'cloudflare.drift', ['zone_id' => $settings->zoneId(), 'changes' => count((array) $preview['changes'])]);
        }
    }

    /**
     * @param array<string,mixed> $manifest
     */
    public function deactivate(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) === self::ID) {
            $this->clearScheduled();
        }
    }

    /**
     * @param array<string,mixed> $manifest
     */
    public function uninstall(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) !== self::ID) {
            return;
        }
        $this->clearScheduled();
        CloudflareSettings::disconnect();
        CloudflareRepository::fromWordPress()->remove();
    }

    public function renderPage(): void
    {
        if (function_exists('current_user_can') && !current_user_can($this->capability())) {
            wp_die('You do not have permission to manage SHIELD-X Cloudflare.');
        }
        $settings = CloudflareSettings::fromWordPress();
        $repository = CloudflareRepository::fromWordPress();
        $audit = $repository->latestAudit();
        $notice = $this->requestQueryText('shieldx_cloudflare', '');
        $noticeSnapshot = $this->requestQueryText('shieldx_cloudflare_snapshot', '');
        $noticeDetail = in_array($notice, ['apply_failed', 'rollback_failed', 'control_remove_failed'], true) ? $repository->snapshotFailure($noticeSnapshot) : '';
        $oauthConfigured = CloudflareOAuth::isConfigured();
        $oauthReady = $oauthConfigured && !empty((new CloudflareOAuthBroker())->config()['configured']);
        $siteZones = $this->currentSiteZones($settings->zones());
        $zoneSaveNonce = function_exists('wp_create_nonce') ? (string) wp_create_nonce(self::NONCE_SAVE_ZONE) : '';
        $prepareNonce = function_exists('wp_create_nonce') ? (string) wp_create_nonce(self::NONCE_PREPARE) : '';
        // phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- Every dynamic value in this template is escaped through the local escHtml(), escAttr(), or escUrl() helpers. The static Iconoir SVG is trusted internal markup.
        ?>
        <div class="wrap shieldx-admin shieldx-cloudflare-page" data-shieldx-admin data-shieldx-cloudflare-guided data-prepare-url="<?php echo $this->escAttr($this->adminUrl('admin-ajax.php')); ?>" data-prepare-nonce="<?php echo $this->escAttr($prepareNonce); ?>" data-zone-save-nonce="<?php echo $this->escAttr($zoneSaveNonce); ?>">
            <header class="shieldx-header">
                <div>
                    <span class="shieldx-kicker"><?php echo $this->escHtml('Edge security'); ?></span>
                    <div class="shieldx-cloudflare-title-row">
                        <h1 class="shieldx-title-row"><span><?php echo $this->escHtml('SHIELD-X Cloudflare'); ?></span><span class="shieldx-status-pill shieldx-status-pill--<?php echo $this->escAttr($settings->connected() ? ($this->hasCurrentSiteZone($settings) ? 'good' : 'warn') : 'info'); ?>"><?php echo $this->escHtml($settings->connected() ? ($this->hasCurrentSiteZone($settings) ? 'Connected' : 'Select zone') : 'Not connected'); ?></span></h1>
                        <?php if ($settings->connected()) : ?>
                            <form id="shieldx-cloudflare-disconnect-form" class="shieldx-cloudflare-header-disconnect-form" method="post" action="<?php echo $this->escUrl($this->adminUrl('admin-post.php')); ?>">
                                <?php $this->nonceField(self::NONCE_DISCONNECT); ?><input type="hidden" name="action" value="shieldx_cloudflare_disconnect"><button type="button" class="shieldx-header-button shieldx-header-button--icon shieldx-cloudflare-header-disconnect" data-shieldx-cloudflare-disconnect-modal-open aria-controls="shieldx-cloudflare-disconnect-modal" title="<?php echo $this->escAttr('Disconnect Cloudflare and remove local credentials'); ?>"><?php echo Iconoir::svg('link-xmark', 'shieldx-cloudflare-disconnect-icon'); ?><span class="shieldx-screen-reader-text"><?php echo $this->escHtml('Disconnect Cloudflare and remove local credentials'); ?></span></button>
                            </form>
                        <?php endif; ?>
                    </div>
                    <p><?php echo $this->escHtml('Review and apply a safe Cloudflare security baseline without changing DNS, caching, redirects, origin firewall rules, SSL mode, or HSTS.'); ?></p>
                </div>
                <div class="shieldx-header-meta"><a class="shieldx-header-button shieldx-header-button--icon" href="<?php echo $this->escUrl($this->adminUrl('admin.php?page=shield-x')); ?>" title="<?php echo $this->escAttr('Back to Overview'); ?>"><span class="dashicons dashicons-arrow-left-alt2" aria-hidden="true"></span><span class="shieldx-screen-reader-text"><?php echo $this->escHtml('Back to Overview'); ?></span></a></div>
            </header>

            <?php if ($notice !== '') : ?>
                <div class="notice <?php echo $this->escAttr($this->noticeIsError($notice) ? 'notice-error' : 'notice-success'); ?> is-dismissible"><p><?php echo $this->escHtml($this->noticeText($notice, $noticeDetail)); ?></p></div>
            <?php endif; ?>

            <?php if (!$settings->connected()) : ?>
            <section class="shieldx-grid shieldx-grid--two shieldx-cloudflare-connection-grid">
                <article class="shieldx-panel shieldx-cloudflare-connection-panel">
                    <div class="shieldx-section-title"><div><span class="shieldx-kicker"><?php echo $this->escHtml('Connection'); ?></span><h2><?php echo $this->escHtml('Connect Cloudflare'); ?></h2></div></div>
                    <h3><?php echo $this->escHtml('Easy Setup'); ?></h3>
                    <p><?php echo $this->escHtml('Sign in to Cloudflare, review the requested SHIELD-X permissions, then return here to select a zone. SHIELD-X never sees your Cloudflare password.'); ?></p>
                    <?php if (!CloudflareSettings::secretStorageReady()) : ?><p class="notice notice-error inline"><strong><?php echo $this->escHtml('Encrypted secret storage is unavailable.'); ?></strong> <?php echo $this->escHtml('OpenSSL and WordPress secure-auth salts are required before a token can be saved.'); ?></p><?php endif; ?>
                    <?php if ($oauthReady) : ?>
                        <p><button type="button" class="button button-primary" data-shieldx-cloudflare-connect-modal-open aria-controls="shieldx-cloudflare-connect-modal"<?php disabled(!CloudflareSettings::secretStorageReady()); ?>><?php echo $this->escHtml('Easy Setup with Cloudflare'); ?></button></p>
                        <p class="description"><?php echo $this->escHtml('Keep this administrator session open while Cloudflare asks you to approve access.'); ?></p>
                    <?php else : ?>
                        <p><button type="button" class="button button-primary" disabled><?php echo $this->escHtml('Easy Setup with Cloudflare'); ?></button></p>
                        <p class="notice notice-warning inline"><strong><?php echo $this->escHtml('Easy Setup is not configured yet.'); ?></strong> <?php echo $this->escHtml('SHIELD-X uses one public OAuth connection service and does not offer manual API-token connections.'); ?></p>
                    <?php endif; ?>
                </article>
            </section>
            <?php endif; ?>
            <?php if (!$settings->connected() && $oauthReady) : ?>
                <?php $this->renderOAuthPermissionModal(); ?>
            <?php endif; ?>

            <?php if ($settings->connected()) : ?>
                <?php $this->renderDisconnectModal(); ?>
                <?php $activeControls = $this->activeControls($audit, $repository); ?>
                <?php $controlStatuses = $this->controlCardStatuses($audit, $activeControls, $settings); ?>
                <section class="shieldx-grid shieldx-grid--two">
                    <article class="shieldx-panel shieldx-panel--full">
                        <form id="shieldx-cloudflare-controls-form" class="shieldx-cloudflare-controls-form">
                            <p><label for="shieldx_cloudflare_zone"><strong><?php echo $this->escHtml('Cloudflare zone'); ?></strong></label> <select id="shieldx_cloudflare_zone" name="zone_id" data-shieldx-cloudflare-zone data-saved-zone-id="<?php echo $this->escAttr($settings->zoneId()); ?>"><option value="" disabled<?php echo $this->selectedAttr($settings->zoneId(), ''); ?>><?php echo $this->escHtml('Select a zone'); ?></option><?php foreach ($siteZones as $zone) : ?><option value="<?php echo $this->escAttr((string) $zone['id']); ?>"<?php echo $this->selectedAttr($settings->zoneId(), (string) $zone['id']); ?>><?php echo $this->escHtml((string) $zone['name']); ?></option><?php endforeach; ?></select> <span class="description" data-shieldx-cloudflare-zone-save-status aria-live="polite"></span></p>
                            <?php if ($siteZones === []) : ?><p class="notice notice-error inline"><strong><?php echo $this->escHtml('No matching Cloudflare zone is available.'); ?></strong> <?php echo $this->escHtml('Reconnect Cloudflare with access to the zone that covers this WordPress site.'); ?></p><?php endif; ?>
                            <fieldset><legend><strong><?php echo $this->escHtml('Selected for future review'); ?></strong></legend>
                                <p class="description"><?php echo $this->escHtml('Checked cards are included in the next review. Their badges show the current state.'); ?></p>
                                <div class="shieldx-hardening-grid shieldx-cloudflare-control-grid">
                                    <?php $this->controlCheckbox('browser_check', $settings->controlEnabled('browser_check'), 'Enable Browser Integrity Check', 'Helps filter common malformed and suspicious HTTP requests before they reach WordPress.', $controlStatuses['browser_check']); ?>
                                    <?php $this->controlCheckbox('always_https', $settings->controlEnabled('always_https'), 'Enable Always Use HTTPS', 'Redirects HTTP requests only when this WordPress site is already configured for HTTPS.', $controlStatuses['always_https']); ?>
                                    <?php $this->controlCheckbox('sensitive_files', $settings->controlEnabled('sensitive_files'), 'Block exposed secrets and backup files', 'Blocks public requests for .env, wp-config.php, backup, SQL, and log files.', $controlStatuses['sensitive_files']); ?>
                                    <?php $this->controlCheckbox('uploads_executables', $settings->controlEnabled('uploads_executables'), 'Block executable uploads', 'Prevents PHP and other executable files from being served inside wp-content/uploads.', $controlStatuses['uploads_executables']); ?>
                                    <?php $this->controlCheckbox('xmlrpc_rate_limit', $settings->controlEnabled('xmlrpc_rate_limit'), 'Offer an XML-RPC rate limit', 'This protection remains optional in the final review, so it is never applied by default.', $controlStatuses['xmlrpc_rate_limit']); ?>
                                    <?php $this->controlCheckbox('managed_rules', $settings->controlEnabled('managed_rules'), 'Offer Cloudflare Managed Ruleset', 'Adds supported Cloudflare managed protections only when the zone plan allows it and it is not already deployed.', $controlStatuses['managed_rules']); ?>
                                    <?php $this->controlCheckbox('cache_deception_armor', $settings->controlEnabled('cache_deception_armor'), 'Offer Cache Deception Armor', 'Adds a SHIELD-X-owned Cache Rule for static-looking public assets only after review.', $controlStatuses['cache_deception_armor']); ?>
                                    <?php $this->controlCheckbox('drift_enabled', $settings->driftEnabled(), 'Run a daily read-only drift audit', 'Checks for missing or changed SHIELD-X controls and never automatically re-applies them.', $controlStatuses['drift_enabled']); ?>
                                </div>
                            </fieldset>
                            <p class="description"><?php echo $this->escHtml('No SHIELD-X rule targets wp-admin, wp-login.php, admin-ajax.php, wp-cron.php, WordPress REST/authentication routes, or SHIELD-X recovery paths.'); ?></p>
                            <p class="description"><?php echo $this->escHtml('Cache Deception Armor is off by default. It adds only a SHIELD-X-owned Cache Rule after preview and never reorders, replaces, or overrides your existing Cache Rules.'); ?></p>
                            <p><button type="button" class="button button-primary" data-shieldx-cloudflare-guided-start aria-controls="shieldx-cloudflare-guided-modal"<?php disabled($siteZones === []); ?>><?php echo $this->escHtml('Review and apply Cloudflare settings'); ?></button></p>
                        </form>
                    </article>
                </section>
                <?php $this->renderGuidedApplyModal(); ?>

                <section class="shieldx-grid shieldx-grid--two">
                    <article class="shieldx-panel shieldx-panel--full">
                        <div class="shieldx-section-title"><div><span class="shieldx-kicker"><?php echo $this->escHtml('Active protection'); ?></span><h2><?php echo $this->escHtml('Applied SHIELD-X controls'); ?></h2></div></div>
                        <?php if ($activeControls === []) : ?>
                            <p class="shieldx-empty"><?php echo $this->escHtml('No SHIELD-X Cloudflare controls are active in the latest audit.'); ?></p>
                        <?php else : ?>
                            <p><?php echo $this->escHtml('Each control below is owned by SHIELD-X. Removing one first saves an encrypted rollback snapshot and never removes Cloudflare rules created outside SHIELD-X.'); ?></p>
                            <table class="widefat striped"><thead><tr><th><?php echo $this->escHtml('Control'); ?></th><th><?php echo $this->escHtml('Status'); ?></th><th><?php echo $this->escHtml('Action'); ?></th></tr></thead><tbody><?php foreach ($activeControls as $control) : ?><tr><td><strong><?php echo $this->escHtml((string) $control['label']); ?></strong></td><td><?php echo $this->escHtml('Active'); ?></td><td><form method="post" action="<?php echo $this->escUrl($this->adminUrl('admin-post.php')); ?>"><?php $this->nonceField(self::NONCE_REMOVE_CONTROL); ?><input type="hidden" name="action" value="shieldx_cloudflare_remove_control"><input type="hidden" name="control_id" value="<?php echo $this->escAttr((string) $control['id']); ?>"><button type="submit" class="button button-secondary" onclick="return confirm('<?php echo $this->escAttr('Remove this SHIELD-X Cloudflare control? SHIELD-X will first save an encrypted rollback snapshot.'); ?>');"><?php echo $this->escHtml('Remove'); ?></button></form></td></tr><?php endforeach; ?></tbody></table>
                        <?php endif; ?>
                    </article>
                </section>

                <section class="shieldx-grid shieldx-grid--two">
                    <article class="shieldx-panel shieldx-panel--full">
                        <div class="shieldx-section-title"><div><span class="shieldx-kicker"><?php echo $this->escHtml('Recovery'); ?></span><h2><?php echo $this->escHtml('Cloudflare rollback history'); ?></h2></div></div>
                        <?php $snapshots = $repository->snapshots(); ?>
                        <?php if ($snapshots === []) : ?>
                            <p class="shieldx-empty"><?php echo $this->escHtml('No Cloudflare changes have been applied by SHIELD-X yet.'); ?></p>
                        <?php else : ?>
                            <?php $visibleSnapshots = array_slice($snapshots, 0, 3); ?>
                            <?php $olderSnapshots = array_slice($snapshots, 3); ?>
                            <?php $this->renderSnapshotTable($visibleSnapshots); ?>
                            <?php if ($olderSnapshots !== []) : ?>
                                <details class="shieldx-cloudflare-history-more">
                                    <summary><?php echo $this->escHtml(sprintf('Read more (%d older %s)', count($olderSnapshots), count($olderSnapshots) === 1 ? 'entry' : 'entries')); ?></summary>
                                    <?php $this->renderSnapshotTable($olderSnapshots); ?>
                                </details>
                            <?php endif; ?>
                        <?php endif; ?>
                    </article>
                </section>
            <?php endif; ?>
            <?php (new CloudflareVirtualPatchAdapter())->render(); ?>
        </div>
        <?php
        // phpcs:enable WordPress.Security.EscapeOutput.OutputNotEscaped
    }

    /**
     * @param array<int,array<string,mixed>> $snapshots
     */
    private function renderSnapshotTable(array $snapshots): void
    {
        // phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- Every dynamic value in this template is escaped through the local escHtml(), escAttr(), or escUrl() helpers.
        ?>
        <table class="widefat striped"><thead><tr><th><?php echo $this->escHtml('Created'); ?></th><th><?php echo $this->escHtml('Change set'); ?></th><th><?php echo $this->escHtml('Status'); ?></th><th><?php echo $this->escHtml('Details'); ?></th><th><?php echo $this->escHtml('Action'); ?></th></tr></thead><tbody><?php foreach ($snapshots as $snapshot) : if (!is_array($snapshot)) { continue; } $snapshotStatus = (string) ($snapshot['status'] ?? ''); ?><tr><td><?php echo $this->escHtml((string) ($snapshot['created_at'] ?? '')); ?></td><td><?php echo $this->escHtml((string) ($snapshot['summary'] ?? 'Cloudflare change set')); ?></td><td><?php echo $this->escHtml($snapshotStatus !== '' ? $snapshotStatus : 'unknown'); ?></td><td><?php echo $this->escHtml((string) ($snapshot['failure'] ?? '—')); ?></td><td><?php if (in_array($snapshotStatus, ['applied', 'rollback_failed'], true)) : ?><form method="post" action="<?php echo $this->escUrl($this->adminUrl('admin-post.php')); ?>"><?php $this->nonceField(self::NONCE_ROLLBACK); ?><input type="hidden" name="action" value="shieldx_cloudflare_rollback"><input type="hidden" name="snapshot_id" value="<?php echo $this->escAttr((string) ($snapshot['id'] ?? '')); ?>"><button type="submit" class="button" onclick="return confirm('<?php echo $this->escAttr($snapshotStatus === 'rollback_failed' ? 'Retry only the remaining SHIELD-X Cloudflare rollback operations in this snapshot?' : 'Roll back only the Cloudflare settings and SHIELD-X-owned rules in this snapshot?'); ?>');"><?php echo $this->escHtml($snapshotStatus === 'rollback_failed' ? 'Retry remaining rollback' : 'Roll back'); ?></button></form><?php else : ?>—<?php endif; ?></td></tr><?php endforeach; ?></tbody></table>
        <?php
        // phpcs:enable WordPress.Security.EscapeOutput.OutputNotEscaped
    }

    /**
     * @return array<string,mixed>
     */
    private function runAudit(bool $emit): array
    {
        $settings = CloudflareSettings::fromWordPress();
        $result = $this->fetchAudit($settings);
        if (empty($result['ok'])) {
            $settings->withAuditState(['last_audit_at' => gmdate('c'), 'last_audit_status' => 'failed', 'last_error' => (string) ($result['message'] ?? '')]);
            if ($emit) {
                $this->auditEvent('warning', 'cloudflare.connection_failed', ['operation' => 'audit', 'zone_id' => $settings->zoneId(), 'message' => (string) ($result['message'] ?? '')]);
            }

            return $result;
        }
        CloudflareRepository::fromWordPress()->saveAudit((array) $result['audit']);
        $settings->withAuditState(['last_audit_at' => gmdate('c'), 'last_audit_status' => 'completed', 'last_error' => '']);
        if ($emit) {
            $this->auditEvent('info', 'cloudflare.audited', ['zone_id' => $settings->zoneId()]);
        }

        return $result;
    }

    /**
     * @return array<string,mixed>
     */
    private function fetchAudit(CloudflareSettings $settings): array
    {
        if (!$settings->connected() || !$this->hasCurrentSiteZone($settings)) {
            return ['ok' => false, 'message' => 'Connect Cloudflare and select the zone that covers this WordPress site first.', 'audit' => []];
        }
        $client = $this->apiClient($settings);
        $audit = $client->audit($settings->zoneId());
        $readable = false;
        foreach ((array) ($audit['settings'] ?? []) as $response) {
            $readable = $readable || (is_array($response) && !empty($response['ok']));
        }
        foreach ((array) ($audit['phases'] ?? []) as $response) {
            $readable = $readable || (is_array($response) && (!empty($response['ok']) || (int) ($response['status'] ?? 0) === 404));
        }

        return ['ok' => $readable, 'message' => $readable ? '' : 'Cloudflare did not allow SHIELD-X to read the selected zone.', 'audit' => $audit];
    }

    private function renderOAuthPermissionModal(): void
    {
        // phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- Every dynamic value in this template is escaped through the local escHtml(), escAttr(), or escUrl() helpers.
        ?>
        <div id="shieldx-cloudflare-connect-modal" class="shieldx-form-modal" data-shieldx-form-modal data-shieldx-cloudflare-connect-modal hidden>
            <div class="shieldx-form-modal-backdrop" data-shieldx-cloudflare-connect-modal-close></div>
            <section class="shieldx-form-modal-card" role="dialog" aria-modal="true" aria-labelledby="shieldx-cloudflare-connect-modal-title" aria-describedby="shieldx-cloudflare-connect-modal-intro">
                <button type="button" class="shieldx-modal-close" data-shieldx-cloudflare-connect-modal-close aria-label="<?php echo $this->escAttr('Close Cloudflare permissions'); ?>"><span aria-hidden="true">&times;</span></button>
                <p class="shieldx-modal-kicker"><?php echo $this->escHtml('Before you continue'); ?></p>
                <h2 id="shieldx-cloudflare-connect-modal-title"><?php echo $this->escHtml('Cloudflare access requested'); ?></h2>
                <p id="shieldx-cloudflare-connect-modal-intro" class="shieldx-muted"><?php echo $this->escHtml('Cloudflare will ask you to approve only the access SHIELD-X needs. SHIELD-X never sees your Cloudflare password.'); ?></p>
                <ul>
                    <li><?php echo $this->escHtml('Zone: Zone Read, to list and select the WordPress site zone.'); ?></li>
                    <li><?php echo $this->escHtml('Zone: Zone Settings Read/Write, for Browser Integrity Check and Always Use HTTPS.'); ?></li>
                    <li><?php echo $this->escHtml('Zone: WAF Read/Write, for SHIELD-X-owned custom and rate-limit rules.'); ?></li>
                    <li><?php echo $this->escHtml('Zone: Cache Rules Read/Write, only if you later opt in to Cache Deception Armor.'); ?></li>
                </ul>
                <p class="description"><?php echo $this->escHtml('You can review the requested access in Cloudflare before approving it. After you return, SHIELD-X stores the encrypted connection locally.'); ?></p>
                <form method="post" action="<?php echo $this->escUrl($this->adminUrl('admin-post.php')); ?>" class="shieldx-modal-actions">
                    <?php $this->nonceField(self::NONCE_OAUTH_START); ?>
                    <input type="hidden" name="action" value="shieldx_cloudflare_oauth_start">
                    <button type="submit" class="button button-primary"><?php echo $this->escHtml('Continue to Cloudflare'); ?></button>
                    <button type="button" class="button" data-shieldx-cloudflare-connect-modal-close><?php echo $this->escHtml('Cancel'); ?></button>
                </form>
            </section>
        </div>
        <?php
        // phpcs:enable WordPress.Security.EscapeOutput.OutputNotEscaped
    }

    private function renderDisconnectModal(): void
    {
        // phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- Every dynamic value in this template is escaped through the local escHtml(), escAttr(), or escUrl() helpers.
        ?>
        <div id="shieldx-cloudflare-disconnect-modal" class="shieldx-form-modal" data-shieldx-form-modal data-shieldx-cloudflare-disconnect-modal hidden>
            <div class="shieldx-form-modal-backdrop" data-shieldx-cloudflare-disconnect-modal-close></div>
            <section class="shieldx-form-modal-card" role="dialog" aria-modal="true" aria-labelledby="shieldx-cloudflare-disconnect-modal-title" aria-describedby="shieldx-cloudflare-disconnect-modal-intro">
                <button type="button" class="shieldx-modal-close" data-shieldx-cloudflare-disconnect-modal-close aria-label="<?php echo $this->escAttr('Close Cloudflare disconnect confirmation'); ?>">&times;</button>
                <p class="shieldx-modal-kicker"><?php echo $this->escHtml('Disconnect Cloudflare'); ?></p>
                <h2 id="shieldx-cloudflare-disconnect-modal-title"><?php echo $this->escHtml('Remove this Cloudflare connection?'); ?></h2>
                <p id="shieldx-cloudflare-disconnect-modal-intro" class="shieldx-muted"><?php echo $this->escHtml('This removes SHIELD-X’s encrypted Cloudflare credentials, selected zone, and local rollback history from this WordPress site.'); ?></p>
                <p class="description"><?php echo $this->escHtml('It does not delete or change any Cloudflare security settings or rules already applied to your zone.'); ?></p>
                <div class="shieldx-modal-actions">
                    <button type="submit" form="shieldx-cloudflare-disconnect-form" class="button button-primary"><?php echo $this->escHtml('Disconnect Cloudflare'); ?></button>
                    <button type="button" class="button" data-shieldx-cloudflare-disconnect-modal-close><?php echo $this->escHtml('Cancel'); ?></button>
                </div>
            </section>
        </div>
        <?php
        // phpcs:enable WordPress.Security.EscapeOutput.OutputNotEscaped
    }

    /**
     * @param array<int,array<string,mixed>> $zones
     * @return array<int,array<string,mixed>>
     */
    private function renderGuidedApplyModal(): void
    {
        // phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- Every dynamic value in this template is escaped through the local escHtml(), escAttr(), or escUrl() helpers.
        ?>
        <div id="shieldx-cloudflare-guided-modal" class="shieldx-form-modal" data-shieldx-form-modal data-shieldx-cloudflare-guided-modal hidden>
            <div class="shieldx-form-modal-backdrop" data-shieldx-form-modal-close></div>
            <section class="shieldx-form-modal-card" role="dialog" aria-modal="true" aria-labelledby="shieldx-cloudflare-guided-modal-title">
                <button type="button" class="shieldx-modal-close" data-shieldx-form-modal-close aria-label="<?php echo $this->escAttr('Close Cloudflare review'); ?>">&times;</button>
                <div class="shieldx-section-title"><div><span class="shieldx-kicker"><?php echo $this->escHtml('Guided setup'); ?></span><h2 id="shieldx-cloudflare-guided-modal-title"><?php echo $this->escHtml('Review Cloudflare changes'); ?></h2></div></div>
                <p data-shieldx-cloudflare-guided-status aria-live="polite"><?php echo $this->escHtml('Checking the selected zone and preparing a read-only Cloudflare audit.'); ?></p>
                <div data-shieldx-cloudflare-guided-recommendations hidden><h3><?php echo $this->escHtml('Audit notes'); ?></h3><ul></ul></div>
                <form class="shieldx-modal-form" data-shieldx-cloudflare-guided-apply-form method="post" action="<?php echo $this->escUrl($this->adminUrl('admin-post.php')); ?>" hidden>
                    <?php $this->nonceField(self::NONCE_APPLY); ?><input type="hidden" name="action" value="shieldx_cloudflare_apply">
                    <table class="widefat striped"><thead><tr><th><?php echo $this->escHtml('Apply'); ?></th><th><?php echo $this->escHtml('Change'); ?></th><th><?php echo $this->escHtml('Before'); ?></th><th><?php echo $this->escHtml('After'); ?></th></tr></thead><tbody data-shieldx-cloudflare-guided-changes></tbody></table>
                    <p><label><input type="checkbox" name="confirm_apply" value="1" required> <?php echo $this->escHtml('I reviewed the selected changes and understand SHIELD-X will first store an encrypted rollback snapshot.'); ?></label></p>
                    <p><button type="submit" class="button button-primary"><?php echo $this->escHtml('Apply selected Cloudflare changes'); ?></button></p>
                </form>
            </section>
        </div>
        <?php
        // phpcs:enable WordPress.Security.EscapeOutput.OutputNotEscaped
    }

    /**
     * @param array<string,mixed> $preview
     * @return array<string,mixed>
     */
    private function previewForGuidedModal(array $preview): array
    {
        $changes = [];
        foreach ((array) ($preview['changes'] ?? []) as $change) {
            if (!is_array($change)) {
                continue;
            }
            $changes[] = [
                'id' => (string) ($change['id'] ?? ''),
                'label' => (string) ($change['label'] ?? 'Cloudflare change'),
                'before' => $this->valueLabel($change['before'] ?? null),
                'after' => $this->valueLabel(isset($change['after']) ? $change['after'] : ($change['rule'] ?? [])),
                'selected_by_default' => !empty($change['selected_by_default']),
            ];
        }

        return [
            'changes' => $changes,
            'recommendations' => array_values(array_filter((array) ($preview['recommendations'] ?? []), 'is_string')),
        ];
    }

    /**
     * @param array<string,mixed> $audit
     * @return array<string,array<string,mixed>>
     */
    private function activeControls(array $audit, CloudflareRepository $repository): array
    {
        $controls = [];
        $phases = [
            'custom' => CloudflarePolicy::CUSTOM_PHASE,
            'rate_limit' => CloudflarePolicy::RATE_LIMIT_PHASE,
            'managed' => CloudflarePolicy::MANAGED_PHASE,
            'cache' => CloudflarePolicy::CACHE_PHASE,
        ];
        foreach ($phases as $key => $phaseName) {
            $phase = isset($audit['phases'][$key]['result']) && is_array($audit['phases'][$key]['result']) ? $audit['phases'][$key]['result'] : [];
            $rulesetId = (string) ($phase['id'] ?? '');
            foreach ((array) ($phase['rules'] ?? []) as $rule) {
                if (!is_array($rule) || !CloudflarePolicy::isOwnedRule($rule)) {
                    continue;
                }
                $ruleId = (string) ($rule['id'] ?? '');
                $ruleKey = $this->ownedRuleKey($rule);
                if ($rulesetId === '' || $ruleId === '' || $ruleKey === '') {
                    continue;
                }
                $id = 'rule.' . $ruleKey;
                $controls[$id] = [
                    'id' => $id,
                    'label' => $this->ownedRuleLabel($ruleKey),
                    'change' => ['type' => 'delete_rule', 'ruleset_id' => $rulesetId, 'rule_id' => $ruleId],
                    'operation' => ['type' => 'deleted_rule', 'phase' => $phaseName, 'ruleset_id' => $rulesetId, 'rule_id' => $ruleId, 'rule' => $rule, 'result' => 'prepared'],
                ];
            }
        }

        $settingLabels = [
            'browser_check' => 'Browser Integrity Check',
            'always_use_https' => 'Always Use HTTPS',
        ];
        foreach ($repository->snapshots() as $summary) {
            if (!is_array($summary) || (string) ($summary['status'] ?? '') !== 'applied' || (string) ($summary['zone_id'] ?? '') !== (string) ($audit['zone_id'] ?? '')) {
                continue;
            }
            $snapshot = $repository->snapshot((string) ($summary['id'] ?? ''));
            foreach ((array) ($snapshot['operations'] ?? []) as $operation) {
                if (!is_array($operation) || (string) ($operation['type'] ?? '') !== 'setting') {
                    continue;
                }
                $settingId = (string) ($operation['setting_id'] ?? '');
                if (!isset($settingLabels[$settingId]) || !array_key_exists('after', $operation)) {
                    continue;
                }
                $current = $this->auditSettingValue($audit, $settingId);
                if (empty($current['found']) || !$this->sameValue($current['value'], $operation['after'])) {
                    continue;
                }
                $id = 'setting.' . $settingId;
                if (isset($controls[$id])) {
                    continue;
                }
                $controls[$id] = [
                    'id' => $id,
                    'label' => $settingLabels[$settingId],
                    'change' => ['type' => 'setting', 'setting_id' => $settingId, 'after' => $operation['before'] ?? null],
                    'operation' => ['type' => 'setting', 'setting_id' => $settingId, 'before' => $current['value'], 'result' => 'prepared'],
                ];
            }
        }

        return $controls;
    }

    /**
     * @param array<string,mixed> $audit
     * @param array<string,array<string,mixed>> $activeControls
     * @return array<string,array{label:string,tone:string}>
     */
    private function controlCardStatuses(array $audit, array $activeControls, CloudflareSettings $settings): array
    {
        return [
            'browser_check' => $this->settingCardStatus($audit, $activeControls, 'browser_check', $settings->controlEnabled('browser_check')),
            'always_https' => $this->settingCardStatus($audit, $activeControls, 'always_use_https', $settings->controlEnabled('always_https')),
            'sensitive_files' => $this->ruleCardStatus($activeControls, 'sensitive-files', $settings->controlEnabled('sensitive_files')),
            'uploads_executables' => $this->ruleCardStatus($activeControls, 'uploads-executables', $settings->controlEnabled('uploads_executables')),
            'xmlrpc_rate_limit' => $this->ruleCardStatus($activeControls, 'xmlrpc-rate-limit', $settings->controlEnabled('xmlrpc_rate_limit')),
            'managed_rules' => $this->managedRulesetCardStatus($audit, $activeControls, $settings->controlEnabled('managed_rules')),
            'cache_deception_armor' => $this->ruleCardStatus($activeControls, 'cache-deception-armor', $settings->controlEnabled('cache_deception_armor')),
            'drift_enabled' => $settings->driftEnabled()
                ? ['label' => 'Active - local monitoring', 'tone' => 'good']
                : ['label' => 'Not selected', 'tone' => 'info'],
        ];
    }

    /**
     * @param array<string,mixed> $audit
     * @param array<string,array<string,mixed>> $activeControls
     * @return array{label:string,tone:string}
     */
    private function settingCardStatus(array $audit, array $activeControls, string $settingId, bool $selected): array
    {
        if (isset($activeControls['setting.' . $settingId])) {
            return ['label' => 'Active - SHIELD-X managed', 'tone' => 'good'];
        }
        $current = $this->auditSettingValue($audit, $settingId);
        if (!$current['found']) {
            return ['label' => 'Unavailable on this zone', 'tone' => 'warn'];
        }
        if ($this->sameValue($current['value'], 'on')) {
            return ['label' => 'Active - already enabled', 'tone' => 'good'];
        }

        return $this->selectedCardStatus($selected);
    }

    /**
     * @param array<string,array<string,mixed>> $activeControls
     * @return array{label:string,tone:string}
     */
    private function ruleCardStatus(array $activeControls, string $ruleKey, bool $selected): array
    {
        if (isset($activeControls['rule.' . $ruleKey])) {
            return ['label' => 'Active - SHIELD-X managed', 'tone' => 'good'];
        }

        return $this->selectedCardStatus($selected);
    }

    /**
     * @param array<string,mixed> $audit
     * @param array<string,array<string,mixed>> $activeControls
     * @return array{label:string,tone:string}
     */
    private function managedRulesetCardStatus(array $audit, array $activeControls, bool $selected): array
    {
        if (isset($activeControls['rule.cloudflare-managed-ruleset'])) {
            return ['label' => 'Active - SHIELD-X managed', 'tone' => 'good'];
        }
        if ($this->managedRulesetIsDeployed($audit)) {
            return ['label' => 'Active - already enabled', 'tone' => 'good'];
        }
        if (!$this->managedRulesetIsAvailable($audit)) {
            return ['label' => 'Unavailable on this zone', 'tone' => 'warn'];
        }

        return $this->selectedCardStatus($selected);
    }

    /**
     * @return array{label:string,tone:string}
     */
    private function selectedCardStatus(bool $selected): array
    {
        return $selected
            ? ['label' => 'Selected for future review', 'tone' => 'info']
            : ['label' => 'Not selected', 'tone' => 'info'];
    }

    /**
     * @param array<string,mixed> $audit
     */
    private function managedRulesetIsDeployed(array $audit): bool
    {
        $phase = isset($audit['phases']['managed']['result']) && is_array($audit['phases']['managed']['result']) ? $audit['phases']['managed']['result'] : [];
        foreach ((array) ($phase['rules'] ?? []) as $rule) {
            if (!is_array($rule) || (string) ($rule['action'] ?? '') !== 'execute') {
                continue;
            }
            $parameters = isset($rule['action_parameters']) && is_array($rule['action_parameters']) ? $rule['action_parameters'] : [];
            if ((string) ($parameters['id'] ?? '') === CloudflarePolicy::MANAGED_RULESET_ID) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $audit
     */
    private function managedRulesetIsAvailable(array $audit): bool
    {
        $available = isset($audit['available_rulesets']) && is_array($audit['available_rulesets']) ? $audit['available_rulesets'] : [];
        if (empty($available['ok']) || !isset($available['result']) || !is_array($available['result'])) {
            return false;
        }
        foreach ($available['result'] as $ruleset) {
            if (
                is_array($ruleset)
                && (string) ($ruleset['id'] ?? '') === CloudflarePolicy::MANAGED_RULESET_ID
                && (string) ($ruleset['kind'] ?? '') === 'managed'
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $rule
     */
    private function ownedRuleKey(array $rule): string
    {
        $description = (string) ($rule['description'] ?? '');
        if (preg_match('/^SHIELD-X Cloudflare \\| ([a-z0-9-]+) \\|/', $description, $matches) !== 1) {
            return '';
        }

        return (string) $matches[1];
    }

    private function ownedRuleLabel(string $key): string
    {
        $labels = [
            'sensitive-files' => 'Block common exposed secrets and backup files',
            'uploads-executables' => 'Block executable files served from wp-content/uploads',
            'xmlrpc-rate-limit' => 'Rate-limit XML-RPC abuse',
            'cache-deception-armor' => 'Cache Deception Armor for static-looking public assets',
            'cloudflare-managed-ruleset' => 'Cloudflare Managed Ruleset',
        ];

        return $labels[$key] ?? 'SHIELD-X Cloudflare rule: ' . $key;
    }

    /**
     * @param array<string,mixed> $audit
     * @return array{found:bool,value:mixed}
     */
    private function auditSettingValue(array $audit, string $settingId): array
    {
        $response = isset($audit['settings'][$settingId]) && is_array($audit['settings'][$settingId]) ? $audit['settings'][$settingId] : [];
        $result = isset($response['result']) && is_array($response['result']) ? $response['result'] : [];

        return ['found' => !empty($response['ok']) && array_key_exists('value', $result), 'value' => $result['value'] ?? null];
    }

    /**
     * @param mixed $first
     * @param mixed $second
     */
    private function sameValue($first, $second): bool
    {
        return wp_json_encode($first) === wp_json_encode($second);
    }

    private function currentSiteZones(array $zones): array
    {
        return CloudflareSiteZone::currentSiteZones($zones);
    }

    /**
     * @return array{ok:bool,settings?:CloudflareSettings}
     */
    private function selectCurrentSiteZone(CloudflareSettings $settings, string $zoneId): array
    {
        $siteZones = $this->currentSiteZones($settings->zones());
        foreach ($siteZones as $zone) {
            if (hash_equals((string) ($zone['id'] ?? ''), $zoneId)) {
                $selected = $settings->withZones($siteZones)->withZone($zoneId);

                return ['ok' => $this->hasCurrentSiteZone($selected), 'settings' => $selected];
            }
        }

        return ['ok' => false];
    }

    private function hasCurrentSiteZone(CloudflareSettings $settings): bool
    {
        foreach ($this->currentSiteZones($settings->zones()) as $zone) {
            if ((string) ($zone['id'] ?? '') === $settings->zoneId()) {
                return true;
            }
        }

        return false;
    }

    private function apiClient(CloudflareSettings $settings): CloudflareApiClient
    {
        if (!$settings->needsOAuthRefresh()) {
            return new CloudflareApiClient($settings->token());
        }

        $refreshed = (new CloudflareOAuth())->refreshAccessToken($settings->refreshToken());
        if (empty($refreshed['ok']) || !isset($refreshed['tokens']) || !is_array($refreshed['tokens'])) {
            $settings->withAuditState(['last_error' => 'Cloudflare OAuth authorization could not be refreshed.']);

            return new CloudflareApiClient('');
        }
        $updated = $settings->withOAuthTokens($refreshed['tokens']);

        return new CloudflareApiClient($updated->token());
    }

    /**
     * @param array<string,mixed> $change
     * @param array<string,mixed> $result
     * @return array<string,mixed>
     */
    private function operationFromChange(array $change, array $result): array
    {
        if ((string) ($change['type'] ?? '') === 'setting') {
            return ['type' => 'setting', 'setting_id' => (string) ($change['setting_id'] ?? ''), 'before' => $change['before'] ?? null, 'after' => $change['after'] ?? null, 'result' => 'applied'];
        }
        if ((string) ($change['type'] ?? '') === 'update_rule') {
            return ['type' => 'updated_rule', 'ruleset_id' => (string) ($change['ruleset_id'] ?? ''), 'rule_id' => (string) ($change['rule_id'] ?? ''), 'before' => $change['before'] ?? [], 'result' => 'applied'];
        }
        if ((string) ($change['type'] ?? '') === 'create_rule') {
            $resultData = isset($result['result']) && is_array($result['result']) ? $result['result'] : [];
            $rulesetId = (string) ($result['ruleset_id'] ?? '');
            $ruleId = (string) ($result['created_rule_id'] ?? '');
            if ($ruleId === '' && isset($resultData['rules'][0]) && is_array($resultData['rules'][0])) {
                $ruleId = (string) ($resultData['rules'][0]['id'] ?? '');
            }
            if ($ruleId === '') {
                $ruleId = (string) ($resultData['id'] ?? '');
            }

            return $rulesetId !== '' && $ruleId !== '' ? ['type' => 'created_rule', 'ruleset_id' => $rulesetId, 'rule_id' => $ruleId, 'result' => 'applied'] : [];
        }

        return [];
    }

    /**
     * @param array<int,array<string,mixed>> $operations
     * @return array<int,array<string,mixed>>
     */
    private function rollbackOperations(CloudflareApiClient $client, string $zoneId, array $operations): array
    {
        for ($index = count($operations) - 1; $index >= 0; $index--) {
            if (!isset($operations[$index]) || !is_array($operations[$index])) {
                continue;
            }
            if ((string) ($operations[$index]['rollback'] ?? '') === 'restored') {
                continue;
            }
            $result = $client->rollbackOperation($zoneId, $operations[$index]);
            $operations[$index]['rollback'] = !empty($result['ok']) ? 'restored' : 'failed';
            $operations[$index]['rollback_message'] = !empty($result['ok']) ? '' : (string) ($result['message'] ?? 'Cloudflare rollback failed.');
        }

        return $operations;
    }

    /**
     * @param array<int,array<string,mixed>> $operations
     */
    private function hasRollbackFailure(array $operations): bool
    {
        foreach ($operations as $operation) {
            if (is_array($operation) && (string) ($operation['rollback'] ?? '') === 'failed') {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $preview
     */
    private function previewIsFresh(array $preview, CloudflareSettings $settings): bool
    {
        $generated = strtotime((string) ($preview['generated_at'] ?? ''));

        return $this->hasCurrentSiteZone($settings)
            && (string) ($preview['zone_id'] ?? '') === $settings->zoneId()
            && $generated !== false
            && $generated >= (time() - self::PREVIEW_MAX_AGE);
    }

    private function clearScheduled(): void
    {
        if (function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook(self::CRON_HOOK);
        }
    }

    private function assertAdminAction(string $nonce): bool
    {
        if (!$this->assertAdminCapability()) {
            return false;
        }
        if (function_exists('check_admin_referer')) {
            check_admin_referer($nonce);
        }

        return true;
    }

    private function assertAdminAjaxAction(string $nonce): bool
    {
        if (function_exists('current_user_can') && !current_user_can($this->capability())) {
            $this->sendAjaxError('You do not have permission to manage SHIELD-X Cloudflare.', 403);

            return false;
        }
        if (function_exists('check_ajax_referer') && !check_ajax_referer($nonce, '_ajax_nonce', false)) {
            $this->sendAjaxError('Your Cloudflare review session expired. Close the dialog and try again.', 403);

            return false;
        }

        return true;
    }

    /**
     * @param array<string,mixed> $data
     */
    private function sendAjaxSuccess(array $data): void
    {
        if (function_exists('wp_send_json_success')) {
            wp_send_json_success($data);
        }

        echo wp_json_encode(['success' => true, 'data' => $data]);
        exit;
    }

    private function sendAjaxError(string $message, int $status): void
    {
        $payload = ['message' => $this->safeAjaxMessage($message)];
        if (function_exists('wp_send_json_error')) {
            wp_send_json_error($payload, $status);
        }

        if (function_exists('status_header')) {
            status_header($status);
        }
        echo wp_json_encode(['success' => false, 'data' => $payload]);
        exit;
    }

    private function safeAjaxMessage(string $message): string
    {
        $message = trim(strip_tags($message));
        $message = preg_replace('/\s+/', ' ', $message) ?: '';

        return function_exists('mb_substr') ? (string) mb_substr($message, 0, 240) : substr($message, 0, 240);
    }

    private function assertAdminCapability(): bool
    {
        if (function_exists('current_user_can') && !current_user_can($this->capability())) {
            if (function_exists('wp_die')) {
                wp_die('You do not have permission to manage SHIELD-X Cloudflare.');
            }

            return false;
        }
        return true;
    }

    /**
     * @param array<string,mixed> $context
     */
    private function auditEvent(string $severity, string $event, array $context): void
    {
        if (function_exists('do_action')) {
            do_action('shieldx_audit_event', $severity, $event, $context, []);
        }
    }

    /**
     * @param array<string,string> $query
     */
    private function redirect(array $query): void
    {
        $url = $this->adminUrl('admin.php?page=' . self::PAGE);
        if (function_exists('add_query_arg')) {
            $url = add_query_arg($query, $url);
        } else {
            $url .= '&' . http_build_query($query);
        }
        if (function_exists('wp_safe_redirect')) {
            wp_safe_redirect($url);
        }
        exit;
    }

    private function redirectExternal(string $url): void
    {
        if (!(new CloudflareOAuthBroker())->isStartUrl($url)) {
            $this->redirect(['shieldx_cloudflare' => 'oauth_unavailable']);
        }
        if (function_exists('wp_redirect')) {
            wp_redirect($url, 302, 'SHIELD-X Cloudflare');
        } else {
            header('Location: ' . $url, true, 302);
        }
        exit;
    }

    private function oauthCallbackUrl(): string
    {
        return $this->adminUrl('admin-post.php?action=shieldx_cloudflare_oauth_callback');
    }

    private function currentUserId(): int
    {
        return function_exists('get_current_user_id') ? max(0, (int) get_current_user_id()) : 0;
    }

    private function capability(): string
    {
        return defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options';
    }

    /**
     * @param callable $callback
     */
    private function addAction(string $hook, callable $callback, int $priority = 10, int $acceptedArgs = 1): void
    {
        if (function_exists('add_action')) {
            add_action($hook, $callback, $priority, $acceptedArgs);
        }
    }

    /**
     * @param callable $callback
     */
    private function addFilter(string $hook, callable $callback, int $priority = 10, int $acceptedArgs = 1): void
    {
        if (function_exists('add_filter')) {
            add_filter($hook, $callback, $priority, $acceptedArgs);
        }
    }

    private function postedText(string $key, int $limit): string
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Each caller verifies its dedicated action nonce before reading POST data; the value is unslashed and sanitized below.
        $raw = $_POST[$key] ?? '';
        $value = is_scalar($raw) ? (string) $raw : '';
        $value = function_exists('wp_unslash') ? wp_unslash($value) : stripslashes($value);
        $value = function_exists('sanitize_text_field') ? sanitize_text_field($value) : trim(strip_tags($value));

        return function_exists('mb_substr') ? (string) mb_substr($value, 0, $limit) : substr($value, 0, $limit);
    }

    /**
     * @return array<string,mixed>
     */
    private function postedArray(string $key): array
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Each caller verifies its dedicated action nonce before reading POST data; every scalar item is unslashed and sanitized below.
        $raw = $_POST[$key] ?? [];
        $value = function_exists('wp_unslash') ? wp_unslash($raw) : $raw;
        if (!is_array($value)) {
            return [];
        }

        return array_map(static function ($item) {
            if (!is_scalar($item)) {
                return '';
            }
            $text = (string) $item;

            return function_exists('sanitize_text_field') ? sanitize_text_field($text) : trim(strip_tags($text));
        }, $value);
    }

    /**
     * @return array<int,string>
     */
    private function postedTextArray(string $key, int $limit): array
    {
        $items = [];
        foreach ($this->postedArray($key) as $value) {
            if (!is_scalar($value)) {
                continue;
            }
            $text = trim(strip_tags((string) $value));
            if ($text !== '') {
                $items[] = function_exists('mb_substr') ? (string) mb_substr($text, 0, $limit) : substr($text, 0, $limit);
            }
        }

        return array_values(array_unique($items));
    }

    private function postedFlag(string $key): bool
    {
        return $this->postedText($key, 3) !== '';
    }

    private function requestQueryText(string $key, string $fallback): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Read-only query value is unslashed and sanitized before return.
        $raw = $_GET[$key] ?? $fallback;
        $value = is_scalar($raw) ? (string) $raw : $fallback;
        $value = function_exists('wp_unslash') ? wp_unslash($value) : stripslashes($value);

        return function_exists('sanitize_text_field') ? sanitize_text_field($value) : trim(strip_tags($value));
    }

    private function nonceField(string $action): void
    {
        if (function_exists('wp_nonce_field')) {
            wp_nonce_field($action);
        }
    }

    private function adminUrl(string $path): string
    {
        return function_exists('admin_url') ? (string) admin_url($path) : '/wp-admin/' . ltrim($path, '/');
    }

    private function escHtml(string $value): string
    {
        return function_exists('esc_html') ? esc_html($value) : htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
    }

    private function escAttr(string $value): string
    {
        return function_exists('esc_attr') ? esc_attr($value) : htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
    }

    private function escUrl(string $value): string
    {
        return function_exists('esc_url') ? esc_url($value) : htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
    }

    private function selectedAttr(string $left, string $right): string
    {
        return $left === $right ? ' selected' : '';
    }

    /**
     * @param array{label:string,tone:string} $status
     */
    private function controlCheckbox(string $id, bool $checked, string $label, string $description, array $status): void
    {
        $tone = in_array((string) ($status['tone'] ?? ''), ['good', 'info', 'warn'], true) ? (string) $status['tone'] : 'info';
        // phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- Every dynamic value in this template is escaped through the local escHtml() or escAttr() helpers.
        ?>
        <label class="shieldx-hardening-option">
            <input type="checkbox" name="controls[<?php echo $this->escAttr($id); ?>]" value="1"<?php echo $checked ? ' checked' : ''; ?>>
            <span>
                <strong><?php echo $this->escHtml($label); ?></strong>
                <small><?php echo $this->escHtml($description); ?></small>
                <small class="shieldx-cloudflare-control-status"><span class="shieldx-status-pill shieldx-status-pill--<?php echo $this->escAttr($tone); ?>"><?php echo $this->escHtml((string) ($status['label'] ?? 'Selected for future review')); ?></span></small>
            </span>
        </label>
        <?php
        // phpcs:enable WordPress.Security.EscapeOutput.OutputNotEscaped
    }

    /**
     * @param mixed $value
     */
    private function valueLabel($value): string
    {
        if (is_array($value)) {
            if (isset($value['description'])) {
                return (string) $value['description'];
            }
            $json = wp_json_encode($value);

            return is_string($json) ? $json : 'Complex value';
        }
        if ($value === null) {
            return 'Not set';
        }
        if (is_bool($value)) {
            return $value ? 'On' : 'Off';
        }

        return (string) $value;
    }

    private function noticeIsError(string $notice): bool
    {
        return in_array($notice, ['connection_failed', 'zones_failed', 'connection_storage_failed', 'oauth_unavailable', 'oauth_broker_unavailable', 'oauth_handoff_failed', 'oauth_state_invalid', 'oauth_exchange_failed', 'oauth_zones_failed', 'apply_confirmation_required', 'preview_expired', 'preview_stale', 'no_changes_selected', 'snapshot_failed', 'apply_failed', 'rollback_unavailable', 'rollback_failed', 'control_remove_unavailable', 'control_remove_failed', 'secret_storage_unavailable', 'virtual_patch_unavailable', 'virtual_patch_local_only', 'virtual_patch_connect_required', 'virtual_patch_audit_failed', 'virtual_patch_confirmation_required', 'virtual_patch_preview_expired', 'virtual_patch_preview_stale', 'virtual_patch_apply_failed'], true);
    }

    private function noticeText(string $notice, string $detail = ''): string
    {
        $messages = [
            'connected' => 'Cloudflare token connected. Select a zone and save the baseline controls.',
            'connection_failed' => 'Cloudflare rejected the token. Check that this is an API token with valid access.',
            'zones_failed' => 'Cloudflare token validation succeeded, but SHIELD-X could not list active zones.',
            'connection_storage_failed' => 'SHIELD-X could not encrypt and store the Cloudflare credential.',
            'secret_storage_unavailable' => 'Encrypted secret storage is unavailable. Configure OpenSSL and WordPress secure-auth salts first.',
            'oauth_unavailable' => 'Easy Setup is unavailable because this site does not have a valid Cloudflare OAuth client configuration.',
            'oauth_broker_unavailable' => 'Easy Setup relay is unavailable. No Cloudflare credential was stored.',
            'oauth_handoff_failed' => 'Cloudflare authorization relay could not be verified. Start Easy Setup again.',
            'oauth_state_invalid' => 'Cloudflare authorization expired or did not match this administrator session. Start Easy Setup again.',
            'oauth_declined' => 'Cloudflare authorization was cancelled. No Cloudflare credential was stored.',
            'oauth_exchange_failed' => 'Cloudflare authorization could not be completed. No Cloudflare credential was stored.',
            'oauth_zones_failed' => 'Cloudflare authorization succeeded, but SHIELD-X could not list the active zones allowed by the approved permissions.',
            'oauth_connected' => 'Cloudflare Easy Setup completed. Select a zone and save the baseline controls.',
            'apply_confirmation_required' => 'Confirm the reviewed changes before applying them to Cloudflare.',
            'preview_expired' => 'The preview expired. Run a fresh audit and review a new preview.',
            'preview_stale' => 'Cloudflare changed after the preview was generated. Review a new preview before applying.',
            'no_changes_selected' => 'Select at least one reviewed Cloudflare change to apply.',
            'snapshot_failed' => 'No Cloudflare change was made because SHIELD-X could not save an encrypted rollback snapshot.',
            'applied' => 'Selected Cloudflare changes were applied and an encrypted rollback snapshot is available below.',
            'control_removed' => 'The selected SHIELD-X Cloudflare control was removed. An encrypted rollback snapshot is available below if you need to restore it.',
            'control_remove_unavailable' => 'That SHIELD-X Cloudflare control is no longer active in the current zone audit. Run a new audit and try again.',
            'control_remove_failed' => 'SHIELD-X could not remove that Cloudflare control. No other SHIELD-X control was changed.',
            'apply_failed' => 'Cloudflare changes were not fully applied. SHIELD-X stopped the request and rolled back any completed SHIELD-X changes when possible.',
            'rolled_back' => 'Cloudflare changes from the selected snapshot were rolled back.',
            'rollback_failed' => 'Some Cloudflare rollback operations failed.',
            'rollback_unavailable' => 'That rollback snapshot is unavailable for the selected Cloudflare zone.',
            'disconnected' => 'Cloudflare credentials and local Cloudflare rollback history were removed.',
            'virtual_patch_unavailable' => 'That virtual patch is not available for edge enforcement.',
            'virtual_patch_local_only' => 'This virtual patch has no signed Cloudflare matcher and remains local-only.',
            'virtual_patch_connect_required' => 'Connect Cloudflare and select a zone before preparing an edge virtual patch.',
            'virtual_patch_audit_failed' => 'Cloudflare could not be audited, so no virtual patch preview was created.',
            'virtual_patch_preview_ready' => 'The Cloudflare virtual patch preview is ready. Review and confirm it before applying.',
            'virtual_patch_confirmation_required' => 'Confirm the reviewed Cloudflare virtual patch before applying it.',
            'virtual_patch_preview_expired' => 'The Cloudflare virtual patch preview expired. Run a fresh audit and preview.',
            'virtual_patch_preview_stale' => 'The patch or Cloudflare zone changed after preview. Run a fresh audit and preview.',
            'virtual_patch_apply_failed' => 'Cloudflare did not apply the virtual patch. No unrelated Cloudflare rule was changed.',
            'virtual_patch_applied' => 'The reviewed SHIELD-X-owned Cloudflare virtual patch was applied and can be rolled back.',
        ];

        $message = $messages[$notice] ?? 'Cloudflare settings updated.';
        if ($detail !== '' && in_array($notice, ['apply_failed', 'rollback_failed', 'control_remove_failed'], true)) {
            $message .= ' Cloudflare reported: ' . $detail;
        }

        return $message;
    }
}
