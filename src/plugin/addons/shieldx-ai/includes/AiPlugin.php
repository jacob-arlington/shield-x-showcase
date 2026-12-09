<?php

declare(strict_types=1);

namespace ShieldXAI;

use ShieldX\Core\AddonRegistry;
use ShieldX\Maintenance\ReviewedFileBackup;
use ShieldX\Scanner\ScannerRemediation;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped,WordPress.Security.NonceVerification.Recommended -- Dynamic admin UI values are routed through escHtml()/escAttr() immediately before output; each admin-post handler calls assertRequest() before it reads submitted data.
final class AiPlugin
{
    public const ID = 'shieldx-ai';
    public const PAGE = 'shield-x-ai';
    private const MODELS_CACHE_KEY = 'shieldx_ai_openrouter_models';
    private const MODELS_CACHE_SECONDS = 21600;
    private const USAGE_CACHE_KEY = 'shieldx_ai_openrouter_usage';
    private const USAGE_CACHE_SECONDS = 300;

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
        $this->addFilter('shieldx_scan_issue_actions', [$this, 'registerScanIssueActions'], 10, 3);
        $this->addFilter('shieldx_shadow_copy_actions', [$this, 'registerShadowCopyActions'], 10, 3);
        $this->addFilter('shieldx_pulse_anomaly_actions', [$this, 'registerPulseAnomalyActions'], 10, 3);
        $this->addFilter('shieldx_recovery_candidate_actions', [$this, 'registerRecoveryCandidateActions'], 10, 3);
        $this->addFilter('shieldx_incident_event_actions', [$this, 'registerIncidentEventActions'], 10, 3);
        $this->addFilter('shieldx_waf_access_row_actions', [$this, 'registerWafAccessRowActions'], 10, 3);
        $this->addFilter('shieldx_vulnerability_priority_actions', [$this, 'registerVulnerabilityPriorityActions'], 10, 3);
        $this->addFilter('shieldx_validate_reviewed_ai_file', [$this, 'validateReviewedAiFile'], 10, 2);
        $this->addAction('admin_enqueue_scripts', [$this, 'enqueueAssets']);
        $this->addAction('admin_post_shieldx_ai_connect', [$this, 'connect']);
        $this->addAction('admin_post_shieldx_ai_test_connection', [$this, 'testConnection']);
        $this->addAction('admin_post_shieldx_ai_disconnect', [$this, 'disconnect']);
        $this->addAction('admin_post_shieldx_ai_refresh_models', [$this, 'refreshModels']);
        $this->addAction('admin_post_shieldx_ai_refresh_usage', [$this, 'refreshUsage']);
        $this->addAction('wp_ajax_shieldx_ai_refresh_usage', [$this, 'refreshUsageAjax']);
        $this->addAction('wp_ajax_shieldx_ai_start_reviewed_file', [$this, 'startReviewedFileAjax']);
        $this->addAction('wp_ajax_shieldx_ai_prepare_file_review', [$this, 'prepareFileReviewAjax']);
        $this->addAction('wp_ajax_shieldx_ai_analyze_file', [$this, 'analyzeFileAjax']);
        $this->addAction('wp_ajax_shieldx_ai_prepare_database_review', [$this, 'prepareDatabaseReviewAjax']);
        $this->addAction('wp_ajax_shieldx_ai_analyze_database_review', [$this, 'analyzeDatabaseReviewAjax']);
        $this->addAction('wp_ajax_shieldx_ai_prepare_shadow_review', [$this, 'prepareShadowReviewAjax']);
        $this->addAction('wp_ajax_shieldx_ai_analyze_shadow_review', [$this, 'analyzeShadowReviewAjax']);
        $this->addAction('wp_ajax_shieldx_ai_prepare_operational_review', [$this, 'prepareOperationalReviewAjax']);
        $this->addAction('wp_ajax_shieldx_ai_analyze_operational_review', [$this, 'analyzeOperationalReviewAjax']);
        $this->addAction('wp_ajax_shieldx_ai_prepare_waf_incident_review', [$this, 'prepareWafIncidentReviewAjax']);
        $this->addAction('wp_ajax_shieldx_ai_analyze_waf_incident_review', [$this, 'analyzeWafIncidentReviewAjax']);
        $this->addAction('wp_ajax_shieldx_ai_prepare_vulnerability_priority_review', [$this, 'prepareVulnerabilityPriorityReviewAjax']);
        $this->addAction('wp_ajax_shieldx_ai_analyze_vulnerability_priority_review', [$this, 'analyzeVulnerabilityPriorityReviewAjax']);
        $this->addAction('wp_ajax_shieldx_ai_prepare_security_report', [$this, 'prepareSecurityReportAjax']);
        $this->addAction('wp_ajax_shieldx_ai_analyze_security_report', [$this, 'analyzeSecurityReportAjax']);
        $this->addAction('wp_ajax_shieldx_ai_view_saved_review', [$this, 'viewSavedReviewAjax']);
        $this->addAction('wp_ajax_shieldx_ai_record_saved_review_export', [$this, 'recordSavedReviewExportAjax']);
        $this->addAction('admin_post_shieldx_ai_save_model', [$this, 'saveModel']);
        $this->addAction('admin_post_shieldx_ai_analyze_file', [$this, 'analyzeFile']);
        $this->addAction('admin_post_shieldx_ai_analyze_database_review', [$this, 'analyzeDatabaseReview']);
        $this->addAction('admin_post_shieldx_ai_analyze_shadow_review', [$this, 'analyzeShadowReview']);
        $this->addAction('admin_post_shieldx_ai_confirm_shadow_current', [$this, 'confirmShadowCurrentFromAiReview']);
        $this->addAction('admin_post_shieldx_ai_replace_scanned_file', [$this, 'replaceScannedFileFromAiReview']);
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
            'name' => 'SHIELD-X AI Gateway',
            'version' => SHIELDX_AI_VERSION,
            'min_shieldx_version' => '2.0.60',
            'addon_api_version' => 1,
            'admin_page' => self::PAGE,
            'capability' => $this->capability(),
            'icon' => 'spark',
            'status_provider' => [$this, 'statusSummary'],
        ];
        $manifest['signature'] = AddonRegistry::signManifest($manifest);
        $addons[] = $manifest;

        return $addons;
    }

    /**
     * @param array<int,array<string,mixed>> $actions
     * @param array<string,array<string,mixed>> $manifests
     * @return array<int,array<string,mixed>>
     */
    public function registerHeaderAction(array $actions, string $activePage, array $manifests): array
    {
        if (!isset($manifests[self::ID]) || !$this->enabled()) {
            return $actions;
        }
        $summary = $this->statusSummary();
        $status = isset($summary['label']) && is_scalar($summary['label']) ? (string) $summary['label'] : 'AI Gateway';
        $actions[] = [
            'id' => self::ID,
            'label' => 'SHIELD-X AI Gateway',
            'href' => $this->adminUrl('admin.php?page=' . self::PAGE),
            'icon' => 'spark',
            'active' => $activePage === self::PAGE,
            'warning' => false,
            'notice' => false,
            'priority' => 55,
            'screen_reader_text' => 'SHIELD-X AI Gateway, ' . $status,
        ];

        return $actions;
    }

    /**
     * @param array<int,array<string,mixed>> $submenus
     * @return array<int,array<string,mixed>>
     */
    public function registerSubmenu(array $submenus): array
    {
        if (!$this->enabled()) {
            return $submenus;
        }
        $submenus[] = [
            'parent_slug' => 'shield-x',
            'page_title' => 'SHIELD-X AI Gateway',
            'menu_title' => 'AI Gateway',
            'capability' => $this->capability(),
            'menu_slug' => self::PAGE,
            'callback' => [$this, 'renderPage'],
            'position' => 61,
        ];

        return $submenus;
    }

    /**
     * @param array<int,array<string,mixed>> $actions
     * @param array<string,mixed> $issue
     * @return array<int,array<string,mixed>>
     */
    public function registerScanIssueActions(array $actions, array $issue, string $context): array
    {
        if (!$this->enabled() || !$this->connectedAndConfigured()) {
            return $actions;
        }
        $threatId = isset($issue['threat_id']) && is_scalar($issue['threat_id']) ? trim((string) $issue['threat_id']) : '';
        $path = isset($issue['affected_path']) && is_scalar($issue['affected_path']) ? (string) $issue['affected_path'] : '';
        if ($threatId === '' || $path === '') {
            return $actions;
        }
        if (strpos($path, 'db:') === 0) {
            if (!in_array($context, ['scanner_row', 'database_review'], true)) {
                return $actions;
            }
            $actions[] = [
                'id' => 'shieldx-ai-database-review',
                'label' => __('Review with AI', 'xerotact-shield-x-security'),
                'url' => $this->databaseReviewUrl($threatId),
                'class' => 'button button-small',
            ];

            return $actions;
        }
        if (!in_array($context, ['scanner_row', 'file_review'], true)) {
            return $actions;
        }
        $actions[] = [
            'id' => 'shieldx-ai-review',
            'label' => __('Review with AI', 'xerotact-shield-x-security'),
            'url' => $this->reviewUrl($threatId),
            'class' => 'button button-small',
        ];

        return $actions;
    }

    /**
     * @param array<int,array<string,mixed>> $actions
     * @param array<string,mixed> $item
     * @return array<int,array<string,mixed>>
     */
    public function registerShadowCopyActions(array $actions, array $item, string $context): array
    {
        unset($context);
        if (!$this->enabled() || !$this->connectedAndConfigured()) {
            return $actions;
        }
        $path = isset($item['path']) && is_scalar($item['path']) ? trim((string) $item['path']) : '';
        if ($path === '' || (string) ($item['status'] ?? '') !== 'pending' || empty($item['shadow_available'])) {
            return $actions;
        }
        $actions[] = [
            'id' => 'shieldx-ai-shadow-review',
            'label' => __('Explain change with AI', 'xerotact-shield-x-security'),
            'url' => $this->shadowReviewUrl($path),
            'class' => 'button button-small shieldx-row-action-button',
        ];

        return $actions;
    }

    /**
     * @param array<int,array<string,mixed>> $actions
     * @param array<string,mixed> $anomaly
     * @return array<int,array<string,mixed>>
     */
    public function registerPulseAnomalyActions(array $actions, array $anomaly, string $context): array
    {
        if ($context !== 'pulse_row' || !$this->enabled() || !$this->connectedAndConfigured()) {
            return $actions;
        }
        $id = isset($anomaly['id']) && is_scalar($anomaly['id']) ? trim((string) $anomaly['id']) : '';
        if (!$this->operationalCaseId($id) || (string) ($anomaly['status'] ?? '') !== 'open') {
            return $actions;
        }
        $actions[] = [
            'id' => 'shieldx-ai-pulse-review',
            'label' => __('Explain with AI', 'xerotact-shield-x-security'),
            'url' => $this->operationalReviewUrl('pulse', $id),
            'class' => 'button button-small shieldx-row-action-button',
        ];

        return $actions;
    }

    /**
     * @param array<int,array<string,mixed>> $actions
     * @param array<string,mixed> $candidate
     * @return array<int,array<string,mixed>>
     */
    public function registerRecoveryCandidateActions(array $actions, array $candidate, string $context): array
    {
        if ($context !== 'recovery_candidate' || !$this->enabled() || !$this->connectedAndConfigured()) {
            return $actions;
        }
        $id = isset($candidate['candidate_id']) && is_scalar($candidate['candidate_id']) ? trim((string) $candidate['candidate_id']) : '';
        if (!$this->operationalCaseId($id) || !in_array((string) ($candidate['status'] ?? ''), ['prepared', 'pending'], true)) {
            return $actions;
        }
        $actions[] = [
            'id' => 'shieldx-ai-recovery-review',
            'label' => __('Explain with AI', 'xerotact-shield-x-security'),
            'url' => $this->operationalReviewUrl('recovery', $id),
            'class' => 'button button-small shieldx-row-action-button',
        ];

        return $actions;
    }

    /**
     * @param array<int,array<string,mixed>> $actions
     * @param array<string,mixed> $event
     * @return array<int,array<string,mixed>>
     */
    public function registerIncidentEventActions(array $actions, array $event, string $context): array
    {
        if ($context !== 'incident_timeline' || !$this->enabled() || !$this->connectedAndConfigured()) {
            return $actions;
        }
        $eventId = isset($event['id']) && is_scalar($event['id']) ? strtolower(trim((string) $event['id'])) : '';
        $source = (string) ($event['source'] ?? '');
        $sourceEvent = (string) ($event['source_event'] ?? '');
        if (!$this->wafIncidentId($eventId) || $source !== 'audit' || !in_array($sourceEvent, ['waf.match', 'waf.block'], true)) {
            return $actions;
        }
        $actions[] = [
            'id' => 'shieldx-ai-waf-incident-review',
            'label' => __('Explain with AI', 'xerotact-shield-x-security'),
            'url' => $this->wafIncidentReviewUrl($eventId),
            'class' => 'button button-small',
        ];

        return $actions;
    }

    /**
     * @param array<int,array<string,mixed>> $actions
     * @param array<string,mixed> $row
     * @return array<int,array<string,mixed>>
     */
    public function registerWafAccessRowActions(array $actions, array $row, string $context): array
    {
        if ($context !== 'waf_access_row' || !$this->enabled() || !$this->connectedAndConfigured() || empty($row['recent_waf'])) {
            return $actions;
        }
        $eventKey = isset($row['ai_event_key']) && is_scalar($row['ai_event_key']) ? strtolower(trim((string) $row['ai_event_key'])) : '';
        if (!preg_match('/^[a-f0-9]{64}$/', $eventKey)) {
            return $actions;
        }
        $actions[] = [
            'id' => 'shieldx-ai-waf-access-review',
            'label' => __('Explain with AI', 'xerotact-shield-x-security'),
            'url' => $this->wafIncidentReviewUrl('access-' . $eventKey),
            'class' => '',
        ];

        return $actions;
    }

    /**
     * @param array<int,array<string,mixed>> $actions
     * @param array<int,array<string,mixed>> $issues
     * @return array<int,array<string,mixed>>
     */
    public function registerVulnerabilityPriorityActions(array $actions, array $issues, string $context): array
    {
        if ($context !== 'vulnerability_scanner' || !$this->enabled() || !$this->connectedAndConfigured() || $issues === []) {
            return $actions;
        }
        $actions[] = [
            'id' => 'shieldx-ai-vulnerability-priorities',
            'label' => __('Prioritize with AI', 'xerotact-shield-x-security'),
            'url' => $this->vulnerabilityPriorityReviewUrl(),
            'class' => 'button button-secondary',
        ];

        return $actions;
    }

    /** @return array<string,mixed> */
    public function statusSummary(): array
    {
        if (!$this->enabled()) {
            return ['status' => 'inactive', 'label' => 'Disabled', 'connected' => false];
        }
        $settings = AiSettings::fromWordPress();
        if (!$settings->connected()) {
            return ['status' => 'inactive', 'label' => 'Not connected', 'connected' => false];
        }
        if ($settings->model() === '') {
            return ['status' => 'attention', 'label' => 'Choose a model', 'connected' => true];
        }

        return ['status' => 'healthy', 'label' => 'Ready for manual review', 'connected' => true, 'model' => $settings->model()];
    }

    public function renderPage(): void
    {
        if (!$this->canManage()) {
            return;
        }
        $settings = AiSettings::fromWordPress();
        $models = $this->modelsForSettingsPage($settings);
        $usage = $this->cachedUsage();
        $history = AiReviewRepository::fromWordPress()->history();
        $threatId = $this->queryText('shieldx_ai_review', 128);
        $databaseThreatId = $this->queryText('shieldx_ai_database_review', 128);
        $shadowPath = $this->queryText('shieldx_ai_shadow_review', 500);
        $notice = $this->queryText('shieldx_ai', 64);
        $usageEndpoint = $settings->connected() ? $this->adminUrl('admin-ajax.php') : '';
        $usageNonce = $settings->connected() && function_exists('wp_create_nonce')
            ? (string) wp_create_nonce('shieldx_ai_refresh_usage')
            : '';
        $usageEmptyLabel = $settings->connected()
            ? __('Loading…', 'xerotact-shield-x-security')
            : __('Not connected', 'xerotact-shield-x-security');
        $status = $this->statusSummary();
        $statusTone = (string) ($status['status'] ?? '') === 'healthy'
            ? 'good'
            : ((string) ($status['status'] ?? '') === 'attention' ? 'warn' : 'info');
        $connectionLabel = $settings->connected() ? __('Connected', 'xerotact-shield-x-security') : __('Not connected', 'xerotact-shield-x-security');
        $selectedModel = $settings->model() !== '' ? $settings->model() : __('Choose a model', 'xerotact-shield-x-security');
        ?>
        <div class="wrap shieldx-admin shieldx-ai-page" data-shieldx-admin data-shieldx-ai-usage-endpoint="<?php echo $this->escAttr($usageEndpoint); ?>" data-shieldx-ai-usage-nonce="<?php echo $this->escAttr($usageNonce); ?>">
            <header class="shieldx-header">
                <div>
                    <span class="shieldx-kicker"><?php echo $this->escHtml(__('AI Gateway', 'xerotact-shield-x-security')); ?></span>
                    <h1 class="shieldx-title-row">
                        <span><?php echo $this->escHtml(__('SHIELD-X AI Gateway', 'xerotact-shield-x-security')); ?></span>
                        <span class="<?php echo $this->escAttr('shieldx-status-pill shieldx-status-pill--' . $statusTone); ?>">
                            <?php echo $this->escHtml((string) ($status['label'] ?? __('Not configured', 'xerotact-shield-x-security'))); ?>
                        </span>
                    </h1>
                    <p><?php echo $this->escHtml(__('Manual AI triage for scanner findings. Scans never send files automatically and AI cannot perform remediation.', 'xerotact-shield-x-security')); ?></p>
                </div>
                <div class="shieldx-header-meta">
                    <a class="shieldx-header-button shieldx-header-button--icon" href="<?php echo $this->escAttr($this->adminUrl('admin.php?page=shield-x')); ?>" title="<?php echo $this->escAttr(__('Back to Overview', 'xerotact-shield-x-security')); ?>">
                        <span class="dashicons dashicons-arrow-left-alt2" aria-hidden="true"></span>
                        <span class="shieldx-screen-reader-text"><?php echo $this->escHtml(__('Back to Overview', 'xerotact-shield-x-security')); ?></span>
                    </a>
                </div>
            </header>
            <?php $this->renderNotice($notice, $settings); ?>
            <?php
            $changeId = $this->queryText('shieldx_rate_save', 64);
            if ($changeId !== '') {
                \ShieldX\Admin\AdminPage::renderRemoteChangeJob(self::PAGE, $changeId, ['shieldx_ai_review' => $threatId]);
            }
            ?>

            <section class="shieldx-metrics" aria-label="<?php echo $this->escAttr(__('AI Gateway summary', 'xerotact-shield-x-security')); ?>">
                <article class="<?php echo $this->escAttr('shieldx-metric shieldx-metric--' . ($settings->connected() ? 'good' : 'warn')); ?>">
                    <span><?php echo $this->escHtml(__('OpenRouter', 'xerotact-shield-x-security')); ?></span>
                    <strong><?php echo $this->escHtml($connectionLabel); ?></strong>
                </article>
                <article class="<?php echo $this->escAttr('shieldx-metric shieldx-metric--' . ($settings->model() !== '' ? 'good' : 'warn')); ?>">
                    <span><?php echo $this->escHtml(__('Selected model', 'xerotact-shield-x-security')); ?></span>
                    <strong title="<?php echo $this->escAttr($selectedModel); ?>"><?php echo $this->escHtml($selectedModel); ?></strong>
                </article>
                <article class="shieldx-metric shieldx-metric--info">
                    <span><?php echo $this->escHtml(__('All-time usage', 'xerotact-shield-x-security')); ?></span>
                    <strong data-shieldx-ai-usage-value="usage"><?php echo $this->escHtml($this->usageAmount($usage, 'usage', $usageEmptyLabel)); ?></strong>
                </article>
                <article class="shieldx-metric shieldx-metric--info">
                    <span><?php echo $this->escHtml(__('Usage today', 'xerotact-shield-x-security')); ?></span>
                    <strong data-shieldx-ai-usage-value="usage_daily"><?php echo $this->escHtml($this->usageAmount($usage, 'usage_daily', $usageEmptyLabel)); ?></strong>
                </article>
                <article class="shieldx-metric shieldx-metric--info">
                    <span><?php echo $this->escHtml(__('Usage this month', 'xerotact-shield-x-security')); ?></span>
                    <strong data-shieldx-ai-usage-value="usage_monthly"><?php echo $this->escHtml($this->usageAmount($usage, 'usage_monthly', $usageEmptyLabel)); ?></strong>
                </article>
                <article class="shieldx-metric shieldx-metric--info">
                    <span><?php echo $this->escHtml(__('Key limit left', 'xerotact-shield-x-security')); ?></span>
                    <strong data-shieldx-ai-usage-value="limit_remaining"><?php echo $this->escHtml($this->usageLimit($usage, $usageEmptyLabel)); ?></strong>
                </article>
            </section>

            <section class="shieldx-grid shieldx-grid--two shieldx-ai-settings-grid">
                <article class="shieldx-panel">
                    <div class="shieldx-section-title">
                        <div>
                            <span class="shieldx-kicker"><?php echo $this->escHtml(__('Connection', 'xerotact-shield-x-security')); ?></span>
                            <h2><?php echo $this->escHtml(__('OpenRouter access', 'xerotact-shield-x-security')); ?></h2>
                        </div>
                    </div>
            <?php if (!$settings->connected()) : ?>
                <p><?php echo $this->escHtml(__('Enter an OpenRouter API key. SHIELD-X validates it before encrypting and storing it locally with this site’s secure-auth salt.', 'xerotact-shield-x-security')); ?></p>
                <form method="post" action="<?php echo $this->escAttr($this->adminUrl('admin-post.php')); ?>" class="shieldx-ai-connection-form">
                    <input type="hidden" name="action" value="shieldx_ai_connect">
                    <?php $this->nonceField('shieldx_ai_connect'); ?>
                    <label for="shieldx-ai-api-key"><?php echo $this->escHtml(__('OpenRouter API key', 'xerotact-shield-x-security')); ?></label>
                    <input id="shieldx-ai-api-key" type="password" name="api_key" value="" autocomplete="off" class="regular-text" required>
                    <div class="shieldx-ai-form-actions"><button type="submit" class="button button-primary"><?php echo $this->escHtml(__('Connect OpenRouter', 'xerotact-shield-x-security')); ?></button></div>
                </form>
            <?php else : ?>
                <p><strong><?php echo $this->escHtml(__('Connected', 'xerotact-shield-x-security')); ?></strong> <?php echo $this->escHtml(__('The API key is encrypted locally and is never displayed again.', 'xerotact-shield-x-security')); ?></p>
                <p class="description" data-shieldx-ai-usage-description><?php echo $this->escHtml($this->usageDescription($usage)); ?></p>
                <div class="shieldx-ai-form-actions">
                    <form method="post" action="<?php echo $this->escAttr($this->adminUrl('admin-post.php')); ?>">
                        <input type="hidden" name="action" value="shieldx_ai_test_connection">
                        <?php $this->nonceField('shieldx_ai_test_connection'); ?>
                        <button type="submit" class="button button-secondary"><?php echo $this->escHtml(__('Test connection', 'xerotact-shield-x-security')); ?></button>
                    </form>
                    <form method="post" action="<?php echo $this->escAttr($this->adminUrl('admin-post.php')); ?>" onsubmit="return confirm('<?php echo $this->escAttr(__('Disconnect OpenRouter and delete the encrypted key from this site?', 'xerotact-shield-x-security')); ?>');">
                        <input type="hidden" name="action" value="shieldx_ai_disconnect">
                        <?php $this->nonceField('shieldx_ai_disconnect'); ?>
                        <button type="submit" class="button button-secondary"><?php echo $this->escHtml(__('Disconnect', 'xerotact-shield-x-security')); ?></button>
                    </form>
                </div>
            <?php endif; ?>
                </article>

                <article class="shieldx-panel">
            <?php if (!$settings->connected()) : ?>
                    <div class="shieldx-section-title">
                        <div>
                            <span class="shieldx-kicker"><?php echo $this->escHtml(__('Before you connect', 'xerotact-shield-x-security')); ?></span>
                            <h2><?php echo $this->escHtml(__('Get an OpenRouter API key', 'xerotact-shield-x-security')); ?></h2>
                        </div>
                    </div>
                    <p><?php echo $this->escHtml(__('This add-on connects through OpenRouter. An OpenAI API key cannot be used here directly, but you can choose OpenAI models through OpenRouter after connecting.', 'xerotact-shield-x-security')); ?></p>
                    <ol class="shieldx-ai-setup-steps">
                        <li><a href="https://openrouter.ai/keys" target="_blank" rel="noopener noreferrer"><?php echo $this->escHtml(__('Open the OpenRouter Keys page', 'xerotact-shield-x-security')); ?></a><?php echo $this->escHtml(__(' and sign in or create an OpenRouter account.', 'xerotact-shield-x-security')); ?></li>
                        <li><?php echo $this->escHtml(__('Create a standard API key for SHIELD-X. Do not use an OpenRouter management key, because it cannot make model requests.', 'xerotact-shield-x-security')); ?></li>
                        <li><?php echo $this->escHtml(__('Set a spending limit and a recognisable label, such as “SHIELD-X”, before copying the new key.', 'xerotact-shield-x-security')); ?></li>
                        <li><?php echo $this->escHtml(__('Copy the key, which normally begins with sk-or-v1-, and paste it into the field on the left.', 'xerotact-shield-x-security')); ?></li>
                        <li><?php echo $this->escHtml(__('Select Connect OpenRouter. SHIELD-X tests the key first, then encrypts it locally. The key is never shown again.', 'xerotact-shield-x-security')); ?></li>
                    </ol>
                    <p class="description"><?php echo $this->escHtml(__('Keep the key private. AI analysis remains manual: no file is sent until an administrator reviews the exact payload and confirms it.', 'xerotact-shield-x-security')); ?></p>
            <?php else : ?>
                    <div class="shieldx-section-title">
                        <div>
                            <span class="shieldx-kicker"><?php echo $this->escHtml(__('Model selection', 'xerotact-shield-x-security')); ?></span>
                            <h2><?php echo $this->escHtml(__('Compatible models', 'xerotact-shield-x-security')); ?></h2>
                        </div>
                    </div>
                <p><?php echo $this->escHtml(__('Only text models that support structured responses and OpenRouter ZDR routing are listed. The catalog is cached for six hours.', 'xerotact-shield-x-security')); ?></p>
                <?php if (empty($models)) : ?>
                    <form method="post" action="<?php echo $this->escAttr($this->adminUrl('admin-post.php')); ?>" class="shieldx-ai-model-toolbar">
                        <input type="hidden" name="action" value="shieldx_ai_refresh_models">
                        <?php $this->nonceField('shieldx_ai_refresh_models'); ?>
                        <button type="submit" class="button button-secondary"><?php echo $this->escHtml(__('Refresh models', 'xerotact-shield-x-security')); ?></button>
                    </form>
                    <p class="description"><?php echo $this->escHtml(__('No compatible model catalog is cached yet. Refresh models to make a live OpenRouter catalog request.', 'xerotact-shield-x-security')); ?></p>
                <?php else : ?>
                    <form id="shieldx-ai-refresh-models-form" method="post" action="<?php echo $this->escAttr($this->adminUrl('admin-post.php')); ?>" class="shieldx-ai-model-refresh-form">
                        <input type="hidden" name="action" value="shieldx_ai_refresh_models">
                        <?php $this->nonceField('shieldx_ai_refresh_models'); ?>
                    </form>
                    <form method="post" action="<?php echo $this->escAttr($this->adminUrl('admin-post.php')); ?>" class="shieldx-ai-model-form">
                        <input type="hidden" name="action" value="shieldx_ai_save_model">
                        <?php $this->nonceField('shieldx_ai_save_model'); ?>
                        <label for="shieldx-ai-model"><strong><?php echo $this->escHtml(__('Model', 'xerotact-shield-x-security')); ?></strong></label>
                        <select id="shieldx-ai-model" name="model" class="shieldx-ai-model-source" data-shieldx-ai-model-picker data-placeholder="<?php echo $this->escAttr(__('Select a compatible model', 'xerotact-shield-x-security')); ?>" data-search-label="<?php echo $this->escAttr(__('Search compatible OpenRouter models', 'xerotact-shield-x-security')); ?>" required>
                            <option value=""<?php echo $settings->model() === '' ? ' selected' : ''; ?>><?php echo $this->escHtml(__('Select a compatible model', 'xerotact-shield-x-security')); ?></option>
                            <?php foreach ($models as $model) : ?>
                                <option value="<?php echo $this->escAttr((string) $model['id']); ?>" data-meta="<?php echo $this->escAttr($this->modelMetadata($model)); ?>"<?php echo $settings->model() === (string) $model['id'] ? ' selected' : ''; ?>><?php echo $this->escHtml((string) $model['name']); ?></option>
                            <?php endforeach; ?>
                        </select>
                        <div class="shieldx-ai-form-actions">
                            <button type="submit" form="shieldx-ai-refresh-models-form" class="button button-secondary"><?php echo $this->escHtml(__('Refresh models', 'xerotact-shield-x-security')); ?></button>
                            <button type="submit" class="button button-primary"><?php echo $this->escHtml(__('Save model', 'xerotact-shield-x-security')); ?></button>
                        </div>
                    </form>
                <?php endif; ?>
            <?php endif; ?>
                </article>
            </section>

            <section class="shieldx-grid shieldx-grid--two shieldx-ai-report-grid">
                <article class="shieldx-panel shieldx-panel--full">
                    <div class="shieldx-section-title">
                        <div>
                            <span class="shieldx-kicker"><?php echo $this->escHtml(__('Security reports', 'xerotact-shield-x-security')); ?></span>
                            <h2><?php echo $this->escHtml(__('Generate a concise security report', 'xerotact-shield-x-security')); ?></h2>
                        </div>
                    </div>
                    <p><?php echo $this->escHtml(__('Create either a technical administrator report or an executive summary from aggregate local posture, scanner, and WAF counts. The preview excludes files, paths, URLs, request data, IP addresses, cookies, usernames, and secrets.', 'xerotact-shield-x-security')); ?></p>
                    <?php if ($this->connectedAndConfigured()) : ?>
                        <div class="shieldx-ai-form-actions">
                            <a class="button button-primary" href="<?php echo $this->escAttr($this->securityReportUrl('administrator')); ?>"><?php echo $this->escHtml(__('Generate administrator report', 'xerotact-shield-x-security')); ?></a>
                            <a class="button button-secondary" href="<?php echo $this->escAttr($this->securityReportUrl('executive')); ?>"><?php echo $this->escHtml(__('Generate executive summary', 'xerotact-shield-x-security')); ?></a>
                        </div>
                    <?php else : ?>
                        <p class="description"><?php echo $this->escHtml(__('Connect OpenRouter and choose a compatible model before generating a manual security report.', 'xerotact-shield-x-security')); ?></p>
                    <?php endif; ?>
                </article>
            </section>

            <section class="shieldx-grid shieldx-grid--two shieldx-ai-history-grid">
                <article class="shieldx-panel shieldx-panel--full">
                    <div class="shieldx-section-title">
                        <div>
                            <span class="shieldx-kicker"><?php echo $this->escHtml(__('Local activity', 'xerotact-shield-x-security')); ?></span>
                            <h2><?php echo $this->escHtml(__('AI review history', 'xerotact-shield-x-security')); ?></h2>
                        </div>
                    </div>
                    <p class="description"><?php echo $this->escHtml(__('Shows where SHIELD-X used AI on this site. It includes only completed advisory reviews, never file content, prompts, API keys, or AI response text. OpenRouter account-wide activity requires a separate management key and is not requested with this connected key.', 'xerotact-shield-x-security')); ?></p>
                    <?php if (empty($history)) : ?>
                        <p class="shieldx-empty"><?php echo $this->escHtml(__('No SHIELD-X AI reviews have been completed yet.', 'xerotact-shield-x-security')); ?></p>
                    <?php else : ?>
                        <div class="shieldx-rule-table-wrap">
                            <table class="widefat striped">
                                <thead>
                                    <tr>
                                        <th><?php echo $this->escHtml(__('When (UTC)', 'xerotact-shield-x-security')); ?></th>
                                        <th><?php echo $this->escHtml(__('Used for', 'xerotact-shield-x-security')); ?></th>
                                        <th><?php echo $this->escHtml(__('Model', 'xerotact-shield-x-security')); ?></th>
                                        <th><?php echo $this->escHtml(__('Verdict', 'xerotact-shield-x-security')); ?></th>
                                        <th><?php echo $this->escHtml(__('Tokens', 'xerotact-shield-x-security')); ?></th>
                                        <th><?php echo $this->escHtml(__('Action', 'xerotact-shield-x-security')); ?></th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ($history as $entry) : ?>
                                        <?php $historyPath = (string) ($entry['relative_path'] ?? ''); ?>
                                        <tr>
                                            <td><?php echo $this->escHtml((string) ($entry['created_at'] ?? '')); ?></td>
                                            <td><code><?php echo $this->escHtml($historyPath !== '' ? $historyPath : __('Scanner finding', 'xerotact-shield-x-security')); ?></code></td>
                                            <td><code><?php echo $this->escHtml((string) ($entry['model'] ?? '')); ?></code></td>
                                            <td><?php echo $this->escHtml($this->historyVerdict($entry)); ?></td>
                                            <td><?php echo $this->escHtml($this->historyTokens($entry)); ?></td>
                                            <td>
                                                <?php if ((string) ($entry['threat_id'] ?? '') !== '') : ?>
                                                    <?php
                                                    $historyThreatId = (string) $entry['threat_id'];
                                                    ?>
                                                    <a class="button button-small" href="<?php echo $this->escAttr($this->savedReviewUrl($historyThreatId)); ?>"><?php echo $this->escHtml(__('Open saved result', 'xerotact-shield-x-security')); ?></a>
                                                <?php else : ?>
                                                    <?php echo $this->escHtml(__('Unavailable', 'xerotact-shield-x-security')); ?>
                                                <?php endif; ?>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                </article>
            </section>

            <?php if ($threatId !== '') : ?>
                <section class="shieldx-grid shieldx-grid--two shieldx-ai-review-grid">
                    <article class="shieldx-panel shieldx-panel--full">
                        <?php $this->renderFileReview($threatId, $settings, $models); ?>
                    </article>
                </section>
            <?php endif; ?>
            <?php if ($databaseThreatId !== '') : ?>
                <section class="shieldx-grid shieldx-grid--two shieldx-ai-review-grid">
                    <article class="shieldx-panel shieldx-panel--full">
                        <?php $this->renderDatabaseReview($databaseThreatId, $settings, $models); ?>
                    </article>
                </section>
            <?php endif; ?>
            <?php if ($shadowPath !== '') : ?>
                <section class="shieldx-grid shieldx-grid--two shieldx-ai-review-grid">
                    <article class="shieldx-panel shieldx-panel--full">
                        <?php $this->renderShadowReview($shadowPath, $settings, $models); ?>
                    </article>
                </section>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * @param mixed $hook
     */
    public function enqueueAssets($hook = null): void
    {
        unset($hook);
        $page = $this->queryText('page', 64);
        if (!in_array($page, [self::PAGE, 'shield-x-scan', 'shield-x-backup', 'shield-x-pulse', 'shield-x-recovery', 'shield-x-activity', 'shield-x-waf-access'], true) || !function_exists('plugins_url')) {
            return;
        }

        $entry = defined('SHIELDX_AI_DIR') ? SHIELDX_AI_DIR . 'addon.php' : __DIR__ . '/../addon.php';
        $style = defined('SHIELDX_AI_DIR') ? SHIELDX_AI_DIR . 'assets/ai-admin.css' : __DIR__ . '/../assets/ai-admin.css';
        $script = defined('SHIELDX_AI_DIR') ? SHIELDX_AI_DIR . 'assets/ai-admin.js' : __DIR__ . '/../assets/ai-admin.js';
        $styleVersion = is_file($style) ? (string) filemtime($style) : SHIELDX_AI_VERSION;
        $scriptVersion = is_file($script) ? (string) filemtime($script) : SHIELDX_AI_VERSION;

        if (function_exists('wp_enqueue_style')) {
            wp_enqueue_style('shieldx-ai-admin', plugins_url('assets/ai-admin.css', $entry), [], $styleVersion);
        }
        if ($page === self::PAGE && function_exists('wp_enqueue_script')) {
            wp_enqueue_script('shieldx-ai-admin', plugins_url('assets/ai-admin.js', $entry), [], $scriptVersion, true);
        }
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true
            && \ShieldX\Admin\ReviewedFileEditAjax::ready() && defined('SHIELDX_PLUGIN_FILE') && function_exists('wp_enqueue_script')) {
            $reviewedAsset = defined('SCRIPT_DEBUG') && SCRIPT_DEBUG ? 'assets/js/reviewed-file-job.js' : 'assets/js/reviewed-file-job.min.js';
            wp_enqueue_script('shield-x-reviewed-file-job', plugins_url($reviewedAsset, SHIELDX_PLUGIN_FILE), [], SHIELDX_AI_VERSION, true);
        }
        if (!in_array($page, [self::PAGE, 'shield-x-scan', 'shield-x-backup', 'shield-x-pulse', 'shield-x-recovery', 'shield-x-activity', 'shield-x-waf-access'], true) || !function_exists('wp_enqueue_script')) {
            return;
        }

        $modalScript = defined('SHIELDX_AI_DIR') ? SHIELDX_AI_DIR . 'assets/ai-scan-modal.js' : __DIR__ . '/../assets/ai-scan-modal.js';
        $modalVersion = is_file($modalScript) ? (string) filemtime($modalScript) : SHIELDX_AI_VERSION;
        wp_enqueue_script('shieldx-ai-scan-modal', plugins_url('assets/ai-scan-modal.js', $entry), [], $modalVersion, true);
        if (function_exists('wp_localize_script')) {
            wp_localize_script('shieldx-ai-scan-modal', 'shieldxAiScanModal', [
                'ajaxUrl' => $this->adminUrl('admin-ajax.php'),
                'adminPostUrl' => $this->adminUrl('admin-post.php'),
                'settingsUrl' => $this->adminUrl('admin.php?page=' . self::PAGE),
                'nonce' => function_exists('wp_create_nonce') ? (string) wp_create_nonce('shieldx_ai_scan_modal') : '',
                'strings' => [
                    'title' => __('Review with AI', 'xerotact-shield-x-security'),
                    'openGateway' => __('Open AI Gateway', 'xerotact-shield-x-security'),
                    'preparing' => __('Preparing the exact file review…', 'xerotact-shield-x-security'),
                    'processing' => __('AI review in progress…', 'xerotact-shield-x-security'),
                    'processingDetail' => __('SHIELD-X is waiting for the selected OpenRouter model. Keep this dialog open.', 'xerotact-shield-x-security'),
                    'close' => __('Close', 'xerotact-shield-x-security'),
                    'policyDeclined' => __('AI review declined', 'xerotact-shield-x-security'),
                    'policyCategory' => __('Policy category', 'xerotact-shield-x-security'),
                    'policyCybersecurity' => __('Cybersecurity content', 'xerotact-shield-x-security'),
                    'policySensitiveData' => __('Sensitive personal data', 'xerotact-shield-x-security'),
                    'policySecrets' => __('Secrets or credentials', 'xerotact-shield-x-security'),
                    'policyCopyright' => __('Copyrighted content', 'xerotact-shield-x-security'),
                    'policySexualContent' => __('Sexual content', 'xerotact-shield-x-security'),
                    'policyViolenceOrSelfHarm' => __('Violence or self-harm', 'xerotact-shield-x-security'),
                    'policyGeneral' => __('Provider policy restriction', 'xerotact-shield-x-security'),
                    'policyNoOverride' => __('The selected provider declined this review. SHIELD-X cannot override that decision. You may submit the same already-confirmed file for analysis only, which asks for classification and recommendations but no code changes. It may still be declined.', 'xerotact-shield-x-security'),
                    'policyAnalysisOnlyDeclined' => __('The selected provider also declined the analysis-only request. You can retry with another compatible model, or explicitly allow a one-time request without SHIELD-X private-routing requirements.', 'xerotact-shield-x-security'),
                    'chooseAnotherModel' => __('Choose another model', 'xerotact-shield-x-security'),
                    'alternateModel' => __('Compatible model for this retry', 'xerotact-shield-x-security'),
                    'retrySelectedModel' => __('Retry with selected model', 'xerotact-shield-x-security'),
                    'continueAnalysisOnly' => __('Proceed with analysis-only review', 'xerotact-shield-x-security'),
                    'analysisOnlyProcessing' => __('Analysis-only review in progress…', 'xerotact-shield-x-security'),
                    'analysisOnlyProcessingDetail' => __('SHIELD-X will send the same confirmed file for classification and advice only. It will not request cleanup code.', 'xerotact-shield-x-security'),
                    'privacyOverrideTitle' => __('Proceed without private routing', 'xerotact-shield-x-security'),
                    'privacyOverrideWarning' => __('For this retry only, SHIELD-X will remove its zero-data-retention and data-collection-denied routing requirements. OpenRouter and the routed model provider may retain or process the complete file under their own policies. The provider can still refuse the request.', 'xerotact-shield-x-security'),
                    'privacyOverrideConsent' => __('I understand and approve sending this complete file without SHIELD-X private-routing requirements for this request only.', 'xerotact-shield-x-security'),
                    'proceedAnyway' => __('Proceed anyway', 'xerotact-shield-x-security'),
                    'continueManualReview' => __('Continue manual review', 'xerotact-shield-x-security'),
                    'requestReview' => __('Request AI review', 'xerotact-shield-x-security'),
                    'transmissionConsent' => __('Share file with OpenRouter AI.', 'xerotact-shield-x-security'),
                    'databaseTransmissionConsent' => __('Share preview with OpenRouter AI.', 'xerotact-shield-x-security'),
                    'shadowTransmissionConsent' => __('Share comparison with OpenRouter AI.', 'xerotact-shield-x-security'),
                    'operationalTransmissionConsent' => __('Share redacted operational evidence with OpenRouter AI.', 'xerotact-shield-x-security'),
                    'wafTransmissionConsent' => __('Share the source IP and redacted WAF evidence with OpenRouter AI.', 'xerotact-shield-x-security'),
                    'vulnerabilityTransmissionConsent' => __('Share active vulnerability advisory metadata with OpenRouter AI.', 'xerotact-shield-x-security'),
                    'securityReportTransmissionConsent' => __('Share this aggregate security report data with OpenRouter AI.', 'xerotact-shield-x-security'),
                    'previewIntro' => __('Review the exact payload below. No file is sent until you confirm.', 'xerotact-shield-x-security'),
                    'shadowPreviewIntro' => __('Review the exact bounded Shadow Copy comparison below. No data is sent until you confirm.', 'xerotact-shield-x-security'),
                    'operationalPreviewIntro' => __('Review the exact redacted operational evidence below. No data is sent until you confirm.', 'xerotact-shield-x-security'),
                    'wafPreviewIntro' => __('Review the exact WAF evidence below. It may include the source IP, relative path, query parameter names, and a bounded redacted match excerpt. Query values, full bodies, cookie values, and authorization headers are excluded. No data is sent until you confirm.', 'xerotact-shield-x-security'),
                    'vulnerabilityPreviewIntro' => __('Review the exact active vulnerability advisory metadata below. Site files, URLs, credentials, and user data are excluded. No data is sent until you confirm.', 'xerotact-shield-x-security'),
                    'securityReportPreviewIntro' => __('Review the exact aggregate security report data below. It excludes files, paths, URLs, request data, IP addresses, cookies, usernames, and secrets. No data is sent until you confirm.', 'xerotact-shield-x-security'),
                    'shadowPreparing' => __('Preparing the exact bounded Shadow Copy comparison...', 'xerotact-shield-x-security'),
                    'operationalPreparing' => __('Preparing the exact redacted health evidence...', 'xerotact-shield-x-security'),
                    'wafPreparing' => __('Preparing the exact redacted WAF evidence...', 'xerotact-shield-x-security'),
                    'vulnerabilityPreparing' => __('Preparing the current active vulnerability advisories...', 'xerotact-shield-x-security'),
                    'securityReportPreparing' => __('Preparing the aggregate security report...', 'xerotact-shield-x-security'),
                    'shadowPath' => __('Changed file', 'xerotact-shield-x-security'),
                    'shadowDiffDigest' => __('Comparison digest', 'xerotact-shield-x-security'),
                    'shadowDiffSize' => __('Comparison size', 'xerotact-shield-x-security'),
                    'shadowContent' => __('Exact bounded Shadow Copy comparison that will be transmitted', 'xerotact-shield-x-security'),
                    'operationalCase' => __('Evidence source', 'xerotact-shield-x-security'),
                    'operationalDigest' => __('Evidence digest', 'xerotact-shield-x-security'),
                    'operationalSize' => __('Evidence size', 'xerotact-shield-x-security'),
                    'operationalContent' => __('Exact redacted operational evidence that will be transmitted', 'xerotact-shield-x-security'),
                    'wafCase' => __('WAF event', 'xerotact-shield-x-security'),
                    'wafDigest' => __('Evidence digest', 'xerotact-shield-x-security'),
                    'wafSize' => __('Evidence size', 'xerotact-shield-x-security'),
                    'wafContent' => __('Exact redacted WAF evidence that will be transmitted', 'xerotact-shield-x-security'),
                    'vulnerabilityCase' => __('Review scope', 'xerotact-shield-x-security'),
                    'vulnerabilityDigest' => __('Advisory digest', 'xerotact-shield-x-security'),
                    'vulnerabilitySize' => __('Advisory size', 'xerotact-shield-x-security'),
                    'vulnerabilityContent' => __('Exact active vulnerability advisory metadata that will be transmitted', 'xerotact-shield-x-security'),
                    'securityReportCase' => __('Report audience', 'xerotact-shield-x-security'),
                    'securityReportDigest' => __('Report digest', 'xerotact-shield-x-security'),
                    'securityReportSize' => __('Report size', 'xerotact-shield-x-security'),
                    'securityReportContent' => __('Exact aggregate security report data that will be transmitted', 'xerotact-shield-x-security'),
                    'relativePath' => __('Relative path', 'xerotact-shield-x-security'),
                    'sha256' => __('SHA-256', 'xerotact-shield-x-security'),
                    'size' => __('Size', 'xerotact-shield-x-security'),
                    'model' => __('Selected model', 'xerotact-shield-x-security'),
                    'findings' => __('Active scanner findings', 'xerotact-shield-x-security'),
                    'fileContent' => __('Exact file content that will be transmitted', 'xerotact-shield-x-security'),
                    'verdict' => __('AI verdict', 'xerotact-shield-x-security'),
                    'confidence' => __('confidence', 'xerotact-shield-x-security'),
                    'riskIfLeft' => __('Risk if left', 'xerotact-shield-x-security'),
                    'evidence' => __('Evidence', 'xerotact-shield-x-security'),
                    'recommendedActions' => __('Recommended actions', 'xerotact-shield-x-security'),
                    'priorityOrder' => __('Priority order', 'xerotact-shield-x-security'),
                    'limitations' => __('Limitations', 'xerotact-shield-x-security'),
                    'replacementComparison' => __('Proposed complete replacement', 'xerotact-shield-x-security'),
                    'currentFlaggedFile' => __('Current flagged file', 'xerotact-shield-x-security'),
                    'proposedCleanFile' => __('AI cleanup candidate', 'xerotact-shield-x-security'),
                    'replacementWarning' => __('Model output is untrusted and may be influenced by malicious content in the flagged file. Review the entire proposed replacement; it is never applied automatically. If you confirm, SHIELD-X creates a restore point first.', 'xerotact-shield-x-security'),
                    'noReplacementCandidate' => __('The model did not provide a complete replacement file. SHIELD-X will not use partial snippets or patches for cleanup.', 'xerotact-shield-x-security'),
                    'suggestedAction' => __('Suggested administrator action', 'xerotact-shield-x-security'),
                    'applySuggestedAction' => __('Apply suggested action', 'xerotact-shield-x-security'),
                    'confirmAction' => __('Confirm this action', 'xerotact-shield-x-security'),
                    'noSuggestedAction' => __('No safe one-click action is recommended. Review the scanner finding and the advisory result before changing anything.', 'xerotact-shield-x-security'),
                    'stale' => __('This review is stale because the file or active finding changed. Reopen the review from the current scanner result.', 'xerotact-shield-x-security'),
                    'savedResultOpening' => __('Opening saved local result...', 'xerotact-shield-x-security'),
                    'savedResultDetail' => __('SHIELD-X is reading the private local review record. This does not contact OpenRouter.', 'xerotact-shield-x-security'),
                    'savedResult' => __('Saved local result', 'xerotact-shield-x-security'),
                    'savedResultCurrent' => __('Current local evidence matches this saved result.', 'xerotact-shield-x-security'),
                    'savedResultStale' => __('Current local evidence changed after this saved result was created. Treat its advice as historical.', 'xerotact-shield-x-security'),
                    'task' => __('Task', 'xerotact-shield-x-security'),
                    'audience' => __('Audience', 'xerotact-shield-x-security'),
                    'provider' => __('Provider', 'xerotact-shield-x-security'),
                    'created' => __('Created (UTC)', 'xerotact-shield-x-security'),
                    'tokens' => __('Tokens', 'xerotact-shield-x-security'),
                    'copyMarkdown' => __('Copy Markdown', 'xerotact-shield-x-security'),
                    'copiedMarkdown' => __('Copied', 'xerotact-shield-x-security'),
                    'copyFailed' => __('Copy unavailable', 'xerotact-shield-x-security'),
                    'downloadHtml' => __('Download HTML', 'xerotact-shield-x-security'),
                    'printPdf' => __('Print / Save PDF', 'xerotact-shield-x-security'),
                    'exportSavedResult' => __('Export saved result', 'xerotact-shield-x-security'),
                    'likelySafe' => __('Likely safe (advisory)', 'xerotact-shield-x-security'),
                    'likelyBenign' => __('Likely benign', 'xerotact-shield-x-security'),
                    'likelyMalicious' => __('Likely malicious', 'xerotact-shield-x-security'),
                    'suspicious' => __('Suspicious', 'xerotact-shield-x-security'),
                    'inconclusive' => __('Inconclusive', 'xerotact-shield-x-security'),
                    'healthy' => __('Healthy', 'xerotact-shield-x-security'),
                    'attention' => __('Attention needed', 'xerotact-shield-x-security'),
                    'critical' => __('Critical', 'xerotact-shield-x-security'),
                ],
            ]);
        }
    }

    public function connect(): void
    {
        $this->assertRequest('shieldx_ai_connect');
        $key = $this->postedRaw('api_key', 1000);
        $provider = new OpenRouterProvider();
        $tested = $provider->testKey($key);
        if (empty($tested['ok'])) {
            $this->audit('warning', 'ai.connection_failed', ['provider' => $provider->id(), 'error_code' => (string) ($tested['error_code'] ?? 'authentication')]);
            $this->redirect(['shieldx_ai' => 'connect_failed']);
        }
        $saved = AiSettings::connect($key, ['label' => (string) (($tested['data']['data']['label'] ?? $tested['data']['label'] ?? ''))]);
        if (empty($saved['ok'])) {
            $this->redirect(['shieldx_ai' => 'connect_failed']);
        }
        $this->audit('info', 'ai.connection_created', ['provider' => $provider->id()]);
        $this->refreshModelCatalog($provider, $saved['settings']);
        $this->redirect(['shieldx_ai' => 'connected']);
    }

    public function testConnection(): void
    {
        $this->assertRequest('shieldx_ai_test_connection');
        $settings = AiSettings::fromWordPress();
        $tested = (new OpenRouterProvider())->testKey($settings->token());
        if (empty($tested['ok'])) {
            $settings->withLastError((string) ($tested['error_code'] ?? 'connection_failed'));
            $this->audit('warning', 'ai.connection_test_failed', ['provider' => 'openrouter', 'error_code' => (string) ($tested['error_code'] ?? 'connection_failed')]);
            $this->redirect(['shieldx_ai' => 'test_failed']);
        }
        $settings->withSuccessfulTest();
        $this->audit('info', 'ai.connection_tested', ['provider' => 'openrouter']);
        $this->redirect(['shieldx_ai' => 'tested']);
    }

    public function disconnect(): void
    {
        $this->assertRequest('shieldx_ai_disconnect');
        AiSettings::disconnect();
        if (function_exists('delete_transient')) {
            delete_transient(self::MODELS_CACHE_KEY);
            delete_transient(self::USAGE_CACHE_KEY);
        }
        $this->audit('info', 'ai.connection_disconnected', ['provider' => 'openrouter']);
        $this->redirect(['shieldx_ai' => 'disconnected']);
    }

    public function refreshModels(): void
    {
        $this->assertRequest('shieldx_ai_refresh_models');
        $settings = AiSettings::fromWordPress();
        $response = $this->refreshModelCatalog(new OpenRouterProvider(), $settings);
        $this->redirect(['shieldx_ai' => !empty($response['ok']) ? 'models_refreshed' : 'models_failed']);
    }

    public function refreshUsage(): void
    {
        $this->assertRequest('shieldx_ai_refresh_usage');
        $response = $this->refreshUsageSnapshot(AiSettings::fromWordPress(), true);
        $this->redirect(['shieldx_ai' => !empty($response['ok']) ? 'usage_refreshed' : 'usage_failed']);
    }

    public function refreshUsageAjax(): void
    {
        $nonce = $this->postedRaw('_ajax_nonce', 128);
        $validNonce = function_exists('wp_verify_nonce') && wp_verify_nonce($nonce, 'shieldx_ai_refresh_usage') !== false;
        if (!$this->canManage() || !$validNonce) {
            wp_send_json_error(['message' => __('You are not allowed to refresh OpenRouter usage.', 'xerotact-shield-x-security')], 403);
        }

        $settings = AiSettings::fromWordPress();
        if (!$settings->connected()) {
            wp_send_json_error(['message' => __('OpenRouter is not connected.', 'xerotact-shield-x-security')], 400);
        }

        $response = $this->refreshUsageSnapshot($settings, false);
        if (empty($response['ok'])) {
            wp_send_json_error(['message' => __('OpenRouter usage could not be loaded. Reload this page to try again.', 'xerotact-shield-x-security')], 502);
        }

        $usage = $this->cachedUsage();
        wp_send_json_success([
            'values' => $this->usageValues($usage, __('Not reported', 'xerotact-shield-x-security')),
            'description' => $this->usageDescription($usage),
        ]);
    }

    /** @return array<string,mixed> */
    private function refreshUsageSnapshot(AiSettings $settings, bool $writeAudit): array
    {
        if (!$settings->connected()) {
            return ['ok' => false, 'error_code' => 'not_connected'];
        }

        $provider = new OpenRouterProvider();
        $response = $provider->keyUsage($settings->token());
        if (!empty($response['ok']) && function_exists('set_transient')) {
            set_transient(self::USAGE_CACHE_KEY, [
                'usage' => $response['data']['usage'] ?? null,
                'usage_daily' => $response['data']['usage_daily'] ?? null,
                'usage_weekly' => $response['data']['usage_weekly'] ?? null,
                'usage_monthly' => $response['data']['usage_monthly'] ?? null,
                'limit' => $response['data']['limit'] ?? null,
                'limit_remaining' => $response['data']['limit_remaining'] ?? null,
                'limit_reset' => $response['data']['limit_reset'] ?? '',
                'refreshed_at' => gmdate('c'),
            ], self::USAGE_CACHE_SECONDS);
        }
        if ($writeAudit) {
            $this->audit(!empty($response['ok']) ? 'info' : 'warning', !empty($response['ok']) ? 'ai.usage_refreshed' : 'ai.usage_refresh_failed', [
                'provider' => $provider->id(),
                'error_code' => empty($response['ok']) ? (string) ($response['error_code'] ?? 'request_failed') : '',
            ]);
        }

        return $response;
    }

    public function saveModel(): void
    {
        $this->assertRequest('shieldx_ai_save_model');
        $modelId = $this->postedRaw('model', 255);
        $model = $this->modelById($modelId, $this->cachedModels());
        if ($model === null) {
            $this->redirect(['shieldx_ai' => 'model_invalid']);
        }
        AiSettings::fromWordPress()->withModel((string) $model['id'], (string) $model['name'], $model);
        $this->audit('info', 'ai.model_selected', ['provider' => 'openrouter', 'model' => (string) $model['id']]);
        $this->redirect(['shieldx_ai' => 'model_saved']);
    }

    public function analyzeFile(): void
    {
        $this->assertRequest('shieldx_ai_analyze_file');
        $threatId = $this->postedRaw('threat_id', 128);
        if ($this->postedRaw('confirm_full_file_transmission', 8) !== 'yes') {
            $this->redirect(['shieldx_ai' => 'confirmation_required', 'shieldx_ai_review' => $threatId]);
        }
        $execution = $this->executeFileReview($threatId, $this->postedRaw('expected_file_hash', 64));
        if (empty($execution['ok'])) {
            $this->redirect(['shieldx_ai' => 'review_failed', 'shieldx_ai_review' => $threatId]);
        }
        $this->redirect(['shieldx_ai' => !empty($execution['saved']) ? 'reviewed' : 'review_saved_failed', 'shieldx_ai_review' => $threatId]);
    }

    public function analyzeDatabaseReview(): void
    {
        $this->assertRequest('shieldx_ai_analyze_database_review');
        $threatId = $this->postedRaw('threat_id', 128);
        if ($this->postedRaw('confirm_redacted_database_preview_transmission', 8) !== 'yes') {
            $this->redirect(['shieldx_ai' => 'confirmation_required', 'shieldx_ai_database_review' => $threatId]);
        }
        $execution = $this->executeDatabaseReview($threatId, $this->postedRaw('expected_review_hash', 64));
        if (empty($execution['ok'])) {
            $this->redirect(['shieldx_ai' => 'review_failed', 'shieldx_ai_database_review' => $threatId]);
        }
        $this->redirect(['shieldx_ai' => !empty($execution['saved']) ? 'reviewed' : 'review_saved_failed', 'shieldx_ai_database_review' => $threatId]);
    }

    public function analyzeShadowReview(): void
    {
        $this->assertRequest('shieldx_ai_analyze_shadow_review');
        $path = $this->postedRaw('path', 500);
        if ($this->postedRaw('confirm_shadow_diff_transmission', 8) !== 'yes') {
            $this->redirect(['shieldx_ai' => 'confirmation_required', 'shieldx_ai_shadow_review' => $path]);
        }
        $execution = $this->executeShadowReview($path, $this->postedRaw('expected_diff_hash', 64));
        if (empty($execution['ok'])) {
            $this->redirect(['shieldx_ai' => 'review_failed', 'shieldx_ai_shadow_review' => $path]);
        }
        $this->redirect(['shieldx_ai' => !empty($execution['saved']) ? 'reviewed' : 'review_saved_failed', 'shieldx_ai_shadow_review' => $path]);
    }

    /**
     * Confirms a current Shadow Copy only after the administrator separately
     * accepts a likely-safe AI advisory and the comparison is verified again.
     */
    public function confirmShadowCurrentFromAiReview(): void
    {
        $this->assertRequest('shieldx_ai_confirm_shadow_current');
        $path = $this->postedRaw('path', 500);
        $expectedDiffHash = strtolower($this->postedRaw('expected_diff_hash', 64));
        $task = $this->task('shadow_copy_change_triage');
        if ($task === null || !$this->validHash($expectedDiffHash)) {
            $this->audit('warning', 'ai.shadow_review_confirmation_blocked', [
                'relative_path' => $path,
                'diff_hash' => $expectedDiffHash,
                'reason' => $task === null ? 'task_unavailable' : 'invalid_diff_hash',
            ]);
            $this->redirect(['shieldx_ai' => 'shadow_confirmation_stale', 'shieldx_ai_shadow_review' => $path]);
        }

        $prepared = $task->prepare([
            'path' => $path,
            'model_context_length' => PHP_INT_MAX,
            'expected_diff_hash' => $expectedDiffHash,
        ]);
        $preparedPath = isset($prepared['path']) && is_string($prepared['path']) ? $prepared['path'] : '';
        $preparedHash = isset($prepared['diff_hash']) && is_string($prepared['diff_hash']) ? strtolower($prepared['diff_hash']) : '';
        $review = $preparedPath !== '' ? AiReviewRepository::fromWordPress()->latestForThreat($this->shadowReviewId($preparedPath)) : null;
        $reviewHash = is_array($review) ? strtolower((string) ($review['diff_hash'] ?? '')) : '';
        $result = is_array($review) && isset($review['result']) && is_array($review['result']) ? $review['result'] : [];
        $eligible = is_array($review)
            && (string) ($review['task'] ?? '') === 'shadow_copy_change_triage'
            && (string) ($review['relative_path'] ?? '') === $preparedPath
            && $this->validHash($reviewHash)
            && hash_equals($expectedDiffHash, $preparedHash)
            && hash_equals($expectedDiffHash, $reviewHash)
            && (string) ($result['verdict'] ?? '') === 'likely_false_positive';
        if (empty($prepared['ok']) || !$eligible) {
            $this->audit('warning', 'ai.shadow_review_confirmation_blocked', [
                'relative_path' => $preparedPath !== '' ? $preparedPath : $path,
                'diff_hash' => $expectedDiffHash,
                'reason' => empty($prepared['ok']) ? (string) ($prepared['error_code'] ?? 'comparison_changed') : 'review_not_eligible',
            ]);
            $this->redirect(['shieldx_ai' => 'shadow_confirmation_stale', 'shieldx_ai_shadow_review' => $path]);
        }

        $confirmed = ScannerRemediation::fromWordPress()->trustCurrentFile(
            $preparedPath,
            $this->currentUserId(),
            'shieldx_ai_confirm_shadow_current',
            '',
            strtolower((string) ($prepared['current_hash'] ?? ''))
        );
        if (empty($confirmed['ok'])) {
            $this->audit('warning', 'ai.shadow_review_confirmation_failed', [
                'relative_path' => $preparedPath,
                'diff_hash' => $expectedDiffHash,
                'reason' => (string) ($confirmed['code'] ?? 'confirmation_failed'),
            ]);
            $this->redirect(['shieldx_ai' => 'shadow_confirmation_failed', 'shieldx_ai_shadow_review' => $preparedPath]);
        }

        $this->audit('info', empty($confirmed['backup_job_id']) ? 'ai.shadow_review_confirmed' : 'ai.shadow_review_confirmation_queued', [
            'relative_path' => $preparedPath,
            'diff_hash' => $expectedDiffHash,
            'review_verdict' => 'likely_false_positive',
            'administrator_id' => $this->currentUserId(),
        ]);
        $this->redirectToShadowCopy($preparedPath, $confirmed);
    }

    /**
     * Apply an AI-proposed, complete replacement only after the administrator
     * explicitly confirms it. The stored proposal is never accepted from the
     * browser: it is loaded again, bound to its SHA-256, and the live scanner
     * finding and original file hash are revalidated immediately before write.
     */
    /** Start a targeted file job only for the current independently checked AI review. */
    public function startReviewedFileAjax(): void
    {
        $nonce = $this->postedRaw('nonce', 128);
        if (!$this->hasManagementCapability() || !$this->enabled() || $this->postedRaw('confirm_cleanup_replacement', 8) !== 'yes' || !function_exists('wp_verify_nonce')
            || wp_verify_nonce($nonce, 'shieldx_ai_reviewed_file_job') === false) {
            wp_send_json_error(['message' => __('The AI replacement request is not authorized.', 'xerotact-shield-x-security')], 403);
            return;
        }
        $threat = $this->postedRaw('threat_id', 128);
        $review = AiReviewRepository::fromWordPress()->latestForThreat($threat);
        $candidate = is_array($review) ? $this->replacementCandidate($review) : '';
        $binding = ['threat_id' => $threat, 'path' => is_array($review) ? (string) ($review['relative_path'] ?? '') : '',
            'file_hash' => strtolower($this->postedRaw('expected_hash', 64)), 'candidate_hash' => strtolower($this->postedRaw('candidate_hash', 64))];
        if (!$this->validateReviewedAiFile(false, $binding) || $candidate === '') {
            wp_send_json_error(['message' => __('The AI review or current file changed. Review it again.', 'xerotact-shield-x-security')], 409);
            return;
        }
        try {
            $result = \ShieldX\Admin\ReviewedFileEditAjax::startReviewedAi($binding, strlen($candidate), $this->currentUserId());
            wp_send_json_success($result);
        } catch (\Throwable $error) {
            wp_send_json_error(['message' => __('The targeted AI replacement is unavailable or could not be started.', 'xerotact-shield-x-security')], 409);
        }
    }

    /** Recheck the saved advisory, live finding and both exact hashes before publication. */
    public function validateReviewedAiFile($valid, $binding): bool
    {
        unset($valid);
        if (!is_array($binding) || !$this->enabled() || !$this->hasManagementCapability()) { return false; }
        $threat = (string) ($binding['threat_id'] ?? '');
        $expected = strtolower((string) ($binding['file_hash'] ?? ''));
        $candidateHash = strtolower((string) ($binding['candidate_hash'] ?? ''));
        $path = (string) ($binding['path'] ?? '');
        $review = $threat !== '' ? AiReviewRepository::fromWordPress()->latestForThreat($threat) : null;
        $candidate = is_array($review) ? $this->replacementCandidate($review) : '';
        if (!$this->validHash($expected) || !$this->validHash($candidateHash) || $candidate === ''
            || !is_array($review) || (string) ($review['relative_path'] ?? '') !== $path
            || strtolower((string) ($review['file_hash'] ?? '')) !== $expected
            || !hash_equals($candidateHash, hash('sha256', $candidate)) || ScannerRemediation::isProtectedQuarantinePath($path)) {
            return false;
        }
        $task = $this->task('scanner_file_triage');
        if ($task === null) { return false; }
        $prepared = $task->prepare(['threat_id' => $threat, 'model_context_length' => PHP_INT_MAX, 'expected_file_hash' => $expected]);
        return !empty($prepared['ok']) && (string) ($prepared['path'] ?? '') === $path
            && !empty($prepared['absolute_path']) && (string) ($prepared['content'] ?? '') !== $candidate;
    }

    public function replaceScannedFileFromAiReview(): void
    {
        $this->assertRequest('shieldx_ai_replace_scanned_file');
        $threatId = $this->postedRaw('threat_id', 128);
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            $this->redirect(['shieldx_ai' => 'cleanup_targeted_unavailable', 'shieldx_ai_review' => $threatId]);
        }
        $expectedHash = strtolower($this->postedRaw('expected_file_hash', 64));
        $candidateHash = strtolower($this->postedRaw('candidate_hash', 64));
        if ($this->postedRaw('confirm_cleanup_replacement', 8) !== 'yes') {
            $this->redirect(['shieldx_ai' => 'cleanup_confirmation_required', 'shieldx_ai_review' => $threatId]);
        }

        $review = AiReviewRepository::fromWordPress()->latestForThreat($threatId);
        $candidate = is_array($review) ? $this->replacementCandidate($review) : '';
        $path = is_array($review) ? (string) ($review['relative_path'] ?? '') : '';
        $reviewHash = is_array($review) ? strtolower((string) ($review['file_hash'] ?? '')) : '';
        if (!$this->validHash($expectedHash) || !$this->validHash($candidateHash) || !$this->validHash($reviewHash) || $candidate === '' || !hash_equals($reviewHash, $expectedHash) || !hash_equals(hash('sha256', $candidate), $candidateHash)) {
            $this->audit('warning', 'ai.cleanup_blocked', ['threat_id' => $threatId, 'reason' => 'review_or_candidate_changed']);
            $this->redirect(['shieldx_ai' => 'cleanup_stale', 'shieldx_ai_review' => $threatId]);
        }
        if (ScannerRemediation::isProtectedQuarantinePath($path)) {
            $this->audit('warning', 'ai.cleanup_blocked', ['threat_id' => $threatId, 'file_hash' => $reviewHash, 'reason' => 'protected_file']);
            $this->redirect(['shieldx_ai' => 'cleanup_protected', 'shieldx_ai_review' => $threatId]);
        }

        $task = $this->task('scanner_file_triage');
        if ($task === null) {
            $this->audit('warning', 'ai.cleanup_failed', ['threat_id' => $threatId, 'file_hash' => $reviewHash, 'reason' => 'task_unavailable']);
            $this->redirect(['shieldx_ai' => 'cleanup_failed', 'shieldx_ai_review' => $threatId]);
        }
        $prepared = $task->prepare([
            'threat_id' => $threatId,
            'model_context_length' => PHP_INT_MAX,
            'expected_file_hash' => $expectedHash,
        ]);
        $absolutePath = isset($prepared['absolute_path']) && is_string($prepared['absolute_path']) ? $prepared['absolute_path'] : '';
        if (empty($prepared['ok']) || (string) ($prepared['path'] ?? '') !== $path || $absolutePath === '' || (string) ($prepared['content'] ?? '') === $candidate) {
            $this->audit('warning', 'ai.cleanup_blocked', [
                'threat_id' => $threatId,
                'file_hash' => $reviewHash,
                'reason' => empty($prepared['ok']) ? (string) ($prepared['error_code'] ?? 'file_changed') : 'replacement_not_changed',
            ]);
            $this->redirect(['shieldx_ai' => 'cleanup_stale', 'shieldx_ai_review' => $threatId]);
        }

        try {
            $replacement = ReviewedFileBackup::saveScannerReplacement($path, $expectedHash, $candidate, $this->currentUserId());
        } catch (\Throwable $error) {
            clearstatcache(true, $absolutePath);
            $expectedSize = (int) $prepared['size'];
            $currentHash = is_file($absolutePath) && !is_link($absolutePath) && @filesize($absolutePath) === $expectedSize
                ? @hash_file('sha256', $absolutePath) : false;
            $originalVerified = is_string($currentHash) && hash_equals($expectedHash, $currentHash);
            $this->audit('warning', 'ai.cleanup_failed', [
                'threat_id' => $threatId,
                'file_hash' => $reviewHash,
                'candidate_hash' => $candidateHash,
                'reason' => 'targeted_replacement_failed',
                'error_type' => get_class($error),
                'original_verified' => $originalVerified,
            ]);
            $this->redirect([
                'shieldx_ai' => $originalVerified ? 'cleanup_write_failed' : 'cleanup_verify_required',
                'shieldx_ai_review' => $threatId,
            ]);
            return;
        }
        if (!empty($replacement['backup_job_id'])) {
            $this->audit('info', 'ai.cleanup_queued', [
                'threat_id' => $threatId,
                'file_hash' => $reviewHash,
                'candidate_hash' => $candidateHash,
                'restore_id' => $replacement['backup_job_id'],
            ]);
            $this->redirect(['shieldx_rate_save' => $replacement['backup_job_id'], 'shieldx_ai_review' => $threatId]);
            return;
        }
        if (empty($replacement['changed'])) {
            $this->redirect(['shieldx_ai' => 'cleanup_stale', 'shieldx_ai_review' => $threatId]);
            return;
        }
        $restoreId = (string) $replacement['restore_id'];

        $this->audit('info', 'ai.cleanup_completed', [
            'provider' => 'openrouter',
            'threat_id' => $threatId,
            'file_hash' => $reviewHash,
            'candidate_hash' => $candidateHash,
            'restore_id' => $restoreId,
            'task_version' => (string) ($review['task_version'] ?? ''),
            'model' => (string) ($review['model'] ?? ''),
        ]);
        $this->redirect([
            'shieldx_ai' => !empty($replacement['automatic_backup_disabled']) ? 'cleanup_applied_without_backup' : 'cleanup_applied',
            'shieldx_ai_review' => $threatId,
            'shieldx_ai_restore_id' => $restoreId,
        ]);
    }

    public function prepareFileReviewAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to prepare an AI review.', 'xerotact-shield-x-security')], 403);
        }

        $context = $this->reviewContext($this->postedRaw('threat_id', 128));
        if (empty($context['ok'])) {
            wp_send_json_error(['message' => (string) ($context['message'] ?? __('This file cannot be reviewed with AI.', 'xerotact-shield-x-security'))], 400);
        }

        $prepared = (array) $context['prepared'];
        $model = (array) $context['model'];
        wp_send_json_success([
            'preview' => [
                'threat_id' => (string) $prepared['threat_id'],
                'relative_path' => (string) $prepared['path'],
                'sha256' => (string) $prepared['sha256'],
                'size' => (int) $prepared['size'],
                'findings' => (array) $prepared['findings'],
                'content' => (string) $prepared['content'],
                'model' => (string) $model['id'],
                'kind' => 'file',
                'analysis_only' => false,
            ],
        ]);
    }

    public function analyzeFileAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to request an AI review.', 'xerotact-shield-x-security')], 403);
        }
        if ($this->postedRaw('confirm_full_file_transmission', 8) !== 'yes') {
            wp_send_json_error(['message' => __('Confirm the exact complete-file transmission before requesting AI analysis.', 'xerotact-shield-x-security')], 400);
        }

        $analysisOnly = $this->postedRaw('analysis_only', 8) === 'yes';
        $allowNonPrivateRouting = $this->postedRaw('allow_non_private_routing', 8) === 'yes';
        if ($allowNonPrivateRouting && (!$analysisOnly || $this->postedRaw('confirm_non_private_routing', 8) !== 'yes')) {
            wp_send_json_error(['message' => __('Confirm the one-time non-private routing disclosure before retrying this AI review.', 'xerotact-shield-x-security')], 400);
        }

        $execution = $this->executeFileReview(
            $this->postedRaw('threat_id', 128),
            $this->postedRaw('expected_file_hash', 64),
            $analysisOnly,
            $analysisOnly ? $this->postedRaw('model_override', 255) : '',
            $allowNonPrivateRouting
        );
        if (empty($execution['ok'])) {
            wp_send_json_error($this->modalReviewFailure($execution, __('SHIELD-X could not complete this AI review.', 'xerotact-shield-x-security')), 400);
        }

        $review = (array) $execution['review'];
        wp_send_json_success([
            'review' => [
                'created_at' => (string) $review['created_at'],
                'model' => (string) $review['model'],
                'provider' => (string) $review['provider'],
                'usage' => (array) $review['usage'],
                'result' => (array) $review['result'],
            ],
            'remediation' => $this->modalRemediation($review),
            'saved' => !empty($execution['saved']),
        ]);
    }

    public function prepareDatabaseReviewAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to prepare an AI review.', 'xerotact-shield-x-security')], 403);
        }

        $context = $this->databaseReviewContext($this->postedRaw('threat_id', 128));
        if (empty($context['ok'])) {
            wp_send_json_error(['message' => (string) ($context['message'] ?? __('This database finding cannot be reviewed with AI.', 'xerotact-shield-x-security'))], 400);
        }

        $prepared = (array) $context['prepared'];
        $model = (array) $context['model'];
        $payload = isset($prepared['payload']) && is_array($prepared['payload']) ? $prepared['payload'] : [];
        $payloadJson = wp_json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        wp_send_json_success([
            'preview' => [
                'kind' => 'database',
                'threat_id' => (string) $prepared['threat_id'],
                'database_target' => (string) $prepared['path'],
                'review_hash' => (string) $prepared['review_hash'],
                'size' => (int) $prepared['preview_bytes'],
                'findings' => (array) $prepared['findings'],
                'content' => is_string($payloadJson) ? $payloadJson : '{}',
                'model' => (string) $model['id'],
            ],
        ]);
    }

    public function analyzeDatabaseReviewAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to request an AI review.', 'xerotact-shield-x-security')], 403);
        }
        if ($this->postedRaw('confirm_redacted_database_preview_transmission', 8) !== 'yes') {
            wp_send_json_error(['message' => __('Confirm the exact redacted database-preview transmission before requesting AI analysis.', 'xerotact-shield-x-security')], 400);
        }

        $execution = $this->executeDatabaseReview($this->postedRaw('threat_id', 128), $this->postedRaw('expected_review_hash', 64));
        if (empty($execution['ok'])) {
            wp_send_json_error($this->modalReviewFailure($execution, __('SHIELD-X could not complete this AI review.', 'xerotact-shield-x-security')), 400);
        }

        $review = (array) $execution['review'];
        wp_send_json_success([
            'review' => [
                'created_at' => (string) $review['created_at'],
                'model' => (string) $review['model'],
                'provider' => (string) $review['provider'],
                'usage' => (array) $review['usage'],
                'result' => (array) $review['result'],
            ],
            'remediation' => [
                'kind' => 'manual',
                'description' => __('AI cannot repair database findings. Use the existing Database Review actions only after evaluating this advisory result.', 'xerotact-shield-x-security'),
            ],
            'saved' => !empty($execution['saved']),
        ]);
    }

    public function prepareShadowReviewAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to prepare an AI review.', 'xerotact-shield-x-security')], 403);
        }

        $context = $this->shadowReviewContext($this->postedRaw('path', 500));
        if (empty($context['ok'])) {
            wp_send_json_error(['message' => (string) ($context['message'] ?? __('This Shadow Copy change cannot be reviewed with AI.', 'xerotact-shield-x-security'))], 400);
        }

        $prepared = (array) $context['prepared'];
        $model = (array) $context['model'];
        $payload = isset($prepared['payload']) && is_array($prepared['payload']) ? $prepared['payload'] : [];
        $payloadJson = wp_json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        wp_send_json_success([
            'preview' => [
                'kind' => 'shadow',
                'relative_path' => (string) $prepared['path'],
                'diff_hash' => (string) $prepared['diff_hash'],
                'size' => (int) $prepared['diff_bytes'],
                'content' => is_string($payloadJson) ? $payloadJson : '{}',
                'model' => (string) $model['id'],
            ],
        ]);
    }

    public function analyzeShadowReviewAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to request an AI review.', 'xerotact-shield-x-security')], 403);
        }
        if ($this->postedRaw('confirm_shadow_diff_transmission', 8) !== 'yes') {
            wp_send_json_error(['message' => __('Confirm the exact bounded Shadow Copy comparison before requesting AI analysis.', 'xerotact-shield-x-security')], 400);
        }

        $execution = $this->executeShadowReview($this->postedRaw('path', 500), $this->postedRaw('expected_diff_hash', 64));
        if (empty($execution['ok'])) {
            wp_send_json_error($this->modalReviewFailure($execution, __('SHIELD-X could not complete this AI review.', 'xerotact-shield-x-security')), 400);
        }

        $review = (array) $execution['review'];
        wp_send_json_success([
            'review' => [
                'created_at' => (string) $review['created_at'],
                'model' => (string) $review['model'],
                'provider' => (string) $review['provider'],
                'usage' => (array) $review['usage'],
                'result' => (array) $review['result'],
            ],
            'remediation' => $this->shadowModalRemediation($review),
            'saved' => !empty($execution['saved']),
        ]);
    }

    public function prepareOperationalReviewAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to prepare an AI review.', 'xerotact-shield-x-security')], 403);
        }

        $context = $this->operationalReviewContext($this->postedRaw('case_kind', 16), $this->postedRaw('case_id', 128));
        if (empty($context['ok'])) {
            wp_send_json_error(['message' => (string) ($context['message'] ?? __('This operational evidence cannot be reviewed with AI.', 'xerotact-shield-x-security'))], 400);
        }
        $prepared = (array) $context['prepared'];
        $model = (array) $context['model'];
        $payloadJson = wp_json_encode((array) ($prepared['payload'] ?? []), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        wp_send_json_success([
            'preview' => [
                'kind' => 'operational',
                'case_kind' => (string) ($prepared['case_kind'] ?? ''),
                'case_id' => (string) ($prepared['case_id'] ?? ''),
                'label' => (string) ($prepared['path'] ?? ''),
                'review_hash' => (string) ($prepared['review_hash'] ?? ''),
                'size' => (int) ($prepared['preview_bytes'] ?? 0),
                'content' => is_string($payloadJson) ? $payloadJson : '{}',
                'model' => (string) ($model['id'] ?? ''),
            ],
        ]);
    }

    public function analyzeOperationalReviewAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to request an AI review.', 'xerotact-shield-x-security')], 403);
        }
        if ($this->postedRaw('confirm_operational_evidence_transmission', 8) !== 'yes') {
            wp_send_json_error(['message' => __('Confirm the exact redacted operational-evidence transmission before requesting AI analysis.', 'xerotact-shield-x-security')], 400);
        }

        $execution = $this->executeOperationalReview(
            $this->postedRaw('case_kind', 16),
            $this->postedRaw('case_id', 128),
            $this->postedRaw('expected_review_hash', 64)
        );
        if (empty($execution['ok'])) {
            wp_send_json_error($this->modalReviewFailure($execution, __('SHIELD-X could not complete this AI review.', 'xerotact-shield-x-security')), 400);
        }
        $review = (array) $execution['review'];
        wp_send_json_success([
            'review' => [
                'created_at' => (string) ($review['created_at'] ?? ''),
                'model' => (string) ($review['model'] ?? ''),
                'provider' => (string) ($review['provider'] ?? ''),
                'usage' => (array) ($review['usage'] ?? []),
                'result' => (array) ($review['result'] ?? []),
            ],
            'remediation' => [
                'kind' => 'manual',
                'description' => __('AI cannot run diagnostics, change Pulse settings, or start a rollback. Use the recommended checks and existing SHIELD-X actions only after evaluating this advisory result.', 'xerotact-shield-x-security'),
            ],
            'saved' => !empty($execution['saved']),
        ]);
    }

    public function prepareWafIncidentReviewAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to prepare an AI review.', 'xerotact-shield-x-security')], 403);
        }

        $context = $this->wafIncidentReviewContext($this->postedRaw('event_id', 96));
        if (empty($context['ok'])) {
            wp_send_json_error(['message' => (string) ($context['message'] ?? __('This WAF event cannot be reviewed with AI.', 'xerotact-shield-x-security'))], 400);
        }
        $prepared = (array) $context['prepared'];
        $model = (array) $context['model'];
        $payloadJson = wp_json_encode((array) ($prepared['payload'] ?? []), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        wp_send_json_success([
            'preview' => [
                'kind' => 'waf_incident',
                'event_id' => (string) ($prepared['event_id'] ?? ''),
                'label' => (string) ($prepared['path'] ?? ''),
                'review_hash' => (string) ($prepared['review_hash'] ?? ''),
                'size' => (int) ($prepared['preview_bytes'] ?? 0),
                'content' => is_string($payloadJson) ? $payloadJson : '{}',
                'model' => (string) ($model['id'] ?? ''),
            ],
        ]);
    }

    public function analyzeWafIncidentReviewAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to request an AI review.', 'xerotact-shield-x-security')], 403);
        }
        if ($this->postedRaw('confirm_redacted_waf_evidence_transmission', 8) !== 'yes') {
            wp_send_json_error(['message' => __('Confirm the exact redacted WAF-evidence transmission before requesting AI analysis.', 'xerotact-shield-x-security')], 400);
        }

        $execution = $this->executeWafIncidentReview(
            $this->postedRaw('event_id', 96),
            $this->postedRaw('expected_review_hash', 64)
        );
        if (empty($execution['ok'])) {
            wp_send_json_error($this->modalReviewFailure($execution, __('SHIELD-X could not complete this AI review.', 'xerotact-shield-x-security')), 400);
        }
        $review = (array) $execution['review'];
        wp_send_json_success([
            'review' => [
                'created_at' => (string) ($review['created_at'] ?? ''),
                'model' => (string) ($review['model'] ?? ''),
                'provider' => (string) ($review['provider'] ?? ''),
                'usage' => (array) ($review['usage'] ?? []),
                'result' => (array) ($review['result'] ?? []),
            ],
            'remediation' => [
                'kind' => 'manual',
                'description' => __('AI cannot change firewall rules, allowlists, block mode, or rate limits. Use the existing WAF investigation and settings controls only after evaluating this advisory result.', 'xerotact-shield-x-security'),
            ],
            'saved' => !empty($execution['saved']),
        ]);
    }

    public function prepareVulnerabilityPriorityReviewAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to prepare an AI review.', 'xerotact-shield-x-security')], 403);
        }

        $context = $this->vulnerabilityPriorityReviewContext();
        if (empty($context['ok'])) {
            wp_send_json_error(['message' => (string) ($context['message'] ?? __('The current vulnerability findings cannot be reviewed with AI.', 'xerotact-shield-x-security'))], 400);
        }
        $prepared = (array) $context['prepared'];
        $model = (array) $context['model'];
        $payloadJson = wp_json_encode((array) ($prepared['payload'] ?? []), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        wp_send_json_success([
            'preview' => [
                'kind' => 'vulnerability_priority',
                'label' => (string) ($prepared['path'] ?? ''),
                'review_hash' => (string) ($prepared['review_hash'] ?? ''),
                'size' => (int) ($prepared['preview_bytes'] ?? 0),
                'content' => is_string($payloadJson) ? $payloadJson : '{}',
                'model' => (string) ($model['id'] ?? ''),
            ],
        ]);
    }

    public function analyzeVulnerabilityPriorityReviewAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to request an AI review.', 'xerotact-shield-x-security')], 403);
        }
        if ($this->postedRaw('confirm_vulnerability_priority_transmission', 8) !== 'yes') {
            wp_send_json_error(['message' => __('Confirm the exact active-advisory transmission before requesting AI analysis.', 'xerotact-shield-x-security')], 400);
        }

        $execution = $this->executeVulnerabilityPriorityReview($this->postedRaw('expected_review_hash', 64));
        if (empty($execution['ok'])) {
            wp_send_json_error($this->modalReviewFailure($execution, __('SHIELD-X could not complete this AI review.', 'xerotact-shield-x-security')), 400);
        }
        $review = (array) $execution['review'];
        wp_send_json_success([
            'review' => [
                'created_at' => (string) ($review['created_at'] ?? ''),
                'model' => (string) ($review['model'] ?? ''),
                'provider' => (string) ($review['provider'] ?? ''),
                'usage' => (array) ($review['usage'] ?? []),
                'result' => (array) ($review['result'] ?? []),
            ],
            'remediation' => [
                'kind' => 'manual',
                'description' => __('AI cannot update plugins, change WordPress settings, or apply a virtual patch. Review the ranked advisories, take a backup, and use the existing SHIELD-X and WordPress update controls only after evaluating this advisory result.', 'xerotact-shield-x-security'),
            ],
            'saved' => !empty($execution['saved']),
        ]);
    }

    public function prepareSecurityReportAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to prepare an AI report.', 'xerotact-shield-x-security')], 403);
        }

        $audience = $this->postedRaw('audience', 16);
        $context = $this->securityReportContext($audience);
        if (empty($context['ok'])) {
            wp_send_json_error(['message' => (string) ($context['message'] ?? __('This security report cannot be prepared.', 'xerotact-shield-x-security'))], 400);
        }
        $prepared = (array) $context['prepared'];
        $model = (array) $context['model'];
        $payloadJson = wp_json_encode((array) ($prepared['payload'] ?? []), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        wp_send_json_success([
            'preview' => [
                'kind' => 'security_report',
                'audience' => (string) ($prepared['audience'] ?? ''),
                'label' => (string) ($prepared['path'] ?? ''),
                'review_hash' => (string) ($prepared['review_hash'] ?? ''),
                'size' => (int) ($prepared['preview_bytes'] ?? 0),
                'content' => is_string($payloadJson) ? $payloadJson : '{}',
                'model' => (string) ($model['id'] ?? ''),
            ],
        ]);
    }

    public function analyzeSecurityReportAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to request an AI report.', 'xerotact-shield-x-security')], 403);
        }
        if ($this->postedRaw('confirm_security_report_transmission', 8) !== 'yes') {
            wp_send_json_error(['message' => __('Confirm the exact aggregate report transmission before requesting AI analysis.', 'xerotact-shield-x-security')], 400);
        }

        $execution = $this->executeSecurityReport(
            $this->postedRaw('audience', 16),
            $this->postedRaw('expected_review_hash', 64)
        );
        if (empty($execution['ok'])) {
            wp_send_json_error($this->modalReviewFailure($execution, __('SHIELD-X could not complete this AI report.', 'xerotact-shield-x-security')), 400);
        }
        $review = (array) $execution['review'];
        wp_send_json_success([
            'review' => [
                'created_at' => (string) ($review['created_at'] ?? ''),
                'model' => (string) ($review['model'] ?? ''),
                'provider' => (string) ($review['provider'] ?? ''),
                'usage' => (array) ($review['usage'] ?? []),
                'result' => (array) ($review['result'] ?? []),
            ],
            'remediation' => [
                'kind' => 'manual',
                'description' => __('AI cannot apply report recommendations or change site state. Use existing SHIELD-X and WordPress controls only after evaluating this advisory report.', 'xerotact-shield-x-security'),
            ],
            'saved' => !empty($execution['saved']),
        ]);
    }

    public function viewSavedReviewAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to view this saved AI result.', 'xerotact-shield-x-security')], 403);
        }

        $threatId = $this->postedRaw('threat_id', 128);
        $review = AiReviewRepository::fromWordPress()->latestForThreat($threatId);
        if (!$this->validSavedReview($review, $threatId)) {
            wp_send_json_error(['message' => __('This saved AI result is unavailable or has expired.', 'xerotact-shield-x-security')], 404);
        }

        /** @var array<string,mixed> $review */
        $freshness = $this->savedReviewFreshness($review);
        $saved = $this->savedReviewForModal($review);
        $this->audit('info', 'ai.saved_review_viewed', [
            'provider' => (string) ($saved['provider'] ?? ''),
            'model' => (string) ($saved['model'] ?? ''),
            'threat_id' => $threatId,
            'task' => (string) ($saved['task'] ?? ''),
            'task_version' => (string) ($saved['task_version'] ?? ''),
            'stale' => !empty($freshness['stale']),
        ]);

        wp_send_json_success([
            'review' => $saved,
            'saved' => true,
            'local' => true,
            'stale' => !empty($freshness['stale']),
            'stale_message' => (string) ($freshness['message'] ?? ''),
            'remediation' => [
                'kind' => 'manual',
                'description' => __('This is a saved advisory result. SHIELD-X will not offer a historical AI result as a one-click remediation action.', 'xerotact-shield-x-security'),
            ],
        ]);
    }

    public function recordSavedReviewExportAjax(): void
    {
        if (!$this->validModalAjaxRequest()) {
            wp_send_json_error(['message' => __('You are not allowed to export this saved AI result.', 'xerotact-shield-x-security')], 403);
        }

        $threatId = $this->postedRaw('threat_id', 128);
        $format = $this->postedRaw('format', 16);
        if (!in_array($format, ['markdown', 'html', 'pdf'], true)) {
            wp_send_json_error(['message' => __('Choose a supported local export format.', 'xerotact-shield-x-security')], 400);
        }
        $review = AiReviewRepository::fromWordPress()->latestForThreat($threatId);
        if (!$this->validSavedReview($review, $threatId)) {
            wp_send_json_error(['message' => __('This saved AI result is unavailable or has expired.', 'xerotact-shield-x-security')], 404);
        }

        /** @var array<string,mixed> $review */
        $this->audit('info', 'ai.saved_review_exported', [
            'provider' => (string) ($review['provider'] ?? ''),
            'model' => (string) ($review['model'] ?? ''),
            'threat_id' => $threatId,
            'task' => (string) ($review['task'] ?? ''),
            'task_version' => (string) ($review['task_version'] ?? ''),
            'format' => $format,
        ]);

        wp_send_json_success(['recorded' => true]);
    }

    /**
     * @return array<string,mixed>
     */
    private function reviewContext(string $threatId, string $expectedHash = '', bool $analysisOnly = false, string $modelOverride = ''): array
    {
        $settings = AiSettings::fromWordPress();
        if (!$settings->connected()) {
            return ['ok' => false, 'message' => __('Connect OpenRouter before requesting an AI review.', 'xerotact-shield-x-security')];
        }
        $model = null;
        if ($modelOverride !== '') {
            $model = $this->modelById($modelOverride, $this->cachedModels());
            if ($model === null) {
                return [
                    'ok' => false,
                    'error_code' => 'model_override_invalid',
                    'message' => __('The selected retry model is no longer in the compatible model catalogue. Refresh models and try again.', 'xerotact-shield-x-security'),
                ];
            }
            $settings = $settings->forRequestModel((string) $model['id'], (string) $model['name'], $model);
        } else {
            $model = $this->configuredModel($settings);
        }
        if ($model === null) {
            return ['ok' => false, 'message' => $this->modelConfigurationMessage($settings)];
        }
        $task = $this->task('scanner_file_triage');
        if ($task === null) {
            return ['ok' => false, 'message' => __('The AI review task is unavailable. Disable and re-enable the extension, then try again.', 'xerotact-shield-x-security')];
        }
        $prepared = $task->prepare([
            'threat_id' => $threatId,
            'model_context_length' => (int) $model['context_length'],
            'expected_file_hash' => $expectedHash,
            'analysis_only' => $analysisOnly,
        ]);
        if (empty($prepared['ok'])) {
            return [
                'ok' => false,
                'error_code' => (string) ($prepared['error_code'] ?? 'file_unavailable'),
                'message' => (string) ($prepared['message'] ?? __('This file cannot be reviewed with AI.', 'xerotact-shield-x-security')),
            ];
        }

        return ['ok' => true, 'settings' => $settings, 'model' => $model, 'task' => $task, 'prepared' => $prepared];
    }

    /**
     * @return array<string,mixed>
     */
    private function databaseReviewContext(string $threatId, string $expectedHash = ''): array
    {
        $settings = AiSettings::fromWordPress();
        if (!$settings->connected()) {
            return ['ok' => false, 'message' => __('Connect OpenRouter before requesting an AI review.', 'xerotact-shield-x-security')];
        }
        $model = $this->configuredModel($settings);
        if ($model === null) {
            return ['ok' => false, 'message' => $this->modelConfigurationMessage($settings)];
        }
        $task = $this->task('database_finding_triage');
        if ($task === null) {
            return ['ok' => false, 'message' => __('The AI review task is unavailable. Disable and re-enable the extension, then try again.', 'xerotact-shield-x-security')];
        }
        $prepared = $task->prepare([
            'threat_id' => $threatId,
            'model_context_length' => (int) $model['context_length'],
            'expected_review_hash' => $expectedHash,
        ]);
        if (empty($prepared['ok'])) {
            return [
                'ok' => false,
                'error_code' => (string) ($prepared['error_code'] ?? 'database_unavailable'),
                'message' => (string) ($prepared['message'] ?? __('This database finding cannot be reviewed with AI.', 'xerotact-shield-x-security')),
            ];
        }

        return ['ok' => true, 'settings' => $settings, 'model' => $model, 'task' => $task, 'prepared' => $prepared];
    }

    /**
     * @return array<string,mixed>
     */
    private function shadowReviewContext(string $path, string $expectedHash = ''): array
    {
        $settings = AiSettings::fromWordPress();
        if (!$settings->connected()) {
            return ['ok' => false, 'message' => __('Connect OpenRouter before requesting an AI review.', 'xerotact-shield-x-security')];
        }
        $model = $this->configuredModel($settings);
        if ($model === null) {
            return ['ok' => false, 'message' => $this->modelConfigurationMessage($settings)];
        }
        $task = $this->task('shadow_copy_change_triage');
        if ($task === null) {
            return ['ok' => false, 'message' => __('The AI review task is unavailable. Disable and re-enable the extension, then try again.', 'xerotact-shield-x-security')];
        }
        $prepared = $task->prepare([
            'path' => $path,
            'model_context_length' => (int) $model['context_length'],
            'expected_diff_hash' => $expectedHash,
        ]);
        if (empty($prepared['ok'])) {
            return [
                'ok' => false,
                'error_code' => (string) ($prepared['error_code'] ?? 'shadow_unavailable'),
                'message' => (string) ($prepared['message'] ?? __('This Shadow Copy change cannot be reviewed with AI.', 'xerotact-shield-x-security')),
            ];
        }

        return ['ok' => true, 'settings' => $settings, 'model' => $model, 'task' => $task, 'prepared' => $prepared];
    }

    /**
     * @return array<string,mixed>
     */
    private function operationalReviewContext(string $caseKind, string $caseId, string $expectedHash = ''): array
    {
        $settings = AiSettings::fromWordPress();
        if (!$settings->connected()) {
            return ['ok' => false, 'message' => __('Connect OpenRouter before requesting an AI review.', 'xerotact-shield-x-security')];
        }
        $model = $this->configuredModel($settings);
        if ($model === null) {
            return ['ok' => false, 'message' => $this->modelConfigurationMessage($settings)];
        }
        $task = $this->task('operational_incident_triage');
        if ($task === null) {
            return ['ok' => false, 'message' => __('The AI review task is unavailable. Disable and re-enable the extension, then try again.', 'xerotact-shield-x-security')];
        }
        $prepared = $task->prepare([
            'case_kind' => $caseKind,
            'case_id' => $caseId,
            'model_context_length' => (int) $model['context_length'],
            'expected_review_hash' => $expectedHash,
        ]);
        if (empty($prepared['ok'])) {
            return [
                'ok' => false,
                'error_code' => (string) ($prepared['error_code'] ?? 'operational_unavailable'),
                'message' => (string) ($prepared['message'] ?? __('This operational evidence cannot be reviewed with AI.', 'xerotact-shield-x-security')),
            ];
        }

        return ['ok' => true, 'settings' => $settings, 'model' => $model, 'task' => $task, 'prepared' => $prepared];
    }

    /**
     * @return array<string,mixed>
     */
    private function wafIncidentReviewContext(string $eventId, string $expectedHash = ''): array
    {
        $settings = AiSettings::fromWordPress();
        if (!$settings->connected()) {
            return ['ok' => false, 'message' => __('Connect OpenRouter before requesting an AI review.', 'xerotact-shield-x-security')];
        }
        $model = $this->configuredModel($settings);
        if ($model === null) {
            return ['ok' => false, 'message' => $this->modelConfigurationMessage($settings)];
        }
        $task = $this->task('waf_incident_triage');
        if ($task === null) {
            return ['ok' => false, 'message' => __('The AI review task is unavailable. Disable and re-enable the extension, then try again.', 'xerotact-shield-x-security')];
        }
        $prepared = $task->prepare([
            'event_id' => $eventId,
            'model_context_length' => (int) $model['context_length'],
            'expected_review_hash' => $expectedHash,
        ]);
        if (empty($prepared['ok'])) {
            return [
                'ok' => false,
                'error_code' => (string) ($prepared['error_code'] ?? 'waf_incident_unavailable'),
                'message' => (string) ($prepared['message'] ?? __('This WAF event cannot be reviewed with AI.', 'xerotact-shield-x-security')),
            ];
        }

        return ['ok' => true, 'settings' => $settings, 'model' => $model, 'task' => $task, 'prepared' => $prepared];
    }

    /**
     * @return array<string,mixed>
     */
    private function vulnerabilityPriorityReviewContext(string $expectedHash = ''): array
    {
        $settings = AiSettings::fromWordPress();
        if (!$settings->connected()) {
            return ['ok' => false, 'message' => __('Connect OpenRouter before requesting an AI review.', 'xerotact-shield-x-security')];
        }
        $model = $this->configuredModel($settings);
        if ($model === null) {
            return ['ok' => false, 'message' => $this->modelConfigurationMessage($settings)];
        }
        $task = $this->task('vulnerability_prioritization');
        if ($task === null) {
            return ['ok' => false, 'message' => __('The AI review task is unavailable. Disable and re-enable the extension, then try again.', 'xerotact-shield-x-security')];
        }
        $prepared = $task->prepare([
            'model_context_length' => (int) $model['context_length'],
            'expected_review_hash' => $expectedHash,
        ]);
        if (empty($prepared['ok'])) {
            return [
                'ok' => false,
                'error_code' => (string) ($prepared['error_code'] ?? 'vulnerability_priorities_unavailable'),
                'message' => (string) ($prepared['message'] ?? __('The current vulnerability findings cannot be reviewed with AI.', 'xerotact-shield-x-security')),
            ];
        }

        return ['ok' => true, 'settings' => $settings, 'model' => $model, 'task' => $task, 'prepared' => $prepared];
    }

    /**
     * @return array<string,mixed>
     */
    private function securityReportContext(string $audience, string $expectedHash = ''): array
    {
        $settings = AiSettings::fromWordPress();
        if (!$settings->connected()) {
            return ['ok' => false, 'message' => __('Connect OpenRouter before requesting an AI report.', 'xerotact-shield-x-security')];
        }
        $model = $this->configuredModel($settings);
        if ($model === null) {
            return ['ok' => false, 'message' => $this->modelConfigurationMessage($settings)];
        }
        $task = $this->task('security_report');
        if ($task === null) {
            return ['ok' => false, 'message' => __('The AI report task is unavailable. Disable and re-enable the extension, then try again.', 'xerotact-shield-x-security')];
        }
        $prepared = $task->prepare([
            'audience' => $audience,
            'model_context_length' => (int) $model['context_length'],
            'expected_review_hash' => $expectedHash,
        ]);
        if (empty($prepared['ok'])) {
            return [
                'ok' => false,
                'error_code' => (string) ($prepared['error_code'] ?? 'security_report_unavailable'),
                'message' => (string) ($prepared['message'] ?? __('This security report cannot be prepared.', 'xerotact-shield-x-security')),
            ];
        }

        return ['ok' => true, 'settings' => $settings, 'model' => $model, 'task' => $task, 'prepared' => $prepared];
    }

    /**
     * @return array<string,mixed>
     */
    private function executeFileReview(string $threatId, string $expectedHash = '', bool $analysisOnly = false, string $modelOverride = '', bool $allowNonPrivateRouting = false): array
    {
        $context = $this->reviewContext($threatId, $expectedHash, $analysisOnly, $modelOverride);
        if (empty($context['ok'])) {
            $this->audit('warning', 'ai.review_failed', [
                'provider' => 'openrouter',
                'threat_id' => $threatId,
                'error_code' => (string) ($context['error_code'] ?? 'review_unavailable'),
            ]);

            return $context;
        }

        /** @var AiSettings $settings */
        $settings = $context['settings'];
        /** @var AiTaskInterface $task */
        $task = $context['task'];
        /** @var array<string,mixed> $model */
        $model = $context['model'];
        /** @var array<string,mixed> $preview */
        $preview = $context['prepared'];
        $audit = [
            'provider' => 'openrouter',
            'model' => $settings->model(),
            'threat_id' => $threatId,
            'file_hash' => (string) ($preview['sha256'] ?? ''),
            'task' => $task->id(),
            'task_version' => $task->version(),
            'review_mode' => $analysisOnly ? 'analysis_only' : 'analysis_and_remediation',
            'routing_policy' => $allowNonPrivateRouting ? 'administrator_exception' : 'private',
        ];
        $this->audit('info', 'ai.review_requested', $audit);

        $gateway = new AiGateway(new OpenRouterProvider());
        $result = $gateway->execute($task, $settings, [
            'threat_id' => $threatId,
            'model_context_length' => (int) $model['context_length'],
            'expected_file_hash' => $expectedHash,
            'analysis_only' => $analysisOnly,
            'allow_non_private_routing' => $allowNonPrivateRouting,
        ]);
        $prepared = isset($result['prepared']) && is_array($result['prepared']) ? $result['prepared'] : $preview;
        $audit['file_hash'] = (string) ($prepared['sha256'] ?? '');
        if (empty($result['ok'])) {
            $audit['error_code'] = (string) ($result['error_code'] ?? 'review_failed');
            $this->audit('warning', 'ai.review_failed', $audit);

            return $this->gatewayFailure($result, __('SHIELD-X could not complete this AI review.', 'xerotact-shield-x-security'));
        }
        if (!empty($prepared['analysis_only']) && isset($result['data']) && is_array($result['data'])) {
            $result['data']['cleaned_file_content'] = '';
            $result['data']['recommended_remediation'] = 'manual_review';
        } elseif (empty($prepared['can_propose_replacement']) && isset($result['data']) && is_array($result['data'])) {
            $result['data']['cleaned_file_content'] = '';
            if ((string) ($result['data']['recommended_remediation'] ?? '') === 'replace_file') {
                $result['data']['recommended_remediation'] = 'manual_review';
            }
        }

        $review = [
            'threat_id' => $threatId,
            'relative_path' => (string) $prepared['path'],
            'file_hash' => (string) $prepared['sha256'],
            'file_size' => (int) $prepared['size'],
            'task' => $task->id(),
            'task_version' => $task->version(),
            'model' => $settings->model(),
            'model_name' => $settings->modelName(),
            'provider' => 'openrouter',
            'routing_policy' => $allowNonPrivateRouting ? 'administrator_exception' : 'private',
            'administrator_id' => $this->currentUserId(),
            'usage' => (array) ($result['usage'] ?? []),
            'created_at' => gmdate('c'),
            'result' => (array) $result['data'],
        ];
        $saved = AiReviewRepository::fromWordPress()->save($review);
        $audit['verdict'] = (string) ($review['result']['verdict'] ?? '');
        $audit['confidence'] = (int) ($review['result']['confidence'] ?? 0);
        $audit['usage'] = (array) $review['usage'];
        $audit['saved'] = $saved;
        $this->audit('info', 'ai.review_completed', $audit);

        return ['ok' => true, 'saved' => $saved, 'review' => $review];
    }

    /**
     * @return array<string,mixed>
     */
    private function executeDatabaseReview(string $threatId, string $expectedHash = ''): array
    {
        $context = $this->databaseReviewContext($threatId, $expectedHash);
        if (empty($context['ok'])) {
            $this->audit('warning', 'ai.database_review_failed', [
                'provider' => 'openrouter',
                'threat_id' => $threatId,
                'error_code' => (string) ($context['error_code'] ?? 'review_unavailable'),
            ]);

            return $context;
        }

        /** @var AiSettings $settings */
        $settings = $context['settings'];
        /** @var AiTaskInterface $task */
        $task = $context['task'];
        /** @var array<string,mixed> $model */
        $model = $context['model'];
        /** @var array<string,mixed> $preview */
        $preview = $context['prepared'];
        $audit = [
            'provider' => 'openrouter',
            'model' => $settings->model(),
            'threat_id' => $threatId,
            'review_hash' => (string) ($preview['review_hash'] ?? ''),
            'preview_bytes' => (int) ($preview['preview_bytes'] ?? 0),
            'task' => $task->id(),
            'task_version' => $task->version(),
        ];
        $this->audit('info', 'ai.database_review_requested', $audit);

        $gateway = new AiGateway(new OpenRouterProvider());
        $result = $gateway->execute($task, $settings, [
            'threat_id' => $threatId,
            'model_context_length' => (int) $model['context_length'],
            'expected_review_hash' => $expectedHash,
        ]);
        $prepared = isset($result['prepared']) && is_array($result['prepared']) ? $result['prepared'] : $preview;
        $audit['review_hash'] = (string) ($prepared['review_hash'] ?? '');
        $audit['preview_bytes'] = (int) ($prepared['preview_bytes'] ?? 0);
        if (empty($result['ok'])) {
            $audit['error_code'] = (string) ($result['error_code'] ?? 'review_failed');
            $this->audit('warning', 'ai.database_review_failed', $audit);

            return $this->gatewayFailure($result, __('SHIELD-X could not complete this AI review.', 'xerotact-shield-x-security'));
        }

        $review = [
            'threat_id' => $threatId,
            'relative_path' => (string) ($prepared['path'] ?? ''),
            'review_hash' => (string) ($prepared['review_hash'] ?? ''),
            'preview_bytes' => (int) ($prepared['preview_bytes'] ?? 0),
            'task' => $task->id(),
            'task_version' => $task->version(),
            'model' => $settings->model(),
            'model_name' => $settings->modelName(),
            'provider' => 'openrouter',
            'administrator_id' => $this->currentUserId(),
            'usage' => (array) ($result['usage'] ?? []),
            'created_at' => gmdate('c'),
            'result' => (array) $result['data'],
        ];
        $saved = AiReviewRepository::fromWordPress()->save($review);
        $audit['verdict'] = (string) ($review['result']['verdict'] ?? '');
        $audit['confidence'] = (int) ($review['result']['confidence'] ?? 0);
        $audit['usage'] = (array) $review['usage'];
        $audit['saved'] = $saved;
        $this->audit('info', 'ai.database_review_completed', $audit);

        return ['ok' => true, 'saved' => $saved, 'review' => $review];
    }

    /**
     * @return array<string,mixed>
     */
    private function executeShadowReview(string $path, string $expectedHash = ''): array
    {
        $context = $this->shadowReviewContext($path, $expectedHash);
        if (empty($context['ok'])) {
            $this->audit('warning', 'ai.shadow_review_failed', [
                'provider' => 'openrouter',
                'relative_path' => $path,
                'error_code' => (string) ($context['error_code'] ?? 'review_unavailable'),
            ]);

            return $context;
        }

        /** @var AiSettings $settings */
        $settings = $context['settings'];
        /** @var AiTaskInterface $task */
        $task = $context['task'];
        /** @var array<string,mixed> $model */
        $model = $context['model'];
        /** @var array<string,mixed> $preview */
        $preview = $context['prepared'];
        $reviewId = $this->shadowReviewId((string) ($preview['path'] ?? $path));
        $audit = [
            'provider' => 'openrouter',
            'model' => $settings->model(),
            'relative_path' => (string) ($preview['path'] ?? ''),
            'diff_hash' => (string) ($preview['diff_hash'] ?? ''),
            'diff_bytes' => (int) ($preview['diff_bytes'] ?? 0),
            'task' => $task->id(),
            'task_version' => $task->version(),
        ];
        $this->audit('info', 'ai.shadow_review_requested', $audit);

        $gateway = new AiGateway(new OpenRouterProvider());
        $result = $gateway->execute($task, $settings, [
            'path' => (string) ($preview['path'] ?? $path),
            'model_context_length' => (int) $model['context_length'],
            'expected_diff_hash' => $expectedHash,
        ]);
        $prepared = isset($result['prepared']) && is_array($result['prepared']) ? $result['prepared'] : $preview;
        $audit['relative_path'] = (string) ($prepared['path'] ?? '');
        $audit['diff_hash'] = (string) ($prepared['diff_hash'] ?? '');
        $audit['diff_bytes'] = (int) ($prepared['diff_bytes'] ?? 0);
        if (empty($result['ok'])) {
            $audit['error_code'] = (string) ($result['error_code'] ?? 'review_failed');
            $this->audit('warning', 'ai.shadow_review_failed', $audit);

            return $this->gatewayFailure($result, __('SHIELD-X could not complete this AI review.', 'xerotact-shield-x-security'));
        }

        $review = [
            'threat_id' => $reviewId,
            'relative_path' => (string) ($prepared['path'] ?? ''),
            'diff_hash' => (string) ($prepared['diff_hash'] ?? ''),
            'diff_bytes' => (int) ($prepared['diff_bytes'] ?? 0),
            'task' => $task->id(),
            'task_version' => $task->version(),
            'model' => $settings->model(),
            'model_name' => $settings->modelName(),
            'provider' => 'openrouter',
            'administrator_id' => $this->currentUserId(),
            'usage' => (array) ($result['usage'] ?? []),
            'created_at' => gmdate('c'),
            'result' => (array) $result['data'],
        ];
        $saved = AiReviewRepository::fromWordPress()->save($review);
        $audit['verdict'] = (string) ($review['result']['verdict'] ?? '');
        $audit['confidence'] = (int) ($review['result']['confidence'] ?? 0);
        $audit['usage'] = (array) $review['usage'];
        $audit['saved'] = $saved;
        $this->audit('info', 'ai.shadow_review_completed', $audit);

        return ['ok' => true, 'saved' => $saved, 'review' => $review];
    }

    /**
     * @return array<string,mixed>
     */
    private function executeOperationalReview(string $caseKind, string $caseId, string $expectedHash = ''): array
    {
        $context = $this->operationalReviewContext($caseKind, $caseId, $expectedHash);
        $reviewId = $this->operationalReviewId($caseKind, $caseId);
        if (empty($context['ok'])) {
            $this->audit('warning', 'ai.operational_review_failed', [
                'provider' => 'openrouter',
                'case_kind' => $caseKind,
                'case_id' => $caseId,
                'error_code' => (string) ($context['error_code'] ?? 'review_unavailable'),
            ]);

            return $context;
        }
        /** @var AiSettings $settings */
        $settings = $context['settings'];
        /** @var AiTaskInterface $task */
        $task = $context['task'];
        /** @var array<string,mixed> $model */
        $model = $context['model'];
        /** @var array<string,mixed> $preview */
        $preview = $context['prepared'];
        $audit = [
            'provider' => 'openrouter',
            'model' => $settings->model(),
            'case_kind' => (string) ($preview['case_kind'] ?? ''),
            'case_id' => (string) ($preview['case_id'] ?? ''),
            'review_hash' => (string) ($preview['review_hash'] ?? ''),
            'preview_bytes' => (int) ($preview['preview_bytes'] ?? 0),
            'task' => $task->id(),
            'task_version' => $task->version(),
        ];
        $this->audit('info', 'ai.operational_review_requested', $audit);

        $gateway = new AiGateway(new OpenRouterProvider());
        $result = $gateway->execute($task, $settings, [
            'case_kind' => (string) ($preview['case_kind'] ?? $caseKind),
            'case_id' => (string) ($preview['case_id'] ?? $caseId),
            'model_context_length' => (int) $model['context_length'],
            'expected_review_hash' => $expectedHash,
        ]);
        $prepared = isset($result['prepared']) && is_array($result['prepared']) ? $result['prepared'] : $preview;
        $audit['review_hash'] = (string) ($prepared['review_hash'] ?? '');
        $audit['preview_bytes'] = (int) ($prepared['preview_bytes'] ?? 0);
        if (empty($result['ok'])) {
            $audit['error_code'] = (string) ($result['error_code'] ?? 'review_failed');
            $this->audit('warning', 'ai.operational_review_failed', $audit);

            return $this->gatewayFailure($result, __('SHIELD-X could not complete this AI review.', 'xerotact-shield-x-security'));
        }

        $review = [
            'threat_id' => $reviewId,
            'relative_path' => (string) ($prepared['path'] ?? ''),
            'review_hash' => (string) ($prepared['review_hash'] ?? ''),
            'preview_bytes' => (int) ($prepared['preview_bytes'] ?? 0),
            'task' => $task->id(),
            'task_version' => $task->version(),
            'model' => $settings->model(),
            'model_name' => $settings->modelName(),
            'provider' => 'openrouter',
            'administrator_id' => $this->currentUserId(),
            'usage' => (array) ($result['usage'] ?? []),
            'created_at' => gmdate('c'),
            'result' => (array) $result['data'],
        ];
        $saved = AiReviewRepository::fromWordPress()->save($review);
        $audit['verdict'] = (string) ($review['result']['verdict'] ?? '');
        $audit['confidence'] = (int) ($review['result']['confidence'] ?? 0);
        $audit['usage'] = (array) $review['usage'];
        $audit['saved'] = $saved;
        $this->audit('info', 'ai.operational_review_completed', $audit);

        return ['ok' => true, 'saved' => $saved, 'review' => $review];
    }

    /**
     * @return array<string,mixed>
     */
    private function executeWafIncidentReview(string $eventId, string $expectedHash = ''): array
    {
        $context = $this->wafIncidentReviewContext($eventId, $expectedHash);
        $reviewId = $this->wafIncidentReviewId($eventId);
        if (empty($context['ok'])) {
            $this->audit('warning', 'ai.waf_incident_review_failed', [
                'provider' => 'openrouter',
                'event_id' => $eventId,
                'error_code' => (string) ($context['error_code'] ?? 'review_unavailable'),
            ]);

            return $context;
        }
        /** @var AiSettings $settings */
        $settings = $context['settings'];
        /** @var AiTaskInterface $task */
        $task = $context['task'];
        /** @var array<string,mixed> $model */
        $model = $context['model'];
        /** @var array<string,mixed> $preview */
        $preview = $context['prepared'];
        $audit = [
            'provider' => 'openrouter',
            'model' => $settings->model(),
            'event_id' => (string) ($preview['event_id'] ?? ''),
            'review_hash' => (string) ($preview['review_hash'] ?? ''),
            'preview_bytes' => (int) ($preview['preview_bytes'] ?? 0),
            'task' => $task->id(),
            'task_version' => $task->version(),
        ];
        $this->audit('info', 'ai.waf_incident_review_requested', $audit);

        $gateway = new AiGateway(new OpenRouterProvider());
        $result = $gateway->execute($task, $settings, [
            'event_id' => (string) ($preview['event_id'] ?? $eventId),
            'model_context_length' => (int) $model['context_length'],
            'expected_review_hash' => $expectedHash,
        ]);
        $prepared = isset($result['prepared']) && is_array($result['prepared']) ? $result['prepared'] : $preview;
        $audit['event_id'] = (string) ($prepared['event_id'] ?? '');
        $audit['review_hash'] = (string) ($prepared['review_hash'] ?? '');
        $audit['preview_bytes'] = (int) ($prepared['preview_bytes'] ?? 0);
        if (empty($result['ok'])) {
            $audit['error_code'] = (string) ($result['error_code'] ?? 'review_failed');
            $this->audit('warning', 'ai.waf_incident_review_failed', $audit);

            return $this->gatewayFailure($result, __('SHIELD-X could not complete this AI review.', 'xerotact-shield-x-security'));
        }

        $review = [
            'threat_id' => $reviewId,
            'relative_path' => (string) ($prepared['path'] ?? ''),
            'review_hash' => (string) ($prepared['review_hash'] ?? ''),
            'preview_bytes' => (int) ($prepared['preview_bytes'] ?? 0),
            'task' => $task->id(),
            'task_version' => $task->version(),
            'model' => $settings->model(),
            'model_name' => $settings->modelName(),
            'provider' => 'openrouter',
            'administrator_id' => $this->currentUserId(),
            'usage' => (array) ($result['usage'] ?? []),
            'created_at' => gmdate('c'),
            'result' => (array) $result['data'],
        ];
        $saved = AiReviewRepository::fromWordPress()->save($review);
        $audit['verdict'] = (string) ($review['result']['verdict'] ?? '');
        $audit['confidence'] = (int) ($review['result']['confidence'] ?? 0);
        $audit['usage'] = (array) $review['usage'];
        $audit['saved'] = $saved;
        $this->audit('info', 'ai.waf_incident_review_completed', $audit);

        return ['ok' => true, 'saved' => $saved, 'review' => $review];
    }

    /**
     * @return array<string,mixed>
     */
    private function executeVulnerabilityPriorityReview(string $expectedHash = ''): array
    {
        $context = $this->vulnerabilityPriorityReviewContext($expectedHash);
        $reviewId = $this->vulnerabilityPriorityReviewId();
        if (empty($context['ok'])) {
            $this->audit('warning', 'ai.vulnerability_priority_review_failed', [
                'provider' => 'openrouter',
                'error_code' => (string) ($context['error_code'] ?? 'review_unavailable'),
            ]);

            return $context;
        }
        /** @var AiSettings $settings */
        $settings = $context['settings'];
        /** @var AiTaskInterface $task */
        $task = $context['task'];
        /** @var array<string,mixed> $model */
        $model = $context['model'];
        /** @var array<string,mixed> $preview */
        $preview = $context['prepared'];
        $audit = [
            'provider' => 'openrouter',
            'model' => $settings->model(),
            'finding_count' => (int) ($preview['finding_count'] ?? 0),
            'review_hash' => (string) ($preview['review_hash'] ?? ''),
            'preview_bytes' => (int) ($preview['preview_bytes'] ?? 0),
            'task' => $task->id(),
            'task_version' => $task->version(),
        ];
        $this->audit('info', 'ai.vulnerability_priority_review_requested', $audit);

        $gateway = new AiGateway(new OpenRouterProvider());
        $result = $gateway->execute($task, $settings, [
            'model_context_length' => (int) $model['context_length'],
            'expected_review_hash' => $expectedHash,
        ]);
        $prepared = isset($result['prepared']) && is_array($result['prepared']) ? $result['prepared'] : $preview;
        $audit['finding_count'] = (int) ($prepared['finding_count'] ?? 0);
        $audit['review_hash'] = (string) ($prepared['review_hash'] ?? '');
        $audit['preview_bytes'] = (int) ($prepared['preview_bytes'] ?? 0);
        if (empty($result['ok'])) {
            $audit['error_code'] = (string) ($result['error_code'] ?? 'review_failed');
            $this->audit('warning', 'ai.vulnerability_priority_review_failed', $audit);

            return $this->gatewayFailure($result, __('SHIELD-X could not complete this AI review.', 'xerotact-shield-x-security'));
        }

        $review = [
            'threat_id' => $reviewId,
            'relative_path' => (string) ($prepared['path'] ?? ''),
            'review_hash' => (string) ($prepared['review_hash'] ?? ''),
            'preview_bytes' => (int) ($prepared['preview_bytes'] ?? 0),
            'task' => $task->id(),
            'task_version' => $task->version(),
            'model' => $settings->model(),
            'model_name' => $settings->modelName(),
            'provider' => 'openrouter',
            'administrator_id' => $this->currentUserId(),
            'usage' => (array) ($result['usage'] ?? []),
            'created_at' => gmdate('c'),
            'result' => (array) $result['data'],
        ];
        $saved = AiReviewRepository::fromWordPress()->save($review);
        $audit['verdict'] = (string) ($review['result']['verdict'] ?? '');
        $audit['confidence'] = (int) ($review['result']['confidence'] ?? 0);
        $audit['usage'] = (array) $review['usage'];
        $audit['saved'] = $saved;
        $this->audit('info', 'ai.vulnerability_priority_review_completed', $audit);

        return ['ok' => true, 'saved' => $saved, 'review' => $review];
    }

    /**
     * @return array<string,mixed>
     */
    private function executeSecurityReport(string $audience, string $expectedHash = ''): array
    {
        $context = $this->securityReportContext($audience, $expectedHash);
        $reviewId = $this->securityReportReviewId($audience);
        if (empty($context['ok'])) {
            $this->audit('warning', 'ai.security_report_failed', [
                'provider' => 'openrouter',
                'audience' => $audience,
                'error_code' => (string) ($context['error_code'] ?? 'report_unavailable'),
            ]);

            return $context;
        }
        /** @var AiSettings $settings */
        $settings = $context['settings'];
        /** @var AiTaskInterface $task */
        $task = $context['task'];
        /** @var array<string,mixed> $model */
        $model = $context['model'];
        /** @var array<string,mixed> $preview */
        $preview = $context['prepared'];
        $audit = [
            'provider' => 'openrouter',
            'model' => $settings->model(),
            'audience' => (string) ($preview['audience'] ?? $audience),
            'review_hash' => (string) ($preview['review_hash'] ?? ''),
            'preview_bytes' => (int) ($preview['preview_bytes'] ?? 0),
            'task' => $task->id(),
            'task_version' => $task->version(),
        ];
        $this->audit('info', 'ai.security_report_requested', $audit);

        $gateway = new AiGateway(new OpenRouterProvider());
        $result = $gateway->execute($task, $settings, [
            'audience' => (string) ($preview['audience'] ?? $audience),
            'model_context_length' => (int) $model['context_length'],
            'expected_review_hash' => $expectedHash,
        ]);
        $prepared = isset($result['prepared']) && is_array($result['prepared']) ? $result['prepared'] : $preview;
        $audit['audience'] = (string) ($prepared['audience'] ?? $audience);
        $audit['review_hash'] = (string) ($prepared['review_hash'] ?? '');
        $audit['preview_bytes'] = (int) ($prepared['preview_bytes'] ?? 0);
        if (empty($result['ok'])) {
            $audit['error_code'] = (string) ($result['error_code'] ?? 'report_failed');
            $this->audit('warning', 'ai.security_report_failed', $audit);

            return $this->gatewayFailure($result, __('SHIELD-X could not complete this AI report.', 'xerotact-shield-x-security'));
        }

        $review = [
            'threat_id' => $reviewId,
            'relative_path' => (string) ($prepared['path'] ?? ''),
            'review_hash' => (string) ($prepared['review_hash'] ?? ''),
            'preview_bytes' => (int) ($prepared['preview_bytes'] ?? 0),
            'task' => $task->id(),
            'task_version' => $task->version(),
            'model' => $settings->model(),
            'model_name' => $settings->modelName(),
            'provider' => 'openrouter',
            'administrator_id' => $this->currentUserId(),
            'usage' => (array) ($result['usage'] ?? []),
            'created_at' => gmdate('c'),
            'result' => (array) $result['data'],
        ];
        $saved = AiReviewRepository::fromWordPress()->save($review);
        $audit['verdict'] = (string) ($review['result']['verdict'] ?? '');
        $audit['confidence'] = (int) ($review['result']['confidence'] ?? 0);
        $audit['usage'] = (array) $review['usage'];
        $audit['saved'] = $saved;
        $this->audit('info', 'ai.security_report_completed', $audit);

        return ['ok' => true, 'saved' => $saved, 'review' => $review];
    }

    /**
     * @param array<string,mixed> $review
     * @return array<string,mixed>
     */
    private function modalRemediation(array $review): array
    {
        $threatId = (string) ($review['threat_id'] ?? '');
        $hash = (string) ($review['file_hash'] ?? '');
        $path = (string) ($review['relative_path'] ?? '');
        $result = isset($review['result']) && is_array($review['result']) ? $review['result'] : [];
        $recommendation = (string) ($result['recommended_remediation'] ?? 'manual_review');
        if ($threatId === '' || !preg_match('/^[a-f0-9]{64}$/', $hash) || $path === '') {
            return ['kind' => 'manual'];
        }

        $protected = ScannerRemediation::isProtectedQuarantinePath($path);
        if ($recommendation === 'official_repair' || (($recommendation === 'quarantine' || $recommendation === 'replace_file') && $protected)) {
            return [
                'kind' => 'link',
                'label' => __('Open official comparison / repair', 'xerotact-shield-x-security'),
                'description' => __('This protected file is not eligible for quarantine. Compare it with the official source and repair it through the existing scanner workflow.', 'xerotact-shield-x-security'),
                'url' => $this->officialComparisonUrl($path),
            ];
        }

        $fields = ['threat_id' => $threatId, 'expected_file_hash' => $hash];
        $nonceAction = '';
        $label = '';
        $description = '';
        if ($recommendation === 'replace_file') {
            $candidate = $this->replacementCandidate($review);
            if ($candidate === '') {
                return ['kind' => 'manual'];
            }
            $fields['action'] = 'shieldx_ai_replace_scanned_file';
            $fields['candidate_hash'] = hash('sha256', $candidate);
            $fields['confirm_cleanup_replacement'] = 'yes';
            $nonceAction = 'shieldx_ai_replace_scanned_file';
            $label = __('Replace with proposed cleaned file', 'xerotact-shield-x-security');
            $description = __('Replace this non-protected file with the complete AI proposal shown above. SHIELD-X creates a restore point first, then verifies the reviewed file and replacement hashes again.', 'xerotact-shield-x-security');
        } elseif ($recommendation === 'quarantine') {
            $fields['action'] = 'shieldx_quarantine_scan_issue';
            $nonceAction = 'shieldx_quarantine_scan_issue';
            $label = __('Quarantine file', 'xerotact-shield-x-security');
            $description = __('Move the current file into SHIELD-X quarantine after creating a restore point.', 'xerotact-shield-x-security');
        } elseif ($recommendation === 'trust_hash') {
            $fields['action'] = 'shieldx_trust_scanner_file';
            $fields['file_path'] = $path;
            $nonceAction = 'shieldx_trust_scanner_file';
            $label = __('Trust current file hash', 'xerotact-shield-x-security');
            $description = __('Trust only this reviewed file hash. A changed file will be scanned again.', 'xerotact-shield-x-security');
        } elseif ($recommendation === 'ignore_once') {
            $fields['action'] = 'shieldx_ignore_scan_issue';
            $fields['ignore_scope'] = 'once';
            $nonceAction = 'shieldx_ignore_scan_issue';
            $label = __('Ignore this finding once', 'xerotact-shield-x-security');
            $description = __('Dismiss only this current finding. Future scans can raise it again.', 'xerotact-shield-x-security');
        }
        if ($nonceAction === '' || $label === '') {
            return ['kind' => 'manual'];
        }

        return [
            'kind' => 'form',
            'label' => $label,
            'description' => $description,
            'confirmation' => sprintf(__('Apply “%s” to the exact file hash reviewed by AI?', 'xerotact-shield-x-security'), $label),
            'fields' => $fields,
            'nonce' => function_exists('wp_create_nonce') ? (string) wp_create_nonce($nonceAction) : '',
        ];
    }

    /**
     * @param array<string,mixed> $review
     * @return array<string,mixed>
     */
    private function shadowModalRemediation(array $review): array
    {
        $path = (string) ($review['relative_path'] ?? '');
        $diffHash = strtolower((string) ($review['diff_hash'] ?? ''));
        $result = isset($review['result']) && is_array($review['result']) ? $review['result'] : [];
        if ($path === '' || !$this->validHash($diffHash) || (string) ($result['verdict'] ?? '') !== 'likely_false_positive') {
            return [
                'kind' => 'manual',
                'description' => __('AI cannot confirm a Shadow Copy change automatically. Use the existing separately confirmed Shadow Copy controls after evaluating this advisory result.', 'xerotact-shield-x-security'),
            ];
        }

        return [
            'kind' => 'form',
            'label' => __('Confirm current', 'xerotact-shield-x-security'),
            'description' => __('This advisory classifies the exact reviewed comparison as likely safe. Confirming it updates the trusted Shadow Copy only after SHIELD-X verifies the comparison and reviewed digest again.', 'xerotact-shield-x-security'),
            'fields' => [
                'action' => 'shieldx_ai_confirm_shadow_current',
                'path' => $path,
                'expected_diff_hash' => $diffHash,
            ],
            'nonce' => function_exists('wp_create_nonce') ? (string) wp_create_nonce('shieldx_ai_confirm_shadow_current') : '',
            'confirmation' => __('Confirm the current file as the new trusted Shadow Copy? SHIELD-X will verify that the reviewed comparison has not changed first.', 'xerotact-shield-x-security'),
        ];
    }

    /** @param array<string,mixed> $review */
    private function replacementCandidate(array $review): string
    {
        $result = isset($review['result']) && is_array($review['result']) ? $review['result'] : [];
        $candidate = isset($result['cleaned_file_content']) && is_string($result['cleaned_file_content']) ? $result['cleaned_file_content'] : '';
        // A complete, authenticated model response may be any size. The
        // remediation path still verifies the reviewed file hash, UTF-8
        // validity, and the atomic write before applying it.
        if ((string) ($result['recommended_remediation'] ?? '') !== 'replace_file' || $candidate === '' || strpos($candidate, "\0") !== false || preg_match('//u', $candidate) !== 1) {
            return '';
        }

        return $candidate;
    }

    private function validHash(string $hash): bool
    {
        return preg_match('/^[a-f0-9]{64}$/', $hash) === 1;
    }

    /** @param array<string,mixed> $manifest */
    public function uninstall(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) !== self::ID) {
            return;
        }
        AiSettings::disconnect();
        if (function_exists('delete_transient')) {
            delete_transient(self::MODELS_CACHE_KEY);
            delete_transient(self::USAGE_CACHE_KEY);
        }
        AiReviewRepository::fromWordPress()->remove();
    }

    /**
     * @param string $threatId
     * @param array<int,array<string,mixed>> $models
     */
    private function renderFileReview(string $threatId, AiSettings $settings, array $models): void
    {
        $model = $this->modelById($settings->model(), $models);
        $task = $this->task('scanner_file_triage');
        $review = AiReviewRepository::fromWordPress()->latestForThreat($threatId);
        $prepared = $model === null ? ['ok' => false, 'message' => __('Select a compatible model before opening an AI file review.', 'xerotact-shield-x-security')] : ($task === null ? ['ok' => false, 'message' => __('The AI review task is unavailable. Disable and re-enable the extension, then try again.', 'xerotact-shield-x-security')] : $task->prepare([
            'threat_id' => $threatId,
            'model_context_length' => (int) $model['context_length'],
        ]));
        ?>
        <h2><?php echo $this->escHtml(__('Flagged-file AI review', 'xerotact-shield-x-security')); ?></h2>
        <?php if (!$settings->connected() || $model === null) : ?>
            <p class="notice notice-warning inline"><span><?php echo $this->escHtml(__('Connect OpenRouter and choose a compatible model to enable this manual review.', 'xerotact-shield-x-security')); ?></span></p>
            <?php return; ?>
        <?php endif; ?>
        <?php if (empty($prepared['ok'])) : ?>
            <?php if (is_array($review)) : ?>
                <?php $this->renderStoredReview($review, ['sha256' => '', 'path' => '']); ?>
            <?php endif; ?>
            <p class="notice notice-warning inline"><span><?php echo $this->escHtml((string) ($prepared['message'] ?? __('This file cannot be reviewed with AI.', 'xerotact-shield-x-security'))); ?></span></p>
            <?php return; ?>
        <?php endif; ?>
        <?php if (is_array($review)) : ?>
            <?php $this->renderStoredReview($review, $prepared); ?>
        <?php endif; ?>
        <h3><?php echo $this->escHtml(__('Exact transmission preview', 'xerotact-shield-x-security')); ?></h3>
        <p><?php echo $this->escHtml(__('The complete file below, its relative path, SHA-256, size, and active scanner evidence will be sent to OpenRouter and its routed model provider. It is not redacted and no partial oversized file is sent.', 'xerotact-shield-x-security')); ?></p>
        <dl class="shieldx-detail-list shieldx-detail-list--compact">
            <dt><?php echo $this->escHtml(__('Relative path', 'xerotact-shield-x-security')); ?></dt><dd><code><?php echo $this->escHtml((string) $prepared['path']); ?></code></dd>
            <dt><?php echo $this->escHtml(__('SHA-256', 'xerotact-shield-x-security')); ?></dt><dd><code><?php echo $this->escHtml((string) $prepared['sha256']); ?></code></dd>
            <dt><?php echo $this->escHtml(__('Size', 'xerotact-shield-x-security')); ?></dt><dd><?php echo $this->escHtml((string) $prepared['size'] . ' bytes'); ?></dd>
            <dt><?php echo $this->escHtml(__('Selected model', 'xerotact-shield-x-security')); ?></dt><dd><code><?php echo $this->escHtml((string) $model['id']); ?></code></dd>
        </dl>
        <textarea readonly rows="18" class="large-text code" aria-label="<?php echo $this->escAttr(__('Exact file content that will be transmitted', 'xerotact-shield-x-security')); ?>"><?php echo $this->escHtml((string) $prepared['content']); ?></textarea>
        <form method="post" action="<?php echo $this->escAttr($this->adminUrl('admin-post.php')); ?>">
            <input type="hidden" name="action" value="shieldx_ai_analyze_file">
            <input type="hidden" name="threat_id" value="<?php echo $this->escAttr($threatId); ?>">
            <input type="hidden" name="expected_file_hash" value="<?php echo $this->escAttr((string) $prepared['sha256']); ?>">
            <?php $this->nonceField('shieldx_ai_analyze_file'); ?>
            <p><label><input type="checkbox" name="confirm_full_file_transmission" value="yes" required> <?php echo $this->escHtml(__('I understand that SHIELD-X will transmit this complete, unredacted file to OpenRouter and its routed model provider for advisory analysis.', 'xerotact-shield-x-security')); ?></label></p>
            <p><button type="submit" class="button button-primary"><?php echo $this->escHtml(__('Request AI review', 'xerotact-shield-x-security')); ?></button></p>
        </form>
        <?php
    }

    /**
     * @param array<int,array<string,mixed>> $models
     */
    private function renderDatabaseReview(string $threatId, AiSettings $settings, array $models): void
    {
        $model = $this->modelById($settings->model(), $models);
        $task = $this->task('database_finding_triage');
        $stored = AiReviewRepository::fromWordPress()->latestForThreat($threatId);
        $review = is_array($stored) && (string) ($stored['task'] ?? '') === 'database_finding_triage' ? $stored : null;
        $prepared = $model === null ? ['ok' => false, 'message' => __('Select a compatible model before opening an AI database review.', 'xerotact-shield-x-security')] : ($task === null ? ['ok' => false, 'message' => __('The AI review task is unavailable. Disable and re-enable the extension, then try again.', 'xerotact-shield-x-security')] : $task->prepare([
            'threat_id' => $threatId,
            'model_context_length' => (int) $model['context_length'],
        ]));
        ?>
        <h2><?php echo $this->escHtml(__('Database finding AI review', 'xerotact-shield-x-security')); ?></h2>
        <?php if (!$settings->connected() || $model === null) : ?>
            <p class="notice notice-warning inline"><span><?php echo $this->escHtml(__('Connect OpenRouter and choose a compatible model to enable this manual review.', 'xerotact-shield-x-security')); ?></span></p>
            <?php return; ?>
        <?php endif; ?>
        <?php if (empty($prepared['ok'])) : ?>
            <?php if (is_array($review)) : ?>
                <?php $this->renderStoredDatabaseReview($review, ['review_hash' => '']); ?>
            <?php endif; ?>
            <p class="notice notice-warning inline"><span><?php echo $this->escHtml((string) ($prepared['message'] ?? __('This database finding cannot be reviewed with AI.', 'xerotact-shield-x-security'))); ?></span></p>
            <?php return; ?>
        <?php endif; ?>
        <?php if (is_array($review)) : ?>
            <?php $this->renderStoredDatabaseReview($review, $prepared); ?>
        <?php endif; ?>
        <?php $payloadJson = wp_json_encode((array) ($prepared['payload'] ?? []), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE); ?>
        <h3><?php echo $this->escHtml(__('Exact transmission preview', 'xerotact-shield-x-security')); ?></h3>
        <p><?php echo $this->escHtml(__('Only the existing redacted database preview below, its database target, scanner findings, and preview digest will be sent to OpenRouter and its routed model provider. SHIELD-X does not send the original database row, site URL, or unrelated data.', 'xerotact-shield-x-security')); ?></p>
        <dl class="shieldx-detail-list shieldx-detail-list--compact">
            <dt><?php echo $this->escHtml(__('Database target', 'xerotact-shield-x-security')); ?></dt><dd><code><?php echo $this->escHtml((string) $prepared['path']); ?></code></dd>
            <dt><?php echo $this->escHtml(__('Preview digest', 'xerotact-shield-x-security')); ?></dt><dd><code><?php echo $this->escHtml((string) $prepared['review_hash']); ?></code></dd>
            <dt><?php echo $this->escHtml(__('Preview size', 'xerotact-shield-x-security')); ?></dt><dd><?php echo $this->escHtml((string) $prepared['preview_bytes'] . ' bytes'); ?></dd>
            <dt><?php echo $this->escHtml(__('Selected model', 'xerotact-shield-x-security')); ?></dt><dd><code><?php echo $this->escHtml((string) $model['id']); ?></code></dd>
        </dl>
        <textarea readonly rows="18" class="large-text code" aria-label="<?php echo $this->escAttr(__('Exact redacted database preview that will be transmitted', 'xerotact-shield-x-security')); ?>"><?php echo $this->escHtml(is_string($payloadJson) ? $payloadJson : '{}'); ?></textarea>
        <form method="post" action="<?php echo $this->escAttr($this->adminUrl('admin-post.php')); ?>">
            <input type="hidden" name="action" value="shieldx_ai_analyze_database_review">
            <input type="hidden" name="threat_id" value="<?php echo $this->escAttr($threatId); ?>">
            <input type="hidden" name="expected_review_hash" value="<?php echo $this->escAttr((string) $prepared['review_hash']); ?>">
            <?php $this->nonceField('shieldx_ai_analyze_database_review'); ?>
            <p><label><input type="checkbox" name="confirm_redacted_database_preview_transmission" value="yes" required> <?php echo $this->escHtml(__('I understand that SHIELD-X will transmit this exact redacted database preview to OpenRouter and its routed model provider for advisory analysis.', 'xerotact-shield-x-security')); ?></label></p>
            <p><button type="submit" class="button button-primary"><?php echo $this->escHtml(__('Request AI review', 'xerotact-shield-x-security')); ?></button></p>
        </form>
        <p class="description"><?php echo $this->escHtml(__('AI cannot change this database finding. Use only the existing Database Review actions after evaluating the advisory result; those actions still require their own confirmation and backup.', 'xerotact-shield-x-security')); ?></p>
        <?php
    }

    /**
     * @param array<int,array<string,mixed>> $models
     */
    private function renderShadowReview(string $path, AiSettings $settings, array $models): void
    {
        $model = $this->modelById($settings->model(), $models);
        $task = $this->task('shadow_copy_change_triage');
        $reviewId = $this->shadowReviewId($path);
        $stored = $reviewId !== '' ? AiReviewRepository::fromWordPress()->latestForThreat($reviewId) : null;
        $review = is_array($stored) && (string) ($stored['task'] ?? '') === 'shadow_copy_change_triage' ? $stored : null;
        $prepared = $model === null ? ['ok' => false, 'message' => __('Select a compatible model before opening an AI Shadow Copy review.', 'xerotact-shield-x-security')] : ($task === null ? ['ok' => false, 'message' => __('The AI review task is unavailable. Disable and re-enable the extension, then try again.', 'xerotact-shield-x-security')] : $task->prepare([
            'path' => $path,
            'model_context_length' => (int) $model['context_length'],
        ]));
        ?>
        <h2><?php echo $this->escHtml(__('Shadow Copy change AI review', 'xerotact-shield-x-security')); ?></h2>
        <?php if (!$settings->connected() || $model === null) : ?>
            <p class="notice notice-warning inline"><span><?php echo $this->escHtml(__('Connect OpenRouter and choose a compatible model to enable this manual review.', 'xerotact-shield-x-security')); ?></span></p>
            <?php return; ?>
        <?php endif; ?>
        <?php if (empty($prepared['ok'])) : ?>
            <?php if (is_array($review)) : ?>
                <?php $this->renderStoredShadowReview($review, ['diff_hash' => '']); ?>
            <?php endif; ?>
            <p class="notice notice-warning inline"><span><?php echo $this->escHtml((string) ($prepared['message'] ?? __('This Shadow Copy change cannot be reviewed with AI.', 'xerotact-shield-x-security'))); ?></span></p>
            <?php return; ?>
        <?php endif; ?>
        <?php if (is_array($review)) : ?>
            <?php $this->renderStoredShadowReview($review, $prepared); ?>
        <?php endif; ?>
        <?php $payloadJson = wp_json_encode((array) ($prepared['payload'] ?? []), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE); ?>
        <h3><?php echo $this->escHtml(__('Exact transmission preview', 'xerotact-shield-x-security')); ?></h3>
        <p><?php echo $this->escHtml(__('Only the bounded before-and-after excerpts already shown by Shadow Copy comparison, their relative path, hashes, sizes, and line metadata will be sent to OpenRouter and its routed model provider. SHIELD-X does not send the complete file, absolute paths, or unrelated files.', 'xerotact-shield-x-security')); ?></p>
        <dl class="shieldx-detail-list shieldx-detail-list--compact">
            <dt><?php echo $this->escHtml(__('Changed file', 'xerotact-shield-x-security')); ?></dt><dd><code><?php echo $this->escHtml((string) $prepared['path']); ?></code></dd>
            <dt><?php echo $this->escHtml(__('Comparison digest', 'xerotact-shield-x-security')); ?></dt><dd><code><?php echo $this->escHtml((string) $prepared['diff_hash']); ?></code></dd>
            <dt><?php echo $this->escHtml(__('Comparison size', 'xerotact-shield-x-security')); ?></dt><dd><?php echo $this->escHtml((string) $prepared['diff_bytes'] . ' bytes'); ?></dd>
            <dt><?php echo $this->escHtml(__('Selected model', 'xerotact-shield-x-security')); ?></dt><dd><code><?php echo $this->escHtml((string) $model['id']); ?></code></dd>
        </dl>
        <textarea readonly rows="18" class="large-text code" aria-label="<?php echo $this->escAttr(__('Exact bounded Shadow Copy comparison that will be transmitted', 'xerotact-shield-x-security')); ?>"><?php echo $this->escHtml(is_string($payloadJson) ? $payloadJson : '{}'); ?></textarea>
        <form method="post" action="<?php echo $this->escAttr($this->adminUrl('admin-post.php')); ?>">
            <input type="hidden" name="action" value="shieldx_ai_analyze_shadow_review">
            <input type="hidden" name="path" value="<?php echo $this->escAttr((string) $prepared['path']); ?>">
            <input type="hidden" name="expected_diff_hash" value="<?php echo $this->escAttr((string) $prepared['diff_hash']); ?>">
            <?php $this->nonceField('shieldx_ai_analyze_shadow_review'); ?>
            <p><label><input type="checkbox" name="confirm_shadow_diff_transmission" value="yes" required> <?php echo $this->escHtml(__('I understand that SHIELD-X will transmit this exact bounded Shadow Copy comparison to OpenRouter and its routed model provider for advisory analysis.', 'xerotact-shield-x-security')); ?></label></p>
            <p><button type="submit" class="button button-primary"><?php echo $this->escHtml(__('Request AI review', 'xerotact-shield-x-security')); ?></button></p>
        </form>
        <p class="description"><?php echo $this->escHtml(__('AI cannot restore or trust Shadow Copy changes. Use only the existing Shadow Copy controls after evaluating this advisory result; those actions still require their own confirmation.', 'xerotact-shield-x-security')); ?></p>
        <?php
    }

    /**
     * @param array<string,mixed> $review
     * @param array<string,mixed> $prepared
     */
    private function renderStoredShadowReview(array $review, array $prepared): void
    {
        $stale = (string) ($review['diff_hash'] ?? '') === '' || !hash_equals((string) ($review['diff_hash'] ?? ''), (string) ($prepared['diff_hash'] ?? ''));
        $result = isset($review['result']) && is_array($review['result']) ? $review['result'] : [];
        ?>
        <section class="shieldx-card">
            <h3><?php echo $this->escHtml(__('Latest AI result', 'xerotact-shield-x-security')); ?></h3>
            <?php if ($stale) : ?>
                <p class="notice notice-warning inline"><span><?php echo $this->escHtml(__('This AI result is stale because the Shadow Copy comparison changed or is no longer pending. Review the current comparison again before relying on it.', 'xerotact-shield-x-security')); ?></span></p>
            <?php else : ?>
                <p><strong><?php echo $this->escHtml($this->label((string) ($result['verdict'] ?? 'inconclusive'))); ?></strong> <?php echo $this->escHtml((string) ($result['confidence'] ?? 0) . '% ' . __('confidence', 'xerotact-shield-x-security')); ?></p>
            <?php endif; ?>
            <p><?php echo $this->escHtml((string) ($result['summary'] ?? '')); ?></p>
            <p><strong><?php echo $this->escHtml(__('Risk if left', 'xerotact-shield-x-security')); ?>:</strong> <?php echo $this->escHtml((string) ($result['risk_if_left'] ?? '')); ?></p>
            <?php $this->renderResultList(__('Evidence', 'xerotact-shield-x-security'), (array) ($result['evidence'] ?? [])); ?>
            <?php $this->renderResultList(__('Recommended actions', 'xerotact-shield-x-security'), (array) ($result['recommended_actions'] ?? [])); ?>
            <p><strong><?php echo $this->escHtml(__('Limitations', 'xerotact-shield-x-security')); ?>:</strong> <?php echo $this->escHtml((string) ($result['limitations'] ?? '')); ?></p>
            <?php $remediation = !$stale ? $this->shadowModalRemediation($review) : ['kind' => 'manual']; ?>
            <?php if (($remediation['kind'] ?? 'manual') === 'form') : ?>
                <section class="shieldx-ai-remediation-actions">
                    <h4><?php echo $this->escHtml(__('Suggested administrator action', 'xerotact-shield-x-security')); ?></h4>
                    <p><?php echo $this->escHtml((string) ($remediation['description'] ?? '')); ?></p>
                    <form method="post" action="<?php echo $this->escAttr($this->adminUrl('admin-post.php')); ?>" onsubmit="return confirm('<?php echo $this->escAttr((string) ($remediation['confirmation'] ?? '')); ?>');">
                        <input type="hidden" name="action" value="shieldx_ai_confirm_shadow_current">
                        <input type="hidden" name="path" value="<?php echo $this->escAttr((string) ($remediation['fields']['path'] ?? '')); ?>">
                        <input type="hidden" name="expected_diff_hash" value="<?php echo $this->escAttr((string) ($remediation['fields']['expected_diff_hash'] ?? '')); ?>">
                        <?php $this->nonceField('shieldx_ai_confirm_shadow_current'); ?>
                        <button type="submit" class="button button-primary"><?php echo $this->escHtml(__('Confirm current', 'xerotact-shield-x-security')); ?></button>
                    </form>
                </section>
            <?php endif; ?>
            <p class="description"><?php echo $this->escHtml(__('This is an advisory result only. AI does not confirm a Shadow Copy change automatically; every confirmation remains a separate administrator action.', 'xerotact-shield-x-security')); ?></p>
        </section>
        <?php
    }

    /**
     * @param array<string,mixed> $review
     * @param array<string,mixed> $prepared
     */
    private function renderStoredDatabaseReview(array $review, array $prepared): void
    {
        $stale = (string) ($review['review_hash'] ?? '') === '' || !hash_equals((string) ($review['review_hash'] ?? ''), (string) ($prepared['review_hash'] ?? ''));
        $result = isset($review['result']) && is_array($review['result']) ? $review['result'] : [];
        ?>
        <section class="shieldx-card">
            <h3><?php echo $this->escHtml(__('Latest AI result', 'xerotact-shield-x-security')); ?></h3>
            <?php if ($stale) : ?>
                <p class="notice notice-warning inline"><span><?php echo $this->escHtml(__('This AI result is stale because the active finding or redacted database preview changed. Review the current preview again before relying on it.', 'xerotact-shield-x-security')); ?></span></p>
            <?php else : ?>
                <p><strong><?php echo $this->escHtml($this->label((string) ($result['verdict'] ?? 'inconclusive'))); ?></strong> <?php echo $this->escHtml((string) ($result['confidence'] ?? 0) . '% ' . __('confidence', 'xerotact-shield-x-security')); ?></p>
            <?php endif; ?>
            <p><?php echo $this->escHtml((string) ($result['summary'] ?? '')); ?></p>
            <p><strong><?php echo $this->escHtml(__('Risk if left', 'xerotact-shield-x-security')); ?>:</strong> <?php echo $this->escHtml((string) ($result['risk_if_left'] ?? '')); ?></p>
            <?php $this->renderResultList(__('Evidence', 'xerotact-shield-x-security'), (array) ($result['evidence'] ?? [])); ?>
            <?php $this->renderResultList(__('Recommended actions', 'xerotact-shield-x-security'), (array) ($result['recommended_actions'] ?? [])); ?>
            <p><strong><?php echo $this->escHtml(__('Limitations', 'xerotact-shield-x-security')); ?>:</strong> <?php echo $this->escHtml((string) ($result['limitations'] ?? '')); ?></p>
            <p class="description"><?php echo $this->escHtml(__('This is an advisory result only. AI cannot apply a database repair; use the existing Database Review controls if you decide that a separately confirmed action is appropriate.', 'xerotact-shield-x-security')); ?></p>
        </section>
        <?php
    }

    /**
     * @param array<string,mixed> $review
     * @param array<string,mixed> $prepared
     */
    private function renderStoredReview(array $review, array $prepared): void
    {
        $stale = (string) ($review['file_hash'] ?? '') !== (string) ($prepared['sha256'] ?? '');
        $result = isset($review['result']) && is_array($review['result']) ? $review['result'] : [];
        ?>
        <section class="shieldx-card">
            <h3><?php echo $this->escHtml(__('Latest AI result', 'xerotact-shield-x-security')); ?></h3>
            <?php if ($stale) : ?>
                <p class="notice notice-warning inline"><span><?php echo $this->escHtml(__('This AI result is stale because the file hash or active scanner finding changed. Remediation actions are blocked until you review the current file again.', 'xerotact-shield-x-security')); ?></span></p>
            <?php else : ?>
                <p><strong><?php echo $this->escHtml($this->label((string) ($result['verdict'] ?? 'inconclusive'))); ?></strong> <?php echo $this->escHtml((string) ($result['confidence'] ?? 0) . '% ' . __('confidence', 'xerotact-shield-x-security')); ?></p>
            <?php endif; ?>
            <p><?php echo $this->escHtml((string) ($result['summary'] ?? '')); ?></p>
            <p><strong><?php echo $this->escHtml(__('Risk if left', 'xerotact-shield-x-security')); ?>:</strong> <?php echo $this->escHtml((string) ($result['risk_if_left'] ?? '')); ?></p>
            <?php $this->renderResultList(__('Evidence', 'xerotact-shield-x-security'), (array) ($result['evidence'] ?? [])); ?>
            <?php $this->renderResultList(__('Recommended actions', 'xerotact-shield-x-security'), (array) ($result['recommended_actions'] ?? [])); ?>
            <p><strong><?php echo $this->escHtml(__('Limitations', 'xerotact-shield-x-security')); ?>:</strong> <?php echo $this->escHtml((string) ($result['limitations'] ?? '')); ?></p>
            <?php $candidate = $this->replacementCandidate($review); ?>
            <?php if (!$stale && $candidate !== '') : ?>
                <section class="shieldx-ai-replacement-preview">
                    <h4><?php echo $this->escHtml(__('Proposed complete replacement', 'xerotact-shield-x-security')); ?></h4>
                    <p class="description"><?php echo $this->escHtml(__('Review every change. This proposal is not applied automatically. SHIELD-X creates a restore point before a confirmed replacement so you can restore the current file later.', 'xerotact-shield-x-security')); ?></p>
                    <div class="shieldx-ai-code-comparison">
                        <section><h5><?php echo $this->escHtml(__('Current flagged file', 'xerotact-shield-x-security')); ?></h5><pre class="shieldx-ai-code-preview"><?php echo $this->escHtml((string) ($prepared['content'] ?? '')); ?></pre></section>
                        <section><h5><?php echo $this->escHtml(__('AI cleanup candidate', 'xerotact-shield-x-security')); ?></h5><pre class="shieldx-ai-code-preview"><?php echo $this->escHtml($candidate); ?></pre></section>
                    </div>
                </section>
            <?php endif; ?>
            <?php /* translators: 1: UTC timestamp, 2: selected OpenRouter model. */ ?>
            <p class="description"><?php echo $this->escHtml(sprintf(__('Reviewed %1$s with %2$s through OpenRouter. This is advisory only.', 'xerotact-shield-x-security'), (string) ($review['created_at'] ?? ''), (string) ($review['model'] ?? ''))); ?></p>
            <?php if (!$stale) : ?>
                <?php $this->renderConfirmedRemediationActions($review, (string) $prepared['path']); ?>
            <?php endif; ?>
        </section>
        <?php
    }

    /** @param array<int,mixed> $items */
    private function renderResultList(string $heading, array $items): void
    {
        if (empty($items)) {
            return;
        }
        echo '<p><strong>' . $this->escHtml($heading) . ':</strong></p><ul>';
        foreach ($items as $item) {
            if (is_scalar($item)) {
                echo '<li>' . $this->escHtml((string) $item) . '</li>';
            }
        }
        echo '</ul>';
    }

    /** @param array<string,mixed> $review */
    private function renderConfirmedRemediationActions(array $review, string $path): void
    {
        $threatId = (string) ($review['threat_id'] ?? '');
        $hash = (string) ($review['file_hash'] ?? '');
        if ($threatId === '' || !preg_match('/^[a-f0-9]{64}$/', $hash)) {
            return;
        }
        $protected = ScannerRemediation::isProtectedQuarantinePath($path);
        ?>
        <h4><?php echo $this->escHtml(__('Confirmed administrator actions', 'xerotact-shield-x-security')); ?></h4>
        <p class="description"><?php echo $this->escHtml(__('These are separate actions. SHIELD-X checks the analyzed hash again before it changes anything.', 'xerotact-shield-x-security')); ?></p>
        <div class="shieldx-row-actions">
            <?php $candidate = !$protected ? $this->replacementCandidate($review) : ''; ?>
            <?php if ($candidate !== '' && defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true && !\ShieldX\Admin\ReviewedFileEditAjax::ready()) : ?>
                <p class="description"><?php echo $this->escHtml(__('AI file replacement is unavailable until targeted file changes are supported on this server.', 'xerotact-shield-x-security')); ?></p>
            <?php elseif ($candidate !== '') : ?>
                <form method="post" action="<?php echo $this->escAttr($this->adminUrl('admin-post.php')); ?>" onsubmit="return confirm('<?php echo $this->escAttr(__('Replace this file with the complete AI proposal after creating a restore point?', 'xerotact-shield-x-security')); ?>');" <?php if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true && \ShieldX\Admin\ReviewedFileEditAjax::ready()) : ?>data-shieldx-reviewed-file-job data-path="<?php echo $this->escAttr($path); ?>" data-ai-threat="<?php echo $this->escAttr($threatId); ?>" data-ai-nonce="<?php echo $this->escAttr(wp_create_nonce('shieldx_ai_reviewed_file_job')); ?>" data-nonce="<?php echo $this->escAttr(wp_create_nonce('shieldx_reviewed_file_job')); ?>" data-ajax="<?php echo $this->escAttr($this->adminUrl('admin-ajax.php')); ?>"<?php endif; ?>>
                    <input type="hidden" name="action" value="shieldx_ai_replace_scanned_file"><input type="hidden" name="threat_id" value="<?php echo $this->escAttr($threatId); ?>"><input type="hidden" name="expected_file_hash" value="<?php echo $this->escAttr($hash); ?>"><input type="hidden" name="candidate_hash" value="<?php echo $this->escAttr(hash('sha256', $candidate)); ?>"><input type="hidden" name="confirm_cleanup_replacement" value="yes">
                    <?php if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true && \ShieldX\Admin\ReviewedFileEditAjax::ready()) : ?><textarea name="replacement_content" hidden><?php echo $this->escHtml($candidate); ?></textarea><?php endif; ?>
                    <?php $this->nonceField('shieldx_ai_replace_scanned_file'); ?><button type="submit" class="button button-primary"><?php echo $this->escHtml(__('Replace with proposed cleaned file', 'xerotact-shield-x-security')); ?></button>
                    <?php if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true && \ShieldX\Admin\ReviewedFileEditAjax::ready()) : ?><p data-shieldx-reviewed-status role="status" aria-live="polite"></p><button type="button" class="button" data-shieldx-reviewed-restore hidden><?php echo $this->escHtml(__('Restore previous file', 'xerotact-shield-x-security')); ?></button><?php endif; ?>
                </form>
            <?php endif; ?>
            <form method="post" action="<?php echo $this->escAttr($this->adminUrl('admin-post.php')); ?>">
                <input type="hidden" name="action" value="shieldx_ignore_scan_issue"><input type="hidden" name="threat_id" value="<?php echo $this->escAttr($threatId); ?>"><input type="hidden" name="ignore_scope" value="once"><input type="hidden" name="expected_file_hash" value="<?php echo $this->escAttr($hash); ?>">
                <?php $this->nonceField('shieldx_ignore_scan_issue'); ?><button type="submit" class="button button-secondary"><?php echo $this->escHtml(__('Ignore this finding once', 'xerotact-shield-x-security')); ?></button>
            </form>
            <form method="post" action="<?php echo $this->escAttr($this->adminUrl('admin-post.php')); ?>" onsubmit="return confirm('<?php echo $this->escAttr(__('Trust the current file hash after reviewing this advisory result?', 'xerotact-shield-x-security')); ?>');">
                <input type="hidden" name="action" value="shieldx_trust_scanner_file"><input type="hidden" name="threat_id" value="<?php echo $this->escAttr($threatId); ?>"><input type="hidden" name="file_path" value="<?php echo $this->escAttr($path); ?>"><input type="hidden" name="expected_file_hash" value="<?php echo $this->escAttr($hash); ?>">
                <?php $this->nonceField('shieldx_trust_scanner_file'); ?><button type="submit" class="button button-secondary"><?php echo $this->escHtml(__('Trust current file hash', 'xerotact-shield-x-security')); ?></button>
            </form>
            <?php if (!$protected) : ?>
                <form method="post" action="<?php echo $this->escAttr($this->adminUrl('admin-post.php')); ?>" onsubmit="return confirm('<?php echo $this->escAttr(__('Quarantine this file after creating a restore point?', 'xerotact-shield-x-security')); ?>');">
                    <input type="hidden" name="action" value="shieldx_quarantine_scan_issue"><input type="hidden" name="threat_id" value="<?php echo $this->escAttr($threatId); ?>"><input type="hidden" name="expected_file_hash" value="<?php echo $this->escAttr($hash); ?>">
                    <?php $this->nonceField('shieldx_quarantine_scan_issue'); ?><button type="submit" class="button button-secondary"><?php echo $this->escHtml(__('Quarantine file', 'xerotact-shield-x-security')); ?></button>
                </form>
            <?php else : ?>
                <a class="button button-secondary" href="<?php echo $this->escAttr($this->officialComparisonUrl($path)); ?>"><?php echo $this->escHtml(__('Open official comparison / repair', 'xerotact-shield-x-security')); ?></a>
            <?php endif; ?>
        </div>
        <?php
    }

    /** @return array<string,mixed> */
    private function refreshModelCatalog(OpenRouterProvider $provider, AiSettings $settings): array
    {
        if (!$settings->connected()) {
            return ['ok' => false, 'error_code' => 'not_connected'];
        }
        $response = $provider->models($settings->token());
        if (!empty($response['ok']) && function_exists('set_transient')) {
            set_transient(self::MODELS_CACHE_KEY, (array) ($response['data'] ?? []), self::MODELS_CACHE_SECONDS);
        }
        $this->audit(!empty($response['ok']) ? 'info' : 'warning', !empty($response['ok']) ? 'ai.models_refreshed' : 'ai.models_refresh_failed', [
            'provider' => $provider->id(),
            'count' => !empty($response['ok']) ? count((array) ($response['data'] ?? [])) : 0,
            'error_code' => empty($response['ok']) ? (string) ($response['error_code'] ?? 'request_failed') : '',
        ]);

        return $response;
    }

    /** @return array<int,array<string,mixed>> */
    private function cachedModels(): array
    {
        $models = function_exists('get_transient') ? get_transient(self::MODELS_CACHE_KEY) : [];
        if (!is_array($models)) {
            return [];
        }

        return array_values(array_filter($models, static function ($model): bool {
            return is_array($model) && isset($model['id'], $model['name'], $model['context_length']);
        }));
    }

    /**
     * Populate an invalidated catalogue when an administrator opens the AI
     * settings page. This never runs during a scan or sends file data.
     *
     * @return array<int,array<string,mixed>>
     */
    private function modelsForSettingsPage(AiSettings $settings, ?OpenRouterProvider $provider = null): array
    {
        $models = $this->cachedModels();
        if ($models !== [] || !$settings->connected() || $this->hasCachedModelCatalog()) {
            return $models;
        }

        $this->refreshModelCatalog($provider ?: new OpenRouterProvider(), $settings);

        return $this->cachedModels();
    }

    private function hasCachedModelCatalog(): bool
    {
        return function_exists('get_transient') && get_transient(self::MODELS_CACHE_KEY) !== false;
    }

    /** @return array<string,mixed> */
    private function cachedUsage(): array
    {
        $usage = function_exists('get_transient') ? get_transient(self::USAGE_CACHE_KEY) : [];
        if (!is_array($usage)) {
            return [];
        }
        $safe = [];
        foreach (['usage', 'usage_daily', 'usage_weekly', 'usage_monthly', 'limit', 'limit_remaining'] as $key) {
            if (isset($usage[$key]) && is_numeric((string) $usage[$key])) {
                $amount = (float) $usage[$key];
                if (is_finite($amount) && $amount >= 0) {
                    $safe[$key] = $amount;
                }
            }
        }
        $reset = isset($usage['limit_reset']) && is_scalar($usage['limit_reset']) ? trim((string) $usage['limit_reset']) : '';
        if (preg_match('/^[A-Za-z0-9:._+ -]{1,80}$/', $reset)) {
            $safe['limit_reset'] = $reset;
        }
        $refreshedAt = isset($usage['refreshed_at']) && is_scalar($usage['refreshed_at']) ? trim((string) $usage['refreshed_at']) : '';
        if (preg_match('/^[0-9T:._+ -]{1,40}$/', $refreshedAt)) {
            $safe['refreshed_at'] = $refreshedAt;
        }

        return $safe;
    }

    /** @param array<string,mixed> $usage */
    private function usageAmount(array $usage, string $field, string $emptyLabel): string
    {
        if (!isset($usage['refreshed_at'])) {
            return $emptyLabel;
        }
        if (!isset($usage[$field]) || !is_numeric((string) $usage[$field])) {
            return __('Not reported', 'xerotact-shield-x-security');
        }

        return '$' . number_format_i18n((float) $usage[$field], 4);
    }

    /** @param array<string,mixed> $usage */
    private function usageLimit(array $usage, string $emptyLabel): string
    {
        if (!isset($usage['refreshed_at'])) {
            return $emptyLabel;
        }
        if (isset($usage['limit_remaining']) && is_numeric((string) $usage['limit_remaining'])) {
            return '$' . number_format_i18n((float) $usage['limit_remaining'], 4);
        }
        if (!isset($usage['limit']) || $usage['limit'] === null) {
            return __('No key limit', 'xerotact-shield-x-security');
        }

        return __('Not reported', 'xerotact-shield-x-security');
    }

    /**
     * @param array<string,mixed> $usage
     * @return array<string,string>
     */
    private function usageValues(array $usage, string $emptyLabel): array
    {
        return [
            'usage' => $this->usageAmount($usage, 'usage', $emptyLabel),
            'usage_daily' => $this->usageAmount($usage, 'usage_daily', $emptyLabel),
            'usage_monthly' => $this->usageAmount($usage, 'usage_monthly', $emptyLabel),
            'limit_remaining' => $this->usageLimit($usage, $emptyLabel),
        ];
    }

    /** @param array<string,mixed> $usage */
    private function usageDescription(array $usage): string
    {
        if (!isset($usage['refreshed_at'])) {
            return __('Loading current-key usage from OpenRouter…', 'xerotact-shield-x-security');
        }
        /* translators: %s: key limit reset time returned by OpenRouter. */
        $reset = isset($usage['limit_reset']) && $usage['limit_reset'] !== '' ? ' ' . sprintf(__('Key limit resets: %s.', 'xerotact-shield-x-security'), (string) $usage['limit_reset']) : '';

        /* translators: %s: UTC time when OpenRouter usage was refreshed. */
        return sprintf(__('Usage refreshed from OpenRouter at %s. Values are for the current API key only.', 'xerotact-shield-x-security'), (string) $usage['refreshed_at']) . $reset;
    }

    /** @param array<string,mixed> $entry */
    private function historyVerdict(array $entry): string
    {
        $verdict = (string) ($entry['verdict'] ?? '');
        $confidence = max(0, min(100, (int) ($entry['confidence'] ?? 0)));

        return $verdict === '' ? __('Completed', 'xerotact-shield-x-security') : $this->label($verdict) . ' (' . $confidence . '%)';
    }

    /** @param array<string,mixed> $entry */
    private function historyTokens(array $entry): string
    {
        $usage = isset($entry['usage']) && is_array($entry['usage']) ? $entry['usage'] : [];
        $total = max(0, (int) ($usage['total_tokens'] ?? 0));

        return $total > 0 ? number_format_i18n($total) : __('Not reported', 'xerotact-shield-x-security');
    }

    /**
     * @param array<int,array<string,mixed>> $models
     * @return array<string,mixed>|null
     */
    private function modelById(string $id, array $models): ?array
    {
        foreach ($models as $model) {
            if ((string) ($model['id'] ?? '') === $id) {
                return $model;
            }
        }

        return null;
    }

    /**
     * Resolve the administrator's selected model without depending on a visit
     * to the AI settings page. The catalogue transient is preferred while it
     * is fresh, then the durable selected-model snapshot is used. Older
     * installations that predate the snapshot refresh the catalogue once when
     * an administrator explicitly starts a review and persist the result.
     *
     * @return array<string,mixed>|null
     */
    private function configuredModel(AiSettings $settings, ?OpenRouterProvider $provider = null): ?array
    {
        $modelId = $settings->model();
        if ($modelId === '') {
            return null;
        }

        $model = $this->modelById($modelId, $this->cachedModels());
        if ($model !== null) {
            if ($settings->modelSnapshot() === []) {
                $settings->withModel((string) $model['id'], (string) $model['name'], $model);
            }

            return $model;
        }

        $snapshot = $settings->modelSnapshot();
        if ($snapshot !== []) {
            return $snapshot;
        }

        if (!$settings->connected()) {
            return null;
        }

        $this->refreshModelCatalog($provider ?: new OpenRouterProvider(), $settings);
        $model = $this->modelById($modelId, $this->cachedModels());
        if ($model !== null) {
            $settings->withModel((string) $model['id'], (string) $model['name'], $model);
        }

        return $model;
    }

    private function modelConfigurationMessage(AiSettings $settings): string
    {
        if ($settings->model() === '') {
            return __('Choose a compatible OpenRouter model before requesting AI analysis.', 'xerotact-shield-x-security');
        }

        return __('SHIELD-X could not validate the selected OpenRouter model. Try the review again; you do not need to select the model again.', 'xerotact-shield-x-security');
    }

    private function task(string $id): ?AiTaskInterface
    {
        $registry = new AiTaskRegistry();
        $registry->register(new ScannerFileTriageTask());
        $registry->register(new DatabaseFindingTriageTask());
        $registry->register(new ShadowCopyTriageTask());
        $registry->register(new OperationalIncidentTriageTask());
        $registry->register(new WafIncidentTriageTask());
        $registry->register(new VulnerabilityPrioritizationTask());
        $registry->register(new SecurityReportTask());

        return $registry->task($id);
    }

    /**
     * @param array<string,mixed>|null $review
     */
    private function validSavedReview(?array $review, string $threatId): bool
    {
        if (!is_array($review) || $threatId === '' || !hash_equals($threatId, (string) ($review['threat_id'] ?? ''))) {
            return false;
        }
        $task = isset($review['task']) && is_scalar($review['task']) ? (string) $review['task'] : '';

        return $task !== '' && $this->task($task) !== null && isset($review['result']) && is_array($review['result']);
    }

    /**
     * Rebuild only the current local evidence and compare its digest with the
     * digest saved with the review. This does not construct an AI gateway or
     * make a network request.
     *
     * @param array<string,mixed> $review
     * @return array{stale:bool,message:string}
     */
    private function savedReviewFreshness(array $review): array
    {
        $taskId = isset($review['task']) && is_scalar($review['task']) ? (string) $review['task'] : '';
        $task = $this->task($taskId);
        if ($task === null || (string) ($review['task_version'] ?? '') !== $task->version()) {
            return [
                'stale' => true,
                'message' => __('This saved result is stale because its review task changed. Reopen the current review before using its advice.', 'xerotact-shield-x-security'),
            ];
        }

        $context = ['model_context_length' => PHP_INT_MAX];
        $threatId = (string) ($review['threat_id'] ?? '');
        if ($taskId === 'scanner_file_triage') {
            $context['threat_id'] = $threatId;
            $context['expected_file_hash'] = (string) ($review['file_hash'] ?? '');
        } elseif ($taskId === 'database_finding_triage') {
            $context['threat_id'] = $threatId;
            $context['expected_review_hash'] = (string) ($review['review_hash'] ?? '');
        } elseif ($taskId === 'shadow_copy_change_triage') {
            $context['path'] = (string) ($review['relative_path'] ?? '');
            $context['expected_diff_hash'] = (string) ($review['diff_hash'] ?? '');
        } elseif ($taskId === 'operational_incident_triage') {
            $parts = explode(':', $threatId, 2);
            if (count($parts) !== 2 || !in_array($parts[0], ['pulse', 'recovery'], true) || !$this->operationalCaseId($parts[1])) {
                return $this->savedReviewUnavailable();
            }
            $context['case_kind'] = $parts[0];
            $context['case_id'] = $parts[1];
            $context['expected_review_hash'] = (string) ($review['review_hash'] ?? '');
        } elseif ($taskId === 'waf_incident_triage') {
            if (strpos($threatId, 'waf:') !== 0) {
                return $this->savedReviewUnavailable();
            }
            $context['event_id'] = substr($threatId, 4);
            $context['expected_review_hash'] = (string) ($review['review_hash'] ?? '');
        } elseif ($taskId === 'vulnerability_prioritization') {
            $context['expected_review_hash'] = (string) ($review['review_hash'] ?? '');
        } elseif ($taskId === 'security_report') {
            $audience = strpos($threatId, 'security-report:') === 0 ? substr($threatId, 16) : '';
            if (!in_array($audience, ['administrator', 'executive'], true)) {
                return $this->savedReviewUnavailable();
            }
            $context['audience'] = $audience;
            $context['expected_review_hash'] = (string) ($review['review_hash'] ?? '');
        } else {
            return $this->savedReviewUnavailable();
        }

        $prepared = $task->prepare($context);
        if (empty($prepared['ok'])) {
            return [
                'stale' => true,
                'message' => __('This saved result is stale because the current local evidence or finding no longer matches the reviewed version. Reopen the current review before using its advice.', 'xerotact-shield-x-security'),
            ];
        }

        return [
            'stale' => false,
            'message' => __('Current local evidence still matches this saved advisory result.', 'xerotact-shield-x-security'),
        ];
    }

    /** @return array{stale:bool,message:string} */
    private function savedReviewUnavailable(): array
    {
        return [
            'stale' => true,
            'message' => __('SHIELD-X cannot verify this saved result against the current local evidence. Reopen the current review before using its advice.', 'xerotact-shield-x-security'),
        ];
    }

    /**
     * Return only administrator-visible review metadata and structured AI
     * output. Historical cleanup proposals are deliberately omitted because
     * they cannot be safely applied after the reviewed file may have changed.
     *
     * @param array<string,mixed> $review
     * @return array<string,mixed>
     */
    private function savedReviewForModal(array $review): array
    {
        $result = isset($review['result']) && is_array($review['result']) ? $review['result'] : [];
        unset($result['cleaned_file_content']);
        $usage = isset($review['usage']) && is_array($review['usage']) ? $review['usage'] : [];
        $threatId = (string) ($review['threat_id'] ?? '');
        $audience = strpos($threatId, 'security-report:') === 0 ? substr($threatId, 16) : '';

        return [
            'threat_id' => $threatId,
            'subject' => (string) ($review['relative_path'] ?? ''),
            'task' => (string) ($review['task'] ?? ''),
            'task_version' => (string) ($review['task_version'] ?? ''),
            'audience' => in_array($audience, ['administrator', 'executive'], true) ? $audience : '',
            'model' => (string) ($review['model'] ?? ''),
            'provider' => (string) ($review['provider'] ?? ''),
            'created_at' => (string) ($review['created_at'] ?? ''),
            'usage' => [
                'prompt_tokens' => max(0, (int) ($usage['prompt_tokens'] ?? 0)),
                'completion_tokens' => max(0, (int) ($usage['completion_tokens'] ?? 0)),
                'total_tokens' => max(0, (int) ($usage['total_tokens'] ?? 0)),
            ],
            'result' => $result,
        ];
    }

    private function connectedAndConfigured(): bool
    {
        $settings = AiSettings::fromWordPress();

        return $settings->connected() && $settings->model() !== '';
    }

    private function enabled(): bool
    {
        return !in_array(self::ID, AddonRegistry::fromWordPress()->disabledIds(), true);
    }

    private function reviewUrl(string $threatId): string
    {
        $url = $this->adminUrl('admin.php?page=' . self::PAGE);

        return function_exists('add_query_arg') ? (string) add_query_arg('shieldx_ai_review', rawurlencode($threatId), $url) : $url . '&shieldx_ai_review=' . rawurlencode($threatId);
    }

    private function databaseReviewUrl(string $threatId): string
    {
        $url = $this->adminUrl('admin.php?page=' . self::PAGE);

        return function_exists('add_query_arg') ? (string) add_query_arg('shieldx_ai_database_review', rawurlencode($threatId), $url) : $url . '&shieldx_ai_database_review=' . rawurlencode($threatId);
    }

    private function shadowReviewUrl(string $path): string
    {
        $url = $this->adminUrl('admin.php?page=' . self::PAGE);

        return function_exists('add_query_arg') ? (string) add_query_arg('shieldx_ai_shadow_review', rawurlencode($path), $url) : $url . '&shieldx_ai_shadow_review=' . rawurlencode($path);
    }

    private function operationalReviewUrl(string $caseKind, string $caseId): string
    {
        $url = $this->adminUrl('admin.php?page=' . self::PAGE);
        $key = $caseKind === 'recovery' ? 'shieldx_ai_recovery_review' : 'shieldx_ai_pulse_review';

        return function_exists('add_query_arg') ? (string) add_query_arg($key, rawurlencode($caseId), $url) : $url . '&' . $key . '=' . rawurlencode($caseId);
    }

    private function wafIncidentReviewUrl(string $eventId): string
    {
        $url = $this->adminUrl('admin.php?page=' . self::PAGE);

        return function_exists('add_query_arg') ? (string) add_query_arg('shieldx_ai_waf_incident_review', rawurlencode($eventId), $url) : $url . '&shieldx_ai_waf_incident_review=' . rawurlencode($eventId);
    }

    private function vulnerabilityPriorityReviewUrl(): string
    {
        $url = $this->adminUrl('admin.php?page=' . self::PAGE);

        return function_exists('add_query_arg') ? (string) add_query_arg('shieldx_ai_vulnerability_priorities', '1', $url) : $url . '&shieldx_ai_vulnerability_priorities=1';
    }

    private function securityReportUrl(string $audience): string
    {
        $url = $this->adminUrl('admin.php?page=' . self::PAGE);
        $audience = in_array($audience, ['administrator', 'executive'], true) ? $audience : 'administrator';

        return function_exists('add_query_arg') ? (string) add_query_arg('shieldx_ai_security_report', $audience, $url) : $url . '&shieldx_ai_security_report=' . rawurlencode($audience);
    }

    private function savedReviewUrl(string $threatId): string
    {
        $url = $this->adminUrl('admin.php?page=' . self::PAGE);

        return function_exists('add_query_arg') ? (string) add_query_arg('shieldx_ai_saved_review', rawurlencode($threatId), $url) : $url . '&shieldx_ai_saved_review=' . rawurlencode($threatId);
    }

    private function operationalReviewId(string $caseKind, string $caseId): string
    {
        return $caseKind . ':' . $caseId;
    }

    private function wafIncidentReviewId(string $eventId): string
    {
        return 'waf:' . strtolower($eventId);
    }

    private function vulnerabilityPriorityReviewId(): string
    {
        return 'vulnerability-priorities';
    }

    private function securityReportReviewId(string $audience): string
    {
        $audience = in_array($audience, ['administrator', 'executive'], true) ? $audience : 'administrator';

        return 'security-report:' . $audience;
    }

    private function operationalCaseId(string $caseId): bool
    {
        return preg_match('/^[A-Za-z0-9:_-]{1,128}$/', $caseId) === 1;
    }

    private function wafIncidentId(string $eventId): bool
    {
        return preg_match('/^[a-f0-9]{16}$/', $eventId) === 1;
    }

    private function shadowReviewId(string $path): string
    {
        $path = trim($path);

        return $path === '' ? '' : 'shadow-' . substr(hash('sha256', $path), 0, 48);
    }

    private function officialComparisonUrl(string $path): string
    {
        $url = $this->adminUrl('admin.php?page=shield-x-scan');

        return (function_exists('add_query_arg') ? (string) add_query_arg('shieldx_core_compare', rawurlencode($path), $url) : $url . '&shieldx_core_compare=' . rawurlencode($path)) . '#shieldx-core-compare';
    }

    /** @param array<string,mixed> $model */
    private function modelMetadata(array $model): string
    {
        return sprintf(
            '%s context; prompt %s; completion %s',
            number_format_i18n(max(0, (int) ($model['context_length'] ?? 0))),
            (string) ($model['prompt_price'] !== '' ? '$' . $model['prompt_price'] . '/token' : 'price unavailable'),
            (string) ($model['completion_price'] !== '' ? '$' . $model['completion_price'] . '/token' : 'price unavailable')
        );
    }

    private function renderNotice(string $notice, AiSettings $settings): void
    {
        $messages = [
            'connected' => ['success', __('OpenRouter is connected. Compatible models were refreshed when available.', 'xerotact-shield-x-security')],
            'connect_failed' => ['error', __('SHIELD-X could not validate or securely store that OpenRouter key.', 'xerotact-shield-x-security')],
            'tested' => ['success', __('OpenRouter connection verified.', 'xerotact-shield-x-security')],
            'test_failed' => ['error', __('OpenRouter connection test failed. The encrypted key remains unchanged.', 'xerotact-shield-x-security')],
            'disconnected' => ['success', __('OpenRouter was disconnected and the encrypted API key was deleted.', 'xerotact-shield-x-security')],
            'models_refreshed' => ['success', __('Compatible OpenRouter models were refreshed.', 'xerotact-shield-x-security')],
            'models_failed' => ['error', __('SHIELD-X could not refresh compatible OpenRouter models.', 'xerotact-shield-x-security')],
            'usage_refreshed' => ['success', __('OpenRouter usage statistics were refreshed for the current API key.', 'xerotact-shield-x-security')],
            'usage_failed' => ['error', __('SHIELD-X could not refresh current OpenRouter usage statistics.', 'xerotact-shield-x-security')],
            'model_saved' => ['success', __('OpenRouter model saved.', 'xerotact-shield-x-security')],
            'model_invalid' => ['error', __('Choose a model from the current compatible model catalog.', 'xerotact-shield-x-security')],
            'confirmation_required' => ['error', __('Confirm the exact transmission preview before requesting AI analysis.', 'xerotact-shield-x-security')],
            'reviewed' => ['success', __('AI review completed. Review the advisory result before taking a separate administrator action.', 'xerotact-shield-x-security')],
            'review_saved_failed' => ['error', __('AI review completed but SHIELD-X could not retain the local advisory record.', 'xerotact-shield-x-security')],
            'review_failed' => ['error', __('SHIELD-X could not complete this AI review. The transmitted preview was not stored by SHIELD-X.', 'xerotact-shield-x-security')],
            'shadow_confirmation_stale' => ['error', __('SHIELD-X did not confirm the current file because the reviewed comparison, stored advisory result, or pending Shadow Copy state changed. Review the current comparison again.', 'xerotact-shield-x-security')],
            'shadow_confirmation_failed' => ['error', __('SHIELD-X could not confirm the current file as the trusted Shadow Copy. No trusted copy was changed; check the current comparison and try again.', 'xerotact-shield-x-security')],
            'cleanup_confirmation_required' => ['error', __('Confirm the proposed complete-file replacement before SHIELD-X changes anything.', 'xerotact-shield-x-security')],
            'cleanup_stale' => ['error', __('SHIELD-X blocked the replacement because the finding, reviewed hash, or proposed cleanup changed. Reopen the current scanner finding and review it again.', 'xerotact-shield-x-security')],
            'cleanup_protected' => ['error', __('SHIELD-X does not apply AI replacements to protected WordPress files. Use official comparison or repair instead.', 'xerotact-shield-x-security')],
            'cleanup_targeted_unavailable' => ['error', __('The targeted file workflow is unavailable on this server. The file was not changed.', 'xerotact-shield-x-security')],
            'cleanup_write_failed' => ['error', __('The replacement could not be completed. The original file is unchanged. Check backup storage and file permissions before trying again.', 'xerotact-shield-x-security')],
            'cleanup_verify_required' => ['error', __('SHIELD-X could not confirm the final file state. Review the file and any pending restore point in Backup before making another change.', 'xerotact-shield-x-security')],
            'cleanup_applied' => ['success', __('The approved replacement was applied after creating an encrypted restore point for this file. Run the scanner again to verify the current file.', 'xerotact-shield-x-security')],
            'cleanup_applied_without_backup' => ['warning', __('The approved replacement was applied. Automatic restore points are disabled and no backup was made. Run the scanner again to verify the current file.', 'xerotact-shield-x-security')],
        ];
        if ($notice === '' || !isset($messages[$notice])) {
            return;
        }
        $message = $messages[$notice];
        echo '<div class="notice notice-' . $this->escAttr((string) $message[0]) . ' is-dismissible"><p>' . $this->escHtml((string) $message[1]) . '</p></div>';
        if ($notice === 'cleanup_applied') {
            $restoreId = $this->queryText('shieldx_ai_restore_id', 64);
            if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $restoreId) === 1) {
                $url = add_query_arg('shieldx_restore_view', $restoreId, $this->adminUrl('admin.php?page=shield-x-backup-restore'));
                echo '<p><a class="button button-secondary" href="' . esc_url($url) . '">' . $this->escHtml(__('View file restore point', 'xerotact-shield-x-security')) . '</a></p>';
            }
        }
        if ($notice === 'test_failed' && $settings->publicValues()['last_error'] !== '') {
            echo '<p class="description">' . $this->escHtml(__('Last safe error category: ', 'xerotact-shield-x-security') . (string) $settings->publicValues()['last_error']) . '</p>';
        }
    }

    private function assertRequest(string $action): void
    {
        if (!$this->canManage()) {
            $this->redirect(['shieldx_ai' => 'request_denied']);
        }
        if (!$this->enabled()) {
            $this->redirect(['shieldx_ai' => 'request_denied']);
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- This is the nonce read that verifies the current form request; it is unslashed before verification.
        $nonce = isset($_POST['_wpnonce']) && is_scalar($_POST['_wpnonce']) ? (function_exists('wp_unslash') ? (string) wp_unslash($_POST['_wpnonce']) : stripslashes((string) $_POST['_wpnonce'])) : '';
        if (!function_exists('wp_verify_nonce') || !wp_verify_nonce($nonce, $action)) {
            if (function_exists('wp_die')) {
                wp_die(__('Security check failed.', 'xerotact-shield-x-security'));
            }
            exit;
        }
    }

    private function canManage(): bool
    {
        if ($this->hasManagementCapability()) {
            return true;
        }
        if (function_exists('wp_die')) {
            wp_die(__('You do not have permission to manage SHIELD-X AI Gateway.', 'xerotact-shield-x-security'));
        }

        return false;
    }

    /**
     * @param array<string,mixed> $result
     * @return array<string,mixed>
     */
    private function gatewayFailure(array $result, string $fallback): array
    {
        $failure = [
            'ok' => false,
            'error_code' => (string) ($result['error_code'] ?? 'review_failed'),
            'message' => (string) ($result['message'] ?? $fallback),
        ];
        if ($failure['error_code'] !== 'policy') {
            return $failure;
        }

        // The provider diagnostic is never retained. Only a locally whitelisted
        // category and selected model metadata can reach the administrator modal.
        $failure['policy_category'] = $this->safePolicyCategory($result['policy_category'] ?? '');
        $failure['model'] = $this->safeReviewLabel($result['model'] ?? '');
        $failure['provider'] = (string) ($result['provider'] ?? '') === 'openrouter' ? 'openrouter' : '';

        return $failure;
    }

    /**
     * @param array<string,mixed> $execution
     * @return array<string,mixed>
     */
    private function modalReviewFailure(array $execution, string $fallback): array
    {
        $failure = [
            'message' => (string) ($execution['message'] ?? $fallback),
            'error_code' => (string) ($execution['error_code'] ?? 'review_failed'),
        ];
        if ($failure['error_code'] !== 'policy') {
            return $failure;
        }

        $failure['policy_category'] = $this->safePolicyCategory($execution['policy_category'] ?? '');
        $failure['model'] = $this->safeReviewLabel($execution['model'] ?? '');
        $failure['provider'] = (string) ($execution['provider'] ?? '') === 'openrouter' ? 'openrouter' : '';
        $failure['alternate_models'] = $this->alternateReviewModels((string) $failure['model']);

        return $failure;
    }

    /**
     * Return only display-safe compatible model metadata for a request-scoped
     * retry. The chosen model is never persisted or substituted silently.
     *
     * @return array<int,array<string,mixed>>
     */
    private function alternateReviewModels(string $currentModel): array
    {
        $alternates = [];
        foreach ($this->cachedModels() as $model) {
            $id = $this->safeReviewLabel($model['id'] ?? '');
            if ($id === '' || $id === $currentModel) {
                continue;
            }
            $name = $this->safeReviewLabel($model['name'] ?? $id);
            $alternates[] = [
                'id' => $id,
                'name' => $name !== '' ? $name : $id,
                'context_length' => max(0, (int) ($model['context_length'] ?? 0)),
            ];
            if (count($alternates) >= 250) {
                break;
            }
        }

        return $alternates;
    }

    /** @param mixed $category */
    private function safePolicyCategory($category): string
    {
        $category = is_scalar($category) ? (string) $category : '';
        $allowed = [
            'cybersecurity',
            'sensitive_data',
            'secrets',
            'copyright',
            'sexual_content',
            'violence_or_self_harm',
            'provider_policy',
        ];

        return in_array($category, $allowed, true) ? $category : 'provider_policy';
    }

    /** @param mixed $value */
    private function safeReviewLabel($value): string
    {
        if (!is_scalar($value)) {
            return '';
        }

        return substr(trim((string) $value), 0, 255);
    }

    private function validModalAjaxRequest(): bool
    {
        $nonce = $this->postedRaw('_ajax_nonce', 128);

        return $this->hasManagementCapability()
            && $this->enabled()
            && function_exists('wp_verify_nonce')
            && wp_verify_nonce($nonce, 'shieldx_ai_scan_modal') !== false;
    }

    private function hasManagementCapability(): bool
    {
        return !function_exists('current_user_can') || current_user_can($this->capability());
    }

    /** @param array<string,mixed> $context */
    private function audit(string $severity, string $event, array $context): void
    {
        if (function_exists('do_action')) {
            do_action('shieldx_audit_event', $severity, $event, $context, []);
        }
    }

    /** @param array<string,string> $query */
    private function redirect(array $query): void
    {
        $url = $this->adminUrl('admin.php?page=' . self::PAGE);
        $url = function_exists('add_query_arg') ? (string) add_query_arg($query, $url) : $url . '&' . http_build_query($query);
        if (function_exists('wp_safe_redirect')) {
            wp_safe_redirect($url);
        }
        exit;
    }

    private function redirectToShadowCopy(string $path, array $result): void
    {
        $url = $this->adminUrl('admin.php?page=shield-x-backup');
        $query = [
            'shieldx_action_path' => $path,
        ] + (!empty($result['backup_job_id']) ? ['shieldx_rate_save' => $result['backup_job_id']] : ['shieldx_shadow_confirmed' => '1']);
        if (!empty($result['restore_id'])) {
            $query['shieldx_trust_restore_point'] = (string) $result['restore_id'];
        }
        if (!empty($result['automatic_backup_disabled'])) {
            $query['shieldx_trust_backup_disabled'] = '1';
        }
        $url = function_exists('add_query_arg') ? (string) add_query_arg($query, $url) : $url . '&' . http_build_query($query);
        if (function_exists('wp_safe_redirect')) {
            wp_safe_redirect($url . (empty($result['backup_job_id']) ? '#shieldx-file-shadow-copies' : ''));
        }
        exit;
    }

    private function currentUserId(): int
    {
        return function_exists('get_current_user_id') ? max(0, (int) get_current_user_id()) : 0;
    }

    private function capability(): string
    {
        return defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options';
    }

    /** @param callable $callback */
    private function addAction(string $hook, callable $callback, int $priority = 10, int $acceptedArgs = 1): void
    {
        if (function_exists('add_action')) {
            add_action($hook, $callback, $priority, $acceptedArgs);
        }
    }

    /** @param callable $callback */
    private function addFilter(string $hook, callable $callback, int $priority = 10, int $acceptedArgs = 1): void
    {
        if (function_exists('add_filter')) {
            add_filter($hook, $callback, $priority, $acceptedArgs);
        }
    }

    private function postedRaw(string $key, int $limit): string
    {
        // phpcs:disable WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- assertRequest verifies the request nonce before this method is called; API keys must not be field-sanitized because that can alter valid credentials.
        $value = isset($_POST[$key]) && is_scalar($_POST[$key]) ? (string) $_POST[$key] : '';
        $value = function_exists('wp_unslash') ? (string) wp_unslash($value) : stripslashes($value);
        // phpcs:enable WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash
        $value = trim($value);

        return function_exists('mb_substr') ? (string) mb_substr($value, 0, $limit) : substr($value, 0, $limit);
    }

    private function queryText(string $key, int $limit): string
    {
        // phpcs:disable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Read-only query values are unslashed and sanitized before use.
        $value = isset($_GET[$key]) && is_scalar($_GET[$key]) ? (string) $_GET[$key] : '';
        $value = function_exists('wp_unslash') ? (string) wp_unslash($value) : stripslashes($value);
        // phpcs:enable WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash
        $value = function_exists('sanitize_text_field') ? sanitize_text_field($value) : trim($value);

        return function_exists('mb_substr') ? (string) mb_substr($value, 0, $limit) : substr($value, 0, $limit);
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

    private function label(string $value): string
    {
        return ucwords(str_replace('_', ' ', $value));
    }
}
// phpcs:enable
