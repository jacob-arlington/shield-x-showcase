<?php

declare(strict_types=1);

namespace ShieldXPulse;

use ShieldX\Admin\Iconoir;
use ShieldX\Core\AddonRegistry;
use ShieldX\Core\SchedulerBridge;
use ShieldX\Security\AuditLogger;
use ShieldX\Storage\FileStorage;
use ShieldX\Support\ExternalRunnerToken;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- Pulse admin output is escaped through local helpers or wp_kses allowlists before echoing.
// phpcs:disable WordPress.Security.NonceVerification.Missing,WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Admin POST handlers verify nonces centrally; the external trigger is protected by the saved Pulse token; request values are read through local helpers.

final class PulsePlugin
{
    public const ID = 'shieldx-pulse';
    public const PAGE = 'shield-x-pulse';
    public const CRON_HOOK = 'shieldx_pulse_run';
    public const AVAILABILITY_RETRY_HOOK = 'shieldx_pulse_availability_retry';
    private const NONCE_SAVE = 'shieldx_pulse_save';
    private const NONCE_RUN = 'shieldx_pulse_run_now';
    private const NONCE_TRUST = 'shieldx_pulse_trust_baseline';
    private const NONCE_IGNORE_ANOMALY = 'shieldx_pulse_ignore_anomaly';
    private const NONCE_ROTATE_TOKEN = 'shieldx_pulse_rotate_token';
    private const STATUS_SUMMARY_TRANSIENT = 'shieldx_pulse_status_summary';
    private const STATUS_SUMMARY_TTL_SECONDS = 30;
    private const EXTERNAL_RUNNER_THROTTLE_SECONDS = 60;
    private const MANUAL_RUN_BUDGET_SECONDS = 45;

    /** @var self|null */
    private static $instance;

    /** @var bool */
    private $booted = false;

    /** @var array<string,mixed>|null */
    private $statusSummaryCache;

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
        if (class_exists(SchedulerBridge::class)) {
            $this->addFilter(SchedulerBridge::TASKS_FILTER, [$this, 'registerSchedulerTasks']);
            $this->addFilter(SchedulerBridge::TASK_DISPLAY_FILTER, [$this, 'hydrateSchedulerTaskDisplay']);
            $this->addAction(SchedulerBridge::SELF_HEAL_ACTION, [$this, 'maybeSelfHealScheduled']);
        }
        $this->addFilter('cron_schedules', [$this, 'registerCronSchedules']);
        $this->addAction('admin_enqueue_scripts', [$this, 'enqueueAdmin']);
        $this->addAction(self::CRON_HOOK, [$this, 'runScheduled']);
        $this->addAction(self::AVAILABILITY_RETRY_HOOK, [$this, 'runAvailabilityRetry']);
        $this->addAction('init', [$this, 'maybeRunExternalTrigger']);
        $this->addAction('shutdown', [$this, 'recordTraffic']);
        $this->addAction('shutdown', [$this, 'recordCronHeartbeat']);
        $this->addFilter('wp_mail', [$this, 'recordMailAttempt']);
        $this->addFilter('pre_wp_mail', [$this, 'recordPreemptedMail'], PHP_INT_MAX, 2);
        $this->addAction('wp_mail_succeeded', [$this, 'recordMailSuccess']);
        $this->addAction('wp_mail_failed', [$this, 'recordMailFailure']);
        $this->addAction('shutdown', [$this, 'flushPendingMailAttempts'], PHP_INT_MAX);
        $this->addAction('admin_post_shieldx_pulse_save', [$this, 'saveSettings']);
        $this->addAction('admin_post_shieldx_pulse_run', [$this, 'runNow']);
        $this->addAction('admin_post_shieldx_pulse_trust_baseline', [$this, 'trustBaseline']);
        $this->addAction('admin_post_shieldx_pulse_ignore_anomaly', [$this, 'ignoreAnomaly']);
        $this->addAction('admin_post_shieldx_pulse_rotate_token', [$this, 'rotateExternalToken']);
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
            'name' => 'SHIELD-X Pulse',
            'version' => SHIELDX_PULSE_VERSION,
            'min_shieldx_version' => '1.0.1',
            'addon_api_version' => 1,
            'admin_page' => self::PAGE,
            'capability' => $this->capability(),
            'icon' => 'activity',
            'status_provider' => [$this, 'statusSummary'],
            'external_paths' => ['/autopulse'],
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
            'page_title' => 'SHIELD-X Pulse',
            'menu_title' => 'Pulse',
            'capability' => $this->capability(),
            'menu_slug' => self::PAGE,
            'callback' => [$this, 'renderPage'],
            'position' => 58,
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
        $open = (int) ($summary['open_anomalies'] ?? 0);
        $actions[] = [
            'id' => self::ID,
            'label' => 'SHIELD-X Pulse',
            'href' => $this->adminUrl('admin.php?page=' . self::PAGE),
            'icon' => 'activity',
            'active' => $activePage === self::PAGE,
            'warning' => $open > 0,
            'notice' => false,
            'priority' => 20,
            'screen_reader_text' => $open > 0 ? sprintf('SHIELD-X Pulse, %d open anomalies', $open) : 'SHIELD-X Pulse',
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
        $events['pulse.website_down'] = [
            'label' => 'Pulse downtime',
            'group' => 'SHIELD-X Pulse',
            'description' => 'A monitored public URL is unavailable or returning an unexpected status.',
            'critical' => true,
            'noisy' => false,
            'profiles' => ['normal', 'extreme', 'panic'],
        ];
        $events['pulse.website_anomaly'] = [
            'label' => 'Pulse website anomaly',
            'group' => 'SHIELD-X Pulse',
            'description' => 'Speed, content, title, H1, size, redirect, or suspicious HTML changed twice in a row.',
            'critical' => false,
            'noisy' => false,
            'profiles' => ['normal', 'extreme', 'panic'],
        ];
        $events['pulse.traffic_anomaly'] = [
            'label' => 'Pulse traffic anomaly',
            'group' => 'SHIELD-X Pulse',
            'description' => 'Unexpected traffic, login pressure, probing, status-code, user-agent, referrer, or country/header shifts were detected.',
            'critical' => false,
            'noisy' => true,
            'profiles' => ['extreme', 'panic'],
        ];
        $events['pulse.website_recovered'] = [
            'label' => 'Pulse website recovered',
            'group' => 'SHIELD-X Pulse',
            'description' => 'A previously open website anomaly returned to normal.',
            'critical' => false,
            'noisy' => true,
            'profiles' => ['extreme', 'panic'],
        ];
        $events['pulse.traffic_recovered'] = [
            'label' => 'Pulse traffic recovered',
            'group' => 'SHIELD-X Pulse',
            'description' => 'A previously open traffic anomaly returned to normal.',
            'critical' => false,
            'noisy' => true,
            'profiles' => ['panic'],
        ];
        $events['pulse.mail_anomaly'] = [
            'label' => 'Pulse mail anomaly',
            'group' => 'SHIELD-X Pulse',
            'description' => 'WordPress mail delivery failed or outgoing mail volume changed sharply.',
            'critical' => true,
            'noisy' => false,
            'profiles' => ['normal', 'extreme', 'panic'],
        ];
        $events['pulse.mail_recovered'] = [
            'label' => 'Pulse mail recovered',
            'group' => 'SHIELD-X Pulse',
            'description' => 'A previously open WordPress mail anomaly returned to normal.',
            'critical' => false,
            'noisy' => true,
            'profiles' => ['extreme', 'panic'],
        ];
        $events['pulse.cron_anomaly'] = [
            'label' => 'Pulse cron pending',
            'group' => 'SHIELD-X Pulse',
            'description' => 'WordPress cron has pending work waiting for site traffic to wake the schedule.',
            'critical' => false,
            'noisy' => false,
            'profiles' => ['normal', 'extreme', 'panic'],
        ];
        $events['pulse.cron_recovered'] = [
            'label' => 'Pulse cron recovered',
            'group' => 'SHIELD-X Pulse',
            'description' => 'A previously stale WordPress cron heartbeat returned to normal.',
            'critical' => false,
            'noisy' => true,
            'profiles' => ['extreme', 'panic'],
        ];
        $events['pulse.early_waf_anomaly'] = [
            'label' => 'Pulse early WAF anomaly',
            'group' => 'SHIELD-X Pulse',
            'description' => 'The Recovery early WAF helper stopped producing pre-WordPress heartbeats or is not active in PHP.',
            'critical' => true,
            'noisy' => false,
            'profiles' => ['normal', 'extreme', 'panic'],
        ];
        $events['pulse.early_waf_recovered'] = [
            'label' => 'Pulse early WAF recovered',
            'group' => 'SHIELD-X Pulse',
            'description' => 'The Recovery early WAF helper heartbeat returned to normal.',
            'critical' => false,
            'noisy' => true,
            'profiles' => ['extreme', 'panic'],
        ];

        return $events;
    }

    public function enqueueAdmin(string $hook): void
    {
        if (!in_array($hook, ['admin_page_' . self::PAGE, 'shield-x_page_' . self::PAGE], true)) {
            return;
        }

        if (!function_exists('wp_enqueue_script') || !function_exists('plugins_url') || !defined('SHIELDX_PULSE_DIR')) {
            return;
        }

        wp_enqueue_script(
            'shieldx-pulse-admin',
            plugins_url('assets/pulse-admin.js', SHIELDX_PULSE_DIR . 'addon.php'),
            [],
            $this->assetVersion('assets/pulse-admin.js'),
            true
        );
    }

    /**
     * @param array<string,array<string,mixed>> $schedules
     * @return array<string,array<string,mixed>>
     */
    public function registerCronSchedules(array $schedules): array
    {
        $settings = PulseSettings::fromWordPress();
        $minutes = $settings->customIntervalMinutes();
        $schedules[PulseSettings::CRON_CUSTOM_RECURRENCE] = [
            'interval' => $minutes * 60,
            'display' => sprintf('Every %d minutes', $minutes),
        ];
        if (!isset($schedules['weekly'])) {
            $schedules['weekly'] = [
                'interval' => 7 * 24 * 60 * 60,
                'display' => 'Once Weekly',
            ];
        }

        return $schedules;
    }

    /**
     * @return array<string,mixed>
     */
    public function statusSummary(): array
    {
        if (is_array($this->statusSummaryCache)) {
            return $this->statusSummaryCache;
        }

        if (function_exists('get_transient')) {
            try {
                $transient = get_transient(self::STATUS_SUMMARY_TRANSIENT);
                if (is_array($transient)) {
                    $this->statusSummaryCache = $transient;

                    return $this->statusSummaryCache;
                }
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X Pulse status cache read failed: ' . $error->getMessage());
            }
        }

        $repository = PulseRepository::fromWordPress();
        (new EarlyWafPulse())->sync(PulseSettings::fromWordPress(), $repository);

        $this->statusSummaryCache = $repository->summary();
        if (function_exists('set_transient')) {
            try {
                set_transient(self::STATUS_SUMMARY_TRANSIENT, $this->statusSummaryCache, self::STATUS_SUMMARY_TTL_SECONDS);
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X Pulse status cache write failed: ' . $error->getMessage());
            }
        }

        return $this->statusSummaryCache;
    }

    /**
     * @param array<int,array<string,mixed>> $tasks
     * @return array<int,array<string,mixed>>
     */
    public function registerSchedulerTasks(array $tasks): array
    {
        $settings = PulseSettings::fromWordPress();
        $recurrence = $settings->recurrence() === PulseSettings::RECURRENCE_CUSTOM ? 'custom' : $settings->recurrence();
        $tasks[] = [
            'id' => 'addon.pulse.run',
            'module' => 'Pulse',
            'label' => 'Pulse checks',
            'description' => 'Runs website, traffic, mail, cron, and early-WAF Pulse checks.',
            'hook' => self::CRON_HOOK,
            'args' => [],
            'enabled' => $settings->enabled(),
            'recurrence' => $recurrence,
            'min_custom_minutes' => 1,
            'custom_interval_minutes' => $settings->customIntervalMinutes(),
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
            if ((string) ($task['id'] ?? '') !== 'addon.pulse.run') {
                continue;
            }

            $tasks[$index]['last_run_at'] = (string) ($summary['last_run_at'] ?? '');
            $tasks[$index]['last_status'] = (int) ($summary['open_anomalies'] ?? 0) > 0
                ? 'anomaly'
                : ((string) ($summary['last_run_at'] ?? '') !== '' ? 'healthy' : '');
        }

        return $tasks;
    }

    /**
     * @param array<string,mixed> $settings
     */
    public function saveSchedulerTask(string $taskId, array $settings): void
    {
        if ($taskId !== 'addon.pulse.run') {
            return;
        }

        $current = PulseSettings::fromWordPress()->all();
        PulseSettings::save(array_merge($current, [
            'enabled' => !empty($settings['enabled']),
            'recurrence' => (string) ($settings['recurrence'] ?? '') === 'custom' ? PulseSettings::RECURRENCE_CUSTOM : (string) ($settings['recurrence'] ?? 'hourly'),
            'custom_interval_minutes' => max(1, min(1440, (int) ($settings['custom_interval_minutes'] ?? $current['custom_interval_minutes'] ?? 5))),
        ]));
        $this->clearStatusSummaryCache();
    }

    public function runSchedulerTask(string $taskId): void
    {
        if ($taskId !== 'addon.pulse.run') {
            return;
        }

        $settings = PulseSettings::fromWordPress();
        $this->runScheduledPulse($settings);
        $this->clearStatusSummaryCache();
    }

    public function clearSchedulerTask(string $taskId): void
    {
        if ($taskId === 'addon.pulse.run') {
            $this->clearScheduled();
        }
    }

    public function activate(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) !== self::ID) {
            return;
        }

        PulseRepository::fromWordPress()->ensure();
        $this->clearStatusSummaryCache();
        if ($this->schedulerControlsTask('addon.pulse.run')) {
            $this->clearScheduled();
            $this->refreshScheduler();
            return;
        }

        $this->ensureScheduled(PulseSettings::fromWordPress());
    }

    public function deactivate(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) !== self::ID) {
            return;
        }

        $this->clearScheduled();
        $this->clearAvailabilityRetry();
        $this->clearStatusSummaryCache();
    }

    public function uninstall(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) !== self::ID) {
            return;
        }

        $this->clearScheduled();
        $this->clearAvailabilityRetry();
        $this->clearStatusSummaryCache();
        if (function_exists('delete_option')) {
            delete_option(PulseSettings::OPTION_NAME);
        }
        PulseRepository::fromWordPress()->remove();
    }

    public function runScheduled(): void
    {
        $settings = PulseSettings::fromWordPress();
        if (!$settings->enabled()) {
            return;
        }

        $this->runScheduledPulse($settings);
        $this->clearStatusSummaryCache();
    }

    public function runAvailabilityRetry(): void
    {
        $settings = PulseSettings::fromWordPress();
        if (!$settings->enabled() || !$settings->websiteEnabled()) {
            $this->clearAvailabilityRetry();
            return;
        }

        $this->runPulse($settings, null, null, true);
    }

    public function ensureScheduledOnLoad(): void
    {
        $this->maybeSelfHealScheduled();
    }

    public function maybeSelfHealScheduled(): void
    {
        if (function_exists('get_transient')) {
            try {
                if (get_transient('shieldx_pulse_schedule_checked')) {
                    return;
                }
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X Pulse schedule cache read failed: ' . $error->getMessage());
            }
        }

        if ($this->schedulerControlsTask('addon.pulse.run')) {
            $this->clearScheduled();
            if (function_exists('set_transient')) {
                $this->safeSetTransient('shieldx_pulse_schedule_checked', 1, 60);
            }
            return;
        }

        $this->ensureScheduled(PulseSettings::fromWordPress());
        if (function_exists('set_transient')) {
            $this->safeSetTransient('shieldx_pulse_schedule_checked', 1, 60);
        }
    }

    public function runNow(): void
    {
        $this->assertAdminAction(self::NONCE_RUN);
        $settings = PulseSettings::fromWordPress();
        $result = $this->runPulse($settings, null, $this->manualRunDeadline());
        $this->clearStatusSummaryCache();
        $this->redirect(['shieldx_pulse' => (string) ($result['website']['status'] ?? '') === 'time_budget_reached' ? 'partial' : 'ran']);
    }

    public function saveSettings(): void
    {
        $this->assertAdminAction(self::NONCE_SAVE);
        if ($this->postedFlag('rotate_external_token')) {
            PulseSettings::rotateExternalToken();
            $this->redirect(['shieldx_pulse' => 'token_rotated']);
        }

        $posted = $this->postedSettings();
        $settings = PulseSettings::save($posted);
        PulseRepository::fromWordPress()->ensure();
        $this->clearStatusSummaryCache();
        $this->clearScheduled();
        if (!$settings->enabled() || !$settings->websiteEnabled()) {
            $this->clearAvailabilityRetry();
        }
        if ($this->schedulerControlsTask('addon.pulse.run')) {
            $this->refreshScheduler();
            $this->redirect(['shieldx_pulse' => 'saved']);
        }
        $this->ensureScheduled($settings);
        $this->redirect(['shieldx_pulse' => 'saved']);
    }

    public function trustBaseline(): void
    {
        $this->assertAdminAction(self::NONCE_TRUST);
        $settings = PulseSettings::fromWordPress();
        $repository = PulseRepository::fromWordPress();
        if (!$repository->trustCurrentBaselines()) {
            $this->clearStatusSummaryCache();
            $this->redirect(['shieldx_pulse' => 'baseline_failed']);
        }

        $result = $this->runPulse($settings, $repository, $this->manualRunDeadline());
        $this->clearStatusSummaryCache();
        $this->redirect([
            'shieldx_pulse' => (string) ($result['website']['status'] ?? '') === 'time_budget_reached'
                ? 'baseline_partial'
                : 'baseline_ran',
        ]);
    }

    public function ignoreAnomaly(): void
    {
        $this->assertAdminAction(self::NONCE_IGNORE_ANOMALY);
        $anomalyId = $this->postedText('anomaly_id');
        $userId = function_exists('get_current_user_id') ? max(0, (int) get_current_user_id()) : 0;
        if (!PulseRepository::fromWordPress()->ignoreOpenAnomaly($anomalyId, $userId)) {
            $this->clearStatusSummaryCache();
            $this->redirect(['shieldx_pulse' => 'ignore_failed']);
        }

        $this->safeDoAction('shieldx_audit_event', 'info', 'pulse.anomaly_ignored', [
            'anomaly_id' => $anomalyId,
        ], ['time' => gmdate('c')]);
        $this->clearStatusSummaryCache();
        $this->redirect(['shieldx_pulse' => 'ignored']);
    }

    public function rotateExternalToken(): void
    {
        $this->assertAdminAction(self::NONCE_ROTATE_TOKEN);
        PulseSettings::rotateExternalToken();
        $this->clearStatusSummaryCache();
        $this->redirect(['shieldx_pulse' => 'token_rotated']);
    }

    public function maybeRunExternalTrigger(): void
    {
        static $ran = false;
        if ($ran) {
            return;
        }

        $path = $this->requestPath();
        if (!ExternalRunnerToken::matchesEndpointPath($path, '/autopulse')) {
            return;
        }
        $ran = true;

        $settings = PulseSettings::fromWordPress();
        $token = $this->externalTokenFromRequest();
        $runnerStatus = $this->externalRunnerStatus($settings, $token);
        if ($runnerStatus === 'forbidden') {
            status_header(403);
            exit;
        }
        if ($runnerStatus === 'pulse_disabled') {
            status_header(409);
            $this->sendJson([
                'ok' => false,
                'status' => 'pulse_disabled',
                'message' => 'Pulse is disabled.',
            ]);
        }

        $throttle = $this->externalRunnerThrottle($token);
        if (!empty($throttle['limited'])) {
            if (function_exists('status_header')) {
                status_header(429);
            } else {
                http_response_code(429);
            }
            if (!headers_sent()) {
                header('Retry-After: ' . (string) ($throttle['retry_after'] ?? self::EXTERNAL_RUNNER_THROTTLE_SECONDS));
            }
            $this->sendJson([
                'ok' => false,
                'status' => 'throttled',
                'retry_after' => (int) ($throttle['retry_after'] ?? self::EXTERNAL_RUNNER_THROTTLE_SECONDS),
            ]);
        }

        $result = $this->runPulse($settings);
        $this->sendJson(['ok' => true, 'result' => $result]);
    }

    public function recordTraffic(): void
    {
        (new TrafficPulse())->recordCurrentRequest(PulseSettings::fromWordPress(), PulseRepository::fromWordPress());
    }

    public function recordCronHeartbeat(): void
    {
        if (!function_exists('wp_doing_cron') || !wp_doing_cron()) {
            return;
        }

        (new CronPulse())->recordHeartbeat(PulseSettings::fromWordPress(), PulseRepository::fromWordPress());
    }

    /**
     * @param mixed $mail
     * @return mixed
     */
    public function recordMailAttempt($mail)
    {
        return (new MailPulse())->recordAttempt(PulseSettings::fromWordPress(), PulseRepository::fromWordPress(), $mail);
    }

    /**
     * @param mixed $preempt
     * @param mixed $mail
     * @return mixed
     */
    public function recordPreemptedMail($preempt, $mail)
    {
        return (new MailPulse())->recordPreemptedMail(PulseSettings::fromWordPress(), PulseRepository::fromWordPress(), $preempt, $mail);
    }

    /**
     * @param mixed $mail
     */
    public function recordMailSuccess($mail): void
    {
        (new MailPulse())->recordSuccess(PulseSettings::fromWordPress(), PulseRepository::fromWordPress(), $mail);
    }

    /**
     * @param mixed $error
     */
    public function recordMailFailure($error): void
    {
        (new MailPulse())->recordFailure(PulseSettings::fromWordPress(), PulseRepository::fromWordPress(), $error);
    }

    public function flushPendingMailAttempts(): void
    {
        (new MailPulse())->flushPendingAttempts(PulseSettings::fromWordPress(), PulseRepository::fromWordPress());
    }

    public function renderPage(): void
    {
        if (function_exists('current_user_can') && !current_user_can($this->capability())) {
            wp_die('You do not have permission to manage SHIELD-X Pulse.');
        }

        $settings = PulseSettings::fromWordPress();
        $repository = PulseRepository::fromWordPress();
        $summary = $repository->summary();
        $state = $repository->readState();
        $notice = $this->requestQueryText('shieldx_pulse', '');
        $open = $this->openAnomalies($state);
        $urls = $settings->monitoredUrls();
        ?>
        <div class="wrap shieldx-admin shieldx-pulse-page" data-shieldx-admin>
            <header class="shieldx-header">
                <div>
                    <span class="shieldx-kicker"><?php echo $this->escHtml('Website Pulse'); ?></span>
                    <h1 class="shieldx-title-row">
                        <span><?php echo $this->escHtml('SHIELD-X Pulse'); ?></span>
                        <span class="<?php echo $this->escAttr('shieldx-status-pill shieldx-status-pill--' . ((int) ($summary['open_anomalies'] ?? 0) > 0 ? 'warn' : 'good')); ?>">
                            <?php echo $this->escHtml((int) ($summary['open_anomalies'] ?? 0) > 0 ? 'Anomalies open' : 'Quiet'); ?>
                        </span>
                    </h1>
                    <p><?php echo $this->escHtml('Monitors public availability, speed, content drift, unexpected traffic, mail behavior, and WordPress cron health from inside SHIELD-X.'); ?></p>
                </div>
                <div class="shieldx-header-meta">
                    <form method="post" action="<?php echo $this->escUrl($this->adminUrl('admin-post.php')); ?>">
                        <?php $this->nonceField(self::NONCE_RUN); ?>
                        <input type="hidden" name="action" value="shieldx_pulse_run">
                        <button type="submit" class="button button-primary"><?php echo $this->escHtml('Run now'); ?></button>
                    </form>
                    <a class="shieldx-header-button shieldx-header-button--icon" href="<?php echo $this->escUrl($this->adminUrl('admin.php?page=shield-x')); ?>" title="<?php echo $this->escAttr('Back to Overview'); ?>">
                        <span class="dashicons dashicons-arrow-left-alt2" aria-hidden="true"></span>
                        <span class="shieldx-screen-reader-text"><?php echo $this->escHtml('Back to Overview'); ?></span>
                    </a>
                </div>
            </header>

            <?php if ($notice !== '') : ?>
                <div class="notice notice-success is-dismissible">
                    <p><?php echo $this->escHtml($this->noticeText($notice)); ?></p>
                </div>
            <?php endif; ?>

            <section class="shieldx-metrics" aria-label="<?php echo $this->escAttr('Pulse summary'); ?>">
                <?php $this->metric('Open anomalies', (string) (int) ($summary['open_anomalies'] ?? 0), (int) ($summary['open_anomalies'] ?? 0) > 0 ? 'warn' : 'good'); ?>
                <?php $this->metric('Last run', $summary['last_run_at'] !== '' ? $this->timeLabel((string) $summary['last_run_at']) : 'Never', 'info'); ?>
                <?php $this->metric('Website checks', (string) (int) ($summary['website_checks'] ?? 0), 'info'); ?>
                <?php $this->metric('Mail 24h', (string) (int) ($summary['mail_attempts_24h'] ?? 0), (int) ($summary['mail_failures_24h'] ?? 0) > 0 ? 'warn' : 'info'); ?>
                <?php $this->metric('Cron', $this->cronStatusLabel((string) ($summary['cron_status'] ?? 'watching')), $this->cronStatusTone((string) ($summary['cron_status'] ?? 'watching'))); ?>
                <?php $this->metric('Early WAF', $this->earlyWafStatusLabel((string) ($summary['early_waf_status'] ?? 'not_installed')), $this->earlyWafStatusTone((string) ($summary['early_waf_status'] ?? 'not_installed'))); ?>
                <?php $this->metric('Mode', $settings->enabled() ? 'Enabled' : 'Paused', $settings->enabled() ? 'good' : 'warn'); ?>
            </section>

            <section class="shieldx-grid shieldx-grid--two">
                <article class="shieldx-panel shieldx-panel--full">
                    <div class="shieldx-section-title">
                        <div>
                            <span class="shieldx-kicker"><?php echo $this->escHtml('Anomaly queue'); ?></span>
                            <h2><?php echo $this->escHtml('Open Pulse signals'); ?></h2>
                        </div>
                    </div>
                    <?php if ($open === []) : ?>
                        <p class="shieldx-empty"><?php echo $this->escHtml('No open Pulse anomalies.'); ?></p>
                    <?php else : ?>
                        <div class="shieldx-rule-table-wrap">
                            <table class="widefat striped">
                                <thead>
                                    <tr>
                                        <th><?php echo $this->escHtml('Signal'); ?></th>
                                        <th><?php echo $this->escHtml('Source'); ?></th>
                                        <th><?php echo $this->escHtml('Details'); ?></th>
                                        <th><?php echo $this->escHtml('Updated'); ?></th>
                                        <th><?php echo $this->escHtml('Action'); ?></th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ($open as $anomaly) : ?>
                                        <?php $action = $this->anomalyAction($anomaly); ?>
                                        <?php
                                        $actions = [[
                                            'label' => $action['label'],
                                            'url' => $this->adminUrl($action['path']),
                                            'class' => 'button button-small',
                                        ]];
                                        if (function_exists('apply_filters')) {
                                            $filtered = apply_filters('shieldx_pulse_anomaly_actions', $actions, $anomaly, 'pulse_row');
                                            $actions = is_array($filtered) ? $filtered : $actions;
                                        }
                                        ?>
                                        <tr>
                                            <td><strong><?php echo $this->escHtml((string) ($anomaly['message'] ?? $anomaly['type'] ?? 'Pulse anomaly')); ?></strong></td>
                                            <td><?php echo $this->escHtml((string) ($anomaly['source'] ?? 'pulse')); ?></td>
                                            <td><?php echo $this->escHtml($this->anomalyDetails($anomaly)); ?></td>
                                            <td><?php echo $this->escHtml($this->timeLabel((string) ($anomaly['updated_at'] ?? ''))); ?></td>
                                            <td>
                                                <div class="shieldx-pulse-anomaly-actions">
                                                    <?php foreach ($actions as $rowAction) : ?>
                                                        <?php if (!is_array($rowAction) || empty($rowAction['url']) || empty($rowAction['label'])) : ?>
                                                            <?php continue; ?>
                                                        <?php endif; ?>
                                                        <a class="<?php echo $this->escAttr((string) ($rowAction['class'] ?? 'button button-small')); ?>" href="<?php echo $this->escUrl((string) $rowAction['url']); ?>"><?php echo $this->escHtml((string) $rowAction['label']); ?></a>
                                                    <?php endforeach; ?>
                                                    <form method="post" action="<?php echo $this->escUrl($this->adminUrl('admin-post.php')); ?>">
                                                        <?php $this->nonceField(self::NONCE_IGNORE_ANOMALY); ?>
                                                        <input type="hidden" name="action" value="shieldx_pulse_ignore_anomaly">
                                                        <input type="hidden" name="anomaly_id" value="<?php echo $this->escAttr((string) ($anomaly['id'] ?? '')); ?>">
                                                        <button type="submit" class="button button-small"><?php echo $this->escHtml('Ignore'); ?></button>
                                                    </form>
                                                </div>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                </article>

                <article class="shieldx-panel shieldx-panel--full">
                    <div class="shieldx-section-title">
                        <div>
                            <span class="shieldx-kicker"><?php echo $this->escHtml('Settings'); ?></span>
                            <h2><?php echo $this->escHtml('Balanced monitoring'); ?></h2>
                        </div>
                    </div>
                    <form id="shieldx-pulse-settings-form" method="post" action="<?php echo $this->escUrl($this->adminUrl('admin-post.php')); ?>" class="shieldx-pulse-settings-form">
                        <?php $this->nonceField(self::NONCE_SAVE); ?>
                        <input type="hidden" name="action" value="shieldx_pulse_save">
                        <div class="shieldx-pulse-settings">
                            <section class="shieldx-pulse-settings-section" aria-labelledby="shieldx-pulse-modules-title">
                                <h3 id="shieldx-pulse-modules-title"><?php echo $this->escHtml('Modules'); ?></h3>
                                <div class="shieldx-pulse-toggle-grid">
                                    <?php $this->checkbox('enabled', $settings->enabled(), 'Enable Pulse'); ?>
                                    <?php $this->checkbox('website_enabled', $settings->websiteEnabled(), 'Website Pulse'); ?>
                                    <?php $this->checkbox('traffic_enabled', $settings->trafficEnabled(), 'Traffic Pulse'); ?>
                                    <?php $this->checkbox('mail_enabled', $settings->mailEnabled(), 'Mail Pulse'); ?>
                                    <?php $this->checkbox('cron_enabled', $settings->cronEnabled(), 'Cron Pulse'); ?>
                                </div>
                            </section>

                            <div class="shieldx-pulse-settings-split">
                                <section class="shieldx-pulse-settings-section" aria-labelledby="shieldx-pulse-cadence-title">
                                    <h3 id="shieldx-pulse-cadence-title"><?php echo $this->escHtml('Run cadence'); ?></h3>
                                    <div class="shieldx-pulse-cadence-control">
                                        <select id="shieldx_pulse_recurrence" name="recurrence" aria-labelledby="shieldx-pulse-cadence-title">
                                            <?php foreach (['hourly' => 'Hourly', 'twicedaily' => 'Twice daily', 'daily' => 'Daily', 'weekly' => 'Weekly', PulseSettings::RECURRENCE_CUSTOM => 'Every'] as $value => $label) : ?>
                                                <option value="<?php echo $this->escAttr($value); ?>"<?php selected($settings->recurrence(), $value); ?>><?php echo $this->escHtml($label); ?></option>
                                            <?php endforeach; ?>
                                        </select>
                                        <span class="shieldx-pulse-custom-cadence" data-shieldx-pulse-custom-cadence data-shieldx-select-conditional data-shieldx-select-name="recurrence" data-shieldx-select-value="<?php echo $this->escAttr(PulseSettings::RECURRENCE_CUSTOM); ?>"<?php if ($settings->recurrence() !== PulseSettings::RECURRENCE_CUSTOM) : ?> hidden<?php endif; ?>>
                                            <label for="shieldx_pulse_custom_interval_minutes">
                                                <?php echo $this->escHtml('Every'); ?>
                                                <input id="shieldx_pulse_custom_interval_minutes" type="number" name="custom_interval_minutes" value="<?php echo $this->escAttr((string) $settings->customIntervalMinutes()); ?>" min="1" max="1440" step="1">
                                                <?php echo $this->escHtml('minutes'); ?>
                                            </label>
                                        </span>
                                    </div>
                                </section>

                                <section class="shieldx-pulse-settings-section" aria-labelledby="shieldx-pulse-performance-title">
                                    <h3 id="shieldx-pulse-performance-title"><?php echo $this->escHtml('Performance'); ?></h3>
                                    <label class="shieldx-pulse-field">
                                        <span><?php echo $this->escHtml('Traffic sample 1 in'); ?></span>
                                        <input type="number" name="traffic_sample_rate" value="<?php echo $this->escAttr((string) $settings->trafficSampleRate()); ?>" min="1" max="100">
                                    </label>
                                    <p class="description"><?php echo $this->escHtml('Normal public page views are sampled and weighted; login, admin, 404, and WAF near-miss requests are always recorded.'); ?></p>
                                </section>
                            </div>

                            <section class="shieldx-pulse-settings-section" aria-labelledby="shieldx-pulse-website-title">
                                <div class="shieldx-pulse-website-grid">
                                    <div class="shieldx-pulse-website-block">
                                        <h3 id="shieldx-pulse-website-title"><?php echo $this->escHtml('Website Pulse'); ?></h3>
                                        <label class="shieldx-pulse-field shieldx-pulse-field--full" for="shieldx_pulse_urls">
                                            <span><?php echo $this->escHtml('Monitored paths'); ?></span>
                                            <textarea id="shieldx_pulse_urls" name="monitored_urls" rows="5" class="large-text code"><?php echo $this->escTextarea($this->urlsTextarea($urls)); ?></textarea>
                                        </label>
                                    </div>
                                    <fieldset class="shieldx-pulse-fieldset">
                                        <legend><?php echo $this->escHtml('Sensitivity'); ?></legend>
                                        <div class="shieldx-pulse-field-grid">
                                            <label class="shieldx-pulse-field">
                                                <span><?php echo $this->escHtml('Slow after ms'); ?></span>
                                                <input type="number" name="slow_min_ms" value="<?php echo $this->escAttr((string) $settings->slowMinMs()); ?>" min="300" max="15000">
                                            </label>
                                            <label class="shieldx-pulse-field">
                                                <span><?php echo $this->escHtml('Content change %'); ?></span>
                                                <input type="number" name="content_change_percent" value="<?php echo $this->escAttr((string) $settings->contentChangePercent()); ?>" min="5" max="95">
                                            </label>
                                            <label class="shieldx-pulse-field">
                                                <span><?php echo $this->escHtml('Traffic multiplier'); ?></span>
                                                <input type="number" step="0.1" name="traffic_spike_multiplier" value="<?php echo $this->escAttr((string) $settings->trafficSpikeMultiplier()); ?>" min="1.5" max="12">
                                            </label>
                                        </div>
                                    </fieldset>
                                </div>
                            </section>

                            <section class="shieldx-pulse-settings-section" aria-labelledby="shieldx-pulse-mail-title">
                                <h3 id="shieldx-pulse-mail-title"><?php echo $this->escHtml('Mail Pulse'); ?></h3>
                                <div class="shieldx-pulse-field-grid">
                                    <label class="shieldx-pulse-field">
                                        <span><?php echo $this->escHtml('Failure rate %'); ?></span>
                                        <input type="number" name="mail_failure_rate_percent" value="<?php echo $this->escAttr((string) $settings->mailFailureRatePercent()); ?>" min="1" max="100">
                                    </label>
                                    <label class="shieldx-pulse-field">
                                        <span><?php echo $this->escHtml('Mail surge multiplier'); ?></span>
                                        <input type="number" step="0.1" name="mail_surge_multiplier" value="<?php echo $this->escAttr((string) $settings->mailSurgeMultiplier()); ?>" min="1.5" max="12">
                                    </label>
                                    <label class="shieldx-pulse-field">
                                        <span><?php echo $this->escHtml('Mail surge min/hour'); ?></span>
                                        <input type="number" name="mail_surge_min_attempts" value="<?php echo $this->escAttr((string) $settings->mailSurgeMinAttempts()); ?>" min="5" max="10000">
                                    </label>
                                </div>
                            </section>

                            <section class="shieldx-pulse-settings-section" aria-labelledby="shieldx-pulse-external-title">
                                <h3 id="shieldx-pulse-external-title"><?php echo $this->escHtml('External runner'); ?></h3>
                                <?php $this->checkbox('external_runner_enabled', $settings->externalRunnerEnabled(), 'Allow protected external Pulse trigger'); ?>
                                <dl class="shieldx-pulse-runner-details">
                                    <div>
                                        <dt><?php echo $this->escHtml('Endpoint'); ?></dt>
                                        <dd><code><?php echo $this->escHtml($this->externalUrl($settings)); ?></code></dd>
                                    </div>
                                    <div>
                                        <dt><?php echo $this->escHtml('Request header'); ?></dt>
                                        <dd class="shieldx-pulse-token-row">
                                            <code><?php echo $this->escHtml('X-Shield-X-Token: ' . $settings->externalToken()); ?></code>
                                            <button type="submit" form="shieldx-pulse-rotate-token-form" class="button button-small shieldx-pulse-token-rotate"><?php echo $this->escHtml('Rotate token'); ?></button>
                                        </dd>
                                    </div>
                                </dl>
                                <p class="description"><?php echo $this->escHtml('Send the token in the request header, not in the URL.'); ?></p>
                                <p class="description">
                                    <?php echo $this->escHtml(sprintf('Token created: %s. Last rotated: %s.', $settings->externalTokenCreatedAt() !== '' ? $settings->externalTokenCreatedAt() : 'unknown', $settings->externalTokenRotatedAt() !== '' ? $settings->externalTokenRotatedAt() : 'never')); ?>
                                </p>
                            </section>
                        </div>
                    </form>
                    <form id="shieldx-pulse-rotate-token-form" method="post" action="<?php echo $this->escUrl($this->adminUrl('admin-post.php')); ?>">
                        <?php $this->nonceField(self::NONCE_ROTATE_TOKEN); ?>
                        <input type="hidden" name="action" value="shieldx_pulse_rotate_token">
                    </form>
                    <div class="shieldx-pulse-form-actions">
                        <button type="submit" form="shieldx-pulse-settings-form" class="button button-primary"><?php echo $this->escHtml('Save Pulse settings'); ?></button>
                        <form method="post" action="<?php echo $this->escUrl($this->adminUrl('admin-post.php')); ?>">
                            <?php $this->nonceField(self::NONCE_TRUST); ?>
                            <input type="hidden" name="action" value="shieldx_pulse_trust_baseline">
                            <button type="submit" class="button"><?php echo $this->escHtml('Trust current baseline'); ?></button>
                        </form>
                    </div>
                </article>
            </section>
        </div>
        <?php
    }

    /**
     * @return array<string,mixed>
     */
    private function runPulse(PulseSettings $settings, ?PulseRepository $repository = null, ?float $websiteDeadline = null, bool $websiteOnly = false): array
    {
        $repository = $repository ?: PulseRepository::fromWordPress();
        $repository->ensure();
        $repository->beginDeferredWrites();
        try {
            $results = ['website' => ['status' => 'disabled'], 'traffic' => ['status' => 'disabled'], 'mail' => ['status' => 'disabled'], 'cron' => ['status' => 'disabled'], 'early_waf' => ['status' => 'disabled']];

            if ($settings->websiteEnabled()) {
                $results['website'] = (new WebsitePulse())->run($settings, $repository, [$this, 'notify'], $websiteDeadline);
            }
            $this->reconcileAvailabilityRetry($results['website']);

            if (!$websiteOnly && $settings->trafficEnabled()) {
                $results['traffic'] = (new TrafficPulse())->analyze($settings, $repository, [$this, 'notify']);
            }

            if (!$websiteOnly && $settings->mailEnabled()) {
                $results['mail'] = (new MailPulse())->analyze($settings, $repository, [$this, 'notify']);
            }

            if (!$websiteOnly && $settings->cronEnabled()) {
                $results['cron'] = (new CronPulse())->analyze($settings, $repository, [$this, 'notify']);
            }

            if (!$websiteOnly) {
                $results['early_waf'] = (new EarlyWafPulse())->analyze($settings, $repository, [$this, 'notify']);
            }
            $this->recordRunCompletion($repository);

            $this->safeDoAction('shieldx_pulse_run_completed', $results, $repository->readState(), $settings->all());

            return $results;
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X Pulse run failed: ' . $error->getMessage());

            return [
                'website' => ['status' => 'failed', 'error' => $error->getMessage()],
                'traffic' => ['status' => 'disabled'],
                'mail' => ['status' => 'disabled'],
                'cron' => ['status' => 'disabled'],
                'early_waf' => ['status' => 'disabled'],
            ];
        } finally {
            try {
                $repository->flushDeferredWrites();
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X Pulse deferred write flush failed: ' . $error->getMessage());
            }
            try {
                $this->clearStatusSummaryCache();
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X Pulse status cache clear failed: ' . $error->getMessage());
            }
        }
    }

    private function runScheduledPulse(PulseSettings $settings): void
    {
        $repository = PulseRepository::fromWordPress();
        $repository->beginDeferredWrites();
        try {
            (new CronPulse())->recordHeartbeat($settings, $repository);
            $this->runPulse($settings, $repository);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X scheduled Pulse failed: ' . $error->getMessage());
        } finally {
            try {
                $repository->flushDeferredWrites();
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X scheduled Pulse deferred write flush failed: ' . $error->getMessage());
            }
        }
    }

    /**
     * @param array<string,mixed> $context
     */
    public function notify(string $severity, string $event, array $context): void
    {
        if (class_exists(AuditLogger::class)) {
            $logger = new AuditLogger(FileStorage::fromWordPress());
            if ($severity === 'critical' && method_exists($logger, 'critical')) {
                $logger->critical($event, $context);
                return;
            }
            if ($severity === 'warning' && method_exists($logger, 'warning')) {
                $logger->warning($event, $context);
                return;
            }
            $logger->info($event, $context);
            return;
        }

        $this->safeDoAction('shieldx_audit_event', $severity, $event, $context, ['time' => gmdate('c')]);
    }

    private function ensureScheduled(PulseSettings $settings): void
    {
        if (!$settings->enabled() || !$settings->websiteEnabled()) {
            $this->clearAvailabilityRetry();
        }

        if (!function_exists('wp_next_scheduled') || !function_exists('wp_schedule_event')) {
            return;
        }

        if ($this->schedulerControlsTask('addon.pulse.run')) {
            $this->clearScheduled();
            return;
        }

        if (!$settings->enabled()) {
            $this->clearScheduled();
            return;
        }

        $desiredSchedule = $settings->cronRecurrence();
        $currentSchedule = function_exists('wp_get_schedule') ? wp_get_schedule(self::CRON_HOOK) : '';
        if ($currentSchedule !== '' && $currentSchedule !== false && $currentSchedule !== $desiredSchedule) {
            $this->clearScheduled();
        }

        if (!wp_next_scheduled(self::CRON_HOOK)) {
            wp_schedule_event(time() + $settings->firstRunDelaySeconds(), $desiredSchedule, self::CRON_HOOK);
        }
    }

    private function clearScheduled(): void
    {
        if (function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook(self::CRON_HOOK);
        }
    }

    /**
     * @param array<string,mixed> $websiteResult
     */
    private function reconcileAvailabilityRetry(array $websiteResult, ?int $now = null): void
    {
        if (empty($websiteResult['availability_retry_needed'])) {
            $this->clearAvailabilityRetry();
            return;
        }

        if (!function_exists('wp_next_scheduled') || !function_exists('wp_schedule_single_event')) {
            return;
        }

        $now = $now ?? time();
        $delay = max(1, (int) ($websiteResult['availability_retry_after_seconds'] ?? 300));
        $desired = $now + $delay;
        $next = wp_next_scheduled(self::AVAILABILITY_RETRY_HOOK);
        if ($next !== false && (int) $next > $now && (int) $next <= $desired) {
            return;
        }

        if ($next !== false) {
            $this->clearAvailabilityRetry();
        }
        wp_schedule_single_event($desired, self::AVAILABILITY_RETRY_HOOK);
    }

    private function clearAvailabilityRetry(): void
    {
        if (function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook(self::AVAILABILITY_RETRY_HOOK);
        }
    }

    /**
     * @return array<string,mixed>
     */
    private function postedSettings(): array
    {
        $current = PulseSettings::fromWordPress()->all();
        $urls = $this->parseUrlsTextarea($this->postedText('monitored_urls', ''));

        return array_merge($current, [
            'enabled' => $this->postedFlag('enabled'),
            'website_enabled' => $this->postedFlag('website_enabled'),
            'traffic_enabled' => $this->postedFlag('traffic_enabled'),
            'mail_enabled' => $this->postedFlag('mail_enabled'),
            'cron_enabled' => $this->postedFlag('cron_enabled'),
            'external_runner_enabled' => $this->postedFlag('external_runner_enabled'),
            'recurrence' => $this->postedText('recurrence', 'hourly'),
            'custom_interval_minutes' => (int) $this->postedText('custom_interval_minutes', (string) ($current['custom_interval_minutes'] ?? 5)),
            'slow_min_ms' => (int) $this->postedText('slow_min_ms', '1500'),
            'content_change_percent' => (int) $this->postedText('content_change_percent', '30'),
            'traffic_spike_multiplier' => (float) $this->postedText('traffic_spike_multiplier', '3.0'),
            'traffic_sample_rate' => (int) $this->postedText('traffic_sample_rate', '10'),
            'mail_failure_rate_percent' => (int) $this->postedText('mail_failure_rate_percent', '25'),
            'mail_surge_multiplier' => (float) $this->postedText('mail_surge_multiplier', '3.0'),
            'mail_surge_min_attempts' => (int) $this->postedText('mail_surge_min_attempts', '50'),
            'monitored_urls' => $urls,
        ]);
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    private function parseUrlsTextarea(string $value): array
    {
        $urls = [];
        foreach (preg_split('/\r\n|\r|\n/', $value) ?: [] as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }

            $parts = array_map('trim', explode('|', $line));
            $path = $this->sanitizeMonitoredPath((string) ($parts[0] ?? ''));
            if ($path === '') {
                $this->logInvalidMonitoredUrl((string) ($parts[0] ?? $line));
                continue;
            }

            $label = function_exists('sanitize_text_field') ? sanitize_text_field($parts[1] ?? $parts[0]) : trim(strip_tags((string) ($parts[1] ?? $parts[0])));
            $statuses = [];
            foreach (isset($parts[2]) ? explode(',', $parts[2]) : [200] as $status) {
                $code = (int) $status;
                if ($code >= 100 && $code <= 599 && !in_array($code, $statuses, true)) {
                    $statuses[] = $code;
                }
            }
            $urls[] = ['path' => $path, 'label' => substr((string) $label, 0, 80), 'expected_statuses' => $statuses !== [] ? $statuses : [200]];
        }

        return $urls;
    }

    private function sanitizeMonitoredPath(string $path): string
    {
        $path = trim($path);
        if ($path === '') {
            return '';
        }

        if (preg_match('~^https?://~i', $path) === 1) {
            $parsedPath = function_exists('wp_parse_url') ? wp_parse_url($path, PHP_URL_PATH) : '/';
            $path = is_string($parsedPath) ? $parsedPath : '/';
        }

        $path = '/' . ltrim($path, '/');
        $path = preg_replace('/[?#].*$/', '', $path) ?: '/';
        if (strpos($path, '%') !== false) {
            return '';
        }

        $decoded = rawurldecode($path);
        if (in_array('..', explode('/', $decoded), true)) {
            return '';
        }

        return preg_match('#^/[A-Za-z0-9._~!$&\'()*+,;=:@/\-]{0,220}$#', $decoded) === 1 ? $decoded : '';
    }

    private function logInvalidMonitoredUrl(string $value): void
    {
        $value = trim(strip_tags($value));
        $value = substr(preg_replace('/[\x00-\x1F\x7F]+/', ' ', $value) ?: '', 0, 160);
        $this->safeDoAction('shieldx_audit_event', 'warning', 'pulse.invalid_monitored_url', [
            'value' => $value,
        ], ['time' => gmdate('c')]);
    }

    /**
     * @param array<int,array<string,mixed>> $urls
     */
    private function urlsTextarea(array $urls): string
    {
        $lines = [];
        foreach ($urls as $url) {
            $lines[] = (string) ($url['path'] ?? '/') . ' | ' . (string) ($url['label'] ?? '') . ' | ' . implode(',', array_map('intval', (array) ($url['expected_statuses'] ?? [200])));
        }

        return implode("\n", $lines);
    }

    private function assertAdminAction(string $nonceAction): void
    {
        if (function_exists('current_user_can') && !current_user_can($this->capability())) {
            wp_die('You do not have permission to manage SHIELD-X Pulse.');
        }

        if (function_exists('check_admin_referer')) {
            check_admin_referer($nonceAction);
        }
    }

    /**
     * @param array<string,string> $query
     */
    private function redirect(array $query): void
    {
        $url = function_exists('add_query_arg') ? add_query_arg($query, $this->adminUrl('admin.php?page=' . self::PAGE)) : $this->adminUrl('admin.php?page=' . self::PAGE);
        if (function_exists('wp_safe_redirect')) {
            wp_safe_redirect($url);
            exit;
        }
    }

    private function requestPath(): string
    {
        $uri = $this->requestServerText('REQUEST_URI', '/');
        $path = function_exists('wp_parse_url') ? wp_parse_url($uri, PHP_URL_PATH) : '/';

        if (!is_string($path)) {
            return '/';
        }

        $clean = rtrim('/' . ltrim($path, '/'), '/');

        return $clean !== '' ? $clean : '/';
    }

    private function requestQueryText(string $key, string $default = ''): string
    {
        $value = $_GET[$key] ?? $default;
        if (function_exists('wp_unslash')) {
            $value = wp_unslash($value);
        }

        $value = is_scalar($value) ? (string) $value : $default;

        return function_exists('sanitize_text_field') ? sanitize_text_field($value) : trim($value);
    }

    private function externalTokenFromRequest(): string
    {
        foreach (['HTTP_X_SHIELD_X_TOKEN', 'REDIRECT_HTTP_X_SHIELD_X_TOKEN'] as $header) {
            $token = $this->requestServerText($header, '');
            if ($token !== '') {
                return $token;
            }
        }

        return '';
    }

    private function postedText(string $key, string $default = ''): string
    {
        $value = $_POST[$key] ?? $default;
        if (function_exists('wp_unslash')) {
            $value = wp_unslash($value);
        }

        $value = is_scalar($value) ? (string) $value : $default;

        return function_exists('sanitize_text_field') ? sanitize_text_field($value) : trim($value);
    }

    private function postedFlag(string $key): bool
    {
        return isset($_POST[$key]);
    }

    private function requestServerText(string $key, string $default = ''): string
    {
        $value = $_SERVER[$key] ?? $default;
        if (function_exists('wp_unslash')) {
            $value = wp_unslash($value);
        }

        $value = is_scalar($value) ? (string) $value : $default;

        return function_exists('sanitize_text_field') ? sanitize_text_field($value) : trim($value);
    }

    /**
     * @return array{limited:bool,retry_after:int}
     */
    private function externalRunnerThrottle(string $token): array
    {
        $key = 'shieldx_external_runner_' . hash('sha256', $token);
        $now = time();

        if (function_exists('get_transient') && function_exists('set_transient')) {
            try {
                $until = (int) get_transient($key);
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X Pulse external runner throttle read failed: ' . $error->getMessage());

                return [
                    'limited' => true,
                    'retry_after' => self::EXTERNAL_RUNNER_THROTTLE_SECONDS,
                ];
            }
            if ($until > $now) {
                return [
                    'limited' => true,
                    'retry_after' => max(1, $until - $now),
                ];
            }

            $this->safeSetTransient($key, $now + self::EXTERNAL_RUNNER_THROTTLE_SECONDS, self::EXTERNAL_RUNNER_THROTTLE_SECONDS);
        }

        return [
            'limited' => false,
            'retry_after' => 0,
        ];
    }

    private function externalRunnerStatus(PulseSettings $settings, string $token): string
    {
        if (!$settings->externalRunnerEnabled() || !$settings->tokenMatches($token)) {
            return 'forbidden';
        }

        return $settings->enabled() ? 'allowed' : 'pulse_disabled';
    }

    private function manualRunDeadline(): float
    {
        $budget = self::MANUAL_RUN_BUDGET_SECONDS;
        $maxExecutionTime = (int) ini_get('max_execution_time');
        if ($maxExecutionTime > 0) {
            $budget = min($budget, max(1, $maxExecutionTime - 5));
        }

        return microtime(true) + $budget;
    }

    private function recordRunCompletion(PulseRepository $repository): void
    {
        $state = $repository->readState();
        $state['last_run_at'] = gmdate('c');
        $state['last_status'] = 'completed';
        $repository->saveStateBranches($state, [], [], true);
    }

    /**
     * @param array<string,mixed> $payload
     */
    private function sendJson(array $payload): void
    {
        if (function_exists('wp_send_json')) {
            wp_send_json($payload);
        }

        header('Content-Type: application/json');
        echo wp_json_encode($payload, JSON_UNESCAPED_SLASHES);
        exit;
    }

    private function adminUrl(string $path): string
    {
        return function_exists('admin_url') ? (string) admin_url($path) : $path;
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

    private function clearStatusSummaryCache(): void
    {
        $this->statusSummaryCache = null;
        if (function_exists('delete_transient')) {
            delete_transient(self::STATUS_SUMMARY_TRANSIENT);
        }
    }

    private function capability(): string
    {
        return defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options';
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

    /**
     * @param array<string,mixed> $state
     * @return array<int,array<string,mixed>>
     */
    private function openAnomalies(array $state): array
    {
        $open = [];
        foreach ((array) ($state['anomalies'] ?? []) as $id => $anomaly) {
            if (is_array($anomaly) && (string) ($anomaly['status'] ?? '') === 'open') {
                $anomaly['id'] = (string) $id;
                $open[] = $anomaly;
            }
        }

        return $open;
    }

    /**
     * @param array<string,mixed> $anomaly
     */
    private function anomalyDetails(array $anomaly): string
    {
        if ((string) ($anomaly['source'] ?? '') === 'website') {
            return trim((string) ($anomaly['path'] ?? '') . ' ' . (string) ($anomaly['severity'] ?? ''));
        }

        if ((string) ($anomaly['source'] ?? '') === 'mail') {
            if (isset($anomaly['failed'], $anomaly['attempted'])) {
                return 'failed ' . (int) $anomaly['failed'] . ' of ' . (int) $anomaly['attempted'];
            }
        }

        if ((string) ($anomaly['source'] ?? '') === 'cron') {
            if (isset($anomaly['seconds_since_heartbeat'], $anomaly['threshold'])) {
                return 'stale ' . (int) $anomaly['seconds_since_heartbeat'] . 's, threshold ' . (int) $anomaly['threshold'] . 's';
            }
        }

        if (isset($anomaly['value'], $anomaly['threshold'])) {
            return 'value ' . (int) $anomaly['value'] . ', threshold ' . (int) $anomaly['threshold'];
        }

        return (string) ($anomaly['type'] ?? '');
    }

    /**
     * Give every anomaly a direct investigation path instead of leaving the
     * operator to infer which SHIELD-X screen contains the useful evidence.
     *
     * @param array<string,mixed> $anomaly
     * @return array{label:string,path:string}
     */
    private function anomalyAction(array $anomaly): array
    {
        $source = (string) ($anomaly['source'] ?? '');
        $type = (string) ($anomaly['type'] ?? '');

        if ($source === 'traffic') {
            if ($type === 'waf_near_miss') {
                return ['label' => 'Open Firewall', 'path' => 'admin.php?page=shield-x-waf'];
            }
            if (in_array($type, ['login_pressure', 'admin_probe'], true)) {
                return ['label' => 'Open Login Security', 'path' => 'admin.php?page=shield-x-login-security'];
            }

            return ['label' => 'Open profiler', 'path' => 'admin.php?page=shield-x-activity'];
        }

        if ($source === 'website') {
            return ['label' => 'Review monitors', 'path' => 'admin.php?page=shield-x-pulse#shieldx-pulse-settings-form'];
        }

        if ($source === 'mail') {
            return ['label' => 'Open activity', 'path' => 'admin.php?page=shield-x-activity'];
        }

        if ($source === 'cron') {
            return ['label' => 'Open Scheduler', 'path' => 'admin.php?page=shield-x-scheduler'];
        }

        if ($source === 'recovery') {
            return ['label' => 'Open Recovery', 'path' => 'admin.php?page=shield-x-recovery'];
        }

        return ['label' => 'Open activity', 'path' => 'admin.php?page=shield-x-activity'];
    }

    private function noticeText(string $notice): string
    {
        $messages = [
            'saved' => 'Pulse settings saved.',
            'ran' => 'Pulse run completed.',
            'partial' => 'Pulse run reached its time budget; remaining URL checks will run on the next scheduled pass.',
            'baseline_ran' => 'Current Pulse samples are now trusted and Pulse ran once.',
            'baseline_partial' => 'Current Pulse samples are now trusted. The follow-up Pulse run reached its time budget; remaining URL checks will run on the next scheduled pass.',
            'baseline_failed' => 'Pulse could not save the trusted baseline. Please check the Pulse storage directory and try again.',
            'ignored' => 'Pulse signal ignored. It will be checked again during the next Pulse run.',
            'ignore_failed' => 'The Pulse signal was no longer open or could not be ignored.',
            'token_rotated' => 'Pulse external runner token rotated.',
        ];

        return $messages[$notice] ?? 'Pulse action completed.';
    }

    private function externalUrl(PulseSettings $settings): string
    {
        unset($settings);
        $path = '/autopulse';
        if (function_exists('home_url')) {
            return (string) home_url($path);
        }

        return $path;
    }

    private function assetVersion(string $relativePath): string
    {
        $file = defined('SHIELDX_PULSE_DIR') ? SHIELDX_PULSE_DIR . ltrim($relativePath, '/\\') : '';

        return $file !== '' && is_readable($file) ? (string) filemtime($file) : SHIELDX_PULSE_VERSION;
    }

    private function timeLabel(string $time): string
    {
        if ($time === '') {
            return 'Never';
        }

        $timestamp = strtotime($time);
        if (!$timestamp) {
            return $time;
        }

        return gmdate('Y-m-d H:i', $timestamp) . ' UTC';
    }

    private function cronStatusLabel(string $status): string
    {
        if ($status === 'healthy') {
            return 'Healthy';
        }

        if ($status === 'pending_visit' || $status === 'missed') {
            return 'Pending';
        }

        if ($status === 'disabled') {
            return 'Off';
        }

        return 'Watching';
    }

    private function cronStatusTone(string $status): string
    {
        if ($status === 'healthy') {
            return 'good';
        }

        if ($status === 'pending_visit' || $status === 'missed') {
            return 'info';
        }

        return 'info';
    }

    private function earlyWafStatusLabel(string $status): string
    {
        if ($status === 'healthy') {
            return 'Healthy';
        }

        if (in_array($status, ['inactive', 'heartbeat_missing', 'early_waf_inactive', 'early_waf_heartbeat_missing'], true)) {
            return 'No heartbeat';
        }

        if (in_array($status, ['heartbeat_stale', 'early_waf_heartbeat_stale'], true)) {
            return 'Stale';
        }

        if ($status === 'not_installed' || $status === 'unavailable') {
            return 'Off';
        }

        return 'Watching';
    }

    private function earlyWafStatusTone(string $status): string
    {
        if ($status === 'healthy') {
            return 'good';
        }

        if (in_array($status, ['inactive', 'heartbeat_missing', 'heartbeat_stale', 'early_waf_inactive', 'early_waf_heartbeat_missing', 'early_waf_heartbeat_stale'], true)) {
            return 'warn';
        }

        return 'info';
    }

    private function metric(string $label, string $value, string $tone): void
    {
        ?>
        <article class="<?php echo $this->escAttr('shieldx-metric shieldx-metric--' . $tone); ?>">
            <span><?php echo $this->escHtml($label); ?></span>
            <strong><?php echo $this->escHtml($value); ?></strong>
        </article>
        <?php
    }

    private function checkbox(string $name, bool $checked, string $label): void
    {
        ?>
        <label class="shieldx-pulse-toggle">
            <input type="checkbox" name="<?php echo $this->escAttr($name); ?>" value="1"<?php checked($checked); ?>>
            <span><?php echo $this->escHtml($label); ?></span>
        </label>
        <?php
    }

    private function nonceField(string $action): void
    {
        if (function_exists('wp_nonce_field')) {
            wp_nonce_field($action);
        }
    }

    /**
     * @param mixed $value
     */
    private function safeSetTransient(string $key, $value, int $ttl): void
    {
        if (!function_exists('set_transient')) {
            return;
        }

        try {
            set_transient($key, $value, $ttl);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X Pulse transient write failed: ' . $error->getMessage());
        }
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
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X Pulse action %s failed: %s', $hook, $error->getMessage()));
        }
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

    private function escTextarea(string $value): string
    {
        return function_exists('esc_textarea') ? esc_textarea($value) : htmlspecialchars($value, ENT_NOQUOTES, 'UTF-8');
    }
}
