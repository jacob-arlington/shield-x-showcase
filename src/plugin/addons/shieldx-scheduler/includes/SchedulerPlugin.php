<?php

declare(strict_types=1);

namespace ShieldXScheduler;

use ShieldX\Admin\Iconoir;
use ShieldX\Core\AddonRegistry;
use ShieldX\Core\Activator;
use ShieldX\Core\SchedulerBridge;
use ShieldX\Storage\FileStorage;
use ShieldX\Support\AdminFlashNotice;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- Scheduler admin output is escaped through local helpers before echoing.
// phpcs:disable WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Admin POST handlers verify nonces centrally before reading values.

final class SchedulerPlugin
{
    public const ID = 'shieldx-scheduler';
    public const PAGE = 'shield-x-scheduler';
    public const OPTION_NAME = 'shieldx_scheduler_settings';

    private const NONCE_SAVE = 'shieldx_scheduler_save_task';
    private const NONCE_RUN = 'shieldx_scheduler_run_task';
    private const NONCE_ENABLE_WP_CRON = 'shieldx_scheduler_enable_wp_cron';
    private const NONCE_INSTALL_SYSTEM_CRON = 'shieldx_scheduler_install_system_cron';
    private const NONCE_USE_SYSTEM_CRON = 'shieldx_scheduler_use_system_cron';
    private const NONCE_DISMISS_SETUP = 'shieldx_scheduler_dismiss_setup';
    private const CRON_CUSTOM_PREFIX = 'shieldx_scheduler_every_';
    private const SYSTEM_CRON_BEGIN = '# BEGIN SHIELD-X Scheduler';
    private const SYSTEM_CRON_END = '# END SHIELD-X Scheduler';
    private const SETUP_WIZARD_OPTION = 'shieldx_scheduler_setup_wizard_completed';
    private const SELF_HEAL_BOOTSTRAP_OPTION = 'shieldx_scheduler_self_heal_bootstrap';
    private const SELF_HEAL_LOCK_TRANSIENT = 'shieldx_scheduler_self_heal_lock';
    private const SELF_HEAL_LAST_TRANSIENT = 'shieldx_scheduler_self_heal_last';
    private const CATCH_UP_LOCK_TRANSIENT = 'shieldx_scheduler_catch_up_lock';
    private const SELF_HEAL_LOCK_SECONDS = 120;
    private const SELF_HEAL_INTERVAL_SECONDS = 3600;
    private const SELF_HEAL_BOOTSTRAP_VERSION = '1';
    private const WP_CONFIG_BACKUP_RETENTION_COUNT = 3;
    private const FLASH_QUERY_KEYS = [
        'shieldx_scheduler_notice',
        'shieldx_scheduler_error',
    ];

    /** @var self|null */
    private static $instance;

    /** @var bool */
    private $booted = false;

    /** @var array<string,mixed>|null */
    private $systemCronInstallerStatusCache;

    /** @var FileStorage|null */
    private $storage;

    public function __construct(?FileStorage $storage = null)
    {
        $this->storage = $storage;
    }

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
        $this->addFilter(SchedulerBridge::ACTIVE_FILTER, [$this, 'schedulerActive']);
        $this->addFilter(SchedulerBridge::CONTROLS_FILTER, [$this, 'controlsTask'], 10, 2);
        $this->addFilter('cron_schedules', [$this, 'registerCronSchedules']);
        $this->addAction('admin_enqueue_scripts', [$this, 'enqueueAdmin']);
        $this->addAction('init', [$this, 'maybeRunDueTasksOnLoad'], 60);
        $this->addAction(SchedulerBridge::REFRESH_ACTION, [$this, 'ensureScheduled']);
        $this->addAction(SchedulerBridge::SELF_HEAL_ACTION, [$this, 'maybeRunSelfHeal']);
        $this->addAction('admin_post_shieldx_scheduler_save_task', [$this, 'saveTask']);
        $this->addAction('admin_post_shieldx_scheduler_run_task', [$this, 'runTaskNow']);
        $this->addAction('admin_post_shieldx_scheduler_enable_wp_cron', [$this, 'enableWordPressCron']);
        $this->addAction('admin_post_shieldx_scheduler_install_system_cron', [$this, 'installSystemCron']);
        $this->addAction('admin_post_shieldx_scheduler_use_system_cron', [$this, 'useSystemCron']);
        $this->addAction('admin_post_shieldx_scheduler_dismiss_setup', [$this, 'dismissSetupWizard']);
        $this->addAction('shieldx_addon_activated', [$this, 'activate']);
        $this->addAction('shieldx_addon_deactivated', [$this, 'deactivate']);
        $this->addAction('shieldx_addon_uninstalled', [$this, 'uninstall']);
        $this->maybeBootstrapSelfHeal();
    }

    /**
     * @param array<int,array<string,mixed>> $addons
     * @return array<int,array<string,mixed>>
     */
    public function registerManifest(array $addons): array
    {
        $manifest = [
            'id' => self::ID,
            'name' => 'SHIELD-X Scheduler',
            'version' => defined('SHIELDX_SCHEDULER_VERSION') ? (string) SHIELDX_SCHEDULER_VERSION : '2.0.83',
            'min_shieldx_version' => '1.0.5',
            'addon_api_version' => 1,
            'admin_page' => self::PAGE,
            'capability' => $this->capability(),
            'icon' => 'calendar',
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
            'page_title' => 'SHIELD-X Scheduler',
            'menu_title' => 'Scheduler',
            'capability' => $this->capability(),
            'menu_slug' => self::PAGE,
            'callback' => [$this, 'renderPage'],
            'position' => 57,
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
        $due = (int) ($summary['due_now'] ?? 0);
        $actions[] = [
            'id' => self::ID,
            'label' => 'SHIELD-X Scheduler',
            'href' => $this->adminUrl('admin.php?page=' . self::PAGE),
            'icon' => 'calendar',
            'active' => $activePage === self::PAGE,
            'warning' => $due > 0,
            'notice' => false,
            'priority' => 25,
            'screen_reader_text' => $due > 0 ? sprintf('SHIELD-X Scheduler, %d due tasks', $due) : 'SHIELD-X Scheduler',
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

    public function schedulerActive(bool $active): bool
    {
        unset($active);

        return true;
    }

    public function controlsTask(bool $controls, string $taskId): bool
    {
        unset($taskId);

        return $controls;
    }

    public function enqueueAdmin(string $hook): void
    {
        if (!in_array($hook, ['admin_page_' . self::PAGE, 'shield-x_page_' . self::PAGE], true)) {
            return;
        }

        if (!function_exists('wp_enqueue_script') || !function_exists('plugins_url') || !defined('SHIELDX_SCHEDULER_DIR')) {
            return;
        }

        wp_enqueue_script(
            'shieldx-scheduler-admin',
            plugins_url('assets/scheduler-admin.js', SHIELDX_SCHEDULER_DIR . 'addon.php'),
            [],
            $this->assetVersion('assets/scheduler-admin.js'),
            true
        );
    }

    /**
     * @param array<string,array<string,mixed>> $schedules
     * @return array<string,array<string,mixed>>
     */
    public function registerCronSchedules(array $schedules): array
    {
        if (!isset($schedules['weekly'])) {
            $schedules['weekly'] = [
                'interval' => 7 * 24 * 60 * 60,
                'display' => function_exists('__') ? __('Once Weekly', 'xerotact-shield-x-security') : 'Once Weekly',
            ];
        }

        foreach ($this->tasks() as $task) {
            $effective = $this->effectiveTask($task);
            if ((string) ($effective['recurrence'] ?? '') !== 'custom') {
                continue;
            }

            $minutes = $this->customIntervalMinutes($effective, $task);
            $key = $this->customScheduleKey($minutes);
            $schedules[$key] = [
                'interval' => $minutes * 60,
                'display' => sprintf(
                    /* translators: %d: recurrence interval in minutes. */
                    function_exists('__') ? __('Every %d minutes', 'xerotact-shield-x-security') : 'Every %d minutes',
                    $minutes
                ),
            ];
        }

        return $schedules;
    }

    public function ensureScheduled(): void
    {
        if (!function_exists('wp_next_scheduled') || !function_exists('wp_schedule_event') || !function_exists('wp_clear_scheduled_hook')) {
            return;
        }

        foreach ($this->tasks() as $task) {
            $this->syncTaskSchedule($this->effectiveTask($task));
        }

        $this->ensureSelfHealScheduled();
    }

    /**
     * Reconciles scheduler-owned events at most once an hour when the core
     * maintenance fallback or the scheduler self-heal event fires.
     */
    public function maybeRunSelfHeal(): void
    {
        if (!$this->acquireSelfHealLock()) {
            return;
        }

        try {
            if ($this->selfHealRecentlyRan()) {
                return;
            }

            $this->ensureScheduled();
            $this->recordSelfHealRun();
        } finally {
            $this->releaseSelfHealLock();
        }
    }

    /**
     * WordPress cron is traffic-driven. On quiet sites, due scheduler events can
     * sit in the cron queue until the next real request wakes WordPress. Native
     * WP-Cron handles the normal next-visitor wakeup; this inline catch-up is
     * reserved for installs that explicitly opt in via filter. Disabling native
     * WP-Cron delegates execution to system cron, not to frontend/API requests.
     */
    public function maybeRunDueTasksOnLoad(): void
    {
        if (!$this->shouldRunDueTasksOnLoad() || !$this->acquireCatchUpLock()) {
            return;
        }

        try {
            $this->runDueTasks();
        } finally {
            $this->releaseCatchUpLock();
        }
    }

    /**
     * @param array<string,mixed> $manifest
     */
    public function activate(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) !== self::ID) {
            return;
        }

        foreach ($this->tasks() as $task) {
            $this->clearTaskSchedule($task);
        }
        $this->ensureScheduled();
    }

    /**
     * @param array<string,mixed> $manifest
     */
    public function deactivate(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) !== self::ID) {
            return;
        }

        foreach ($this->tasks() as $task) {
            $this->clearTaskSchedule($task);
        }
        $this->clearSelfHealSchedule();

        Activator::scheduleCoreFallbacks(true);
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

        // Restore visitor-triggered WordPress cron before removing our managed
        // system-cron block. If the wp-config.php restore cannot complete, or
        // cron is disabled by an external unmarked setting, keep the system cron
        // in place so uninstall cannot leave the site without a cron runner.
        $wpCron = $this->restoreManagedWordPressCron();
        if (!empty($wpCron['ok']) && (!empty($wpCron['changed']) || !$this->wpCronDisabled())) {
            $this->removeManagedSystemCronJob();
        }

        if (function_exists('delete_option')) {
            delete_option(self::OPTION_NAME);
            delete_option(self::SETUP_WIZARD_OPTION);
            delete_option(self::SELF_HEAL_BOOTSTRAP_OPTION);
        }
        self::safeDeleteTransientStatic(self::SELF_HEAL_LOCK_TRANSIENT);
        self::safeDeleteTransientStatic(self::SELF_HEAL_LAST_TRANSIENT);
    }

    public function saveTask(): void
    {
        $this->assertCanSave(self::NONCE_SAVE);
        $taskId = SchedulerBridge::sanitizeTaskId($this->postedText('task_id', ''));
        $task = $this->taskById($taskId);
        if ($task === []) {
            $this->redirect(['shieldx_scheduler_error' => 'Task not found.']);
        }

        $recurrence = $this->sanitizeRecurrence($this->postedText('recurrence', (string) ($task['recurrence'] ?? 'daily')));
        $savedCustomMinutes = $this->savedCustomIntervalMinutes($taskId, $task);
        $settings = [
            'enabled' => $this->postedFlag('enabled'),
            'recurrence' => $recurrence,
            // The custom input is disabled for non-custom recurrence modes. Keep
            // the prior override so a later switch back to "Every" restores the
            // administrator's chosen interval instead of the task default.
            'custom_interval_minutes' => $recurrence === 'custom'
                ? $this->postedInt('custom_interval_minutes', $savedCustomMinutes)
                : $savedCustomMinutes,
        ];
        $settings['custom_interval_minutes'] = $this->boundedCustomMinutes($settings['custom_interval_minutes'], $task);

        $callback = $task['save_callback'] ?? null;
        if (is_callable($callback)) {
            call_user_func($callback, $taskId, $settings);
        }

        $this->saveTaskOverride($taskId, $settings);
        $this->ensureScheduled();
        $this->redirect(['shieldx_scheduler_notice' => 'Task schedule saved.']);
    }

    public function runTaskNow(): void
    {
        $this->assertCanSave(self::NONCE_RUN);
        $taskId = SchedulerBridge::sanitizeTaskId($this->postedText('task_id', ''));
        $task = $this->taskById($taskId);
        if ($task === []) {
            $this->redirect(['shieldx_scheduler_error' => 'Task not found.']);
        }

        $lockKey = 'shieldx_scheduler_run_lock_' . md5($taskId);
        if ($this->safeGetTransient($lockKey)) {
            $this->redirect(['shieldx_scheduler_error' => __('Task is already running.', 'xerotact-shield-x-security')]);
        }
        $this->safeSetTransient($lockKey, 1, 300);

        try {
            $this->executeTask($task);
        } catch (\Throwable $error) {
            $this->notifyTaskFailed($task, $error);
            $this->redirect(['shieldx_scheduler_error' => __('Task failed. Check the PHP error log for details.', 'xerotact-shield-x-security')]);
        } finally {
            $this->safeDeleteTransient($lockKey);
        }

        try {
            $this->ensureScheduled();
        } catch (\Throwable $error) {
            $this->logHookFailure('shieldx_scheduler_reschedule', $error);
        }
        $this->redirect(['shieldx_scheduler_notice' => 'Task ran.']);
    }

    public function enableWordPressCron(): void
    {
        $this->assertCanSave(self::NONCE_ENABLE_WP_CRON);

        $result = $this->restoreManagedWordPressCron();
        if (!empty($result['ok']) && empty($result['changed']) && $this->wpCronDisabled()) {
            // A host may have disabled WordPress cron outside SHIELD-X's marked
            // block. Honor the administrator's explicit enable request without
            // treating that external setting as an uninstall-owned change.
            $result = $this->setWpCronDisabled(false);
        }

        if (!empty($result['ok'])) {
            $this->ensureScheduled();
            $removed = $this->removeManagedSystemCronJob();
            if (empty($removed['ok'])) {
                $this->redirect([
                    'shieldx_scheduler_error' => __('WordPress cron is enabled, but SHIELD-X could not remove its managed system-cron block. The site still has a cron runner; remove the marked SHIELD-X block from the server crontab when access is available.', 'xerotact-shield-x-security'),
                ]);
            }

            $message = !empty($removed['removed'])
                ? __('WordPress cron is enabled and the SHIELD-X managed system-cron block was removed.', 'xerotact-shield-x-security')
                : (string) ($result['message'] ?? __('WordPress cron is enabled.', 'xerotact-shield-x-security'));
            $this->redirect(['shieldx_scheduler_notice' => $message]);
        }

        $this->redirect(['shieldx_scheduler_error' => (string) ($result['message'] ?? 'SHIELD-X could not update wp-config.php.')]);
    }

    public function installSystemCron(): void
    {
        $this->assertCanSave(self::NONCE_INSTALL_SYSTEM_CRON);
        $result = $this->installSystemCronJob();

        if (!empty($result['ok'])) {
            $this->redirect(['shieldx_scheduler_notice' => (string) ($result['message'] ?? 'System cron installed.')]);
        }

        $this->redirect(['shieldx_scheduler_error' => (string) ($result['message'] ?? 'SHIELD-X could not install the system cron entry.')]);
    }

    public function useSystemCron(): void
    {
        $this->assertCanSave(self::NONCE_USE_SYSTEM_CRON);

        $install = $this->installSystemCronJob();
        if (empty($install['ok'])) {
            $this->redirect(['shieldx_scheduler_error' => (string) ($install['message'] ?? 'SHIELD-X could not install the system cron entry.')]);
        }

        $disable = $this->setWpCronDisabled(true);
        if (empty($disable['ok'])) {
            $this->redirect(['shieldx_scheduler_error' => (string) ($disable['message'] ?? 'SHIELD-X installed the system cron entry, but could not disable WordPress visitor cron.')]);
        }

        $this->markSetupWizardComplete();
        $this->ensureScheduled();
        $this->redirect(['shieldx_scheduler_notice' => __('System cron is ready and WordPress visitor cron was disabled for SHIELD-X Scheduler.', 'xerotact-shield-x-security')]);
    }

    public function dismissSetupWizard(): void
    {
        $this->assertCanSave(self::NONCE_DISMISS_SETUP);
        $this->markSetupWizardComplete();
        $this->redirect(['shieldx_scheduler_notice' => __('Scheduler setup wizard dismissed. You can still adjust cron from this page later.', 'xerotact-shield-x-security')]);
    }

    /**
     * @return array<string,mixed>
     */
    public function statusSummary(): array
    {
        static $cached = null;
        if (is_array($cached)) {
            return $cached;
        }

        $tasks = $this->tasks();
        $enabled = 0;
        $scheduled = 0;
        $dueNow = 0;
        $now = time();

        foreach ($tasks as $task) {
            $effective = $this->effectiveTask($task);
            if (empty($effective['enabled'])) {
                continue;
            }

            $enabled++;
            $next = $this->nextTimestamp($effective);
            if ($next > 0) {
                $scheduled++;
                if ($next <= $now) {
                    $dueNow++;
                }
            }
        }

        $cached = [
            'status' => $enabled > 0 ? 'ready' : 'idle',
            'label' => 'SHIELD-X Scheduler',
            'total_tasks' => count($tasks),
            'enabled_tasks' => $enabled,
            'scheduled_tasks' => $scheduled,
            'due_now' => $dueNow,
        ];

        return $cached;
    }

    public function renderPage(): void
    {
        if (!$this->safeGetTransient('shieldx_scheduler_ensured')) {
            $this->ensureScheduled();
            $this->safeSetTransient('shieldx_scheduler_ensured', 1, 60);
        }

        $tasks = SchedulerBridge::tasksForDisplay();
        $sections = $this->sections($tasks);
        $summary = $this->statusSummary();
        $notice = $this->queryText('shieldx_scheduler_notice');
        $error = $this->queryText('shieldx_scheduler_error');
        ?>
        <div class="wrap shieldx-admin">
            <div class="shieldx-scheduler-shell shieldx-scheduler-page" data-shieldx-admin>
                <header class="shieldx-header">
                    <div>
                        <span class="shieldx-kicker"><?php echo esc_html__('Central scheduling', 'xerotact-shield-x-security'); ?></span>
                        <h1 class="shieldx-title-row">
                            <span><?php echo esc_html__('SHIELD-X Scheduler', 'xerotact-shield-x-security'); ?></span>
                            <span class="shieldx-status-pill shieldx-status-pill--good"><?php echo esc_html__('Active', 'xerotact-shield-x-security'); ?></span>
                        </h1>
                        <p><?php echo esc_html__('Controls automatic SHIELD-X schedules from one module. Core automatic schedules run only while this module is active.', 'xerotact-shield-x-security'); ?></p>
                    </div>
                    <div class="shieldx-header-meta">
                        <a class="shieldx-header-button shieldx-header-button--icon" href="<?php echo esc_url($this->adminUrl('admin.php?page=shield-x')); ?>" title="<?php echo esc_attr__('Back to Overview', 'xerotact-shield-x-security'); ?>">
                            <?php echo $this->icon('nav-arrow-left'); ?>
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

                <section class="shieldx-metrics" aria-label="<?php echo esc_attr__('SHIELD-X scheduler summary', 'xerotact-shield-x-security'); ?>">
                    <?php $this->metric('Tasks', (string) count($tasks)); ?>
                    <?php $this->metric('Enabled', (string) (int) ($summary['enabled_tasks'] ?? 0)); ?>
                    <?php $this->metric('Scheduled', (string) (int) ($summary['scheduled_tasks'] ?? 0)); ?>
                    <?php $this->metric('Due now', (string) (int) ($summary['due_now'] ?? 0)); ?>
                </section>

                <?php if (!$this->renderSetupWizard()) : ?>
                    <?php $this->renderWpCronDisabledNotice(); ?>
                <?php endif; ?>

                <?php foreach ($sections as $module => $moduleTasks) : ?>
                    <section class="shieldx-panel shieldx-panel--full shieldx-scheduler-section">
                        <div class="shieldx-section-title">
                            <div>
                                <span class="shieldx-kicker"><?php echo esc_html((string) $module); ?></span>
                                <h2><?php echo esc_html((string) $module); ?></h2>
                            </div>
                        </div>
                        <table class="widefat striped shieldx-scheduler-table">
                            <thead>
                                <tr>
                                    <th><?php echo esc_html__('Task', 'xerotact-shield-x-security'); ?></th>
                                    <th><?php echo esc_html__('Cadence', 'xerotact-shield-x-security'); ?></th>
                                    <th><?php echo esc_html__('Last run', 'xerotact-shield-x-security'); ?></th>
                                    <th><?php echo esc_html__('Next run', 'xerotact-shield-x-security'); ?></th>
                                    <th><?php echo esc_html__('State', 'xerotact-shield-x-security'); ?></th>
                                    <th><?php echo esc_html__('Actions', 'xerotact-shield-x-security'); ?></th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($moduleTasks as $task) : ?>
                                    <?php $this->renderTaskRow($this->effectiveTask($task)); ?>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </section>
                <?php endforeach; ?>

                <?php if ($tasks === []) : ?>
                    <section class="shieldx-panel shieldx-panel--full">
                        <p class="shieldx-empty"><?php echo esc_html__('No schedulable SHIELD-X tasks are registered yet.', 'xerotact-shield-x-security'); ?></p>
                    </section>
                <?php endif; ?>
            </div>
        </div>
        <?php
    }

    private function renderSetupWizard(): bool
    {
        if ($this->setupWizardCompleted()) {
            return false;
        }

        $cron = $this->systemCronRecommendation();
        $installer = $this->systemCronInstallerStatus();
        $wpCronDisabled = $this->wpCronDisabled();
        $canUseSystemCron = !empty($installer['available']);
        $systemCronInstalled = !empty($installer['installed']);
        $canEnableWpCronFallback = $wpCronDisabled && $this->canEnableWordPressCronFallback($installer);
        $title = $wpCronDisabled
            ? __('Finish Scheduler cron setup', 'xerotact-shield-x-security')
            : __('Choose how Scheduler should run', 'xerotact-shield-x-security');
        $intro = $wpCronDisabled
            ? __('WordPress visitor cron is disabled. SHIELD-X Scheduler needs a verified system cron entry so missed tasks run on the next server cron tick.', 'xerotact-shield-x-security')
            : __('For low-traffic sites, system cron is more reliable than visitor-triggered WordPress cron. If this server supports it, SHIELD-X can install the crontab entry and then disable visitor-triggered WP-Cron for you.', 'xerotact-shield-x-security');
        ?>
        <div class="shieldx-modal shieldx-scheduler-cron-modal shieldx-scheduler-setup-modal" role="dialog" aria-modal="true" aria-labelledby="shieldx-scheduler-setup-title" data-shieldx-scheduler-setup-wizard>
            <div class="shieldx-modal-backdrop" aria-hidden="true"></div>
            <section class="shieldx-modal-card shieldx-scheduler-cron-card shieldx-scheduler-setup-card">
                <button type="button" class="shieldx-modal-close" aria-label="<?php echo esc_attr__('Close', 'xerotact-shield-x-security'); ?>" data-shieldx-scheduler-setup-close>&times;</button>
                <p class="shieldx-modal-kicker"><?php echo esc_html__('First-time Scheduler setup', 'xerotact-shield-x-security'); ?></p>
                <h2 id="shieldx-scheduler-setup-title"><?php echo esc_html($title); ?></h2>
                <p><?php echo esc_html($intro); ?></p>

                <table class="widefat striped shieldx-scheduler-table shieldx-scheduler-cron-details">
                    <thead>
                        <tr>
                            <th scope="col"><?php echo esc_html__('Check', 'xerotact-shield-x-security'); ?></th>
                            <th scope="col"><?php echo esc_html__('Detected value', 'xerotact-shield-x-security'); ?></th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <th scope="row"><?php echo esc_html__('WordPress visitor cron', 'xerotact-shield-x-security'); ?></th>
                            <td><code><?php echo esc_html($wpCronDisabled ? __('Disabled', 'xerotact-shield-x-security') : __('Enabled', 'xerotact-shield-x-security')); ?></code></td>
                        </tr>
                        <tr>
                            <th scope="row"><?php echo esc_html__('PHP command functions', 'xerotact-shield-x-security'); ?></th>
                            <td><code><?php echo esc_html((string) ($installer['functions_label'] ?? 'none')); ?></code></td>
                        </tr>
                        <tr>
                            <th scope="row"><?php echo esc_html__('crontab', 'xerotact-shield-x-security'); ?></th>
                            <td><code><?php echo esc_html((string) ($installer['crontab_label'] ?? 'not found')); ?></code></td>
                        </tr>
                        <tr>
                            <th scope="row"><?php echo esc_html__('System cron entry', 'xerotact-shield-x-security'); ?></th>
                            <td><code><?php echo esc_html((string) ($installer['entry_label'] ?? __('Not checked', 'xerotact-shield-x-security'))); ?></code></td>
                        </tr>
                    </tbody>
                </table>

                <div class="shieldx-scheduler-cron-command">
                    <label for="shieldx-scheduler-setup-system-cron"><?php echo esc_html__('Suggested system cron entry, every 5 minutes:', 'xerotact-shield-x-security'); ?></label>
                    <div id="shieldx-scheduler-setup-system-cron" class="shieldx-scheduler-cron-copy" tabindex="0">
                        <code><?php echo esc_html((string) ($cron['cron_line'] ?? '')); ?></code>
                        <button
                            type="button"
                            class="shieldx-scheduler-copy-button"
                            data-shieldx-scheduler-copy="<?php echo esc_attr((string) ($cron['cron_line'] ?? '')); ?>"
                            data-shieldx-scheduler-copy-label="<?php echo esc_attr__('Copy system cron entry', 'xerotact-shield-x-security'); ?>"
                            data-shieldx-scheduler-copied-label="<?php echo esc_attr__('Copied', 'xerotact-shield-x-security'); ?>"
                            aria-label="<?php echo esc_attr__('Copy system cron entry', 'xerotact-shield-x-security'); ?>"
                        >
                            <svg aria-hidden="true" focusable="false" width="18" height="18" stroke-width="1.7" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
                                <path d="M8 8.6C8 7.71634 8.71634 7 9.6 7H18.4C19.2837 7 20 7.71634 20 8.6V17.4C20 18.2837 19.2837 19 18.4 19H9.6C8.71634 19 8 18.2837 8 17.4V8.6Z" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/>
                                <path d="M16 7V5.6C16 4.71634 15.2837 4 14.4 4H5.6C4.71634 4 4 4.71634 4 5.6V14.4C4 15.2837 4.71634 16 5.6 16H8" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/>
                            </svg>
                            <span class="shieldx-screen-reader-text" data-shieldx-scheduler-copy-status><?php echo esc_html__('Copy system cron entry', 'xerotact-shield-x-security'); ?></span>
                        </button>
                    </div>
                </div>

                <p class="description"><?php echo esc_html((string) ($installer['message'] ?? '')); ?></p>

                <div class="shieldx-modal-actions shieldx-scheduler-cron-actions">
                    <?php if ($canUseSystemCron) : ?>
                        <form method="post" action="<?php echo esc_url($this->adminUrl('admin-post.php')); ?>">
                            <input type="hidden" name="action" value="shieldx_scheduler_use_system_cron">
                            <?php wp_nonce_field(self::NONCE_USE_SYSTEM_CRON); ?>
                            <button type="submit" class="button button-primary">
                                <?php echo esc_html($systemCronInstalled && $wpCronDisabled ? __('Finish setup', 'xerotact-shield-x-security') : __('Use system cron automatically', 'xerotact-shield-x-security')); ?>
                            </button>
                        </form>
                    <?php else : ?>
                        <button type="button" class="button button-secondary" disabled aria-disabled="true"><?php echo esc_html__('Automatic setup unavailable', 'xerotact-shield-x-security'); ?></button>
                    <?php endif; ?>
                    <?php if ($canEnableWpCronFallback) : ?>
                        <form method="post" action="<?php echo esc_url($this->adminUrl('admin-post.php')); ?>">
                            <input type="hidden" name="action" value="shieldx_scheduler_enable_wp_cron">
                            <?php wp_nonce_field(self::NONCE_ENABLE_WP_CRON); ?>
                            <button type="submit" class="button button-secondary"><?php echo esc_html__('Enable WordPress cron', 'xerotact-shield-x-security'); ?></button>
                        </form>
                    <?php elseif ($wpCronDisabled) : ?>
                        <button type="button" class="button button-secondary" disabled aria-disabled="true"><?php echo esc_html__('WordPress cron fallback unavailable', 'xerotact-shield-x-security'); ?></button>
                    <?php endif; ?>
                    <form method="post" action="<?php echo esc_url($this->adminUrl('admin-post.php')); ?>">
                        <input type="hidden" name="action" value="shieldx_scheduler_dismiss_setup">
                        <?php wp_nonce_field(self::NONCE_DISMISS_SETUP); ?>
                        <button type="submit" class="button button-secondary">
                            <?php echo esc_html($wpCronDisabled ? __('I added cron manually', 'xerotact-shield-x-security') : __('Keep WordPress cron for now', 'xerotact-shield-x-security')); ?>
                        </button>
                    </form>
                </div>
                <p class="description"><?php echo esc_html__('Automatic setup is idempotent: SHIELD-X reads the existing crontab and will not add another entry when one already targets this site wp-cron.php.', 'xerotact-shield-x-security'); ?></p>
                <?php if ($wpCronDisabled) : ?>
                    <p class="description">
                        <?php if ($canEnableWpCronFallback) : ?>
                            <?php echo esc_html__('Enable WordPress cron removes the SHIELD-X-managed DISABLE_WP_CRON block, or writes an explicit false setting when WordPress cron was disabled outside SHIELD-X. It then removes any SHIELD-X-managed system-cron block; unmarked server cron entries are left unchanged.', 'xerotact-shield-x-security'); ?>
                        <?php else : ?>
                            <?php echo esc_html__('WordPress cron fallback is available only when SHIELD-X cannot use the higher-reliability system cron path.', 'xerotact-shield-x-security'); ?>
                        <?php endif; ?>
                    </p>
                <?php endif; ?>
            </section>
        </div>
        <?php

        return true;
    }

    private function renderWpCronDisabledNotice(): void
    {
        if (!$this->wpCronDisabled()) {
            return;
        }

        if ($this->schedulerCronSetupConfirmed()) {
            $this->renderSystemCronActiveControl();

            return;
        }

        $cron = $this->systemCronRecommendation();
        $installer = $this->systemCronInstallerStatus();
        $canEnableWpCronFallback = $this->canEnableWordPressCronFallback($installer);
        ?>
        <div class="shieldx-modal shieldx-scheduler-cron-modal" role="dialog" aria-modal="true" aria-labelledby="shieldx-scheduler-cron-title" data-shieldx-scheduler-cron-warning>
            <div class="shieldx-modal-backdrop" aria-hidden="true"></div>
            <section class="shieldx-modal-card shieldx-scheduler-cron-card">
                <button type="button" class="shieldx-modal-close" aria-label="<?php echo esc_attr__('Close', 'xerotact-shield-x-security'); ?>" data-shieldx-scheduler-cron-modal-close>&times;</button>
                <p class="shieldx-modal-kicker"><?php echo esc_html__('Scheduler attention needed', 'xerotact-shield-x-security'); ?></p>
                <h2 id="shieldx-scheduler-cron-title"><?php echo esc_html__('WordPress cron is disabled.', 'xerotact-shield-x-security'); ?></h2>
                <p><?php echo esc_html__('DISABLE_WP_CRON is true, so WordPress will not automatically spawn wp-cron.php from visitor traffic. Add a server cron job so scheduled SHIELD-X tasks keep running.', 'xerotact-shield-x-security'); ?></p>

                <div class="shieldx-scheduler-cron-command">
                    <label for="shieldx-scheduler-system-cron"><?php echo esc_html__('Suggested system cron entry, every 5 minutes:', 'xerotact-shield-x-security'); ?></label>
                    <div id="shieldx-scheduler-system-cron" class="shieldx-scheduler-cron-copy" tabindex="0">
                        <code><?php echo esc_html((string) ($cron['cron_line'] ?? '')); ?></code>
                        <button
                            type="button"
                            class="shieldx-scheduler-copy-button"
                            data-shieldx-scheduler-copy="<?php echo esc_attr((string) ($cron['cron_line'] ?? '')); ?>"
                            data-shieldx-scheduler-copy-label="<?php echo esc_attr__('Copy system cron entry', 'xerotact-shield-x-security'); ?>"
                            data-shieldx-scheduler-copied-label="<?php echo esc_attr__('Copied', 'xerotact-shield-x-security'); ?>"
                            aria-label="<?php echo esc_attr__('Copy system cron entry', 'xerotact-shield-x-security'); ?>"
                        >
                            <svg aria-hidden="true" focusable="false" width="18" height="18" stroke-width="1.7" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
                                <path d="M8 8.6C8 7.71634 8.71634 7 9.6 7H18.4C19.2837 7 20 7.71634 20 8.6V17.4C20 18.2837 19.2837 19 18.4 19H9.6C8.71634 19 8 18.2837 8 17.4V8.6Z" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/>
                                <path d="M16 7V5.6C16 4.71634 15.2837 4 14.4 4H5.6C4.71634 4 4 4.71634 4 5.6V14.4C4 15.2837 4.71634 16 5.6 16H8" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/>
                            </svg>
                            <span class="shieldx-screen-reader-text" data-shieldx-scheduler-copy-status><?php echo esc_html__('Copy system cron entry', 'xerotact-shield-x-security'); ?></span>
                        </button>
                    </div>
                </div>

                <table class="widefat striped shieldx-scheduler-table shieldx-scheduler-cron-details">
                    <thead>
                        <tr>
                            <th scope="col"><?php echo esc_html__('Check', 'xerotact-shield-x-security'); ?></th>
                            <th scope="col"><?php echo esc_html__('Detected value', 'xerotact-shield-x-security'); ?></th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <th scope="row"><?php echo esc_html__('Command only', 'xerotact-shield-x-security'); ?></th>
                            <td><code><?php echo esc_html((string) ($cron['command'] ?? '')); ?></code></td>
                        </tr>
                        <tr>
                            <th scope="row"><?php echo esc_html__('WordPress root', 'xerotact-shield-x-security'); ?></th>
                            <td><code><?php echo esc_html((string) ($cron['wordpress_root'] ?? '')); ?></code></td>
                        </tr>
                        <tr>
                            <th scope="row"><?php echo esc_html__('PHP CLI', 'xerotact-shield-x-security'); ?></th>
                            <td><code><?php echo esc_html((string) ($cron['php_path'] ?? '')); ?></code></td>
                        </tr>
                        <tr>
                            <th scope="row"><?php echo esc_html__('PHP command functions', 'xerotact-shield-x-security'); ?></th>
                            <td><code><?php echo esc_html((string) ($installer['functions_label'] ?? 'none')); ?></code></td>
                        </tr>
                        <tr>
                            <th scope="row"><?php echo esc_html__('crontab', 'xerotact-shield-x-security'); ?></th>
                            <td><code><?php echo esc_html((string) ($installer['crontab_label'] ?? 'not found')); ?></code></td>
                        </tr>
                    </tbody>
                </table>

                <p class="description"><?php echo esc_html((string) ($installer['message'] ?? '')); ?></p>

                <div class="shieldx-modal-actions shieldx-scheduler-cron-actions">
                    <?php if ($canEnableWpCronFallback) : ?>
                        <form method="post" action="<?php echo esc_url($this->adminUrl('admin-post.php')); ?>">
                            <input type="hidden" name="action" value="shieldx_scheduler_enable_wp_cron">
                            <?php wp_nonce_field(self::NONCE_ENABLE_WP_CRON); ?>
                            <button type="submit" class="button button-secondary"><?php echo esc_html__('Enable WordPress cron', 'xerotact-shield-x-security'); ?></button>
                        </form>
                    <?php else : ?>
                        <button type="button" class="button button-secondary" disabled aria-disabled="true"><?php echo esc_html__('Enable WordPress cron', 'xerotact-shield-x-security'); ?></button>
                    <?php endif; ?>
                    <?php if (!empty($installer['installed'])) : ?>
                        <button type="button" class="button button-secondary" disabled aria-disabled="true"><?php echo esc_html__('System cron already installed', 'xerotact-shield-x-security'); ?></button>
                    <?php elseif (!empty($installer['available'])) : ?>
                        <form method="post" action="<?php echo esc_url($this->adminUrl('admin-post.php')); ?>">
                            <input type="hidden" name="action" value="shieldx_scheduler_install_system_cron">
                            <?php wp_nonce_field(self::NONCE_INSTALL_SYSTEM_CRON); ?>
                            <button type="submit" class="button button-primary"><?php echo esc_html__('Install system cron automatically', 'xerotact-shield-x-security'); ?></button>
                        </form>
                    <?php else : ?>
                        <button type="button" class="button button-secondary" disabled aria-disabled="true"><?php echo esc_html__('Install system cron automatically', 'xerotact-shield-x-security'); ?></button>
                    <?php endif; ?>
                    <button type="button" class="button button-link" data-shieldx-scheduler-ignore-cron-warning><?php echo esc_html__('Ignore for this session', 'xerotact-shield-x-security'); ?></button>
                </div>
                <p class="description">
                    <?php if ($canEnableWpCronFallback) : ?>
                        <?php echo esc_html__('Enable WordPress cron removes the SHIELD-X-managed DISABLE_WP_CRON block, or writes an explicit false setting when WordPress cron was disabled outside SHIELD-X. It then removes any SHIELD-X-managed system-cron block; unmarked server cron entries are left unchanged.', 'xerotact-shield-x-security'); ?>
                    <?php else : ?>
                        <?php echo esc_html__('System cron is the preferred Scheduler runtime. SHIELD-X only enables WordPress visitor cron as a fallback when automatic system cron cannot be used.', 'xerotact-shield-x-security'); ?>
                    <?php endif; ?>
                </p>
            </section>
        </div>
        <?php
    }

    /**
     * Keeps the completed Scheduler page reversible after SHIELD-X has
     * successfully installed its managed system-cron entry.
     */
    private function renderSystemCronActiveControl(): void
    {
        ?>
        <section class="shieldx-panel shieldx-panel--full shieldx-scheduler-system-cron-active" data-shieldx-scheduler-system-cron-active>
            <div class="shieldx-section-title">
                <div>
                    <span class="shieldx-kicker"><?php echo esc_html__('Scheduler runtime', 'xerotact-shield-x-security'); ?></span>
                    <h2><?php echo esc_html__('System cron is active.', 'xerotact-shield-x-security'); ?></h2>
                    <p class="description"><?php echo esc_html__('SHIELD-X has a managed system-cron entry and WordPress visitor cron is disabled.', 'xerotact-shield-x-security'); ?></p>
                </div>
                <form method="post" action="<?php echo esc_url($this->adminUrl('admin-post.php')); ?>">
                    <input type="hidden" name="action" value="shieldx_scheduler_enable_wp_cron">
                    <?php wp_nonce_field(self::NONCE_ENABLE_WP_CRON); ?>
                    <button type="submit" class="button button-secondary"><?php echo esc_html__('Switch back to WordPress cron', 'xerotact-shield-x-security'); ?></button>
                </form>
            </div>
            <p class="description"><?php echo esc_html__('This restores WordPress cron before removing only the SHIELD-X-managed system-cron block. Unmarked server cron entries are left unchanged.', 'xerotact-shield-x-security'); ?></p>
        </section>
        <?php
    }

    /**
     * @param array<string,mixed> $task
     */
    private function renderTaskRow(array $task): void
    {
        $id = (string) ($task['id'] ?? '');
        $enabled = !empty($task['enabled']);
        $recurrence = (string) ($task['recurrence'] ?? 'daily');
        $customMinutes = $this->customIntervalMinutes($task, $task);
        $customCadenceActive = $recurrence === 'custom';
        $lastRunAt = trim((string) ($task['last_run_at'] ?? ''));
        $nextRun = trim((string) ($task['next_run'] ?? ''));
        $lastStatus = trim((string) ($task['last_status'] ?? ''));
        $state = !empty($task['locked'])
            ? __('Running', 'xerotact-shield-x-security')
            : $this->formatLabel($lastStatus !== '' ? $lastStatus : ($enabled ? 'scheduled' : 'off'));
        ?>
        <tr>
            <td>
                <strong><?php echo esc_html((string) ($task['label'] ?? $id)); ?></strong>
                <?php if (!empty($task['description'])) : ?>
                    <br><span class="description"><?php echo esc_html((string) $task['description']); ?></span>
                <?php endif; ?>
            </td>
            <td>
                <form method="post" action="<?php echo esc_url($this->adminUrl('admin-post.php')); ?>" class="shieldx-scheduler-task-form">
                    <input type="hidden" name="action" value="shieldx_scheduler_save_task">
                    <input type="hidden" name="task_id" value="<?php echo esc_attr($id); ?>">
                    <?php wp_nonce_field(self::NONCE_SAVE); ?>
                    <label class="shieldx-inline-check">
                        <input type="checkbox" name="enabled" value="1" <?php checked($enabled); ?>>
                        <span><?php echo esc_html__('Enabled', 'xerotact-shield-x-security'); ?></span>
                    </label>
                    <select name="recurrence" data-shieldx-scheduler-recurrence>
                        <option value="hourly" <?php selected($recurrence, 'hourly'); ?>><?php echo esc_html__('Hourly', 'xerotact-shield-x-security'); ?></option>
                        <option value="twicedaily" <?php selected($recurrence, 'twicedaily'); ?>><?php echo esc_html__('Twice daily', 'xerotact-shield-x-security'); ?></option>
                        <option value="daily" <?php selected($recurrence, 'daily'); ?>><?php echo esc_html__('Daily', 'xerotact-shield-x-security'); ?></option>
                        <option value="weekly" <?php selected($recurrence, 'weekly'); ?>><?php echo esc_html__('Weekly', 'xerotact-shield-x-security'); ?></option>
                        <option value="custom" <?php selected($recurrence, 'custom'); ?>><?php echo esc_html__('Every', 'xerotact-shield-x-security'); ?></option>
                    </select>
                    <span class="shieldx-scheduler-custom-cadence" data-shieldx-scheduler-custom-cadence<?php if (!$customCadenceActive) : ?> hidden<?php endif; ?>>
                        <input type="number" min="<?php echo esc_attr((string) $this->minCustomMinutes($task)); ?>" max="1440" name="custom_interval_minutes" value="<?php echo esc_attr((string) $customMinutes); ?>" aria-label="<?php echo esc_attr__('Custom interval minutes', 'xerotact-shield-x-security'); ?>" <?php disabled(!$customCadenceActive); ?>>
                        <span class="description"><?php echo esc_html__('minutes', 'xerotact-shield-x-security'); ?></span>
                    </span>
                    <button type="submit" class="button button-small"><?php echo esc_html__('Save', 'xerotact-shield-x-security'); ?></button>
                </form>
            </td>
            <td><?php echo esc_html($lastRunAt !== '' ? $lastRunAt : __('Never', 'xerotact-shield-x-security')); ?></td>
            <td><?php echo esc_html($nextRun !== '' ? $nextRun : __('Not scheduled', 'xerotact-shield-x-security')); ?></td>
            <td><?php echo esc_html($state); ?></td>
            <td>
                <form method="post" action="<?php echo esc_url($this->adminUrl('admin-post.php')); ?>">
                    <input type="hidden" name="action" value="shieldx_scheduler_run_task">
                    <input type="hidden" name="task_id" value="<?php echo esc_attr($id); ?>">
                    <?php wp_nonce_field(self::NONCE_RUN); ?>
                    <button type="submit" class="button button-primary button-small"><?php echo esc_html__('Run now', 'xerotact-shield-x-security'); ?></button>
                </form>
            </td>
        </tr>
        <?php
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    private function tasks(): array
    {
        return SchedulerBridge::tasks();
    }

    /**
     * @param array<int,array<string,mixed>> $tasks
     * @return array<string,array<int,array<string,mixed>>>
     */
    private function sections(array $tasks): array
    {
        $sections = [];
        foreach ($tasks as $task) {
            $module = trim((string) ($task['module'] ?? 'Other'));
            $module = $module !== '' ? $module : 'Other';
            if (!isset($sections[$module])) {
                $sections[$module] = [];
            }
            $sections[$module][] = $task;
        }

        return $sections;
    }

    /**
     * @return array<string,mixed>
     */
    private function taskById(string $taskId): array
    {
        foreach ($this->tasks() as $task) {
            if ((string) ($task['id'] ?? '') === $taskId) {
                return $task;
            }
        }

        return [];
    }

    private function wpCronDisabled(): bool
    {
        if (defined('DISABLE_WP_CRON') && DISABLE_WP_CRON) {
            return true;
        }

        return (bool) $this->safeApplyFilters('shieldx_scheduler_wp_cron_disabled', false);
    }

    private function setupWizardCompleted(): bool
    {
        $filtered = $this->safeApplyFilters('shieldx_scheduler_setup_wizard_completed', null);
        if ($filtered !== null) {
            return (bool) $filtered;
        }

        return function_exists('get_option') && (string) get_option(self::SETUP_WIZARD_OPTION, '') === '1';
    }

    private function markSetupWizardComplete(): void
    {
        if (function_exists('update_option')) {
            try {
                update_option(self::SETUP_WIZARD_OPTION, '1', false);
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X Scheduler setup state write failed: ' . $error->getMessage());
            }
        }
    }

    private function schedulerCronSetupConfirmed(): bool
    {
        if (!$this->setupWizardCompleted()) {
            return false;
        }

        $installer = $this->systemCronInstallerStatus();

        return !empty($installer['installed']);
    }

    /**
     * @param array<string,mixed> $installer
     */
    private function canEnableWordPressCronFallback(array $installer): bool
    {
        unset($installer);

        // Administrators can always move back to WordPress cron. The action
        // restores wp-config.php before attempting to remove only SHIELD-X's
        // marker-delimited crontab block, so an available system cron can no
        // longer permanently lock this choice.
        return true;
    }

    /**
     * Removes the DISABLE_WP_CRON block that SHIELD-X itself wrote.
     *
     * @return array{ok:bool,message:string,path?:string,changed?:bool}
     */
    private function restoreManagedWordPressCron(): array
    {
        $path = $this->wpConfigPath();
        if ($path === '') {
            return [
                'ok' => false,
                'message' => __('SHIELD-X could not locate wp-config.php.', 'xerotact-shield-x-security'),
            ];
        }

        if (!is_readable($path)) {
            return [
                'ok' => false,
                'message' => __('SHIELD-X could not read wp-config.php.', 'xerotact-shield-x-security'),
                'path' => $path,
            ];
        }

        $contents = file_get_contents($path);
        if (!is_string($contents)) {
            return [
                'ok' => false,
                'message' => __('SHIELD-X could not read wp-config.php.', 'xerotact-shield-x-security'),
                'path' => $path,
            ];
        }

        $blockPattern = '/\\R?[ \\t]*\\/\\* BEGIN SHIELD-X DISABLE_WP_CRON \\*\\/.*?\\/\\* END SHIELD-X DISABLE_WP_CRON \\*\\/[ \\t]*\\R?/s';
        $updated = preg_replace($blockPattern, "\\n", $contents);
        if (!is_string($updated)) {
            return [
                'ok' => false,
                'message' => __('SHIELD-X could not prepare wp-config.php for WordPress cron.', 'xerotact-shield-x-security'),
                'path' => $path,
            ];
        }

        $updated = preg_replace("/\\n{3,}/", "\\n\\n", $updated);
        if (!is_string($updated)) {
            $updated = $contents;
        }

        if ($updated === $contents) {
            return [
                'ok' => true,
                'message' => __('WordPress cron is already enabled.', 'xerotact-shield-x-security'),
                'path' => $path,
                'changed' => false,
            ];
        }

        if (!is_writable($path)) {
            return [
                'ok' => false,
                'message' => __('wp-config.php is not writable. Remove the SHIELD-X DISABLE_WP_CRON block manually.', 'xerotact-shield-x-security'),
                'path' => $path,
            ];
        }

        $backup = $this->createWpConfigBackup($path);
        if ($backup === '') {
            return [
                'ok' => false,
                'message' => __('SHIELD-X could not back up wp-config.php before editing.', 'xerotact-shield-x-security'),
                'path' => $path,
            ];
        }

        if (!$this->writeWpConfigContents($path, $updated)) {
            $restored = $this->restoreWpConfigBackup($backup, $path);
            $backupDirectory = dirname($backup);

            return [
                'ok' => false,
                'message' => $restored
                    ? sprintf(
                        /* translators: %s: private SHIELD-X wp-config backup directory. */
                        __('SHIELD-X could not update wp-config.php. Its previous contents were restored from the fresh backup. Backups are stored in %s.', 'xerotact-shield-x-security'),
                        $backupDirectory
                    )
                    : sprintf(
                        /* translators: %s: private SHIELD-X wp-config backup directory. */
                        __('SHIELD-X could not update wp-config.php and could not restore the fresh backup. Keep system cron enabled and restore wp-config.php from the SHIELD-X backup before continuing. Backups are stored in %s.', 'xerotact-shield-x-security'),
                        $backupDirectory
                    ),
                'path' => $path,
            ];
        }

        // Backup rotation is best effort. A failed cleanup must never discard
        // the fresh recovery copy or prevent WordPress cron from being restored.
        $rotationSucceeded = $this->retainWpConfigBackups(dirname($backup), $backup);
        $message = __('WordPress cron was enabled in wp-config.php.', 'xerotact-shield-x-security');
        if (!$rotationSucceeded) {
            $message .= ' ' . sprintf(
                /* translators: %s: private SHIELD-X wp-config backup directory. */
                __('The fresh backup was kept, but cleanup of older backups failed. Backups are stored in %s.', 'xerotact-shield-x-security'),
                dirname($backup)
            );
        }

        return [
            'ok' => true,
            'message' => $message,
            'path' => $path,
            'changed' => true,
        ];
    }

    /**
     * @return array{ok:bool,message:string,path?:string}
     */
    private function setWpCronDisabled(bool $disabled): array
    {
        $path = $this->wpConfigPath();
        if ($path === '') {
            return [
                'ok' => false,
                'message' => __('SHIELD-X could not locate wp-config.php.', 'xerotact-shield-x-security'),
            ];
        }

        if (!is_readable($path)) {
            return [
                'ok' => false,
                'message' => __('SHIELD-X could not read wp-config.php.', 'xerotact-shield-x-security'),
                'path' => $path,
            ];
        }

        $contents = file_get_contents($path);
        if (!is_string($contents)) {
            return [
                'ok' => false,
                'message' => __('SHIELD-X could not read wp-config.php.', 'xerotact-shield-x-security'),
                'path' => $path,
            ];
        }

        $line = "define( 'DISABLE_WP_CRON', " . ($disabled ? 'true' : 'false') . ' );';
        $blockPattern = '/\R?[ \t]*\/\* BEGIN SHIELD-X DISABLE_WP_CRON \*\/.*?\/\* END SHIELD-X DISABLE_WP_CRON \*\/[ \t]*\R?/s';
        $pattern = '/^[ \t]*define\s*\(\s*[\'"]DISABLE_WP_CRON[\'"]\s*,\s*[^;\r\n]+?\)\s*;\s*$/mi';
        $updated = preg_replace($blockPattern, "\n", $contents);
        if (!is_string($updated)) {
            $updated = $contents;
        }

        $updated = preg_replace($pattern, '', $updated);
        if (!is_string($updated)) {
            $updated = $contents;
        }

        $updated = preg_replace("/\n{3,}/", "\n\n", $updated);
        if (!is_string($updated)) {
            $updated = $contents;
        }

        $block = "\n/* BEGIN SHIELD-X DISABLE_WP_CRON */\n" . $line . "\n/* END SHIELD-X DISABLE_WP_CRON */\n";
        $stopMarker = "/* That's all, stop editing!";
        $position = strpos($updated, $stopMarker);
        if ($position !== false) {
            $updated = rtrim(substr($updated, 0, $position)) . $block . substr($updated, $position);
        } else {
            $updated = rtrim($updated) . "\n" . $block;
        }

        if ($updated === $contents) {
            return [
                'ok' => true,
                'message' => $disabled
                    ? __('WordPress cron is already disabled in wp-config.php.', 'xerotact-shield-x-security')
                    : __('WordPress cron is already enabled in wp-config.php.', 'xerotact-shield-x-security'),
                'path' => $path,
            ];
        }

        if (!is_writable($path)) {
            return [
                'ok' => false,
                'message' => __('wp-config.php is not writable. Update DISABLE_WP_CRON manually.', 'xerotact-shield-x-security'),
                'path' => $path,
            ];
        }

        $backup = $this->createWpConfigBackup($path);
        if ($backup === '') {
            return [
                'ok' => false,
                'message' => __('SHIELD-X could not back up wp-config.php before editing.', 'xerotact-shield-x-security'),
                'path' => $path,
            ];
        }

        if (!$this->writeWpConfigContents($path, $updated)) {
            $restored = $this->restoreWpConfigBackup($backup, $path);
            $backupDirectory = dirname($backup);

            return [
                'ok' => false,
                'message' => $restored
                    ? sprintf(
                        /* translators: %s: private SHIELD-X wp-config backup directory. */
                        __('SHIELD-X could not write wp-config.php. Its previous contents were restored from the fresh backup. Backups are stored in %s.', 'xerotact-shield-x-security'),
                        $backupDirectory
                    )
                    : sprintf(
                        /* translators: %s: private SHIELD-X wp-config backup directory. */
                        __('SHIELD-X could not write wp-config.php and could not restore the fresh backup. Backups are stored in %s.', 'xerotact-shield-x-security'),
                        $backupDirectory
                    ),
                'path' => $path,
            ];
        }

        // Keep the newly created backup even if pruning older copies fails.
        $rotationSucceeded = $this->retainWpConfigBackups(dirname($backup), $backup);
        $message = $disabled
            ? __('WordPress cron was disabled in wp-config.php.', 'xerotact-shield-x-security')
            : __('WordPress cron was enabled in wp-config.php.', 'xerotact-shield-x-security');
        if (!$rotationSucceeded) {
            $message .= ' ' . sprintf(
                /* translators: %s: private SHIELD-X wp-config backup directory. */
                __('The fresh backup was kept, but cleanup of older backups failed. Backups are stored in %s.', 'xerotact-shield-x-security'),
                dirname($backup)
            );
        }

        return [
            'ok' => true,
            'message' => $message,
            'path' => $path,
        ];
    }

    private function createWpConfigBackup(string $path): string
    {
        $directory = $this->wpConfigBackupDirectory();
        if ($directory === '') {
            return '';
        }

        try {
            $suffix = bin2hex(random_bytes(16));
        } catch (\Throwable $exception) {
            unset($exception);

            return '';
        }

        $backup = $this->storage()->newSensitiveFile($directory . '/wp-config-' . gmdate('Ymd-His') . '-' . $suffix . '.bak');
        if (!@copy($path, $backup) || !is_file($backup)) {
            return '';
        }

        return $backup;
    }

    private function restoreWpConfigBackup(string $backup, string $path): bool
    {
        if ($backup === '' || !is_readable($backup)) {
            return false;
        }

        $contents = file_get_contents($backup);
        if (!is_string($contents)) {
            return false;
        }

        return $this->writeWpConfigContents($path, $contents, false);
    }

    private function writeWpConfigContents(string $path, string $contents, bool $allowFilter = true): bool
    {
        if ($allowFilter) {
            $filtered = $this->safeApplyFilters('shieldx_scheduler_write_wp_config', null, $path, $contents);
            if (is_bool($filtered)) {
                return $filtered && $this->wpConfigContentsMatch($path, $contents);
            }
        }

        $directory = dirname($path);
        $temporary = tempnam($directory, '.shieldx-wp-config-');
        if (!is_string($temporary) || $temporary === '') {
            return false;
        }

        try {
            if (@file_put_contents($temporary, $contents, LOCK_EX) === false) {
                return false;
            }

            $permissions = @fileperms($path);
            if (is_int($permissions)) {
                @chmod($temporary, $permissions & 0777);
            }

            if (@rename($temporary, $path)) {
                $temporary = '';

                return $this->wpConfigContentsMatch($path, $contents);
            }

            // Windows cannot always replace an existing file with rename(). The
            // caller has already made a fresh backup and will restore it if this
            // fallback write fails after touching the target.
            return @file_put_contents($path, $contents, LOCK_EX) !== false
                && $this->wpConfigContentsMatch($path, $contents);
        } finally {
            if ($temporary !== '' && is_file($temporary)) {
                @unlink($temporary);
            }
        }
    }

    private function wpConfigContentsMatch(string $path, string $expected): bool
    {
        clearstatcache(true, $path);
        $actual = file_get_contents($path);

        return is_string($actual) && hash_equals($expected, $actual);
    }

    private function wpConfigBackupDirectory(): string
    {
        try {
            $storage = $this->storage();
            $storage->ensure();
        } catch (\Throwable $exception) {
            unset($exception);

            return '';
        }

        $baseDirectory = rtrim($storage->baseDir(), '/\\');
        if ($baseDirectory === '') {
            return '';
        }

        $directory = $baseDirectory . '/addons/' . self::ID . '/wp-config-backups';
        if (!is_dir($directory)) {
            if (function_exists('wp_mkdir_p')) {
                wp_mkdir_p($directory);
            } else {
                @mkdir($directory, 0755, true);
            }
        }

        return is_dir($directory) && is_writable($directory) ? $directory : '';
    }

    private function retainWpConfigBackups(string $directory, string $newestBackup): bool
    {
        $files = $this->privateWpConfigBackups($directory);
        if ($files === false) {
            return false;
        }

        usort($files, static function (string $left, string $right): int {
            $leftMtime = (int) (is_file($left) ? filemtime($left) : 0);
            $rightMtime = (int) (is_file($right) ? filemtime($right) : 0);
            if ($rightMtime !== $leftMtime) {
                return $rightMtime <=> $leftMtime;
            }

            return strcmp($right, $left);
        });

        $newestIndex = array_search($newestBackup, $files, true);
        if ($newestIndex !== false) {
            unset($files[$newestIndex]);
            array_unshift($files, $newestBackup);
        }

        foreach (array_slice($files, self::WP_CONFIG_BACKUP_RETENTION_COUNT) as $file) {
            if (!$this->deleteWpConfigBackup($file) && is_file($file)) {
                return false;
            }
        }

        return true;
    }

    private function deleteWpConfigBackup(string $path): bool
    {
        $filtered = $this->safeApplyFilters('shieldx_scheduler_delete_wp_config_backup', null, $path);
        if (is_bool($filtered)) {
            return $filtered;
        }

        return @unlink($path) || !is_file($path);
    }

    /**
     * @return array<int,string>|false
     */
    private function privateWpConfigBackups(string $directory)
    {
        $files = glob(rtrim($directory, '/\\') . '/*.bak');
        if (!is_array($files)) {
            return false;
        }

        $valid = [];
        foreach ($files as $file) {
            if (!is_file($file) || is_link($file) || !preg_match('/^wp-config-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}\\.bak$/', FileStorage::logicalFilename($file))) {
                continue;
            }

            $valid[] = $file;
        }

        return $valid;
    }

    private function wpConfigPath(): string
    {
        $candidates = [];
        if (defined('ABSPATH')) {
            $root = rtrim((string) ABSPATH, '/\\');
            $candidates[] = $root . '/wp-config.php';
            $candidates[] = dirname($root) . '/wp-config.php';
        }

        $candidates = (array) $this->safeApplyFilters('shieldx_scheduler_wp_config_candidates', $candidates);

        foreach ($candidates as $candidate) {
            $path = $this->normalizeSystemPath((string) $candidate);
            if ($path === '') {
                continue;
            }

            $real = realpath($path);
            if (is_string($real) && is_file($real)) {
                return $real;
            }

            if (is_file($path)) {
                return $path;
            }
        }

        return '';
    }

    /**
     * @return array{cron_line:string,command:string,wordpress_root:string,php_path:string,wp_cron_path:string}
     */
    private function systemCronRecommendation(): array
    {
        $root = $this->wordpressRootPath();
        $php = $this->phpCliPath();
        $wpCron = $root !== '' ? $root . '/wp-cron.php' : 'wp-cron.php';
        $command = ($root !== '' ? 'cd ' . $this->shellToken($root) . ' && ' : '')
            . $this->shellToken($php) . ' ' . $this->shellToken($wpCron);

        return [
            'cron_line' => '*/5 * * * * ' . $command . ' >/dev/null 2>&1',
            'command' => $command,
            'wordpress_root' => $root,
            'php_path' => $php,
            'wp_cron_path' => $wpCron,
        ];
    }

    /**
     * @return array{available:bool,installed:bool,functions_label:string,crontab_label:string,entry_label:string,message:string,crontab_path:string,runner:string}
     */
    private function systemCronInstallerStatus(): array
    {
        if (is_array($this->systemCronInstallerStatusCache)) {
            return $this->systemCronInstallerStatusCache;
        }

        $functions = $this->processFunctionStatus();
        $enabled = array_keys(array_filter($functions));
        $runner = $this->processCommandRunner($functions);
        $crontab = $this->crontabPath($runner !== '');

        if ($runner === '') {
            $this->systemCronInstallerStatusCache = [
                'available' => false,
                'installed' => false,
                'functions_label' => $enabled ? implode(', ', $enabled) : __('none enabled', 'xerotact-shield-x-security'),
                'crontab_label' => $crontab !== '' ? $crontab : __('not found', 'xerotact-shield-x-security'),
                'entry_label' => __('Not checked', 'xerotact-shield-x-security'),
                'message' => __('Automatic system-cron installation is unavailable because exec(), shell_exec(), and system() are disabled.', 'xerotact-shield-x-security'),
                'crontab_path' => $crontab,
                'runner' => '',
            ];

            return $this->systemCronInstallerStatusCache;
        }

        if ($crontab === '') {
            $this->systemCronInstallerStatusCache = [
                'available' => false,
                'installed' => false,
                'functions_label' => implode(', ', $enabled),
                'crontab_label' => __('not found', 'xerotact-shield-x-security'),
                'entry_label' => __('Not checked', 'xerotact-shield-x-security'),
                'message' => __('Automatic system-cron installation is unavailable because the crontab command was not found. Use the copy/paste command above or your hosting control panel.', 'xerotact-shield-x-security'),
                'crontab_path' => '',
                'runner' => $runner,
            ];

            return $this->systemCronInstallerStatusCache;
        }

        $current = $this->readCurrentCrontab($crontab);
        if (empty($current['ok'])) {
            $this->systemCronInstallerStatusCache = [
                'available' => false,
                'installed' => false,
                'functions_label' => implode(', ', $enabled),
                'crontab_label' => $crontab,
                'entry_label' => __('Unable to read', 'xerotact-shield-x-security'),
                'message' => (string) ($current['message'] ?? __('SHIELD-X could not read the current crontab. Use the copy/paste command above or your hosting control panel.', 'xerotact-shield-x-security')),
                'crontab_path' => $crontab,
                'runner' => $runner,
            ];

            return $this->systemCronInstallerStatusCache;
        }

        $cron = $this->systemCronRecommendation();
        $installed = $this->crontabHasInstalledEntry((string) ($current['contents'] ?? ''), $cron);

        if ($installed) {
            $this->systemCronInstallerStatusCache = [
                'available' => true,
                'installed' => true,
                'functions_label' => implode(', ', $enabled),
                'crontab_label' => $crontab,
                'entry_label' => __('Installed', 'xerotact-shield-x-security'),
                'message' => __('A system cron entry for this WordPress site is already present. SHIELD-X will not add another copy.', 'xerotact-shield-x-security'),
                'crontab_path' => $crontab,
                'runner' => $runner,
            ];

            return $this->systemCronInstallerStatusCache;
        }

        $this->systemCronInstallerStatusCache = [
            'available' => true,
            'installed' => false,
            'functions_label' => implode(', ', $enabled),
            'crontab_label' => $crontab,
            'entry_label' => __('Not detected', 'xerotact-shield-x-security'),
            'message' => sprintf(
                /* translators: 1: PHP function name, 2: crontab path. */
                __('Automatic install will use %1$s() to update the current server user crontab through %2$s.', 'xerotact-shield-x-security'),
                $runner,
                $crontab
            ),
            'crontab_path' => $crontab,
            'runner' => $runner,
        ];

        return $this->systemCronInstallerStatusCache;
    }

    /**
     * @return array{ok:bool,message:string,output?:string}
     */
    private function installSystemCronJob(): array
    {
        $status = $this->systemCronInstallerStatus();
        if (empty($status['available'])) {
            return [
                'ok' => false,
                'message' => (string) ($status['message'] ?? __('Automatic system-cron installation is unavailable.', 'xerotact-shield-x-security')),
            ];
        }

        $crontab = (string) ($status['crontab_path'] ?? '');
        $current = $this->readCurrentCrontab($crontab);
        if (empty($current['ok'])) {
            return $current;
        }

        $cron = $this->systemCronRecommendation();
        if ($this->crontabHasInstalledEntry((string) ($current['contents'] ?? ''), $cron)) {
            return [
                'ok' => true,
                'message' => __('The SHIELD-X system cron entry is already installed.', 'xerotact-shield-x-security'),
            ];
        }

        $updated = $this->managedCrontabContents(
            (string) ($current['contents'] ?? ''),
            (string) ($cron['cron_line'] ?? ''),
            (string) ($cron['wp_cron_path'] ?? '')
        );
        if ($updated === rtrim((string) ($current['contents'] ?? ''))) {
            return [
                'ok' => true,
                'message' => __('The SHIELD-X system cron entry is already installed.', 'xerotact-shield-x-security'),
            ];
        }

        $tmp = tempnam(sys_get_temp_dir(), 'shieldx-cron-');
        if (!is_string($tmp) || $tmp === '') {
            return [
                'ok' => false,
                'message' => __('SHIELD-X could not create a temporary crontab file.', 'xerotact-shield-x-security'),
            ];
        }

        try {
            if (file_put_contents($tmp, $updated . "\n", LOCK_EX) === false) {
                return [
                    'ok' => false,
                    'message' => __('SHIELD-X could not write the temporary crontab file.', 'xerotact-shield-x-security'),
                ];
            }

            $result = $this->runShellCommand($this->shellToken($crontab) . ' ' . $this->shellToken($tmp) . ' 2>&1');
            if (isset($result['exit_code']) && (int) $result['exit_code'] !== 0) {
                return [
                    'ok' => false,
                    'message' => __('The crontab command rejected the SHIELD-X cron entry.', 'xerotact-shield-x-security'),
                    'output' => trim((string) ($result['output'] ?? '')),
                ];
            }

            $verify = $this->readCurrentCrontab($crontab);
            if (empty($verify['ok']) || !$this->crontabHasInstalledEntry((string) ($verify['contents'] ?? ''), $cron)) {
                return [
                    'ok' => false,
                    'message' => __('SHIELD-X could not verify that the system cron entry was installed.', 'xerotact-shield-x-security'),
                ];
            }

            return [
                'ok' => true,
                'message' => __('System cron entry installed for SHIELD-X Scheduler.', 'xerotact-shield-x-security'),
            ];
        } finally {
            @unlink($tmp);
        }
    }

    /**
     * Removes only the marker-delimited system-cron block written by SHIELD-X.
     *
     * Unmarked crontab entries are administrator-owned, including equivalent
     * wp-cron commands, and are deliberately left untouched.
     *
     * @return array{ok:bool,message:string,removed:bool,output?:string}
     */
    private function removeManagedSystemCronJob(): array
    {
        $status = $this->systemCronInstallerStatus();
        $crontab = (string) ($status['crontab_path'] ?? '');
        if ($crontab === '') {
            return [
                'ok' => true,
                'message' => __('No SHIELD-X managed system-cron entry is accessible for removal.', 'xerotact-shield-x-security'),
                'removed' => false,
            ];
        }

        $current = $this->readCurrentCrontab($crontab);
        if (empty($current['ok'])) {
            return [
                'ok' => false,
                'message' => (string) ($current['message'] ?? __('SHIELD-X could not read the current crontab.', 'xerotact-shield-x-security')),
                'removed' => false,
            ];
        }

        $contents = rtrim((string) ($current['contents'] ?? ''));
        $updated = $this->withoutManagedSystemCronBlock($contents);
        if ($updated === $contents) {
            return [
                'ok' => true,
                'message' => __('No SHIELD-X managed system-cron block was present.', 'xerotact-shield-x-security'),
                'removed' => false,
            ];
        }

        $temporary = tempnam(sys_get_temp_dir(), 'shieldx-cron-');
        if (!is_string($temporary) || $temporary === '') {
            return [
                'ok' => false,
                'message' => __('SHIELD-X could not create a temporary crontab file.', 'xerotact-shield-x-security'),
                'removed' => false,
            ];
        }

        try {
            if (file_put_contents($temporary, $updated . "\n", LOCK_EX) === false) {
                return [
                    'ok' => false,
                    'message' => __('SHIELD-X could not write the temporary crontab file.', 'xerotact-shield-x-security'),
                    'removed' => false,
                ];
            }

            $result = $this->runShellCommand($this->shellToken($crontab) . ' ' . $this->shellToken($temporary) . ' 2>&1');
            if (isset($result['exit_code']) && (int) $result['exit_code'] !== 0) {
                return [
                    'ok' => false,
                    'message' => __('The crontab command rejected removal of the SHIELD-X cron block.', 'xerotact-shield-x-security'),
                    'removed' => false,
                    'output' => trim((string) ($result['output'] ?? '')),
                ];
            }

            $verify = $this->readCurrentCrontab($crontab);
            $verifiedContents = rtrim((string) ($verify['contents'] ?? ''));
            if (empty($verify['ok']) || $this->withoutManagedSystemCronBlock($verifiedContents) !== $verifiedContents) {
                return [
                    'ok' => false,
                    'message' => __('SHIELD-X could not verify removal of its system-cron block.', 'xerotact-shield-x-security'),
                    'removed' => false,
                ];
            }

            $this->systemCronInstallerStatusCache = null;

            return [
                'ok' => true,
                'message' => __('SHIELD-X managed system-cron block removed.', 'xerotact-shield-x-security'),
                'removed' => true,
            ];
        } finally {
            @unlink($temporary);
        }
    }

    /**
     * @return array{ok:bool,message?:string,contents?:string}
     */
    private function readCurrentCrontab(string $crontab): array
    {
        $filtered = $this->safeApplyFilters('shieldx_scheduler_current_crontab', null, $crontab);
        if (is_array($filtered)) {
            $ok = array_key_exists('ok', $filtered) ? !empty($filtered['ok']) : true;

            return [
                'ok' => $ok,
                'message' => isset($filtered['message']) ? (string) $filtered['message'] : '',
                'contents' => isset($filtered['contents']) ? rtrim((string) $filtered['contents']) : '',
            ];
        }

        if (is_string($filtered)) {
            return [
                'ok' => true,
                'contents' => rtrim($filtered),
            ];
        }

        $result = $this->runShellCommand($this->shellToken($crontab) . ' -l 2>&1');
        $output = (string) ($result['output'] ?? '');
        $exitCode = isset($result['exit_code']) ? (int) $result['exit_code'] : null;
        if ($exitCode !== null && $exitCode !== 0 && stripos($output, 'no crontab') === false) {
            return [
                'ok' => false,
                'message' => __('SHIELD-X could not read the current crontab.', 'xerotact-shield-x-security'),
            ];
        }

        return [
            'ok' => true,
            'contents' => stripos($output, 'no crontab') !== false ? '' : rtrim($output),
        ];
    }

    /**
     * @param array{cron_line?:string,wp_cron_path?:string} $cron
     */
    private function crontabHasInstalledEntry(string $current, array $cron): bool
    {
        $current = str_replace(["\r\n", "\r"], "\n", trim($current));
        if ($current === '') {
            return false;
        }

        $cronLine = (string) ($cron['cron_line'] ?? '');
        $wpCronPath = (string) ($cron['wp_cron_path'] ?? '');
        foreach (preg_split('/\n/', $current) ?: [] as $line) {
            if ($this->crontabLineMatchesSiteCron((string) $line, $cronLine, $wpCronPath)) {
                return true;
            }
        }

        return false;
    }

    private function managedCrontabContents(string $current, string $cronLine, string $wpCronPath = ''): string
    {
        $current = str_replace(["\r\n", "\r"], "\n", trim($current));
        $current = $this->withoutManagedSystemCronBlock($current);
        $lines = [];
        foreach (preg_split('/\n/', (string) $current) ?: [] as $line) {
            $line = rtrim((string) $line);
            if ($line === '' || $this->crontabLineMatchesSiteCron($line, $cronLine, $wpCronPath)) {
                continue;
            }
            $lines[] = $line;
        }

        $lines[] = self::SYSTEM_CRON_BEGIN;
        $lines[] = $cronLine;
        $lines[] = self::SYSTEM_CRON_END;

        return rtrim(implode("\n", $lines));
    }

    private function withoutManagedSystemCronBlock(string $current): string
    {
        $current = str_replace(["\r\n", "\r"], "\n", trim($current));
        $begin = preg_quote(self::SYSTEM_CRON_BEGIN, '/');
        $end = preg_quote(self::SYSTEM_CRON_END, '/');
        $updated = preg_replace('/(?:^|\n)' . $begin . '\n.*?\n' . $end . '(?=\n|$)/s', "\n", $current);

        return is_string($updated) ? rtrim($updated) : $current;
    }

    private function crontabLineMatchesSiteCron(string $line, string $cronLine, string $wpCronPath = ''): bool
    {
        $line = trim($line);
        if ($line === '' || strpos($line, '#') === 0) {
            return false;
        }

        if ($cronLine !== '' && $this->normalizeCronMatchText($line) === $this->normalizeCronMatchText($cronLine)) {
            return true;
        }

        $wpCronPath = $this->normalizeSystemPath($wpCronPath);
        if ($wpCronPath === '' || basename($wpCronPath) !== 'wp-cron.php') {
            return false;
        }

        $line = $this->normalizeCronMatchText($line);
        $normalizedWpCronPath = $this->normalizeCronMatchText($wpCronPath);
        if (strpos($line, $normalizedWpCronPath) !== false) {
            return true;
        }

        $root = $this->normalizeCronMatchText(dirname($wpCronPath));

        return $root !== ''
            && strpos($line, 'wp-cron.php') !== false
            && strpos($line, $root) !== false;
    }

    private function normalizeCronMatchText(string $value): string
    {
        $value = str_replace('\\', '/', $value);
        $value = str_replace(["'", '"'], '', $value);
        $value = preg_replace('/\s+/', ' ', trim($value)) ?: '';

        return $value;
    }

    /**
     * @return array{exec:bool,shell_exec:bool,system:bool}
     */
    private function processFunctionStatus(): array
    {
        $status = [
            'exec' => $this->processFunctionAvailable('exec'),
            'shell_exec' => $this->processFunctionAvailable('shell_exec'),
            'system' => $this->processFunctionAvailable('system'),
        ];

        $status = (array) $this->safeApplyFilters('shieldx_scheduler_process_functions_status', $status);

        return [
            'exec' => isset($status['exec']) && is_bool($status['exec']) ? $status['exec'] : false,
            'shell_exec' => isset($status['shell_exec']) && is_bool($status['shell_exec']) ? $status['shell_exec'] : false,
            'system' => isset($status['system']) && is_bool($status['system']) ? $status['system'] : false,
        ];
    }

    private function processFunctionAvailable(string $function): bool
    {
        if (!function_exists($function) || !is_callable($function)) {
            return false;
        }

        $disabled = array_map('trim', explode(',', strtolower((string) ini_get('disable_functions'))));

        return !in_array(strtolower($function), $disabled, true);
    }

    /**
     * @param array<string,bool> $functions
     */
    private function processCommandRunner(array $functions): string
    {
        foreach (['exec', 'system', 'shell_exec'] as $function) {
            if (!empty($functions[$function])) {
                return $function;
            }
        }

        return '';
    }

    private function crontabPath(bool $allowLookup): string
    {
        $candidates = [
            '/usr/bin/crontab',
            '/bin/crontab',
            '/usr/local/bin/crontab',
        ];

        $candidates = (array) $this->safeApplyFilters('shieldx_scheduler_crontab_candidates', $candidates);

        foreach ($candidates as $candidate) {
            $path = $this->normalizeSystemPath((string) $candidate);
            if ($path !== '' && @is_file($path) && @is_executable($path)) {
                return $this->filteredCrontabPath($path);
            }
        }

        if ($allowLookup) {
            $result = $this->runShellCommand('command -v crontab 2>/dev/null');
            $path = $this->normalizeSystemPath(strtok((string) ($result['output'] ?? ''), "\r\n") ?: '');
            if ($path !== '') {
                return $this->filteredCrontabPath($path);
            }
        }

        return $this->filteredCrontabPath('');
    }

    private function filteredCrontabPath(string $path): string
    {
        $path = (string) $this->safeApplyFilters('shieldx_scheduler_crontab_path', $path);

        return $this->normalizeSystemPath($path);
    }

    /**
     * @return array{output:string,exit_code?:int}
     */
    private function runShellCommand(string $command): array
    {
        $functions = $this->processFunctionStatus();
        $runner = $this->processCommandRunner($functions);

        if ($runner === 'exec') {
            $output = [];
            $exitCode = 1;
            // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.system_calls_exec -- Admin nonce-gated Scheduler cron installer needs server crontab integration when available.
            @exec($command, $output, $exitCode);

            return [
                'output' => substr(implode("\n", array_map('strval', $output)), 0, 65536),
                'exit_code' => (int) $exitCode,
            ];
        }

        if ($runner === 'system') {
            $exitCode = 1;
            ob_start();
            try {
                // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.system_calls_system -- Admin nonce-gated Scheduler cron installer fallback when exec() is unavailable.
                @system($command, $exitCode);
                $output = (string) ob_get_clean();
            } catch (\Throwable $e) {
                if (ob_get_level() > 0) {
                    ob_end_clean();
                }
                $output = $e->getMessage();
            }

            return [
                'output' => substr(trim($output), 0, 65536),
                'exit_code' => (int) $exitCode,
            ];
        }

        if ($runner === 'shell_exec') {
            // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.system_calls_shell_exec -- Admin nonce-gated Scheduler cron installer fallback when exec()/system() are unavailable.
            $output = @shell_exec($command);

            return [
                'output' => is_string($output) ? substr(trim($output), 0, 65536) : '',
            ];
        }

        return [
            'output' => '',
            'exit_code' => 127,
        ];
    }

    private function wordpressRootPath(): string
    {
        $root = defined('ABSPATH') ? (string) ABSPATH : '';
        if ($root !== '') {
            $real = realpath($root);
            if (is_string($real) && $real !== '') {
                $root = $real;
            }
        }

        $root = rtrim(str_replace('\\', '/', $root), '/');
        $root = (string) $this->safeApplyFilters('shieldx_scheduler_wordpress_root_path', $root);

        return rtrim(str_replace('\\', '/', trim($root)), '/');
    }

    private function phpCliPath(): string
    {
        $override = getenv('SHIELDX_PHP_CLI_PATH');
        $candidates = is_string($override) && trim($override) !== '' ? [trim($override)] : [];

        if (defined('PHP_BINDIR')) {
            $candidates[] = rtrim((string) PHP_BINDIR, '/\\') . '/php';
        }

        if (defined('PHP_BINARY')) {
            $candidates[] = (string) PHP_BINARY;
        }

        if (defined('PHP_MAJOR_VERSION') && defined('PHP_MINOR_VERSION')) {
            $suffix = (string) PHP_MAJOR_VERSION . (string) PHP_MINOR_VERSION;
            $candidates[] = '/opt/cpanel/ea-php' . $suffix . '/root/usr/bin/php';
        }

        $candidates = array_merge($candidates, [
            '/usr/local/bin/php',
            '/usr/bin/php',
            '/bin/php',
            '/opt/plesk/php/' . (defined('PHP_MAJOR_VERSION') && defined('PHP_MINOR_VERSION') ? (string) PHP_MAJOR_VERSION . '.' . (string) PHP_MINOR_VERSION : '8.3') . '/bin/php',
        ]);

        $clean = [];
        foreach ($candidates as $candidate) {
            $path = $this->normalizeSystemPath((string) $candidate);
            if ($path !== '' && !in_array($path, $clean, true)) {
                $clean[] = $path;
            }
        }

        $clean = (array) $this->safeApplyFilters('shieldx_scheduler_php_cli_candidates', $clean);

        foreach ($clean as $candidate) {
            $path = $this->normalizeSystemPath((string) $candidate);
            if ($this->isLikelyPhpCliPath($path) && @is_file($path) && @is_executable($path)) {
                return $this->filteredPhpCliPath($path);
            }
        }

        foreach ($clean as $candidate) {
            $path = $this->normalizeSystemPath((string) $candidate);
            if ($this->isLikelyPhpCliPath($path)) {
                return $this->filteredPhpCliPath($path);
            }
        }

        return $this->filteredPhpCliPath('php');
    }

    private function filteredPhpCliPath(string $path): string
    {
        $path = (string) $this->safeApplyFilters('shieldx_scheduler_php_cli_path', $path);

        return $this->normalizeSystemPath($path);
    }

    private function normalizeSystemPath(string $path): string
    {
        $path = preg_replace('/[\x00-\x1F\x7F]+/', '', $path) ?: '';

        return rtrim(str_replace('\\', '/', trim($path)));
    }

    private function isLikelyPhpCliPath(string $path): bool
    {
        if ($path === '') {
            return false;
        }

        $basename = strtolower(basename($path));
        if (strpos($basename, 'php-fpm') !== false || strpos($basename, 'php-cgi') !== false || strpos($basename, 'phpdbg') !== false) {
            return false;
        }

        return strpos($basename, 'php') === 0;
    }

    private function shellToken(string $value): string
    {
        $value = trim($value);
        if ($value === '') {
            return "''";
        }

        if (preg_match('/^[A-Za-z0-9_@%+=:,\\.\\/-]+$/', $value) === 1) {
            return $value;
        }

        return "'" . str_replace("'", "'\\''", $value) . "'";
    }

    /**
     * @param array<string,mixed> $task
     * @return array<string,mixed>
     */
    private function effectiveTask(array $task): array
    {
        $id = (string) ($task['id'] ?? '');
        $override = $this->settings()['tasks'][$id] ?? [];
        $state = $this->scheduleState($task);

        $task['enabled'] = array_key_exists('enabled', $override) ? (bool) $override['enabled'] : !empty($task['enabled']);
        $task['recurrence'] = $this->sanitizeRecurrence((string) ($override['recurrence'] ?? $task['recurrence'] ?? 'daily'));
        $task['custom_interval_minutes'] = $this->boundedCustomMinutes((int) ($override['custom_interval_minutes'] ?? $task['custom_interval_minutes'] ?? $this->minCustomMinutes($task)), $task);
        $task['next_run'] = (string) ($state['next_run'] ?? '');
        $task['next_run_timestamp'] = (int) ($state['next_run_timestamp'] ?? 0);
        $task['wp_schedule'] = (string) ($state['wp_schedule'] ?? '');
        $task['locked'] = !empty($state['locked']);

        return $task;
    }

    private function maybeBootstrapSelfHeal(): void
    {
        if (!function_exists('get_option') || !function_exists('update_option')) {
            return;
        }

        $version = (string) get_option(self::SELF_HEAL_BOOTSTRAP_OPTION, '');
        if ($version === self::SELF_HEAL_BOOTSTRAP_VERSION) {
            return;
        }

        if ($this->ensureSelfHealScheduled()) {
            update_option(self::SELF_HEAL_BOOTSTRAP_OPTION, self::SELF_HEAL_BOOTSTRAP_VERSION, false);
        }
    }

    private function ensureSelfHealScheduled(): bool
    {
        if (!function_exists('wp_next_scheduled') || !function_exists('wp_schedule_event')) {
            return false;
        }

        if (wp_next_scheduled(SchedulerBridge::SELF_HEAL_ACTION)) {
            return true;
        }

        $scheduled = wp_schedule_event(time() + 300, 'hourly', SchedulerBridge::SELF_HEAL_ACTION);
        if ($scheduled === false) {
            return false;
        }

        return !function_exists('is_wp_error') || !is_wp_error($scheduled);
    }

    private function clearSelfHealSchedule(): void
    {
        if (function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook(SchedulerBridge::SELF_HEAL_ACTION);
        }
    }

    private function acquireSelfHealLock(): bool
    {
        if (!function_exists('get_transient') || !function_exists('set_transient')) {
            return true;
        }

        if ($this->safeGetTransient(self::SELF_HEAL_LOCK_TRANSIENT)) {
            return false;
        }

        $this->safeSetTransient(self::SELF_HEAL_LOCK_TRANSIENT, '1', self::SELF_HEAL_LOCK_SECONDS);

        return true;
    }

    private function releaseSelfHealLock(): void
    {
        $this->safeDeleteTransient(self::SELF_HEAL_LOCK_TRANSIENT);
    }

    private function selfHealRecentlyRan(): bool
    {
        return (bool) $this->safeGetTransient(self::SELF_HEAL_LAST_TRANSIENT);
    }

    private function recordSelfHealRun(): void
    {
        $this->safeSetTransient(self::SELF_HEAL_LAST_TRANSIENT, '1', self::SELF_HEAL_INTERVAL_SECONDS);
    }

    private function shouldRunDueTasksOnLoad(): bool
    {
        if (!function_exists('wp_next_scheduled') || !function_exists('wp_clear_scheduled_hook') || !function_exists('wp_schedule_event')) {
            return false;
        }

        if (function_exists('wp_doing_cron') && wp_doing_cron()) {
            return false;
        }

        $inlineCatchUp = false;
        $inlineCatchUp = (bool) $this->safeApplyFilters('shieldx_scheduler_inline_catch_up', $inlineCatchUp);

        return $inlineCatchUp;
    }

    private function acquireCatchUpLock(): bool
    {
        if (!function_exists('get_transient') || !function_exists('set_transient')) {
            return true;
        }

        if ($this->safeGetTransient(self::CATCH_UP_LOCK_TRANSIENT)) {
            return false;
        }

        $this->safeSetTransient(self::CATCH_UP_LOCK_TRANSIENT, '1', self::SELF_HEAL_LOCK_SECONDS);

        return true;
    }

    private function releaseCatchUpLock(): void
    {
        $this->safeDeleteTransient(self::CATCH_UP_LOCK_TRANSIENT);
    }

    private function runDueTasks(): void
    {
        $now = time();
        foreach ($this->tasks() as $task) {
            $effective = $this->effectiveTask($task);
            if (empty($effective['enabled']) || $this->nextTimestamp($effective) > $now || $this->nextTimestamp($effective) <= 0) {
                continue;
            }

            $this->runDueTask($effective);
        }
    }

    /**
     * @param array<string,mixed> $task
     */
    private function runDueTask(array $task): void
    {
        $this->clearDueTaskSchedule($task);

        try {
            $this->executeTask($task);
        } catch (\Throwable $error) {
            $this->notifyTaskFailed($task, $error);
        } finally {
            try {
                $this->syncTaskSchedule($task);
            } catch (\Throwable $syncError) {
                $this->logHookFailure('shieldx_scheduler_task_sync', $syncError);
            }
        }
    }

    /**
     * @param array<string,mixed> $task
     */
    private function notifyTaskFailed(array $task, \Throwable $error): void
    {
        if (!function_exists('do_action')) {
            return;
        }

        try {
            do_action('shieldx_scheduler_task_failed', (string) ($task['id'] ?? ''), $error);
        } catch (\Throwable $listenerError) {
            $this->logHookFailure('shieldx_scheduler_task_failed', $listenerError);
        }
    }

    /**
     * @param array<string,mixed> $task
     */
    private function clearDueTaskSchedule(array $task): void
    {
        $hook = (string) ($task['hook'] ?? '');
        if ($hook === '') {
            return;
        }

        $args = array_values((array) ($task['args'] ?? []));
        $next = $this->nextTimestamp($task);
        if ($next > 0 && function_exists('wp_unschedule_event')) {
            $result = wp_unschedule_event($next, $hook, $args);
            if ($result !== false && (!function_exists('is_wp_error') || !is_wp_error($result))) {
                return;
            }
        }

        if (function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook($hook, $args);
        }
    }

    /**
     * @param array<string,mixed> $task
     */
    private function executeTask(array $task): void
    {
        $callback = $task['run_callback'] ?? null;
        if (is_callable($callback)) {
            call_user_func($callback, (string) ($task['id'] ?? ''));
            return;
        }

        if (!empty($task['hook']) && function_exists('do_action_ref_array')) {
            do_action_ref_array((string) $task['hook'], array_values((array) ($task['args'] ?? [])));
            return;
        }

        if (!empty($task['hook']) && function_exists('do_action')) {
            do_action((string) $task['hook'], ...array_values((array) ($task['args'] ?? [])));
        }
    }

    /**
     * @param array<string,mixed> $task
     */
    private function syncTaskSchedule(array $task): void
    {
        $hook = (string) ($task['hook'] ?? '');
        if ($hook === '') {
            return;
        }

        $args = array_values((array) ($task['args'] ?? []));
        if (empty($task['enabled'])) {
            wp_clear_scheduled_hook($hook, $args);
            return;
        }

        $recurrence = $this->cronRecurrence($task);
        $current = function_exists('wp_get_schedule') ? wp_get_schedule($hook, $args) : '';
        if ($current !== '' && $current !== false && $current !== $recurrence) {
            wp_clear_scheduled_hook($hook, $args);
        }

        if (!wp_next_scheduled($hook, $args)) {
            wp_schedule_event(time() + $this->firstRunDelay($task), $recurrence, $hook, $args);
        }
    }

    /**
     * @param array<string,mixed> $task
     */
    private function clearTaskSchedule(array $task): void
    {
        $hook = (string) ($task['hook'] ?? '');
        if ($hook !== '' && function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook($hook, array_values((array) ($task['args'] ?? [])));
        }

        $callback = $task['clear_callback'] ?? null;
        if (is_callable($callback)) {
            call_user_func($callback, (string) ($task['id'] ?? ''));
        }
    }

    /**
     * @param array<string,mixed> $task
     * @return array<string,mixed>
     */
    private function scheduleState(array $task): array
    {
        $hook = (string) ($task['hook'] ?? '');
        if ($hook === '' || !function_exists('wp_next_scheduled')) {
            return [];
        }

        $args = array_values((array) ($task['args'] ?? []));
        static $cache = [];
        $encodedArgs = wp_json_encode($args);
        $cacheKey = $hook . '|' . md5(is_string($encodedArgs) ? $encodedArgs : '');
        if (isset($cache[$cacheKey]) && is_array($cache[$cacheKey])) {
            return $cache[$cacheKey];
        }

        $next = (int) wp_next_scheduled($hook, $args);
        $schedule = function_exists('wp_get_schedule') ? (string) wp_get_schedule($hook, $args) : '';

        $cache[$cacheKey] = [
            'next_run' => $next > 0 ? $this->formatTimestamp($next) : '',
            'next_run_timestamp' => $next,
            'wp_schedule' => $schedule,
            'locked' => !empty($task['locked']),
        ];

        return $cache[$cacheKey];
    }

    /**
     * @return array{tasks:array<string,array<string,mixed>>}
     */
    private function settings(): array
    {
        $stored = function_exists('get_option') ? get_option(self::OPTION_NAME, []) : [];
        $tasks = isset($stored['tasks']) && is_array($stored['tasks']) ? $stored['tasks'] : [];

        return ['tasks' => $tasks];
    }

    /**
     * @param array<string,mixed> $settings
     */
    private function saveTaskOverride(string $taskId, array $settings): void
    {
        if (!function_exists('update_option')) {
            return;
        }

        $all = $this->settings();
        $all['tasks'][$taskId] = [
            'enabled' => !empty($settings['enabled']),
            'recurrence' => $this->sanitizeRecurrence((string) ($settings['recurrence'] ?? 'daily')),
            'custom_interval_minutes' => max(1, min(1440, (int) ($settings['custom_interval_minutes'] ?? 60))),
        ];
        update_option(self::OPTION_NAME, $all, false);
    }

    private function cronRecurrence(array $task): string
    {
        $recurrence = (string) ($task['recurrence'] ?? 'daily');

        return $recurrence === 'custom' ? $this->customScheduleKey($this->customIntervalMinutes($task, $task)) : $recurrence;
    }

    private function firstRunDelay(array $task): int
    {
        $recurrence = (string) ($task['recurrence'] ?? 'daily');
        if ($recurrence === 'custom') {
            return $this->customIntervalMinutes($task, $task) * 60;
        }

        $map = [
            'hourly' => 3600,
            'twicedaily' => 12 * 3600,
            'daily' => 86400,
            'weekly' => 7 * 86400,
        ];

        return (int) ($map[$recurrence] ?? 86400);
    }

    private function nextTimestamp(array $task): int
    {
        return (int) ($task['next_run_timestamp'] ?? 0);
    }

    private function customScheduleKey(int $minutes): string
    {
        return self::CRON_CUSTOM_PREFIX . (string) max(1, min(1440, $minutes)) . '_minutes';
    }

    private function customIntervalMinutes(array $task, array $fallback): int
    {
        return $this->boundedCustomMinutes((int) ($task['custom_interval_minutes'] ?? $fallback['custom_interval_minutes'] ?? $this->minCustomMinutes($fallback)), $fallback);
    }

    /**
     * @param array<string,mixed> $task
     */
    private function savedCustomIntervalMinutes(string $taskId, array $task): int
    {
        $stored = $this->settings()['tasks'][$taskId] ?? [];

        return $this->customIntervalMinutes(is_array($stored) ? $stored : [], $task);
    }

    private function minCustomMinutes(array $task): int
    {
        return max(1, min(1440, (int) ($task['min_custom_minutes'] ?? 15)));
    }

    private function boundedCustomMinutes(int $minutes, array $task): int
    {
        return max($this->minCustomMinutes($task), min(1440, $minutes));
    }

    private function sanitizeRecurrence(string $recurrence): string
    {
        return in_array($recurrence, ['hourly', 'twicedaily', 'daily', 'weekly', 'custom'], true) ? $recurrence : 'daily';
    }

    private function formatTimestamp(int $timestamp): string
    {
        if ($timestamp <= 0) {
            return '';
        }

        return function_exists('wp_date') ? wp_date('Y-m-d H:i:s T', $timestamp) : gmdate('Y-m-d H:i:s \U\T\C', $timestamp);
    }

    private function metric(string $label, string $value): void
    {
        ?>
        <article class="shieldx-metric">
            <span><?php echo esc_html($label); ?></span>
            <strong><?php echo esc_html($value); ?></strong>
        </article>
        <?php
    }

    private function formatLabel(string $value): string
    {
        $value = str_replace(['_', '-'], ' ', trim($value));
        $value = $value !== '' ? $value : 'unknown';

        return function_exists('ucwords') ? ucwords($value) : $value;
    }

    private function icon(string $name): string
    {
        if (class_exists(Iconoir::class)) {
            return Iconoir::svg($name, 'shieldx-icon shieldx-header-icon');
        }

        return '<span class="dashicons dashicons-arrow-left-alt2" aria-hidden="true"></span>';
    }

    private function assertCanSave(string $nonceAction): void
    {
        $capability = $this->capability();
        if (function_exists('current_user_can') && !current_user_can($capability)) {
            if (function_exists('wp_die')) {
                wp_die(esc_html__('You are not allowed to manage SHIELD-X Scheduler.', 'xerotact-shield-x-security'));
            }
            exit;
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
        $query = AdminFlashNotice::protectQuery($query, self::FLASH_QUERY_KEYS);
        $baseUrl = $this->adminUrl('admin.php?page=' . self::PAGE);
        $url = function_exists('add_query_arg') ? add_query_arg($query, $baseUrl) : $baseUrl;
        if (function_exists('wp_safe_redirect')) {
            wp_safe_redirect($url);
            exit;
        }

        exit;
    }

    private function postedText(string $key, string $default = ''): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The scalar POST value is unslashed by self::unslash() and sanitized by sanitize_text_field() below.
        $value = isset($_POST[$key]) && is_scalar($_POST[$key]) ? (string) $this->unslash($_POST[$key]) : $default;

        return function_exists('sanitize_text_field') ? sanitize_text_field($value) : trim(strip_tags($value));
    }

    private function postedFlag(string $key): bool
    {
        return isset($_POST[$key]) && in_array(strtolower((string) $this->unslash($_POST[$key])), ['1', 'true', 'yes', 'on'], true);
    }

    private function postedInt(string $key, int $default): int
    {
        return (int) $this->postedText($key, (string) $default);
    }

    private function queryText(string $key): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The scalar query value is unslashed by self::unslash() and sanitized by sanitize_text_field() below.
        $value = isset($_GET[$key]) && is_scalar($_GET[$key]) ? (string) $this->unslash($_GET[$key]) : '';
        if (in_array($key, self::FLASH_QUERY_KEYS, true)) {
            return $value === '1' ? AdminFlashNotice::consume($key) : '';
        }

        return function_exists('sanitize_text_field') ? sanitize_text_field($value) : trim(strip_tags($value));
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    private function unslash($value)
    {
        return function_exists('wp_unslash') ? wp_unslash($value) : $value;
    }

    private function adminUrl(string $path): string
    {
        return function_exists('admin_url') ? admin_url($path) : $path;
    }

    private function storage(): FileStorage
    {
        if (!$this->storage instanceof FileStorage) {
            $this->storage = FileStorage::fromWordPress();
        }

        return $this->storage;
    }

    private function assetVersion(string $relativePath): string
    {
        $file = defined('SHIELDX_SCHEDULER_DIR') ? SHIELDX_SCHEDULER_DIR . ltrim($relativePath, '/\\') : '';

        return $file !== '' && is_readable($file) ? (string) filemtime($file) : (defined('SHIELDX_SCHEDULER_VERSION') ? (string) SHIELDX_SCHEDULER_VERSION : '2.0.83');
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

    private function logHookFailure(string $hook, \Throwable $error): void
    {
        \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X Scheduler hook %s failed: %s', $hook, $error->getMessage()));
    }

    /**
     * @param mixed $value
     * @param mixed ...$args
     * @return mixed
     */
    private function safeApplyFilters(string $hook, $value, ...$args)
    {
        if (!function_exists('apply_filters')) {
            return $value;
        }

        try {
            return apply_filters($hook, $value, ...$args);
        } catch (\Throwable $error) {
            $this->logHookFailure($hook, $error);

            return $value;
        }
    }

    /**
     * @return mixed
     */
    private function safeGetTransient(string $key)
    {
        if (!function_exists('get_transient')) {
            return false;
        }

        try {
            return get_transient($key);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X Scheduler transient %s read failed: %s', $key, $error->getMessage()));

            return false;
        }
    }

    /**
     * @param mixed $value
     */
    private function safeSetTransient(string $key, $value, int $ttl): bool
    {
        if (!function_exists('set_transient')) {
            return false;
        }

        try {
            return (bool) set_transient($key, $value, $ttl);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X Scheduler transient %s write failed: %s', $key, $error->getMessage()));

            return false;
        }
    }

    private function safeDeleteTransient(string $key): void
    {
        self::safeDeleteTransientStatic($key);
    }

    private static function safeDeleteTransientStatic(string $key): void
    {
        if (!function_exists('delete_transient')) {
            return;
        }

        try {
            delete_transient($key);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X Scheduler transient %s delete failed: %s', $key, $error->getMessage()));
        }
    }
}
