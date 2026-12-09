<?php

declare(strict_types=1);

namespace ShieldXNotifications;

use ShieldX\Core\AddonRegistry;
use ShieldX\Core\NotificationManager;
use ShieldX\Core\NotificationSettings;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- Modal output is escaped through local escHtml/escAttr/escUrl/escTextarea helpers before echoing.
// phpcs:disable WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Admin POST handling verifies the nonce in assertAdminAction(); request values are normalized by postedText/postedArray before saved settings sanitize them.

final class NotificationsPlugin
{
    public const ID = 'shieldx-notifications';
    public const MODAL_ID = 'shieldx-notification-settings-modal';
    private const NONCE_SAVE = 'shieldx_save_notification_settings';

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
        $this->addFilter('shieldx_admin_header_actions', [$this, 'registerHeaderAction'], 10, 3);
        $this->addFilter('cron_schedules', [$this, 'registerCronSchedules']);
        $this->addAction('shieldx_admin_modals', [$this, 'renderModal'], 10, 2);
        $this->addAction('admin_post_shieldx_save_notification_settings', [$this, 'saveSettings']);
        $this->addAction('init', [$this, 'ensureDigestSchedule']);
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
            'name' => 'SHIELD-X Notifications',
            'version' => SHIELDX_NOTIFICATIONS_VERSION,
            'min_shieldx_version' => defined('SHIELDX_NOTIFICATIONS_MIN_SHIELDX_VERSION') ? (string) SHIELDX_NOTIFICATIONS_MIN_SHIELDX_VERSION : '1.0.31',
            'addon_api_version' => 1,
            'admin_page' => '',
            'capability' => $this->capability(),
            'icon' => 'mail',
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
        unset($activePage);
        if (!isset($manifests[self::ID])) {
            return $actions;
        }

        $actions[] = [
            'id' => self::ID,
            'label' => 'Notification settings',
            'modal_id' => self::MODAL_ID,
            'icon' => 'mail',
            'active' => false,
            'warning' => false,
            'notice' => false,
            'priority' => 10,
            'screen_reader_text' => 'Notification settings',
        ];

        return $actions;
    }

    /**
     * @return array<string,mixed>
     */
    public function statusSummary(): array
    {
        return NotificationSettings::fromWordPress()->summary();
    }

    public function saveSettings(): void
    {
        $this->assertAdminAction(self::NONCE_SAVE);

        $settings = NotificationSettings::save([
            'profile' => NotificationSettings::sanitizeProfile($this->postedText('notification_profile', NotificationSettings::PROFILE_NORMAL)),
            'enabled_events' => $this->postedArray('notification_events'),
            'recipients' => $this->postedText('notification_recipients', ''),
            'delivery_mode' => NotificationSettings::sanitizeDeliveryMode($this->postedText('notification_delivery_mode', NotificationSettings::DELIVERY_IMMEDIATE)),
            'digest_cadence' => NotificationSettings::sanitizeDigestCadence($this->postedText('notification_digest_cadence', NotificationSettings::DIGEST_HOURLY)),
            'digest_custom_interval_minutes' => NotificationSettings::sanitizeDigestCustomIntervalMinutes($this->postedText('notification_digest_custom_interval_minutes', '60')),
            'last_saved_at' => gmdate('c'),
            'last_saved_by' => function_exists('get_current_user_id') ? (int) get_current_user_id() : 0,
        ]);

        $this->syncDigestSchedule($settings, true);
        if (!$settings->digestEnabled()) {
            NotificationManager::fromWordPress()->clearDigestQueue();
        }

        NotificationManager::fromWordPress()->notify('system.settings_changed', [
            'operation' => 'notification_settings_saved',
            'profile' => $settings->profile(),
            'enabled_events' => count($settings->enabledEvents()),
            'delivery_mode' => $settings->deliveryMode(),
            'digest_cadence' => $settings->digestCadence(),
        ], 'info');

        $this->redirectAfterSave($this->postedText('return_page', 'shield-x'));
    }

    public function uninstall(array $manifest = []): void
    {
        if ((string) ($manifest['id'] ?? self::ID) !== self::ID) {
            return;
        }

        if (function_exists('delete_option')) {
            delete_option(NotificationSettings::OPTION_NAME);
            delete_option(NotificationManager::DIGEST_QUEUE_OPTION);
        }

        if (function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook(NotificationManager::DIGEST_CRON_HOOK);
        }
    }

    /**
     * @param array<string,array<string,mixed>> $schedules
     * @return array<string,array<string,mixed>>
     */
    public function registerCronSchedules(array $schedules): array
    {
        $settings = NotificationSettings::fromWordPress();
        $minutes = $settings->digestCustomIntervalMinutes();
        $schedules[NotificationSettings::DIGEST_CUSTOM_RECURRENCE] = [
            'interval' => $minutes * 60,
            'display' => sprintf('Every %d minutes', $minutes),
        ];

        if (!isset($schedules[NotificationSettings::DIGEST_WEEKLY])) {
            $schedules[NotificationSettings::DIGEST_WEEKLY] = [
                'interval' => 7 * 24 * 60 * 60,
                'display' => 'Weekly',
            ];
        }

        return $schedules;
    }

    public function ensureDigestSchedule(): void
    {
        $this->syncDigestSchedule(NotificationSettings::fromWordPress(), false);
    }

    public function sendDigest(): void
    {
        NotificationManager::fromWordPress()->sendDigest();
    }

    /**
     * @param mixed $adminPage
     */
    public function renderModal(string $activePage = '', $adminPage = null): void
    {
        unset($adminPage);

        $settings = NotificationSettings::fromWordPress();
        $profiles = NotificationSettings::profiles();
        $catalog = NotificationSettings::eventCatalog();
        $groups = NotificationSettings::groupedEvents();
        $enabled = array_fill_keys($settings->enabledEvents(), true);
        $activeProfile = $settings->profile();
        $deliveryMode = $settings->deliveryMode();
        $digestCadence = $settings->digestCadence();
        $digestMinutes = $settings->digestCustomIntervalMinutes();
        $returnPage = $this->allowedReturnPage($activePage);
        ?>
                <div id="<?php echo $this->escAttr(self::MODAL_ID); ?>" class="shieldx-form-modal shieldx-notification-modal" data-shieldx-form-modal hidden>
                    <div class="shieldx-form-modal-backdrop" data-shieldx-form-modal-close></div>
                    <section class="shieldx-form-modal-card" role="dialog" aria-modal="true" aria-labelledby="shieldx-notification-settings-title" aria-describedby="shieldx-notification-settings-intro">
                        <button type="button" class="shieldx-modal-close" data-shieldx-form-modal-close aria-label="<?php echo $this->escAttr('Close notification settings'); ?>">
                            <span aria-hidden="true">&times;</span>
                        </button>
                        <p class="shieldx-modal-kicker"><?php echo $this->escHtml('Email alerts'); ?></p>
                        <h2 id="shieldx-notification-settings-title"><?php echo $this->escHtml('Notification settings'); ?></h2>
                        <p id="shieldx-notification-settings-intro" class="shieldx-muted">
                            <?php echo $this->escHtml('Choose which SHIELD-X events email administrators. Presets select checkboxes first; you can customize before saving.'); ?>
                        </p>
                        <form class="shieldx-modal-form" method="post" action="<?php echo $this->escUrl($this->adminUrl('admin-post.php')); ?>">
                            <input type="hidden" name="action" value="shieldx_save_notification_settings">
                            <input type="hidden" name="return_page" value="<?php echo $this->escAttr($returnPage); ?>">
                            <input type="hidden" name="notification_profile" value="<?php echo $this->escAttr($activeProfile); ?>" data-shieldx-notification-profile-input>
                            <?php $this->nonceField(self::NONCE_SAVE); ?>

                            <div class="shieldx-notification-profiles" role="group" aria-label="<?php echo $this->escAttr('Notification presets'); ?>">
                                <?php foreach ($profiles as $profileKey => $profile) : ?>
                                    <button
                                        type="button"
                                        class="shieldx-notification-profile<?php echo $profileKey === $activeProfile ? ' is-active' : ''; ?>"
                                        data-shieldx-notification-profile="<?php echo $this->escAttr((string) $profileKey); ?>"
                                        data-shieldx-events="<?php echo $this->escAttr($this->jsonEncode((array) $profile['events'])); ?>"
                                        aria-pressed="<?php echo $profileKey === $activeProfile ? 'true' : 'false'; ?>"
                                    >
                                        <strong><?php echo $this->escHtml((string) $profile['label']); ?></strong>
                                        <span><?php echo $this->escHtml((string) $profile['summary']); ?></span>
                                        <small><?php echo $this->escHtml($this->eventCountLabel(count((array) $profile['events']))); ?></small>
                                    </button>
                                <?php endforeach; ?>
                            </div>

                            <label class="shieldx-field">
                                <span><?php echo $this->escHtml('Recipients'); ?></span>
                                <textarea name="notification_recipients" rows="4" placeholder="<?php echo $this->escAttr('admin@example.com'); ?>"><?php echo $this->escTextarea(implode("\n", $settings->recipients())); ?></textarea>
                                <small><?php echo $this->escHtml('One email per line. Leave blank to use the site administrator email.'); ?></small>
                            </label>

                            <fieldset class="shieldx-notification-group">
                                <legend><?php echo $this->escHtml('Accumulated report'); ?></legend>
                                <div class="shieldx-notification-events">
                                    <label class="shieldx-notification-event">
                                        <input
                                            type="radio"
                                            name="notification_delivery_mode"
                                            value="<?php echo $this->escAttr(NotificationSettings::DELIVERY_IMMEDIATE); ?>"
                                            <?php echo $deliveryMode === NotificationSettings::DELIVERY_IMMEDIATE ? 'checked' : ''; ?>
                                        >
                                        <span>
                                            <strong><?php echo $this->escHtml('Send each notification immediately'); ?></strong>
                                            <small><?php echo $this->escHtml('Every enabled event sends its own email as soon as SHIELD-X detects it.'); ?></small>
                                        </span>
                                    </label>
                                    <label class="shieldx-notification-event">
                                        <input
                                            type="radio"
                                            name="notification_delivery_mode"
                                            value="<?php echo $this->escAttr(NotificationSettings::DELIVERY_CRITICAL_ONLY); ?>"
                                            <?php echo $deliveryMode === NotificationSettings::DELIVERY_CRITICAL_ONLY ? 'checked' : ''; ?>
                                        >
                                        <span>
                                            <strong><?php echo $this->escHtml('Send critical notifications only'); ?></strong>
                                            <small><?php echo $this->escHtml('Only critical events or failed scheduled jobs send email. Warning and informational events stay silent.'); ?></small>
                                        </span>
                                    </label>
                                    <label class="shieldx-notification-event">
                                        <input
                                            type="radio"
                                            name="notification_delivery_mode"
                                            value="<?php echo $this->escAttr(NotificationSettings::DELIVERY_DIGEST); ?>"
                                            <?php echo $deliveryMode === NotificationSettings::DELIVERY_DIGEST ? 'checked' : ''; ?>
                                        >
                                        <span>
                                            <strong><?php echo $this->escHtml('Accumulate notifications into one report'); ?></strong>
                                            <small><?php echo $this->escHtml('SHIELD-X queues enabled notifications and sends one redacted summary email on the cadence below.'); ?></small>
                                        </span>
                                    </label>
                                    <label class="shieldx-notification-event">
                                        <input
                                            type="radio"
                                            name="notification_delivery_mode"
                                            value="<?php echo $this->escAttr(NotificationSettings::DELIVERY_DIGEST_CRITICAL_IMMEDIATE); ?>"
                                            <?php echo $deliveryMode === NotificationSettings::DELIVERY_DIGEST_CRITICAL_IMMEDIATE ? 'checked' : ''; ?>
                                        >
                                        <span>
                                            <strong><?php echo $this->escHtml('Accumulate, but send critical immediately'); ?></strong>
                                            <small><?php echo $this->escHtml('Only critical incidents send at once; all other enabled notifications are included in the accumulated report.'); ?></small>
                                        </span>
                                    </label>
                                </div>
                                <div class="shieldx-grid-2">
                                    <label class="shieldx-field">
                                        <span><?php echo $this->escHtml('Send accumulated report'); ?></span>
                                        <select name="notification_digest_cadence" data-shieldx-notification-digest-cadence>
                                            <?php foreach (NotificationSettings::digestCadenceOptions() as $cadence => $label) : ?>
                                                <option value="<?php echo $this->escAttr((string) $cadence); ?>"<?php echo $cadence === $digestCadence ? ' selected' : ''; ?>>
                                                    <?php echo $this->escHtml((string) $label); ?>
                                                </option>
                                            <?php endforeach; ?>
                                        </select>
                                        <small><?php echo $this->escHtml('Uses WordPress cron. If WordPress cron is disabled, configure system cron in Scheduler.'); ?></small>
                                    </label>
                                    <label class="shieldx-field shieldx-notification-digest-custom" data-shieldx-notification-digest-custom<?php echo $digestCadence === NotificationSettings::DIGEST_EVERY ? '' : ' hidden'; ?>>
                                        <span><?php echo $this->escHtml('Every interval'); ?></span>
                                        <input type="number" name="notification_digest_custom_interval_minutes" min="5" max="1440" step="1" value="<?php echo $this->escAttr((string) $digestMinutes); ?>">
                                        <small><?php echo $this->escHtml('Minutes, used only when the dropdown is set to Every.'); ?></small>
                                    </label>
                                </div>
                            </fieldset>

                            <div class="shieldx-notification-groups">
                                <?php foreach ($groups as $group => $keys) : ?>
                                    <fieldset class="shieldx-notification-group">
                                        <legend><?php echo $this->escHtml((string) $group); ?></legend>
                                        <div class="shieldx-notification-events">
                                            <?php foreach ($keys as $eventKey) : ?>
                                                <?php $event = $catalog[$eventKey]; ?>
                                                <label class="shieldx-notification-event">
                                                    <input
                                                        type="checkbox"
                                                        name="notification_events[]"
                                                        value="<?php echo $this->escAttr((string) $eventKey); ?>"
                                                        data-shieldx-notification-event
                                                        <?php echo isset($enabled[$eventKey]) ? 'checked' : ''; ?>
                                                    >
                                                    <span>
                                                        <strong><?php echo $this->escHtml((string) $event['label']); ?></strong>
                                                        <small>
                                                            <?php echo $this->escHtml((string) $event['description']); ?>
                                                            <span class="<?php echo $this->escAttr(!empty($event['critical']) ? 'shieldx-pill shieldx-pill--danger' : 'shieldx-pill shieldx-pill--idle'); ?>">
                                                                <?php echo $this->escHtml(!empty($event['critical']) ? 'Critical immediate' : 'Accumulated'); ?>
                                                            </span>
                                                        </small>
                                                    </span>
                                                </label>
                                            <?php endforeach; ?>
                                        </div>
                                    </fieldset>
                                <?php endforeach; ?>
                            </div>

                            <div class="shieldx-modal-actions">
                                <button type="submit" class="button button-primary"><?php echo $this->escHtml('Save notification settings'); ?></button>
                                <button type="button" class="button" data-shieldx-form-modal-close><?php echo $this->escHtml('Close'); ?></button>
                            </div>
                        </form>
                    </section>
                </div>
        <?php
    }

    private function assertAdminAction(string $nonceAction): void
    {
        if (function_exists('current_user_can') && !current_user_can($this->capability())) {
            wp_die('You do not have permission to manage SHIELD-X notifications.');
        }

        if (function_exists('check_admin_referer')) {
            check_admin_referer($nonceAction);
        }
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

    /**
     * @return array<int|string,mixed>
     */
    private function postedArray(string $key): array
    {
        $value = $_POST[$key] ?? [];
        if (function_exists('wp_unslash')) {
            $value = wp_unslash($value);
        }

        if (!is_array($value)) {
            return [];
        }

        return function_exists('map_deep') ? map_deep($value, 'sanitize_text_field') : $value;
    }

    private function redirectAfterSave(string $page): void
    {
        $page = $this->allowedReturnPage($page);
        $url = $this->adminUrl('admin.php?page=' . $page);
        if (function_exists('add_query_arg')) {
            $url = (string) add_query_arg('shieldx_notifications_saved', '1', $url);
        } else {
            $url .= (strpos($url, '?') === false ? '?' : '&') . 'shieldx_notifications_saved=1';
        }

        if (function_exists('wp_safe_redirect')) {
            wp_safe_redirect($url);
            exit;
        }
    }

    private function syncDigestSchedule(NotificationSettings $settings, bool $force): void
    {
        if (!function_exists('wp_next_scheduled') || !function_exists('wp_schedule_event') || !function_exists('wp_clear_scheduled_hook')) {
            return;
        }

        if (!$settings->digestEnabled()) {
            wp_clear_scheduled_hook(NotificationManager::DIGEST_CRON_HOOK);
            return;
        }

        if ($force) {
            wp_clear_scheduled_hook(NotificationManager::DIGEST_CRON_HOOK);
        }

        if (wp_next_scheduled(NotificationManager::DIGEST_CRON_HOOK)) {
            return;
        }

        wp_schedule_event(time() + 60, $settings->digestRecurrence(), NotificationManager::DIGEST_CRON_HOOK);
    }

    private function allowedReturnPage(string $page): string
    {
        $allowed = [
            'shield-x',
            'shield-x-setup',
            'shield-x-addons',
            'shield-x-waf',
            'shield-x-waf-access',
            'shield-x-login-security',
            'shield-x-scan',
            'shield-x-backup',
            'shield-x-hardening',
            'shield-x-lockdown',
            'shield-x-activity',
            'shield-x-log-rotation',
            'shield-x-system',
            'shield-x-pulse',
        ];

        return in_array($page, $allowed, true) ? $page : 'shield-x';
    }

    private function eventCountLabel(int $count): string
    {
        if (function_exists('_n')) {
            return sprintf(
                /* translators: %d: number of notification events selected by the preset. */
                _n('%d event', '%d events', $count, 'xerotact-shield-x-security'),
                $count
            );
        }

        return sprintf($count === 1 ? '%d event' : '%d events', $count);
    }

    private function jsonEncode(array $value): string
    {
        $json = wp_json_encode($value);

        return is_string($json) ? $json : '[]';
    }

    private function nonceField(string $action): void
    {
        if (function_exists('wp_nonce_field')) {
            wp_nonce_field($action);
        }
    }

    private function adminUrl(string $path): string
    {
        return function_exists('admin_url') ? (string) admin_url($path) : $path;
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
