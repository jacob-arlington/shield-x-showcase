<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

final class NotificationManager
{
    public const NOTIFICATIONS_ADDON_ID = 'shieldx-notifications';
    public const DIGEST_CRON_HOOK = 'shieldx_notification_digest_send';
    public const DIGEST_QUEUE_OPTION = 'shieldx_notification_digest_queue';
    public const DEDUPE_SECONDS = 900;
    private const DIGEST_DETAIL_LIMIT = 50;

    /** @var NotificationSettings|null */
    private $settings;

    public function __construct(?NotificationSettings $settings = null)
    {
        $this->settings = $settings;
    }

    public static function fromWordPress(): self
    {
        return new self();
    }

    public static function notificationsAddonActive(): bool
    {
        return isset(AddonRegistry::fromWordPress()->manifests()[self::NOTIFICATIONS_ADDON_ID]);
    }

    public function register(): void
    {
        if (!function_exists('add_action')) {
            return;
        }

        add_action('shieldx_audit_event', [$this, 'handleAuditEvent'], 10, 4);
        add_action('shieldx_settings_imported', [$this, 'handleSettingsImported'], 10, 1);
        add_action(self::DIGEST_CRON_HOOK, [$this, 'handleDigestCron']);
    }

    /**
     * @param array<string,mixed> $context
     * @param array<string,mixed> $record
     */
    public function handleAuditEvent(string $severity, string $event, array $context, array $record): void
    {
        if (!self::notificationsAddonActive()) {
            return;
        }

        $eventKeys = $this->eventKeysFromAudit($event, $context);
        if (empty($eventKeys)) {
            return;
        }

        $payload = array_merge($context, [
            'audit_event' => $event,
            'audit_severity' => $severity,
            'audit_time' => (string) ($record['time'] ?? gmdate('c')),
        ]);
        if ($event === 'lockdown.force_reverted') {
            $payload['operation'] = __('Emergency Lockdown revert', 'xerotact-shield-x-security');
        }
        $sent = filter_var($payload['notified'] ?? false, FILTER_VALIDATE_BOOLEAN) ? NotificationMail::takeScheduledRecipients($event) : [];
        foreach ($eventKeys as $eventKey) {
            $this->notify($eventKey, $payload, $severity, $sent);
        }
    }

    /**
     * @param array<int,string> $modules
     */
    public function handleSettingsImported(array $modules): void
    {
        if (!self::notificationsAddonActive()) {
            return;
        }

        $this->notify('system.settings_changed', [
            'operation' => 'settings_imported',
            'modules' => $modules,
        ], 'info');
    }

    /**
     * @param array<string,mixed> $context
     */
    public function notify(string $eventKey, array $context = [], string $severity = 'info', ?array $sent = null): bool
    {
        if (!self::notificationsAddonActive()) {
            return false;
        }

        $catalog = NotificationSettings::eventCatalog();
        if (!isset($catalog[$eventKey])) {
            return false;
        }

        $event = $catalog[$eventKey];
        $critical = !empty($event['critical']);
        $current = $this->settings();
        // A long-running request may have switched to digest delivery since it started.
        // Explicit digest workers stay bound to their original audience for queue validation.
        if ($this->settings === null || self::allowsImmediateMail($critical, $current)) {
            $stored = NotificationSettings::stored();
            if ($stored === null) {
                return false;
            }
            $current = !$stored && $this->settings !== null ? $this->settings : new NotificationSettings($stored);
        }
        if (!$current->isEnabled($eventKey)) {
            return false;
        }
        $immediate = self::allowsImmediateMail($critical, $current);
        $audience = $current->deliveryRecipients();
        sort($audience, SORT_STRING);
        $recipients = $this->remainingRecipients($audience, $context, $sent);
        if (!$recipients) {
            return false;
        }
        $ip = is_scalar($context['ip'] ?? null) ? (string) $context['ip'] : '';
        // One blocked client can send hundreds of requests with different addresses.
        $perClient = $ip !== '' && in_array($eventKey, ['firewall.waf_block', 'firewall.waf_challenge'], true);
        // A serious block must not disappear behind an earlier trivial one.
        $client = $ip . ((int) ($context['score'] ?? 0) >= 45 ? '|high' : '');
        if ($perClient) {
            $event['description'] .= ' ' . __('Further alerts of similar severity from this address are held back for 15 minutes. The audit log lists every request.', 'xerotact-shield-x-security');
        }
        $throttle = $perClient || (empty($event['critical']) && !empty($event['noisy']))
            ? 'shieldx_notify_' . md5($eventKey . '|' . NotificationDigestQueue::audienceKey($recipients) . '|' . ($perClient ? $client : $this->fingerprint($context))) : '';
        if ($throttle !== '' && $this->isThrottled($throttle)) {
            return false;
        }
        // A lockout is reported when it starts. Attempts during it only count when that report was not accepted.
        $auditEvent = (string) ($context['audit_event'] ?? '');
        $lockout = $ip !== '' && in_array($auditEvent, ['login.lockout_created', 'login.lockout_block'], true)
            ? 'shieldx_notify_' . md5('login.lockout|' . NotificationDigestQueue::audienceKey($recipients) . '|' . $ip) : '';
        $lockoutTtl = max(60, min(604800, (int) ($context['retry_after'] ?? 0)));
        if ($lockout !== '' && $auditEvent === 'login.lockout_block' && $this->isThrottled($lockout)) {
            return false;
        }

        if (!$immediate) {
            if (!$current->digestEnabled()) {
                return false;
            }

            return $this->recordDelivery($lockout, $this->queueDigest($eventKey, $event, $context, $severity, $audience, $recipients, $throttle), $lockoutTtl);
        }

        $subject = $this->subject($eventKey, (string) $event['label'], $severity);
        $message = EmailTemplate::render(
            $subject,
            $this->messageHtml($eventKey, $event, $context, $severity),
            (string) $event['description']
        );

        $accepted = NotificationMail::send(array_values($recipients), $subject, $message);
        $this->recordDelivery($lockout, $accepted, $lockoutTtl);

        return $this->recordDelivery($throttle, $accepted);
    }

    /** Keep the sorted audience indexes for digest delivery without storing email addresses. */
    private function remainingRecipients(array $audience, array $context, ?array $sent = null): array
    {
        $event = (string) ($context['audit_event'] ?? '');
        if ($event === 'recovery.candidate_prepared' && !empty($context['recovery_admin_mail'])) {
            // Recovery owns the detailed admin message and its retry schedule.
            // Preserve audience indexes so a digest can still target the others.
            $admin = trim((string) get_option('admin_email', ''));
            return array_diff($audience, NotificationSettings::canonicalRecipients([$admin]));
        }
        if (!filter_var($context['notified'] ?? false, FILTER_VALIDATE_BOOLEAN)) {
            return $audience;
        }
        $sent = $sent ?? NotificationMail::takeScheduledRecipients($event);
        if ($sent) {
            return array_diff($audience, NotificationSettings::canonicalRecipients($sent));
        }
        // Older callers supply only the notified flag. Resolve their schedule as a fallback.
        switch ($event) {
            case 'scan.scheduled_completed':
            case 'scan.scheduled_failed':
                $sent = \ShieldX\Scanner\ScheduledScanSettings::fromWordPress()->recipients((string) ($context['scan_type'] ?? 'file'));
                break;
            case 'backup.scheduled_completed':
            case 'backup.scheduled_failed':
                $sent = \ShieldX\Maintenance\ScheduledBackupSettings::fromWordPress()->recipients();
                break;
            case 'restore_point.scheduled_failed':
                $sent = \ShieldX\Maintenance\ScheduledRestorePointSettings::fromWordPress()->recipients();
                break;
            default:
                return $audience;
        }
        return array_diff($audience, NotificationSettings::canonicalRecipients($sent ?: [(string) get_option('admin_email', '')]));
    }

    public static function allowsImmediateMail(bool $critical, ?NotificationSettings $settings = null): bool
    {
        if ($settings === null) {
            // Scheduled jobs can outlive the request's cached delivery policy.
            $stored = NotificationSettings::stored();
            if ($stored === null) {
                return false;
            }
            $settings = new NotificationSettings($stored);
        }
        $mode = $settings->deliveryMode();

        if ($mode === NotificationSettings::DELIVERY_IMMEDIATE) {
            return true;
        }

        if (in_array($mode, [NotificationSettings::DELIVERY_CRITICAL_ONLY, NotificationSettings::DELIVERY_DIGEST_CRITICAL_IMMEDIATE], true)) {
            return $critical;
        }

        return false;
    }

    public function sendDigest(): bool
    {
        if (!self::notificationsAddonActive() || !$this->settings()->digestEnabled()) {
            return false;
        }

        $recipients = $this->recipients();
        sort($recipients, SORT_STRING);
        $enabled = $this->settings()->enabledEvents();
        $claim = NotificationDigestQueue::claim(NotificationDigestQueue::audienceKey($recipients), $enabled, count($recipients));
        if ($claim === null) {
            return false;
        }

        $remaining = $claim['batch'];
        $started = false;
        try {
            foreach ($this->digestGroups($claim['batch']['items'], $recipients) as $group) {
                $queue = $claim['batch'];
                $queue['items'] = array_intersect_key($queue['items'], $group['items']);
                NotificationDigestQueue::refreshBatch($queue);
                $count = count($queue['items']);
                $subject = $this->digestSubject($count);
                $message = EmailTemplate::render(
                    $subject,
                    $this->digestHtml($queue),
                    sprintf(
                        /* translators: %d: number of queued SHIELD-X notification events in the digest. */
                        _n('%d accumulated SHIELD-X notification event.', '%d accumulated SHIELD-X notification events.', $count, 'xerotact-shield-x-security'),
                        $count
                    )
                );
                $positions = array_keys($group['to']);
                $inFlight = ['positions' => $positions, 'total' => count($recipients), 'count' => $count];
                if (!NotificationDigestQueue::beginHandoff($claim['owner'], $started, $enabled, $remaining, $inFlight)) {
                    return false;
                }
                $started = true;
                if (!NotificationMail::send(array_values($group['to']), $subject, $message)) {
                    continue;
                }
                NotificationDigestQueue::removeTargets($remaining, $positions, count($recipients));
                foreach ($queue['items'] as $item) {
                    $ttl = NotificationDigestQueue::dedupeRemaining($item);
                    if ($ttl > 0 && is_string($item['throttle'] ?? null) && preg_match('/^shieldx_notify_[0-9a-f]{32}$/D', $item['throttle'])) {
                        $this->recordDelivery($item['throttle'], true, $ttl);
                    }
                }
            }
        } finally {
            NotificationDigestQueue::refreshBatch($remaining);
            NotificationDigestQueue::finish($claim['owner'], !$remaining['items'], $remaining);
        }
        return !$remaining['items'];
    }

    /** Send one report per distinct set of events, even when scheduled reports overlap. */
    private function digestGroups(array $items, array $recipients): array
    {
        $groups = [];
        foreach ($recipients as $position => $address) {
            $visible = [];
            foreach ($items as $index => $item) {
                if (!array_key_exists('targets', $item) || (is_array($item['targets']) && in_array($position, $item['targets'], true))) {
                    $visible[$index] = true;
                }
            }
            if ($visible) {
                $key = implode(',', array_keys($visible));
                $groups[$key]['items'] = $visible;
                $groups[$key]['to'][$position] = $address;
            }
        }
        return $groups;
    }

    /** Only the argument-free events are owned by the digest scheduler. */
    public static function digestTimerTimestamps(): array
    {
        $timestamps = [];
        $next = wp_next_scheduled(self::DIGEST_CRON_HOOK);
        if ($next) {
            $timestamps[$next] = true;
        }
        if (function_exists('_get_cron_array')) {
            $key = md5(serialize([]));
            foreach (_get_cron_array() as $timestamp => $hooks) {
                if (is_array($hooks) && is_array($hooks[self::DIGEST_CRON_HOOK] ?? null) && isset($hooks[self::DIGEST_CRON_HOOK][$key])) {
                    $timestamps[(int) $timestamp] = true;
                }
            }
        }
        return array_keys($timestamps);
    }

    public function handleDigestCron(): void
    {
        $this->sendDigest();
    }

    public function clearDigestQueue(): bool
    {
        return NotificationDigestQueue::clear();
    }

    public function reconcileDigestQueue(): bool
    {
        return NotificationDigestQueue::clear($this->settings()->digestEnabled()
            ? NotificationDigestQueue::audienceKey($this->recipients()) : null, $this->settings()->enabledEvents(), $this->settings());
    }

    /**
     * @param array<string,mixed> $context
     * @return array<int,string>
     */
    private function eventKeysFromAudit(string $event, array $context): array
    {
        if ($event === 'scan.scheduled_completed') {
            if ((int) ($context['issues_found'] ?? 0) <= 0) {
                return [];
            }

            $key = $this->scannerEventKey($context);
            return $key === '' ? [] : [$key];
        }

        if ($event === 'scan.scheduled_failed' && ($context['status'] ?? '') === 'partial' && (int) ($context['issues_found'] ?? 0) > 0) {
            $finding = $this->scannerEventKey($context);
            return $finding === '' ? ['scanner.scan_failed'] : ['scanner.scan_failed', $finding];
        }
        $eventKey = $this->eventKeyFromAudit($event, $context);

        return $eventKey !== '' ? [$eventKey] : [];
    }

    /**
     * @param array<string,mixed> $context
     */
    private function eventKeyFromAudit(string $event, array $context): string
    {
        $reason = (string) ($context['reason'] ?? '');
        $catalog = NotificationSettings::eventCatalog();

        if (isset($catalog[$event])) {
            return $event;
        }

        if ($event === 'waf.block') {
            if (strpos($reason, 'reputation_') === 0) {
                return 'firewall.reputation_match';
            }

            return 'firewall.waf_block';
        }

        if ($event === 'waf.match') {
            $action = (string) ($context['action'] ?? '');
            if ($action === 'challenge') {
                return 'firewall.waf_challenge';
            }

            return (int) ($context['score'] ?? 0) >= 45
                ? 'firewall.waf_high_confidence_hit'
                : 'firewall.waf_match';
        }

        if ($event === 'login.lockout_created' || $event === 'login.lockout_block') {
            return 'login.lockout';
        }

        if ($event === 'login.failure') {
            return (int) ($context['failures'] ?? 0) >= 2 ? 'login.failure_burst' : '';
        }

        if (in_array($event, ['login.2fa_disabled', 'login.two_factor_disabled', 'login_security.2fa_disabled'], true)) {
            return 'login.2fa_disabled';
        }

        if (in_array($event, [
            'login.2fa_reset',
            'login.two_factor_reset_requested',
            'login.two_factor_reset_completed',
            'login_security.2fa_reset_code_sent',
            'login_security.2fa_reset_code_failed',
            'login_security.2fa_reset_code_confirmed',
            'login_security.recovery_codes_regenerated',
        ], true)) {
            return 'login.2fa_reset';
        }

        if ($event === 'emergency_recovery.completed' || $event === 'login_security.owner_recovery_used') {
            return 'login.recovery_used';
        }

        if (in_array($event, ['scan.scheduled_failed', 'scan.schedule_continuation_failed'], true)) {
            return 'scanner.scan_failed';
        }

        // Only findings carry severity. Runner bookkeeping does not describe a scan result.
        if ($event === 'scanner.finding' || $event === 'scan.finding') {
            $key = $this->scannerEventKey($context);
            return $key === 'scanner.scan_completed' ? '' : $key;
        }
        if ($event === 'scan.completed' || $event === 'scanner.completed') {
            return empty($context['issues_found']) ? 'scanner.scan_completed' : $this->scannerEventKey($context);
        }
        if (preg_match('/^(backup|restore_point)\.(notification|record_run|reschedule)_failed$/D', $event)) {
            return '';
        }

        if ($event === 'lockdown.policy_saved') {
            return 'hardening.lockdown_policy_changed';
        }

        if ($event === 'lockdown.reverted' || $event === 'lockdown.force_reverted') {
            return array_key_exists('ok', $context) && empty($context['ok'])
                ? 'hardening.lockdown_failure' : 'hardening.lockdown_reverted';
        }

        if ($event === 'lockdown.applied' || $event === 'lockdown.reapplied') {
            return empty($context['ok']) ? 'hardening.lockdown_failure' : 'hardening.lockdown_applied';
        }

        if ($event === 'hardening.saved' || $event === 'hardening.applied') {
            return 'hardening.hardening_applied';
        }

        if (strpos($event, 'update.') === 0) {
            return 'system.update_coordination';
        }

        if (strpos($event, 'log_rotation.') === 0) {
            return 'system.log_rotation';
        }

        if ($event === 'restore_point.pre_change_failed') {
            return 'backup.restore_failed';
        }

        if (strpos($event, 'restore_point.') === 0 || strpos($event, 'backup.') === 0 || strpos($event, 'shadow.') === 0) {
            return $this->backupEventKey($event, $context);
        }

        if ($event === 'human_challenge.settings_saved') {
            return 'system.human_challenge_changed';
        }

        return '';
    }

    /**
     * @param array<string,mixed> $context
     */
    private function scannerEventKey(array $context): string
    {
        $type = strtolower((string) ($context['scan_type'] ?? $context['type'] ?? $context['scanner'] ?? $context['scope'] ?? ''));
        $severity = strtolower((string) ($context['severity'] ?? ''));
        $issuesFound = (int) ($context['issues_found'] ?? 0);

        if ($type === 'database' || strpos((string) ($context['path'] ?? ''), 'db:') === 0) {
            return 'scanner.db_finding';
        }

        if ($type === 'vulnerability' || strpos((string) ($context['path'] ?? ''), 'software:') === 0) {
            return 'scanner.vulnerability_finding';
        }

        if (in_array($severity, ['critical', 'high'], true)) {
            return 'scanner.high_finding';
        }

        if ($severity === 'medium') {
            return 'scanner.medium_finding';
        }

        if ($issuesFound > 0) {
            return '';
        }

        return 'scanner.scan_completed';
    }

    /**
     * @param array<string,mixed> $context
     */
    private function backupEventKey(string $event, array $context): string
    {
        if ($event === 'backup.integrity_failed') {
            return $event;
        }
        if (strpos($event, 'schedule_skipped') !== false) {
            return '';
        }

        if (strpos($event, 'shadow.') === 0 || !empty($context['changed_files'])) {
            return 'backup.shadow_changes';
        }

        $failed = strpos($event, 'failed') !== false
            || (array_key_exists('ok', $context) && empty($context['ok']))
            || (string) ($context['status'] ?? '') === 'failed';

        if ($failed) {
            return $this->isRestoreApplicationEvent($event) ? 'backup.restore_failed' : 'backup.backup_failed';
        }

        if (strpos($event, 'backup.') === 0 && strpos($event, 'scheduled_completed') !== false) {
            if (!filter_var($context['report_requested'] ?? false, FILTER_VALIDATE_BOOLEAN)) {
                return '';
            }

            return 'backup.backup_completed';
        }

        if (strpos($event, 'restore_point.') === 0) {
            if ($this->isRestoreApplicationEvent($event)) {
                return 'backup.restore_restored';
            }

            return strpos($event, 'scheduled_completed') !== false || strpos($event, 'created') !== false
                ? 'backup.restore_point_created'
                : '';
        }

        if ($this->isRestoreApplicationEvent($event)) {
            return 'backup.restore_restored';
        }

        return '';
    }

    private function isRestoreApplicationEvent(string $event): bool
    {
        return strpos($event, 'restored') !== false
            || strpos($event, 'restore_applied') !== false
            || strpos($event, 'restore_completed') !== false
            || strpos($event, 'restore_failed') !== false;
    }

    /**
     * @return array<int,string>
     */
    private function recipients(): array
    {
        return $this->settings()->deliveryRecipients();
    }

    private function settings(): NotificationSettings
    {
        // WordPress settings have their own request cache, invalidated on save and import.
        return $this->settings ?? NotificationSettings::fromWordPress();
    }

    private function subject(string $eventKey, string $label, string $severity): string
    {
        $site = '';
        if (function_exists('wp_parse_url') && function_exists('home_url')) {
            try {
                $site = (string) wp_parse_url(home_url('/'), PHP_URL_HOST);
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X notification site host read failed: ' . $error->getMessage());
            }
        }
        $prefix = $site !== '' ? '[SHIELD-X ' . $site . '] ' : '[SHIELD-X] ';

        return $prefix . $label . ' (' . $eventKey . ')';
    }

    /**
     * @param array{label:string,group:string,description:string,noisy:bool,critical:bool} $event
     * @param array<string,mixed> $context
     */
    private function messageHtml(string $eventKey, array $event, array $context, string $severity): string
    {
        $redacted = $this->redactContext($context);
        $displaySeverity = $this->displaySeverity($event, $severity);
        $tone = $this->severityTone($displaySeverity);
        $time = gmdate('c');
        $summary = [
            __('Event', 'xerotact-shield-x-security') => (string) $event['label'],
            __('Severity', 'xerotact-shield-x-security') => $tone['label'],
            __('Group', 'xerotact-shield-x-security') => (string) $event['group'],
            __('Event key', 'xerotact-shield-x-security') => $eventKey,
            __('Time', 'xerotact-shield-x-security') => $time,
        ];
        $important = $this->importantContext($redacted);
        $nextStep = $this->recommendedStep((string) $event['group'], $eventKey);

        $html = '<div style="margin:0 0 18px;padding:16px 18px;background:' . $tone['background'] . ';border:1px solid ' . $tone['border'] . ';border-left:5px solid ' . $tone['accent'] . ';border-radius:8px;">'
            . '<p style="margin:0 0 10px;color:#101935;font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;">'
            . '<span style="display:inline-block;margin:0 8px 6px 0;padding:5px 9px;background:' . $tone['accent'] . ';border-radius:999px;color:#ffffff;font-size:12px;line-height:1;">' . EmailTemplate::escape($tone['label']) . '</span>'
            . '<span style="color:#435579;">' . EmailTemplate::escape((string) $event['group']) . '</span>'
            . '</p>'
            . '<p style="margin:0;color:#101935;font-size:16px;line-height:1.5;font-weight:700;">' . EmailTemplate::escape((string) $event['description']) . '</p>'
            . '</div>';

        $html .= EmailTemplate::details($summary);

        if (!empty($important)) {
            $html .= $this->sectionLabel(__('Key details', 'xerotact-shield-x-security'));
            $html .= EmailTemplate::details($important);
        }

        if ($nextStep !== '') {
            $html .= '<div style="margin:18px 0;padding:14px 16px;background:#f8fafc;border:1px solid #dce6f5;border-radius:8px;color:#334155;font-size:14px;line-height:1.55;">'
                . '<strong style="display:block;margin:0 0 4px;color:#101935;font-size:14px;">' . EmailTemplate::escape(__('Suggested next step', 'xerotact-shield-x-security')) . '</strong>'
                . EmailTemplate::escape($nextStep)
                . '</div>';
        }

        $html .= $this->sectionLabel(__('Full redacted context', 'xerotact-shield-x-security'));
        $html .= EmailTemplate::preformatted($this->diagnosticBody($eventKey, $event, $redacted, $displaySeverity));

        return $html;
    }

    /**
     * @param array{label:string,group:string,description:string,noisy:bool,critical:bool} $event
     * @param array<string,mixed> $context
     */
    private function diagnosticBody(string $eventKey, array $event, array $context, string $severity): string
    {
        $lines = [
            'SHIELD-X notification',
            '',
            'Event: ' . (string) $event['label'],
            'Key: ' . $eventKey,
            'Group: ' . (string) $event['group'],
            'Severity: ' . $severity,
            'Time: ' . gmdate('c'),
            '',
            (string) $event['description'],
            '',
            'Context:',
        ];

        foreach ($context as $key => $value) {
            $lines[] = '- ' . $key . ': ' . $this->stringify($value);
        }

        return implode("\n", $lines);
    }

    /**
     * @param array{label:string,group:string,description:string,noisy:bool,critical:bool} $event
     */
    private function displaySeverity(array $event, string $severity): string
    {
        $severity = strtolower(trim($severity));
        if (empty($event['critical']) && in_array($severity, ['critical', 'error', 'high'], true)) {
            return 'warning';
        }

        return $severity !== '' ? $severity : 'info';
    }

    /**
     * @return array{label:string,accent:string,border:string,background:string}
     */
    private function severityTone(string $severity): array
    {
        $severity = strtolower(trim($severity));
        if (in_array($severity, ['critical', 'error', 'high'], true)) {
            return [
                'label' => __('Critical', 'xerotact-shield-x-security'),
                'accent' => '#dc2626',
                'border' => '#fecaca',
                'background' => '#fef2f2',
            ];
        }

        if (in_array($severity, ['warning', 'medium'], true)) {
            return [
                'label' => __('Warning', 'xerotact-shield-x-security'),
                'accent' => '#d97706',
                'border' => '#fed7aa',
                'background' => '#fff7ed',
            ];
        }

        return [
            'label' => __('Info', 'xerotact-shield-x-security'),
            'accent' => '#2563eb',
            'border' => '#bfdbfe',
            'background' => '#eff6ff',
        ];
    }

    private function sectionLabel(string $label): string
    {
        return '<p style="margin:20px 0 8px;color:#101935;font-size:14px;font-weight:700;">' . EmailTemplate::escape($label) . '</p>';
    }

    /**
     * @param array<string,mixed> $context
     * @return array<string,string>
     */
    private function importantContext(array $context): array
    {
        $labels = [
            'action' => __('Action', 'xerotact-shield-x-security'),
            'mode' => __('Mode', 'xerotact-shield-x-security'),
            'reason' => __('Reason', 'xerotact-shield-x-security'),
            'ip' => __('IP address', 'xerotact-shield-x-security'),
            'method' => __('Method', 'xerotact-shield-x-security'),
            'uri' => __('URL/path', 'xerotact-shield-x-security'),
            'path' => __('Path', 'xerotact-shield-x-security'),
            'rule_id' => __('Rule', 'xerotact-shield-x-security'),
            'score' => __('Score', 'xerotact-shield-x-security'),
            'operation' => __('Operation', 'xerotact-shield-x-security'),
            'status' => __('Status', 'xerotact-shield-x-security'),
            'scan_type' => __('Scan type', 'xerotact-shield-x-security'),
            'issues_found' => __('Issues found', 'xerotact-shield-x-security'),
            'user_id' => __('User ID', 'xerotact-shield-x-security'),
            'restore_id' => __('Restore point', 'xerotact-shield-x-security'),
            'candidate_id' => __('Recovery candidate', 'xerotact-shield-x-security'),
            'type' => __('Type', 'xerotact-shield-x-security'),
            'hour' => __('Hour', 'xerotact-shield-x-security'),
            'attempted' => __('Attempted', 'xerotact-shield-x-security'),
            'failed' => __('Failed', 'xerotact-shield-x-security'),
            'failure_rate' => __('Failure rate', 'xerotact-shield-x-security'),
        ];

        $details = [];
        foreach ($labels as $key => $label) {
            if (!array_key_exists($key, $context)) {
                continue;
            }

            $details[$label] = $this->compactString($context[$key]);
            if (count($details) >= 8) {
                break;
            }
        }

        return $details;
    }

    /**
     * @param mixed $value
     */
    private function compactString($value): string
    {
        $text = $this->stringify($value);
        $text = preg_replace('/\s+/', ' ', $text) ?: $text;
        if (strlen($text) > 180) {
            return self::cutText($text, 180) . '... [truncated]';
        }

        return $text;
    }

    /** Cut at a byte limit without leaving half of the last character. */
    private static function cutText(string $text, int $bytes): string
    {
        $cut = substr($text, 0, $bytes);
        if (strlen($text) > $bytes && (ord($text[$bytes]) & 0xC0) === 0x80) {
            $cut = (string) preg_replace('/[\xC0-\xFF][\x80-\xBF]{0,2}$/D', '', $cut);
        }

        return $cut;
    }

    private function recommendedStep(string $group, string $eventKey = ''): string
    {
        if ($group === 'Firewall') {
            return __('Review the source, URL, and matched rule. Allowlist only if the request is expected and trusted.', 'xerotact-shield-x-security');
        }

        if ($group === 'Login Security') {
            return __('Review the affected user or IP before changing lockout, 2FA, or recovery settings.', 'xerotact-shield-x-security');
        }

        if ($group === 'Scanners') {
            if ($eventKey === 'scanner.scan_failed') {
                return __('Open SHIELD-X → Malware/Virus, check the scan status and error, fix the cause, then rerun the scan.', 'xerotact-shield-x-security');
            }

            return __('Open the scanner results and confirm whether the finding needs cleanup, quarantine, or review.', 'xerotact-shield-x-security');
        }

        if ($group === 'Backup/Restore') {
            return __('Check the restore point or backup status before making further file or database changes.', 'xerotact-shield-x-security');
        }

        if ($group === 'Hardening/Lockdown') {
            return __('Review the hardening or lockdown status and confirm the site still behaves normally.', 'xerotact-shield-x-security');
        }

        if ($group === 'SHIELD-X Pulse') {
            return __('Open Pulse, confirm whether the anomaly is still active, then retry the monitor after fixing the cause.', 'xerotact-shield-x-security');
        }

        if ($group === 'SHIELD-X Recovery') {
            return __('Review the Recovery candidate carefully. Restore only after confirming the selected restore point.', 'xerotact-shield-x-security');
        }

        return __('Open SHIELD-X and review the related module before taking action.', 'xerotact-shield-x-security');
    }

    /**
     * @param array{label:string,group:string,description:string,noisy:bool,critical:bool} $event
     * @param array<string,mixed> $context
     */
    private function queueDigest(string $eventKey, array $event, array $context, string $severity, array $audience, array $recipients, string $throttle): bool
    {
        $item = [
            'event_key' => $eventKey,
            'critical' => !empty($event['critical']),
            'label' => (string) $event['label'],
            'group' => (string) $event['group'],
            'description' => (string) $event['description'],
            'severity' => $this->displaySeverity($event, $severity),
            'time' => gmdate('c'),
            'context' => $this->digestContext($this->redactContext($context)),
        ];
        if ($recipients !== $audience) {
            $item['targets'] = array_keys($recipients);
        }
        if ($throttle !== '') {
            $item['throttle'] = $throttle;
            $item['dedupe_until'] = time() + self::DEDUPE_SECONDS;
        }
        return NotificationDigestQueue::append($item, NotificationDigestQueue::audienceKey($audience));
    }

    private function digestSubject(int $count): string
    {
        $site = function_exists('wp_parse_url') && function_exists('home_url')
            ? (string) wp_parse_url(home_url('/'), PHP_URL_HOST)
            : '';
        $prefix = $site !== '' ? '[SHIELD-X ' . $site . '] ' : '[SHIELD-X] ';

        return $prefix . sprintf(
            /* translators: %d: number of queued SHIELD-X notification events in the digest. */
            _n('Notification digest (%d event)', 'Notification digest (%d events)', $count, 'xerotact-shield-x-security'),
            $count
        );
    }

    /**
     * @param array{created_at:string,updated_at:string,overflow:int,items:array<int,array<string,mixed>>} $queue
     */
    private function digestHtml(array $queue): string
    {
        $items = $queue['items'];
        $count = count($items);
        $overflow = (int) $queue['overflow'];
        $summary = [
            __('Events in report', 'xerotact-shield-x-security') => (string) $count,
            __('First queued', 'xerotact-shield-x-security') => $queue['created_at'] !== '' ? $queue['created_at'] : __('Unknown', 'xerotact-shield-x-security'),
            __('Last queued', 'xerotact-shield-x-security') => $queue['updated_at'] !== '' ? $queue['updated_at'] : __('Unknown', 'xerotact-shield-x-security'),
            __('Generated', 'xerotact-shield-x-security') => gmdate('c'),
        ];
        if ($overflow > 0) {
            $summary[__('Events omitted at queue capacity', 'xerotact-shield-x-security')] = (string) $overflow;
        }

        $html = EmailTemplate::notice(
            __('Accumulated notification report', 'xerotact-shield-x-security'),
            sprintf(
                /* translators: %d: number of queued SHIELD-X notification events in the digest. */
                _n('SHIELD-X accumulated %d event into this report.', 'SHIELD-X accumulated %d events into this report.', $count, 'xerotact-shield-x-security'),
                $count
            ),
            'info'
        );
        $html .= EmailTemplate::details($summary);

        $totals = [];
        foreach ($items as $item) {
            $key = (string) ($item['event_key'] ?? '');
            $label = (string) ($item['label'] ?? $key);
            $group = (string) ($item['group'] ?? '');
            $bucket = trim($group . ' / ' . $label . ($key !== '' ? ' (' . $key . ')' : ''));
            $totals[$bucket] = (int) ($totals[$bucket] ?? 0) + 1;
        }
        arsort($totals);

        $eventTotals = [];
        foreach ($totals as $label => $total) {
            $eventTotals[$label] = (string) $total;
        }

        $html .= $this->sectionLabel(__('Event totals', 'xerotact-shield-x-security'));
        $html .= EmailTemplate::details($eventTotals);
        $html .= $this->sectionLabel(__('Recent event details', 'xerotact-shield-x-security'));
        $html .= EmailTemplate::preformatted($this->digestDiagnosticBody($items));

        return $html;
    }

    /**
     * @param array<int,array<string,mixed>> $items
     */
    private function digestDiagnosticBody(array $items): string
    {
        $count = count($items);
        $critical = [];
        $routine = [];
        foreach ($items as $item) {
            if (!empty($item['critical'])) {
                $critical[] = $item;
            } else {
                $routine[] = $item;
            }
        }
        $visible = array_slice(array_merge($routine, $critical), -self::DIGEST_DETAIL_LIMIT);
        $lines = [
            'SHIELD-X notification digest',
            '',
            sprintf('Showing %d of %d queued events with priority for critical alerts.', count($visible), $count),
            '',
        ];

        foreach ($visible as $index => $item) {
            $lines[] = '#' . (string) ($index + 1) . ' [' . (string) ($item['severity'] ?? 'info') . '] '
                . (string) ($item['time'] ?? '') . ' '
                . (string) ($item['group'] ?? '') . ' / '
                . (string) ($item['label'] ?? '')
                . ' (' . (string) ($item['event_key'] ?? '') . ')';
            $context = isset($item['context']) && is_array($item['context']) ? $item['context'] : [];
            foreach ($context as $key => $value) {
                $lines[] = '- ' . (string) $key . ': ' . $this->stringify($value);
            }
            $lines[] = '';
        }

        return implode("\n", $lines);
    }

    /**
     * @param array<string,mixed> $context
     * @return array<string,string>
     */
    private function digestContext(array $context): array
    {
        $important = [];
        // Events can start with internal values. Who and what must come first.
        $first = ['action', 'reason', 'ip', 'method', 'uri', 'path', 'user_agent', 'rule_id', 'rules', 'score', 'username', 'file'];
        $context = array_intersect_key(array_replace(array_fill_keys($first, null), $context), $context);
        foreach ($context as $key => $value) {
            $important[(string) $key] = $this->compactString($value);
            if (count($important) >= 12) {
                break;
            }
        }

        return $important;
    }

    private function isThrottled(string $key): bool
    {
        try {
            return function_exists('get_transient') && (bool) get_transient($key);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X notification throttle failed: ' . $error->getMessage());

            return false;
        }
    }

    private function recordDelivery(string $key, bool $accepted, int $ttl = self::DEDUPE_SECONDS): bool
    {
        if ($accepted && $key !== '' && function_exists('set_transient')) {
            try {
                set_transient($key, '1', $ttl);
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X could not record the notification throttle.');
            }
        }
        return $accepted;
    }

    /**
     * @param array<string,mixed> $context
     */
    private function fingerprint(array $context): string
    {
        $parts = [
            (string) ($context['ip'] ?? ''),
            (string) ($context['uri'] ?? $context['path'] ?? ''),
            (string) ($context['rule_id'] ?? ''),
            is_array($context['rules'] ?? null) ? implode(',', array_slice(array_map('strval', (array) $context['rules']), 0, 3)) : '',
            (string) ($context['action'] ?? ''),
        ];

        if (isset($context['path'], $context['type']) && is_scalar($context['type'])) {
            $parts[] = (string) $context['type'];
        }
        $fingerprint = implode('|', $parts);
        if (trim(str_replace('|', '', $fingerprint)) !== '') {
            return $fingerprint;
        }

        $fallbackKeys = [
            'operation',
            'status',
            'manual',
            'scan_type',
            'type',
            'scan_id',
            'issues_found',
            'missing',
            'warning',
            'module_missing',
            'module_warning',
            'backup_id',
            'restore_id',
            'deleted_files',
            'trimmed_files',
            'deleted_rows',
            'failed_files',
            'failed_directories',
            'truncated',
        ];
        $fallback = [];
        foreach ($fallbackKeys as $key) {
            if (!array_key_exists($key, $context)) {
                continue;
            }

            $value = $context[$key];
            if (is_bool($value)) {
                $fallback[] = $key . '=' . ($value ? '1' : '0');
                continue;
            }

            if (is_scalar($value)) {
                $fallback[] = $key . '=' . (string) $value;
            }
        }

        return implode('|', $fallback);
    }

    /**
     * @param array<string,mixed> $context
     * @return array<string,mixed>
     */
    private function redactContext(array $context): array
    {
        $redacted = [];
        foreach ($context as $key => $value) {
            $redacted[$key] = $this->redactValue((string) $key, $value);
        }

        return $redacted;
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    private function redactValue(string $key, $value)
    {
        $lower = strtolower($key);
        foreach (['token', 'secret', 'password', 'auth', 'salt', 'cookie', 'nonce', 'recovery', 'body'] as $needle) {
            if (strpos($lower, $needle) !== false) {
                return '[redacted]';
            }
        }

        if (is_array($value)) {
            $output = [];
            foreach ($value as $childKey => $childValue) {
                $output[(string) $childKey] = $this->redactValue((string) $childKey, $childValue);
            }

            return $output;
        }

        if (is_scalar($value)) {
            $text = (string) $value;
            if (strlen($text) > 500) {
                return self::cutText($text, 500) . '... [truncated]';
            }

            return $text;
        }

        return '[unserializable]';
    }

    /**
     * @param mixed $value
     */
    private function stringify($value): string
    {
        if (is_array($value)) {
            $json = wp_json_encode($value);

            return is_string($json) ? $json : '[array]';
        }

        return (string) $value;
    }
}
