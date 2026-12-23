<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

/** Track the mail handoff for SHIELD-X alerts and scheduled reports. */
final class NotificationMail
{
    public const LAST_SUCCESS = 'shieldx_notification_last_mail_success';
    public const LAST_ERROR = 'shieldx_notification_last_mail_error';

    /** @var array<string,array<int,string>> Request-local handoffs for the runner's synchronous audit hook. */
    private static $scheduled = [];

    public static function takeScheduledRecipients(string $event): array
    {
        $sent = self::$scheduled[$event] ?? [];
        unset(self::$scheduled[$event]);
        return $sent;
    }

    public static function send(array $recipients, string $subject, string $message, string $scheduledEvent = ''): bool
    {
        if ($scheduledEvent !== '') {
            unset(self::$scheduled[$scheduledEvent]);
        }
        if (!$recipients || !function_exists('wp_mail')) {
            self::recordResult(false, !$recipients ? 'missing_recipient' : 'unavailable');
            return false;
        }
        $reason = 'rejected';
        $capture = static function ($error) use (&$reason, $subject): void {
            $data = $error->get_error_data();
            if (is_array($data) && ($data['subject'] ?? '') === $subject) {
                $reason = self::classify($error->get_error_message());
            }
        };
        add_action('wp_mail_failed', $capture);
        try {
            $sent = wp_mail($recipients, $subject, $message, EmailTemplate::headers()) === true;
        } catch (\Throwable $failure) {
            $reason = self::classify($failure->getMessage());
            $sent = false;
        } finally {
            remove_action('wp_mail_failed', $capture);
        }
        self::recordResult($sent, $reason);
        if ($sent && $scheduledEvent !== '') {
            self::$scheduled[$scheduledEvent] = $recipients;
        }
        return $sent;
    }

    private static function recordResult(bool $sent, string $reason): void
    {
        // A monitoring failure after handoff must not put the sent batch back in the queue.
        try {
            if ($sent) {
                update_option(self::LAST_SUCCESS, gmdate('c'), false);
            } else {
                update_option(self::LAST_ERROR, ['at' => gmdate('c'), 'reason' => $reason], false);
            }
        } catch (\Throwable $failure) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X could not save the notification mail status.');
        }
    }

    private static function classify(string $detail): string
    {
        // Provider messages can include recipients and credentials. Persist only known categories.
        foreach (['authenticat' => 'authentication', 'connect' => 'connection', 'invalid address' => 'invalid_address'] as $needle => $reason) {
            if (stripos($detail, $needle) !== false) {
                return $reason;
            }
        }
        return 'rejected';
    }

    public static function summary(): array
    {
        $error = (array) get_option(self::LAST_ERROR, []);
        $success = get_option(self::LAST_SUCCESS, '');
        $reason = is_string($error['reason'] ?? null) ? $error['reason'] : '';
        $messages = [
            'missing_recipient' => __('No notification recipient is configured.', 'xerotact-shield-x-security'),
            'unavailable' => __('WordPress mail is unavailable.', 'xerotact-shield-x-security'),
            'authentication' => __('Mail server authentication failed.', 'xerotact-shield-x-security'),
            'connection' => __('WordPress could not connect to the mail server.', 'xerotact-shield-x-security'),
            'invalid_address' => __('The mailer rejected an email address.', 'xerotact-shield-x-security'),
            'rejected' => __('WordPress could not hand the message to the mailer.', 'xerotact-shield-x-security'),
        ];
        return [
            'last_handoff_at' => is_string($success) ? $success : '',
            'last_error_at' => is_string($error['at'] ?? null) ? $error['at'] : '',
            'last_error' => $messages[$reason] ?? '',
        ];
    }
}
