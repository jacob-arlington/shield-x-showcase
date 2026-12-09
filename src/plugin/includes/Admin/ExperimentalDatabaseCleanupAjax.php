<?php

declare(strict_types=1);

namespace ShieldX\Admin;

use ShieldX\Maintenance\ExperimentalBackupCleanupFactory;
use ShieldX\Maintenance\ExperimentalBackupCleanupReadiness;

defined('ABSPATH') || exit;

/** Authenticated, bounded indexed-backup cleanup requests. */
final class ExperimentalDatabaseCleanupAjax
{
    public function start(): void
    {
        $this->authorize();
        try {
            $candidate = $this->input('candidate');
            $result = ExperimentalBackupCleanupFactory::create()->startForAdmin(get_current_user_id(), $candidate,
                $this->input('survivor'), $this->input('before_date'), $this->input('nonce'));
            $result['delete_nonce'] = wp_create_nonce('shieldx_delete_inventoried_backup_' . $candidate);
            wp_send_json_success($result);
        } catch (\Throwable $error) { wp_send_json_error(['message' => $error->getMessage()], 400); }
    }

    public function advance(): void
    {
        $this->authorize();
        try {
            $result = ExperimentalBackupCleanupFactory::create()->advanceForAdmin($this->input('job_id'), get_current_user_id());
            if (isset($result['candidate']) && is_string($result['candidate'])) {
                $result['delete_nonce'] = wp_create_nonce('shieldx_delete_inventoried_backup_' . $result['candidate']);
            }
            wp_send_json_success($result);
        } catch (\Throwable $error) { wp_send_json_error(['message' => $error->getMessage()], 400); }
    }

    public function delete(): void
    {
        $this->authorize();
        try {
            wp_send_json_success(ExperimentalBackupCleanupFactory::create()->deleteForAdmin($this->input('job_id'),
                get_current_user_id(), $this->input('delete_nonce'), $this->input('confirmation')));
        } catch (\Throwable $error) { wp_send_json_error(['message' => $error->getMessage()], 400); }
    }

    public function reconcile(): void
    {
        $this->authorize();
        try {
            wp_send_json_success(ExperimentalBackupCleanupFactory::create()->reconcileForAdmin($this->input('job_id'),
                get_current_user_id(), $this->input('delete_nonce'), $this->input('confirmation')));
        } catch (\Throwable $error) { wp_send_json_error(['message' => $error->getMessage()], 400); }
    }

    public function cancel(): void
    {
        $this->authorize();
        try {
            wp_send_json_success(ExperimentalBackupCleanupFactory::create()->cancelForAdmin($this->input('job_id'), get_current_user_id()));
        } catch (\Throwable $error) { wp_send_json_error(['message' => $error->getMessage()], 400); }
    }

    private function authorize(): void
    {
        if (!ExperimentalBackupCleanupReadiness::ready() || !current_user_can('manage_options')) {
            wp_send_json_error(['message' => __('Indexed database cleanup is unavailable.', 'xerotact-shield-x-security')], 403);
        }
        check_ajax_referer('shieldx_v3_database_cleanup', 'nonce');
    }

    private function input(string $key): string
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Each action verifies the nonce in authorize before this helper sanitizes the scalar below.
        $value = isset($_POST[$key]) ? wp_unslash($_POST[$key]) : '';
        return is_scalar($value) ? sanitize_text_field((string) $value) : '';
    }
}
