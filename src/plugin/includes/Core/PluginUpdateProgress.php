<?php

declare(strict_types=1);

namespace ShieldX\Core;

use ShieldX\Maintenance\NativePackageCapture;
use ShieldX\Maintenance\NativeUpdateBackupPending;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\SetupRestorePointUpload;

defined('ABSPATH') || exit;

final class PluginUpdateProgress
{
    public static function enqueue($updates): void
    {
        $offers = [];
        $installed = get_plugins();
        foreach ((array) ($updates->response ?? []) as $plugin => $offer) {
            if (isset($installed[$plugin]) && !empty($offer->new_version)) {
                $slug = !empty($offer->slug) ? $offer->slug : basename($plugin, '.php');
                $offers[$plugin] = [
                    'slug' => $slug,
                    'name' => $installed[$plugin]['Name'] ?? $slug,
                    'noPackage' => empty($offer->package),
                    'skip' => empty($offer->package) ? '' : wp_create_nonce('shieldx_skip_backup_' . $plugin . ':' . $offer->new_version),
                ];
            }
        }
        if (!$offers) {
            return;
        }
        if (($GLOBALS['pagenow'] ?? '') === 'update-core.php') {
            add_action('admin_footer', 'wp_print_request_filesystem_credentials_modal');
        }
        wp_enqueue_script('shieldx-plugin-progress', plugins_url('assets/js/plugin-update-progress.js', SHIELDX_PLUGIN_FILE), ['updates'], SHIELDX_VERSION, true);
        wp_enqueue_style('shieldx-plugin-progress', plugins_url('assets/css/plugin-update-progress.css', SHIELDX_PLUGIN_FILE), [], SHIELDX_VERSION);
        wp_localize_script('shieldx-plugin-progress', 'shieldxPluginProgress', [
            'offers' => $offers, 'nonce' => wp_create_nonce('updates'), 'progressNonce' => wp_create_nonce('shieldx_plugin_backup_progress'),
            'title' => __('Updating plugins', 'xerotact-shield-x-security'),
            'begin' => __('Back up and update', 'xerotact-shield-x-security'),
            'batch' => __('Start selected updates', 'xerotact-shield-x-security'),
            'next' => __('Continue to next plugin', 'xerotact-shield-x-security'),
            'missingPackage' => __('The vendor supplied no download package. Check the plugin licence and update access.', 'xerotact-shield-x-security'),
            'uncertain' => __('The server did not confirm the result. Check the installed version and backup status before retrying.', 'xerotact-shield-x-security'),
            'waiting' => __('Still waiting for WordPress. Keep this tab open until the server confirms the result.', 'xerotact-shield-x-security'),
            'dismiss' => __('Close', 'xerotact-shield-x-security'),
            'queued' => __('Waiting to start.', 'xerotact-shield-x-security'),
            'skipping' => __('Skip requested for this update.', 'xerotact-shield-x-security'),
            'done' => __('Update complete.', 'xerotact-shield-x-security'),
            'starting' => __('Preparing the update and backing up the installed plugin.', 'xerotact-shield-x-security'),
            'installed' => __('Copying the installed plugin files.', 'xerotact-shield-x-security'),
            'incoming' => __('Checking the incoming plugin files.', 'xerotact-shield-x-security'),
            'check' => __('Verifying the saved files.', 'xerotact-shield-x-security'),
            'remote' => __('Waiting for the Google Drive backup to finish.', 'xerotact-shield-x-security'),
            'records' => __('Backup records saved', 'xerotact-shield-x-security'),
            'installing' => __('Installing the plugin update.', 'xerotact-shield-x-security'),
            'skip' => __('Skip this backup and update', 'xerotact-shield-x-security'),
            'close' => __('Cancel', 'xerotact-shield-x-security'),
            'failed' => __('The update could not continue. Return to Plugins to review and retry.', 'xerotact-shield-x-security'),
            'dashboard' => __('Go to dashboard', 'xerotact-shield-x-security'),
            'dashboardUrl' => self_admin_url('index.php'),
            'credentialFailed' => __('WordPress could not connect with these credentials. Check them and try again.', 'xerotact-shield-x-security'),
        ]);
    }

    private static function requestKey(string $plugin, string $request): string
    {
        return preg_match('/^[a-f0-9]{32}$/D', $request) ? 'shieldx_progress_' . md5(get_current_user_id() . ':' . $plugin . ':' . $request) : '';
    }

    public static function remember(string $plugin, NativeUpdateBackupPending $pending): void
    {
        if (!wp_doing_ajax() || !current_user_can('update_plugins')
            || !check_ajax_referer('shieldx_plugin_backup_progress', 'progress_nonce', false)) {
            return;
        }
        $request = isset($_POST['shieldx_request']) && is_string($_POST['shieldx_request']) ? sanitize_key(wp_unslash($_POST['shieldx_request'])) : '';
        $key = self::requestKey($plugin, $request);
        if ($key !== '') {
            set_transient($key, [$pending->captureId, $pending->restoreId], DAY_IN_SECONDS);
        }
    }

    public static function poll(): void
    {
        check_ajax_referer('shieldx_plugin_backup_progress', 'progress_nonce');
        if (!current_user_can('update_plugins')) {
            wp_send_json_error([], 403);
        }
        if (isset($_POST['jobs']) && is_array($_POST['jobs'])) {
            if (count($_POST['jobs']) > 3) {
                wp_send_json_error([], 400);
            }
            $results = [];
            foreach (array_map('sanitize_text_field', wp_unslash($_POST['jobs'])) as $request => $plugin) {
                $results[$request] = self::advance($plugin, (string) $request);
            }
            wp_send_json_success($results);
        }
        $plugin = isset($_POST['plugin']) && is_string($_POST['plugin']) ? sanitize_text_field(wp_unslash($_POST['plugin'])) : '';
        $request = isset($_POST['shieldx_request']) && is_string($_POST['shieldx_request']) ? sanitize_key(wp_unslash($_POST['shieldx_request'])) : '';
        wp_send_json_success(self::advance($plugin, $request));
    }

    private static function advance(string $plugin, string $request): array
    {
        $key = self::requestKey($plugin, $request);
        $job = $key === '' ? false : get_transient($key);
        if (!is_array($job) || count($job) !== 2) {
            return ['status' => 'unavailable'];
        }
        list($capture, $restore) = $job;
        if ($restore !== '') {
            $state = SetupRestorePointUpload::fromWordPress(RestorePointManager::PACKAGE_UPDATE)->nativeUpdateStatus($restore);
            $phase = 'remote';
        } else {
            NativePackageCapture::run($capture, true);
            $state = NativePackageCapture::fromWordPress()->status($capture);
            $phase = $state['phase'] ?? '';
        }
        return [
            'status' => $state['status'] ?? 'unavailable', 'phase' => $phase,
            'records' => (int) ($state['items_completed'] ?? 0),
        ];
    }
}
