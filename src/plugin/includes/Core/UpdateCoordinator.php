<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

use ShieldX\Maintenance\PackageUpdateBackup;
use ShieldX\Maintenance\BackupStorageSettings;
use ShieldX\Maintenance\NativeUpdateBackupPending;
use ShieldX\Maintenance\NativeUpdateRemoteBackup;
use ShieldX\Maintenance\NativePackageCapture;
use ShieldX\Maintenance\NativePackageRestore;
use ShieldX\Maintenance\NativeCoreUpdateBackup;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScopedChangeBackup;
use ShieldX\Maintenance\SetupRestorePointUpload;
use ShieldX\Maintenance\TranslationUpdateBackup;
use ShieldX\Security\AuditLogger;
use ShieldX\Security\Lockdown;
use ShieldX\Support\RuntimeCacheInvalidator;

final class UpdateCoordinator
{
    private const OPTION_NAME = 'shieldx_update_coordination';
    public const PLUGIN_BACKUP_OPTION = 'shieldx_require_plugin_update_backup';

    /** @var Lockdown */
    private $lockdown;

    /** @var AuditLogger|null */
    private $logger;

    /** @var string */
    private $suspensionOwner = '';

    /** @var resource|null Held while this process keeps Lockdown lifted. The system frees it when the process dies. */
    private $updateLock = null;
    private $translationBackup = null;
    private $packageOptions = [];
    private $packageDownload = null;
    private $packageBackup = null;

    public function __construct(Lockdown $lockdown, ?AuditLogger $logger = null)
    {
        $this->lockdown = $lockdown;
        $this->logger = $logger;
    }

    public static function fromWordPress(Lockdown $lockdown, ?AuditLogger $logger = null): self
    {
        return new self($lockdown, $logger);
    }

    public function register(): void
    {
        if (function_exists('add_filter')) {
            add_filter('install_plugin_overwrite_actions', [$this, 'uploadBackupChoice']);
            add_filter('upgrader_package_options', [$this, 'rememberPackageOptions'], PHP_INT_MAX);
            add_filter('upgrader_pre_download', [$this, 'beforePackageDownload'], 5, 4);
            add_filter('upgrader_pre_download', [$this, 'beforeCoreDownload'], PHP_INT_MAX, 4);
            add_filter('upgrader_install_package_result', [$this, 'afterPackageInstall'], PHP_INT_MAX, 2);
            add_filter('upgrader_pre_install', [$this, 'beforeInstall'], 5, 2);
            add_filter('upgrader_post_install', [$this, 'afterInstall'], 50, 3);
        }

        if (function_exists('add_action')) {
            PluginUpdateProtection::register();
            add_action('wp_ajax_shieldx_plugin_backup_progress', [PluginUpdateProgress::class, 'poll']);
            add_action('load-plugins.php', [$this, 'registerPluginUpdateButtons'], 21);
            add_action('load-update-core.php', function () {
                if (current_user_can('update_plugins') && $this->updateBackupEnabled() && $this->pluginBackupRequired()) {
                    PluginUpdateProgress::enqueue(get_site_transient('update_plugins'));
                }
            });
            add_action('admin_post_shieldx_save_plugin_backup_policy', [$this, 'savePluginBackupPolicy']);
            add_action(NativeUpdateRemoteBackup::HOOK, [NativeUpdateRemoteBackup::class, 'advance'], 10, 3);
            add_action(NativePackageCapture::HOOK, [NativePackageCapture::class, 'run']);
            add_action(NativeCoreUpdateBackup::HOOK, [NativeCoreUpdateBackup::class, 'run']);
            add_action('admin_notices', [$this, 'showUpdateBackupNotice']);
            add_action('network_admin_notices', [$this, 'showUpdateBackupNotice']);
            add_action('upgrader_process_complete', [$this, 'afterProcessComplete'], 50, 2);
            add_action('automatic_updates_complete', [$this, 'afterAutomaticUpdates'], 50, 1);
        }

        register_shutdown_function([$this, 'shutdownResume']);
    }

    public function rememberPackageOptions(array $options): array
    {
        $extra = $this->normalizeInstallHook((array) ($options['hook_extra'] ?? []));
        $plugin = $extra['plugin'] ?? null;
        if (($extra['type'] ?? '') === 'plugin' && in_array($extra['action'] ?? '', ['update', 'upgrade'], true)
            && is_string($plugin) && strpos($plugin, '/') === false && ($extra['temp_backup']['slug'] ?? '') === '.') {
            // WordPress skips moving a standalone plugin but can still try to restore its temporary folder on failure.
            unset($options['hook_extra']['temp_backup']);
        }
        $this->packageOptions = $options;
        return $options;
    }

    public function beforeCoreDownload($reply, $package, $upgrader, array $hookExtra)
    {
        // WordPress passes false when no other plugin supplied the package.
        if (!$upgrader instanceof \Core_Upgrader || ($reply !== false && $this->isError($reply))) {
            return $reply;
        }
        // Lockdown is also off while another update holds it open. That update must not turn it back on during this one.
        $state = self::state();
        if (empty($this->lockdown->status()['enabled']) && (empty($state['active']) || $this->ownsSuspension($state))) {
            return $reply;
        }

        // Core uses the native WordPress updater. Only coordinate writable files when Lockdown is enabled.
        return $this->coordinateInstall($reply, ['type' => 'core', 'action' => 'update'], 'skipped', '',
            'WordPress core updates run without a SHIELD-X backup.');
    }

    public function beforePackageDownload($reply, $package, $upgrader, array $hookExtra)
    {
        if ($reply !== false && $this->isError($reply)) {
            return $reply;
        }
        if ($upgrader instanceof \Plugin_Upgrader || $upgrader instanceof \Theme_Upgrader) {
            $extra = $this->normalizeInstallHook($hookExtra);
            $type = $upgrader instanceof \Plugin_Upgrader ? 'plugin' : 'theme';
            $options = $this->packageOptions;
            $this->packageOptions = [];
            $this->packageDownload = null;
            // WordPress starts a separate, unlabelled install for a missing parent theme.
            $parentInstall = $type === 'theme' && $hookExtra === [] && empty($options['clear_destination']);
            if ($parentInstall) {
                $extra = ['type' => 'theme', 'action' => 'install', 'bulk' => true];
            }
            if (($extra['type'] ?? '') === $type && in_array($extra['action'] ?? '', ['install', 'update', 'upgrade'], true)
                && ($options['package'] ?? null) === $package && ($options['hook_extra'] ?? null) === $hookExtra) {
                if ($this->updateBackupEnabled() && $this->hasEarlierNativeRollback($extra)) {
                    return new \WP_Error('shieldx_update_native_rollback_pending', __('WordPress still has a temporary backup for this package. Review that update before retrying.', 'xerotact-shield-x-security'));
                }
                if ($parentInstall) {
                    $this->settlePackageBackup(true);
                }
                $this->packageDownload = ['upgrader' => $upgrader, 'extra' => $extra, 'raw' => $hookExtra, 'options' => $options];
                // A previous language update in this request may have removed these filters.
                add_filter('upgrader_pre_install', [$this, 'beforeInstall'], 5, 2);
                add_filter('upgrader_post_install', [$this, 'afterInstall'], 50, 3);
                add_filter('upgrader_source_selection', [$this, 'beforeComponentInstall'], PHP_INT_MAX, 4);
            }
        }
        if (!$upgrader instanceof \Language_Pack_Upgrader) {
            return $reply;
        }
        // Language_Pack_Upgrader resets source hooks before the first download.
        $this->settleTranslationBackup(false);
        if ($this->updateBackupEnabled()) {
            add_filter('upgrader_source_selection', [$this, 'beforeTranslationInstall'], PHP_INT_MAX, 4);
        } else {
            $this->recordTranslation('disabled', '', 'Automatic restore points are disabled. No pre-update translation backup was made.');
        }
        return $reply;
    }

    private function hasEarlierNativeRollback(array $extra): bool
    {
        global $wp_filesystem;
        if (!is_object($wp_filesystem) || get_class($wp_filesystem) !== 'WP_Filesystem_Direct' || !defined('WP_CONTENT_DIR')) {
            return false;
        }
        $target = $extra['temp_backup'] ?? [];
        $slug = $target['slug'] ?? '';
        $kind = $target['dir'] ?? '';
        if (!is_string($slug) || preg_match('/^[a-zA-Z0-9_-][a-zA-Z0-9._-]*$/D', $slug) !== 1
            || !in_array($kind, ['plugins', 'themes'], true)) {
            return false;
        }
        // Returning an error later can make WordPress roll back an earlier installation.
        $path = rtrim((string) WP_CONTENT_DIR, '/\\') . '/upgrade-temp-backup/' . $kind . '/' . $slug;
        clearstatcache(true, $path);
        return file_exists($path) || is_link($path);
    }

    public function beforeComponentInstall($source, string $working, $upgrader, array $hookExtra)
    {
        $download = $this->packageDownload;
        if ($download === null || $download['upgrader'] !== $upgrader || $download['raw'] !== $hookExtra || $this->isError($source)) {
            return $source;
        }
        $this->packageDownload = null;
        $extra = $download['extra'];
        $type = $extra['type'];
        $install = $extra['action'] === 'install';
        $item = $install ? null : ($extra[$type] ?? null);
        if (!$this->updateBackupEnabled() || $this->skipPluginBackup($extra)) {
            return $source;
        }
        if ($install && $type === 'plugin' && $upgrader->skin instanceof \Plugin_Installer_Skin
            && $upgrader->skin->type === 'upload' && ($download['options']['clear_destination'] ?? '') === 'update-plugin'
            && (!$this->pluginBackupRequired() || $this->skipUploadedBackup($download['options']))) {
            return $this->coordinateInstall($source, $extra, 'disabled', '',
                'The uploaded update proceeded without a SHIELD-X file backup under the administrator’s backup choice.');
        }
        try {
            if (!is_string($source) || (!$install && !is_string($item)) || !defined('WP_PLUGIN_DIR') || !function_exists('get_theme_root')) {
                throw new \RuntimeException('The updater did not identify the update target.');
            }
            $base = $type === 'plugin' ? WP_PLUGIN_DIR : get_theme_root($item ?? '');
            $temp = $extra['temp_backup'] ?? [];
            $options = $download['options'];
            if (!is_string($base) || $base !== ($options['destination'] ?? null) || empty($options['clear_working'])
                || ($install && ($temp !== [] || empty($options['abort_if_destination_exists'])))) {
                throw new \RuntimeException('The updater did not provide a verified package destination.');
            }
            $target = null;
            $clear = !empty($options['clear_destination']);
            if (!$install) {
                $targets = (new UpdateTargetPlanner(WP_PLUGIN_DIR, 'get_theme_root'))->installedTargets($extra)['targets'];
                $expectedSlug = $type === 'plugin' ? dirname($item) : $item;
                $verifiedTemp = $expectedSlug === '.' ? $temp === []
                    : $base === ($temp['src'] ?? null) && $type . 's' === ($temp['dir'] ?? null) && $expectedSlug === ($temp['slug'] ?? null);
                if (count($targets) !== 1 || !$verifiedTemp || !$clear) {
                    throw new \RuntimeException('The updater did not provide a verified removal scope.');
                }
                $target = $targets[0]['path'];
            }
            $backup = PackageUpdateBackup::prepare($source, $working, $type, $item, $base, $target, $clear, (string) $options['package']);
            if (isset($backup['occupied_destination'])) {
                return new \WP_Error('folder_exists', $upgrader->strings['folder_exists'], $backup['occupied_destination']);
            }
            $this->packageBackup = $backup;
            $message = !empty($backup['zip_capture'])
                ? 'The full package ZIP was saved. Detailed backup verification is queued.'
                : 'The package files were backed up. Third-party database migrations are outside this backup.';
            $outcome = $this->coordinateInstall($source, $extra, 'prepared', $backup['id'], $message);
            if ($this->isError($outcome)) {
                $this->settlePackageBackup(false);
            }
            return $outcome;
        } catch (NativeUpdateBackupPending $pending) {
            if (empty(self::state()['active'])) {
                $this->record([
                    'active' => false, 'operation' => $this->operationLabel($extra), 'restore_status' => 'pending', 'restore_id' => $pending->restoreId,
                    'capture_id' => $pending->captureId, 'restore_message' => $pending->getMessage(), 'updated_at' => gmdate('c'),
                ]);
            }
            $message = $pending->getMessage();
            if ($type === 'plugin' && $install && $upgrader->skin instanceof \Plugin_Installer_Skin && $upgrader->skin->type === 'upload') {
                $message .= ' ' . __('To continue without a backup, upload the ZIP again and choose “Replace without SHIELD-X backup” on the comparison screen.', 'xerotact-shield-x-security');
            } elseif ($type === 'plugin' && !$install) {
                PluginUpdateProgress::remember((string) $item, $pending);
                $message .= ' ' . __('Retry after capture finishes, or open Installed Plugins and choose “Update without SHIELD-X backup” for this plugin.', 'xerotact-shield-x-security');
                if (is_admin() && current_user_can('update_plugins') && is_string($item)) {
                    $message .= ' <a href="' . esc_url($this->pluginBackupChoiceUrl($item))
                        . '">' . esc_html__('Review backup choice', 'xerotact-shield-x-security') . '</a>';
                }
            }
            return new \WP_Error('shieldx_update_backup_pending', $message);
        } catch (\ShieldX\Maintenance\PackageCaptureRequired $limit) {
            $this->settlePackageBackup(false);
            return new \WP_Error('shieldx_grouped_backup_unavailable', $limit->getMessage());
        } catch (\Throwable $error) {
            $this->settlePackageBackup(false);
            $this->log('update.package_backup_failed', ['operation' => $this->operationLabel($extra), 'message' => $error->getMessage()]);
            return new \WP_Error('shieldx_update_backup_failed', $error->getMessage());
        }
    }

    public function beforeTranslationInstall($source, string $remoteSource, $upgrader, array $hookExtra)
    {
        if (!$upgrader instanceof \Language_Pack_Upgrader || $this->isError($source) || !$this->updateBackupEnabled()) {
            return $source;
        }
        try {
            $language = $hookExtra['language_update'] ?? null;
            if (!is_string($source) || !is_object($language) || ($language->type ?? '') !== ($hookExtra['language_update_type'] ?? null)) {
                throw new \RuntimeException('WordPress did not identify the selected language pack.');
            }
            $this->translationBackup = TranslationUpdateBackup::prepare($source, $remoteSource, $language);
            $this->recordTranslation('prepared', $this->translationBackup['id'], 'The affected language files were backed up.');
            return $source;
        } catch (NativeUpdateBackupPending $pending) {
            $this->recordTranslation('pending', $pending->restoreId, $pending->getMessage(), $pending->captureId);
            return new \WP_Error('shieldx_update_backup_pending', $pending->getMessage());
        } catch (\Throwable $error) {
            $this->settleTranslationBackup(false);
            $this->recordTranslation('failed', '', $error->getMessage());
            return new \WP_Error('shieldx_translation_backup_failed', $error->getMessage());
        }
    }

    public function afterPackageInstall($result, array $hookExtra)
    {
        if (isset($hookExtra['language_update'])) {
            $this->settleTranslationBackup(is_array($result));
        } elseif ($this->packageBackup !== null) {
            $this->settlePackageBackup(is_array($result));
        }
        $this->packageDownload = null;
        return $result;
    }

    private function settlePackageBackup(bool $completed): void
    {
        if ($this->packageBackup === null) {
            return;
        }
        $point = $this->packageBackup;
        $this->packageBackup = null;
        if (!empty($point['zip_capture'])) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Release the package scope after the native installer finishes.
            fclose($point['target_lock']);
            $state = self::state();
            $status = $completed ? 'zip_verifying' : 'zip_interrupted';
            $message = $completed ? 'The package change finished. Backup verification is queued.'
                : 'The package change did not finish. The full package ZIP is saved and backup verification is queued.';
            if (($state['restore_id'] ?? '') === $point['id']) {
                $this->record(array_replace($state, ['restore_status' => $status, 'restore_message' => $message,
                    'updated_at' => gmdate('c')]));
            }
            $this->log('update.package_backup', ['status' => $status, 'capture_id' => $point['id'], 'message' => $message]);
            return;
        }
        try {
            if ($completed) {
                PackageUpdateBackup::finish($point);
            }
            $message = $completed ? 'The scoped update file backup was verified.'
                : (isset($point['stream']) ? 'The update did not finish. The verified file backup remains available in Backup. Check the package after WordPress finishes its rollback.'
                    : 'The update did not finish. Verify the pending backup after WordPress has performed any native rollback.');
        } catch (\Throwable $error) {
            $completed = false;
            $message = $error->getMessage();
        } finally {
            if (!empty($point['remote'])) {
                NativeUpdateRemoteBackup::discardStage($point);
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the local handle once WordPress finishes the protected update.
            fclose($point['lock']);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the local handle once WordPress finishes the protected update.
            fclose($point['target_lock']);
            foreach ($point['component_locks'] ?? [] as $lock) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the local handle once WordPress finishes the protected update.
                fclose($lock);
            }
        }
        $status = $completed ? 'created' : (isset($point['stream']) ? 'interrupted' : 'verification_required');
        $state = self::state();
        if (($state['restore_id'] ?? '') === $point['id']) {
            $this->record(array_replace($state, ['restore_status' => $status, 'restore_message' => $message, 'updated_at' => gmdate('c')]));
        }
        $this->log('update.package_backup', ['status' => $status, 'restore_id' => $point['id'], 'message' => $message]);
    }

    private function settleTranslationBackup(bool $completed): void
    {
        if ($this->translationBackup === null) {
            return;
        }
        $backup = $this->translationBackup;
        $this->translationBackup = null;
        try {
            if ($completed) {
                TranslationUpdateBackup::finish($backup);
            } elseif (!isset($backup['stream'])) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the local handle once WordPress finishes the protected update.
                fclose($backup['lock']);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the local handle once WordPress finishes the protected update.
                fclose($backup['target_lock']);
                ScopedChangeBackup::verify($backup['id'], RestorePointManager::TRANSLATION_UPDATE);
            }
            $this->recordTranslation($completed ? 'created' : 'interrupted', $backup['id'], $completed
                ? 'The scoped language-pack backup was verified.'
                : 'The language-pack update did not finish. Its verified restore point is available in Backup.');
        } catch (\Throwable $error) {
            $this->recordTranslation('verification_required', $backup['id'], $error->getMessage());
        } finally {
            if (!empty($backup['remote'])) {
                NativeUpdateRemoteBackup::discardStage($backup);
            }
            foreach (['lock', 'target_lock'] as $key) {
                if (is_resource($backup[$key])) {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the local handle once WordPress finishes the protected update.
                    fclose($backup[$key]);
                }
            }
        }
    }

    private function recordTranslation(string $status, string $id, string $message, string $captureId = ''): void
    {
        $current = self::state();
        if (empty($current['active'])) {
            $this->record([
                'active' => false, 'operation' => 'update:translation',
                'restore_status' => $status, 'restore_id' => $id, 'capture_id' => $captureId, 'restore_message' => $message,
                'updated_at' => gmdate('c'),
            ]);
        }
        $this->log('update.translation_backup', ['status' => $status, 'restore_id' => $id, 'message' => $message]);
    }

    private function updateBackupEnabled(): bool
    {
        $value = function_exists('get_option') ? get_option(RestorePointSettings::OPTION_NAME, []) : [];
        return (new RestorePointSettings(is_array($value) ? $value : []))->enabled();
    }

    private function pluginBackupRequired(): bool
    {
        $value = function_exists('is_multisite') && is_multisite()
            ? get_blog_option(get_main_site_id(), self::PLUGIN_BACKUP_OPTION, '1')
            : get_option(self::PLUGIN_BACKUP_OPTION, '1');
        return (string) $value !== '0';
    }

    public function registerPluginUpdateButtons(): void
    {
        if (!current_user_can('update_plugins') || !$this->updateBackupEnabled()) {
            return;
        }
        add_action(is_network_admin() ? 'network_admin_notices' : 'admin_notices', [$this, 'showPluginBackupPolicy']);
        if (!$this->pluginBackupRequired()) {
            return;
        }
        $updates = get_site_transient('update_plugins');
        PluginUpdateProgress::enqueue($updates);
        foreach ((array) ($updates->response ?? []) as $plugin => $offer) {
            if (empty($offer->package) || empty($offer->new_version)) {
                continue;
            }
            add_action('in_plugin_update_message-' . $plugin, function () use ($plugin) {
                echo ' <a class="button button-small" href="' . esc_url($this->pluginBackupChoiceUrl($plugin)) . '">' . esc_html__('Update without SHIELD-X backup', 'xerotact-shield-x-security') . '</a>';
            });
        }
    }

    private function canManagePluginBackupPolicy(): bool
    {
        return current_user_can('update_plugins') && current_user_can(is_multisite() ? 'manage_network_options' : 'manage_options');
    }

    public function savePluginBackupPolicy(): void
    {
        if (!$this->canManagePluginBackupPolicy() || sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? '')) !== 'POST') {
            wp_die(esc_html__('You cannot change the plugin update backup setting.', 'xerotact-shield-x-security'), '', ['response' => 403]);
        }
        check_admin_referer('shieldx_save_plugin_backup_policy');
        $value = isset($_POST['require_plugin_backup']) ? '1' : '0';
        if (is_multisite()) {
            update_blog_option(get_main_site_id(), self::PLUGIN_BACKUP_OPTION, $value);
        } else {
            update_option(self::PLUGIN_BACKUP_OPTION, $value, false);
        }
        wp_safe_redirect((is_multisite() ? network_admin_url('plugins.php') : admin_url('plugins.php')) . '#shieldx-plugin-backup-policy');
        exit;
    }

    public function showPluginBackupPolicy(): void
    {
        if (!$this->canManagePluginBackupPolicy()) {
            return;
        }
        echo '<div class="notice notice-info" id="shieldx-plugin-backup-policy"><form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field('shieldx_save_plugin_backup_policy');
        echo '<input type="hidden" name="action" value="shieldx_save_plugin_backup_policy"><p><label><input type="checkbox" name="require_plugin_backup" value="1" '
            . checked($this->pluginBackupRequired(), true, false) . '> ' . esc_html__('Require a SHIELD-X backup before plugin updates', 'xerotact-shield-x-security')
            . '</label> <button type="submit" class="button button-small">' . esc_html__('Save setting', 'xerotact-shield-x-security') . '</button></p><p>'
            . esc_html__('Applies to manual updates, automatic plugin updates, and uploaded ZIP replacements.', 'xerotact-shield-x-security') . '</p></form></div>';
    }

    private function pluginBackupChoiceUrl(string $plugin): string
    {
        return add_query_arg([
            'shieldx_backup_choice' => $plugin,
            'shieldx_review_nonce' => wp_create_nonce('shieldx_review_backup_' . $plugin),
        ], self_admin_url('plugins.php')) . '#shieldx-plugin-backup-choice';
    }

    public function uploadBackupChoice(array $actions): array
    {
        if (empty($actions['overwrite_plugin']) || !$this->updateBackupEnabled() || !$this->pluginBackupRequired() || !current_user_can('upload_plugins') || !current_user_can('update_plugins')) {
            return $actions;
        }
        $button = new \WP_HTML_Tag_Processor($actions['overwrite_plugin']);
        if (!$button->next_tag('a')) {
            return $actions;
        }
        $url = (string) $button->get_attribute('href');
        wp_parse_str((string) wp_parse_url($url, PHP_URL_QUERY), $args);
        $id = absint($args['package'] ?? 0);
        if (!$id || ($args['overwrite'] ?? '') !== 'update-plugin') {
            return $actions;
        }
        $retry = add_query_arg('shieldx_skip_upload_backup', wp_create_nonce('shieldx_skip_upload_backup_' . $id), $url);
        $actions['shieldx_skip_upload_backup'] = '<details><summary>' . esc_html__('Replace without SHIELD-X backup', 'xerotact-shield-x-security')
            . '</summary><p>' . esc_html__('WordPress will replace this plugin using the uploaded ZIP without first creating a SHIELD-X file backup.', 'xerotact-shield-x-security')
            . '</p><a class="button" href="' . esc_url($retry) . '">' . esc_html__('Confirm replacement without backup', 'xerotact-shield-x-security') . '</a></details>';
        return $actions;
    }

    private function skipUploadedBackup(array $options): bool
    {
        if (($options['clear_destination'] ?? '') !== 'update-plugin' || !empty($_FILES)
            || !isset($_GET['package'], $_GET['shieldx_skip_upload_backup']) || !is_string($_GET['package']) || !is_string($_GET['shieldx_skip_upload_backup'])
            || !current_user_can('upload_plugins') || !current_user_can('update_plugins')) {
            return false;
        }
        $id = absint($_GET['package']);
        return $id > 0 && get_attached_file($id, true) === ($options['package'] ?? null)
            && wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['shieldx_skip_upload_backup'])), 'shieldx_skip_upload_backup_' . $id) !== false;
    }

    private function showPluginBackupChoice(): void
    {
        if (!current_user_can('update_plugins') || !isset($_GET['shieldx_backup_choice'], $_GET['shieldx_review_nonce'])
            || !is_string($_GET['shieldx_backup_choice']) || !is_string($_GET['shieldx_review_nonce'])) {
            return;
        }
        $plugin = sanitize_text_field(wp_unslash($_GET['shieldx_backup_choice']));
        if (!wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['shieldx_review_nonce'])), 'shieldx_review_backup_' . $plugin)) {
            return;
        }
        $updates = get_site_transient('update_plugins');
        $version = (string) ($updates->response[$plugin]->new_version ?? '');
        if ($version === '') {
            return;
        }
        $url = add_query_arg([
            'action' => 'update-selected',
            'plugins' => $plugin,
            '_wpnonce' => wp_create_nonce('bulk-update-plugins'),
            'shieldx_skip_backup' => wp_create_nonce('shieldx_skip_backup_' . $plugin . ':' . $version),
        ], self_admin_url('update.php'));
        echo '<div class="notice notice-warning" id="shieldx-plugin-backup-choice"><p><strong>';
        /* translators: 1: plugin name, 2: offered version. */
        printf(esc_html__('Update %1$s to %2$s without a SHIELD-X file backup?', 'xerotact-shield-x-security'), esc_html(get_plugins()[$plugin]['Name'] ?? $plugin), esc_html($version));
        echo '</strong></p><p>' . esc_html__('To keep the backup, wait for capture to finish and retry the normal update.', 'xerotact-shield-x-security') . '</p><p><a class="button" href="' . esc_url($url) . '">'
            . esc_html__('Continue without backup', 'xerotact-shield-x-security') . '</a> <a class="button" href="' . esc_url(self_admin_url('plugins.php')) . '">' . esc_html__('Cancel', 'xerotact-shield-x-security') . '</a></p></div>';
    }

    private function skipPluginBackup(array $extra): bool
    {
        if (($extra['type'] ?? '') !== 'plugin' || !in_array($extra['action'] ?? '', ['update', 'upgrade'], true)) {
            return false;
        }
        if (!$this->pluginBackupRequired()) {
            return true;
        }
        $nonce = isset($_GET['shieldx_skip_backup']) && is_string($_GET['shieldx_skip_backup'])
            ? sanitize_text_field(wp_unslash($_GET['shieldx_skip_backup'])) : '';
        if ($nonce === '' && wp_doing_ajax() && isset($_POST['shieldx_skip_backup']) && is_string($_POST['shieldx_skip_backup'])) {
            $nonce = sanitize_text_field(wp_unslash($_POST['shieldx_skip_backup']));
        }
        if (!isset($extra['plugin']) || !is_string($extra['plugin']) || $nonce === ''
            || !current_user_can('update_plugins')) {
            return false;
        }
        $plugin = $extra['plugin'];
        $updates = get_site_transient('update_plugins');
        $version = (string) ($updates->response[$plugin]->new_version ?? '');
        return $version !== '' && wp_verify_nonce($nonce, 'shieldx_skip_backup_' . $plugin . ':' . $version) !== false;
    }

    public function showUpdateBackupNotice(): void
    {
        if (!function_exists('current_user_can') || !function_exists('get_current_screen')
            || (!current_user_can('update_plugins') && !current_user_can('update_themes') && !current_user_can('update_core'))) {
            return;
        }
        $screen = get_current_screen();
        if (!is_object($screen) || !in_array((string) ($screen->id ?? ''), ['plugins', 'plugins-network', 'themes', 'update-core', 'plugin-install', 'theme-install'], true)) {
            return;
        }
        $raw = function_exists('get_option') ? get_option(RestorePointSettings::OPTION_NAME, []) : [];
        if (!(new RestorePointSettings(is_array($raw) ? $raw : []))->enabled()) {
            echo '<div class="notice notice-warning"><p>' . esc_html__('Automatic restore points are disabled. SHIELD-X will skip the pre-update backup.', 'xerotact-shield-x-security') . '</p></div>';
            return;
        }
        if ($this->pluginBackupRequired()) {
            $this->showPluginBackupChoice();
        }
        if (in_array((string) $screen->id, ['plugins', 'themes', 'update-core'], true)) {
            echo '<div class="notice notice-info"><p>' . esc_html__('SHIELD-X pre-update file backups exclude database changes made by third-party plugins and themes.', 'xerotact-shield-x-security') . '</p></div>';
        }
        $pending = self::state();
        if (in_array($pending['restore_status'] ?? '', ['zip_verifying', 'zip_interrupted'], true)) {
            $captureId = (string) ($pending['restore_id'] ?? '');
            $capture = NativePackageCapture::fromWordPress()->status($captureId);
            if (NativePackageRestore::linkedPoint($captureId) !== '') {
                return;
            }
            if (($capture['status'] ?? '') === 'failed' || $capture === []) {
                echo '<div class="notice notice-warning"><p>' . esc_html__('SHIELD-X could not finish background verification of the plugin backup. Review the backup before attempting a restore.', 'xerotact-shield-x-security') . '</p></div>';
            } else {
                echo '<div class="notice notice-info"><p>' . esc_html__('The full plugin ZIP was saved. SHIELD-X is verifying its files in the background before making it available to restore.', 'xerotact-shield-x-security') . '</p></div>';
            }
            return;
        }
        if (($pending['restore_status'] ?? '') !== 'pending' || ($pending['operation'] ?? '') === 'update:core'
            || (!$this->pluginBackupRequired() && strpos((string) ($pending['operation'] ?? ''), 'update:plugin:') === 0)) {
            return;
        }
        $captureId = (string) ($pending['capture_id'] ?? '');
        $id = (string) ($pending['restore_id'] ?? '');
        $remoteRequired = BackupStorageSettings::fromWordPress()->usesGoogle();
        if ($id === '' && $captureId !== '' && $remoteRequired) {
            $id = NativePackageRestore::linkedPoint($captureId);
        }
        if ($remoteRequired && preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) === 1) {
            $mode = ($pending['operation'] ?? '') === 'update:translation'
                ? RestorePointManager::TRANSLATION_UPDATE : RestorePointManager::PACKAGE_UPDATE;
            $upload = SetupRestorePointUpload::fromWordPress($mode)->nativeUpdateStatus($id);
            $messages = [
                'completed' => __('SHIELD-X verified the required Google Drive backup. Retry the same update to continue.', 'xerotact-shield-x-security'),
                'paused' => __('The Google Drive backup paused. Retry the same update to resume the backup.', 'xerotact-shield-x-security'),
                'failed' => __('The required Google Drive backup failed. Review the backup before trying the update again.', 'xerotact-shield-x-security'),
            ];
            $running = ($upload['phase'] ?? '') === 'pack'
                ? __('SHIELD-X is preparing the encrypted package archive for Google Drive.', 'xerotact-shield-x-security')
                : __('SHIELD-X is preparing the required Google Drive backup. The update is waiting.', 'xerotact-shield-x-security');
            echo '<div class="notice notice-info"><p>' . esc_html($messages[$upload['status'] ?? ''] ?? $running) . '</p></div>';
        } elseif ($captureId !== '') {
            $capture = NativePackageCapture::fromWordPress()->status($captureId);
            $messages = [
                'completed' => $remoteRequired
                    ? __('The local package capture is verified. Retry this update to queue the required Google Drive copy.', 'xerotact-shield-x-security')
                    : __('SHIELD-X verified the package backup. Retry the same package to revalidate it and continue the update.', 'xerotact-shield-x-security'),
                'failed' => __('SHIELD-X could not capture the package backup. Review the failed update before retrying.', 'xerotact-shield-x-security'),
            ];
            echo '<div class="notice notice-info"><p>' . esc_html($messages[$capture['status'] ?? ''] ?? __('SHIELD-X is capturing the required package backup. The update is waiting.', 'xerotact-shield-x-security')) . '</p></div>';
        }
    }

    /**
     * @param mixed               $response
     * @param array<string,mixed> $hookExtra
     * @return mixed
     */
    public function beforeInstall($response, array $hookExtra)
    {
        if ($this->isError($response)) {
            return $response;
        }
        if (strtolower((string) ($hookExtra['type'] ?? '')) === 'core') {
            return $response;
        }
        $ownPackage = $this->packageDownload !== null && $this->packageDownload['raw'] === $hookExtra;
        $hookExtra = $ownPackage ? $this->packageDownload['extra'] : $this->normalizeInstallHook($hookExtra);
        $targetedExperiment = defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true;
        $operation = strtolower((string) ($hookExtra['action'] ?? ''));
        $isUpdate = $this->isUpdateOperation($hookExtra);
        if (!$isUpdate && (!$targetedExperiment || ($operation !== '' && !in_array($operation, ['install', 'update', 'upgrade'], true)))) {
            return $response;
        }
        $rawPolicy = function_exists('get_option') ? get_option(RestorePointSettings::OPTION_NAME, []) : [];
        $policy = new RestorePointSettings(is_array($rawPolicy) ? $rawPolicy : []);
        if (strtolower((string) ($hookExtra['type'] ?? '')) === 'translation') {
            if ($policy->enabled()) {
                $message = __('The updater did not provide a verified language-pack scope.', 'xerotact-shield-x-security');
                return class_exists('\WP_Error') ? new \WP_Error('shieldx_translation_scope_unavailable', $message) : false;
            }
            return $response;
        }
        if ($this->skipPluginBackup($hookExtra)) {
            return $this->coordinateInstall($response, $hookExtra, 'disabled', '',
                'An administrator chose to update this plugin without a SHIELD-X file backup.');
        }
        if (!$policy->enabled()) {
            return $isUpdate
                ? $this->coordinateInstall($response, $hookExtra, 'disabled', '',
                    'No automatic backup was made because restore points are disabled. Third-party database migrations are outside a file-only snapshot.')
                : $response;
        }
        if ($ownPackage) {
            return $response;
        }
        $message = __('SHIELD-X could not identify the verified update target and package. The change did not start.', 'xerotact-shield-x-security');
        return class_exists('\WP_Error') ? new \WP_Error('shieldx_update_target_unavailable', $message) : false;
    }

    private function coordinateInstall($response, array $hookExtra, string $restoreStatus, string $restoreId, string $restoreMessage)
    {
        $operation = $this->operationLabel($hookExtra);
        $state = self::state();
        if (!empty($hookExtra['bulk']) && $this->ownsSuspension($state) && ($state['operation'] ?? '') !== $operation) {
            // WordPress only emits process_complete after the last bulk item.
            $this->resume('bulk_item_complete', $hookExtra);
            $state = self::state();
        }
        if (!empty($state['active']) && !$this->ownsSuspension($state)) {
            $recovery = $this->recoverAbandonedUpdate($state);
            if ($recovery !== '') {
                return class_exists('\WP_Error') ? new \WP_Error('shieldx_lockdown_resume_failed', $recovery) : false;
            }
            $state = self::state();
        }
        if (!empty($state['active'])) {
            if (!$this->ownsSuspension($state) || ($state['operation'] ?? '') !== $operation) {
                $message = 'Another update is using SHIELD-X backup and Lockdown coordination. Retry after it finishes.';
                return class_exists('\WP_Error') ? new \WP_Error('shieldx_update_already_active', $message) : false;
            }
            return $response;
        }

        $this->log($restoreStatus === 'disabled' ? 'update.restore_point_skipped' : 'update.restore_point_prepared', [
            'operation' => $operation,
            'restore_id' => $restoreId,
        ]);

        $status = $this->lockdown->status();
        if (empty($status['enabled'])) {
            $this->record([
                'active' => false,
                'last_event' => 'skip_not_enabled',
                'operation' => $operation,
                'restore_id' => $restoreId,
                'restore_status' => $restoreStatus,
                'restore_message' => $restoreMessage,
                'updated_at' => gmdate('c'),
            ]);

            return $response;
        }

        $locked = $this->takeUpdateLock();
        if ($locked === false) {
            $message = 'Another update is using SHIELD-X backup and Lockdown coordination. Retry after it finishes.';
            return class_exists('\WP_Error') ? new \WP_Error('shieldx_update_already_active', $message) : false;
        }
        $owner = bin2hex(random_bytes(16));
        $token = $this->lockdown->suspend();
        $suspend = isset($token['suspend']) && is_array($token['suspend']) ? $token['suspend'] : ['ok' => true];
        if (empty($suspend['ok'])) {
            $this->releaseUpdateLock();
            $message = (string) ($suspend['message'] ?? 'SHIELD-X could not suspend Lockdown before the update.');
            $this->record([
                'active' => false,
                'last_event' => 'suspend_failed',
                'operation' => $operation,
                'token' => $token,
                'restore_id' => $restoreId,
                'restore_status' => $restoreStatus,
                'restore_message' => $restoreMessage,
                'message' => $message,
                'updated_at' => gmdate('c'),
            ]);
            $this->log('update.lockdown_suspend_failed', [
                'operation' => $operation,
                'message' => $message,
            ]);

            if (class_exists('\WP_Error')) {
                return new \WP_Error('shieldx_lockdown_suspend_failed', $message);
            }

            return false;
        }

        $this->suspensionOwner = !empty($token['enabled']) ? $owner : '';
        if ($this->suspensionOwner === '') {
            $this->releaseUpdateLock();
        }
        $this->record([
            'active' => $this->suspensionOwner !== '',
            'suspension_owner' => $this->suspensionOwner,
            'process_lock' => $this->updateLock !== null,
            'last_event' => $this->suspensionOwner !== '' ? 'suspended' : 'skip_not_needed',
            'operation' => $operation,
            'token' => $token,
            'restore_id' => $restoreId,
            'restore_status' => $restoreStatus,
            'restore_message' => $restoreMessage,
            'suspended_at' => gmdate('c'),
            'updated_at' => gmdate('c'),
        ]);
        $this->log('update.lockdown_suspended', ['operation' => $operation]);

        return $response;
    }

    /**
     * @param mixed               $response
     * @param array<string,mixed> $hookExtra
     * @param mixed               $result
     * @return mixed
     */
    public function afterInstall($response, array $hookExtra, $result)
    {
        $hookExtra = $this->normalizeInstallHook($hookExtra);
        if ($this->isError($result) || $this->isError($response)) {
            $this->resume('post_install_error', $hookExtra);

            return $response;
        }

        $this->invalidateUpdatedShieldXPluginCache($hookExtra, $result);

        return $response;
    }

    /**
     * @param mixed               $upgrader
     * @param array<string,mixed> $hookExtra
     */
    public function afterProcessComplete($upgrader, array $hookExtra): void
    {
        if ($upgrader instanceof \Language_Pack_Upgrader) {
            $this->settleTranslationBackup(false);
        }
        $this->resume('process_complete', $hookExtra);
    }

    /**
     * @param mixed $results
     */
    public function afterAutomaticUpdates($results): void
    {
        $this->resume('automatic_updates_complete', ['type' => 'automatic', 'action' => 'update']);
    }

    public function shutdownResume(): void
    {
        $this->settleTranslationBackup(false);
        $this->settlePackageBackup(false);
        $this->resume('shutdown_resume', ['type' => 'unknown', 'action' => 'update']);
    }

    /**
     * @return array<string,mixed>
     */
    public static function status(): array
    {
        $state = self::state();
        if (in_array($state['restore_status'] ?? '', ['zip_verifying', 'zip_interrupted'], true)) {
            $point = NativePackageRestore::linkedPoint((string) ($state['restore_id'] ?? ''));
            if ($point !== '') {
                $state['restore_id'] = $point;
                $state['restore_status'] = $state['restore_status'] === 'zip_verifying' ? 'created' : 'interrupted';
                $state['restore_message'] = 'The full plugin backup was verified and is available in Backup.';
            }
        }
        return array_merge([
            'active' => false,
            'last_event' => '',
            'operation' => '',
            'suspended_at' => '',
            'resumed_at' => '',
            'resume_status' => '',
            'message' => '',
            'restore_id' => '',
            'restore_status' => '',
            'restore_message' => '',
            'rollback_at' => '',
            'updated_at' => '',
        ], $state);
    }

    /**
     * @param array<string,mixed> $hookExtra
     */
    private function resume(string $event, array $hookExtra): void
    {
        if ($this->suspensionOwner === '') {
            return;
        }
        $state = self::state();
        if (!$this->ownsSuspension($state) || empty($state['token']) || !is_array($state['token'])
            || ($event === 'post_install_error' && ($state['operation'] ?? '') !== $this->operationLabel($hookExtra))) {
            return;
        }

        $result = $this->lockdown->resume($state['token']);
        $this->suspensionOwner = '';
        $this->releaseUpdateLock();
        $this->record([
            'active' => false,
            'last_event' => $event,
            'operation' => (string) ($state['operation'] ?? $this->operationLabel($hookExtra)),
            'suspended_at' => (string) ($state['suspended_at'] ?? ''),
            'resumed_at' => gmdate('c'),
            'resume_status' => (string) ($result['status'] ?? ''),
            'message' => (string) ($result['message'] ?? ''),
            'restore_id' => (string) ($state['restore_id'] ?? ''),
            'restore_status' => (string) ($state['restore_status'] ?? ''),
            'restore_message' => (string) ($state['restore_message'] ?? ''),
            'rollback_at' => (string) ($state['rollback_at'] ?? ''),
            'updated_at' => gmdate('c'),
        ]);
        $this->log('update.lockdown_resumed', [
            'event' => $event,
            'operation' => (string) ($state['operation'] ?? ''),
            'status' => (string) ($result['status'] ?? ''),
            'ok' => !empty($result['ok']),
        ]);
    }

    /**
     * A killed PHP process leaves its marker behind. Clear it only when it is old and no process holds its lock.
     * @param array<string,mixed> $state
     * @return string Empty, or why Lockdown could not be restored first.
     */
    private function recoverAbandonedUpdate(array $state): string
    {
        $time = max((int) strtotime((string) ($state['suspended_at'] ?? '')), (int) strtotime((string) ($state['updated_at'] ?? '')));
        // Markers without a process lock can only be judged by age.
        $wait = !empty($state['process_lock']) ? 3600 : 86400;
        if ($this->updateLock !== null || $time <= 0 || time() - $time < $wait) {
            return '';
        }
        $locked = $this->takeUpdateLock();
        // A lock that this user cannot open says nothing, so then only a full day without a known holder counts.
        if ($locked === false || ($locked === null && !empty($state['process_lock']) && (time() - $time < 86400 || $this->updateLockHasHolder()))) {
            return '';
        }
        try {
            $current = self::state();
            if (empty($current['active']) || ($current['suspension_owner'] ?? '') !== ($state['suspension_owner'] ?? '')) {
                return '';
            }
            $lockdown = $this->lockdown->status();
            // The current settings decide. An administrator may have changed or turned off Lockdown since then.
            if (!empty($lockdown['suspended']) && empty($lockdown['killswitch_active']) && !empty($lockdown['settings']['enabled'])) {
                $result = $this->lockdown->resume(['enabled' => true]);
                if (empty($result['ok'])) {
                    return 'An earlier update stopped before it finished and SHIELD-X could not turn Lockdown back on. '
                        . (string) ($result['message'] ?? '');
                }
            }
            $this->record(array_diff_key(array_replace($current, [
                'active' => false,
                'last_event' => 'abandoned_update_recovered',
                'resumed_at' => gmdate('c'),
                'updated_at' => gmdate('c'),
            ]), ['token' => true, 'suspension_owner' => true, 'process_lock' => true]));
            $this->log('update.abandoned_recovered', ['operation' => (string) ($current['operation'] ?? '')]);
        } finally {
            $this->releaseUpdateLock();
        }

        return '';
    }

    /** @return bool|null True when held, false when another process holds it, null when it cannot be used here. */
    private function takeUpdateLock(): ?bool
    {
        if ($this->updateLock !== null) {
            return true;
        }
        $path = $this->updateLockPath();
        if ($path === '' || is_link($path) || !is_dir(dirname($path))) {
            return null;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- A local advisory lock shows whether the updating process is still alive.
        $handle = @fopen($path, 'c');
        if (is_resource($handle)) {
            // An update can run as another system user, such as root from the command line. Each user must be able to test the empty lock file.
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Only the local lock file changes. It holds no data.
            @chmod($path, 0644);
        } elseif (is_file($path)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Reading is enough to test a lock file of another system user.
            $handle = @fopen($path, 'r');
        }
        if (!is_resource($handle)) {
            return null;
        }
        $busy = 0;
        if (!flock($handle, LOCK_EX | LOCK_NB, $busy)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the unused lock handle.
            fclose($handle);
            return $busy ? false : null;
        }
        $this->updateLock = $handle;

        return true;
    }

    private function updateLockPath(): string
    {
        try {
            return dirname($this->lockdown->manifestPath(true)) . '/update.lock';
        } catch (\Throwable $error) {
            return '';
        }
    }

    /** Linux lists every held lock by file number, also for files that this user cannot open. */
    private function updateLockHasHolder(): bool
    {
        $path = $this->updateLockPath();
        $inode = $path === '' ? false : @fileinode($path);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reads the local list of held locks.
        $locks = $inode ? @file_get_contents('/proc/locks') : false;

        return is_string($locks) && preg_match('~\sFLOCK\s.*:' . $inode . '\s~', $locks) === 1;
    }

    private function releaseUpdateLock(): void
    {
        if ($this->updateLock !== null) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closing the handle releases the lock.
            fclose($this->updateLock);
            $this->updateLock = null;
        }
    }

    /** @param array<string,mixed> $state */
    private function ownsSuspension(array $state): bool
    {
        return !empty($state['active']) && $this->suspensionOwner !== ''
            && ($state['suspension_owner'] ?? '') === $this->suspensionOwner;
    }

    /** WordPress's individual bulk-install hooks omit type and action. */
    private function normalizeInstallHook(array $hookExtra): array
    {
        if (array_key_exists('type', $hookExtra) || array_key_exists('action', $hookExtra)
            || (isset($hookExtra['plugin']) === isset($hookExtra['theme']))) {
            return $hookExtra;
        }

        return $hookExtra + ['type' => isset($hookExtra['plugin']) ? 'plugin' : 'theme', 'action' => 'update', 'bulk' => true];
    }

    /**
     * @param array<string,mixed> $hookExtra
     */
    private function isUpdateOperation(array $hookExtra): bool
    {
        $type = strtolower((string) ($hookExtra['type'] ?? ''));
        $action = strtolower((string) ($hookExtra['action'] ?? ''));

        return in_array($type, ['plugin', 'theme', 'core', 'translation'], true)
            && in_array($action, ['install', 'update', 'upgrade'], true);
    }

    /**
     * @param array<string,mixed> $hookExtra
     * @param mixed               $result
     */
    private function invalidateUpdatedShieldXPluginCache(array $hookExtra, $result): int
    {
        if (!$this->isShieldXPluginOperation($hookExtra)) {
            return 0;
        }

        $invalidated = 0;
        $targetFound = false;
        foreach ($this->updatedPluginDirectories($hookExtra, $result) as $directory) {
            $targetFound = true;
            $invalidated += RuntimeCacheInvalidator::invalidateDirectory($directory);
        }

        if (!$targetFound) {
            return 0;
        }

        RequestCache::clear();
        RuntimeCacheInvalidator::clearPluginUpdateCache();
        $this->log('update.runtime_cache_invalidated', [
            'operation' => $this->operationLabel($hookExtra),
            'php_files' => $invalidated,
        ]);

        return $invalidated;
    }

    /**
     * @param array<string,mixed> $hookExtra
     */
    private function isShieldXPluginOperation(array $hookExtra): bool
    {
        return strtolower((string) ($hookExtra['type'] ?? '')) === 'plugin'
            && $this->shieldXPluginDirectoryNames($hookExtra) !== [];
    }

    /**
     * @param array<string,mixed> $hookExtra
     * @param mixed               $result
     * @return array<int,string>
     */
    private function updatedPluginDirectories(array $hookExtra, $result): array
    {
        $directoryNames = $this->shieldXPluginDirectoryNames($hookExtra);
        if ($directoryNames === []) {
            return [];
        }

        $candidates = [];
        if (is_array($result) && isset($result['destination']) && is_scalar($result['destination'])) {
            $candidates[] = (string) $result['destination'];
        }
        if (isset($hookExtra['destination']) && is_scalar($hookExtra['destination'])) {
            $candidates[] = (string) $hookExtra['destination'];
        }

        if ($candidates === [] && $this->isShieldXCorePluginOperation($hookExtra) && defined('SHIELDX_PLUGIN_DIR') && is_string(SHIELDX_PLUGIN_DIR)) {
            $candidates[] = (string) SHIELDX_PLUGIN_DIR;
        }

        $directories = [];
        foreach ($candidates as $directory) {
            $directory = rtrim($directory, '/\\');
            if ($directory === '' || !in_array(strtolower(basename($directory)), $directoryNames, true) || !is_dir($directory) || is_link($directory)) {
                continue;
            }
            $directories[$directory] = $directory;
        }

        return array_values($directories);
    }

    /**
     * @param array<string,mixed> $hookExtra
     * @return array<int,string>
     */
    private function shieldXPluginDirectoryNames(array $hookExtra): array
    {
        $names = [];
        $coreBasename = defined('SHIELDX_PLUGIN_BASENAME') ? strtolower((string) SHIELDX_PLUGIN_BASENAME) : '';
        foreach (['plugin', 'plugins'] as $key) {
            $value = $hookExtra[$key] ?? [];
            $plugins = is_array($value) ? $value : [$value];
            foreach ($plugins as $plugin) {
                if (!is_scalar($plugin)) {
                    continue;
                }

                $plugin = strtolower(str_replace('\\', '/', trim((string) $plugin)));
                $directory = dirname($plugin);
                $isCore = $plugin === $coreBasename || strpos($plugin, 'xerotact-shield-x-security/') === 0;
                $isExtensions = strpos($plugin, 'xerotact-shield-x-extensions/') === 0;
                if ($directory !== '.' && $directory !== '' && ($isCore || $isExtensions)) {
                    $names[strtolower(basename($directory))] = strtolower(basename($directory));
                }
            }
        }

        return array_values($names);
    }

    /**
     * @param array<string,mixed> $hookExtra
     */
    private function isShieldXCorePluginOperation(array $hookExtra): bool
    {
        $coreBasename = defined('SHIELDX_PLUGIN_BASENAME') ? strtolower((string) SHIELDX_PLUGIN_BASENAME) : '';
        foreach (['plugin', 'plugins'] as $key) {
            $value = $hookExtra[$key] ?? [];
            $plugins = is_array($value) ? $value : [$value];
            foreach ($plugins as $plugin) {
                if (!is_scalar($plugin)) {
                    continue;
                }

                $plugin = strtolower(str_replace('\\', '/', trim((string) $plugin)));
                if ($plugin !== '' && ($plugin === $coreBasename || strpos($plugin, 'xerotact-shield-x-security/') === 0)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $hookExtra
     */
    private function operationLabel(array $hookExtra): string
    {
        $type = strtolower((string) ($hookExtra['type'] ?? 'unknown'));
        $action = strtolower((string) ($hookExtra['action'] ?? 'update'));
        $items = [];

        foreach (['plugin', 'plugins', 'theme', 'themes'] as $key) {
            if (isset($hookExtra[$key])) {
                $value = $hookExtra[$key];
                if (is_array($value)) {
                    $items = array_merge($items, array_map('strval', $value));
                } elseif (is_scalar($value)) {
                    $items[] = (string) $value;
                }
            }
        }

        return trim($action . ':' . $type . (!empty($items) ? ':' . implode(',', array_unique($items)) : ''));
    }

    /**
     * @param mixed $value
     */
    private function isError($value): bool
    {
        if (function_exists('is_wp_error') && is_wp_error($value)) {
            return true;
        }

        return $value === false;
    }

    /**
     * @return array<string,mixed>
     */
    private static function state(): array
    {
        if (!function_exists('get_option')) {
            return [];
        }

        $state = get_option(self::OPTION_NAME, []);

        return is_array($state) ? $state : [];
    }

    /**
     * @param array<string,mixed> $state
     */
    private function record(array $state): void
    {
        if (function_exists('update_option')) {
            update_option(self::OPTION_NAME, $state, false);
        }
    }

    /**
     * @param array<string,mixed> $context
     */
    private function log(string $event, array $context): void
    {
        if ($this->logger) {
            $this->logger->info($event, $context);
        }
    }
}
