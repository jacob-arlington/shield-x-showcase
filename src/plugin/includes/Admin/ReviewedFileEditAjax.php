<?php

declare(strict_types=1);

namespace ShieldX\Admin;

defined('ABSPATH') || exit;

use ShieldX\Maintenance\TargetedFileMetadataCapabilities;
use ShieldX\Maintenance\TargetedFileCatalog;
use ShieldX\Maintenance\TargetedFileSnapshot;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Storage\FileStorage;
use ShieldX\Support\WordPressPaths;

/** Experimental reviewed-file job endpoint. The production readiness gate is closed. */
final class ReviewedFileEditAjax
{
    public static function ready(): bool
    {
        // A configured provider alone is not proof of its implementation or host privileges.
        return false;
    }

    public static function handle(): void
    {
        if (!function_exists('current_user_can') || !current_user_can('manage_options') || !current_user_can('edit_plugins')
            || !function_exists('check_ajax_referer') || !check_ajax_referer('shieldx_reviewed_file_job', 'nonce', false)) {
            wp_send_json_error(['message' => 'The reviewed file request is not authorized.'], 403);
            return;
        }
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true || !self::ready()) {
            wp_send_json_error(['message' => 'The targeted reviewed-file workflow is not available on this server.'], 503);
            return;
        }
        try {
            $userId = (int) get_current_user_id();
            $root = WordPressPaths::root();
            $store = FileStorage::fromWordPress();
            $catalog = TargetedFileCatalog::fromWordPress();
            $snapshot = new TargetedFileSnapshot($store, $root, (string) wp_salt('auth'), null, $catalog);
            $action = self::input('job_action');
            $id = self::input('job_id');
            if ($action === 'start') {
                $relative = self::input('path');
                self::requireReviewedPluginFile($root, $relative);
                $bytes = self::number('bytes');
                $result = $snapshot->startReviewedEdit($relative, $userId, self::input('expected_hash'), self::input('desired_hash'), $bytes);
            } elseif ($action === 'capture') {
                $catalog->requireRegistered($id);
                $result = $snapshot->stepReviewedCapture($id, $userId);
            } elseif ($action === 'status') {
                $catalog->requireRegistered($id);
                $result = $snapshot->reviewedStatus($id, $userId);
            } elseif ($action === 'upload') {
                $catalog->requireRegistered($id);
                $encoded = self::input('block');
                if (strlen($encoded) > 349528 || !is_string($chunk = base64_decode($encoded, true))) {
                    throw new \RuntimeException('The reviewed file block is invalid.');
                }
                $result = $snapshot->appendReviewedContent($id, $userId, self::number('offset'), $chunk);
            } elseif ($action === 'apply' || $action === 'restore') {
                $catalog->requireRegistered($id);
                if ($action === 'apply') {
                    $binding = $snapshot->reviewedAiBinding($id, $userId);
                    $jobStatus = $snapshot->reviewedStatus($id, $userId);
                    $reconciling = in_array($jobStatus['operation_status'] ?? '', ['publishing', 'committed', 'aborted'], true);
                    $needsReview = ($jobStatus['operation_status'] ?? '') === '' || ($jobStatus['operation_phase'] ?? '') === 'ready';
                    if ($binding !== null && !$reconciling && $needsReview && (!function_exists('apply_filters')
                        || apply_filters('shieldx_validate_reviewed_ai_file', false, $binding) !== true)) {
                        throw new \RuntimeException('The AI review or its current finding changed.');
                    }
                }
                $provider = TargetedFileMetadataCapabilities::fromWordPress();
                $metadata = static function (string $path, array $stat) use ($provider): bool {
                    return !empty($provider->inspect($path)['available']);
                };
                $fence = TargetedMutationFence::fromWordPress();
                $result = $action === 'apply'
                    ? $snapshot->stepReviewedChange($id, $userId, $fence, null, $metadata)
                    : $snapshot->stepReviewedRestore($id, $userId, $fence, null, $metadata);
            } else {
                throw new \RuntimeException('The reviewed file action is invalid.');
            }
            wp_send_json_success($result);
        } catch (\Throwable $error) {
            wp_send_json_error(['message' => 'The reviewed file job could not proceed. Review its backup and current file before retrying.'], 409);
        }
    }

    /** Start a job only after the AI add-on has independently validated its review. */
    public static function startReviewedAi(array $binding, int $bytes, int $userId): array
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true || !self::ready()
            || !current_user_can('manage_options') || !current_user_can('edit_plugins') || $userId !== (int) get_current_user_id()) {
            throw new \RuntimeException('The reviewed file workflow is unavailable.');
        }
        $root = WordPressPaths::root();
        $path = (string) ($binding['path'] ?? '');
        self::requireReviewedPluginFile($root, $path);
        $catalog = TargetedFileCatalog::fromWordPress();
        $snapshot = new TargetedFileSnapshot(FileStorage::fromWordPress(), $root, (string) wp_salt('auth'), null, $catalog);
        $result = $snapshot->startReviewedEdit($path, $userId, (string) ($binding['file_hash'] ?? ''), (string) ($binding['candidate_hash'] ?? ''), $bytes);
        if (isset($result['id'])) {
            $snapshot->bindReviewedAi($result['id'], $userId, $binding);
        }
        return $result;
    }

    private static function input(string $name): string
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput -- The caller verifies the nonce first. The helper unslashes the string below before strict ID, path, hash, offset or base64 validation.
        $value = $_POST[$name] ?? '';
        return is_string($value) ? (function_exists('wp_unslash') ? (string) wp_unslash($value) : $value) : '';
    }

    private static function number(string $name): int
    {
        $value = self::input($name);
        if (preg_match('/^(0|[1-9][0-9]{0,9})$/D', $value) !== 1) {
            throw new \RuntimeException('The reviewed file offset is invalid.');
        }
        return (int) $value;
    }

    private static function requireReviewedPluginFile(string $root, string $relative): void
    {
        if (!defined('WP_PLUGIN_DIR') || $relative === '' || strpos($relative, '\\') !== false || $relative[0] === '/'
            || strpos($relative, "\0") !== false || preg_match('~(^|/)\.\.?(/|$)~', $relative)) {
            throw new \RuntimeException('The reviewed plugin file path is invalid.');
        }
        $pluginRoot = realpath((string) WP_PLUGIN_DIR);
        $target = realpath(rtrim($root, '/\\') . '/' . $relative);
        if (!is_string($pluginRoot) || !is_string($target) || !is_file($target)
            || strpos(str_replace('\\', '/', $target) . '/', rtrim(str_replace('\\', '/', $pluginRoot), '/') . '/') !== 0) {
            throw new \RuntimeException('The reviewed file is outside the plugin directory.');
        }
    }
}
