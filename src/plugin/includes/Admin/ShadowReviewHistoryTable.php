<?php

declare(strict_types=1);

namespace ShieldX\Admin;

use ShieldX\Maintenance\BackupStorageManager;
use ShieldX\Maintenance\RestorePointManager;
use ShieldX\Maintenance\ShadowReviewHistory;
use ShieldX\Storage\FileStorage;

defined('ABSPATH') || exit;

final class ShadowReviewHistoryTable
{
    public static function render(string $search): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        $entries = ShadowReviewHistory::recent();
        if (!$entries) {
            return;
        }
        $actions = [
            'approval' => __('Approval', 'xerotact-shield-x-security'),
            'deletion' => __('Deletion acknowledged', 'xerotact-shield-x-security'),
            'rescan' => __('Rescan', 'xerotact-shield-x-security'),
            'retry' => __('Retry', 'xerotact-shield-x-security'),
            'restore' => __('Restore', 'xerotact-shield-x-security'),
        ];
        $rows = [];
        $names = [];
        $catalog = null;
        $storage = null;
        $directory = '';
        foreach ($entries as $entry) {
            $actor = (int) ($entry['actor'] ?? 0);
            if (!isset($actions[$entry['action'] ?? '']) || !$actor) {
                continue;
            }
            if (!isset($names[$actor])) {
                $user = get_userdata($actor);
                $names[$actor] = $user ? $user->user_login : '#' . $actor;
            }
            $entry['name'] = $names[$actor];
            $entry['label'] = $actions[$entry['action']];
            $entry['result'] = $entry['stopped'] ? __('Stopped', 'xerotact-shield-x-security')
                : ($entry['failed'] ? __('Needs review', 'xerotact-shield-x-security') : __('Completed', 'xerotact-shield-x-security'));
            $entry['date'] = wp_date('Y-m-d H:i:s', $entry['time']);
            $text = implode(' ', [$entry['name'], $entry['label'], $entry['result'], $entry['date'], $entry['path'], $entry['scan'], $entry['point']]);
            if ($search === '' || stripos($text, $search) !== false) {
                if ($entry['point'] !== '') {
                    // Use the local inventory only. Opening history must never cause a remote download.
                    if ($catalog === null) {
                        $catalog = array_fill_keys(BackupStorageManager::fromWordPress()->catalogedRestorePointIds(), true);
                        $storage = FileStorage::fromWordPress();
                        $directory = RestorePointManager::fromWordPress()->restoreDirectory();
                    }
                    $id = $entry['point'];
                    $entry['available'] = preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id)
                        && (isset($catalog[$id]) || is_file($storage->restoreManifest($directory . '/' . $id)));
                }
                $rows[] = $entry;
            }
        }
        ?>
        <details class="shieldx-shadow-session-review" data-shieldx-review-history <?php if ($search !== '') : ?>open<?php endif; ?>>
            <summary><span><?php echo esc_html__('Review history', 'xerotact-shield-x-security'); ?></span>
                <?php /* translators: %d is the maximum number of recent review actions retained. */ ?>
                <small><?php echo esc_html(sprintf(__('Latest %d actions', 'xerotact-shield-x-security'), ShadowReviewHistory::LIMIT)); ?></small>
            </summary>
            <form method="get" action="<?php echo esc_url(admin_url('admin.php') . '#shieldx-file-shadow-copies'); ?>">
                <input type="hidden" name="page" value="shield-x-backup">
                <label><?php echo esc_html__('Administrator, action, date, file or session', 'xerotact-shield-x-security'); ?>
                    <input type="search" name="shieldx_history_search" maxlength="180" value="<?php echo esc_attr($search); ?>">
                </label>
                <button class="button" type="submit"><?php echo esc_html__('Search history', 'xerotact-shield-x-security'); ?></button>
                <?php if ($search !== '') : ?>
                    <a class="button" href="<?php echo esc_url(admin_url('admin.php?page=shield-x-backup#shieldx-file-shadow-copies')); ?>"><?php echo esc_html__('Clear search', 'xerotact-shield-x-security'); ?></a>
                <?php endif; ?>
            </form>
            <?php if (!$rows) : ?>
                <p><?php echo esc_html__('No matching review actions.', 'xerotact-shield-x-security'); ?></p>
            <?php else : ?>
                <div style="overflow-x:auto">
                    <table class="widefat striped">
                        <thead><tr>
                            <th><?php echo esc_html__('Date and administrator', 'xerotact-shield-x-security'); ?></th>
                            <th><?php echo esc_html__('Action', 'xerotact-shield-x-security'); ?></th>
                            <th><?php echo esc_html__('Result', 'xerotact-shield-x-security'); ?></th>
                            <th><?php echo esc_html__('Session or file', 'xerotact-shield-x-security'); ?></th>
                            <th><?php echo esc_html__('Restore point', 'xerotact-shield-x-security'); ?></th>
                        </tr></thead>
                        <tbody>
                        <?php foreach ($rows as $row) : ?>
                            <tr>
                                <td><?php echo esc_html($row['date']); ?><br><?php echo esc_html($row['name']); ?></td>
                                <td><?php echo esc_html($row['label']); ?></td>
                                <td><?php echo esc_html($row['result']); ?><br>
                                    <?php /* translators: 1: completed operations, 2: operations needing attention. */ ?>
                                    <?php echo esc_html(sprintf(__('%1$d completed · %2$d skipped or failed', 'xerotact-shield-x-security'), $row['done'], $row['failed'])); ?>
                                </td>
                                <td>
                                    <?php if ($row['scan'] !== '') : ?>
                                        <?php $query = ['page' => 'shield-x-backup', 'shieldx_shadow_scan' => $row['scan'], 'shieldx_shadow_scanned' => '1']; ?>
                                        <?php if ($row['actor'] === get_current_user_id() && $row['job'] !== '') { $query['shieldx_rate_save'] = $row['job']; } ?>
                                        <a href="<?php echo esc_url(add_query_arg($query, admin_url('admin.php')) . '#shieldx-file-shadow-copies'); ?>"><?php echo esc_html($row['scan']); ?></a>
                                    <?php endif; ?>
                                    <?php echo esc_html($row['path']); ?>
                                </td>
                                <td>
                                    <?php if (!empty($row['available'])) : ?>
                                        <a href="<?php echo esc_url(add_query_arg(['page' => 'shield-x-backup-restore', 'shieldx_restore_view' => $row['point']], admin_url('admin.php'))); ?>"><?php echo esc_html($row['point']); ?></a>
                                    <?php elseif ($row['point'] !== '') : ?>
                                        <?php echo esc_html__('Unavailable. This restore point may have expired or been deleted.', 'xerotact-shield-x-security'); ?>
                                    <?php else : ?>
                                        &mdash;
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </details>
        <?php
    }
}
