<?php

declare(strict_types=1);

namespace ShieldX\Admin;

defined('ABSPATH') || exit;

final class ShadowReviewNotice
{
    public static function message(array $state): string
    {
        $counts = array_count_values($state['review_results'] ?? []);
        $unchanged = $counts['unchanged'] ?? 0;
        $missing = $counts['missing'] ?? 0;
        $acknowledged = $counts['acknowledged'] ?? 0;
        $outdated = ($counts['outdated'] ?? 0) + ($counts['changed_during_backup'] ?? 0) + ($counts['superseded'] ?? 0);
        $failed = max(0, $state['failed_count'] - $outdated - $missing);
        if ($state['status'] === 'running') {
            $capturing = empty($state['session_point']);
            $checked = $capturing ? (int) ($state['capture_cursor'] ?? 0) : $state['item'];
            $total = $state['target_count'] - ($capturing ? 0 : (int) ($state['capture_skipped'] ?? 0) + $unchanged);
            $errors = count($state['review_results'] ?? []) - $unchanged - $outdated - $missing - $acknowledged;
            $phase = $capturing ? __('Preparing backup', 'xerotact-shield-x-security') : __('Applying review', 'xerotact-shield-x-security');
            /* translators: 1: phase, 2: checked, 3: total, 4: accepted, 5: unchanged, 6: outdated, 7: missing, 8: failed. */
            return sprintf(__('%1$s %2$d of %3$d. Accepted %4$d. Unchanged %5$d. Outdated %6$d. Missing %7$d. Failed %8$d.', 'xerotact-shield-x-security'),
                $phase, $checked, $total, $state['done_count'] - ($state['applied_deletions'] ?? 0), $unchanged, $outdated, $missing + $acknowledged, $errors);
        }
        if (!empty($state['refresh_review'])) {
            /* translators: 1: files checked, 2: pending, 3: matching trusted files, 4: missing, 5: superseded, 6: errors. */
            return sprintf(__('Rescanned %1$d. Awaiting approval %2$d. Unchanged %3$d. Missing %4$d. Outdated %5$d. Failed %6$d. No files were accepted.', 'xerotact-shield-x-security'),
                $state['item'], ($counts['pending'] ?? 0) + ($counts['signed'] ?? 0) + ($counts['wordpress_package'] ?? 0), $unchanged, $missing, $outdated, $failed);
        }
        /* translators: 1: accepted, 2: unchanged, 3: outdated, 4: missing, 5: acknowledged deletions, 6: failed. */
        return sprintf(__('Shadow review finished. Accepted %1$d. Unchanged %2$d. Outdated %3$d. Missing %4$d (%5$d acknowledged). Failed %6$d.', 'xerotact-shield-x-security'),
            max(0, $state['done_count'] - $unchanged - $acknowledged), $unchanged, $outdated, $missing + $acknowledged, $acknowledged, $failed);
    }

    public static function details(string $id, array $state, int $page, array $selection = []): void
    {
        $results = $state['review_results'] ?? [];
        if (!$results) {
            return;
        }
        $labels = [
            'outdated' => __('Changed after scanning. Review the new contents before accepting.', 'xerotact-shield-x-security'),
            'changed_during_backup' => __('The file or its trusted copy changed during backup. Review again.', 'xerotact-shield-x-security'),
            'superseded' => __('The pending entry changed or moved to another scan. Open the latest review.', 'xerotact-shield-x-security'),
            'missing' => __('File missing. Check the deletion before acknowledging it.', 'xerotact-shield-x-security'),
            'acknowledged' => __('Deletion acknowledged. Previous hashes and recovery copies retained.', 'xerotact-shield-x-security'),
            'unavailable' => __('Cannot safely access the path. Check its parent folders and links.', 'xerotact-shield-x-security'),
            'unreadable' => __('Cannot read the file. Check its permissions.', 'xerotact-shield-x-security'),
            'invalid_hash' => __('Invalid scan hash. Rescan before approving.', 'xerotact-shield-x-security'),
            'unstable' => __('Could not verify a stable file. Retry after updates finish.', 'xerotact-shield-x-security'),
            'write_failed' => __('Could not save the trusted copy. Check storage and permissions.', 'xerotact-shield-x-security'),
            'unchanged' => __('Already matches the trusted state.', 'xerotact-shield-x-security'),
            'pending' => __('Rescanned. Review the difference before accepting.', 'xerotact-shield-x-security'),
            'signed' => __('Scanned hash matches a signed SHIELD-X add-on. Approval still required.', 'xerotact-shield-x-security'),
            'wordpress_package' => __('Scanned hash matches the prepared WordPress.org plugin package. Approval still required.', 'xerotact-shield-x-security'),
        ];
        $pages = (int) ceil(count($results) / 25);
        $page = min($pages, max(1, $page));
        $scanId = (string) ($state['scan_id'] ?? '');
        ?>
        <details class="shieldx-shadow-review-results" <?php if ($page > 1) : ?>open<?php endif; ?>>
            <summary><?php echo esc_html__('Review file details', 'xerotact-shield-x-security'); ?></summary>
            <ul>
                <?php foreach (array_slice($results, ($page - 1) * 25, 25, true) as $path => $reason) : ?>
                    <li><code><?php echo esc_html((string) $path); ?></code> <?php echo esc_html($labels[$reason] ?? $labels['unavailable']); ?></li>
                <?php endforeach; ?>
            </ul>
            <?php foreach ([$page - 1 => __('Previous files', 'xerotact-shield-x-security'), $page + 1 => __('Next files', 'xerotact-shield-x-security')] as $number => $label) : ?>
                <?php if ($number >= 1 && $number <= $pages) : ?>
                    <a class="button" href="<?php echo esc_url(add_query_arg(['page' => 'shield-x-backup', 'shieldx_rate_save' => $id,
                        'shieldx_shadow_scan' => $scanId, 'shieldx_review_page' => $number], admin_url('admin.php')) . '#shieldx-file-shadow-copies'); ?>"><?php echo esc_html($label); ?></a>
                <?php endif; ?>
            <?php endforeach; ?>
        </details>
        <?php
        if ($scanId !== '' && array_intersect($results, ['outdated', 'changed_during_backup'])) {
            self::refreshButton($scanId, $id, false, $selection);
        }
        if ($scanId !== '' && array_filter($results, [\ShieldX\Maintenance\RemoteSettingsSave::class, 'retryableReviewReason'])) {
            self::refreshButton($scanId, $id, true, $selection);
        }
    }

    public static function refreshButton(string $scanId, string $id = '', bool $retry = false, array $selection = []): void
    {
        ?>
        <form method="post" class="shieldx-inline-action-form" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
            <input type="hidden" name="action" value="shieldx_confirm_shadow_session">
            <input type="hidden" name="shadow_scan" value="<?php echo esc_attr($scanId); ?>">
            <input type="hidden" name="confirm_scope" value="<?php echo $retry ? 'retry' : 'rescan'; ?>">
            <?php ShadowReviewList::fields(['jobId' => $id] + $selection + ['category' => '', 'group' => '', 'page' => 1]); ?>
            <?php wp_nonce_field('shieldx_confirm_shadow_session'); ?>
            <button type="submit" class="button button-secondary button-small"><?php echo esc_html($retry
                ? __('Retry failed files', 'xerotact-shield-x-security') : ($id !== ''
                ? __('Rescan & Review', 'xerotact-shield-x-security')
                : __('Rescan pending files', 'xerotact-shield-x-security'))); ?></button>
        </form>
        <?php
    }
}
