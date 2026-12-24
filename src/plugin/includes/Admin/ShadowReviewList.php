<?php

declare(strict_types=1);

namespace ShieldX\Admin;

use ShieldX\Core\AddonPackageVerifier;
use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Maintenance\RemoteSettingsSave;
use ShieldX\Scanner\PluginFileVerifier;
use ShieldX\Support\WordPressPaths;

defined('ABSPATH') || exit;

/** Build the same selection for display and approval from the current pending index. */
final class ShadowReviewList
{
    public const PAGE_SIZE = 100;

    public static function select(FileShadowCopyManager $manager, array $items, string $scanId, string $category, string $group, int $page, string $jobId): array
    {
        $counts = ['verified' => 0, 'outdated' => 0, 'mismatch' => 0, 'unverified' => 0, 'unexpected' => 0, 'deleted' => 0, 'failed' => 0];
        $groups = [];
        $matches = [];
        $report = $jobId !== '' ? RemoteSettingsSave::status($jobId, (int) get_current_user_id()) : [];
        if (($report['scan_id'] ?? '') !== $scanId || ($report['mode'] ?? '') !== RemoteSettingsSave::TRUST_BATCH) {
            $report = [];
            $jobId = '';
        }
        $plugins = null;
        $addons = null;
        foreach ($items as $item) {
            $path = $item['path'];
            $corePath = WordPressPaths::corePath($path);
            $state = $manager->reviewState($item);
            $item['review_state'] = $state;
            $reason = $report['review_results'][$path] ?? '';
            $plugin = preg_match('~^wp-content/plugins/([^/]+)(?:/|$)~D', $corePath, $match) ? $match[1] : '';
            $key = $plugin === '' ? 'other' : hash('sha256', $plugin);
            $bucket = 'unexpected';
            unset($item['signed_addon_hash'], $item['wordpress_package_hash']);
            if ($state === 'missing') {
                $bucket = 'deleted';
            } elseif ($state === 'outdated' || in_array($reason, ['outdated', 'changed_during_backup', 'missing', 'superseded'], true)) {
                $bucket = 'outdated';
                $item['review_state'] = 'outdated';
            } elseif ($state !== 'available' || RemoteSettingsSave::retryableReviewReason($reason)) {
                $bucket = 'failed';
            } elseif ($plugin !== '') {
                $hash = $item['current_hash'];
                if (preg_match('~^(wp-content/plugins/xerotact-shield-x-extensions/addons/shieldx-[a-z0-9_-]+)/~D', $corePath, $addon)) {
                    $addons = $addons ?? AddonPackageVerifier::fromWordPress();
                    $file = WordPressPaths::root() . '/' . $path;
                    if ($addons->matchesScannedHash(substr($file, 0, strlen($addon[1]) - strlen($corePath)), $file, $hash)) {
                        $item['signed_addon_hash'] = $hash;
                        $bucket = 'verified';
                    } else {
                        $bucket = [
                            'package_file_hash_mismatch' => 'mismatch',
                            'package_file_not_signed' => 'unexpected',
                        ][$addons->lastError()] ?? 'unverified';
                    }
                } else {
                    $plugins = $plugins ?? PluginFileVerifier::fromWordPress();
                    $bucket = $plugins->reviewChecksum($path, $hash);
                    if ($bucket === 'verified') {
                        $item['wordpress_package_hash'] = $hash;
                    }
                }
            }
            if (!isset($groups[$key])) {
                $groups[$key] = ['name' => $plugin, 'count' => 0, 'verified' => 0];
            }
            ++$groups[$key]['count'];
            if ($bucket === 'verified') {
                ++$groups[$key]['verified'];
            }
            if ($group !== '' && $group !== $key) {
                continue;
            }
            ++$counts[$bucket];
            if ($category === '' || $category === $bucket) {
                $item['review_category'] = $bucket;
                $matches[] = $item;
            }
        }
        uasort($groups, static function (array $left, array $right): int {
            return strcasecmp($left['name'], $right['name']);
        });
        $pages = max(1, (int) ceil(count($matches) / self::PAGE_SIZE));
        $page = max(1, min($page, $pages));
        $visible = array_slice($matches, ($page - 1) * self::PAGE_SIZE, self::PAGE_SIZE);
        return compact('counts', 'groups', 'matches', 'visible', 'category', 'group', 'page', 'pages', 'scanId', 'jobId');
    }

    private static function url(array $selection, string $category, string $group, int $page = 1): string
    {
        $query = [
            'page' => 'shield-x-backup', 'shieldx_shadow_scan' => $selection['scanId'], 'shieldx_shadow_scanned' => '1',
            'shieldx_review_category' => $category, 'shieldx_review_group' => $group, 'shieldx_files_page' => $page,
            'shieldx_rate_save' => $selection['jobId'],
        ];
        return add_query_arg(array_filter($query), admin_url('admin.php')) . '#shieldx-file-shadow-copies';
    }

    public static function returnFilters(string $category, string $group, int $page): array
    {
        $filters = [];
        if (in_array($category, ['verified', 'outdated', 'mismatch', 'unverified', 'unexpected', 'deleted', 'failed'], true)) {
            $filters['shieldx_review_category'] = $category;
        }
        if ($group === 'other' || preg_match('/^[a-f0-9]{64}$/D', $group)) {
            $filters['shieldx_review_group'] = $group;
        }
        if ($page > 1) {
            $filters['shieldx_files_page'] = $page;
        }
        return $filters;
    }

    public static function fields(array $selection): void
    {
        ?>
        <input type="hidden" name="review_category" value="<?php echo esc_attr($selection['category']); ?>">
        <input type="hidden" name="review_group" value="<?php echo esc_attr($selection['group']); ?>">
        <input type="hidden" name="files_page" value="<?php echo esc_attr((string) $selection['page']); ?>">
        <input type="hidden" name="review_id" value="<?php echo esc_attr($selection['jobId']); ?>">
        <?php
    }

    public static function summary(array $selection): void
    {
        $categories = [
            '' => __('All files', 'xerotact-shield-x-security'),
            'verified' => __('Verified plugin files', 'xerotact-shield-x-security'),
            'outdated' => __('Outdated', 'xerotact-shield-x-security'),
            'mismatch' => __('Checksum mismatch', 'xerotact-shield-x-security'),
            'unverified' => __('Checksum unavailable', 'xerotact-shield-x-security'),
            'unexpected' => __('Unknown files', 'xerotact-shield-x-security'),
            'deleted' => __('Deleted', 'xerotact-shield-x-security'),
            'failed' => __('Failed', 'xerotact-shield-x-security'),
        ];
        $counts = $selection['counts'];
        $counts[''] = array_sum($counts);
        $group = $selection['group'];
        $groups = $selection['groups'];
        ?>
        <div class="shieldx-review-summary">
            <h4><?php echo esc_html__('Review summary', 'xerotact-shield-x-security'); ?></h4>
            <?php if (isset($groups[$group])) : ?>
                <p><strong><?php echo esc_html($groups[$group]['name'] ?: __('Other files', 'xerotact-shield-x-security')); ?></strong></p>
            <?php endif; ?>
            <nav aria-label="<?php echo esc_attr__('Filter by review status', 'xerotact-shield-x-security'); ?>">
                <?php foreach ($categories as $key => $label) : ?>
                    <a class="button button-small <?php echo $key === $selection['category'] ? 'button-primary' : 'button-secondary'; ?>" data-review-status="<?php echo esc_attr($key); ?>"
                       <?php if ($key === $selection['category']) : ?>aria-current="page"<?php endif; ?>
                       href="<?php echo esc_url(self::url($selection, $key, $group)); ?>"><?php echo esc_html($label . ' (' . $counts[$key] . ')'); ?></a>
                <?php endforeach; ?>
            </nav>
            <p class="description"><?php echo esc_html__('Verified hashes match a signed add-on or a prepared WordPress.org package. A mismatch means a known checksum differs. Unknown files have no matching package entry. Review before approval.', 'xerotact-shield-x-security'); ?></p>
            <?php if (count($groups) > 1 || !isset($groups['other']) || $group !== '') : ?>
                <details <?php if ($group !== '') : ?>open<?php endif; ?>>
                    <summary><?php echo esc_html__('Review by plugin', 'xerotact-shield-x-security'); ?></summary>
                    <ul>
                        <?php foreach ($groups as $key => $row) : ?>
                            <li>
                                <a href="<?php echo esc_url(self::url($selection, '', $key)); ?>"><?php echo esc_html($row['name'] ?: __('Other files', 'xerotact-shield-x-security')); ?></a>
                                <?php /* translators: 1: number of changed files, 2: matching package hashes. */ ?>
                                <span><?php echo esc_html(sprintf(__('%1$d pending · %2$d verified', 'xerotact-shield-x-security'), $row['count'], $row['verified'])); ?></span>
                            </li>
                        <?php endforeach; ?>
                    </ul>
                </details>
            <?php endif; ?>
            <?php if ($selection['category'] !== '' || $group !== '') : ?>
                <a href="<?php echo esc_url(self::url($selection, '', '')); ?>"><?php echo esc_html__('Clear review filters', 'xerotact-shield-x-security'); ?></a>
            <?php endif; ?>
        </div>
        <?php
    }

    public static function pagination(array $selection): void
    {
        $page = $selection['page'];
        $pages = $selection['pages'];
        if ($pages < 2) {
            return;
        }
        ?>
        <nav class="shieldx-review-pages" aria-label="<?php echo esc_attr__('Pending file pages', 'xerotact-shield-x-security'); ?>">
            <?php /* translators: 1: current page, 2: total pages, 3: matching pending files. */ ?>
            <span><?php echo esc_html(sprintf(__('Page %1$d of %2$d · %3$d files', 'xerotact-shield-x-security'), $page, $pages, count($selection['matches']))); ?></span>
            <?php foreach (array_unique([1, $page - 1, $page, $page + 1, $pages]) as $number) : ?>
                <?php if ($number > 0 && $number <= $pages) : ?>
                    <a class="button button-small <?php echo $page === $number ? 'button-primary' : 'button-secondary'; ?>" <?php if ($page === $number) : ?>aria-current="page"<?php endif; ?>
                       href="<?php echo esc_url(self::url($selection, $selection['category'], $selection['group'], $number)); ?>"><?php echo esc_html((string) $number); ?></a>
                <?php endif; ?>
            <?php endforeach; ?>
        </nav>
        <?php
    }
}
