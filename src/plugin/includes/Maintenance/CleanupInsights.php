<?php
namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

final class CleanupInsights
{
    /** Table statistics can lag. Missing measurements must never interrupt a cleanup or restore. */
    public static function allocatedBytes(CleanupInventory $inventory): ?int
    {
        global $wpdb;
        try {
            $rows = $inventory->rows('SELECT SUM(DATA_LENGTH + INDEX_LENGTH) bytes FROM information_schema.TABLES
                WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME LIKE %s', [$wpdb->esc_like($wpdb->prefix) . '%']);
            return isset($rows[0]['bytes']) ? (int) $rows[0]['bytes'] : null;
        } catch (\Throwable $error) {
            return null;
        }
    }

    private static function initial(CleanupInventory $inventory): array
    {
        global $wpdb;
        $db = $wpdb;
        $prefix = $db->prefix;
        $tables = $inventory->rows('SELECT TABLE_NAME name, TABLE_ROWS row_estimate, DATA_LENGTH data_bytes,
            INDEX_LENGTH index_bytes, DATA_FREE overhead FROM information_schema.TABLES
            WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME LIKE %s ORDER BY DATA_LENGTH+INDEX_LENGTH DESC',
            [$db->esc_like($prefix) . '%']);
        $names = [];
        $total = 0;
        foreach ($tables as &$table) {
            $prefixless = substr($table['name'], strlen($prefix));
            if (is_multisite() && preg_match('/^\d+_/', $prefixless)) {
                $table = null;
                continue;
            }
            $names[] = $table['name'];
            $table['owner'] = in_array($table['name'], $db->tables(), true) ? 'WordPress' : self::owner($prefixless);
            $total += (int) $table['data_bytes'] + (int) $table['index_bytes'];
        }
        unset($table);
        $tables = array_values(array_filter($tables));
        $autoload = ['items'=>0,'bytes'=>0];
        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Mirror the existing WordPress Site Health filter.
        $autoload['threshold'] = (int) apply_filters('site_status_autoloaded_options_size_limit', 800000);
        $sessions = in_array($prefix . 'woocommerce_sessions', $names, true) ? ['total'=>0,'expired'=>0,'active'=>0] : [];
        $actions = in_array($prefix . 'actionscheduler_actions', $names, true) ?
            array_fill_keys(['pending','failed','complete','canceled','in-progress'], 0) : [];
        $drafts = ['items'=>0,'bytes'=>0,'oldest'=>null];
        $largest = $counts = [];
        return compact('tables','total','autoload','largest','counts','drafts','sessions','actions');
    }

    /** Advance one indexed range. Do not filter for missing parents until after limiting source rows. */
    public static function advance(CleanupInventory $inventory, array &$s): ?array
    {
        global $wpdb;
        $db = $wpdb;
        if (empty($s['insight'])) {
            $s['insight'] = self::initial($inventory);
            $s['section'] = $s['cursor'] = $s['termCursor'] = 0;
        }
        $info = &$s['insight'];
        $sources = [
            'postmeta' => [$db->postmeta, 'post_id', $db->posts, 'ID', 'meta_id'],
            'commentmeta' => [$db->commentmeta, 'comment_id', $db->comments, 'comment_ID', 'meta_id'],
        ];
        if (!is_multisite()) {
            $sources['usermeta'] = [$db->usermeta, 'user_id', $db->users, 'ID', 'umeta_id'];
        }
        $sections = array_merge(array_keys($sources), ['terms','drafts','options','sessions','actions','layouts']);
        $key = $sections[$s['section']] ?? '';
        $after = $s['cursor'];
        if (!$key) {
            return $info;
        }
        if (isset($sources[$key])) {
            [$source,$field,$target,$id,$pk] = $sources[$key];
            $rows = $inventory->rows("SELECT s.$pk n, t.$id IS NULL missing FROM $source s LEFT JOIN $target t
                ON s.$field=t.$id WHERE s.$pk>%d ORDER BY s.$pk LIMIT 1000", [$after]);
            $info['counts'][$key] = ($info['counts'][$key] ?? 0) + array_sum(array_column($rows, 'missing'));
        } elseif ($key === 'terms') {
            $rows = $inventory->rows("SELECT r.object_id n,r.term_taxonomy_id term_id,p.ID IS NULL objects,
                t.term_taxonomy_id IS NULL taxonomies FROM $db->term_relationships r
                LEFT JOIN $db->posts p ON p.ID=r.object_id LEFT JOIN $db->term_taxonomy t ON t.term_taxonomy_id=r.term_taxonomy_id
                WHERE r.object_id>%d OR (r.object_id=%d AND r.term_taxonomy_id>%d)
                ORDER BY r.object_id,r.term_taxonomy_id LIMIT 1000", [$after,$after,$s['termCursor']]);
            foreach (['objects','taxonomies'] as $field) {
                $info['counts'][$field] = ($info['counts'][$field] ?? 0) + array_sum(array_column($rows, $field));
            }
            $s['termCursor'] = (int) (end($rows)['term_id'] ?? 0);
        } elseif ($key === 'drafts') {
            $rows = $inventory->rows("SELECT ID n,IF(post_type IN ('post','page') AND post_status IN ('draft','auto-draft')
                AND post_modified_gmt<%s,post_modified_gmt,NULL) stamp,OCTET_LENGTH(post_content) bytes
                FROM $db->posts WHERE ID>%d ORDER BY ID LIMIT 1000", [gmdate('Y-m-d H:i:s', $s['started'] - 30 * DAY_IN_SECONDS),$after]);
            foreach ($rows as $row) {
                if ($row['stamp']) {
                    $info['drafts']['items']++;
                    $info['drafts']['bytes'] += (int) $row['bytes'];
                    $info['drafts']['oldest'] = min($info['drafts']['oldest'] ?? $row['stamp'], $row['stamp']);
                }
            }
        } elseif ($key === 'options') {
            $values = function_exists('wp_autoload_values_to_autoload') ? wp_autoload_values_to_autoload() : ['yes'];
            $slots = implode(',', array_fill(0, count($values), '%s'));
            $rows = $inventory->rows("SELECT option_id n,IF(autoload IN ($slots),option_name,NULL) name,
                OCTET_LENGTH(option_value) bytes FROM $db->options WHERE option_id>%d ORDER BY option_id LIMIT 1000",
                array_merge($values, [$after]));
            foreach ($rows as $row) {
                if ($row['name'] === null) {
                    continue;
                }
                $info['autoload']['items']++;
                $info['autoload']['bytes'] += (int) $row['bytes'];
                $name = $row['name'];
                $info['largest'][] = ['bytes'=>$row['bytes'], 'owner'=>self::owner($name),
                    'name'=>preg_match('/pass|token|key|secret|auth|session|transient|@|[a-f0-9]{16}/i', $name) ?
                        __('Protected option', 'xerotact-shield-x-security') : $name];
            }
            usort($info['largest'], static function ($a,$b) { return $b['bytes'] <=> $a['bytes']; });
            $info['largest'] = array_slice($info['largest'], 0, 20);
        } elseif ($key === 'layouts') {
            // Only inspect metadata for supported documents in the current ID range.
            $rows = $inventory->rows("SELECT p.ID n, LEFT(p.post_title,200) title, p.post_type type,
                CASE WHEN p.post_type IN ('post','page','elementor_library')
                    AND p.post_status NOT IN ('trash','auto-draft')
                THEN (SELECT SUM(OCTET_LENGTH(m.meta_value)) FROM $db->postmeta m
                    WHERE m.post_id=p.ID AND m.meta_key='_elementor_data') END layout_bytes
                FROM $db->posts p WHERE p.ID>%d ORDER BY p.ID LIMIT 1000", [$after]);
            $info['layouts'] = $info['layouts'] ?? [];
            foreach ($rows as $row) {
                if (!$row['layout_bytes']) {
                    continue;
                }
                $info['layouts'][] = ['id'=>(int) $row['n'], 'title'=>wp_strip_all_tags($row['title']),
                    'type'=>$row['type'], 'bytes'=>(int) $row['layout_bytes']];
            }
            usort($info['layouts'], static function ($a, $b) {
                return ($b['bytes'] <=> $a['bytes']) ?: ($a['id'] <=> $b['id']);
            });
            $info['layouts'] = array_slice($info['layouts'], 0, 10);
        } elseif ($key === 'sessions' && $info['sessions']) {
            $rows = $inventory->rows("SELECT session_id n,session_expiry<%d expired FROM {$db->prefix}woocommerce_sessions
                WHERE session_id>%d ORDER BY session_id LIMIT 1000", [$s['started'],$after]);
            $info['sessions']['total'] += count($rows);
            $info['sessions']['expired'] += array_sum(array_column($rows,'expired'));
            $info['sessions']['active'] = $info['sessions']['total'] - $info['sessions']['expired'];
        } elseif ($key === 'actions' && $info['actions']) {
            $rows = $inventory->rows("SELECT action_id n,status FROM {$db->prefix}actionscheduler_actions
                WHERE action_id>%d ORDER BY action_id LIMIT 1000", [$after]);
            foreach ($rows as $row) {
                if (isset($info['actions'][$row['status']])) {
                    $info['actions'][$row['status']]++;
                }
            }
        } else {
            $rows = [];
        }
        if (count($rows) < 1000) {
            $s['section']++;
            $s['cursor'] = 0;
        } else {
            $s['cursor'] = (int) end($rows)['n'];
        }
        return null;
    }

    private static function owner(string $name): string
    {
        foreach (['woocommerce' => 'WooCommerce','wc_' => 'WooCommerce','elementor' => 'Elementor',
            'actionscheduler' => 'Action Scheduler','shieldx' => 'SHIELD-X','shield_x' => 'SHIELD-X',
            'wpseo' => 'Yoast SEO','rank_math' => 'Rank Math'] as $prefix => $owner) {
            if (strpos(ltrim($name, '_'), $prefix) === 0) {
                return $owner;
            }
        }
        return '—';
    }
}
