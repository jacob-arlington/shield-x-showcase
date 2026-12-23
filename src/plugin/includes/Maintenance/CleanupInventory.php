<?php
namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Only these three enumerators can create candidates. Insights never feed the writer. */
final class CleanupInventory
{
    public const GROUPS = ['elementor', 'wordpress', 'transients', 'spam', 'trash'];
    private $db;
    private $recent = [];

    public function __construct()
    {
        global $wpdb;
        $this->db = $wpdb;
    }

    public static function policy(array $input): array
    {
        $ids = array_map('absint', (array) ($input['exclude'] ?? []));
        return [
            'keep' => max(1, min(1000, (int) ($input['keep'] ?? 10))),
            'days' => max(1, min(3650, (int) ($input['days'] ?? 30))),
            // phpcs:ignore WordPressVIPMinimum.Performance.WPQueryParams.PostNotIn_exclude -- Local policy data only. This array is never passed to WP_Query.
            'exclude' => array_values(array_unique(array_filter($ids))),
        ];
    }

    public static function eligible(int $rank, int $stamp, int $now, array $rules): bool
    {
        return $rank > $rules['keep'] && $stamp > 0 && $stamp < $now - DAY_IN_SECONDS * $rules['days'];
    }

    public function rows(string $sql, array $params = []): array
    {
        $db = $this->db;
        // SQL fragments are internal constants and wpdb table names. Values are bound here.
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber,WordPress.DB.DirectDatabaseQuery -- internal table names, bound values and live checks required for retention.
        $rows = $db->get_results($params ? $db->prepare($sql, $params) : $sql, ARRAY_A);
        if (!is_array($rows) || $db->last_error !== '') {
            throw new \RuntimeException('database');
        }
        return $rows;
    }

    public function page(string $type, int $cursor, array $policy, int $now, bool $one = false): array
    {
        $db = $this->db;
        $op = $one ? '=' : '>';
        $limit = $one ? 1 : 100;
        if ($type === 'transients') {
            if (wp_using_ext_object_cache()) {
                return [];
            }
            $pairs = [];
            return $this->transients($pairs, [], $now, $op, $cursor, $limit);
        }

        $revision = $type === 'revisions';
        if ($revision) {
            $rows = $this->rows("SELECT r.ID,r.post_parent,r.post_status,r.post_name,r.post_date_gmt,r.post_modified_gmt,
                SHA2(r.post_content,256) content_hash,SHA2(r.post_title,256) title_hash,OCTET_LENGTH(r.post_content) content_bytes,p.post_type parent_type,p.post_status parent_status,SHA2(p.guid,256) parent_guid,
                p.post_title parent_title,p.post_modified_gmt modified,
                EXISTS(SELECT 1 FROM $db->postmeta m WHERE m.post_id=p.ID AND m.meta_key IN ('_elementor_data','_elementor_edit_mode')) builder,
                EXISTS(SELECT 1 FROM $db->postmeta m WHERE m.post_id=p.ID AND m.meta_key='_elementor_template_type' AND m.meta_value NOT IN ('wp-post','wp-page','post','page','')) template,
                EXISTS(SELECT 1 FROM $db->posts ch WHERE ch.post_parent=r.ID) children,
                EXISTS(SELECT 1 FROM $db->comments c WHERE c.comment_post_ID=r.ID) attached,
                EXISTS(SELECT 1 FROM $db->term_relationships tr WHERE tr.object_id=r.ID) terms
                FROM $db->posts r LEFT JOIN $db->posts p ON r.post_parent=p.ID
                WHERE r.ID $op %d AND r.post_type='revision' ORDER BY r.ID LIMIT %d", [$cursor, $limit]);
            $idKey = 'ID';
            $objectKey = 'post_id';
            $table = $db->postmeta;
        } else {
            $rows = $this->rows("SELECT c.comment_ID,c.comment_post_ID,c.comment_approved,c.comment_parent,c.comment_type,c.comment_date_gmt,
                SHA2(c.comment_content,256) content_hash,OCTET_LENGTH(c.comment_content) content_bytes,p.post_type parent_type,p.post_status parent_status,SHA2(p.guid,256) parent_guid,
                EXISTS(SELECT 1 FROM $db->comments ch WHERE ch.comment_parent=c.comment_ID) children
                FROM $db->comments c LEFT JOIN $db->posts p ON p.ID=c.comment_post_ID
                WHERE c.comment_ID $op %d AND c.comment_approved IN ('spam','trash')
                AND c.comment_type IN ('','comment') ORDER BY c.comment_ID LIMIT %d", [$cursor, $limit]);
            $idKey = 'comment_ID';
            $objectKey = 'comment_id';
            $table = $db->commentmeta;
        }
        if (!$rows) {
            return [];
        }
        $ids = array_column($rows, $idKey);
        $slots = implode(',', array_fill(0, count($ids), '%d'));
        $meta = [];
        foreach ($this->rows("SELECT meta_id,$objectKey,meta_key,OCTET_LENGTH(meta_value) bytes,SHA2(meta_value,256) digest,
            IF(meta_key='_wp_trash_meta_time',LEFT(meta_value,20),NULL) transition_time
            FROM $table WHERE $objectKey IN ($slots) ORDER BY meta_id", $ids) as $m) {
            $meta[$m[$objectKey]][] = $m;
        }
        $result = [];
        foreach ($rows as $r) {
            $id = (int) $r[$idKey];
            $parent = (int) ($revision ? $r['post_parent'] : $r['comment_post_ID']);
            $data = $meta[$id] ?? [];
            $bytes = array_sum(array_column($data, 'bytes'));
            $size = $bytes + (int) $r['content_bytes'];
            $reason = '';
            if (!in_array($r['parent_type'], ['post','page'], true) ||
                !in_array($r['parent_status'], ['publish','private','draft','future','pending'], true)) {
                $reason = 'parent';
            } elseif ($r['children'] || !empty($r['attached']) || !empty($r['terms'])) {
                $reason = 'relationships';
            } elseif (in_array($parent, $policy['exclude'], true)) {
                $reason = 'excluded';
            }
            if ($revision) {
                $group = $r['builder'] || $r['parent_type'] === 'elementor_library' ? 'elementor' : 'wordpress';
                $date = $r['post_date_gmt'];
                $auto = strpos($r['post_name'], $parent . '-autosave') !== false;
                if ($auto || $r['post_status'] !== 'inherit' || $r['template']) {
                    $reason = $auto ? 'autosave' : 'template';
                }
                if (!$reason) {
                    if ($one || !isset($this->recent[$parent])) {
                        $this->recent[$parent] = array_column($this->rows("SELECT ID FROM $db->posts
                            WHERE post_parent=%d AND post_type='revision' AND post_status='inherit'
                            AND post_name NOT LIKE %s ORDER BY post_date_gmt DESC,ID DESC LIMIT %d",
                            [$parent, '%' . $parent . '-autosave%', $policy['keep']]), 'ID');
                    }
                    $rank = in_array($id, $this->recent[$parent]) ? 1 : $policy['keep'] + 1;
                    if (!self::eligible($rank, (int) strtotime($date . ' UTC'), $now, $policy)) {
                        $reason = 'retained';
                    }
                }
            } else {
                $group = $r['comment_approved'];
                $times = array_values(array_filter(array_column($data, 'transition_time'), 'is_string'));
                $stamp = count($times) === 1 && preg_match('/^[1-9][0-9]{0,10}$/D', $times[0]) ? (int) $times[0] : 0;
                $date = $stamp ? gmdate('Y-m-d H:i:s', $stamp) : '';
                if (!$reason && (!$stamp || $stamp >= $now - 30 * DAY_IN_SECONDS)) {
                    $reason = 'transition';
                }
            }
            $r['id'] = $id;
            $r['meta'] = $data;
            $entry = $this->candidate($r, $group, $parent, $date, $size, $reason);
            if ($revision) {
                $entry['page'] = ['id' => $parent, 'title' => wp_strip_all_tags((string) $r['parent_title']),
                    'modified' => (string) $r['modified'], 'group' => $group, 'type' => (string) $r['parent_type']];
                $entry['meta'] = $bytes;
            }
            $result[] = $entry;
        }
        return $result;
    }

    public function transients(array &$pairs, array $ids, int $now, string $op = '=', int $cursor = 0, int $limit = 25): array
    {
        $db = $this->db;
        $op = $op === '>' ? '>' : '=';
        $match = $ids ? 'IN (' . implode(',', array_fill(0, count($ids), '%d')) . ')' : $op . ' %d';
        $lock = $ids ? ' FOR UPDATE' : '';
        $fields = $ids ? ',t.option_name timeout_name,v.option_name value_name' : '';
        $rows = $this->rows("SELECT t.option_id id,v.option_id value_id,t.option_value expires,
            OCTET_LENGTH(v.option_value) bytes,SHA2(v.option_value,256) digest,SHA2(t.option_name,256) name_hash$fields
            FROM $db->options t INNER JOIN $db->options v
            ON v.option_name=CONCAT('_transient_',SUBSTRING(t.option_name,20))
            WHERE t.option_id $match AND t.option_name LIKE %s AND CHAR_LENGTH(t.option_name)>19
            AND BINARY LEFT(t.option_name,19)='_transient_timeout_'
            AND BINARY v.option_name=BINARY CONCAT('_transient_',SUBSTRING(t.option_name,20))
            AND t.option_value REGEXP '^[1-9][0-9]{0,10}$' AND CAST(t.option_value AS UNSIGNED)<%d
            AND SUBSTRING(t.option_name,20,8)<>'timeout_' ORDER BY t.option_id LIMIT %d$lock",
            array_merge($ids ?: [$cursor], [$db->esc_like('_transient_timeout_') . '%', $now, $limit]));
        foreach ($rows as &$r) {
            if ($ids) {
                $pairs[$r['id']] = [$r['value_id'],$r['timeout_name'],$r['value_name']];
                unset($r['timeout_name'], $r['value_name']);
            }
            $r = $this->candidate($r, 'transients', 0, '', (int) $r['bytes'], '');
        }
        return $rows;
    }

    private function candidate(array $row, string $group, int $parent, string $date, int $bytes, string $reason): array
    {
        return ['id' => (int) $row['id'], 'group' => $group, 'parent' => $parent, 'date' => $date, 'identity' => $row['parent_guid'] ?? '',
            'bytes' => $bytes, 'reason' => $reason, 'hash' => hash_hmac('sha256', serialize($row), wp_salt('auth'))];
    }
}
