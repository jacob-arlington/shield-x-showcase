<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

defined('ABSPATH') || exit;

use ShieldX\Support\Json;

// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Scanner reads dynamic WordPress tables through $wpdb-owned table names without accepting user SQL.

final class DatabaseScanner
{
    public const ENGINE_VERSION = 'shieldx-db-scanner-0.4.0';
    public const DEEP_ENGINE_VERSION = 'shieldx-db-scanner-deep-1.2.0';
    public const DEEP_PHASE_OPTIONS = 'options';
    public const DEEP_PHASE_POSTS = 'posts';
    public const DEEP_PHASE_POSTMETA = 'postmeta';
    public const DEEP_PHASE_COMMENTS = 'comments';
    public const DEEP_PHASE_ADMINISTRATORS = 'administrators';
    private const LARGE_AUTOLOAD_BYTES = 250000;
    // Quick scans still fetch bounded pages so one request stays responsive;
    // the cursor advances until every eligible row has been inspected.
    private const QUICK_PAGE_SIZE = 250;
    // At most 4 MiB of variable-length fields per wpdb page, with a separate ceiling for one larger row.
    private const INLINE_ROW_BYTES = 16384;
    private const MAX_ROW_BYTES = 1048576;
    private const PHASES = [self::DEEP_PHASE_OPTIONS, self::DEEP_PHASE_POSTS, self::DEEP_PHASE_POSTMETA, self::DEEP_PHASE_COMMENTS, self::DEEP_PHASE_ADMINISTRATORS];
    private const ADMIN_BASELINE_OPTION = 'shieldx_db_admin_baseline';
    private const BASELINE_PREFIX = 'shieldx_db_signal_';
    private const MAX_JSON_BYTES = 1048576;
    private const MAX_JSON_DEPTH = 128;
    private const BASELINE_RULES = ['SX-DB-PLUGIN-001', 'SX-DB-REDIRECT-002', 'SX-DB-USER-001', 'SX-DB-USER-003', 'SX-DB-BASELINE-001'];

    /** @var object|null */
    private $wpdb;

    /** @var array<int,int>|null */
    private $adminBaseline;

    /** @var string */
    private $homeUrl;

    /**
     * @param array<int,int>|null $adminBaseline
     */
    public function __construct($wpdb = null, ?array $adminBaseline = null, string $homeUrl = '')
    {
        $this->wpdb = $wpdb;
        $this->adminBaseline = $adminBaseline === null ? null : array_values(array_unique(array_map('intval', $adminBaseline)));
        $this->homeUrl = $homeUrl;
    }

    public static function fromWordPress(): self
    {
        global $wpdb;

        $homeUrl = function_exists('home_url') ? (string) home_url('/') : '';

        return new self($wpdb, null, $homeUrl);
    }

    public function available(): bool
    {
        return is_object($this->wpdb)
            && isset($this->wpdb->options, $this->wpdb->posts, $this->wpdb->users, $this->wpdb->usermeta, $this->wpdb->prefix)
            && method_exists($this->wpdb, 'get_results');
    }

    /**
     * @return array<string,mixed>
     */
    public function scan(?float $deadline = null): array
    {
        $result = $this->scanResult([], [], 0);
        if (!$result['available']) {
            return $result;
        }

        $issues = [];
        $inspected = [];
        $itemsScanned = 0;
        $failedPhases = [];
        $unread = 0;
        $timeLimited = false;
        foreach (self::PHASES as $phase) {
            $cursor = $phase === self::DEEP_PHASE_OPTIONS ? '' : 0;
            $administratorIds = [];
            $phaseIncomplete = false;
            do {
                if ($deadline !== null && microtime(true) >= $deadline) {
                    $timeLimited = true;
                    break 2;
                }
                $batch = $this->scanBatch($phase, $cursor, self::QUICK_PAGE_SIZE, true, $deadline);
                $itemsScanned += $batch['items_scanned'];
                $unread += $batch['unread_rows'];
                array_push($issues, ...$batch['issues']);
                array_push($inspected, ...$batch['inspected_paths']);
                array_push($administratorIds, ...$batch['administrator_ids']);
                $phaseIncomplete = $phaseIncomplete || $batch['phase_incomplete'];
                if ($batch['query_failed']) {
                    $failedPhases[] = $phase;
                }
                $previousCursor = $cursor;
                $cursor = $batch['cursor'];
            } while (!$batch['phase_complete'] && $cursor !== $previousCursor);

            if ($phase === self::DEEP_PHASE_ADMINISTRATORS && !$phaseIncomplete) {
                $this->completeDeepAdministratorBaseline($administratorIds);
            }
        }

        $result = $this->scanResult($issues, $inspected, $itemsScanned);
        $result['time_limited'] = $timeLimited;
        $result['error'] = $failedPhases === [] ? '' : 'Database scan query failed for: ' . implode(', ', $failedPhases) . '.';
        $result['unread_rows'] = $unread;
        if ($unread && !$failedPhases) {
            $result['error'] = 'Some database rows were unavailable or exceeded the inspection size limit.';
        }
        $result['status'] = $failedPhases !== [] ? 'failed' : ($timeLimited || $unread ? 'partial' : 'completed');
        return $result;
    }

    /**
     * @param int|string $cursor
     * @return array<string,mixed>
     */
    public function scanDeepBatch(string $phase, $cursor = 0, int $limit = self::QUICK_PAGE_SIZE, ?float $deadline = null): array
    {
        if (!$this->available()) {
            throw new \RuntimeException('Database scanner is unavailable.');
        }
        return $this->scanBatch($phase, $cursor, max(1, min(self::QUICK_PAGE_SIZE, $limit)), false, $deadline);
    }

    /** @param int|string $cursor */
    public function scanQuickBatch(string $phase, $cursor, int $limit, ?float $deadline): array
    {
        if (!$this->available()) {
            throw new \RuntimeException('Database scanner is unavailable.');
        }
        return $this->scanBatch($phase, $cursor, max(1, min(self::QUICK_PAGE_SIZE, $limit)), true, $deadline);
    }

    /**
     * @param int|string $cursor
     * @return array<string,mixed>
     */
    private function scanBatch(string $phase, $cursor, int $limit, bool $quick, ?float $deadline = null): array
    {
        $rows = $this->scanRows($phase, $cursor, $limit, false, $quick);
        $queryFailed = $this->scanQueryFailed()
            || (in_array($phase, [self::DEEP_PHASE_POSTMETA, self::DEEP_PHASE_COMMENTS], true) && empty($this->wpdb->$phase));
        $unread = 0;
        $issues = [];
        $inspected = [];
        $administratorIds = [];
        $itemsScanned = 0;
        $nextCursor = $cursor;
        $yielded = false;
        foreach ($rows as $row) {
            if ($deadline !== null && ($itemsScanned + $unread) > 0 && microtime(true) >= $deadline) {
                $yielded = true;
                break;
            }
            $itemsScanned++;
            $nextCursor = $this->deepRowCursor($phase, $row);
            $rowBytes = (int) ($row['scan_bytes'] ?? 0);
            if ($rowBytes > self::INLINE_ROW_BYTES && $rowBytes <= self::MAX_ROW_BYTES) {
                // Fetch larger values one at a time so they never accumulate in the buffered page.
                $full = $this->scanRows($phase, $nextCursor, 1, true);
                $queryFailed = $queryFailed || $this->scanQueryFailed();
                if ($full === []) {
                    ++$unread;
                    --$itemsScanned;
                    continue;
                }
                $row = $full[0];
                unset($full);
            }

            if ($phase === self::DEEP_PHASE_ADMINISTRATORS && (int) ($row['scan_bytes'] ?? 0) <= self::MAX_ROW_BYTES) {
                if ($this->privilegedAccount($row)) {
                    $administratorIds[] = (int) $row['ID'];
                    $issues = array_merge($issues, $this->inspectDeepAdministrator($row, $inspected));
                }
                continue;
            }

            if ((int) ($row['scan_bytes'] ?? 0) > self::MAX_ROW_BYTES) {
                ++$unread;
                --$itemsScanned;
            }
            $issues = array_merge($issues, $this->inspectDeepRow($phase, $row, $itemsScanned, $inspected));
        }

        if ($queryFailed && !$quick) {
            throw new \RuntimeException('Deep database scan query failed.');
        }
        return array_merge($this->scanResult($issues, $inspected, $itemsScanned), [
            'engine_version' => $quick ? self::ENGINE_VERSION : self::DEEP_ENGINE_VERSION,
            'phase' => $phase,
            'cursor' => $nextCursor,
            'phase_complete' => $queryFailed || (!$yielded && (count($rows) < $limit || $nextCursor === $cursor)),
            'query_failed' => $queryFailed,
            'unread_rows' => $unread,
            'phase_incomplete' => $queryFailed || $unread > 0,
            'administrator_ids' => $administratorIds,
        ]);
    }

    /**
     * @param array<int,string> $paths
     * @return array<string,mixed>
     */
    public function scanPaths(array $paths): array
    {
        $requested = array_values(array_unique(array_filter(array_map('strval', $paths))));
        $targets = [];
        $issues = [];
        $inspected = [];
        $itemsScanned = 0;
        foreach ($requested as $path) {
            $parts = explode(':', $path, 3);
            if (count($parts) !== 3 || $parts[0] !== 'db' || $parts[2] === '') {
                continue;
            }
            [, $phase, $key] = $parts;
            if ($phase === 'cron') {
                $phase = self::DEEP_PHASE_OPTIONS;
                $key = 'cron';
            } elseif ($phase === 'users') {
                $phase = self::DEEP_PHASE_ADMINISTRATORS;
            }

            if (!in_array($phase, self::PHASES, true) || ($phase !== self::DEEP_PHASE_OPTIONS && !ctype_digit($key))) {
                continue;
            }
            $targets[$phase . ':' . $key] = [$phase, $key];
        }
        foreach ($targets as [$phase, $key]) {
            foreach ($this->scanRows($phase, $key, 1, true) as $row) {
                $itemsScanned++;
                $issues = array_merge($issues, $this->inspectDeepRow($phase, $row, $itemsScanned, $inspected));
            }
        }

        $inspected = $this->targetInspectedPaths($requested, $inspected);
        $relevant = array_merge($requested, $inspected);
        if (isset($targets['options:cron'])) {
            $relevant[] = 'db:options:cron';
        }
        return $this->scanResult(array_values(array_filter($issues, static function (array $issue) use ($relevant): bool {
            return in_array($issue['affected_path'] ?? '', $relevant, true);
        })), $inspected, $itemsScanned);
    }

    /** @return array<string,mixed> */
    private function scanResult(array $issues, array $inspected, int $itemsScanned): array
    {
        return [
            'engine_version' => self::ENGINE_VERSION,
            'available' => $this->available(),
            'items_scanned' => $itemsScanned,
            'issues_found' => count($issues),
            'inspected_paths' => array_values(array_unique($inspected)),
            'active_threat_ids' => array_values(array_unique(array_filter(array_column($issues, 'threat_id')))),
            'issues' => $issues,
        ];
    }

    /** Run the existing content checks on one in-memory repair row. */
    public function inspectRepairContent(string $kind, array $row): array
    {
        if (!in_array($kind, [self::DEEP_PHASE_OPTIONS, self::DEEP_PHASE_POSTS, self::DEEP_PHASE_POSTMETA, self::DEEP_PHASE_COMMENTS], true)) {
            throw new \InvalidArgumentException('Unsupported database content scope.');
        }
        $itemsScanned = 0;
        $inspectedPaths = [];
        return $this->inspectDeepRow($kind, $row, $itemsScanned, $inspectedPaths);
    }

    private function scanCronOption(string $value, int &$itemsScanned, array &$inspectedPaths): array
    {
        $issues = [];
        $cron = $this->maybeUnserialize($value);

        if (!is_array($cron)) {
            return $issues;
        }

        foreach ($cron as $timestamp => $hooks) {
            if (!is_array($hooks)) {
                continue;
            }

            foreach ($hooks as $hook => $events) {
                $hook = (string) $hook;

                if ($hook === 'version') {
                    continue;
                }

                $path = 'db:cron:' . $hook;
                $inspectedPaths[] = $path;

                if (!is_array($events)) {
                    $itemsScanned++;
                    $surface = $hook . "\n" . $this->flattenText($events);
                    if ($this->isSuspiciousCronHook($hook) || $this->containsExecutableCode($surface) || $this->containsRemoteLoader($surface)) {
                        $issues[] = $this->issue(
                            'SX-DB-CRON-001',
                            'database_cron_hook',
                            'high',
                            'Suspicious WP-Cron hook or cron arguments were found in the database.',
                            $path,
                            'timestamp=' . (string) $timestamp . '; ' . $this->evidence($surface)
                        );
                    }
                    continue;
                }

                foreach ($events as $eventKey => $event) {
                    $itemsScanned++;
                    $eventPath = $path;
                    $signature = self::cronEventSignature($eventKey, $event);
                    if ($signature !== '') {
                        $eventPath .= ':' . $signature;
                        $inspectedPaths[] = $eventPath;
                    }

                    $surface = $hook . "\n" . $this->flattenText($event);
                    if (!$this->isSuspiciousCronHook($hook) && !$this->containsExecutableCode($surface) && !$this->containsRemoteLoader($surface)) {
                        continue;
                    }

                    $issues[] = $this->issue(
                        'SX-DB-CRON-001',
                        'database_cron_hook',
                        'high',
                        'Suspicious WP-Cron hook or cron arguments were found in the database.',
                        $eventPath,
                        'timestamp=' . (string) $timestamp . '; ' . $this->evidence($surface)
                    );
                }
            }
        }

        return $issues;
    }

    /**
     * @param mixed $eventKey
     * @param mixed $event
     */
    public static function cronEventSignature($eventKey, $event): string
    {
        $key = is_scalar($eventKey) ? strtolower((string) $eventKey) : '';
        if (preg_match('/^[a-f0-9]{32}$/', $key) === 1) {
            return $key;
        }

        if (!is_array($event) || !array_key_exists('args', $event)) {
            return '';
        }

        return md5(serialize($event['args']));
    }

    /**
     * @param int|string $cursor
     * @return array<int,array<string,mixed>>
     */
    private function scanRows(string $phase, $cursor, int $limit, bool $exact = false, bool $quick = false): array
    {
        if (!$this->available()) {
            return [];
        }

        if (property_exists($this->wpdb, 'last_error')) {
            $this->wpdb->last_error = '';
        }
        $args = [];
        $where = '';
        switch ($phase) {
            case self::DEEP_PHASE_OPTIONS:
                $table = (string) $this->wpdb->options;
                $key = 'option_name';
                $fixed = 'option_name, autoload';
                $content = ['option_value' => 'option_value'];
                if ($quick) {
                    $where = "AND (autoload IN ('yes', 'on', 'auto', 'auto-on')
                        OR option_name IN ('cron', 'siteurl', 'home', 'active_plugins')
                        OR option_name LIKE 'widget_%'
                        OR option_name LIKE 'redirect%'
                        OR option_name LIKE 'redirection%'
                        OR option_name LIKE 'insert%'
                        OR option_name LIKE 'ihaf%'
                        OR option_name LIKE 'wpcode%')";
                }
                break;
            case self::DEEP_PHASE_POSTS:
                $table = (string) $this->wpdb->posts;
                $key = 'ID';
                $fixed = 'ID, post_type';
                $content = ['post_title' => 'post_title', 'post_content' => 'post_content', 'post_excerpt' => 'post_excerpt'];
                $where = "AND post_status NOT IN ('trash', 'auto-draft')";
                break;
            case self::DEEP_PHASE_POSTMETA:
                if (empty($this->wpdb->postmeta)) {
                    return [];
                }
                $table = (string) $this->wpdb->postmeta;
                $key = 'meta_id';
                $fixed = 'meta_id, post_id, meta_key';
                // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- The scanner reads a bounded projection of post metadata in indexed meta_id order.
                $content = ['meta_value' => 'meta_value'];
                $where = $exact ? '' : "AND meta_value <> ''";
                break;
            case self::DEEP_PHASE_COMMENTS:
                if (empty($this->wpdb->comments)) {
                    return [];
                }
                $table = (string) $this->wpdb->comments;
                $key = 'comment_ID';
                $fixed = 'comment_ID, comment_post_ID';
                $content = ['comment_author' => 'comment_author', 'comment_author_url' => 'comment_author_url', 'comment_content' => 'comment_content'];
                $where = "AND comment_approved NOT IN ('trash', 'spam')";
                break;
            case self::DEEP_PHASE_ADMINISTRATORS:
                $table = "{$this->wpdb->users} u INNER JOIN {$this->wpdb->usermeta} um ON u.ID = um.user_id";
                $key = 'u.ID';
                $fixed = 'u.ID, u.user_login, u.user_email, u.user_pass, u.user_registered';
                $content = ['capabilities' => 'um.meta_value'];
                $where = 'AND um.meta_key = %s';
                $args[] = (string) $this->wpdb->prefix . 'capabilities';
                break;
            default:
                throw new \InvalidArgumentException('Unsupported database scan phase.');
        }

        $operator = $exact ? '=' : '>';
        $placeholder = $phase === self::DEEP_PHASE_OPTIONS ? '%s' : '%d';
        array_unshift($args, $phase === self::DEEP_PHASE_OPTIONS ? (string) $cursor : (int) $cursor);
        $byteLimit = $exact ? self::MAX_ROW_BYTES : self::INLINE_ROW_BYTES;
        // Measure the text in the database before wpdb buffers any values. UTF-8 accounts for conversion during transfer.
        $length = implode(' + ', array_map(static function (string $column): string {
            return "COALESCE(OCTET_LENGTH(CONVERT({$column} USING utf8mb4)), 0)";
        }, $content));
        $projection = [];
        foreach ($content as $alias => $column) {
            $projection[] = "CASE WHEN ({$length}) <= {$byteLimit} THEN {$column} END AS {$alias}";
        }
        $values = implode(', ', $projection);
        return $this->rows(
            "SELECT {$fixed}, ({$length}) AS scan_bytes, {$values}
             FROM {$table}
             WHERE {$key} {$operator} {$placeholder} {$where}
             ORDER BY {$key} ASC
             LIMIT {$limit}",
            $args
        );
    }

    private function scanQueryFailed(): bool
    {
        return !empty($this->wpdb->last_error);
    }

    /**
     * @param array<string,mixed> $row
     * @return int|string
     */
    private function deepRowCursor(string $phase, array $row)
    {
        if ($phase === self::DEEP_PHASE_OPTIONS) {
            return (string) ($row['option_name'] ?? '');
        }
        if ($phase === self::DEEP_PHASE_POSTS) {
            return (int) ($row['ID'] ?? 0);
        }
        if ($phase === self::DEEP_PHASE_POSTMETA) {
            return (int) ($row['meta_id'] ?? 0);
        }
        if ($phase === self::DEEP_PHASE_COMMENTS) {
            return (int) ($row['comment_ID'] ?? 0);
        }

        return (int) ($row['ID'] ?? 0);
    }

    /**
     * @param array<string,mixed> $row
     * @param array<int,string>   $inspectedPaths
     * @return array<int,array<string,mixed>>
     */
    private function inspectDeepRow(string $phase, array $row, int &$itemsScanned, array &$inspectedPaths): array
    {
        $bytes = (int) ($row['scan_bytes'] ?? 0);
        if ($bytes > self::MAX_ROW_BYTES) {
            $kind = $phase === self::DEEP_PHASE_ADMINISTRATORS ? 'users' : $phase;
            $path = 'db:' . $kind . ':' . $this->deepRowCursor($phase, $row);
            return [$this->issue('SX-DB-SIZE-001', 'database_scan_incomplete', 'low',
                'This database row exceeded the scanner byte limit and could not be fully inspected.', $path, $bytes . ' bytes')];
        }
        if ($phase === self::DEEP_PHASE_OPTIONS) {
            return $this->inspectDeepOption($row, $itemsScanned, $inspectedPaths);
        }
        if ($phase === self::DEEP_PHASE_POSTS) {
            return $this->inspectDeepPost($row, $inspectedPaths);
        }
        if ($phase === self::DEEP_PHASE_POSTMETA) {
            return $this->inspectDeepPostMeta($row, $inspectedPaths);
        }
        if ($phase === self::DEEP_PHASE_COMMENTS) {
            return $this->inspectDeepComment($row, $inspectedPaths);
        }
        if ($phase === self::DEEP_PHASE_ADMINISTRATORS) {
            return $this->privilegedAccount($row) ? $this->inspectDeepAdministrator($row, $inspectedPaths) : [];
        }

        return [];
    }

    /**
     * @param array<string,mixed> $row
     * @param array<int,string>   $inspectedPaths
     * @return array<int,array<string,mixed>>
     */
    private function inspectDeepOption(array $row, int &$itemsScanned, array &$inspectedPaths): array
    {
        $issues = [];
        $name = (string) ($row['option_name'] ?? '');
        $value = (string) ($row['option_value'] ?? '');
        $autoload = strtolower((string) ($row['autoload'] ?? ''));
        $path = 'db:options:' . $name;
        $inspectedPaths[] = $path;
        $surface = $this->contentSurface($value);

        if ($name === 'cron') {
            foreach ($this->scanCronOption($value, $itemsScanned, $inspectedPaths) as $issue) {
                $issues[] = $issue;
            }
        }
        if ($this->isLargeAutoload($autoload, $value)) {
            $issues[] = $this->issue('SX-DB-OPTION-001', 'database_autoload_option', 'medium', 'Large autoloaded option can hide injected payloads and slow every WordPress request.', $path, $name . ' is ' . strlen($value) . ' bytes');
        }
        if ($this->containsExecutableCode($surface)) {
            $issues[] = $this->issue('SX-DB-CODE-001', 'database_code_injection', 'critical', 'Executable PHP or shell-style code marker was found in a database option.', $path, $this->evidence($value));
        }
        if ($this->containsSuspiciousScript($surface)) {
            $issues[] = $this->issue('SX-DB-SCRIPT-001', strpos($name, 'widget_') === 0 ? 'database_widget_script' : 'database_injected_script', 'high', 'Suspicious script, iframe, event handler, or JavaScript URL was found in stored site content.', $path, $this->evidence($value));
        }
        if ($this->containsSuspiciousRedirect($surface)) {
            $issues[] = $this->issue('SX-DB-REDIRECT-001', 'database_redirect', 'high', 'Suspicious redirect JavaScript or meta refresh was found in stored site content.', $path, $this->evidence($value));
        }
        $issues = array_merge($issues, $this->optionBaselineIssues($name, $value, $path));

        return $issues;
    }

    /**
     * @param array<string,mixed> $row
     * @param array<int,string>   $inspectedPaths
     * @return array<int,array<string,mixed>>
     */
    private function inspectDeepPost(array $row, array &$inspectedPaths): array
    {
        $issues = [];
        $path = 'db:posts:' . (string) ((int) ($row['ID'] ?? 0));
        $inspectedPaths[] = $path;
        $surface = (string) ($row['post_content'] ?? '') . "\n" . (string) ($row['post_excerpt'] ?? '');

        if ($this->containsSuspiciousScript($surface)) {
            $issues[] = $this->issue('SX-DB-SCRIPT-002', 'database_post_script', 'high', 'Suspicious script, iframe, event handler, or JavaScript URL was found in a post or page.', $path, $this->postEvidence($row, $surface));
        }
        if ($this->containsSuspiciousRedirect($surface)) {
            $issues[] = $this->issue('SX-DB-REDIRECT-003', 'database_post_redirect', 'high', 'Suspicious redirect JavaScript or meta refresh was found in a post or page.', $path, $this->postEvidence($row, $surface));
        }

        return $issues;
    }

    /**
     * @param array<string,mixed> $row
     * @param array<int,string>   $inspectedPaths
     * @return array<int,array<string,mixed>>
     */
    private function inspectDeepPostMeta(array $row, array &$inspectedPaths): array
    {
        $issues = [];
        $metaId = (int) ($row['meta_id'] ?? 0);
        $postId = (int) ($row['post_id'] ?? 0);
        $metaKey = (string) ($row['meta_key'] ?? '');
        $path = 'db:postmeta:' . (string) ($metaId > 0 ? $metaId : $postId . ':' . $metaKey);
        $inspectedPaths[] = $path;
        $raw = (string) ($row['meta_value'] ?? '');
        $surface = $this->contentSurface($raw);

        if ($this->containsExecutableCode($surface)) {
            $issues[] = $this->issue('SX-DB-CODE-002', 'database_postmeta_code', 'critical', 'Executable PHP or shell-style code marker was found in post metadata.', $path, $this->postMetaEvidence($row, $raw));
        }
        if ($this->containsSuspiciousScript($surface)) {
            $issues[] = $this->issue('SX-DB-SCRIPT-003', 'database_postmeta_script', 'high', 'Suspicious script, iframe, event handler, or JavaScript URL was found in post metadata.', $path, $this->postMetaEvidence($row, $raw));
        }
        if ($this->containsSuspiciousRedirect($surface)) {
            $issues[] = $this->issue('SX-DB-REDIRECT-004', 'database_postmeta_redirect', 'high', 'Suspicious redirect JavaScript or meta refresh was found in post metadata.', $path, $this->postMetaEvidence($row, $raw));
        }

        return $issues;
    }

    /**
     * @param array<string,mixed> $row
     * @param array<int,string>   $inspectedPaths
     * @return array<int,array<string,mixed>>
     */
    private function inspectDeepComment(array $row, array &$inspectedPaths): array
    {
        $issues = [];
        $path = 'db:comments:' . (string) ((int) ($row['comment_ID'] ?? 0));
        $inspectedPaths[] = $path;
        $surface = (string) ($row['comment_content'] ?? '') . "\n" . (string) ($row['comment_author_url'] ?? '');

        if ($this->containsSuspiciousScript($surface)) {
            $issues[] = $this->issue('SX-DB-SCRIPT-004', 'database_comment_script', 'high', 'Suspicious script, iframe, event handler, or JavaScript URL was found in a comment.', $path, $this->commentEvidence($row, $surface));
        }
        if ($this->containsSuspiciousRedirect($surface) || $this->containsRemoteLoader($surface)) {
            $issues[] = $this->issue('SX-DB-REDIRECT-005', 'database_comment_redirect', 'high', 'Suspicious redirect or remote loader was found in a comment.', $path, $this->commentEvidence($row, $surface));
        }

        return $issues;
    }

    /**
     * @param array<string,mixed> $row
     * @return bool
     */
    private function privilegedAccount(array $row): bool
    {
        $caps = $this->maybeUnserialize($row['capabilities'] ?? '');
        if (!is_array($caps)) {
            return false;
        }
        $roles = get_option($this->wpdb->prefix . 'user_roles', []);
        $effective = [];
        foreach ($caps as $name => $granted) {
            if ($granted && isset($roles[$name]['capabilities']) && is_array($roles[$name]['capabilities'])) {
                $effective = array_merge($effective, $roles[$name]['capabilities']);
            }
        }
        $effective = array_merge($effective, $caps);
        return (bool) array_intersect(['manage_options', 'edit_users', 'install_plugins', 'edit_plugins'], array_keys(array_filter($effective)));
    }

    /**
     * Compare a baselined item and keep its record current.
     *
     * The record holds one digest made with the WordPress auth key and one made
     * with a salt stored beside it. The second digest still works after the
     * security keys change, so a real change made at the same time is reported.
     *
     * @param array<int,string> $values
     * @return array{status:string,unknown:array<int,string>,legacy:bool}
     */
    private function checkBaseline(string $name, array $values): array
    {
        $option = self::BASELINE_PREFIX . $name;
        $firstKey = get_option(self::BASELINE_PREFIX . 'key_fingerprint', null);
        if ($firstKey === null) {
            $firstKey = self::keyFingerprint();
            add_option(self::BASELINE_PREFIX . 'key_fingerprint', $firstKey, '', false);
        }
        $stored = get_option($option, null);
        if ($stored === null) {
            add_option($option, self::baselineRecord($values), '', false);
            return ['status' => 'match', 'unknown' => [], 'legacy' => false];
        }
        [$status, $record, $unknown] = self::compareBaseline($stored, $values, (string) $firstKey);
        if ($record !== $stored) {
            update_option($option, $record, false);
        }

        return ['status' => $status, 'unknown' => $unknown, 'legacy' => $status === 'changed' && !isset($record['alt'])];
    }

    /**
     * @param mixed $stored
     * @param array<int,string> $values
     * @return array{0:string,1:mixed,2:array<int,string>}
     */
    private static function compareBaseline($stored, array $values, string $firstKey): array
    {
        $key = self::keyFingerprint();
        if (!is_array($stored) || ($stored['v'] ?? null) !== 2) {
            // Earlier releases stored only digests, without naming the key that made them.
            $stored = ['v' => 2, 'key' => $firstKey, 'mac' => array_values(array_filter((array) $stored, 'is_string'))];
            if ($firstKey !== $key) {
                return ['review', self::baselineRecord($values, true), []];
            }
        }
        $sameKey = ($stored['key'] ?? '') === $key;
        $known = $sameKey ? ($stored['mac'] ?? []) : ($stored['alt'] ?? []);
        $salt = $sameKey ? (string) wp_salt('auth') : (string) ($stored['salt'] ?? '');
        $unknown = [];
        foreach (array_combine($values, self::baselineDigests($values, $salt)) ?: [] as $value => $digest) {
            if (!is_array($known) || !in_array($digest, $known, true)) {
                $unknown[] = (string) $value;
            }
        }
        if ($unknown !== []) {
            return ['changed', $stored, $unknown];
        }
        $review = !empty($stored['review']);
        if (!$sameKey || !isset($stored['alt'])) {
            $record = self::baselineRecord($values, $review);
            if ($sameKey) {
                $record['mac'] = $stored['mac'];
            }
            $stored = $record;
        }

        return [$review ? 'review' : 'match', $stored, []];
    }

    /** @param array<int,string> $values @return array<string,mixed> */
    private static function baselineRecord(array $values, bool $review = false): array
    {
        $salt = bin2hex(random_bytes(16));
        $record = [
            'v' => 2,
            'key' => self::keyFingerprint(),
            'mac' => self::baselineDigests($values, (string) wp_salt('auth')),
            'salt' => $salt,
            'alt' => self::baselineDigests($values, $salt),
        ];

        return $review ? $record + ['review' => true] : $record;
    }

    /** @param array<int,string> $values @return array<int,string> */
    private static function baselineDigests(array $values, string $key): array
    {
        return array_map(static function (string $value) use ($key): string {
            return hash_hmac('sha256', $value, $key);
        }, array_values($values));
    }

    private static function keyFingerprint(): string
    {
        return substr(hash_hmac('sha256', 'shieldx-baseline-key', (string) wp_salt('auth')), 0, 32);
    }

    /** Ties an acceptance to the state that the finding described. @param array<int,string> $values */
    private static function stateTag(array $values): string
    {
        sort($values);

        return 'state ' . substr(hash_hmac('sha256', (string) wp_json_encode($values), (string) wp_salt('auth')), 0, 16);
    }

    private static function credentialValue(string $email, string $hash): string
    {
        return $email . chr(0) . $hash;
    }

    /**
     * @param array<string,mixed> $row
     * @return array{0:string,1:array<int,string>}|null
     */
    private function baselineItem(string $phase, array $row): ?array
    {
        if ($phase === self::DEEP_PHASE_ADMINISTRATORS) {
            $email = (string) ($row['user_email'] ?? '');
            $hash = (string) ($row['user_pass'] ?? '');

            return $email !== '' && $hash !== '' ? ['credentials_' . (int) ($row['ID'] ?? 0), [self::credentialValue($email, $hash)]] : null;
        }
        $name = (string) ($row['option_name'] ?? '');
        $value = (string) ($row['option_value'] ?? '');
        if ($name === 'active_plugins') {
            $plugins = $this->maybeUnserialize($value);

            return is_array($plugins) && count(array_filter($plugins, 'is_string')) === count($plugins) ? [$name, array_values($plugins)] : null;
        }

        return in_array($name, ['siteurl', 'home'], true) && $value !== '' ? [$name, [$value]] : null;
    }

    /**
     * @param array{0:string,1:array<int,string>} $item
     * @return array<int,array<string,mixed>>
     */
    private function baselineIssues(array $item, string $ruleId, string $type, string $severity, string $description, string $path, string $evidence): array
    {
        [$name, $values] = $item;
        $result = $this->checkBaseline($name, $values);
        if ($result['status'] === 'match') {
            return [];
        }
        if ($name === 'active_plugins' && $result['unknown'] !== []) {
            $evidence .= ', ' . self::nameList($result['unknown'], 'new');
        } elseif ($name === 'active_plugins') {
            $evidence .= ', ' . self::nameList($values, 'active');
        }
        $evidence .= '; ' . self::stateTag($values);
        if ($result['status'] === 'review') {
            return [$this->issue('SX-DB-BASELINE-001', 'database_baseline_reset', 'medium',
                'The WordPress security keys changed and this item could not be compared with its earlier baseline. SHIELD-X recorded the current state. Check that it is correct, then accept it.', $path, $evidence)];
        }
        if ($result['legacy']) {
            $description .= ' If the WordPress security keys were changed, check the current value and accept it.';
        }

        return [$this->issue($ruleId, $type, $severity, $description, $path, $evidence)];
    }

    /** Accepting a finding accepts every name in it, so say how many are not printed. @param array<int,string> $names */
    private static function nameList(array $names, string $state): string
    {
        $shown = [];
        $length = 0;
        foreach ($names as $name) {
            $length += strlen($name) + 2;
            if ($length > 400 || count($shown) === 5) {
                break;
            }
            $shown[] = $name;
        }
        $hidden = count($names) - count($shown);

        return count($names) . ' ' . $state . ($hidden > 0 ? ', ' . $hidden . ' not listed here (check the Plugins page)' : '')
            . ($shown !== [] ? ': ' . implode(', ', $shown) : '');
    }

    public static function acceptsCurrentState(string $ruleId): bool
    {
        return in_array($ruleId, self::BASELINE_RULES, true);
    }

    /** Store the live value as the new baseline, only while it is still the state that the finding described. */
    public function acceptCurrentState(string $path, string $reviewed): bool
    {
        $parts = explode(':', $path, 3);
        $phase = ['options' => self::DEEP_PHASE_OPTIONS, 'users' => self::DEEP_PHASE_ADMINISTRATORS][$parts[1] ?? ''] ?? '';
        if (count($parts) !== 3 || $parts[0] !== 'db' || $phase === '' || !$this->available()) {
            return false;
        }
        $rows = $this->scanRows($phase, $parts[2], 1, true);
        $item = isset($rows[0]) && !$this->scanQueryFailed() && (int) ($rows[0]['scan_bytes'] ?? 0) <= self::MAX_ROW_BYTES
            ? $this->baselineItem($phase, $rows[0]) : null;
        if ($item === null || strpos($reviewed, self::stateTag($item[1])) === false) {
            return false;
        }
        $record = self::baselineRecord($item[1]);
        update_option(self::BASELINE_PREFIX . $item[0], $record, false);
        if (get_option(self::BASELINE_PREFIX . $item[0], null) !== $record) {
            return false;
        }

        return $phase !== self::DEEP_PHASE_ADMINISTRATORS || $this->addToAdminBaseline((int) $rows[0]['ID']);
    }

    /**
     * WordPress replaces an old password hash when its owner signs in. Update the
     * baseline only when the same password also matches the earlier, known hash.
     *
     * @param mixed $password
     * @param mixed $userId
     * @param mixed $oldUser
     */
    public static function recordPasswordRehash($password, $userId, $oldUser = null): void
    {
        $userId = (int) $userId;
        $oldHash = is_object($oldUser) ? (string) ($oldUser->user_pass ?? '') : '';
        $email = is_object($oldUser) ? (string) ($oldUser->user_email ?? '') : '';
        if (!is_string($password) || $userId < 1 || $oldHash === '' || $email === ''
            || !function_exists('wp_check_password') || !function_exists('get_userdata')) {
            return;
        }
        $sites = [0];
        if (function_exists('is_multisite') && is_multisite() && function_exists('get_blogs_of_user')) {
            $sites = array_slice(array_unique(array_merge([(int) get_current_blog_id()], array_map('intval', array_keys(get_blogs_of_user($userId))))), 0, 50);
        }
        $samePassword = null;
        foreach ($sites as $site) {
            $switched = $site > 0 && $site !== (int) get_current_blog_id();
            if ($switched) {
                switch_to_blog($site);
            }
            try {
                $option = self::BASELINE_PREFIX . 'credentials_' . $userId;
                $stored = get_option($option, null);
                $firstKey = (string) get_option(self::BASELINE_PREFIX . 'key_fingerprint', self::keyFingerprint());
                if ($stored === null) {
                    continue;
                }
                [$status] = self::compareBaseline($stored, [self::credentialValue($email, $oldHash)], $firstKey);
                if ($status === 'changed' || ($status === 'review' && empty($stored['review']))) {
                    continue;
                }
                $samePassword = $samePassword ?? wp_check_password($password, $oldHash);
                $user = $samePassword ? get_userdata($userId) : null;
                if (is_object($user) && (string) $user->user_email === $email && wp_check_password($password, (string) $user->user_pass)) {
                    update_option($option, self::baselineRecord([self::credentialValue($email, (string) $user->user_pass)], $status === 'review'), false);
                }
            } finally {
                if ($switched) {
                    restore_current_blog();
                }
            }
        }
    }

    private function optionBaselineIssues(string $name, string $value, string $path): array
    {
        $item = $this->baselineItem(self::DEEP_PHASE_OPTIONS, ['option_name' => $name, 'option_value' => $value]);
        if ($item === null) {
            return [];
        }

        return $name === 'active_plugins'
            ? $this->baselineIssues($item, 'SX-DB-PLUGIN-001', 'database_active_plugins', 'high', 'A plugin has been activated since the baseline.', $path, 'active plugin set changed')
            : $this->baselineIssues($item, 'SX-DB-REDIRECT-002', 'database_site_url', 'critical', 'The WordPress URL option changed since the baseline.', $path, $name);
    }

    private function inspectDeepAdministrator(array $row, array &$inspectedPaths): array
    {
        $issues = [];
        $id = (int) ($row['ID'] ?? 0);
        $path = 'db:users:' . (string) $id;
        $inspectedPaths[] = $path;
        $login = (string) ($row['user_login'] ?? '');
        $email = (string) ($row['user_email'] ?? '');
        $baseline = $this->adminBaseline();

        $item = $this->baselineItem(self::DEEP_PHASE_ADMINISTRATORS, $row);
        if ($item !== null && (!is_array($baseline) || in_array($id, $baseline, true))) {
            $issues = $this->baselineIssues($item, 'SX-DB-USER-003', 'database_admin_credentials', 'high', 'Privileged account credentials changed since the baseline.', $path, 'credential digest changed');
        }
        if (is_array($baseline) && !in_array($id, $baseline, true)) {
            $issues[] = $this->issue('SX-DB-USER-001', 'database_unknown_admin', 'high', 'Administrator account is not part of the SHIELD-X admin baseline.', $path,
                $this->adminEvidence($login, $email) . ($item !== null ? '; ' . self::stateTag($item[1]) : ''));
        }
        if (!$this->isValidEmail($email) || $this->isSuspiciousAdminLogin($login)) {
            $issues[] = $this->issue('SX-DB-USER-002', 'database_suspicious_admin', 'medium', 'Administrator account has a suspicious username pattern or invalid email address.', $path, $this->adminEvidence($login, $email));
        }

        return $issues;
    }

    /**
     * @param array<int,int> $adminIds
     */
    public function completeDeepAdministratorBaseline(array $adminIds): void
    {
        if ($this->adminBaseline() !== null || !is_array(get_option($this->wpdb->prefix . 'user_roles', null))) {
            return;
        }

        $this->storeAdminBaseline(array_values(array_unique(array_map('intval', $adminIds))));
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    private function rows(string $sql, array $args = []): array
    {
        if (!$this->available()) {
            return [];
        }

        if (!empty($args)) {
            if (!method_exists($this->wpdb, 'prepare')) {
                return [];
            }

            $prepared = $this->wpdb->prepare($sql, ...$args);
            if (!is_string($prepared) || $prepared === '') {
                return [];
            }

            $sql = $prepared;
        }

        $format = defined('ARRAY_A') ? constant('ARRAY_A') : 'ARRAY_A';
        $rows = $this->wpdb->get_results($sql, $format);

        return is_array($rows) ? array_values(array_filter($rows, 'is_array')) : [];
    }

    /**
     * @param array<int,string> $requested
     * @param array<int,string> $scanInspected
     * @return array<int,string>
     */
    private function targetInspectedPaths(array $requested, array $scanInspected): array
    {
        $inspected = [];

        foreach ($requested as $path) {
            if ($path === '') {
                continue;
            }

            if ($path === 'db:options:cron') {
                if (in_array($path, $scanInspected, true)) {
                    $inspected[$path] = $path;
                }

                foreach ($scanInspected as $candidate) {
                    if (strpos($candidate, 'db:cron:') === 0) {
                        $inspected[$candidate] = $candidate;
                    }
                }
                continue;
            }

            if (in_array($path, $scanInspected, true)) {
                $inspected[$path] = $path;
            }
        }

        return array_values($inspected);
    }

    private function isLargeAutoload(string $autoload, string $value): bool
    {
        return in_array($autoload, ['yes', 'on', 'auto', 'auto-on'], true) && strlen($value) >= self::LARGE_AUTOLOAD_BYTES;
    }

    /** Whether stored text holds a payload that the content rules report. The code rule does not apply to posts and comments. */
    public function containsPayload(string $value, bool $code = true): bool
    {
        $surface = $this->contentSurface($value);

        return ($code && $this->containsExecutableCode($surface)) || $this->containsSuspiciousScript($surface) || $this->containsSuspiciousRedirect($surface);
    }

    /**
     * Page builders store HTML inside JSON, where quotes and slashes are escaped.
     * Read the decoded text so the content rules see what the browser receives.
     */
    private function contentSurface(string $value): string
    {
        if (strpos($value, '\\') === false || strlen($value) > self::MAX_JSON_BYTES) {
            return $value;
        }
        $json = $this->jsonSurface($value);
        if ($json !== null) {
            return $json;
        }
        // Read the stored strings directly. Restoring the value would also restore references, which can loop.
        $parts = [$value];
        $offset = 0;
        $budget = 4 * self::MAX_JSON_BYTES;
        while (preg_match('~\bs:([0-9]{1,8}):"(?=\s*[\[{])~', $value, $match, PREG_OFFSET_CAPTURE, $offset) === 1) {
            $offset = $match[0][1] + strlen($match[0][0]);
            $size = (int) $match[1][0];
            if (substr($value, $offset + $size, 2) !== '";') {
                continue;
            }
            $budget -= $size;
            if ($budget < 0) {
                // Only overlapping, hostile lengths get here. Read the rest as damaged JSON.
                $parts[] = self::unescapedJson($value);
                break;
            }
            $text = $this->jsonSurface(substr($value, $offset, $size));
            if ($text !== null) {
                $parts[] = $text;
                $offset += $size;
            }
        }

        return implode("\n", $parts);
    }

    private static function unescapedJson(string $value): string
    {
        return str_ireplace(['\\/', '\\"', '\\u003c', '\\u003e', '\\u0022', '\\u0027'], ['/', '"', '<', '>', '"', "'"], $value);
    }

    private function jsonSurface(string $value, int $level = 0): ?string
    {
        $first = substr(ltrim($value), 0, 1);
        if ($first !== '[' && $first !== '{') {
            return null;
        }
        $decoded = Json::decodeArrayRaw($value, self::MAX_JSON_BYTES, self::MAX_JSON_DEPTH);
        if (!is_array($decoded)) {
            // Keep damaged or very deep JSON readable instead of trusting it unseen.
            return json_last_error() === JSON_ERROR_DEPTH || strpos($value, '<') !== false || stripos($value, '\\u003c') !== false
                ? $value . "\n" . self::unescapedJson($value)
                : null;
        }
        $parts = [];
        array_walk_recursive($decoded, function ($item) use (&$parts, $level): void {
            if (is_string($item) && $item !== '') {
                $nested = $level < 2 ? $this->jsonSurface($item, $level + 1) : null;
                $parts[] = $nested ?? $item;
            }
        });
        // Array names matter too, because a builder can print them.
        $keys = [];
        $stack = [$decoded];
        while ($stack !== []) {
            foreach (array_pop($stack) as $key => $item) {
                if (is_string($key) && strpbrk($key, '<(:=') !== false) {
                    $keys[$key] = true;
                }
                if (is_array($item)) {
                    $stack[] = $item;
                }
            }
        }

        return implode("\n", array_merge($parts, array_map('strval', array_keys($keys))));
    }

    /**
     * Words such as "system" and "exec" also appear in ordinary text and in
     * JavaScript. They count only when what follows the bracket looks like code.
     */
    private function containsExecutableCode(string $value): bool
    {
        if (!preg_match_all('~\b(eval|assert|base64_decode|gzinflate|str_rot13|shell_exec|system|passthru|proc_open|popen|exec)(\s*)\(~i', $value, $calls, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return false;
        }
        if (preg_match('~<\?(?!xml)~i', $value)) {
            return true;
        }
        $quote = '(?:\\\\{0,3}["\'`]|&quot;|&\#0*3[49];|&\#x0*2[27];)';
        $variable = '(?:\$|&\#0*36;)[A-Za-z_{$\x80-\xff]';
        // One complete quoted text, also when its quotes are escaped or stored as HTML.
        $text = '(?:"(?:[^"\\\\]++|\\\\.)*+"|\'(?:[^\'\\\\]++|\\\\.)*+\'|\\\\{1,3}"[^"]*+"|\\\\{1,3}\'[^\']*+\'|(?:&quot;|&\#0*3[49];|&\#x0*2[27];)(?:(?!&quot;|&\#0*3[49];|&\#x0*2[27];).)*+&\#?\w++;)';
        foreach ($calls as $call) {
            $name = strtolower($call[1][0]);
            $spaced = $call[2][0] !== '';
            if (!in_array($name, ['system', 'exec', 'assert'], true) && !($name === 'eval' && $spaced)) {
                return true;
            }
            $argument = substr($value, $call[0][1] + strlen($call[0][0]), 2048);
            if (preg_match('~^\s*\$\{?_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b~i', $argument)) {
                return true;
            }
            // Casts, comments and operators before the first value do not change what is run.
            $argument = (string) preg_replace('~^(?:\s++|[@!]|\.\.\.|\(\s*+(?:string|binary|int|float|bool|array|object)\s*+\)|/\*.*?\*/)++~is', '', $argument);
            // JavaScript methods, such as a regular expression's exec, follow a dot or an arrow.
            if (preg_match($name === 'system' ? '~(?:->|::)$~D' : '~(?:(?<!["\'\s])\.|->|::)$~D', substr($value, max(0, $call[0][1] - 3), min(3, $call[0][1])))) {
                continue;
            }
            // Text writes "our system (x)". Code nests the call, negates it, or assigns its result.
            $before = substr($value, max(0, $call[0][1] - 80), min(80, $call[0][1]));
            if (preg_match('~(?:[!@]|\w\(\s*|\b(?:if|while|echo|print)\s*\(\s*|\$\w+\s*\.?=\s*)$~iD', $before)) {
                return true;
            }
            $start = '~^\s*(?:@|\(|/\*|\s)*';
            $constant = '__(?:DIR|FILE|LINE|CLASS|FUNCTION|METHOD|NAMESPACE|TRAIT)__|(?:self|static|parent)::|' . ($spaced ? '[\w\\\\]+::(?:\$|\w+\s*\()' : '[\w\\\\]+::\$?\w');
            if (preg_match($start . '(?:' . $variable . '|<<<|' . $constant . '|[\w\\\\]+\s*\(\s*' . $variable . '|[\w\\\\]+' . ($spaced ? '' : '\s*') . '\(\s*' . $quote . ')~i', $argument)
                || (!$spaced && preg_match($start . '(?:' . $quote . '|[\w\\\\]+\()~i', $argument))
                || (!$spaced && preg_match('~^(?!s\))[^()<>]{0,1000}\)\s*;~', $argument))
                || ($spaced && preg_match($start . $quote . '[^;<>]{0,2000}?' . $quote . '\s*\)?\s*\.\s*(?:' . $quote . '|' . $variable . ')~i', $argument))
                || ($name === 'eval' && preg_match($start . $quote . '~i', $argument))
                || ($spaced && preg_match($start . '(?:' . $quote . '|[\w\\\\]+\s*\()[^;<>]{0,2000}\)\s*(?:;|\?>|\{|&&|\|\||or\s+(?:die|exit)\b)~i', $argument))
                // A shell command can itself contain ; < and >. Only a complete quoted argument may.
                || ($spaced && preg_match($start . $text . '(?:\s*+[,.](?:' . $text . '|[^;<>"\'()]|\([^;<>()]{0,200}\))*+)?\s*\)\s*(?:;|\?>|\{|&&|\|\||or\s+(?:die|exit)\b)~is', $argument))) {
                return true;
            }
        }

        return false;
    }

    private function containsSuspiciousScript(string $value): bool
    {
        // Google Tag Manager's own fallback frame is hidden by design. Only its exact published form is skipped.
        $value = (string) preg_replace('~<noscript>\s*<iframe\s+src="https://www\.googletagmanager\.com/ns\.html\?id=GTM-[A-Z0-9]{4,12}(?:&(?:amp;)?gtm_(?:auth|preview|cookies_win)=[\w.-]{1,64}){0,3}"\s+height="0"\s+width="0"\s+style="display:\s*none;\s*visibility:\s*hidden;?"\s*>\s*</iframe>\s*</noscript>~', '', $value);

        if (preg_match('~<script\b[^>]*>.*?(?:eval\s*\(|atob\s*\(|document\.write|fromCharCode)~is', $value)) {
            return true;
        }

        if (preg_match('~<script\b[^>]*(?:eval\s*\(|atob\s*\(|document\.write|fromCharCode|src\s*=\s*["\']?(?:https?:)?//[^"\'>\s]+(?:\.ru|\.cn|\.top|\.xyz|\.click|/gate|/inject))~is', $value)) {
            return true;
        }

        if (preg_match('~<iframe\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?![\d.])|(?:left|top)\s*:\s*-\d{3,}|\s(?:width|height)\s*=\s*["\']?[01](?!\d)|\bsrc\s*=\s*["\']?\s*data:)~is', $value)) {
            return true;
        }

        if (stripos($value, 'srcdoc') !== false && preg_match('~<iframe\b[^>]*\bsrcdoc\s*=\s*(?:"[^"]{0,4096}|\x27[^\x27]{0,4096})(?:<script\b|\bon[a-z]+\s*=)~i', html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8'))) {
            return true;
        }
        if ($this->containsSuspiciousIframeSource($value)) {
            return true;
        }

        // Remove only the handler itself so other attributes still get inspected.
        if (stripos($value, 'preload') !== false) {
            $value = preg_replace_callback('~<link\s[^<>]{1,512}>~i', static function (array $match): string {
                if (!preg_match('~\srel\s*=\s*(["\x27])preload\1~i', $match[0])) {
                    return $match[0];
                }
                return preg_replace('~\sonload\s*=\s*(["\x27])\s*(?:this\.onload\s*=\s*null\s*;\s*)?this\.rel\s*=\s*(["\x27])stylesheet\2\s*;?\s*\1~i', '', $match[0]) ?? $match[0];
            }, $value) ?? $value;
        }

        // Skip only a complete quoted no-op href. Continue checking the rest of the row.
        return (bool) preg_match('~\shref\s*=\s*(["\x27])javascript:void\(0\)\1(*SKIP)(*F)|\bon(?:error|load)\s*=|javascript\s*:~i', $value);
    }

    private function containsSuspiciousIframeSource(string $value): bool
    {
        if (!preg_match_all('~<iframe\b[^>]*\bsrc\s*=\s*["\']?((?:https?:)?//[^"\'<>\s]+)~is', $value, $matches)) {
            return false;
        }

        foreach ($matches[1] as $url) {
            if (!$this->isTrustedEmbedUrl((string) $url)) {
                return true;
            }
        }

        return false;
    }

    private function isTrustedEmbedUrl(string $url): bool
    {
        $host = function_exists('wp_parse_url') ? wp_parse_url($url, PHP_URL_HOST) : '';
        $host = is_string($host) ? strtolower($host) : '';
        if ($host === '') {
            return false;
        }

        $port = wp_parse_url($url, PHP_URL_PORT);
        if (preg_match('~(?:^|\.)xn--|/(?:gate|inject|tds)\b~i', $url)
            || (stripos($this->homeUrl, 'https://') === 0 && stripos($url, 'http://') === 0)) {
            return false;
        }
        if ($this->sameSite($url)) {
            return true;
        }
        if ($port !== null && $port !== 443) {
            return false;
        }
        foreach (['calendar.google.com', 'docs.google.com', 'drive.google.com', 'calendly.com', 'loom.com', 'hubspot.com', 'hsforms.com', 'wistia.net', 'cloudflarestream.com', 'videodelivery.net', 'mediadelivery.net', 'embed.music.apple.com', 'typeform.com', 'airtable.com', 'figma.com', 'js.stripe.com', 'paypal.com', 'platform.twitter.com', 'instagram.com', 'facebook.com', 'tiktok.com', 'linkedin.com', 'datawrapper.dwcdn.net', 'canva.com', 'miro.com', 'slideshare.net', 'scribd.com', 'openstreetmap.org', 'youtube.com', 'youtube-nocookie.com', 'youtu.be', 'vimeo.com', 'player.vimeo.com', 'soundcloud.com', 'open.spotify.com', 'maps.google.com', 'www.google.com'] as $trustedHost) {
            if ($host === $trustedHost || substr($host, -strlen('.' . $trustedHost)) === '.' . $trustedHost) {
                return true;
            }
        }

        return false;
    }

    private function sameSite(string $url): bool
    {
        // A localized path can be percent-encoded. Keep the stricter checks on the authority.
        if ($this->homeUrl === '' || !function_exists('wp_parse_url')
            || preg_match('~[\\\\\s]~', $url)
            || !preg_match('~^(?:https?:)?//[^/?#&@%]+(?:[/?#]|$)~i', $url)) {
            return false;
        }
        $home = strtolower((string) wp_parse_url($this->homeUrl, PHP_URL_HOST));
        $host = strtolower((string) wp_parse_url($url, PHP_URL_HOST));
        return $host !== '' && preg_replace('/^www\./', '', $host) === preg_replace('/^www\./', '', $home)
            && wp_parse_url($url, PHP_URL_PORT) === wp_parse_url($this->homeUrl, PHP_URL_PORT);
    }

    private function localRedirect(string $target): bool
    {
        if (preg_match('~[\\\\\x00-\x20]|&(?:#|[a-z]+;)~i', $target)) {
            return false;
        }
        return preg_match('~^(?:/(?!/)|[?#])~', $target) === 1
            || (preg_match('~^https?://~i', $target) && $this->sameSite($target));
    }

    private function containsSuspiciousRedirect(string $value): bool
    {
        $pattern = '~<meta\b[^>]+http-equiv\s*=\s*["\x27]?refresh[^>]+url\s*=\s*|\b(?:window|document|top)\.location(?:\.href|\.replace)?\s*=(?!=)\s*|\blocation\.(?:href|replace)\s*\(\s*~i';
        $offset = 0;
        while (preg_match($pattern, $value, $match, PREG_OFFSET_CAPTURE, $offset)) {
            $offset = $match[0][1] + strlen($match[0][0]);
            $literal = $match[0][0][0] === '<'
                ? '~\G([^<>"\x27\s]+)(?=["\x27]\s*/?>|>)~'
                : '~\G(["\x27])([^"\x27<>]*+)\1\s*(?=[;)}]|</script>|\z)~i';
            if (!preg_match($literal, $value, $target, 0, $offset) || !$this->localRedirect($target[2] ?? $target[1])) {
                return true;
            }
        }
        return false;
    }

    private function containsRemoteLoader(string $value): bool
    {
        return (bool) preg_match('~\b(?:wp_remote_get|wp_remote_post|file_get_contents|curl_exec)\s*\([^)]*https?://~i', $value)
            || (bool) preg_match('~https?://[^"\']+\.(?:php|txt|dat)(?:\?|$)~i', $value);
    }

    private function isSuspiciousCronHook(string $hook): bool
    {
        return (bool) preg_match('~(?:^|[_-])(?:backdoor|shell|payload|inject|base64|eval|malware|cmd)(?:[_-]|$)~i', $hook);
    }

    private function isSuspiciousAdminLogin(string $login): bool
    {
        return (bool) preg_match('~^(?:test|temp|backup|support|service|system|wpservice|wp_service|administrator\d+|admin\d+)$~i', $login);
    }

    private function isValidEmail(string $email): bool
    {
        return $email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL) !== false;
    }

    private function hostChanged(string $expected, string $actual): bool
    {
        $expectedHost = $this->urlHost($expected);
        $actualHost = $this->urlHost($actual);

        return $expectedHost !== '' && $actualHost !== '' && strtolower($expectedHost) !== strtolower($actualHost);
    }

    private function urlHost(string $url): string
    {
        if (function_exists('wp_parse_url')) {
            $parsed = wp_parse_url($url);
            $host = is_array($parsed) ? ($parsed['host'] ?? '') : '';

            return is_string($host) ? $host : '';
        }

        $trimmed = trim($url);
        if ($trimmed === '') {
            return '';
        }

        $withoutScheme = preg_replace('~^[a-z][a-z0-9+.-]*://~i', '', $trimmed) ?: $trimmed;
        $withoutUser = preg_replace('~^[^/@]*@~', '', $withoutScheme) ?: $withoutScheme;
        $hostPort = preg_split('~[/?#]~', $withoutUser, 2)[0] ?? '';
        $host = preg_replace('~:\d+$~', '', $hostPort) ?: $hostPort;

        return trim($host, " \t\n\r\0\x0B[]");
    }

    /**
     * @return array<int,int>|null
     */
    private function adminBaseline(): ?array
    {
        if ($this->adminBaseline !== null) {
            return $this->adminBaseline;
        }

        if (!function_exists('get_option')) {
            return null;
        }

        $baseline = get_option(self::ADMIN_BASELINE_OPTION, null);

        return is_array($baseline) ? array_values(array_unique(array_map('intval', $baseline))) : null;
    }

    /** Accept one reviewed administrator. Without a stored list the first full scan still records every account. */
    private function addToAdminBaseline(int $id): bool
    {
        $baseline = $this->adminBaseline();
        if ($baseline === null || in_array($id, $baseline, true)) {
            return true;
        }
        $baseline[] = $id;
        $this->storeAdminBaseline($baseline);
        if ($this->adminBaseline !== null) {
            $this->adminBaseline = $baseline;
        }

        return in_array($id, (array) get_option(self::ADMIN_BASELINE_OPTION, []), true);
    }

    /**
     * @param array<int,int> $adminIds
     */
    private function storeAdminBaseline(array $adminIds): void
    {
        if (function_exists('update_option')) {
            update_option(self::ADMIN_BASELINE_OPTION, array_values(array_unique(array_map('intval', $adminIds))), false);
        }
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    private function maybeUnserialize($value)
    {
        if (!is_string($value)) {
            return $value;
        }

        $trimmed = trim($value);
        if ($trimmed === '') {
            return $value;
        }

        if (function_exists('is_serialized')) {
            if (!is_serialized($trimmed)) {
                return $value;
            }
        } elseif (!preg_match('~^(?:a|O|s|i|b|d|N;)[:;]~', $trimmed)) {
            return $value;
        }

        $decoded = @unserialize($trimmed, ['allowed_classes' => false]);
        if ($decoded === false && $trimmed !== 'b:0;') {
            return $value;
        }

        return $decoded;
    }

    /**
     * @param mixed $value
     */
    private function flattenText($value, int $depth = 0, ?int &$budget = null): string
    {
        // A stored value can contain itself or repeat a part without end.
        $budget = $budget ?? 200000;
        if (--$budget < 0 || $depth > 32) {
            return '';
        }
        if (is_scalar($value)) {
            return (string) $value;
        }

        if (!is_array($value)) {
            return '';
        }

        $parts = [];
        foreach ($value as $key => $item) {
            $parts[] = (string) $key;
            $parts[] = $this->flattenText($item, $depth + 1, $budget);
        }

        return implode(' ', array_filter($parts, static function (string $part): bool {
            return $part !== '';
        }));
    }

    /**
     * @param array<string,mixed> $row
     */
    private function postEvidence(array $row, string $surface): string
    {
        return 'post=' . (string) ($row['ID'] ?? '') . '; type=' . (string) ($row['post_type'] ?? '') . '; title=' . substr((string) ($row['post_title'] ?? ''), 0, 80) . '; ' . $this->evidence($surface);
    }

    /**
     * @param array<string,mixed> $row
     */
    private function postMetaEvidence(array $row, string $surface): string
    {
        return 'post=' . (string) ($row['post_id'] ?? '') . '; meta_key=' . substr((string) ($row['meta_key'] ?? ''), 0, 80) . '; ' . $this->evidence($surface);
    }

    /**
     * @param array<string,mixed> $row
     */
    private function commentEvidence(array $row, string $surface): string
    {
        return 'comment=' . (string) ($row['comment_ID'] ?? '') . '; post=' . (string) ($row['comment_post_ID'] ?? '') . '; author=' . substr((string) ($row['comment_author'] ?? ''), 0, 80) . '; ' . $this->evidence($surface);
    }

    private function evidence(string $surface): string
    {
        $surface = trim(preg_replace('~\s+~', ' ', $surface) ?: $surface);

        return 'content length ' . strlen($surface) . ' bytes; sha256 ' . substr(hash('sha256', $surface), 0, 16);
    }

    private function adminEvidence(string $login, string $email): string
    {
        return 'login_sha256=' . substr(hash('sha256', strtolower(trim($login))), 0, 16)
            . '; email_sha256=' . substr(hash('sha256', strtolower(trim($email))), 0, 16);
    }

    /**
     * @return array<string,mixed>
     */
    private function issue(string $ruleId, string $type, string $severity, string $description, string $path, string $evidence): array
    {
        return [
            'rule_id' => $ruleId,
            'type' => $type,
            'severity' => $severity,
            'status' => 'active',
            'source' => 'scanner',
            'description' => $description,
            'affected_path' => $path,
            'evidence' => $evidence,
            'threat_id' => 'sx-' . substr(sha1($ruleId . '|' . $path), 0, 29),
        ];
    }
}
