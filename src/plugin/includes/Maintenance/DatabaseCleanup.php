<?php
namespace ShieldX\Maintenance;

use ShieldX\Security\AuditLogger;
use ShieldX\Storage\FileStorage;

defined('ABSPATH') || exit;

final class DatabaseCleanup
{
    public const INDEX = 'shieldx_cleanup_sessions';
    public const RULES = 'shieldx_cleanup_policy';
    private $vault;
    private $inventory;
    private $tempPreview;

    public function __construct()
    {
        $this->vault = new CleanupVault();
        $this->inventory = new CleanupInventory();
    }

    public static function policy(): array
    {
        return CleanupInventory::policy((array) get_option(self::RULES, []));
    }

    public static function history(): array
    {
        return (array) get_option(self::INDEX, []);
    }

    private static function identity(string $id): string
    {
        return hash_hmac('sha256', 'cleanup-key|' . $id, wp_salt('auth'));
    }

    public static function summaries(): array
    {
        $rows = self::history();
        foreach ($rows as &$row) {
            $row['stale'] = ($row['last'] ?? $row['started']) <= time() - 900;
            if (isset($row['signature']) && !hash_equals($row['signature'], self::identity($row['job_id']))) {
                $row['health'] = 'key';
            }
            unset($row['signature']);
        }
        return array_values($rows);
    }

    private function indexOnly(string $id, array $row, string $action, string $reason): array
    {
        $index = self::history();
        $row['health'] = $reason;
        $row['healthAt'] = time();
        if ($action === 'reset') {
            $row['phase'] = 'quarantined';
            $row['expires'] = 0;
            $row['paused'] = false;
        }
        $index[$id] = $row;
        if (!update_option(self::INDEX, $index, false) && self::history() !== $index) {
            throw new \RuntimeException('database');
        }
        return $row;
    }

    private function inspect(array &$s, bool $begin): void
    {
        if ($begin) {
            $s['healthPart'] = $s['healthCount'] = 0;
            $s['health'] = 'checking';
        }
        $until = microtime(true) + 4;
        $end = min($s['packets'], $s['healthPart'] + 100);
        while ($s['healthPart'] < $end && microtime(true) < $until) {
            $rows = $this->vault->get($s['job_id'], 'packet-' . $s['healthPart']);
            $s['healthCount'] += count($rows);
            $s['healthPart']++;
        }
        if ($s['healthPart'] === $s['packets']) {
            if ($s['healthCount'] !== $s['verified']) {
                throw new \RuntimeException('archive');
            }
            $s['health'] = 'healthy';
            $s['healthAt'] = time();
        }
    }

    private function details(array $s, int $part): array
    {
        $titles = array_column($this->vault->get($s['job_id'], 'report-0')['pages'], 'title', 'id');
        $s['details'] = [];
        $end = min($s['parts'], $part + 32);
        while ($part < $end && !$s['details']) {
            foreach ($this->vault->get($s['job_id'], 'scan-' . $part) as $offset => $item) {
                if ($this->inScope($s, $item)) {
                    $key = $part . '-' . $offset;
                    $s['details'][] = array_intersect_key($item, array_flip(['group','id','date','bytes','parent'])) +
                        ['title'=>$titles[$item['parent']] ?? '', 'key'=>$key, 'selected'=>$this->selected($s, $item, $key)];
                }
            }
            $part++;
        }
        $s['detailNext'] = $part;
        return $s;
    }

    private function remember(array $s): void
    {
        $index = self::history();
        $s['signature'] = self::identity($s['job_id']);
        $s['last'] = time();
        if (isset($s['outcomes']) && in_array($s['phase'], ['done','cancelled'], true)) {
            $s['pendingRecovery'] = array_count_values($s['outcomes'])['completed'] ?? 0;
        }
        $index[$s['job_id']] = array_intersect_key($s, array_flip(['job_id','phase','owner','started','expires','scannedAt','cleanupReport','pendingRecovery',
            'stats','protected','results','removed','archived','restored','growth','total','builders','paused','finished','scheduled','deletedResults','signature','last','health','healthAt','healthPart','packets','reconciled','error']));
        if (!update_option(self::INDEX, $index, false) && self::history() !== $index) {
            throw new \RuntimeException('database');
        }
    }

    public function start(array $policy, bool $scheduled = false, bool $overview = false): array
    {
        $policy = CleanupInventory::policy($policy);
        foreach (self::history() as $row) {
            if (!in_array($row['phase'], ['ready','done','cancelled','quarantined'], true)) {
                throw new \RuntimeException('busy');
            }
        }
        if (!$scheduled && !current_user_can('manage_options')) {
            throw new \RuntimeException('permission');
        }
        if (!$scheduled) {
            update_option(self::RULES, $policy, false);
        }
        $s = $this->vault->start([
            'allAreas' => $overview && !$scheduled,
            'owner' => $scheduled ? 0 : get_current_user_id(), 'scheduled' => $scheduled, 'started' => time(),
            'phase' => 'scan', 'policy' => $policy, 'paused' => false, 'stage' => 0, 'after' => 0, 'parts' => 0,
            'stats' => array_fill_keys(CleanupInventory::GROUPS, ['count'=>0,'bytes'=>0]), 'protected' => [],
            'autosaves' => ['items'=>0,'bytes'=>0,'oldest'=>''], 'pages'=>[], 'builders'=>0, 'expires'=>0,
            'archived'=>0, 'removed'=>0, 'restored'=>0, 'results'=>[], 'checked'=>0, 'cache'=>wp_using_ext_object_cache(),
        ]);
        $this->remember($s);
        return $s;
    }

    /** One bounded log scan or archive check per request. Only aggregate results enter the report. */
    private function scanOverview(array &$s): bool
    {
        if (empty($s['area'])) {
            $s['area'] = 'logs';
            $s['overview'] = [
                'logs'=>[], 'temp'=>[],
                'history'=>['sessions'=>0, 'archives'=>0, 'healthy'=>0, 'failed'=>0, 'expiring'=>0, 'isolated'=>0],
            ];
            return false;
        }
        $overview = &$s['overview'];
        if ($s['area'] === 'logs') {
            if (is_multisite() && !current_user_can('manage_network_options')) {
                $overview['logs'] = $overview['temp'] = ['status'=>'restricted'];
            } else {
                try {
                    $scan = LogRotator::fromWordPress()->scanFileLogsForRotation($s['logCursor'] ?? '');
                    $overview['logs'] = array_intersect_key($scan, array_flip([
                        'status','scanned_entries','total_files','total_bytes','excluded_files','marked_files','truncated',
                    ]));
                    if ($scan['status'] === 'running') {
                        $s['logCursor'] = $scan['scan_id'];
                        return false;
                    }
                } catch (\Throwable $error) {
                    $overview['logs'] = ['status'=>'failed'];
                }
            }
            $s['area'] = 'history';
            $s['auditJobs'] = [];
            $s['auditIndex'] = $s['auditPart'] = 0;
            $history = &$overview['history'];
            foreach (self::history() as $id => $row) {
                if ($id === $s['job_id']) {
                    continue;
                }
                $history['sessions']++;
                if ($row['phase'] === 'quarantined') {
                    $history['isolated']++;
                }
                if (!in_array($row['phase'], ['done','cancelled'], true) || empty($row['archived']) ||
                    $row['removed'] <= ($row['cleanupReport']['transients'] ?? 0) || $row['expires'] <= time()) {
                    continue;
                }
                $history['archives']++;
                $history['expiring'] += (int) ($row['expires'] <= time() + 7 * DAY_IN_SECONDS);
                $s['auditJobs'][] = $id;
            }
            return false;
        }
        if ($s['area'] === 'history') {
            $id = $s['auditJobs'][$s['auditIndex']] ?? '';
            if ($id !== '') {
                try {
                    $check = $this->run($id, 'health', ['part'=>$s['auditPart']]);
                    if ($check['health'] === 'checking') {
                        $s['auditPart'] = $check['healthPart'];
                        return false;
                    }
                    $outcome = $check['health'] === 'healthy' ? 'healthy' : 'failed';
                } catch (\Throwable $error) {
                    $outcome = 'failed';
                }
                $overview['history'][$outcome]++;
                $s['auditIndex']++;
                $s['auditPart'] = 0;
                if (isset($s['auditJobs'][$s['auditIndex']])) {
                    return false;
                }
            }
            $s['auditJobs'] = [];
            $s['area'] = 'temp';
            return false;
        }
        if (!$overview['temp']) {
            try {
                $this->tempPreview = LogRotator::fromWordPress()->previewTemporaryFiles();
                $overview['temp'] = array_intersect_key($this->tempPreview, array_flip([
                    'status','scanned_entries','candidate_files','candidate_bytes','candidate_directories','truncated',
                ]));
            } catch (\Throwable $error) {
                $overview['temp'] = ['status'=>'failed'];
            }
        }
        $s['area'] = '';
        return true;
    }

    /** Available only on the request that just reviewed the temporary files. */
    public function currentTempPreview(): ?array
    {
        return $this->tempPreview;
    }

    private function scan(array &$s): void
    {
        $type = ['revisions','comments','transients'][$s['stage']] ?? '';
        if ($type === '') {
            $info = CleanupInsights::advance($this->inventory, $s);
            if ($info === null) {
                return;
            }
            if (!empty($s['allAreas'])) {
                if (!$this->scanOverview($s)) {
                    return;
                }
                $info['overview'] = $s['overview'];
            }
            $s['total'] = $info['total'];
            $s['growth'] = null;
            foreach (array_reverse(self::history()) as $old) {
                if (isset($old['total']) && $old['job_id'] !== $s['job_id']) {
                    $s['growth'] = [$s['total'] - $old['total'], $s['builders'] - $old['builders']];
                    break;
                }
            }
            $pages = array_values($s['pages']);
            usort($pages, static function ($a, $b) { return $b['bytes'] <=> $a['bytes']; });
            $this->vault->put($s['job_id'], 'report-0', compact('pages','info'));
            $s['pages'] = $s['insight'] = [];
            $s['phase'] = 'ready';
            $s['scannedAt'] = time();
            $s['expires'] = time() + 30 * DAY_IN_SECONDS;
            return;
        }
        $rows = $this->inventory->page($type, $s['after'], $s['policy'], $s['started']);
        $eligible = [];
        foreach ($rows as $entry) {
            $s['after'] = $entry['id'];
            $s['checked']++;
            $group = $entry['group'];
            $reason = $entry['reason'];
            if (isset($entry['page'])) {
                $parent = $entry['parent'];
                if (!isset($s['pages'][$parent])) {
                    $s['pages'][$parent] = $entry['page'] + ['bytes'=>0,'meta'=>0,'count'=>0,'eligible'=>0,'saving'=>0,'oldest'=>''];
                }
                $p = &$s['pages'][$parent];
                $p['count']++;
                $p['bytes'] += $entry['bytes'];
                $p['meta'] += $entry['meta'];
                $s['builders'] += (int) ($group === 'elementor');
                if (!$reason) {
                    $p['firstPart'] = $p['firstPart'] ?? $s['parts'];
                    $p['eligible']++;
                    $p['saving'] += $entry['bytes'];
                    $p['oldest'] = $p['oldest'] ? min($p['oldest'], $entry['date']) : $entry['date'];
                }
                unset($p, $entry['page'], $entry['meta']);
                if ($reason === 'autosave') {
                    $s['autosaves']['items']++;
                    $s['autosaves']['bytes'] += $entry['bytes'];
                    $s['autosaves']['oldest'] = $s['autosaves']['oldest'] ? min($s['autosaves']['oldest'], $entry['date']) : $entry['date'];
                }
            }
            if ($reason) {
                self::increment($s['protected'], $reason);
                continue;
            }
            $s['firstGroup'][$group] = $s['firstGroup'][$group] ?? $s['parts'];
            $s['stats'][$group]['count']++;
            $s['stats'][$group]['bytes'] += $entry['bytes'];
            $eligible[] = $entry;
        }
        if ($eligible) {
            $this->vault->put($s['job_id'], 'scan-' . $s['parts']++, $eligible);
        }
        if (count($rows) < 100) {
            $s['stage']++;
            $s['after'] = 0;
        }
    }

    private static function increment(array &$counts, string $key): void
    {
        $counts[$key] = ($counts[$key] ?? 0) + 1;
    }

    private function preview(array &$s, array $args): void
    {
        $groups = array_values(array_intersect(CleanupInventory::GROUPS, (array) ($args['groups'] ?? [])));
        $parents = array_unique(array_map('absint', (array) ($args['pages'] ?? [])));
        $selection = array_intersect_key($s['stats'], array_flip($groups));
        $first = array_intersect_key($s['firstGroup'] ?? [], $selection);
        $ids = [];
        if ($parents) {
            foreach ($this->vault->get($s['job_id'], 'report-0')['pages'] as $page) {
                $g = $page['group'];
                if (in_array($g, $groups, true) || !in_array($page['id'], $parents, true) || !$page['eligible']) {
                    continue;
                }
                $selection[$g] = $selection[$g] ?? ['count'=>0,'bytes'=>0];
                $selection[$g]['count'] += $page['eligible'];
                $selection[$g]['bytes'] += $page['saving'];
                $first[] = $page['firstPart'] ?? 0;
                $ids[] = $page['id'];
            }
        }
        if (!array_sum(array_column($selection, 'count'))) {
            throw new \RuntimeException('empty');
        }
        $s['detailNext'] = $first ? min($first) : 0;
        $s['recordDefaults'] = true;
        $s['exceptions'] = [];
        $s['selection'] = $selection;
        $s['capacity'] = $this->vault->capacity($selection);
        $s['groups'] = $groups;
        $s['ids'] = $ids;
        $s['confirmation'] = bin2hex(random_bytes(16));
        $s['until'] = time() + 900;
    }

    private function inScope(array $s, array $item): bool
    {
        return in_array($item['group'], $s['groups'], true) ||
            (in_array($item['group'], ['wordpress','elementor'], true) && in_array($item['parent'], $s['ids'], true));
    }

    private function selected(array $s, array $item, string $key): bool
    {
        return $this->inScope($s, $item) && (($s['recordDefaults'] ?? true) !== isset($s['exceptions'][$key]));
    }

    /** A refinement reads at most one authenticated scan packet. Never trust client IDs or sizes. */
    private function refine(array &$s, string $key): void
    {
        if ($key === 'clear') {
            $s['selection'] = $s['exceptions'] = [];
            $s['recordDefaults'] = false;
        } else {
            if (!preg_match('/^(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]?)$/D', $key, $match) || (int) $match[1] >= $s['parts']) {
                throw new \RuntimeException('session');
            }
            $item = $this->vault->get($s['job_id'], 'scan-' . $match[1])[(int) $match[2]] ?? null;
            if (!$item || !$this->inScope($s, $item)) {
                throw new \RuntimeException('session');
            }
            $delta = $this->selected($s, $item, $key) ? -1 : 1;
            if (isset($s['exceptions'][$key])) {
                unset($s['exceptions'][$key]);
            } else {
                $s['exceptions'][$key] = true;
            }
            $group = $item['group'];
            $stats = $s['selection'][$group] ?? ['count'=>0, 'bytes'=>0];
            $stats['count'] += $delta;
            $stats['bytes'] += $delta * $item['bytes'];
            if ($stats['count']) {
                $s['selection'][$group] = $stats;
            } else {
                unset($s['selection'][$group]);
            }
        }
        $s['capacity'] = $this->vault->capacity($s['selection']);
        $s['confirmation'] = bin2hex(random_bytes(16));
    }

    private function archive(array &$s, CleanupRecords $writer, float $deadline): void
    {
        if ($s['part'] >= $s['parts']) {
            $s['phase'] = 'verify';
            $s['part'] = $s['verified'] = 0;
            return;
        }
        $batch = $this->vault->get($s['job_id'], 'scan-' . $s['part']);
        $packet = [];
        $bytes = 0;
        while ($s['offset'] < count($batch) && count($packet) < 25 && microtime(true) < $deadline) {
            $key = $s['part'] . '-' . $s['offset'];
            $item = $batch[$s['offset']++];
            if (!$this->selected($s, $item, $key)) {
                continue;
            }
            if ($item['group'] !== 'transients' && $item['bytes'] > 8388608) {
                self::increment($s['results'], 'oversize');
                continue;
            }
            $snapshot = $writer->capture($item);
            if (!$snapshot) {
                self::increment($s['results'], 'changed');
                continue;
            }
            $packet[] = $snapshot;
            if ($snapshot[1] !== null) {
                $s['archived']++;
                $bytes += $item['bytes'];
            }
            if ($bytes >= 1048576) {
                break;
            }
        }
        if ($packet) {
            $this->vault->put($s['job_id'], 'packet-' . $s['packets']++, $packet);
        }
        if ($s['offset'] >= count($batch)) {
            $s['part']++;
            $s['offset'] = 0;
        }
    }

    private function verify(array &$s): void
    {
        if ($s['part'] < $s['packets']) {
            $s['verified'] += count($this->vault->get($s['job_id'], 'packet-' . $s['part']++));
            return;
        }
        if ($s['verified'] + ($s['results']['changed'] ?? 0) + ($s['results']['oversize'] ?? 0) !== array_sum(array_column($s['selection'],'count'))) {
            throw new \RuntimeException('archive');
        }
        $s['phase'] = 'delete';
        $s['part'] = $s['offset'] = 0;
    }

    private static function recordRemoval(array &$s, array $item): void
    {
        $s['removed']++;
        if (isset($s['cleanupReport'])) {
            $s['cleanupReport']['bytes'] += $item['bytes'];
            $s['cleanupReport']['transients'] += (int) ($item['group'] === 'transients');
            if (isset($s['cleanupReport']['groups'][$item['group']])) {
                $s['cleanupReport']['groups'][$item['group']]['removed']++;
                $s['cleanupReport']['groups'][$item['group']]['bytes'] += $item['bytes'];
            }
        }
    }

    private function process(array &$s, CleanupRecords $writer, float $deadline, bool $replay = false): void
    {
        $receipt = new CleanupCommit($s);
        if ($replay && !$receipt->pendingFrom($s['offset'])) {
            return;
        }
        $restore = $s['phase'] === 'restore';
        $id = $s['job_id'];
        if ($s['part'] >= $s['packets']) {
            $s['phase'] = 'done';
            $s['finished'] = time();
            $s['expires'] = $s['expiry'] ?? time() + 30 * DAY_IN_SECONDS;
            return;
        }
        $batch = $this->vault->get($id, 'packet-' . $s['part']);
        if (!$restore && !$replay && isset($batch[$s['offset']]) && $batch[$s['offset']][0]['group'] === 'transients') {
            foreach ($writer->removePairs(array_slice($batch, $s['offset'], null, true), $receipt) as $result) {
                self::increment($s['results'], $result);
                if ($result === 'completed') {
                    self::recordRemoval($s, $batch[$s['offset']][0]);
                }
                $s['offset']++;
            }
        }
        while ($s['offset'] < count($batch) && microtime(true) < $deadline) {
            if ($replay && !$receipt->pendingFrom($s['offset'])) {
                break;
            }
            $record = $batch[$s['offset']];
            $item = $record[0];
            $key = $s['part'] . '-' . $s['offset'];
            if ($restore && ($record[1] === null || ($s['only'] !== 'all' && $key !== $s['only']) ||
                !in_array($s['outcomes'][$key] ?? '', ['completed'], true))) {
                $s['offset']++;
                continue;
            }
            if ($receipt->includes($s['offset'])) {
                $result = $writer->reconcile($record, $restore);
                $s['reconciled'] = ($s['reconciled'] ?? 0) + 1;
            } elseif ($replay) {
                // An uncommitted gap before a later receipt was never deleted.
                $result = 'skipped';
            } else {
                $result = $writer->apply($record, $restore, $receipt, $s['offset']);
            }
            self::increment($s['results'], $result);
            if ($record[1] !== null) {
                if (!$restore) {
                    $s['outcomes'][$key] = $receipt->includes($s['offset']) ? 'completed' : $result;
                } elseif (in_array($result, ['completed','already'], true)) {
                    $s['outcomes'][$key] = 'restored';
                }
            }
            if ($result === 'completed') {
                if ($restore) {
                    $s['restored']++;
                } else {
                    self::recordRemoval($s, $item);
                }
            }
            $s['offset']++;
        }
        if (!$replay && $s['offset'] === count($batch)) {
            $s['part']++;
            $s['offset'] = 0;
        }
    }

    public function run(string $id, string $action, array $args = [], bool $cron = false): array
    {
        $row = self::history()[$id] ?? [];
        if (!$row || $row['phase'] === 'quarantined') {
            throw new \RuntimeException('session');
        }
        $reset = $action === 'reset';
        if ($reset && (($args['confirmation'] ?? '') !== $id || in_array($row['phase'], ['ready','done','cancelled'], true))) {
            throw new \RuntimeException('session');
        }
        if (($reset || $action === 'health') && ($cron || !current_user_can('manage_options'))) {
            throw new \RuntimeException('permission');
        }
        try {
            if (isset($row['signature']) && !hash_equals(self::identity($id), $row['signature'])) {
                throw new \RuntimeException('key');
            }
            $s = $this->vault->read($id);
        } catch (\Throwable $error) {
            if ($reset || $action === 'health') {
                return $this->indexOnly($id, $row, $action, self::reason($error));
            }
            throw $error;
        }
        if ($reset) {
            if (in_array($s['phase'], ['ready','done','cancelled'], true)) {
                $this->remember($s);
                return $s;
            }
            if (strtotime($s['updated_at']) > time() - 900 && !$s['paused']) {
                throw new \RuntimeException('busy');
            }
            $action = 'cancel';
        }
        if (!$cron && $s['scheduled'] && !in_array($action, ['view','cancel'], true)) {
            throw new \RuntimeException('permission');
        }
        $phase = $s['phase'];
        if ($cron && (!$s['scheduled'] || $phase !== 'scan' ||
            ($action !== 'step' && !($action === 'cancel' && ($s['paused'] || CleanupReports::settings()['job'] !== $id))))) {
            throw new \RuntimeException('permission');
        }
        if (!$cron && (!current_user_can('manage_options') ||
            ($s['owner'] !== get_current_user_id() && !in_array($action, ['view','cancel','records','restore','health'], true)))) {
            throw new \RuntimeException('permission');
        }
        if ($s['expires'] && time() >= $s['expires']) {
            throw new \RuntimeException('expired');
        }
        if (in_array($phase, ['delete','restore'], true) && $s['part'] < $s['packets']) {
            try {
                $this->process($s, new CleanupRecords($this->inventory, $s['policy']), INF, true);
            } catch (\Throwable $error) {
                if ($reset && in_array(self::reason($error), ['archive','missing','verification'], true)) {
                    return $this->indexOnly($id, $row, 'reset', self::reason($error));
                }
                throw $error;
            }
            if (($s['reconciled'] ?? 0) > ($s['savedReconciled'] ?? 0)) {
                $s['savedReconciled'] = $s['reconciled'];
                $this->vault->save($s);
                $this->remember($s);
            }
        }
        if ($action === 'view') {
            if ($row['phase'] !== $phase) {
                $this->remember($s);
            }
            return $s;
        }
        if ($action === 'details' && $phase === 'ready' && !empty($s['confirmation']) &&
            $s['until'] >= time() && hash_equals($s['confirmation'], (string) ($args['confirmation'] ?? ''))) {
            return $this->details($s, max(0, (int) ($args['part'] ?? 0)));
        }
        if ($action === 'health' && in_array($phase, ['done','cancelled'], true) && !empty($s['outcomes'])) {
            try {
                $this->inspect($s, empty($args['part']) || ($s['health'] ?? '') !== 'checking');
            } catch (\Throwable $error) {
                $s['health'] = self::reason($error);
                $s['healthAt'] = time();
            }
            $this->vault->save($s);
            $this->remember($s);
            return $s;
        }
        if ($action === 'records') {
            $part = max(0, (int) ($args['part'] ?? 0));
            $s['records'] = [];
            if ($part < ($s['packets'] ?? 0)) {
                foreach ($this->vault->get($id, 'packet-' . $part) as $offset => $row) {
                    $key = "$part-$offset";
                    if ($row[1] !== null && in_array($s['outcomes'][$key] ?? '', ['completed'], true)) {
                        $s['records'][] = array_intersect_key($row[0], array_flip(['id','date','group','parent'])) + ['key'=>$key];
                    }
                }
            }
            return $s;
        }
        $active = in_array($phase, ['scan','archive','verify','delete','checking','restore'], true);
        if (is_multisite() && !in_array($action, ['cancel','pause','resume'], true) && $phase !== 'scan') {
            throw new \RuntimeException('permission');
        }
        if ($action === 'preview' && $phase === 'ready' && !$s['scheduled']) {
            $this->idle($s);
            $this->preview($s, $args);
        } elseif ($action === 'refine' && $phase === 'ready' && !$s['scheduled'] &&
                !empty($s['confirmation']) && $s['until'] >= time() && hash_equals($s['confirmation'], (string) ($args['confirmation'] ?? ''))) {
            $this->idle($s);
            $this->refine($s, (string) ($args['only'] ?? ''));
        } elseif ($action === 'confirm' && $phase === 'ready' && !$s['scheduled'] &&
                !empty($s['confirmation']) && $s['until'] >= time() && hash_equals($s['confirmation'], (string) ($args['confirmation'] ?? ''))) {
            $this->idle($s);
            if (!array_sum(array_column($s['selection'], 'count'))) {
                throw new \RuntimeException('empty');
            }
            if ($this->vault->capacity($s['selection'])['low']) {
                throw new \RuntimeException('storage');
            }
            $s['attempt'] = bin2hex(random_bytes(12));
            $s['phase'] = 'archive';
            $s['cleanupReport'] = [
                'selected'=>array_sum(array_column($s['selection'], 'count')),
                'groups'=>array_map(static function ($group) {
                    return ['selected'=>$group['count'], 'estimate'=>$group['bytes'], 'removed'=>0, 'bytes'=>0];
                }, $s['selection']),
                'before'=>CleanupInsights::allocatedBytes($this->inventory),
                'bytes'=>0, 'transients'=>0,
            ];
            $s['expires'] = $s['part'] = $s['offset'] = $s['packets'] = 0;
            $s['outcomes'] = [];
            $s['confirmation'] = '';
        } elseif ($action === 'restore' && in_array($phase, ['done','cancelled'], true) && !empty($s['outcomes'])) {
            $this->idle($s);
            $only = (string) ($args['only'] ?? '');
            if ($only !== 'all' && !isset($s['outcomes'][$only])) {
                throw new \RuntimeException('session');
            }
            $s['owner'] = get_current_user_id();
            $s['only'] = $only;
            $s['expiry'] = $s['expires'];
            $s['expires'] = 0;
            $s['attempt'] = bin2hex(random_bytes(12));
            $s['phase'] = 'checking';
            $s['healthPart'] = 0;
            $s['error'] = '';
            $s['part'] = $s['offset'] = 0;
            $s['deletedResults'] = $s['deletedResults'] ?? $s['results'];
            $s['results'] = [];
        } elseif ($action === 'cancel' && $active) {
            $s['phase'] = 'cancelled';
            $s['expires'] = $s['expiry'] ?? time() + 30 * DAY_IN_SECONDS;
            $s['paused'] = false;
        } elseif ($active && in_array($action, ['pause','resume'], true)) {
            if ($phase === 'checking' && $action === 'resume' && !empty($s['error'])) {
                $s['healthPart'] = 0;
            }
            $s['paused'] = $action === 'pause';
            $s['error'] = '';
        } elseif ($action === 'step' && $active && !$s['paused']) {
            $deadline = microtime(true) + 4.7;
            $writer = new CleanupRecords($this->inventory, $s['policy']);
            try {
                do {
                    if ($phase === 'scan') {
                        $this->scan($s);
                    } elseif ($phase === 'checking') {
                        $this->inspect($s, !$s['healthPart']);
                        if ($s['health'] === 'healthy') {
                            $s['phase'] = 'restore';
                        }
                    } elseif ($phase === 'archive') {
                        $this->archive($s, $writer, $deadline);
                    } elseif ($phase === 'verify') {
                        $this->verify($s);
                    } else {
                        $this->process($s, $writer, $deadline);
                    }
                    if (!in_array($phase, ['delete','restore','checking'], true)) {
                        $this->vault->save($s);
                    }
                } while (empty($s['area']) && $s['phase'] === $phase && microtime(true) < $deadline && !in_array($phase, ['delete','restore','checking'], true));
            } catch (\Throwable $exception) {
                $s = $this->vault->read($id);
                $s['paused'] = true;
                $s['error'] = self::reason($exception);
                if ($phase === 'checking') {
                    $s['health'] = $s['error'];
                    $s['healthAt'] = time();
                }
                self::increment($s['results'], 'failed');
                $this->vault->save($s);
                $this->remember($s);
                throw $exception;
            }
        } else {
            throw new \RuntimeException('session');
        }
        if (isset($s['cleanupReport']) && !isset($s['cleanupReport']['ended']) &&
            in_array($s['phase'], ['done','cancelled'], true) && !isset($s['deletedResults'])) {
            $s['cleanupReport']['after'] = CleanupInsights::allocatedBytes($this->inventory);
            $s['cleanupReport']['ended'] = time();
        }
        $this->vault->save($s);
        if ($phase !== $s['phase'] || $action !== 'step' || time() - ($row['last'] ?? 0) >= 60) {
            $this->remember($s);
        }
        if ($phase !== $s['phase'] && in_array($s['phase'], ['ready','done','cancelled'], true)) {
            (new AuditLogger(FileStorage::fromWordPress()))->info('maintenance.database_cleanup_' . $s['phase'],
                ['removed'=>$s['removed'], 'restored'=>$s['restored'], 'results'=>$s['results']]);
        }
        return $s;
    }

    private function idle(array $s): void
    {
        foreach (self::history() as $entry) {
            if ($entry['job_id'] !== $s['job_id'] && !in_array($entry['phase'], ['ready','done','cancelled','quarantined'], true)) {
                throw new \RuntimeException('busy');
            }
        }
        if ($s['phase'] === 'ready' && (self::policy() !== $s['policy'] || time() - $s['started'] > DAY_IN_SECONDS)) {
            throw new \RuntimeException('stale');
        }
    }

    public static function reason(\Throwable $e): string
    {
        return in_array($e->getMessage(), ['storage','database','busy','archive','encryption','session','permission',
            'expired','empty','delete','verification','engine','oversize','missing','key','stale'], true) ? $e->getMessage() : 'failed';
    }

    public function response(array $s, bool $report = false): array
    {
        $public = array_intersect_key($s, array_flip(['job_id','started','expires','phase','part','parts','packets','stats','scannedAt','cleanupReport',
            'area','stage','overview','protected','results','archived','removed','restored','checked','autosaves','growth','builders','selection','verified','offset',
            'confirmation','paused','cache','records','error','scheduled','deletedResults','policy','capacity','details','detailNext','reconciled','health','healthAt','healthPart','until']));
        if ($report && isset($s['total'])) {
            $public += $this->vault->get($s['job_id'], 'report-0');
        }
        return $public;
    }

    public function purge(): void
    {
        $index = self::history();
        foreach ($index as $id => $row) {
            if ($row['expires'] && $row['expires'] <= time()) {
                try {
                    $state = $this->vault->read($id);
                } catch (\Throwable $error) {
                    continue;
                }
                if ($state['expires'] && $state['expires'] <= time() && $this->vault->expire($id)) {
                    unset($index[$id]);
                    update_option(self::INDEX, $index, false);
                }
                break;
            }
        }
    }
}
