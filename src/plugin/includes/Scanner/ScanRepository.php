<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

use ShieldX\Database\SchemaInstaller;
use ShieldX\Support\WordPressPaths;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- SHIELD-X uses plugin-owned table names built from $wpdb->prefix; value placeholders are still prepared where user data is used.

class ScanRepository
{
    // The column ignores letter case and accents, but such files can exist side by side. Compare the exact bytes.
    private const EXACT_PATH = 'BINARY CONVERT(affected_path USING utf8mb4)';
    // An old connection can use another character set, so the value needs the same conversion.
    private const EXACT_VALUE = 'BINARY CONVERT(%s USING utf8mb4)';

    private const IGNORED_PATHS_OPTION = 'shieldx_scanner_ignored_paths';
    private const IGNORED_PATH_HASHES_OPTION = 'shieldx_scanner_ignored_path_hashes';
    private const IGNORED_RULES_OPTION = 'shieldx_scanner_ignored_rules';
    /** Ignored findings of plugins, themes, WordPress and server software, by finding ID. */
    private const IGNORED_FINDINGS_OPTION = 'shieldx_scanner_ignored_findings';
    private const TABLES = ['files', 'scans', 'threats'];
    /** Path prefixes of findings that are not files, by scanner section. Every other path is a file. */
    private const SECTION_PREFIXES = [
        'database' => ['db:'],
        'vulnerability' => ['plugin:', 'theme:', 'core:', 'php:', 'software:'],
    ];

    /** @var object|null */
    private $wpdb;

    /** @var int */
    private $storageFailures = 0;

    public function __construct($wpdb = null)
    {
        $this->wpdb = $wpdb;
    }

    public static function fromWordPress(): self
    {
        global $wpdb;

        return new self($wpdb);
    }

    public function available(): bool
    {
        return is_object($this->wpdb) && isset($this->wpdb->prefix);
    }

    /** Number of scanner lookups and finding writes that the database refused in this object's lifetime. */
    public function storageFailures(): int
    {
        return $this->storageFailures;
    }

    public function startScan(string $scanId, string $type): void
    {
        if (!$this->available()) {
            return;
        }

        $inserted = $this->wpdb->insert($this->table('scans'), [
            'scan_id' => $scanId,
            'type' => $type,
            'status' => 'running',
            'started_at' => current_time('mysql', true),
            'files_total' => 0,
            'files_scanned' => 0,
            'threats_found' => 0,
            'threats_cleaned' => 0,
            'results' => null,
        ]);
        if ($inserted === false || $inserted === 0) {
            throw new \RuntimeException('Could not create the scan history record.');
        }
        $this->endOneTimeIgnores();
    }

    /**
     * 'Ignore once' lasts until the next scan starts. The finding is open again, and its file is read again so the scan
     * can close it if the problem is gone. Other scans check every item, so they reopen their own findings.
     */
    private function endOneTimeIgnores(): void
    {
        $cursor = 0;
        do {
            $rows = $this->rows($this->wpdb->prepare(
                'SELECT id, threat_id, rule_id, affected_path, content_hash FROM ' . $this->table('threats') . " WHERE source = 'scanner' AND status = 'ignored' AND rule_id LIKE %s AND id > %d ORDER BY id ASC LIMIT 500",
                'SX-SCAN-%',
                $cursor
            ));
            foreach ($rows as $row) {
                $cursor = max($cursor, (int) ($row['id'] ?? 0));
                if ($this->isIgnored($row)) {
                    continue;
                }
                $this->requireRescan((string) ($row['affected_path'] ?? ''));
                if (empty($this->wpdb->last_error)) {
                    $this->wpdb->update($this->table('threats'), ['status' => 'active', 'resolved_at' => null, 'resolved_by' => null], ['id' => (int) ($row['id'] ?? 0), 'status' => 'ignored']);
                }
            }
        } while (count($rows) === 500);
    }

    /**
     * @param array<string,mixed> $results
     */
    public function finishScan(string $scanId, string $status, int $filesTotal, int $filesScanned, int $threatsFound, array $results): void
    {
        if (!$this->available()) {
            return;
        }

        // Findings are persisted independently in the threats table. Keep the
        // scan summary truthful as well: storing only the first N records made
        // large scans appear silently incomplete to callers that inspect the
        // results JSON. Presentation code can paginate its own view.
        $json = wp_json_encode($results);
        if (!is_string($json)) {
            if ($status !== 'failed') {
                throw new \RuntimeException('Could not encode scan history.');
            }
            return;
        }

        $fields = [
            'status' => $status,
            'completed_at' => current_time('mysql', true),
            'files_total' => $filesTotal,
            'files_scanned' => $filesScanned,
            'threats_found' => $threatsFound,
            'results' => $json,
        ];
        $updated = $this->wpdb->update($this->table('scans'), $fields, ['scan_id' => $scanId]);
        if ($updated === 0) {
            // Zero affected rows can mean an idempotent retry or a missing scan.
            $row = $this->row($this->wpdb->prepare(
                "SELECT * FROM " . $this->table('scans') . " WHERE scan_id = %s LIMIT 1",
                $scanId
            ));
            $updated = $row && !array_diff_assoc($fields, $row);
        }
        // Failure reporting is best effort. Preserve the original error.
        if (!$updated && $status !== 'failed') {
            throw new \RuntimeException('Could not save scan history.');
        }
    }

    public function failRunningScansOlderThan(string $cutoffMysql, string $reason): void
    {
        if (!$this->available() || $cutoffMysql === '') {
            return;
        }

        $json = wp_json_encode([
            'status' => 'failed',
            'error' => $reason,
        ]);

        $this->wpdb->query($this->wpdb->prepare(
            'UPDATE ' . $this->table('scans') . " SET status = 'failed', completed_at = %s, results = %s WHERE status = 'running' AND started_at < %s",
            current_time('mysql', true),
            is_string($json) ? $json : null,
            $cutoffMysql
        ));
    }

    public function retireScan(string $scanId): void
    {
        if (!$this->available()) {
            return;
        }
        // Keep existing counters, results and independently stored findings.
        if ($this->wpdb->update($this->table('scans'), [
            'status' => 'failed',
            'completed_at' => current_time('mysql', true),
        ], ['scan_id' => $scanId]) === false) {
            throw new \RuntimeException('Retired scan status could not be recorded.');
        }
    }

    /**
     * @return array<string,mixed>|null
     */
    public function fileRecord(string $path): ?array
    {
        if (!$this->available() || get_option('shieldx_schema_version') !== SchemaInstaller::SCHEMA_VERSION) {
            return null;
        }
        if (WordPressPaths::corePrefix() !== '') {
            return $this->fileRecords([$path])[$path] ?? null;
        }

        $row = $this->wpdb->get_row($this->wpdb->prepare(
            'SELECT file_hash, file_size, engine_version, last_modified, metadata_changed, scan_time FROM ' . $this->table('files') . ' WHERE path_digest = %s LIMIT 1',
            hash('sha256', $path)
        ), ARRAY_A);

        return is_array($row) ? $row : null;
    }

    /**
     * Give the open findings that an older scan saved under another name for the same file its current name. A finding
     * that both names have is kept once.
     *
     * @return string The current name, or the given name when nothing proves that it means another file.
     */
    public function adoptCurrentPath(string $path): string
    {
        if (!$this->available() || ScanFile::otherPath($path) === '') {
            return $path;
        }
        $current = ScanFile::currentPath($path);
        $record = $this->storedFileRecords([$path])[$path] ?? [];
        $rows = $this->rows($this->wpdb->prepare(
            'SELECT * FROM ' . $this->table('threats') . " WHERE source = 'scanner' AND status = 'active' AND affected_path = %s",
            $path
        ));
        foreach ($rows as $row) {
            $id = (string) ($row['threat_id'] ?? '');
            $rule = (string) ($row['rule_id'] ?? '');
            $hash = $this->issueContentHash($row);
            if ($hash === '' && !empty($record['scan_time']) && $record['scan_time'] === ($row['last_detected'] ?? '')) {
                $hash = $this->issueContentHash($record);
            }
            $name = ScanFile::currentPath($path, $hash);
            if ($name === $path || ($row['affected_path'] ?? '') !== $path || $id !== ScanRuleEngine::threatId($rule, $path)) {
                continue;
            }
            $current = $name;
            $newId = ScanRuleEngine::threatId($rule, $name);
            $existing = $this->issueByThreatId($newId);
            if ($existing === null) {
                $this->storageFailures += $this->wpdb->update($this->table('threats'), ['threat_id' => $newId, 'affected_path' => $name], ['threat_id' => $id]) === false ? 1 : 0;
                continue;
            }
            // The same content can already be accepted under the current name. Other content must stay visible.
            if ($existing['status'] === 'active' || ($hash !== '' && $this->issueContentHash($existing) === $hash) || $this->markIssueStatus($newId, 'active')) {
                $this->markIssueStatus($id, 'resolved');
            }
        }

        return $current;
    }

    /**
     * Files below the WordPress folder by the name that older scans outside the admin area could have used for them.
     *
     * @param array<int,string> $paths
     * @return array<string,string>
     */
    private function olderNames(array $paths): array
    {
        $older = [];
        foreach (WordPressPaths::corePrefix() !== '' ? $paths : [] as $path) {
            $name = ScanFile::olderName($path);
            if ($name !== '') {
                $older[$name] = $path;
            }
        }

        return $older;
    }

    /**
     * @param array<int,string> $paths
     * @return array<string,array<string,mixed>>
     */
    public function fileRecords(array $paths): array
    {
        $records = $this->storedFileRecords($paths);
        if (WordPressPaths::corePrefix() === '') {
            return $records;
        }
        foreach ($records as $path => $row) {
            // An older scan can have saved this record for the file with the same name below the WordPress folder.
            if (ScanFile::currentPath((string) $path, (string) ($row['file_hash'] ?? '')) !== (string) $path) {
                unset($records[$path]);
            }
        }
        $older = $this->olderNames(array_diff($paths, array_keys($records)));
        foreach ($older !== [] ? $this->storedFileRecords(array_map('strval', array_keys($older))) : [] as $name => $row) {
            if (ScanFile::currentPath((string) $name, (string) ($row['file_hash'] ?? '')) === ($older[$name] ?? '')) {
                $records[$older[$name]] = $row;
            }
        }

        return $records;
    }

    /**
     * @param array<int,string> $paths
     * @return array<string,array<string,mixed>>
     */
    private function storedFileRecords(array $paths): array
    {
        if (!$this->available() || get_option('shieldx_schema_version') !== SchemaInstaller::SCHEMA_VERSION) {
            return [];
        }

        $paths = $this->cleanPathList($paths);
        if (empty($paths)) {
            return [];
        }

        $records = [];
        foreach (array_chunk($paths, 500) as $chunk) {
            $placeholders = implode(',', array_fill(0, count($chunk), '%s'));
            $digests = array_map(static function (string $path): string {
                return hash('sha256', $path);
            }, $chunk);
            $query = 'SELECT file_path, file_hash, file_size, engine_version, last_modified, metadata_changed, scan_time FROM ' . $this->table('files') . " WHERE path_digest IN ({$placeholders})";
            // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Placeholder list is generated from sanitized path count; every value is passed to prepare.
            $rows = $this->rows($this->wpdb->prepare(
                $query,
                ...$digests
            ), $available);
            $this->storageFailures += $available ? 0 : 1;

            foreach ($rows as $row) {
                $path = (string) ($row['file_path'] ?? '');
                if ($path === '') {
                    continue;
                }

                unset($row['file_path']);
                $records[$path] = $row;
            }
        }

        return $records;
    }

    /**
     * @param array<int,string> $paths
     * @return array<int,string>
     */
    public function activeScannerIssuePaths(array $paths): array
    {
        if (!$this->available()) {
            return [];
        }

        $paths = $this->cleanPathList($paths);
        if (empty($paths)) {
            return [];
        }

        $active = [];
        foreach (array_chunk($paths, 500) as $chunk) {
            $placeholders = implode(',', array_fill(0, count($chunk), '%s'));
            // DISTINCT would drop one of two files whose names differ only in letter case or accents.
            $query = 'SELECT affected_path FROM ' . $this->table('threats') . " WHERE source = 'scanner' AND status = 'active' AND affected_path IN ({$placeholders})";
            // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Placeholder list is generated from sanitized path count; every value is passed to prepare.
            $rows = $this->rows($this->wpdb->prepare(
                $query,
                ...$chunk
            ), $available);
            $this->storageFailures += $available ? 0 : 1;

            foreach ($rows as $row) {
                $path = (string) ($row['affected_path'] ?? '');
                if ($path !== '') {
                    $active[] = $path;
                }
            }
        }

        // A file below the WordPress folder can also have findings under the name that older scheduled scans used.
        $older = $this->olderNames($paths);
        foreach ($older !== [] ? $this->activeScannerIssuePaths(array_map('strval', array_keys($older))) : [] as $name) {
            if (isset($older[$name]) && $this->adoptCurrentPath($name) === $older[$name]) {
                $active[] = $older[$name];
            }
        }

        return array_values(array_unique($active));
    }

    /**
     * @param array<string,mixed> $file
     */
    public function refreshFileMetadata(array $file): void
    {
        if (!$this->available() || get_option('shieldx_schema_version') !== SchemaInstaller::SCHEMA_VERSION) {
            return;
        }
        // An overlapping scan may already have replaced this baseline.
        $this->wpdb->query($this->wpdb->prepare(
            'UPDATE ' . $this->table('files') . ' SET file_size = %d, last_modified = %s, metadata_changed = %s
             WHERE path_digest = %s AND file_hash = %s AND engine_version = %s',
            (int) $file['size'],
            $file['modified_at'],
            $file['metadata_changed_at'] ?? $file['modified_at'],
            hash('sha256', $file['path']),
            $file['hash'],
            ScanRuleEngine::ENGINE_VERSION
        ));
    }

    /** Make the next scan inspect the content again, also when the file has the same hash. The hash itself stays trusted. */
    public function requireRescan(string $path): void
    {
        if (!$this->available() || get_option('shieldx_schema_version') !== SchemaInstaller::SCHEMA_VERSION) {
            return;
        }
        $this->wpdb->query($this->wpdb->prepare(
            'UPDATE ' . $this->table('files') . " SET engine_version = '' WHERE path_digest = %s",
            hash('sha256', $path)
        ));
        foreach (array_keys($this->olderNames([$path])) as $name) {
            $this->requireRescan((string) $name);
        }
    }

    /**
     * Earlier versions saved nothing for a file that matched only ignored rules, so the files to read again are not
     * known. The next scan reads every file once, as it does after an update of the scanner.
     */
    private function requireRescanForRule(string $ruleId): void
    {
        // Database and vulnerability scans do not skip unchanged items.
        if (!$this->available() || strpos($ruleId, 'SX-DB-') === 0 || strpos($ruleId, 'SX-VULN-') === 0
            || get_option('shieldx_schema_version') !== SchemaInstaller::SCHEMA_VERSION) {
            return;
        }
        $this->wpdb->query('UPDATE ' . $this->table('files') . " SET engine_version = '' WHERE engine_version <> ''");
    }

    /** @param array<string,mixed> $file */
    public function recordFileBaseline(array $file): void
    {
        if (!$this->available() || get_option('shieldx_schema_version') !== SchemaInstaller::SCHEMA_VERSION) {
            return;
        }

        $path = (string) ($file['path'] ?? '');
        $hash = (string) ($file['hash'] ?? '');

        if ($path === '' || $hash === '') {
            return;
        }

        $data = [
            'file_path' => $path,
            'file_hash' => $hash,
            'file_size' => (int) ($file['size'] ?? 0),
            'last_modified' => (string) ($file['modified_at'] ?? current_time('mysql', true)),
            'metadata_changed' => (string) ($file['metadata_changed_at'] ?? $file['modified_at'] ?? current_time('mysql', true)),
            'plugin_slug' => (string) ($file['plugin_slug'] ?? ''),
            'is_core' => !empty($file['is_core']) ? 1 : 0,
            'is_modified' => 0,
            'scan_time' => current_time('mysql', true),
        ];

        $this->wpdb->query($this->wpdb->prepare(
            'INSERT INTO ' . $this->table('files') . ' (file_path, path_digest, file_hash, engine_version, file_size, last_modified, metadata_changed, plugin_slug, is_core, is_modified, scan_time)
             VALUES (%s, %s, %s, %s, %d, %s, %s, %s, %d, %d, %s)
             ON DUPLICATE KEY UPDATE
                engine_version = IF(file_hash = VALUES(file_hash) AND LENGTH(VALUES(engine_version)) = 0, engine_version, VALUES(engine_version)),
                file_hash = VALUES(file_hash),
                file_size = VALUES(file_size),
                last_modified = VALUES(last_modified),
                metadata_changed = VALUES(metadata_changed),
                plugin_slug = VALUES(plugin_slug),
                is_core = VALUES(is_core),
                is_modified = VALUES(is_modified),
                scan_time = VALUES(scan_time)',
            [
                $data['file_path'],
                hash('sha256', $data['file_path']),
                $data['file_hash'],
                (string) ($file['engine_version'] ?? ''),
                $data['file_size'],
                $data['last_modified'],
                $data['metadata_changed'],
                $data['plugin_slug'],
                $data['is_core'],
                $data['is_modified'],
                $data['scan_time'],
            ]
        ));
    }

    /**
     * @param array<string,mixed> $issue
     */
    public function upsertIssue(array $issue): void
    {
        if (!$this->available()) {
            return;
        }

        $threatId = (string) ($issue['threat_id'] ?? '');

        if ($threatId === '') {
            return;
        }

        // An ignored finding is saved too, so it can be shown again when the ignore is removed.
        $ignored = $this->isIgnored($issue);
        if (!$ignored) {
            $this->forgetIgnoredFinding($threatId);
        }

        $now = current_time('mysql', true);
        $existingId = $this->wpdb->get_var($this->wpdb->prepare(
            'SELECT id FROM ' . $this->table('threats') . ' WHERE threat_id = %s LIMIT 1',
            $threatId
        ));
        $description = (string) ($issue['description'] ?? '');
        $evidence = (string) ($issue['evidence'] ?? '');

        if ($evidence !== '') {
            $description .= "\n\nEvidence: " . $evidence;
        }

        $data = [
            'rule_id' => (string) ($issue['rule_id'] ?? ''),
            'type' => (string) ($issue['type'] ?? 'scanner'),
            'severity' => (string) ($issue['severity'] ?? 'medium'),
            'status' => $ignored ? 'ignored' : 'active',
            'source' => 'scanner',
            'description' => ScanFile::text($description),
            'affected_path' => (string) ($issue['affected_path'] ?? ''),
            'content_hash' => $this->issueContentHash($issue) ?: null,
            'last_detected' => $now,
            'resolved_at' => $ignored ? $now : null,
            'resolved_by' => $ignored ? 0 : null,
        ];

        if ($existingId) {
            $written = $this->wpdb->update($this->table('threats'), $data, ['threat_id' => $threatId]);
        } else {
            $data['threat_id'] = $threatId;
            $data['first_detected'] = $now;
            $written = $this->wpdb->insert($this->table('threats'), $data);
        }
        $this->storageFailures += $written === false ? 1 : 0;
    }

    /**
     * @return array<string,mixed>|null
     */
    public function issueByThreatId(string $threatId): ?array
    {
        if (!$this->available() || !$this->validThreatId($threatId)) {
            return null;
        }

        $row = $this->row($this->wpdb->prepare(
            'SELECT * FROM ' . $this->table('threats') . ' WHERE threat_id = %s LIMIT 1',
            $threatId
        ));

        return $row ? $this->formatIssue($row) : null;
    }

    public function quarantineContentHash(array $issue): string
    {
        $hash = $this->issueContentHash($issue);
        if ($hash === '' && ($issue['affected_path'] ?? '') !== '') {
            $record = $this->fileRecord((string) $issue['affected_path']);
            // Older findings predate stored content hashes. Use only a matching scan timestamp.
            if (!empty($record['scan_time']) && $record['scan_time'] === ($issue['last_detected'] ?? '')) {
                $hash = $this->issueContentHash($record);
            }
        }

        return $hash;
    }

    public function markIssueStatus(string $threatId, string $status, int $userId = 0): bool
    {
        if (!$this->available() || !$this->validThreatId($threatId)) {
            return false;
        }

        $allowed = ['active', 'resolved', 'ignored', 'quarantined', 'restored'];
        if (!in_array($status, $allowed, true)) {
            return false;
        }

        $data = ['status' => $status];
        if ($status !== 'active') {
            $data['resolved_at'] = current_time('mysql', true);
            $data['resolved_by'] = max(0, $userId);
        } else {
            $data['resolved_at'] = null;
            $data['resolved_by'] = null;
        }

        return $this->wpdb->update($this->table('threats'), $data, ['threat_id' => $threatId]) !== false;
    }

    public function ignoreIssue(string $threatId, string $scope, int $userId = 0): bool
    {
        $issue = $this->issueByThreatId($threatId);
        if (!$issue) {
            return false;
        }

        if ($scope === 'file') {
            $path = (string) ($issue['affected_path'] ?? '');
            if ($path === '' || strpos($path, 'db:') === 0) {
                return false;
            }
            if (self::isComponentPath($path)) {
                return $this->addIgnoredFinding($issue) && $this->markIssueStatus($threatId, 'ignored', $userId);
            }

            $hash = $this->currentIssueFileHash($issue);
            if ($hash === '') {
                return false;
            }

            if (!$this->addIgnoredPath($path, $hash)) {
                return false;
            }
            $this->markScannerIssuesForPath($path, 'ignored', $userId);
            return true;
        }

        if ($scope === 'rule') {
            $ruleId = (string) ($issue['rule_id'] ?? '');
            if ($ruleId === '') {
                return false;
            }

            if (!$this->addIgnoredRule($ruleId)) {
                return false;
            }
            $this->markScannerIssuesForRule($ruleId, 'ignored', $userId);
            return true;
        }

        // The next scan must show the finding again, also when Cleanup deleted its row before that scan.
        if (strpos((string) ($issue['rule_id'] ?? ''), 'SX-SCAN-') === 0) {
            $this->requireRescan((string) ($issue['affected_path'] ?? ''));
        }

        return $this->markIssueStatus($threatId, 'ignored', $userId);
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function quarantinedIssues(int $limit = 10): array
    {
        if (!$this->available()) {
            return [];
        }

        $rows = $this->rows($this->wpdb->prepare(
            "SELECT * FROM " . $this->table('threats') . " WHERE source = 'scanner' AND status = 'quarantined' ORDER BY resolved_at DESC, last_detected DESC LIMIT %d",
            max(1, min(100, $limit))
        ));

        return array_map([$this, 'formatIssue'], $rows);
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function issuesForPath(string $path, int $limit = 10): array
    {
        if (!$this->available() || $path === '') {
            return [];
        }

        $rows = $this->rows($this->wpdb->prepare(
            "SELECT * FROM " . $this->table('threats') . " WHERE source = 'scanner' AND status = 'active' AND affected_path = %s ORDER BY FIELD(severity, 'critical', 'high', 'medium', 'low'), last_detected DESC LIMIT %d",
            $path,
            max(1, min(50, $limit))
        ));

        return array_map([$this, 'formatIssue'], $rows);
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function activeIssues(int $limit = 100, ?bool &$available = null): array
    {
        $available = false;
        if (!$this->available()) {
            return [];
        }

        $sql = "SELECT * FROM " . $this->table('threats') . " WHERE source = 'scanner' AND status = 'active' ORDER BY FIELD(severity, 'critical', 'high', 'medium', 'low'), last_detected DESC";
        if ($limit > 0) {
            $sql .= $this->wpdb->prepare(' LIMIT %d', max(1, $limit));
        }
        $rows = $this->rows($sql, $available);

        return array_map([$this, 'formatIssue'], $rows);
    }

    /**
     * One page of the active findings of one scanner section, with the real total of that section.
     *
     * @param string $section 'file', 'database' or 'vulnerability'
     * @return array{issues:array<int,array<string,mixed>>,total:int,page:int,pages:int,available:bool}
     */
    public function activeIssuesForSection(string $section, int $page = 1, int $perPage = 250): array
    {
        $result = ['issues' => [], 'total' => 0, 'page' => 1, 'pages' => 1, 'available' => false];
        if (!$this->available()) {
            return $result;
        }

        $prefixes = self::SECTION_PREFIXES[$section] ?? array_merge(...array_values(self::SECTION_PREFIXES));
        $match = '(' . implode(' OR ', array_fill(0, count($prefixes), "COALESCE(affected_path, '') LIKE BINARY %s")) . ')';
        $where = " FROM %i WHERE source = %s AND status = %s AND " . (isset(self::SECTION_PREFIXES[$section]) ? $match : 'NOT ' . $match);
        $args = array_merge(['scanner', 'active'], array_map(static function (string $prefix): string {
            return $prefix . '%';
        }, $prefixes));

        $countSql = $this->prepareTableSql('SELECT COUNT(*)' . $where, 'threats', $args);
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- prepareTableSql() allowlists the table and prepares the identifier and every value.
        $total = $countSql !== '' ? $this->wpdb->get_var($countSql) : null;
        if (!is_numeric($total) || !empty($this->wpdb->last_error)) {
            return $result;
        }

        $perPage = max(1, min(250, $perPage));
        $result['total'] = (int) $total;
        $result['pages'] = max(1, (int) ceil($result['total'] / $perPage));
        $result['page'] = max(1, min($result['pages'], $page));
        $result['available'] = true;
        if ($result['total'] > 0) {
            $rows = $this->rows($this->prepareTableSql(
                'SELECT *' . $where . " ORDER BY FIELD(severity, 'critical', 'high', 'medium', 'low'), last_detected DESC, id DESC LIMIT %d OFFSET %d",
                'threats',
                array_merge($args, [$perPage, ($result['page'] - 1) * $perPage])
            ), $result['available']);
            $result['issues'] = array_map([$this, 'formatIssue'], $rows);
        }

        return $result;
    }

    /**
     * The newest scan with a saved result that included the database.
     *
     * @return array<string,mixed>|null
     */
    public function latestDatabaseScan(): ?array
    {
        if (!$this->available()) {
            return null;
        }

        return $this->formatScan($this->row($this->prepareTableSql(
            'SELECT * FROM %i WHERE results LIKE %s ORDER BY started_at DESC, id DESC LIMIT 1',
            'scans',
            ['%"database\_selected":true%']
        )));
    }

    public function activeIssueCountForPath(string $path): int
    {
        if (!$this->available() || $path === '') {
            return 0;
        }

        return (int) $this->wpdb->get_var($this->wpdb->prepare(
            'SELECT COUNT(*) FROM ' . $this->table('threats') . " WHERE source = 'scanner' AND status = 'active' AND affected_path = %s",
            $path
        ));
    }

    /**
     * @return array{paths:array<int,string>,rules:array<int,string>,findings:array<string,array{hash:string,path:string,rule:string,title:string}>}
     */
    public function ignoredCatalog(): array
    {
        return [
            'paths' => $this->ignoredPaths(),
            'rules' => $this->ignoredRules(),
            'findings' => $this->ignoredFindings(),
        ];
    }

    public function removeIgnoredItem(string $type, string $value, int $userId = 0): bool
    {
        $type = in_array($type, ['rule', 'finding'], true) ? $type : 'path';
        $value = trim($value);
        if ($value === '') {
            return false;
        }

        if ($type === 'finding') {
            $removed = $this->forgetIgnoredFinding($value);
            if ($removed) {
                $this->reactivateIgnoredScannerIssues('threat_id', $value);
            }

            return $removed;
        }

        if ($type === 'rule') {
            $removed = $this->removeOptionListValue(self::IGNORED_RULES_OPTION, $value);
            if ($removed) {
                $this->requireRescanForRule($value);
                $this->reactivateIgnoredScannerIssues('rule_id', $value);
            }

            return $removed;
        }

        $removed = $this->removeOptionListValue(self::IGNORED_PATHS_OPTION, $value);
        if ($removed) {
            if (!$this->removeIgnoredPathHashes($value)) {
                return false;
            }
            $this->requireRescan($value);
            $this->reactivateIgnoredScannerIssues('affected_path', $value);
        }

        return $removed;
    }

    /**
     * @param array<int,string> $activeThreatIds
     * @param array<int,string> $inspectedPaths
     */
    public function resolveScannerIssuesForInspectedPaths(array $activeThreatIds, array $inspectedPaths): void
    {
        $this->resolveInspectedPathIssues($activeThreatIds, $inspectedPaths, false);
    }

    /** Resolve inventory findings while preserving advisories and related virtual-patch recommendations. */
    public function resolveInventoryIssuesWithoutAdvisoryCoverage(array $activeThreatIds, array $inspectedPaths): void
    {
        $this->resolveInspectedPathIssues($activeThreatIds, $inspectedPaths, true);
    }

    /**
     * Resolve vulnerability findings of components that are no longer installed.
     * @param string $prefix Path prefix, "plugin:" or "theme:".
     * @param array<int,string> $installedPaths
     */
    public function resolveMissingComponentIssues(string $prefix, array $installedPaths): void
    {
        if (!$this->available() || !in_array($prefix, ['plugin:', 'theme:'], true)) {
            return;
        }

        $sql = 'UPDATE ' . $this->table('threats') . " SET status = 'resolved', resolved_at = %s WHERE source = 'scanner' AND status = 'active' AND rule_id LIKE %s AND affected_path LIKE %s";
        $installedPaths = array_values(array_unique(array_map('strval', $installedPaths)));
        if ($installedPaths !== []) {
            $sql .= ' AND affected_path NOT IN (' . implode(',', array_fill(0, count($installedPaths), '%s')) . ')';
        }
        $this->wpdb->query($this->wpdb->prepare($sql, array_merge([current_time('mysql', true), 'SX-VULN-%', $prefix . '%'], $installedPaths)));
    }

    private function resolveInspectedPathIssues(array $activeThreatIds, array $inspectedPaths, bool $keepAdvisories): void
    {
        if (!$this->available()) {
            return;
        }

        $inspectedPaths = array_values(array_unique(array_filter(array_map('strval', $inspectedPaths))));

        if (empty($inspectedPaths)) {
            return;
        }

        $activeThreatIds = array_values(array_unique(array_filter(array_map('strval', $activeThreatIds))));
        $now = current_time('mysql', true);

        foreach (array_chunk($inspectedPaths, 1000) as $pathChunk) {
            $pathPlaceholders = implode(',', array_fill(0, count($pathChunk), self::EXACT_VALUE));
            $sql = 'UPDATE ' . $this->table('threats') . " SET status = 'resolved', resolved_at = %s WHERE source = 'scanner' AND status = 'active' AND " . self::EXACT_PATH . " IN ({$pathPlaceholders})";
            if ($keepAdvisories) {
                $sql .= " AND type NOT IN ('vulnerability_advisory', 'vulnerability_virtual_patch')";
            }
            if ($activeThreatIds !== []) {
                $threatPlaceholders = implode(',', array_fill(0, count($activeThreatIds), '%s'));
                $sql .= " AND threat_id NOT IN ({$threatPlaceholders})";
            }
            $this->wpdb->query($this->wpdb->prepare($sql, array_merge([$now], $pathChunk, $activeThreatIds)));
        }
    }

    /**
     * Resolve one page against disk-backed membership sets instead of building
     * an unbounded NOT IN list at the end of a progressive scan.
     * @param array<int,string> $completedPrefixes
     * @return array{cursor:int,done:bool}
     */
    public function resolveScannerIssuesFromResults(\ShieldX\Storage\ScanResultStore $results, array $completedPrefixes, int $cursor, string $scanStartedAt): array
    {
        if (!$this->available()) {
            return ['cursor' => $cursor, 'done' => true];
        }
        $started = strtotime($scanStartedAt);
        if ($started === false) {
            throw new \RuntimeException('Scan start time is invalid.');
        }
        $startedMysql = gmdate('Y-m-d H:i:s', $started);
        $rows = $this->rows($this->wpdb->prepare(
            'SELECT id, threat_id, affected_path FROM ' . $this->table('threats') . " WHERE source = 'scanner' AND status = 'active' AND id > %d AND last_detected < %s ORDER BY id ASC LIMIT 250",
            max(0, $cursor),
            $startedMysql
        ));
        if (!empty($this->wpdb->last_error)) {
            throw new TemporaryScanFailure('Scan result reconciliation query failed.');
        }
        foreach ($rows as $row) {
            $cursor = max($cursor, (int) ($row['id'] ?? 0));
            $path = (string) ($row['affected_path'] ?? '');
            $inspected = $results->contains('paths', $path);
            foreach ($completedPrefixes as $prefix) {
                $inspected = $inspected || ($prefix !== '' && strpos($path, $prefix) === 0);
            }
            $threatId = (string) ($row['threat_id'] ?? '');
            if ($inspected && !$results->contains('active', $threatId)) {
                // Recheck detection time at UPDATE too, so a concurrent scan
                // cannot have its newer finding cleared by this older scan.
                if ($this->wpdb->query($this->wpdb->prepare(
                    'UPDATE ' . $this->table('threats') . " SET status = 'resolved', resolved_at = %s WHERE threat_id = %s AND source = 'scanner' AND status = 'active' AND last_detected < %s",
                    current_time('mysql', true),
                    $threatId,
                    $startedMysql
                )) === false) {
                    throw new TemporaryScanFailure('Scan result reconciliation update failed.');
                }
            }
        }

        return ['cursor' => $cursor, 'done' => count($rows) < 250];
    }

    /**
     * Resolve one page of file findings whose file is gone.
     *
     * @param callable(string):bool $isAbsent
     * @return array{cursor:int,done:bool}
     */
    public function resolveAbsentFileIssues(callable $isAbsent, int $cursor, string $scanStartedAt): array
    {
        $started = strtotime($scanStartedAt);
        if (!$this->available() || $started === false) {
            return ['cursor' => $cursor, 'done' => true];
        }
        $rows = $this->rows($this->wpdb->prepare(
            'SELECT id, threat_id, affected_path FROM ' . $this->table('threats') . " WHERE source = 'scanner' AND status = 'active' AND rule_id LIKE %s AND id > %d AND last_detected < %s ORDER BY id ASC LIMIT 250",
            'SX-SCAN-%',
            max(0, $cursor),
            gmdate('Y-m-d H:i:s', $started)
        ), $available);
        if (!$available) {
            throw new TemporaryScanFailure('Findings for deleted files could not be read from the database.');
        }
        foreach ($rows as $row) {
            $cursor = max($cursor, (int) ($row['id'] ?? 0));
            $path = (string) ($row['affected_path'] ?? '');
            $threatId = (string) ($row['threat_id'] ?? '');
            if ($this->validThreatId($threatId) && $isAbsent($path) && !$this->resolveAbsentFile($path, $threatId)) {
                throw new TemporaryScanFailure('A finding for a deleted file could not be updated.');
            }
        }

        return ['cursor' => $cursor, 'done' => count($rows) < 250];
    }

    /** Close a finding of a deleted file. The same malware must be found again if the file comes back. */
    public function resolveAbsentFile(string $path, string $threatId, int $userId = 0): bool
    {
        $this->requireRescan($path);

        return $this->markIssueStatus($threatId, 'resolved', $userId);
    }

    /**
     * Quarantine the other open findings of a file that was just moved away.
     *
     * @return array<int,string> Their threat IDs.
     */
    public function quarantineOtherFileIssues(string $path, string $threatId, int $userId = 0): array
    {
        $this->requireRescan($path);
        if (!$this->available() || $path === '') {
            return [];
        }
        $rows = $this->rows($this->wpdb->prepare(
            'SELECT threat_id, affected_path FROM ' . $this->table('threats') . " WHERE source = 'scanner' AND status = 'active' AND rule_id LIKE %s AND affected_path = %s ORDER BY id ASC",
            'SX-SCAN-%',
            $path
        ));
        $moved = [];
        foreach ($rows as $row) {
            $id = (string) ($row['threat_id'] ?? '');
            // The column ignores letter case, but two such files can exist.
            if ($id !== $threatId && ($row['affected_path'] ?? '') === $path && $this->markIssueStatus($id, 'quarantined', $userId)) {
                $moved[] = $id;
            }
        }

        return $moved;
    }

    /**
     * Resolve scanner findings only after a complete deterministic database phase.
     *
     * @param array<int,string> $activeThreatIds
     * @param array<int,string> $pathPrefixes
     */
    public function resolveScannerIssuesForPathPrefixes(array $activeThreatIds, array $pathPrefixes): void
    {
        if (!$this->available()) {
            return;
        }

        $pathPrefixes = array_values(array_unique(array_filter(array_map('strval', $pathPrefixes))));
        $activeThreatIds = array_values(array_unique(array_filter(array_map('strval', $activeThreatIds))));
        if ($pathPrefixes === []) {
            return;
        }

        $now = current_time('mysql', true);
        foreach ($pathPrefixes as $prefix) {
            $like = method_exists($this->wpdb, 'esc_like') ? $this->wpdb->esc_like($prefix) . '%' : addcslashes($prefix, '_%\\') . '%';
            if ($activeThreatIds === []) {
                $sql = 'UPDATE ' . $this->table('threats') . " SET status = 'resolved', resolved_at = %s WHERE source = 'scanner' AND status = 'active' AND affected_path LIKE %s";
                $this->wpdb->query($this->wpdb->prepare($sql, $now, $like));
                continue;
            }

            $threatPlaceholders = implode(',', array_fill(0, count($activeThreatIds), '%s'));
            $sql = 'UPDATE ' . $this->table('threats') . " SET status = 'resolved', resolved_at = %s WHERE source = 'scanner' AND status = 'active' AND affected_path LIKE %s AND threat_id NOT IN ({$threatPlaceholders})";
            $this->wpdb->query($this->wpdb->prepare($sql, array_merge([$now, $like], $activeThreatIds)));
        }
    }

    /**
     * @param array<int,string> $paths
     * @param array<int,string> $types
     */
    public function resolveScannerIssuesForPathTypes(array $paths, array $types): void
    {
        if (!$this->available()) {
            return;
        }

        $paths = array_values(array_unique(array_filter(array_map('strval', $paths))));
        $types = array_values(array_unique(array_filter(array_map('strval', $types))));

        if (empty($paths) || empty($types)) {
            return;
        }

        $now = current_time('mysql', true);
        $pathPlaceholders = implode(',', array_fill(0, count($paths), '%s'));
        $typePlaceholders = implode(',', array_fill(0, count($types), '%s'));
        $sql = 'UPDATE ' . $this->table('threats') . " SET status = 'resolved', resolved_at = %s WHERE source = 'scanner' AND status = 'active' AND affected_path IN ({$pathPlaceholders}) AND type IN ({$typePlaceholders})";

        $this->wpdb->query($this->wpdb->prepare($sql, array_merge([$now], $paths, $types)));
    }

    public function markScannerIssuesForPath(string $path, string $status, int $userId = 0): bool
    {
        if (!$this->available() || $path === '') {
            return false;
        }

        return $this->closePathIssues($path, $status, $userId) !== false;
    }

    /** @return int|bool Rows changed, or false on a database error. */
    private function closePathIssues(string $path, string $status, int $userId)
    {
        return $this->wpdb->query($this->wpdb->prepare(
            'UPDATE ' . $this->table('threats') . " SET status = %s, resolved_at = %s, resolved_by = %d WHERE source = 'scanner' AND status = 'active' AND affected_path = %s AND " . self::EXACT_PATH . ' = BINARY CONVERT(%s USING utf8mb4)',
            $status,
            current_time('mysql', true),
            max(0, $userId),
            $path,
            $path
        ));
    }

    public function markScannerIssuesForRule(string $ruleId, string $status, int $userId = 0): bool
    {
        if (!$this->available() || $ruleId === '') {
            return false;
        }

        $data = [
            'status' => $status,
            'resolved_at' => current_time('mysql', true),
            'resolved_by' => max(0, $userId),
        ];

        return $this->wpdb->update($this->table('threats'), $data, [
            'source' => 'scanner',
            'rule_id' => $ruleId,
            'status' => 'active',
        ]) !== false;
    }

    public function resolveVerifiedCoreFileIssues(string $path, int $userId = 0): int
    {
        if (!$this->available() || $path === '' || strpos($path, 'db:') === 0) {
            return 0;
        }

        $count = (int) $this->wpdb->get_var($this->wpdb->prepare(
            'SELECT COUNT(*) FROM ' . $this->table('threats') . " WHERE source = 'scanner' AND status = 'active' AND affected_path = %s AND " . self::EXACT_PATH . ' = BINARY CONVERT(%s USING utf8mb4)',
            $path,
            $path
        ));

        if ($count <= 0) {
            return 0;
        }

        $this->closePathIssues($path, 'resolved', $userId);

        return $count;
    }

    /**
     * @return array<string,mixed>
     */
    public function summary(int $issueLimit = 10, int $scanLimit = 5): array
    {
        if (!$this->available()) {
            return self::emptySummary();
        }

        $issueLimit = max(1, min(100, $issueLimit));
        $scanLimit = max(1, min(50, $scanLimit));
        $activeIssuesSql = $this->prepareTableSql(
            'SELECT COUNT(*) FROM %i WHERE source = %s AND status = %s',
            'threats',
            ['scanner', 'active']
        );
        $trackedFilesSql = $this->prepareTableSql(
            'SELECT COUNT(*) FROM %i',
            'files'
        );
        $lastScanSql = $this->prepareTableSql(
            'SELECT * FROM %i ORDER BY started_at DESC, id DESC LIMIT 1',
            'scans'
        );
        $issuesSql = $this->prepareTableSql(
            "SELECT * FROM %i WHERE source = %s AND status = %s ORDER BY FIELD(severity, 'critical', 'high', 'medium', 'low'), last_detected DESC LIMIT %d",
            'threats',
            ['scanner', 'active', $issueLimit]
        );
        $scanRunsSql = $this->prepareTableSql(
            'SELECT * FROM %i ORDER BY started_at DESC, id DESC LIMIT %d',
            'scans',
            [$scanLimit]
        );

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- prepareTableSql() allowlists the table and prepares both the %i identifier and value placeholders.
        $activeIssues = $activeIssuesSql !== '' ? $this->wpdb->get_var($activeIssuesSql) : null;
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- prepareTableSql() allowlists and prepares the %i table identifier.
        $trackedFiles = $trackedFilesSql !== '' ? $this->wpdb->get_var($trackedFilesSql) : null;
        $lastScan = $lastScanSql !== '' ? $this->row($lastScanSql) : null;
        $available = is_numeric($activeIssues) && is_numeric($trackedFiles) && $lastScanSql !== '' && empty($this->wpdb->last_error);
        $issues = $issuesSql !== '' ? $this->rows($issuesSql) : [];
        $available = $available && $issuesSql !== '' && empty($this->wpdb->last_error);
        $scanRuns = $scanRunsSql !== '' ? $this->rows($scanRunsSql) : [];
        $available = $available && $scanRunsSql !== '' && empty($this->wpdb->last_error);
        $severityCounts = $this->counts('severity');
        $available = $available && empty($this->wpdb->last_error);
        $typeCounts = $this->counts('type');
        $available = $available && empty($this->wpdb->last_error);
        $quarantine = $this->quarantinedIssues(10);
        $available = $available && empty($this->wpdb->last_error);

        return [
            'engine_version' => ScanRuleEngine::ENGINE_VERSION,
            'mode' => 'local_quick_scan',
            'available' => $available,
            'partial' => !$available && is_numeric($activeIssues) && is_numeric($trackedFiles),
            'active_issues' => (int) $activeIssues,
            'tracked_files' => (int) $trackedFiles,
            'severity_counts' => $severityCounts,
            'type_counts' => $typeCounts,
            'last_scan' => $this->formatScan($lastScan),
            'issues' => array_map([$this, 'formatIssue'], $issues),
            'scan_runs' => array_map([$this, 'formatScan'], $scanRuns),
            'quarantined_issues' => $quarantine,
            'ignored' => $this->ignoredCatalog(),
        ];
    }

    /**
     * @return array<string,mixed>|null
     */
    public function scanById(string $scanId): ?array
    {
        if (!$this->available() || !preg_match('/^[a-f0-9]{32}$/i', $scanId)) {
            return null;
        }

        $row = $this->row($this->wpdb->prepare(
            "SELECT * FROM " . $this->table('scans') . " WHERE scan_id = %s LIMIT 1",
            $scanId
        ));

        if (!$row) {
            return null;
        }

        return $this->formatScanDetail($row);
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function recentShadowScans(int $limit = 8): array
    {
        if (!$this->available()) {
            return [];
        }

        $rows = $this->rows($this->wpdb->prepare(
            "SELECT * FROM " . $this->table('scans') . " ORDER BY started_at DESC, id DESC LIMIT %d",
            max(10, min(80, $limit * 10))
        ));
        $scans = [];

        foreach ($rows as $row) {
            $scan = $this->formatScanDetail($row);
            if (!is_array($scan)) {
                continue;
            }

            $shadowItems = isset($scan['shadow_changed_items']) && is_array($scan['shadow_changed_items']) ? $scan['shadow_changed_items'] : [];
            if ((string) ($scan['scan_mode'] ?? '') !== 'shadow' && empty($shadowItems)) {
                continue;
            }

            $scans[] = $scan;
            if (count($scans) >= max(1, min(20, $limit))) {
                break;
            }
        }

        return $scans;
    }

    /**
     * @return array<string,mixed>
     */
    public static function emptySummary(): array
    {
        return [
            'engine_version' => ScanRuleEngine::ENGINE_VERSION,
            'mode' => 'local_quick_scan',
            'active_issues' => 0,
            'tracked_files' => 0,
            'severity_counts' => [],
            'type_counts' => [],
            'last_scan' => null,
            'issues' => [],
            'scan_runs' => [],
            'quarantined_issues' => [],
            'ignored' => ['paths' => [], 'rules' => [], 'findings' => []],
        ];
    }

    private function table(string $name): string
    {
        if (!in_array($name, self::TABLES, true)) {
            return '';
        }

        return (string) $this->wpdb->prefix . 'shieldx_' . $name;
    }

    /**
     * @param array<int,mixed> $args
     */
    private function prepareTableSql(string $sql, string $table, array $args = []): string
    {
        $tableName = $this->table($table);
        if ($tableName === '' || !method_exists($this->wpdb, 'prepare')) {
            return '';
        }

        if ($this->supportsIdentifierPlaceholders()) {
            $prepared = $this->wpdb->prepare($sql, $tableName, ...$args);

            return is_string($prepared) ? $prepared : '';
        }

        $quoted = $this->quoteIdentifier($tableName);
        if ($quoted === '') {
            return '';
        }

        $sql = str_replace('%i', $quoted, $sql);
        if ($args === []) {
            return $sql;
        }

        $prepared = $this->wpdb->prepare($sql, ...$args);

        return is_string($prepared) ? $prepared : '';
    }

    private function supportsIdentifierPlaceholders(): bool
    {
        return method_exists($this->wpdb, 'has_cap') && $this->wpdb->has_cap('identifier_placeholders');
    }

    private function quoteIdentifier(string $identifier): string
    {
        if ($identifier === '' || preg_match('/^[A-Za-z0-9_]+$/', $identifier) !== 1) {
            return '';
        }

        return '`' . str_replace('`', '``', $identifier) . '`';
    }

    /**
     * @return array<string,mixed>|null
     */
    private function row(string $sql): ?array
    {
        if ($sql === '') {
            return null;
        }

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Callers pass only wpdb::prepare() or prepareTableSql() output.
        $row = $this->wpdb->get_row($sql, ARRAY_A);

        return is_array($row) ? $row : null;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    private function rows(string $sql, ?bool &$available = null): array
    {
        if ($sql === '') {
            return [];
        }

        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- Callers pass only wpdb::prepare() or prepareTableSql() output.
        $rows = $this->wpdb->get_results($sql, ARRAY_A);

        $available = is_array($rows) && empty($this->wpdb->last_error);
        return is_array($rows) ? $rows : [];
    }

    /**
     * @return array<string,int>
     */
    private function counts(string $column): array
    {
        $allowed = ['severity', 'type'];
        if (!in_array($column, $allowed, true)) {
            return [];
        }

        $sql = $this->prepareTableSql(
            'SELECT ' . $column . ', COUNT(*) as count FROM %i WHERE source = %s AND status = %s GROUP BY ' . $column,
            'threats',
            ['scanner', 'active']
        );
        if ($sql === '') {
            return [];
        }

        $rows = $this->rows($sql);
        $counts = [];

        foreach ($rows as $row) {
            $key = (string) ($row[$column] ?? '');
            if ($key !== '') {
                $counts[$key] = (int) ($row['count'] ?? 0);
            }
        }

        return $counts;
    }

    /**
     * @param array<int,string> $paths
     * @return array<int,string>
     */
    private function cleanPathList(array $paths): array
    {
        $clean = [];
        foreach ($paths as $path) {
            $path = trim((string) $path);
            if ($path !== '') {
                $clean[] = $path;
            }
        }

        return array_values(array_unique($clean));
    }

    /**
     * @param array<string,mixed>|null $row
     * @return array<string,mixed>|null
     */
    private function formatScan(?array $row): ?array
    {
        if (!$row) {
            return null;
        }

        $shadowChangedItems = $this->scanResultsValue($row, 'shadow_changed_items', []);
        $shadowChangedItems = is_array($shadowChangedItems) ? array_values(array_filter($shadowChangedItems, 'is_array')) : [];

        return [
            'scan_id' => (string) ($row['scan_id'] ?? ''),
            'type' => (string) ($row['type'] ?? ''),
            'status' => (string) ($row['status'] ?? ''),
            'started_at' => (string) ($row['started_at'] ?? ''),
            'completed_at' => (string) ($row['completed_at'] ?? ''),
            'files_total' => (int) ($row['files_total'] ?? 0),
            'files_scanned' => (int) ($row['files_scanned'] ?? 0),
            'threats_found' => (int) ($row['threats_found'] ?? 0),
            'scope' => (string) ($this->scanResultsValue($row, 'scope', 'all')),
            'scope_label' => (string) ($this->scanResultsValue($row, 'scope_label', 'Full site baseline')),
            'files_skipped' => (int) ($this->scanResultsValue($row, 'files_skipped', 0)),
            'files_excluded' => (int) ($this->scanResultsValue($row, 'files_excluded', 0)),
            'files_hash_checked' => (int) ($this->scanResultsValue($row, 'files_hash_checked', 0)),
            'files_changed' => (int) ($this->scanResultsValue($row, 'files_changed', 0)),
            'files_new' => (int) ($this->scanResultsValue($row, 'files_new', 0)),
            'shadow_copies_created' => (int) ($this->scanResultsValue($row, 'shadow_copies_created', 0)),
            'shadow_changes_pending' => (int) ($this->scanResultsValue($row, 'shadow_changes_pending', 0)),
            'shadow_changed_count' => count($shadowChangedItems),
            'shadow_changed_items' => $shadowChangedItems,
            'scan_mode' => (string) ($this->scanResultsValue($row, 'scan_mode', 'scan')),
            'database_selected' => !empty($this->scanResultsValue($row, 'database_selected', false)),
            'database_available' => !empty($this->scanResultsValue($row, 'database_available', false)),
            'database_items_scanned' => (int) ($this->scanResultsValue($row, 'database_items_scanned', 0)),
            'database_issues_found' => (int) ($this->scanResultsValue($row, 'database_issues_found', 0)),
            'duration_ms' => (int) ($this->scanResultsValue($row, 'duration_ms', 0)),
            'smart_mode' => (string) ($this->scanResultsValue($row, 'smart_mode', 'mtime_hash_incremental')),
        ];
    }

    /**
     * @param array<string,mixed> $row
     * @return array<string,mixed>
     */
    private function formatScanDetail(array $row): array
    {
        $scan = $this->formatScan($row) ?: [];
        $results = $this->decodedResults($row);
        $issues = isset($results['issues']) && is_array($results['issues']) ? $results['issues'] : [];

        $scan['results'] = $results;
        $scan['issues'] = array_values(array_filter($issues, 'is_array'));
        $scan['error'] = (string) ($results['error'] ?? '');
        $scan['truncated'] = !empty($results['truncated']);
        $scan['scope_path'] = (string) ($results['scope_path'] ?? '');
        $scan['engine_version'] = (string) ($results['engine_version'] ?? ScanRuleEngine::ENGINE_VERSION);

        return $scan;
    }

    /**
     * @param array<string,mixed> $row
     * @param mixed $default
     * @return mixed
     */
    private function scanResultsValue(array $row, string $key, $default)
    {
        $decoded = $this->decodedResults($row);

        if (!is_array($decoded) || !array_key_exists($key, $decoded)) {
            return $default;
        }

        return $decoded[$key];
    }

    /**
     * @param array<string,mixed> $row
     * @return array<string,mixed>
     */
    private function decodedResults(array $row): array
    {
        if (!isset($row['results']) || !is_string($row['results']) || $row['results'] === '') {
            return [];
        }

        $decoded = \ShieldX\Support\Json::decodeArray($row['results']);

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param array<string,mixed> $row
     * @return array<string,mixed>
     */
    private function formatIssue(array $row): array
    {
        return [
            'threat_id' => (string) ($row['threat_id'] ?? ''),
            'source' => (string) ($row['source'] ?? ''),
            'rule_id' => (string) ($row['rule_id'] ?? ''),
            'type' => (string) ($row['type'] ?? ''),
            'severity' => (string) ($row['severity'] ?? ''),
            'status' => (string) ($row['status'] ?? ''),
            'description' => (string) ($row['description'] ?? ''),
            'affected_path' => (string) ($row['affected_path'] ?? ''),
            'content_hash' => (string) ($row['content_hash'] ?? ''),
            'first_detected' => (string) ($row['first_detected'] ?? ''),
            'last_detected' => (string) ($row['last_detected'] ?? ''),
            'resolved_at' => (string) ($row['resolved_at'] ?? ''),
            'resolved_by' => (int) ($row['resolved_by'] ?? 0),
        ];
    }

    private function validThreatId(string $threatId): bool
    {
        return preg_match('/^sx-[a-f0-9]{16,40}$/i', $threatId) === 1;
    }

    /**
     * True when the owner chose to ignore this finding, its file or its rule until the choice is removed.
     *
     * @param array<string,mixed> $issue
     */
    public function isIgnored(array $issue): bool
    {
        $path = (string) ($issue['affected_path'] ?? '');
        $ruleId = (string) ($issue['rule_id'] ?? '');
        $hash = $this->issueContentHash($issue);

        foreach ($hash !== '' ? array_keys($this->olderNames([$path])) : [] as $name) {
            if (in_array($this->ignoredPathHashKey((string) $name, $hash), $this->ignoredPathHashes(), true) && ScanFile::currentPath((string) $name, $hash) === $path) {
                return true;
            }
        }

        $finding = $this->ignoredFindings()[(string) ($issue['threat_id'] ?? '')] ?? null;
        // The hash also covers the advisory and the installed version, so a changed one is shown again.
        if ($finding !== null && $hash !== '' && hash_equals($finding['hash'], $hash)) {
            return true;
        }

        return ($path !== '' && $hash !== '' && in_array($this->ignoredPathHashKey($path, $hash), $this->ignoredPathHashes(), true))
            || ($ruleId !== '' && in_array($ruleId, $this->ignoredRules(), true));
    }

    /**
     * @return array<int,string>
     */
    private function ignoredPaths(): array
    {
        return $this->optionList(self::IGNORED_PATHS_OPTION);
    }

    /**
     * @return array<int,string>
     */
    private function ignoredPathHashes(): array
    {
        return $this->optionList(self::IGNORED_PATH_HASHES_OPTION);
    }

    /**
     * @return array<int,string>
     */
    private function ignoredRules(): array
    {
        return $this->optionList(self::IGNORED_RULES_OPTION);
    }

    private static function isComponentPath(string $path): bool
    {
        foreach (self::SECTION_PREFIXES['vulnerability'] as $prefix) {
            if (strpos($path, $prefix) === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<string,array{hash:string,path:string,rule:string,title:string}>
     */
    private function ignoredFindings(): array
    {
        if (!function_exists('get_option')) {
            return [];
        }
        $findings = [];
        foreach ((array) get_option(self::IGNORED_FINDINGS_OPTION, []) as $id => $finding) {
            if ($this->validThreatId((string) $id) && is_array($finding) && is_string($finding['hash'] ?? null)) {
                $findings[(string) $id] = [
                    'hash' => $finding['hash'],
                    'path' => (string) ($finding['path'] ?? ''),
                    'rule' => (string) ($finding['rule'] ?? ''),
                    'title' => (string) ($finding['title'] ?? ''),
                ];
            }
        }

        return $findings;
    }

    /** @param array<string,mixed> $issue */
    private function addIgnoredFinding(array $issue): bool
    {
        $id = (string) $issue['threat_id'];
        $hash = $this->issueContentHash($issue);
        // Findings of 2.7.16 and older have no hash until the next vulnerability scan.
        if ($hash === '') {
            return false;
        }
        $findings = $this->ignoredFindings();
        $findings[$id] = [
            'hash' => $hash,
            'path' => (string) $issue['affected_path'],
            'rule' => (string) $issue['rule_id'],
            'title' => explode("\n", (string) $issue['description'])[0],
        ];
        update_option(self::IGNORED_FINDINGS_OPTION, $findings, false);

        return ($this->ignoredFindings()[$id]['hash'] ?? '') === $hash;
    }

    private function forgetIgnoredFinding(string $threatId): bool
    {
        $findings = $this->ignoredFindings();
        if (!isset($findings[$threatId])) {
            return false;
        }
        unset($findings[$threatId]);
        update_option(self::IGNORED_FINDINGS_OPTION, $findings, false);

        return !isset($this->ignoredFindings()[$threatId]);
    }

    private function addIgnoredPath(string $path, string $hash): bool
    {
        $pathAdded = $this->addOptionListValue(self::IGNORED_PATHS_OPTION, $path);
        $hashAdded = $pathAdded && $this->addOptionListValue(self::IGNORED_PATH_HASHES_OPTION, $this->ignoredPathHashKey($path, $hash));
        if ($pathAdded && !$hashAdded) {
            $this->removeOptionListValue(self::IGNORED_PATHS_OPTION, $path);
        }

        return $pathAdded && $hashAdded;
    }

    private function addIgnoredRule(string $ruleId): bool
    {
        return $this->addOptionListValue(self::IGNORED_RULES_OPTION, $ruleId);
    }

    private function ignoredPathHashKey(string $path, string $hash): string
    {
        return $path . '|' . strtolower($hash);
    }

    /**
     * @param array<string,mixed> $issue
     */
    private function issueContentHash(array $issue): string
    {
        $hash = strtolower((string) ($issue['content_hash'] ?? $issue['file_hash'] ?? $issue['hash'] ?? ''));

        return preg_match('/^[a-f0-9]{64}$/', $hash) === 1 ? $hash : '';
    }

    /**
     * @param array<string,mixed> $issue
     */
    private function currentIssueFileHash(array $issue): string
    {
        $hash = $this->issueContentHash($issue);
        if ($hash !== '') {
            return $hash;
        }

        $rawPath = str_replace('\\', '/', (string) ($issue['affected_path'] ?? ''));
        if ($rawPath === '' || strpos($rawPath, 'db:') === 0 || strpos($rawPath, '/') === 0 || preg_match('/^[A-Za-z]:\//', $rawPath) === 1 || !defined('ABSPATH')) {
            return '';
        }
        $path = ScanRuleEngine::normalizePath($rawPath);
        if ($path === '' || preg_match('~(^|/)\.\.(?:/|$)~', $path) === 1) {
            return '';
        }

        $root = realpath(WordPressPaths::root());
        if (!is_string($root) || $root === '') {
            return '';
        }
        $root = rtrim(str_replace('\\', '/', $root), '/');
        $absolute = ScanFile::absolute($path, $root);
        $absoluteReal = realpath($absolute);
        if (!is_string($absoluteReal) || !is_file($absolute) || is_link($absolute) || is_link($absoluteReal)) {
            return '';
        }
        $absoluteReal = str_replace('\\', '/', $absoluteReal);
        if ($absoluteReal !== $root && strpos($absoluteReal, $root . '/') !== 0) {
            return '';
        }

        $computed = hash_file('sha256', $absoluteReal);

        return is_string($computed) && preg_match('/^[a-f0-9]{64}$/', $computed) === 1 ? strtolower($computed) : '';
    }

    /**
     * @return array<int,string>
     */
    private function optionList(string $option): array
    {
        if (!function_exists('get_option')) {
            return [];
        }

        try {
            $value = get_option($option, []);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X scanner option %s read failed: %s', $option, $error->getMessage()));

            return [];
        }
        if (!is_array($value)) {
            return [];
        }

        $items = [];
        foreach ($value as $item) {
            if (is_scalar($item)) {
                $item = trim((string) $item);
                if ($item !== '') {
                    $items[$item] = $item;
                }
            }
        }

        return array_values($items);
    }

    private function addOptionListValue(string $option, string $value): bool
    {
        if (!function_exists('update_option')) {
            return false;
        }

        $value = trim($value);
        if ($value === '') {
            return false;
        }

        $items = $this->optionList($option);
        $items[] = $value;
        $next = array_values(array_unique($items));

        try {
            update_option($option, $next, false);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X scanner option %s write failed: %s', $option, $error->getMessage()));

            return false;
        }

        return in_array($value, $this->optionList($option), true);
    }

    private function removeOptionListValue(string $option, string $value): bool
    {
        if (!function_exists('update_option')) {
            return false;
        }

        $items = $this->optionList($option);
        $filtered = array_values(array_filter($items, static function (string $item) use ($value): bool {
            return $item !== $value;
        }));

        if (count($filtered) === count($items)) {
            return false;
        }

        try {
            update_option($option, $filtered, false);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write(sprintf('SHIELD-X scanner option %s removal failed: %s', $option, $error->getMessage()));

            return false;
        }

        return !in_array($value, $this->optionList($option), true);
    }

    private function removeIgnoredPathHashes(string $path): bool
    {
        if (!function_exists('update_option')) {
            return false;
        }

        $prefix = $path . '|';
        $existing = $this->ignoredPathHashes();
        $items = array_values(array_filter($existing, static function (string $item) use ($prefix): bool {
            return strpos($item, $prefix) !== 0;
        }));

        try {
            update_option(self::IGNORED_PATH_HASHES_OPTION, $items, false);
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X scanner ignored path hash removal failed: ' . $error->getMessage());

            return false;
        }

        if (count($items) === count($existing)) {
            return true;
        }

        foreach ($this->ignoredPathHashes() as $item) {
            if (strpos($item, $prefix) === 0) {
                return false;
            }
        }

        return true;
    }

    private function reactivateIgnoredScannerIssues(string $column, string $value): void
    {
        if (!$this->available() || !in_array($column, ['affected_path', 'rule_id', 'threat_id'], true)) {
            return;
        }

        $this->wpdb->update($this->table('threats'), [
            'status' => 'active',
            'resolved_at' => null,
            'resolved_by' => null,
        ], [
            'source' => 'scanner',
            $column => $value,
            'status' => 'ignored',
        ]);
        // Another ignore can still cover some of them.
        $ids = array_keys($this->ignoredFindings());
        if ($column === 'threat_id') {
            $ids[] = $value;
        } elseif ($column === 'affected_path') {
            $ids = array_merge($ids, array_column($this->issuesForPath($value, 50), 'threat_id'));
        }
        foreach ($ids as $id) {
            $issue = $this->issueByThreatId((string) $id);
            if ($issue !== null && $issue['status'] === 'active' && $this->isIgnored($issue)) {
                $this->markIssueStatus((string) $id, 'ignored');
            }
        }
    }
}
