<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

use ShieldX\Database\SchemaInstaller;
use ShieldX\Maintenance\TargetedWriteConnection;

defined('ABSPATH') || exit;

/** The baseline fields and active findings for one protected scanner action. */
final class ScopedScannerMetadata
{
    private const BASELINE_COLUMNS = ['file_hash', 'file_size', 'last_modified', 'metadata_changed', 'plugin_slug', 'is_core', 'is_modified', 'scan_time'];
    private const FINDING_COLUMNS = ['status', 'resolved_at', 'resolved_by'];
    private const MAX_FINDINGS = 256;

    private $db;
    private $path;
    private $files;
    private $threats;

    private function __construct(TargetedWriteConnection $db, string $prefix, string $path)
    {
        $this->db = $db;
        $this->path = $path;
        $this->files = $prefix . 'shieldx_files';
        $this->threats = $prefix . 'shieldx_threats';
    }

    public static function transaction(string $path, callable $work)
    {
        global $wpdb;
        $prefix = (string) ($wpdb->prefix ?? '');
        if (get_option('shieldx_schema_version') !== SchemaInstaller::SCHEMA_VERSION
            || !is_object($wpdb) || get_class($wpdb) !== 'wpdb' || preg_match('/^[a-z0-9_]+$/iD', $prefix) !== 1
            || strlen($path) > 255 || !defined('DB_NAME') || !defined('DB_USER') || !defined('DB_PASSWORD')
            || !defined('DB_HOST') || stripos((string) DB_HOST, 'p:') === 0) {
            throw new \RuntimeException('The selected scanner records cannot be protected by a dedicated transaction.');
        }
        $db = new TargetedWriteConnection((string) DB_USER, (string) DB_PASSWORD, (string) DB_NAME, (string) DB_HOST);
        try {
            $db->suppress_errors(true);
            $db->claimPristine();
            foreach ([$prefix . 'shieldx_files', $prefix . 'shieldx_threats'] as $table) {
                $status = $db->get_row($db->prepare('SHOW TABLE STATUS WHERE Name = %s', $table), ARRAY_A);
                if (!is_array($status) || strcasecmp((string) ($status['Engine'] ?? ''), 'InnoDB') !== 0) {
                    throw new \RuntimeException('This operation requires transactional scanner tables.');
                }
            }
            if ($db->query('SET SESSION innodb_lock_wait_timeout = 5') === false
                || $db->query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ') === false
                || $db->query('START TRANSACTION') === false) {
                throw new \RuntimeException('The scanner records could not be locked.');
            }
            $result = $work(new self($db, $prefix, $path));
            if ($db->hasFailedQuery() || $db->query('COMMIT') === false) {
                throw new \RuntimeException('The scanner metadata write could not be confirmed. Review the prepared restore point.');
            }
            return $result;
        } catch (\Throwable $error) {
            $db->query('ROLLBACK');
            throw $error;
        } finally {
            $db->close();
        }
    }

    public function plan(string $hash, int $size, int $modified, int $userId, bool $isCore = true, ?int $changedAt = null): array
    {
        $current = $this->baseline();
        $desired = [
            'file_hash' => $hash, 'file_size' => (string) $size, 'last_modified' => gmdate('Y-m-d H:i:s', $modified),
            'metadata_changed' => gmdate('Y-m-d H:i:s', $changedAt ?? $modified), 'plugin_slug' => '',
            'is_core' => $isCore ? '1' : '0', 'is_modified' => '0',
        ];
        $changed = $current === null ? $desired : array_filter($desired, static function ($value, string $key) use ($current): bool {
            return $current[$key] !== $value;
        }, ARRAY_FILTER_USE_BOTH);
        if ($changed !== []) {
            $changed['scan_time'] = current_time('mysql', true);
        }
        $rows = $this->db->get_results($this->db->prepare(
            "SELECT threat_id, affected_path, status, resolved_at, resolved_by FROM `{$this->threats}` WHERE source = 'scanner' AND status = 'active' AND affected_path = %s ORDER BY id LIMIT %d FOR UPDATE",
            $this->path,
            self::MAX_FINDINGS + 1
        ), ARRAY_A);
        if (!is_array($rows) || $this->db->hasFailedQuery() || count($rows) > self::MAX_FINDINGS) {
            throw new \RuntimeException('The affected scanner findings could not be verified.');
        }
        $findings = [];
        $next = [];
        foreach ($rows as $row) {
            if ($row['affected_path'] !== $this->path) {
                throw new \RuntimeException('An ambiguous scanner path matched the selected file.');
            }
            $id = (string) $row['threat_id'];
            $findings[$id] = $this->columns($row, self::FINDING_COLUMNS);
            $next[$id] = ['status' => 'resolved', 'resolved_at' => current_time('mysql', true), 'resolved_by' => (string) max(0, $userId)];
        }
        return [
            'before' => ['baseline' => $current === null ? null : array_intersect_key($current, $changed), 'findings' => $findings],
            'after' => ['baseline' => $changed, 'findings' => $next],
        ];
    }

    public function matches(array $expected): bool
    {
        if ($expected['baseline'] !== []) {
            $actual = $this->baseline();
            if ($expected['baseline'] === null ? $actual !== null
                : ($actual === null || array_intersect_key($actual, $expected['baseline']) !== $expected['baseline'])) {
                return false;
            }
        }
        foreach ($expected['findings'] as $id => $fields) {
            $row = $this->db->get_row($this->db->prepare(
                "SELECT threat_id, source, affected_path, status, resolved_at, resolved_by FROM `{$this->threats}` WHERE threat_id = %s LIMIT 1 FOR UPDATE",
                $id
            ), ARRAY_A);
            if (!is_array($row) || $row['threat_id'] !== $id || $row['source'] !== 'scanner' || $row['affected_path'] !== $this->path
                || $this->columns($row, self::FINDING_COLUMNS) !== $fields) {
                return false;
            }
        }
        return !$this->db->hasFailedQuery();
    }

    /** The caller holds row locks and has compared all affected values. */
    public function write(array $expected, array $next): void
    {
        if ($next['baseline'] !== []) {
            $key = ['path_digest' => hash('sha256', $this->path)];
            if ($next['baseline'] === null) {
                $written = $this->db->delete($this->files, $key);
            } elseif ($expected['baseline'] === null) {
                $written = $this->db->insert($this->files, ['file_path' => $this->path] + $key + $next['baseline']);
            } else {
                $written = $this->db->update($this->files, $next['baseline'], $key);
            }
            if ($written !== 1) {
                throw new \RuntimeException('The scanner baseline changed before it could be updated.');
            }
        }
        foreach ($next['findings'] as $id => $fields) {
            if ($this->db->update($this->threats, $fields, ['threat_id' => $id]) !== 1) {
                throw new \RuntimeException('A protected scanner finding could not be updated.');
            }
        }
        if (!$this->matches($next)) {
            throw new \RuntimeException('The scanner metadata write did not match the recorded scope.');
        }
    }

    private function baseline(): ?array
    {
        $columns = implode(', ', self::BASELINE_COLUMNS);
        $row = $this->db->get_row($this->db->prepare(
            "SELECT file_path, {$columns} FROM `{$this->files}` WHERE path_digest = %s LIMIT 1 FOR UPDATE",
            hash('sha256', $this->path)
        ), ARRAY_A);
        if ($this->db->hasFailedQuery() || (is_array($row) && $row['file_path'] !== $this->path)) {
            throw new \RuntimeException('The exact scanner baseline could not be verified.');
        }
        return is_array($row) ? $this->columns($row, self::BASELINE_COLUMNS) : null;
    }

    private function columns(array $row, array $names): array
    {
        $result = [];
        foreach ($names as $name) {
            $result[$name] = $row[$name] === null ? null : (string) $row[$name];
        }
        return $result;
    }
}
