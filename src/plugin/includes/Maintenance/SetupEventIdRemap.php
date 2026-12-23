<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Keeps swapped visitor-event identities stable across interrupted restores. */
final class SetupEventIdRemap
{
    /** @var object */
    private $db;
    /** @var string */
    private $map;
    /** @var string */
    private $live;
    /** @var string */
    private $marker;
    /** @var string */
    private $stage;
    /** @var string */
    private $restoreId;

    public function __construct($db, string $restoreId)
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $restoreId) !== 1) {
            throw new \InvalidArgumentException('The restore point identifier is invalid.');
        }
        $this->db = $db;
        $suffix = substr(hash('sha256', (string) $db->prefix . ':' . $restoreId), 0, 32);
        $this->map = 'sxsetup_i_' . $suffix;
        $this->marker = 'sxsetup_m_' . $suffix;
        $this->stage = 'sxsetup_r_' . $suffix;
        $this->live = (string) $db->prefix . 'shieldx_user_events';
        $this->restoreId = $restoreId;
        foreach ([$this->map, $this->marker, $this->live, $this->stage] as $name) {
            $this->identifier($name);
        }
    }

    /** Call while holding the site-wide setup/restore lock, outside a transaction. */
    public function prepare(): void
    {
        $marker = $this->identifier($this->marker);
        $map = $this->identifier($this->map);
        $checkpoint = $this->db->get_row($this->db->prepare(
            "SELECT remap_initialized,remap_high_water,remap_auth FROM {$marker} WHERE restore_id=%s", $this->restoreId
        ), ARRAY_A);
        $this->checkRead();
        $initialized = $checkpoint['remap_initialized'] ?? null;
        if ((string) $initialized !== '0' && (string) $initialized !== '1') {
            throw new \RuntimeException('The visitor event identity checkpoint is unavailable.');
        }
        if ((string) $initialized === '1') {
            $this->validateCheckpoint($checkpoint);
        }
        $existing = (string) $this->db->get_var($this->db->prepare('SHOW TABLES LIKE %s', $this->db->esc_like($this->map))) === $this->map;
        $this->checkRead();
        if (!$existing && (string) $initialized === '1') {
            throw new \RuntimeException('The visitor event identity map is missing; review the restore.');
        }
        if (!$existing) {
            $this->query("CREATE TABLE {$map} (original_id bigint unsigned NOT NULL, live_id bigint unsigned NOT NULL, digest char(64) NOT NULL, PRIMARY KEY(original_id), UNIQUE KEY live_id (live_id)) ENGINE=InnoDB");
        }
        $engine = $this->db->get_var($this->db->prepare(
            'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=%s', $this->map
        ));
        $this->checkRead();
        if (strcasecmp((string) $engine, 'InnoDB') !== 0) {
            throw new \RuntimeException('The visitor event identity map is invalid.');
        }
        if ((string) $initialized === '0') {
            $any = $this->db->get_var("SELECT original_id FROM {$map} LIMIT 1");
            $this->checkRead();
            if ($any !== null) {
                throw new \RuntimeException('An unowned visitor event identity map needs review.');
            }
            if ($this->query($this->db->prepare("UPDATE {$marker} SET remap_initialized=1,remap_high_water=0,remap_auth=%s WHERE restore_id=%s AND remap_initialized=0", $this->mac('checkpoint', '0'), $this->restoreId)) !== 1) {
                throw new \RuntimeException('The visitor event identity checkpoint could not be saved.');
            }
        }
    }

    /** @param array<int,array<string,mixed>> $rows */
    public function verifyExisting(array $rows, bool $lock = false): void
    {
        if ($rows === []) {
            return;
        }
        $saved = [];
        foreach ($rows as $row) {
            $id = (string) ($row['id'] ?? '');
            if (preg_match('/^[0-9]+$/D', $id) !== 1) {
                throw new \RuntimeException('A saved visitor event identity is invalid.');
            }
            $saved[$id] = $row;
        }
        $ids = array_keys($saved);
        $placeholders = implode(',', array_fill(0, count($ids), '%s'));
        $sql = 'SELECT m.original_id AS sx_original_id,m.live_id AS sx_live_id,m.digest AS sx_digest,l.* FROM ' . $this->identifier($this->map)
            . ' m LEFT JOIN ' . $this->identifier($this->live) . " l ON l.id=m.live_id WHERE m.original_id IN ({$placeholders})"
            . ($lock ? ' FOR UPDATE' : '');
        $mapped = $this->db->get_results($this->db->prepare($sql, ...$ids), ARRAY_A);
        $this->checkRead();
        if (!is_array($mapped)) {
            throw new \RuntimeException('The visitor event identity map could not be checked.');
        }
        $checkpoint = $this->db->get_row($this->db->prepare(
            'SELECT remap_initialized,remap_high_water,remap_auth FROM ' . $this->identifier($this->marker) . ' WHERE restore_id=%s', $this->restoreId
        ), ARRAY_A);
        $this->checkRead();
        $watermark = $this->validateCheckpoint($checkpoint);
        $seen = [];
        foreach ($mapped as $row) {
            $id = (string) ($row['sx_original_id'] ?? '');
            $liveId = (string) ($row['sx_live_id'] ?? '');
            $digest = (string) ($row['sx_digest'] ?? '');
            unset($row['sx_original_id'], $row['sx_live_id'], $row['sx_digest']);
            if (!isset($saved[$id]) || !isset($row['id']) || !hash_equals($this->mac('mapping', $id, $liveId), $digest)
                || !$this->sameEvent($saved[$id], $row)) {
                throw new \RuntimeException('A previously restored visitor event changed or disappeared; review before restoring again.');
            }
            $seen[$id] = true;
        }
        foreach ($ids as $id) {
            if ($this->compareIds((string) $id, $watermark) <= 0 && !isset($seen[$id])) {
                throw new \RuntimeException('A visitor event identity mapping is missing; review the restore.');
            }
        }
    }

    /** The caller owns the transaction and commits its page cursor with these rows. @param array<int,array<string,mixed>> $rows */
    public function merge(array $rows): void
    {
        $this->verifyExisting($rows, true);
        $map = $this->identifier($this->map);
        $columns = $this->db->get_col('SHOW COLUMNS FROM ' . $this->identifier($this->live), 0);
        $this->checkRead();
        if (!is_array($columns) || !in_array('id', $columns, true)) {
            throw new \RuntimeException('The visitor event schema is invalid.');
        }
        $columns = array_values(array_filter($columns, static function ($column): bool { return $column !== 'id'; }));
        $quoted = array_map([$this, 'identifier'], $columns);
        if ($quoted === []) {
            throw new \RuntimeException('The visitor event schema is invalid.');
        }
        $list = implode(',', $quoted);
        foreach ($rows as $row) {
            $original = (string) $row['id'];
            $mapped = $this->db->get_var($this->db->prepare("SELECT live_id FROM {$map} WHERE original_id=CAST(%s AS UNSIGNED) FOR UPDATE", $original));
            $this->checkRead();
            if ($mapped !== null) {
                continue;
            }
            if ($this->query($this->db->prepare(
                'INSERT INTO ' . $this->identifier($this->live) . " ({$list}) SELECT {$list} FROM " . $this->identifier($this->stage) . ' WHERE id=CAST(%s AS UNSIGNED)',
                $original
            )) !== 1) {
                throw new \RuntimeException('A saved visitor event could not be restored.');
            }
            $newId = (string) $this->db->get_var('SELECT LAST_INSERT_ID()');
            $this->checkRead();
            if (preg_match('/^[1-9][0-9]*$/D', $newId) !== 1) {
                throw new \RuntimeException('A restored visitor event identity is invalid.');
            }
            $this->query($this->db->prepare("INSERT INTO {$map} (original_id,live_id,digest) VALUES (CAST(%s AS UNSIGNED),CAST(%s AS UNSIGNED),%s)", $original, $newId, $this->mac('mapping', $original, $newId)));
        }
        if ($rows !== []) {
            $last = (string) $rows[count($rows) - 1]['id'];
            $checkpoint = $this->db->get_row($this->db->prepare(
                'SELECT remap_initialized,remap_high_water,remap_auth FROM ' . $this->identifier($this->marker) . ' WHERE restore_id=%s FOR UPDATE', $this->restoreId
            ), ARRAY_A);
            $this->checkRead();
            $previous = $this->validateCheckpoint($checkpoint);
            $watermark = $this->compareIds($last, $previous) > 0 ? $last : $previous;
            $this->query($this->db->prepare(
                'UPDATE ' . $this->identifier($this->marker) . ' SET remap_high_water=CAST(%s AS UNSIGNED),remap_auth=%s WHERE restore_id=%s',
                $watermark, $this->mac('checkpoint', $watermark), $this->restoreId
            ));
        }
    }

    /** @param array<string,mixed> $saved @param array<string,mixed> $live */
    private function sameEvent(array $saved, array $live): bool
    {
        unset($saved['id'], $live['id']);
        return $saved === $live;
    }

    private function compareIds(string $left, string $right): int
    {
        $left = ltrim($left, '0') ?: '0';
        $right = ltrim($right, '0') ?: '0';
        return strlen($left) === strlen($right) ? strcmp($left, $right) : (strlen($left) < strlen($right) ? -1 : 1);
    }

    /** @param mixed $checkpoint */
    private function validateCheckpoint($checkpoint): string
    {
        $watermark = is_array($checkpoint) ? (string) ($checkpoint['remap_high_water'] ?? '') : '';
        $digest = is_array($checkpoint) ? (string) ($checkpoint['remap_auth'] ?? '') : '';
        if (!is_array($checkpoint) || (int) ($checkpoint['remap_initialized'] ?? 0) !== 1
            || preg_match('/^[0-9]+$/D', $watermark) !== 1
            || !hash_equals($this->mac('checkpoint', $watermark), $digest)) {
            throw new \RuntimeException('The visitor event identity checkpoint is invalid.');
        }
        return $watermark;
    }

    private function mac(string ...$parts): string
    {
        $key = function_exists('wp_salt') ? (string) wp_salt('auth') : '';
        if ($key === '') {
            throw new \RuntimeException('The visitor event identity key is unavailable.');
        }
        return hash_hmac('sha256', implode(':', array_merge([$this->restoreId], $parts)), $key);
    }

    private function identifier(string $name): string
    {
        if (preg_match('/^[A-Za-z0-9_$]{1,64}$/D', $name) !== 1) {
            throw new \RuntimeException('The visitor event table name is invalid.');
        }
        return '`' . $name . '`';
    }

    private function query(string $sql): int
    {
        $result = $this->db->query($sql);
        if ($result === false) {
            throw new \RuntimeException('A visitor event identity operation failed.');
        }
        return (int) $result;
    }

    private function checkRead(): void
    {
        if (!empty($this->db->last_error)) {
            throw new \RuntimeException('A visitor event identity read failed.');
        }
    }
}
