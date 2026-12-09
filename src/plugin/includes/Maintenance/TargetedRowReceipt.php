<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Support\CryptoBox;

defined('ABSPATH') || exit;

/** Authenticated, site-bound codec only; not a durable snapshot or restore engine. */
final class TargetedRowReceipt
{
    private const FORMAT = 'shieldx-targeted-row-v1';
    private const MAX_BYTES = 2097152;
    /** @var string */
    private $key;
    /** @var string */
    private $site;

    public function __construct(string $key, string $siteIdentity)
    {
        if ($key === '' || $siteIdentity === '' || !CryptoBox::isAvailable()) {
            throw new \RuntimeException('Secure targeted row receipts are unavailable.');
        }
        $this->key = $key;
        $this->site = hash_hmac('sha256', self::FORMAT . "\0" . $siteIdentity, $key);
    }

    /**
     * @param array<string,string|null> $keyColumns
     * @param array<string,string|null> $current
     * @param array<string,string|null> $intended
     */
    public function encode(string $id, string $table, array $keyColumns, array $current, array $intended): string
    {
        $this->validateIdentity($id, $table, $keyColumns);
        foreach ($keyColumns as $column => $value) {
            if (!array_key_exists($column, $current) || $current[$column] !== $value) {
                throw new \InvalidArgumentException('The targeted row does not match its identity.');
            }
        }
        $changes = TargetedRowDiff::capture($current, $intended);
        if ($changes === []) {
            throw new \InvalidArgumentException('A no-change operation does not need a targeted row receipt.');
        }
        if (array_intersect_key($keyColumns, $changes) !== []) {
            throw new \InvalidArgumentException('A targeted row receipt cannot change its identity columns.');
        }
        $plain = serialize(['format' => self::FORMAT, 'id' => $id, 'site' => $this->site, 'table' => $table, 'key' => $keyColumns, 'changes' => $changes]);
        if (strlen($plain) > self::MAX_BYTES) {
            throw new \RuntimeException('The targeted row receipt exceeds the supported size.');
        }
        $encrypted = CryptoBox::protect($plain, $this->key, self::FORMAT . '/' . $id);
        if ($encrypted === '' || strlen($encrypted) > self::MAX_BYTES * 2) {
            throw new \RuntimeException('The targeted row receipt could not be encrypted.');
        }
        return $encrypted;
    }

    /** @return array{format:string,id:string,site:string,table:string,key:array<string,string|null>,changes:array<string,array{before:string|null,after:string|null}>} */
    public function decode(string $id, string $encrypted): array
    {
        if (preg_match('/^[a-f0-9]{32}$/D', $id) !== 1 || $encrypted === '' || strlen($encrypted) > self::MAX_BYTES * 2) {
            throw new \RuntimeException('The targeted row receipt is invalid.');
        }
        $plain = CryptoBox::reveal($encrypted, $this->key, self::FORMAT . '/' . $id);
        if ($plain === '' || strlen($plain) > self::MAX_BYTES) {
            throw new \RuntimeException('The targeted row receipt failed authentication.');
        }
        $data = @unserialize($plain, ['allowed_classes' => false]);
        if (!is_array($data) || ($data['format'] ?? null) !== self::FORMAT || ($data['id'] ?? null) !== $id
            || !is_string($data['site'] ?? null) || !hash_equals($this->site, $data['site'])
            || !is_string($data['table'] ?? null) || !is_array($data['key'] ?? null) || !is_array($data['changes'] ?? null)) {
            throw new \RuntimeException('The targeted row receipt failed validation.');
        }
        $this->validateIdentity($id, $data['table'], $data['key']);
        $after = [];
        foreach ($data['changes'] as $column => $change) {
            if (!is_array($change) || !array_key_exists('after', $change)) {
                throw new \RuntimeException('The targeted row receipt failed validation.');
            }
            $after[$column] = $change['after'];
        }
        TargetedRowDiff::restoreColumns($after, $data['changes']);
        if (array_intersect_key($data['key'], $data['changes']) !== []) {
            throw new \RuntimeException('The targeted row identity cannot be changed.');
        }
        return $data;
    }

    /** @param array<string,mixed> $keyColumns */
    private function validateIdentity(string $id, string $table, array $keyColumns): void
    {
        if (preg_match('/^[a-f0-9]{32}$/D', $id) !== 1 || preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/D', $table) !== 1
            || count($keyColumns) < 1 || count($keyColumns) > 8) {
            throw new \InvalidArgumentException('The targeted row identity is invalid.');
        }
        foreach ($keyColumns as $name => $value) {
            if (!is_string($name) || preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/D', $name) !== 1
                || !is_string($value) || strlen($value) > 1024) {
                throw new \InvalidArgumentException('The targeted row identity is invalid.');
            }
        }
    }
}
