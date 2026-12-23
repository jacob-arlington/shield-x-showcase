<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

defined('ABSPATH') || exit;

/** Compare and swap an option's autoload column and its scanner finding together. */
final class AutoloadRemediation
{
    private $db;
    private $options;
    private $findings;

    public function __construct($db)
    {
        $this->db = $db;
        $this->options = $this->identifier((string) $db->options);
        $this->findings = $this->identifier((string) $db->prefix . 'shieldx_threats');
    }

    /** Read only the columns that identify or change the targeted records. */
    public function plan(string $name, string $path): ?array
    {
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Validate the live rows before a scanner repair.
        $row = $this->db->get_row($this->db->prepare(
            "SELECT option_id, option_name, autoload FROM {$this->options} WHERE option_name = %s AND BINARY option_name = BINARY %s LIMIT 1",
            $name,
            $name
        ), ARRAY_A);
        if (!is_array($row) || !empty($this->db->last_error) || (int) ($row['option_id'] ?? 0) < 1
            || ($row['option_name'] ?? '') !== $name || !is_string($row['autoload'] ?? null)) {
            throw new \RuntimeException('The reviewed option could not be read.');
        }
        $autoloads = function_exists('wp_autoload_values_to_autoload') ? wp_autoload_values_to_autoload() : ['yes', 'on', 'auto-on', 'auto'];
        if (!in_array($row['autoload'], $autoloads, true)) {
            return null;
        }

        $matches = $this->db->get_results($this->db->prepare(
            "SELECT threat_id, status, resolved_at FROM {$this->findings}
             WHERE affected_path = %s AND BINARY affected_path = BINARY %s AND source = 'scanner'
             AND type = 'database_autoload_option' AND status = 'active' LIMIT 2",
            $path,
            $path
        ), ARRAY_A);
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        if (!is_array($matches) || !empty($this->db->last_error) || count($matches) > 1) {
            throw new \RuntimeException('The autoload finding requires review before it can be changed.');
        }
        $finding = null;
        if ($matches !== []) {
            $match = $matches[0];
            $finding = [
                'id' => (string) $match['threat_id'],
                'before' => ['status' => $match['status'], 'resolved_at' => $match['resolved_at']],
                'after' => ['status' => 'resolved', 'resolved_at' => current_time('mysql', true)],
            ];
        }
        return [
            'option_id' => (string) $row['option_id'], 'option_name' => $name, 'path' => $path,
            'before' => $row['autoload'], 'after' => 'no', 'finding' => $finding,
        ];
    }

    /** A single conditional write prevents either row changing when the other conflicts. */
    public function apply(array $plan, bool $restore = false): bool
    {
        $from = $restore ? 'after' : 'before';
        $to = $restore ? 'before' : 'after';
        $option = [$plan['option_id'], $plan['option_name'], $plan[$from]];
        $where = 'o.option_id = %s AND BINARY o.option_name = BINARY %s AND BINARY o.autoload = BINARY %s';
        $finding = $plan['finding'];
        if ($finding === null) {
            $sql = "UPDATE {$this->options} o SET o.autoload = %s WHERE {$where}";
            $values = array_merge([$plan[$to]], $option);
            $expected = 1;
        } else {
            $before = $finding[$from];
            $after = $finding[$to];
            $timestamp = $after['resolved_at'] === null ? 'NULL' : '%s';
            $match = $before['resolved_at'] === null ? 'f.resolved_at IS NULL' : 'f.resolved_at = %s';
            $sql = "UPDATE {$this->options} o JOIN {$this->findings} f ON f.threat_id = %s
                    SET o.autoload = %s, f.status = %s, f.resolved_at = {$timestamp}
                    WHERE {$where} AND BINARY f.affected_path = BINARY %s
                    AND f.source = 'scanner' AND f.type = 'database_autoload_option'
                    AND f.status = %s AND {$match}";
            $values = [$finding['id'], $plan[$to], $after['status']];
            if ($after['resolved_at'] !== null) {
                $values[] = $after['resolved_at'];
            }
            $values = array_merge($values, $option, [$plan['path'], $before['status']]);
            if ($before['resolved_at'] !== null) {
                $values[] = $before['resolved_at'];
            }
            $expected = 2;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared -- Conditional update of the exact reviewed records.
        if ($this->db->query($this->db->prepare($sql, ...$values)) !== $expected) {
            return false;
        }
        \ShieldX\Core\RequestCache::forgetOption($plan['option_name']);
        if (function_exists('wp_cache_delete')) {
            wp_cache_delete($plan['option_name'], 'options');
            wp_cache_delete('alloptions', 'options');
            wp_cache_delete('notoptions', 'options');
        }
        return true;
    }

    public function assertMatches(array $plan, bool $restore = false): void
    {
        $side = $restore ? 'after' : 'before';
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Read only the protected fields for preflight. The write repeats the comparison atomically.
        $autoload = $this->db->get_var($this->db->prepare(
            "SELECT autoload FROM {$this->options} WHERE option_id = %s AND BINARY option_name = BINARY %s LIMIT 1",
            $plan['option_id'],
            $plan['option_name']
        ));
        if ($autoload !== $plan[$side] || !empty($this->db->last_error)) {
            throw new \RuntimeException('The protected autoload value changed after review.');
        }
        if ($plan['finding'] !== null) {
            $finding = $this->db->get_row($this->db->prepare(
                "SELECT status, resolved_at FROM {$this->findings} WHERE threat_id = %s AND BINARY affected_path = BINARY %s
                 AND source = 'scanner' AND type = 'database_autoload_option' LIMIT 1",
                $plan['finding']['id'],
                $plan['path']
            ), ARRAY_A);
            if ($finding !== $plan['finding'][$side] || !empty($this->db->last_error)) {
                throw new \RuntimeException('The protected autoload finding changed after review.');
            }
        }
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
    }

    /** @return string[] */
    public function tables(array $plan): array
    {
        $tables = [(string) $this->db->options];
        if ($plan['finding'] !== null) {
            $tables[] = (string) $this->db->prefix . 'shieldx_threats';
        }
        return $tables;
    }

    private function identifier(string $name): string
    {
        if (preg_match('/^[a-zA-Z0-9_]{1,64}$/D', $name) !== 1) {
            throw new \RuntimeException('The autoload remediation table is invalid.');
        }
        return '`' . $name . '`';
    }
}
