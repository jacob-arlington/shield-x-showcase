<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared -- Table-size reporting queries server metadata for dynamic WordPress table names.

final class DatabaseTableReporter
{
    /** @var object|null */
    private $wpdb;

    public function __construct($wpdb = null)
    {
        $this->wpdb = $wpdb;
    }

    public static function fromWordPress(): self
    {
        global $wpdb;

        return new self($wpdb);
    }

    /**
     * @return array<string,mixed>
     */
    public function report(int $limit = 80): array
    {
        if (!is_object($this->wpdb) || !isset($this->wpdb->prefix)) {
            return [
                'available' => false,
                'database' => '',
                'prefix' => '',
                'tables' => [],
                'totals' => self::emptyTotals(),
                'error' => 'Database connection is not available.',
            ];
        }

        $prefix = (string) $this->wpdb->prefix;
        $limit = max(1, min(300, $limit));
        $totals = [];
        $rows = $this->informationSchemaRows($prefix, $limit, $totals);

        if ($rows === null || !empty($this->wpdb->last_error)) {
            return [
                'available' => false,
                'database' => $this->databaseName(),
                'prefix' => $prefix,
                'tables' => [],
                'totals' => self::emptyTotals(),
                'error' => __('Database table sizes could not be read.', 'xerotact-shield-x-security'),
            ];
        }

        return [
            'available' => true,
            'database' => $this->databaseName(),
            'prefix' => $prefix,
            'tables' => $rows,
            'totals' => $totals ?: $this->totals($rows),
            'error' => '',
        ];
    }

    /**
     * @return array<int,array<string,mixed>>|null
     */
    private function informationSchemaRows(string $prefix, int $limit, array &$totals): ?array
    {
        if (!method_exists($this->wpdb, 'prepare') || !method_exists($this->wpdb, 'get_results')) {
            return [];
        }

        if (BackupScope::multisite()) {
            $tables = BackupScope::siteTables($this->wpdb);
            if ($tables === []) {
                return [];
            }
            $where = 'table_name IN (' . implode(',', array_fill(0, count($tables), '%s')) . ')';
            $args = $tables;
        } else {
            $where = 'table_name LIKE %s';
            $like = method_exists($this->wpdb, 'esc_like')
                ? $this->wpdb->esc_like($prefix)
                : str_replace(['%', '_'], ['\\%', '\\_'], $prefix);
            $args = [$like . '%'];
        }
        // phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- The predicate is fixed SQL with placeholders and each table name is prepared below.
        $sql = $this->wpdb->prepare(
            "SELECT table_name, engine, table_rows, data_length, index_length, data_free, update_time
             FROM information_schema.TABLES
             WHERE table_schema = DATABASE() AND {$where}
             ORDER BY (COALESCE(data_length, 0) + COALESCE(index_length, 0)) DESC, table_name ASC LIMIT %d",
            ...array_merge($args, [$limit + 1])
        );
        // phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $format = defined('ARRAY_A') ? ARRAY_A : 'ARRAY_A';
        // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- wpdb prepared the table-name values above.
        $rows = $this->wpdb->get_results($sql, $format);

        if (!is_array($rows) || !empty($this->wpdb->last_error)) {
            return null;
        }
        if (count($rows) > $limit) {
            // Aggregate on the server only when there are more tables than display slots.
            $marker = $prefix . 'shieldx_';
            // phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Reuse the fixed, parameterized site predicate above.
            $summary = $this->wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- The unpacked array binds four marker arguments followed by one value per site predicate placeholder.
                "SELECT COUNT(*) AS tables_count, SUM(table_rows) AS row_count,
                        SUM(data_length) AS data_bytes, SUM(index_length) AS index_bytes, SUM(data_free) AS free_bytes,
                        SUM(LEFT(table_name, %d) = %s) AS shieldx_tables,
                        SUM(IF(LEFT(table_name, %d) = %s, COALESCE(data_length, 0) + COALESCE(index_length, 0), 0)) AS shieldx_total_bytes
                 FROM information_schema.TABLES WHERE table_schema = DATABASE() AND {$where}",
                ...array_merge([strlen($marker), $marker, strlen($marker), $marker], $args)
            );
            // phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared
            // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- All values are bound by wpdb above.
            $aggregate = $this->wpdb->get_row($summary, $format);
            if (!is_array($aggregate) || !isset($aggregate['tables_count'])) {
                return null;
            }
            $totals = self::emptyTotals();
            foreach (array_keys($totals) as $key) {
                $totals[$key] = max(0, (int) ($aggregate[$key] ?? 0));
            }
            $totals['tables'] = (int) $aggregate['tables_count'];
            $totals['rows'] = (int) ($aggregate['row_count'] ?? 0);
            $totals['total_bytes'] = $totals['data_bytes'] + $totals['index_bytes'];
        }

        return $this->normalizeRows(array_slice($rows, 0, $limit), $prefix);
    }

    /**
     * @param array<int,array<string,mixed>> $rows
     * @return array<int,array<string,mixed>>
     */
    private function normalizeRows(array $rows, string $prefix): array
    {
        $tables = [];
        $shieldxPrefix = $prefix . 'shieldx_';

        foreach ($rows as $row) {
            $name = (string) ($row['table_name'] ?? $row['TABLE_NAME'] ?? $row['Name'] ?? '');
            if ($name === '') {
                continue;
            }

            $dataBytes = max(0, (int) ($row['data_length'] ?? $row['DATA_LENGTH'] ?? $row['Data_length'] ?? 0));
            $indexBytes = max(0, (int) ($row['index_length'] ?? $row['INDEX_LENGTH'] ?? $row['Index_length'] ?? 0));
            $freeBytes = max(0, (int) ($row['data_free'] ?? $row['DATA_FREE'] ?? $row['Data_free'] ?? 0));

            $tables[] = [
                'name' => $name,
                'engine' => (string) ($row['engine'] ?? $row['ENGINE'] ?? $row['Engine'] ?? ''),
                'rows' => max(0, (int) ($row['table_rows'] ?? $row['TABLE_ROWS'] ?? $row['Rows'] ?? 0)),
                'data_bytes' => $dataBytes,
                'index_bytes' => $indexBytes,
                'free_bytes' => $freeBytes,
                'total_bytes' => $dataBytes + $indexBytes,
                'updated_at' => (string) ($row['update_time'] ?? $row['UPDATE_TIME'] ?? $row['Update_time'] ?? ''),
                'is_shieldx' => strpos($name, $shieldxPrefix) === 0,
            ];
        }

        return $tables;
    }

    /**
     * @param array<int,array<string,mixed>> $rows
     * @return array<string,int>
     */
    private function totals(array $rows): array
    {
        $totals = self::emptyTotals();

        foreach ($rows as $row) {
            $totals['tables']++;
            $totals['rows'] += (int) ($row['rows'] ?? 0);
            $totals['data_bytes'] += (int) ($row['data_bytes'] ?? 0);
            $totals['index_bytes'] += (int) ($row['index_bytes'] ?? 0);
            $totals['free_bytes'] += (int) ($row['free_bytes'] ?? 0);
            $totals['total_bytes'] += (int) ($row['total_bytes'] ?? 0);
            if (!empty($row['is_shieldx'])) {
                $totals['shieldx_tables']++;
                $totals['shieldx_total_bytes'] += (int) ($row['total_bytes'] ?? 0);
            }
        }

        return $totals;
    }

    /**
     * @return array<string,int>
     */
    private static function emptyTotals(): array
    {
        return [
            'tables' => 0,
            'shieldx_tables' => 0,
            'rows' => 0,
            'data_bytes' => 0,
            'index_bytes' => 0,
            'free_bytes' => 0,
            'total_bytes' => 0,
            'shieldx_total_bytes' => 0,
        ];
    }

    private function databaseName(): string
    {
        if (!method_exists($this->wpdb, 'get_var')) {
            return '';
        }

        $database = $this->wpdb->get_var('SELECT DATABASE()');

        return is_scalar($database) ? (string) $database : '';
    }
}
