<?php

declare(strict_types=1);

namespace {
    if (!defined('ARRAY_A')) {
        define('ARRAY_A', 'ARRAY_A');
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Scanner\ScanRepository;

    final class ScanRepositorySqlTest extends TestCase
    {
        public function testSummaryUsesPreparedSqlForCountsAndLists(): void
        {
            $wpdb = new ScanRepositorySqlFakeWpdb();
            $repository = new ScanRepository($wpdb);

            $summary = $repository->summary();

            self::assertSame(4, $summary['active_issues']);
            self::assertSame(42, $summary['tracked_files']);
            self::assertNotEmpty($wpdb->prepared);
            self::assertContains('identifier_placeholders', $wpdb->capabilityChecks);

            $preparedSql = array_column($wpdb->prepared, 'sql');
            self::assertContains('SELECT COUNT(*) FROM %i WHERE source = %s AND status = %s', $preparedSql);
            self::assertContains('SELECT COUNT(*) FROM %i', $preparedSql);
            self::assertContains('SELECT severity, COUNT(*) as count FROM %i WHERE source = %s AND status = %s GROUP BY severity', $preparedSql);
            self::assertContains('SELECT type, COUNT(*) as count FROM %i WHERE source = %s AND status = %s GROUP BY type', $preparedSql);
        }

        public function testResolveScannerIssuesChunksLargeInspectedPathUpdates(): void
        {
            $wpdb = new ScanRepositorySqlFakeWpdb();
            $repository = new ScanRepository($wpdb);
            $paths = [];
            for ($index = 0; $index < 2001; $index++) {
                $paths[] = 'wp-content/uploads/file-' . $index . '.php';
            }

            $repository->resolveScannerIssuesForInspectedPaths([], $paths);

            self::assertCount(3, $wpdb->queries);
            self::assertCount(1001, $wpdb->prepared[0]['args'][0]);
            self::assertCount(1001, $wpdb->prepared[1]['args'][0]);
            self::assertCount(2, $wpdb->prepared[2]['args'][0]);
        }

        /** The columns ignore letter case, so shell.php and Shell.PHP were treated as one file. */
        public function testFindingsOfFilesWithSimilarNamesStaySeparate(): void
        {
            $wpdb = new ScanRepositorySqlFakeWpdb();
            $repository = new ScanRepository($wpdb);
            $repository->activeScannerIssuePaths(['shell.php', 'Shell.PHP']);
            $repository->resolveScannerIssuesForInspectedPaths([], ['shell.php']);
            $repository->resolveVerifiedCoreFileIssues('index.php');
            self::assertTrue($repository->markScannerIssuesForPath('index.php', 'ignored'));

            $sql = array_column($wpdb->prepared, 'sql');
            self::assertStringNotContainsString('DISTINCT', $sql[0]);
            self::assertCount(5, $sql);
            foreach (array_slice($sql, 1) as $query) {
                self::assertStringContainsString('BINARY CONVERT(affected_path USING utf8mb4)', $query);
                self::assertStringContainsString('BINARY CONVERT(%s USING utf8mb4)', $query, 'A latin1 connection needs the same conversion of the value.');
            }
        }

        public function testDiskBackedResolutionKeepsActiveAndUninspectedFindings(): void
        {
            $storage = new \ShieldX\Storage\FileStorage(sys_get_temp_dir() . '/shieldx-resolution-' . bin2hex(random_bytes(6)));
            $store = new \ShieldX\Storage\ScanResultStore($storage, str_repeat('a', 32));
            try {
                $store->put('paths', 'seen.php', ['path' => 'seen.php']);
                $store->put('active', 'keep', ['id' => 'keep']);
                $wpdb = new ScanRepositorySqlFakeWpdb();
                $wpdb->resultRows = [
                    ['id' => 1, 'threat_id' => 'keep', 'affected_path' => 'seen.php'],
                    ['id' => 2, 'threat_id' => 'stale', 'affected_path' => 'seen.php'],
                    ['id' => 3, 'threat_id' => 'uninspected', 'affected_path' => 'unseen.php'],
                    ['id' => 4, 'threat_id' => 'old-post', 'affected_path' => 'db:posts:99'],
                ];
                $result = (new ScanRepository($wpdb))->resolveScannerIssuesFromResults($store, ['db:posts:'], 0, '2026-10-19T03:00:00+00:00');
                self::assertSame(['cursor' => 4, 'done' => true], $result);
                self::assertCount(2, $wpdb->queries);
                $updates = array_values(array_filter($wpdb->prepared, static function (array $query): bool { return strpos($query['sql'], 'UPDATE') === 0; }));
                self::assertSame('stale', $updates[0]['args'][1]);
                self::assertSame('old-post', $updates[1]['args'][1]);
                self::assertStringContainsString('last_detected < %s', $updates[0]['sql']);
                self::assertStringContainsString('LIMIT 250', $wpdb->prepared[0]['sql']);
            } finally {
                $storage->remove();
            }
        }

        public function testIssue1311OnlyCertainlyAbsentFilesAreClosed(): void
        {
            $wpdb = new ScanRepositorySqlFakeWpdb();
            $wpdb->resultRows = [
                ['id' => 7, 'threat_id' => 'sx-' . str_repeat('a', 29), 'affected_path' => 'gone.php'],
                ['id' => 6, 'threat_id' => 'unknown format', 'affected_path' => 'gone.php'],
                ['id' => 8, 'threat_id' => 'sx-' . str_repeat('b', 29), 'affected_path' => 'unsure.php'],
            ];
            $result = (new ScanRepository($wpdb))->resolveAbsentFileIssues(static function (string $path): bool {
                return $path === 'gone.php';
            }, 0, '2026-10-19T03:00:00+00:00');
            self::assertSame(['cursor' => 8, 'done' => true], $result);
            $select = $wpdb->prepared[0]['sql'];
            foreach (["status = 'active'", 'rule_id LIKE %s', 'last_detected < %s', 'LIMIT 250'] as $limit) {
                self::assertStringContainsString($limit, $select);
            }
            self::assertSame([['status' => 'resolved', 'threat_id' => 'sx-' . str_repeat('a', 29)]], $wpdb->updates);
        }
    }

    final class ScanRepositorySqlFakeWpdb
    {
        /** @var string */
        public $prefix = 'wp_';

        /** @var array<int,array{sql:string,args:array<int,mixed>}> */
        public $prepared = [];

        /** @var array<int,string> */
        public $capabilityChecks = [];

        /** @var array<int,string> */
        public $queries = [];

        /** @var array<int,array<string,mixed>> */
        public $resultRows = [];

        /** @var array<int,array<string,mixed>> */
        public $updates = [];

        /**
         * @param array<string,mixed> $data
         * @param array<string,mixed> $where
         */
        public function update(string $table, array $data, array $where): int
        {
            $this->updates[] = ['status' => $data['status']] + $where;

            return 1;
        }

        public function has_cap(string $capability): bool
        {
            $this->capabilityChecks[] = $capability;

            return $capability === 'identifier_placeholders';
        }

        /**
         * @param mixed ...$args
         */
        public function prepare(string $sql, ...$args): string
        {
            $this->prepared[] = [
                'sql' => $sql,
                'args' => $args,
            ];

            return $sql . ' /* prepared */';
        }

        public function get_var(string $sql): string
        {
            if (strpos($sql, 'status = %s') !== false) {
                return '4';
            }

            return '42';
        }

        public function query(string $sql): bool
        {
            $this->queries[] = $sql;

            return true;
        }

        /**
         * @return array<string,mixed>
         */
        public function get_row(string $sql, string $format): array
        {
            unset($sql, $format);

            return [];
        }

        /**
         * @return array<int,array<string,mixed>>
         */
        public function get_results(string $sql, string $format): array
        {
            unset($format);
            if (strpos($sql, 'SELECT id, threat_id, affected_path') === 0) {
                return $this->resultRows;
            }

            if (strpos($sql, 'GROUP BY severity') !== false) {
                return [
                    ['severity' => 'critical', 'count' => 1],
                ];
            }

            if (strpos($sql, 'GROUP BY type') !== false) {
                return [
                    ['type' => 'malware', 'count' => 2],
                ];
            }

            return [];
        }
    }
}
