<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Scanner\ScanRepository;

final class ScanRepositoryTest extends TestCase
{
    /** @var string */
    private $relativePath;

    /** @var string */
    private $absolutePath;

    protected function setUp(): void
    {
        $GLOBALS['shieldx_test_options'] = [];
        $this->relativePath = 'tmp/shieldx-ignore-' . bin2hex(random_bytes(4)) . '.php';
        $this->absolutePath = rtrim(str_replace('\\', '/', (string) ABSPATH), '/') . '/' . $this->relativePath;
        $directory = dirname($this->absolutePath);
        if (!is_dir($directory)) {
            mkdir($directory, 0755, true);
        }
    }

    protected function tearDown(): void
    {
        if (is_file($this->absolutePath)) {
            unlink($this->absolutePath);
        }
        unset($GLOBALS['shieldx_test_options']);
    }

    public function testFailedDetailReadCannotMasqueradeAsEmptyResults(): void
    {
        $db = new class {
            public $prefix = 'wp_';
            public $last_error = '';
            public function prepare($sql, ...$args) { return $sql; }
            public function get_var() { return 4; }
            public function get_row() { return null; }
            public function get_results($sql) {
                $this->last_error = strpos($sql, 'FIELD(severity') !== false ? 'failed' : '';
                return [];
            }
        };
        $summary = (new ScanRepository($db))->summary();
        self::assertFalse($summary['available']);
        self::assertTrue($summary['partial']);
        self::assertSame(4, $summary['active_issues']);
    }

    /** @return object A database that applies the section filter, paging and the scan search of the real queries. */
    private function sectionDatabase(array $paths, array $scans = [])
    {
        return new class($paths, $scans) {
            public $prefix = 'wp_';
            public $last_error = '';
            public $largestLimit = 0;
            public $broken = false;
            private $paths;
            private $scans;
            public function __construct(array $paths, array $scans) { $this->paths = $paths; $this->scans = $scans; }
            public function prepare($sql, ...$args) { return json_encode([$sql, $args]); }
            private function matching(string $query): array
            {
                [$sql, $args] = json_decode($query, true);
                $prefixes = array_filter($args, static function ($arg): bool { return is_string($arg) && substr($arg, -1) === '%'; });
                return array_values(array_filter($this->paths, static function (string $path) use ($sql, $prefixes): bool {
                    $hit = false;
                    foreach ($prefixes as $prefix) {
                        $hit = $hit || strpos($path, substr($prefix, 0, -1)) === 0;
                    }
                    return strpos($sql, 'NOT (') === false ? $hit : !$hit;
                }));
            }
            public function get_var($query)
            {
                if ($this->broken) {
                    $this->last_error = 'failed';
                    return null;
                }
                return (string) count($this->matching($query));
            }
            public function get_results($query)
            {
                [, $args] = json_decode($query, true);
                [$limit, $offset] = array_slice($args, -2);
                $this->largestLimit = max($this->largestLimit, $limit);
                return array_map(static function (string $path): array { return ['affected_path' => $path]; }, array_slice($this->matching($query), $offset, $limit));
            }
            public function get_row($query)
            {
                [$sql, $args] = json_decode($query, true);
                $needle = str_replace('\\_', '_', trim((string) ($args[0] ?? ''), '%'));
                foreach (strpos($sql, 'results LIKE') !== false ? $this->scans : [] as $scan) {
                    if (strpos((string) $scan['results'], $needle) !== false) {
                        return $scan;
                    }
                }
                return null;
            }
        };
    }

    public function testIssue1358EachSectionHasItsOwnFindingsTotalAndPages(): void
    {
        $paths = [];
        for ($i = 0; $i < 620; ++$i) {
            $paths[] = 'wp-content/file-' . $i . '.php';
        }
        $db = $this->sectionDatabase(array_merge($paths, ['db:posts:1', 'plugin:akismet', 'theme:x', 'core:wordpress', 'php:runtime', 'software:nginx']));
        $repository = new ScanRepository($db);

        $database = $repository->activeIssuesForSection('database');
        self::assertSame([1, ['db:posts:1'], true], [$database['total'], array_column($database['issues'], 'affected_path'), $database['available']]);
        self::assertSame(5, $repository->activeIssuesForSection('vulnerability')['total']);

        $seen = [];
        foreach ([1, 2, 3] as $page) {
            $files = $repository->activeIssuesForSection('file', $page);
            self::assertSame([620, 3, $page], [$files['total'], $files['pages'], $files['page']]);
            $seen = array_merge($seen, array_column($files['issues'], 'affected_path'));
        }
        self::assertSame($paths, $seen);
        self::assertSame(3, $repository->activeIssuesForSection('file', 99)['page']);
        $repository->activeIssuesForSection('file', 1, 100000);
        self::assertSame(250, $db->largestLimit, 'One page stays bounded.');

        $db->broken = true;
        self::assertFalse($repository->activeIssuesForSection('database')['available'], 'A failed read is not an empty section.');
    }

    public function testIssue1370TheNewestDatabaseScanIsFoundBehindLaterFileScans(): void
    {
        $scan = static function (string $id, array $results): array {
            return ['scan_id' => $id, 'started_at' => '2026-12-0' . $id . ' 10:00:00', 'results' => json_encode($results)];
        };
        $repository = new ScanRepository($this->sectionDatabase([], [
            $scan('4', ['database_selected' => false, 'error' => 'text "database_selected":true']),
            $scan('3', ['database_selected' => true, 'database_items_scanned' => 40, 'database_issues_found' => 2]),
            $scan('2', ['database_selected' => true, 'database_items_scanned' => 9]),
        ]));
        $found = $repository->latestDatabaseScan();
        self::assertIsArray($found);
        self::assertSame(['3', 40, 2, true], [$found['scan_id'], $found['database_items_scanned'], $found['database_issues_found'], $found['database_selected']]);
        self::assertNull((new ScanRepository($this->sectionDatabase([], [])))->latestDatabaseScan());
    }

    public function testPathIgnoreIsBoundToCurrentFileHash(): void
    {
        file_put_contents($this->absolutePath, '<?php echo "first";');
        $firstHash = hash_file('sha256', $this->absolutePath);
        self::assertIsString($firstHash);
        $threatId = 'sx-' . str_repeat('a', 32);
        $wpdb = new ScanRepositoryFakeWpdb();
        $repository = new ScanRepository($wpdb);

        $repository->upsertIssue($this->issue($threatId, $firstHash));
        self::assertSame('active', $wpdb->statusFor($threatId));

        self::assertTrue($repository->ignoreIssue($threatId, 'file', 7));
        self::assertSame('ignored', $wpdb->statusFor($threatId));
        self::assertSame([$this->relativePath], $repository->ignoredCatalog()['paths']);
        self::assertSame([$this->relativePath . '|' . $firstHash], $GLOBALS['shieldx_test_options']['shieldx_scanner_ignored_path_hashes']);

        $repository->upsertIssue($this->issue($threatId, $firstHash));
        self::assertSame('ignored', $wpdb->statusFor($threatId));

        file_put_contents($this->absolutePath, '<?php echo "second";');
        $secondHash = hash_file('sha256', $this->absolutePath);
        self::assertIsString($secondHash);
        self::assertNotSame($firstHash, $secondHash);

        $repository->upsertIssue($this->issue($threatId, $secondHash));

        self::assertSame('active', $wpdb->statusFor($threatId));
    }

    public function testIssue1293MissingComponentsAreResolvedWithoutTouchingOtherFindings(): void
    {
        $wpdb = new class {
            public $prefix = 'wp_';
            public $queries = [];
            public function prepare($sql, ...$args) { return [$sql, $args[0]]; }
            public function query($query) { $this->queries[] = $query; return 1; }
        };
        $repository = new ScanRepository($wpdb);
        $repository->resolveMissingComponentIssues('core:', []);
        $repository->resolveMissingComponentIssues('', []);
        self::assertSame([], $wpdb->queries);

        $repository->resolveMissingComponentIssues('plugin:', ['plugin:kept', 'plugin:kept', 'plugin:other']);
        [$sql, $args] = $wpdb->queries[0];
        self::assertStringContainsString("source = 'scanner' AND status = 'active' AND rule_id LIKE %s AND affected_path LIKE %s AND affected_path NOT IN (%s,%s)", $sql);
        self::assertSame(['SX-VULN-%', 'plugin:%', 'plugin:kept', 'plugin:other'], array_slice($args, 1));
        $repository->resolveMissingComponentIssues('theme:', []);
        self::assertStringNotContainsString('NOT IN', $wpdb->queries[1][0]);
    }

    public function testIssueByThreatIdPreservesScannerSourceForConsumerValidation(): void
    {
        $threatId = 'sx-' . str_repeat('b', 32);
        $wpdb = new ScanRepositoryFakeWpdb();
        $repository = new ScanRepository($wpdb);

        $repository->upsertIssue($this->issue($threatId, str_repeat('a', 64)));
        $issue = $repository->issueByThreatId($threatId);

        self::assertIsArray($issue);
        self::assertSame('scanner', $issue['source']);
        self::assertSame('active', $issue['status']);
    }

    /**
     * @return array<string,mixed>
     */
    public function testIssue1378RemovingAnIgnoredRuleShowsFilesFoundMeanwhile(): void
    {
        $GLOBALS['shieldx_test_options']['shieldx_schema_version'] = \ShieldX\Database\SchemaInstaller::SCHEMA_VERSION;
        $wpdb = new ScanRepositoryFakeWpdb();
        $repository = new ScanRepository($wpdb);
        [$first, $second] = ['sx-' . str_repeat('a', 32), 'sx-' . str_repeat('b', 32)];
        $repository->upsertIssue($this->issue($first, str_repeat('1', 64)));
        self::assertTrue($repository->ignoreIssue($first, 'rule', 7));

        $repository->upsertIssue(['affected_path' => 'wp-content/uploads/new.php'] + $this->issue($second, str_repeat('2', 64)));
        self::assertSame('ignored', $wpdb->statusFor($second), 'A finding under an ignored rule is saved.');

        $wpdb->queries = [];
        self::assertTrue($repository->removeIgnoredItem('rule', 'SX-SCAN-PHP-001', 7));
        self::assertSame('active', $wpdb->statusFor($first));
        self::assertSame('active', $wpdb->statusFor($second));
        // 2.7.16 saved nothing for such files, so the next scan must read every file again.
        self::assertCount(1, preg_grep("/shieldx_files.*SET engine_version = ''/", $wpdb->queries));
    }

    public function testIssue1379IgnoreOnceEndsWhenTheNextScanStarts(): void
    {
        $GLOBALS['shieldx_test_options']['shieldx_schema_version'] = \ShieldX\Database\SchemaInstaller::SCHEMA_VERSION;
        file_put_contents($this->absolutePath, '<?php echo "x";');
        $hash = (string) hash_file('sha256', $this->absolutePath);
        $wpdb = new ScanRepositoryFakeWpdb();
        $repository = new ScanRepository($wpdb);
        [$once, $file, $plugin] = ['sx-' . str_repeat('a', 32), 'sx-' . str_repeat('b', 32), 'sx-' . str_repeat('c', 32)];
        $repository->upsertIssue(['affected_path' => 'wp-content/uploads/once.php'] + $this->issue($once, str_repeat('1', 64)));
        $repository->upsertIssue($this->issue($file, $hash));
        $repository->upsertIssue(['affected_path' => 'plugin:sample', 'rule_id' => 'SX-VULN-ADVISORY'] + $this->issue($plugin, str_repeat('3', 64)));
        self::assertTrue($repository->ignoreIssue($once, 'once', 7));
        self::assertTrue($repository->ignoreIssue($plugin, 'once', 7));
        self::assertTrue($repository->ignoreIssue($file, 'file', 7));
        self::assertSame('ignored', $wpdb->statusFor($once));
        // Cleanup can delete the row before the next scan, so the file is due for a new check right away.
        $due = '/SET engine_version = \'\'.*' . hash('sha256', 'wp-content/uploads/once.php') . '/';
        self::assertNotEmpty(preg_grep($due, $wpdb->queries));

        $wpdb->queries = [];
        $repository->startScan('scan-1', 'files');
        self::assertSame('active', $wpdb->statusFor($once));
        self::assertSame('ignored', $wpdb->statusFor($file), 'An ignored file stays ignored.');
        self::assertSame('ignored', $wpdb->statusFor($plugin), 'A file scan does not check plugins.');
        self::assertNotEmpty(preg_grep('/SET engine_version = .*' . hash('sha256', 'wp-content/uploads/once.php') . '/', $wpdb->queries), 'The unchanged file must be read again.');
    }

    public function testIssue1394OneAdvisoryIsIgnoredUntilItChanges(): void
    {
        $wpdb = new ScanRepositoryFakeWpdb();
        $repository = new ScanRepository($wpdb);
        [$first, $other] = ['sx-' . str_repeat('a', 32), 'sx-' . str_repeat('b', 32)];
        $issue = function (string $id, string $plugin, string $hash): array {
            return ['affected_path' => 'plugin:' . $plugin, 'rule_id' => 'SX-VULN-ADVISORY'] + $this->issue($id, $hash);
        };
        $old = str_repeat('1', 64);
        $repository->upsertIssue($issue($first, 'gallery', ''));
        self::assertFalse($repository->ignoreIssue($first, 'file', 7), 'A finding of 2.7.16 has no hash yet.');
        self::assertSame('active', $wpdb->statusFor($first));

        $repository->upsertIssue($issue($first, 'gallery', $old));
        $repository->upsertIssue($issue($other, 'forms', $old));
        self::assertTrue($repository->ignoreIssue($first, 'file', 7));
        self::assertSame(['ignored', 'active'], [$wpdb->statusFor($first), $wpdb->statusFor($other)]);
        self::assertSame('plugin:gallery', $repository->ignoredCatalog()['findings'][$first]['path']);
        self::assertSame([], $repository->ignoredCatalog()['rules']);

        $repository->upsertIssue($issue($first, 'gallery', $old));
        self::assertSame('ignored', $wpdb->statusFor($first));
        self::assertTrue($repository->removeIgnoredItem('finding', $first, 7));
        self::assertSame('active', $wpdb->statusFor($first));

        self::assertTrue($repository->ignoreIssue($first, 'file', 7));
        $repository->upsertIssue($issue($first, 'gallery', str_repeat('2', 64)));
        self::assertSame('active', $wpdb->statusFor($first), 'A changed advisory or version is shown again.');
        self::assertSame([], $repository->ignoredCatalog()['findings']);
    }

    private function issue(string $threatId, string $hash): array
    {
        return [
            'threat_id' => $threatId,
            'rule_id' => 'SX-SCAN-PHP-001',
            'type' => 'php_code',
            'severity' => 'high',
            'description' => 'Suspicious file.',
            'affected_path' => $this->relativePath,
            'content_hash' => $hash,
        ];
    }
}

final class ScanRepositoryFakeWpdb
{
    /** @var string */
    public $prefix = 'wp_';

    /** @var array<string,array<string,mixed>> */
    private $threats = [];

    /** @var int */
    private $nextId = 1;

    /** @var array<int,string> */
    public $queries = [];

    /** @var string */
    public $last_error = '';

    /**
     * @param mixed ...$args
     */
    public function prepare(string $sql, ...$args): string
    {
        return $sql . ' /*ARGS:' . json_encode($args) . '*/';
    }

    /**
     * @return int|string|null
     */
    public function get_var(string $sql)
    {
        $args = $this->argsFromSql($sql);
        if (strpos($sql, 'SELECT id FROM') !== false) {
            $threatId = (string) ($args[0] ?? '');

            return isset($this->threats[$threatId]) ? (int) $this->threats[$threatId]['id'] : null;
        }

        if (strpos($sql, 'SELECT COUNT(*) FROM') !== false) {
            $path = (string) ($args[0] ?? '');
            $count = 0;
            foreach ($this->threats as $threat) {
                if ((string) ($threat['source'] ?? '') === 'scanner' && (string) ($threat['status'] ?? '') === 'active' && (string) ($threat['affected_path'] ?? '') === $path) {
                    $count++;
                }
            }

            return $count;
        }

        return null;
    }

    /**
     * @return array<string,mixed>|null
     */
    public function get_row(string $sql, $format = null): ?array
    {
        $args = $this->argsFromSql($sql);
        if (strpos($sql, 'WHERE threat_id =') !== false) {
            $threatId = (string) ($args[0] ?? '');

            return $this->threats[$threatId] ?? null;
        }

        return null;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function get_results(string $sql, $format = null): array
    {
        if (strpos($sql, "status = 'ignored' AND rule_id LIKE") === false) {
            return [];
        }
        [$rule, $after] = $this->argsFromSql($sql);

        return array_values(array_filter($this->threats, static function (array $threat) use ($rule, $after): bool {
            return $threat['status'] === 'ignored' && $threat['id'] > $after && strpos($threat['rule_id'], rtrim($rule, '%')) === 0;
        }));
    }

    /**
     * @param array<string,mixed> $data
     * @param array<string,mixed> $where
     * @return int|false
     */
    public function update(string $table, array $data, array $where)
    {
        unset($table);
        $affected = 0;
        foreach ($this->threats as $threatId => $threat) {
            foreach ($where as $key => $value) {
                if ((string) ($threat[$key] ?? '') !== (string) $value) {
                    continue 2;
                }
            }

            $this->threats[$threatId] = array_merge($threat, $data);
            $affected++;
        }

        return $affected;
    }

    /**
     * @param array<string,mixed> $data
     * @return int|false
     */
    public function insert(string $table, array $data)
    {
        unset($table);
        $data['id'] = $this->nextId++;
        $this->threats[(string) ($data['threat_id'] ?? '')] = $data;

        return 1;
    }

    /**
     * @param mixed $query
     */
    public function query($query)
    {
        $this->queries[] = (string) $query;
        if (is_string($query) && strpos($query, "SET status = 'ignored'") === false && strpos($query, 'AND rule_id = %s') !== false) {
            [$status, $time, $user, $rule] = $this->argsFromSql($query);

            return $this->update('', ['status' => $status, 'resolved_at' => $time, 'resolved_by' => $user], ['rule_id' => $rule, 'status' => 'active']);
        }
        if (is_string($query) && strpos($query, 'SET status = %s, resolved_at = %s, resolved_by = %d') !== false) {
            [$status, $time, $user, $path] = $this->argsFromSql($query);

            return $this->update('', ['status' => $status, 'resolved_at' => $time, 'resolved_by' => $user], ['source' => 'scanner', 'affected_path' => $path, 'status' => 'active']);
        }

        return true;
    }

    public function statusFor(string $threatId): string
    {
        return (string) ($this->threats[$threatId]['status'] ?? '');
    }

    /**
     * @return array<int,mixed>
     */
    private function argsFromSql(string $sql): array
    {
        if (!preg_match('~/\*ARGS:(.*?)\*/$~', $sql, $matches)) {
            return [];
        }

        $decoded = json_decode($matches[1], true);

        return is_array($decoded) ? $decoded : [];
    }
}
