<?php

declare(strict_types=1);

namespace ShieldX\Tests\Integration;

use PHPUnit\Framework\TestCase;
use ShieldXRecoveryRuntime\IsolatedRestoreEngine;

require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/templates/bin/isolated-restore-engine.php.tpl';

final class IsolatedRestoreDatabaseTest extends TestCase
{
    /** @var \mysqli */
    private $database;

    /** @var string */
    private $workspace = '';

    /** @var string */
    private $vault = '';

    /** @var string */
    private $siteRoot = '';

    /** @var string */
    private $secret = '';

    /** @var string */
    private $table = '';

    /** @var string */
    private $parentTable = '';

    /** @var array<int,string> */
    private $tableArtifacts = [];

    protected function setUp(): void
    {
        if (!class_exists('mysqli')) {
            self::markTestSkipped('MySQLi is required for the isolated restore database test.');
        }

        $host = (string) getenv('WORDPRESS_DB_HOST');
        $user = (string) getenv('WORDPRESS_DB_USER');
        $password = (string) getenv('WORDPRESS_DB_PASSWORD');
        $name = (string) getenv('WORDPRESS_DB_NAME');
        if ($host === '' || $user === '' || $name === '') {
            self::markTestSkipped('WordPress database environment variables are unavailable.');
        }

        [$hostName, $port, $socket] = $this->databaseHost($host);
        mysqli_report(MYSQLI_REPORT_OFF);
        $database = @new \mysqli($hostName, $user, $password, $name, $port, $socket);
        if ($database->connect_errno !== 0) {
            self::markTestSkipped('The disposable integration database is unavailable.');
        }
        $this->database = $database;

        $this->workspace = sys_get_temp_dir() . '/shieldx-isolated-db-' . bin2hex(random_bytes(6));
        $this->vault = $this->workspace . '/shieldx-recovery';
        $this->siteRoot = $this->workspace . '/public_html';
        $this->secret = bin2hex(random_bytes(32));
        $this->table = 'sxrt_' . bin2hex(random_bytes(6));
        $this->parentTable = $this->table . '_parents';
        $this->tableArtifacts[] = $this->table;
        $this->tableArtifacts[] = $this->parentTable;

        mkdir($this->vault . '/snapshots', 0777, true);
        mkdir($this->siteRoot . '/wp-content/mu-plugins', 0777, true);

        $this->query(
            'CREATE TABLE ' . $this->identifier($this->parentTable)
            . ' (`id` INT NOT NULL PRIMARY KEY, `label` VARCHAR(100) NOT NULL) ENGINE=InnoDB'
        );
        $this->query(
            'INSERT INTO ' . $this->identifier($this->parentTable)
            . " (`id`, `label`) VALUES (1, 'original-parent')"
        );
        $this->query(
            'CREATE TABLE ' . $this->identifier($this->table)
            . ' (`id` INT NOT NULL PRIMARY KEY, `parent_id` INT NULL, `value` VARCHAR(100) NOT NULL,'
            . ' CONSTRAINT ' . $this->identifier($this->table . '_ibfk_1')
            . ' FOREIGN KEY (`parent_id`) REFERENCES ' . $this->identifier($this->parentTable) . ' (`id`)) ENGINE=InnoDB'
        );
        $this->query(
            'INSERT INTO ' . $this->identifier($this->table)
            . " (`id`, `parent_id`, `value`) VALUES (1, NULL, 'original')"
        );
    }

    protected function tearDown(): void
    {
        if (isset($this->database)) {
            foreach (array_unique($this->tableArtifacts) as $table) {
                if ($table !== '') {
                    $this->database->query('DROP TABLE IF EXISTS ' . $this->identifier($table));
                }
            }
            $this->database->close();
        }
        $this->removePath($this->workspace);
    }

    public function testDatabaseRestoreResumesCommittedRowsAndInterruptedRollback(): void
    {
        $source = $this->vault . '/snapshots/example.txt';
        $target = $this->siteRoot . '/wp-content/example.txt';
        $sensitiveSource = $this->vault . '/snapshots/plugin.php';
        $sensitiveTarget = $this->siteRoot . '/wp-content/plugins/example/plugin.php';
        mkdir(dirname($sensitiveTarget), 0777, true);
        file_put_contents($source, 'restored-file');
        file_put_contents($target, 'original-file');
        file_put_contents($sensitiveSource, 'restored-plugin');
        file_put_contents($sensitiveTarget, 'original-plugin');

        $rows = [];
        for ($id = 1; $id <= 300; $id++) {
            $rows[] = ['id' => $id, 'parent_id' => null, 'value' => 'restored-' . $id];
        }
        $backup = $this->vault . '/snapshots/database.json';
        file_put_contents($backup, json_encode([
            'row_export_mode' => 'complete',
            'tables' => [
                [
                    'name' => $this->table,
                    'create_sql' => 'CREATE TABLE ' . $this->identifier($this->table)
                        . ' (`id` INT NOT NULL PRIMARY KEY, `parent_id` INT NULL, `value` VARCHAR(100) NOT NULL,'
                        . ' CONSTRAINT ' . $this->identifier($this->table . '_ibfk_1')
                        . ' FOREIGN KEY (`parent_id`) REFERENCES ' . $this->identifier($this->parentTable) . ' (`id`)) ENGINE=InnoDB',
                    'rows' => $rows,
                    'truncated' => false,
                ],
                [
                    'name' => $this->parentTable,
                    'create_sql' => 'CREATE TABLE ' . $this->identifier($this->parentTable)
                        . ' (`id` INT NOT NULL PRIMARY KEY, `label` VARCHAR(100) NOT NULL) ENGINE=InnoDB',
                    'rows' => [['id' => 1, 'label' => 'restored-parent']],
                    'truncated' => false,
                ],
            ],
        ], JSON_UNESCAPED_SLASHES));

        $engine = $this->engine();
        $start = $engine->start([
            'restore_id' => 'restore-20260724-000000-' . str_repeat('d', 32),
            'site_root' => $this->siteRoot,
            'site_url' => 'http://127.0.0.1.invalid/',
            'started_by' => 1,
            'files' => [
                [
                    'relative_path' => 'wp-content/example.txt',
                    'source_path' => $source,
                    'existed' => true,
                    'size' => (int) filesize($source),
                    'hash' => (string) hash_file('sha256', $source),
                    'mode' => 0,
                ],
                [
                    'relative_path' => 'wp-content/plugins/example/plugin.php',
                    'source_path' => $sensitiveSource,
                    'existed' => true,
                    'size' => (int) filesize($sensitiveSource),
                    'hash' => (string) hash_file('sha256', $sensitiveSource),
                    'mode' => 0,
                ],
            ],
            'database' => [
                'included' => true,
                'backup_id' => 'database',
                'backup_path' => $backup,
                'backup_sha256' => (string) hash_file('sha256', $backup),
                'backup_size' => (int) filesize($backup),
                'row_export_mode' => 'complete',
                'table_count' => 2,
                'rows_exported' => count($rows) + 1,
                'connection' => [
                    'host' => (string) getenv('WORDPRESS_DB_HOST'),
                    'user' => (string) getenv('WORDPRESS_DB_USER'),
                    'password' => (string) getenv('WORDPRESS_DB_PASSWORD'),
                    'name' => (string) getenv('WORDPRESS_DB_NAME'),
                    'charset' => 'utf8mb4',
                ],
            ],
        ]);

        self::assertTrue($start['ok'], (string) ($start['last_error'] ?? ''));
        $jobId = (string) $start['job_id'];
        $this->advanceToPhase($jobId, 'rescue_database');

        // Restore sources are mutable WordPress-side artifacts. They must be
        // fully staged in the isolated vault before the potentially long
        // database rescue begins, so a later cleanup cannot break the job.
        self::assertFileExists($this->vault . '/jobs/' . $jobId . '/stage/files/wp-content/example.txt');
        self::assertFileExists($this->vault . '/jobs/' . $jobId . '/stage/files/wp-content/plugins/example/plugin.php');
        unlink($source);
        unlink($sensitiveSource);

        $this->advanceToPhase($jobId, 'stage_database');

        // Simulate a failed job created by a runtime that staged foreign keys
        // against the live table set. Updating Recovery must discard only its
        // temporary stage tables and restart staging from table one.
        $legacyJob = $this->job($jobId);
        $legacyMapping = (array) ($legacyJob['database']['table_map'][$this->table] ?? []);
        $legacyStage = (string) ($legacyMapping['stage'] ?? '');
        self::assertNotSame('', $legacyStage);
        $this->query('CREATE TABLE ' . $this->identifier($legacyStage) . ' (`id` INT NOT NULL PRIMARY KEY) ENGINE=InnoDB');
        unset($legacyJob['database']['stage_schema_version']);
        $legacyJob['database']['table_index'] = 1;
        $legacyJob['database']['row_offset'] = 0;
        $legacyJob['status'] = 'failed';
        $legacyJob['phase'] = 'stage_database';
        $legacyJob['failed_phase'] = 'stage_database';
        $legacyJob['last_error'] = 'Legacy foreign-key stage failure.';
        $this->writeJob($legacyJob);

        $resumed = $this->engine()->resume($jobId);
        self::assertTrue($resumed['ok'], (string) ($resumed['last_error'] ?? ''));
        self::assertFalse($this->tableExists($legacyStage));
        $refreshedJob = $this->job($jobId);
        self::assertSame(0, (int) ($refreshedJob['database']['table_index'] ?? -1));
        self::assertSame(2, (int) ($refreshedJob['database']['stage_schema_version'] ?? 0));

        $state = $this->engine()->step($jobId, 1);
        self::assertSame('publish_files', $state['phase']);
        self::assertGreaterThan(0, (float) ($state['database_rows_per_second'] ?? 0));
        self::assertGreaterThanOrEqual(250, (int) ($state['database_adaptive_batch_size'] ?? 0));

        $job = $this->job($jobId);
        $mapping = (array) ($job['database']['table_map'][$this->table] ?? []);
        $stage = (string) ($mapping['stage'] ?? '');
        $old = (string) ($mapping['old'] ?? '');
        $replaced = (string) ($mapping['replaced'] ?? '');
        self::assertNotSame('', $stage);
        self::assertNotSame('', $old);
        self::assertNotSame('', $replaced);
        self::assertSame(1, (int) ($mapping['rescue_rows'] ?? 0));
        foreach ((array) ($job['database']['table_map'] ?? []) as $artifactMapping) {
            $artifactMapping = (array) $artifactMapping;
            foreach (['stage', 'old', 'replaced', 'failed'] as $artifactKey) {
                $this->tableArtifacts[] = (string) ($artifactMapping[$artifactKey] ?? '');
            }
        }

        $this->advanceToPhase($jobId, 'swap_database');
        self::assertSame('restored-file', (string) file_get_contents($target));
        self::assertSame('original-plugin', (string) file_get_contents($sensitiveTarget));

        $state = $this->engine()->step($jobId, 1);
        self::assertSame('publish_sensitive_files', $state['phase']);
        self::assertSame(300, $this->rowCount($this->table));
        self::assertSame('original-plugin', (string) file_get_contents($sensitiveTarget));

        $this->advanceToPhase($jobId, 'health');

        self::assertSame(300, $this->rowCount($this->table));
        self::assertSame('restored-1', $this->valueForId($this->table, 1));
        self::assertSame('restored-parent', $this->valueForColumn($this->parentTable, 'label', 1));
        self::assertSame('restored-file', (string) file_get_contents($target));
        self::assertSame('restored-plugin', (string) file_get_contents($sensitiveTarget));

        $rollback = $this->engine()->rollback($jobId);
        self::assertSame('rollback_database', $rollback['phase']);

        $failed = $this->boundedTableName(
            $this->table,
            '_sxrf_' . substr(hash('sha256', $jobId . '|' . $this->table), 0, 10)
        );
        $this->tableArtifacts[] = $failed;
        $this->query('DROP TABLE ' . $this->identifier($replaced));

        $state = $this->engine()->step($jobId, 1);
        self::assertSame('rollback_files', $state['phase']);
        $this->advanceToStatus($jobId, 'rolled_back');

        self::assertSame(1, $this->rowCount($this->table));
        self::assertSame('original', $this->valueForId($this->table, 1));
        self::assertSame('original-parent', $this->valueForColumn($this->parentTable, 'label', 1));
        self::assertSame('original-file', (string) file_get_contents($target));
        self::assertSame('original-plugin', (string) file_get_contents($sensitiveTarget));
    }

    private function engine(): IsolatedRestoreEngine
    {
        return new IsolatedRestoreEngine($this->vault, $this->secret, [
            'site_url' => 'http://127.0.0.1.invalid/',
        ]);
    }

    /**
     * @return array<string,mixed>
     */
    private function job(string $jobId): array
    {
        $job = json_decode(
            (string) file_get_contents($this->vault . '/jobs/' . $jobId . '/job.json'),
            true
        );

        return is_array($job) ? $job : [];
    }

    /**
     * @param array<string,mixed> $job
     */
    private function writeJob(array $job): void
    {
        $method = new \ReflectionMethod(IsolatedRestoreEngine::class, 'writeJob');
        $method->setAccessible(true);
        self::assertTrue((bool) $method->invoke($this->engine(), $job));
    }

    private function advanceToPhase(string $jobId, string $phase): void
    {
        for ($iteration = 0; $iteration < 100; $iteration++) {
            $state = $this->engine()->status($jobId);
            if ((string) ($state['phase'] ?? '') === $phase) {
                return;
            }
            self::assertTrue($state['ok'], (string) ($state['last_error'] ?? ''));
            $this->engine()->step($jobId, 1);
        }

        self::fail('Restore did not reach phase ' . $phase . '.');
    }

    private function advanceToStatus(string $jobId, string $status): void
    {
        for ($iteration = 0; $iteration < 100; $iteration++) {
            $state = $this->engine()->status($jobId);
            if ((string) ($state['status'] ?? '') === $status) {
                return;
            }
            self::assertTrue($state['ok'], (string) ($state['last_error'] ?? ''));
            $this->engine()->step($jobId, 1);
        }

        self::fail('Restore did not reach status ' . $status . '.');
    }

    private function rowCount(string $table): int
    {
        $result = $this->database->query(
            'SELECT COUNT(*) AS shieldx_count FROM ' . $this->identifier($table)
        );
        $row = $result instanceof \mysqli_result ? $result->fetch_assoc() : null;

        return is_array($row) ? (int) $row['shieldx_count'] : -1;
    }

    private function tableExists(string $table): bool
    {
        $escaped = $this->database->real_escape_string($table);
        $result = $this->database->query(
            "SELECT 1 FROM information_schema.tables WHERE table_schema = DATABASE()"
            . " AND table_name = '" . $escaped . "' AND table_type = 'BASE TABLE' LIMIT 1"
        );

        return $result instanceof \mysqli_result && $result->num_rows > 0;
    }

    private function valueForId(string $table, int $id): string
    {
        $result = $this->database->query(
            'SELECT `value` FROM ' . $this->identifier($table) . ' WHERE `id` = ' . $id
        );
        $row = $result instanceof \mysqli_result ? $result->fetch_assoc() : null;

        return is_array($row) ? (string) $row['value'] : '';
    }

    private function valueForColumn(string $table, string $column, int $id): string
    {
        $result = $this->database->query(
            'SELECT ' . $this->identifier($column) . ' FROM ' . $this->identifier($table)
            . ' WHERE `id` = ' . $id
        );
        $row = $result instanceof \mysqli_result ? $result->fetch_assoc() : null;

        return is_array($row) ? (string) $row[$column] : '';
    }

    private function query(string $sql): void
    {
        self::assertTrue($this->database->query($sql), $this->database->error);
    }

    private function identifier(string $identifier): string
    {
        return '`' . str_replace('`', '``', $identifier) . '`';
    }

    private function boundedTableName(string $base, string $suffix): string
    {
        return substr($base, 0, max(1, 64 - strlen($suffix))) . $suffix;
    }

    /**
     * @return array{0:string,1:int,2:string|null}
     */
    private function databaseHost(string $host): array
    {
        if (preg_match('/^([^:]+):([0-9]+)$/', $host, $matches) === 1) {
            return [$matches[1], (int) $matches[2], null];
        }
        if (preg_match('/^([^:]+):(.+)$/', $host, $matches) === 1) {
            return [$matches[1], 0, $matches[2]];
        }

        return [$host, 3306, null];
    }

    private function removePath(string $path): void
    {
        if ($path === '' || (!file_exists($path) && !is_link($path))) {
            return;
        }
        if (is_file($path) || is_link($path)) {
            @unlink($path);
            return;
        }
        $items = scandir($path);
        if (is_array($items)) {
            foreach ($items as $item) {
                if ($item !== '.' && $item !== '..') {
                    $this->removePath($path . DIRECTORY_SEPARATOR . $item);
                }
            }
        }
        @rmdir($path);
    }
}
