<?php

declare(strict_types=1);

namespace {
    if (!function_exists('get_option')) {
        function get_option($name, $default = false)
        {
            return $GLOBALS['shieldx_test_options'][(string) $name] ?? $default;
        }
    }

    if (!function_exists('update_option')) {
        function update_option($name, $value, $autoload = null): bool
        {
            unset($autoload);

            $GLOBALS['shieldx_test_options'][(string) $name] = $value;

            return true;
        }
    }

    if (!function_exists('dbDelta')) {
        function dbDelta($queries = '', $execute = true): array
        {
            if ($execute) {
                $GLOBALS['shieldx_test_db_delta'][] = (string) $queries;
                return [];
            }
            return !empty($GLOBALS['shieldx_test_schema_incomplete']) ? ['Missing column'] : [];
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Database\SchemaInstaller;

    final class SchemaInstallerTest extends TestCase
    {
    protected function setUp(): void
    {
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_db_delta'] = [];
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_db_delta'], $GLOBALS['shieldx_test_schema_incomplete']);
    }

    public function testTableNamesUseProvidedPrefix(): void
    {
        $installer = new SchemaInstaller();
        $tables = $installer->tableNames('sx_');

        self::assertContains('sx_shieldx_event_summaries', $tables);
        self::assertContains('sx_shieldx_user_events', $tables);
        self::assertNotContains('sx_shieldx_settings', $tables);
        self::assertCount(6, $tables);
    }

    public function testSchemaSqlContainsAllTablesAndVersionIsStable(): void
    {
        $installer = new SchemaInstaller();
        $sql = implode("\n", $installer->schemaSql('sx_', 'DEFAULT CHARSET=utf8mb4'));

        self::assertSame('12', SchemaInstaller::SCHEMA_VERSION);
        self::assertStringContainsString('UNIQUE KEY uk_path_digest (path_digest)', $sql);
        self::assertStringContainsString('CREATE TABLE sx_shieldx_threats', $sql);
        self::assertStringContainsString('rule_id varchar(80)', $sql);
        self::assertStringContainsString('content_hash char(64) DEFAULT NULL', $sql);
        self::assertStringContainsString('KEY idx_rule_id', $sql);
        self::assertStringContainsString('KEY idx_source_status_last_detected', $sql);
        self::assertStringContainsString('CREATE TABLE sx_shieldx_scans', $sql);
        self::assertStringContainsString('results mediumtext DEFAULT NULL', $sql);
        self::assertStringContainsString('metadata_changed datetime DEFAULT NULL', $sql);
        self::assertStringContainsString('CREATE TABLE sx_shieldx_user_events', $sql);
        self::assertStringNotContainsString('CREATE TABLE sx_shieldx_sites', $sql);
        self::assertStringContainsString('KEY idx_source_status', $sql);
        self::assertStringContainsString('KEY idx_last_seen', $sql);
        self::assertStringContainsString('KEY idx_ip_seen', $sql);
        self::assertStringContainsString('country_code varchar(2)', $sql);
    }

    public function testInstallIsAdditiveAndPreservesExistingActivationTimestamp(): void
    {
        $wpdb = new SchemaInstallerFakeWpdb();
        $GLOBALS['shieldx_test_options']['shieldx_activated_at'] = '2026-06-01T00:00:00+00:00';

        $installer = new SchemaInstaller($wpdb);
        $installer->install();

        self::assertSame(SchemaInstaller::SCHEMA_VERSION, $GLOBALS['shieldx_test_options']['shieldx_schema_version']);
        self::assertSame('2026-06-01T00:00:00+00:00', $GLOBALS['shieldx_test_options']['shieldx_activated_at']);
        self::assertCount(6, $GLOBALS['shieldx_test_db_delta']);
        self::assertSame([], $wpdb->queries);
    }

    public function testIssue1365UpgradeFileComesFromTheWordPressFolderWhenTheHomePageIsAboveIt(): void
    {
        $core = rtrim(str_replace('\\', '/', ABSPATH), '/');
        $GLOBALS['shieldx_test_options'] = ['home' => 'http://example.test', 'siteurl' => 'http://example.test/' . basename($core)];
        self::assertSame(dirname($core), \ShieldX\Support\WordPressPaths::root());
        self::assertSame($core . '/wp-admin/includes/upgrade.php', \ShieldX\Support\WordPressPaths::adminIncludesPath('upgrade.php'));
    }

    public function testInstallSetsActivationTimestampOnlyWhenMissing(): void
    {
        $installer = new SchemaInstaller(new SchemaInstallerFakeWpdb());
        $installer->install();

        self::assertSame(SchemaInstaller::SCHEMA_VERSION, $GLOBALS['shieldx_test_options']['shieldx_schema_version']);
        self::assertNotSame('', (string) ($GLOBALS['shieldx_test_options']['shieldx_activated_at'] ?? ''));
    }

    public function testIncompleteUpgradeRetriesAfterBackoffAndVerifiesBeforeStamping(): void
    {
        $GLOBALS['shieldx_test_options']['shieldx_schema_version'] = '11';
        $GLOBALS['shieldx_test_schema_incomplete'] = true;
        $installer = new SchemaInstaller(new SchemaInstallerFakeWpdb());
        $installer->install();
        self::assertSame('11', $installer->installedVersion());
        self::assertGreaterThan(time(), $installer->retryStatus()['retry_at']);
        $installer->install();
        self::assertCount(6, $GLOBALS['shieldx_test_db_delta']);

        $GLOBALS['shieldx_test_options'][SchemaInstaller::RETRY_OPTION]['retry_at'] = time() - 1;
        $GLOBALS['shieldx_test_schema_incomplete'] = false;
        $installer->install();
        $installer->install();
        self::assertCount(12, $GLOBALS['shieldx_test_db_delta']);
        self::assertSame(SchemaInstaller::SCHEMA_VERSION, $installer->installedVersion());
        self::assertSame([], $installer->retryStatus());
    }

    public function testDropTablesUsesIdentifierPlaceholderWhenSupported(): void
    {
        $wpdb = new SchemaInstallerFakeWpdb();
        $wpdb->supportsIdentifierPlaceholders = true;
        $installer = new SchemaInstaller($wpdb);
        $method = new \ReflectionMethod(SchemaInstaller::class, 'dropTables');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $method->invoke($installer, ['wp_shieldx_threats']);

        self::assertSame(['DROP TABLE IF EXISTS wp_shieldx_threats'], $wpdb->queries);
        self::assertSame(['identifier_placeholders'], $wpdb->capabilityChecks);
    }

    public function testDropTablesFallsBackToStrictQuotedIdentifierWithoutIdentifierPlaceholderSupport(): void
    {
        $wpdb = new SchemaInstallerFakeWpdb();
        $installer = new SchemaInstaller($wpdb);
        $method = new \ReflectionMethod(SchemaInstaller::class, 'dropTables');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $method->invoke($installer, ['wp_shieldx_threats', 'bad-table;DROP']);

        self::assertSame(['DROP TABLE IF EXISTS `wp_shieldx_threats`'], $wpdb->queries);
    }
}

    final class SchemaInstallerFakeWpdb
    {
    /** @var string */
    public $prefix = 'wp_';

    /** @var array<int,string> */
    public $queries = [];

    /** @var bool */
    public $supportsIdentifierPlaceholders = false;

    /** @var array<int,string> */
    public $capabilityChecks = [];

    public function get_var($unused)
    {
        return '1';
    }

    public function get_row($unused, $format)
    {
        return ['Null' => 'NO'];
    }

    public function get_results($unused, $format)
    {
        return [['Key_name' => 'uk_path_digest', 'Column_name' => 'path_digest', 'Non_unique' => 0, 'Sub_part' => null]];
    }

    public function get_charset_collate(): string
    {
        return 'DEFAULT CHARSET=utf8mb4';
    }

    /**
     * @param mixed ...$args
     */
    public function prepare(string $query, ...$args): string
    {
        foreach ($args as $arg) {
            $query = preg_replace('/%i|%s/', (string) $arg, $query, 1) ?: $query;
        }

        return $query;
    }

    public function has_cap(string $capability): bool
    {
        $this->capabilityChecks[] = $capability;

        return $capability === 'identifier_placeholders' && $this->supportsIdentifierPlaceholders;
    }

    /**
     * @param mixed $query
     */
    public function query($query): bool
    {
        $this->queries[] = (string) $query;

        return true;
    }
    }
}
