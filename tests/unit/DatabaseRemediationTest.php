<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Scanner\DatabaseRemediation;
use ShieldX\Scanner\ScanRepository;
use ShieldX\Storage\FileStorage;

final class DatabaseRemediationTest extends TestCase
{
    /** @var string */
    private $storageDir;

    protected function setUp(): void
    {
        $_REQUEST['_wpnonce'] = 'valid-db-nonce';
        $GLOBALS['shieldx_test_current_user_can'] = true;
        $GLOBALS['shieldx_test_valid_nonces'] = [
            'shieldx_remediate_db_issue' => 'valid-db-nonce',
            'shieldx_restore_db_backup' => 'valid-db-nonce',
            'shieldx_recheck_db_issue' => 'valid-db-nonce',
        ];
        $this->storageDir = sys_get_temp_dir() . '/shieldx-db-remediation-' . bin2hex(random_bytes(4));
    }

    protected function tearDown(): void
    {
        unset($_REQUEST['_wpnonce'], $GLOBALS['shieldx_test_current_user_can'], $GLOBALS['shieldx_test_valid_nonces']);
        (new FileStorage($this->storageDir))->remove();
    }

    public function testSanitizeOptionCreatesBackupAndCanRestore(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'widget_text', 'option_value' => '<script>alert(1)</script><svg onload=alert(1)></svg><object data=x></object><embed src=x><base href="https://evil.test/"><img src=x onerror="alert(1)">Safe', 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_option',
            'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script',
            'severity' => 'high',
            'description' => 'Injected option script',
            'affected_path' => 'db:options:widget_text',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $preview = $remediation->previewIssue('sx_db_option');
        self::assertTrue($preview['ok']);
        self::assertSame('widget_text', $preview['target']['id']);

        $result = $remediation->remediate('sx_db_option', 'sanitize_option', 9);
        self::assertTrue($result['ok']);
        self::assertSame('resolved', $repository->statusFor('sx_db_option'));
        self::assertContains('START TRANSACTION', $wpdb->queries);
        self::assertContains('COMMIT', $wpdb->queries);
        self::assertStringNotContainsString('<script', $wpdb->optionRows[0]['option_value']);
        self::assertStringNotContainsString('<svg', $wpdb->optionRows[0]['option_value']);
        self::assertStringNotContainsString('<object', $wpdb->optionRows[0]['option_value']);
        self::assertStringNotContainsString('<embed', $wpdb->optionRows[0]['option_value']);
        self::assertStringNotContainsString('<base', $wpdb->optionRows[0]['option_value']);
        self::assertStringNotContainsString('onerror', $wpdb->optionRows[0]['option_value']);

        $backups = $remediation->recentBackups(3);
        self::assertCount(1, $backups);
        self::assertSame('sanitize_option', $backups[0]['action']);
        $backupPath = $this->storageDir . '/db-backups/' . (string) $backups[0]['backup_id'] . '.json';
        $metadataPath = $this->storageDir . '/db-backups/' . (string) $backups[0]['backup_id'] . '.meta.json';
        $temporaryFiles = glob($this->storageDir . '/db-backups/shieldx-db-repair-*');
        self::assertFileExists($backupPath);
        self::assertFileExists($metadataPath);
        $backupPayload = json_decode((string) file_get_contents($backupPath), true);
        self::assertIsArray($backupPayload);
        self::assertSame('hmac-sha256', $backupPayload['signature']['alg'] ?? '');
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) ($backupPayload['signature']['value'] ?? ''));
        $metadata = json_decode((string) file_get_contents($metadataPath), true);
        self::assertIsArray($metadata);
        self::assertSame($backups[0]['backup_id'], $metadata['backup_id']);
        self::assertSame('sanitize_option', $metadata['action']);
        self::assertArrayNotHasKey('row', $metadata);
        self::assertSame([], is_array($temporaryFiles) ? $temporaryFiles : []);
        self::assertSame(0600, fileperms($backupPath) & 0777);

        $restore = $remediation->restoreBackup((string) $backups[0]['backup_id'], 9);
        self::assertTrue($restore['ok']);
        self::assertSame(0600, fileperms($backupPath) & 0777);
        self::assertSame('<script>alert(1)</script><svg onload=alert(1)></svg><object data=x></object><embed src=x><base href="https://evil.test/"><img src=x onerror="alert(1)">Safe', $wpdb->optionRows[0]['option_value']);
    }

    public function testMutatingDatabaseRemediationRequiresValidNonceContext(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_guard',
            'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script',
            'severity' => 'high',
            'description' => 'Injected option script',
            'affected_path' => 'db:options:widget_text',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $result = $remediation->remediate('sx_db_guard', 'sanitize_option', 9, 'shieldx_remediate_db_issue', 'bad-nonce');

        self::assertFalse($result['ok']);
        self::assertStringContainsString('Security check failed', $result['message']);
        self::assertSame([], $wpdb->queries);
        self::assertSame('active', $repository->statusFor('sx_db_guard'));
    }

    /** @runInSeparateProcess */
    public function testDefaultRemediationAndRestoreDiscardStaleTargetedMetadata(): void
    {
        self::assertFalse(defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true);
        $marker = \ShieldX\Security\RateLimitSettings::TARGETED_FIELD_REVISIONS;
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [[
            'option_name' => \ShieldX\Security\RateLimitSettings::OPTION_NAME,
            'option_value' => serialize(['request_limit' => 121, 'x' => '<script>x</script>Safe', $marker => ['field' => 'old']]),
            'autoload' => 'no',
        ]];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_default_rate', 'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script', 'severity' => 'high',
            'description' => 'Injected option script',
            'affected_path' => 'db:options:' . \ShieldX\Security\RateLimitSettings::OPTION_NAME,
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));
        $repaired = $remediation->remediate('sx_db_default_rate', 'sanitize_option', 9);
        self::assertTrue($repaired['ok']);
        $clean = unserialize($wpdb->optionRows[0]['option_value'], ['allowed_classes' => false]);
        self::assertArrayNotHasKey($marker, $clean);
        self::assertSame('xSafe', $clean['x']);
        self::assertTrue($remediation->restoreBackup($repaired['backup_id'], 9)['ok']);
        $restored = unserialize($wpdb->optionRows[0]['option_value'], ['allowed_classes' => false]);
        self::assertArrayNotHasKey($marker, $restored);
        self::assertSame(121, $restored['request_limit']);
    }

    /** @runInSeparateProcess */
    public function testExperimentalRateOptionRepairAndRestoreFailBeforeAnyChange(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $marker = \ShieldX\Security\RateLimitSettings::TARGETED_FIELD_REVISIONS;
        $original = ['request_limit' => 121, 'suspicious' => '<script>alert(1)</script>Safe', $marker => ['field' => 'target-old']];
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [[
            'option_name' => \ShieldX\Security\RateLimitSettings::OPTION_NAME,
            'option_value' => serialize($original),
            'autoload' => 'no',
        ]];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_rate', 'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script', 'severity' => 'high',
            'description' => 'Injected option script',
            'affected_path' => 'db:options:' . \ShieldX\Security\RateLimitSettings::OPTION_NAME,
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir), static function (callable $run) { return $run(); });
        $before = $wpdb->optionRows;
        self::assertFalse($remediation->remediate('sx_db_rate', 'sanitize_option', 9)['ok']);
        self::assertFalse($remediation->restoreBackup('0123456789abcdef', 9)['ok']);
        self::assertSame($before, $wpdb->optionRows);
        self::assertSame([], $wpdb->readQueries);
        self::assertSame([], $remediation->recentBackups(1));
    }

    /** @runInSeparateProcess */
    public function testExperimentalRateRemediationDoesNotEnterTheVaultInterlock(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) {
            self::markTestSkipped('The durable interlock requires POSIX filesystem sync.');
        }
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/templates/bin/targeted-quarantine.php.tpl';
        (new FileStorage($this->storageDir))->ensure();
        mkdir($this->storageDir . '/site', 0700, true);
        mkdir($this->storageDir . '/vault', 0700, true);
        $storage = new FileStorage($this->storageDir . '/private');
        $storage->ensure();
        $fence = new \ShieldX\Maintenance\TargetedMutationFence($storage, $this->storageDir . '/site', 'test-site', 'site-key');
        $old = $fence->initialize();
        $quarantine = new \ShieldXRecoveryRuntime\TargetedQuarantine($this->storageDir . '/vault', str_repeat('a', 64), $this->storageDir . '/site');
        $quarantine->initialize();
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [[
            'option_name' => \ShieldX\Security\RateLimitSettings::OPTION_NAME,
            'option_value' => serialize(['request_limit' => 121, 'x' => '<script>x</script>Safe']),
            'autoload' => 'no',
        ]];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_guarded_rate', 'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script', 'severity' => 'high',
            'description' => 'Injected option script',
            'affected_path' => 'db:options:' . \ShieldX\Security\RateLimitSettings::OPTION_NAME,
        ]);
        $unguarded = new DatabaseRemediation($wpdb, $repository, $storage);
        self::assertFalse($unguarded->remediate('sx_db_guarded_rate', 'sanitize_option', 9)['ok']);
        self::assertSame('active', $repository->statusFor('sx_db_guarded_rate'));
        $guarded = new DatabaseRemediation($wpdb, $repository, $storage, static function (callable $run) use ($fence, $quarantine) {
            return $quarantine->withBroadMutation('job-20261201-120001-' . str_repeat('c', 32), static function () use ($fence, $run) {
                return $fence->withMutation($run);
            });
        });
        self::assertFalse($guarded->remediate('sx_db_guarded_rate', 'sanitize_option', 9)['ok']);
        self::assertSame($old, $fence->current());
        $quarantine->withAllowed(static function (): void {});
        self::assertSame('active', $repository->statusFor('sx_db_guarded_rate'));
    }

    /** @runInSeparateProcess */
    public function testExperimentalOtherOptionMarkerLikeDataIsPreserved(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $marker = \ShieldX\Security\RateLimitSettings::TARGETED_FIELD_REVISIONS;
        $original = ['suspicious' => '<script>alert(1)</script>Safe', $marker => ['owner' => 'unrelated-plugin']];
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [['option_name' => 'other_plugin_option', 'option_value' => serialize($original), 'autoload' => 'no']];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_other', 'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script', 'severity' => 'high',
            'description' => 'Injected option script', 'affected_path' => 'db:options:other_plugin_option',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));
        self::assertFalse($remediation->remediate('sx_db_other', 'sanitize_option', 9)['ok']);
        self::assertFalse($remediation->restoreBackup('0123456789abcdef', 9)['ok']);
        self::assertSame($original, unserialize($wpdb->optionRows[0]['option_value'], ['allowed_classes' => false]));
    }

    /**
     * @dataProvider equivalentRateOptionNames
     * @runInSeparateProcess
     */
    public function testEquivalentRateOptionNameCannotBypassExperimentalGate(string $requestedName): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $canonical = \ShieldX\Security\RateLimitSettings::OPTION_NAME;
        $marker = \ShieldX\Security\RateLimitSettings::TARGETED_FIELD_REVISIONS;
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionAliases[$requestedName] = $canonical;
        $wpdb->optionRows = [[
            'option_name' => $canonical,
            'option_value' => serialize(['request_limit' => 121, 'x' => '<script>alert(1)</script>Safe', $marker => ['field' => 'old']]),
            'autoload' => 'no',
        ]];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_equivalent_rate', 'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script', 'severity' => 'high',
            'description' => 'Injected option script', 'affected_path' => 'db:options:' . $requestedName,
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir), static function (callable $run) { return $run(); });
        $before = $wpdb->optionRows[0];
        self::assertFalse($remediation->remediate('sx_db_equivalent_rate', 'sanitize_option', 9)['ok']);
        self::assertFalse($remediation->restoreBackup('0123456789abcdef', 9)['ok']);
        self::assertSame($before, $wpdb->optionRows[0]);
    }

    /** @return array<string,array{0:string}> */
    public function equivalentRateOptionNames(): array
    {
        return [
            'mixed case' => ['SHIELDX_RATE_LIMIT_SETTINGS'],
            'collation alias' => ["sh\xc3\xadeldx_rate_limit_settings"],
        ];
    }

    /** @runInSeparateProcess */
    public function testStoredRateOptionCollationAliasCannotBypassExperimentalGate(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $canonical = \ShieldX\Security\RateLimitSettings::OPTION_NAME;
        $storedName = "sh\xc3\xadeldx_rate_limit_settings";
        $marker = \ShieldX\Security\RateLimitSettings::TARGETED_FIELD_REVISIONS;
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionAliases[$canonical] = $storedName;
        $wpdb->optionRows = [[
            'option_name' => $storedName,
            'option_value' => serialize(['request_limit' => 121, 'x' => '<script>alert(1)</script>Safe', $marker => ['field' => 'old']]),
            'autoload' => 'no',
        ]];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_stored_alias', 'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script', 'severity' => 'high',
            'description' => 'Injected option script', 'affected_path' => 'db:options:' . $storedName,
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir), static function (callable $run) { return $run(); });
        $before = $wpdb->optionRows[0];
        self::assertFalse($remediation->remediate('sx_db_stored_alias', 'sanitize_option', 9)['ok']);
        self::assertFalse($remediation->restoreBackup('0123456789abcdef', 9)['ok']);
        self::assertSame($before, $wpdb->optionRows[0]);
    }

    /** @runInSeparateProcess */
    public function testExperimentalGateDoesNotAttemptCollationAliasRestore(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $canonical = \ShieldX\Security\RateLimitSettings::OPTION_NAME;
        $alias = "sh\xc3\xadeldx_rate_limit_settings";
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionAliases[$canonical] = $alias;
        $wpdb->optionRows = [['option_name' => $alias, 'option_value' => serialize(['request_limit' => 121, 'x' => '<script>x</script>']), 'autoload' => 'no']];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_insert_race', 'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script', 'severity' => 'high',
            'description' => 'Injected option script', 'affected_path' => 'db:options:' . $alias,
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir), static function (callable $run) { return $run(); });
        self::assertFalse($remediation->remediate('sx_db_insert_race', 'sanitize_option', 9)['ok']);
        $wpdb->optionRows = [];
        $concurrent = ['option_name' => $canonical, 'option_value' => serialize(['login_failure_limit' => 9]), 'autoload' => 'no'];
        $wpdb->onMissingOptionRead = static function (DatabaseRemediationFakeWpdb $db, string $name) use ($alias, $concurrent): void {
            if ($name === $alias) { $db->optionRows[] = $concurrent; $db->onMissingOptionRead = null; }
        };
        $beforeQueries = count($wpdb->queries);
        $result = $remediation->restoreBackup('0123456789abcdef', 9);
        self::assertFalse($result['ok']);
        self::assertSame([], $wpdb->optionRows);
        self::assertIsCallable($wpdb->onMissingOptionRead);
        self::assertSame([], array_values(array_filter(array_slice($wpdb->queries, $beforeQueries), static function (string $query): bool {
            return strpos($query, 'UPDATE `wp_options` SET option_value') === 0;
        })));
    }

    /** @runInSeparateProcess */
    public function testExperimentalGateDoesNotAttemptGenericOptionRestore(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [['option_name' => 'widget_text', 'option_value' => '<script>x</script>Safe', 'autoload' => 'no']];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_restore_race', 'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script', 'severity' => 'high',
            'description' => 'Injected option script', 'affected_path' => 'db:options:widget_text',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));
        self::assertFalse($remediation->remediate('sx_db_restore_race', 'sanitize_option', 9)['ok']);
        $wpdb->beforeOptionRestoreCas = static function (DatabaseRemediationFakeWpdb $db): void {
            $db->optionRows[0]['option_value'] = 'SAFE';
        };
        $result = $remediation->restoreBackup('0123456789abcdef', 9);
        self::assertFalse($result['ok']);
        self::assertSame('<script>x</script>Safe', $wpdb->optionRows[0]['option_value']);
        self::assertIsCallable($wpdb->beforeOptionRestoreCas);
    }

    public function testRestoreBackupRefusesTamperedRepairBackup(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'widget_text', 'option_value' => '<script>alert(1)</script>Safe', 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_tampered_repair_backup',
            'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script',
            'severity' => 'high',
            'description' => 'Injected option script',
            'affected_path' => 'db:options:widget_text',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        self::assertTrue($remediation->remediate('sx_db_tampered_repair_backup', 'sanitize_option', 9)['ok']);
        $backup = $remediation->recentBackups(1)[0];
        $backupPath = $this->storageDir . '/db-backups/' . (string) $backup['backup_id'] . '.json';
        $payload = json_decode((string) file_get_contents($backupPath), true);
        self::assertIsArray($payload);
        $payload['row']['option_value'] = 'attacker-controlled replacement';
        file_put_contents($backupPath, (string) json_encode($payload, JSON_PRETTY_PRINT) . "\n");

        $restored = $remediation->restoreBackup((string) $backup['backup_id'], 9);

        self::assertFalse($restored['ok']);
        self::assertStringContainsString('integrity verification', $restored['message']);
        self::assertStringNotContainsString('<script', $wpdb->optionRows[0]['option_value']);
        self::assertStringNotContainsString('attacker-controlled', $wpdb->optionRows[0]['option_value']);
    }

    public function testRecentBackupsUsesRepairMetadataAndIgnoresManualDatabaseBackups(): void
    {
        $directory = $this->storageDir . '/db-backups';
        mkdir($directory, 0755, true);

        $manualId = 'db-20260710-000001-aaaaaaaaaa';
        file_put_contents($directory . '/' . $manualId . '.json', json_encode([
            'backup_id' => $manualId,
            'tables' => [['rows' => [['option_value' => 'manual backup payload']]]],
        ]));

        $repairId = '0011223344556677';
        file_put_contents($directory . '/' . $repairId . '.json', '{repair payload is intentionally not decoded for a sidecar-backed listing');
        file_put_contents($directory . '/' . $repairId . '.meta.json', json_encode([
            'backup_id' => $repairId,
            'created_at' => '2026-07-10T00:00:02+00:00',
            'created_by' => 9,
            'action' => 'sanitize_option',
            'path' => 'db:options:widget_text',
            'threat_id' => 'sx_db_option',
            'rule_id' => 'SX-DB-SCRIPT-001',
            'metadata_complete' => true,
        ]) . "\n");

        $remediation = new DatabaseRemediation(
            new DatabaseRemediationFakeWpdb(),
            new DatabaseRemediationMemoryRepository([]),
            new FileStorage($this->storageDir)
        );
        $backups = $remediation->recentBackups(8);

        self::assertCount(1, $backups);
        self::assertSame($repairId, $backups[0]['backup_id']);
        self::assertSame('sanitize_option', $backups[0]['action']);
        self::assertSame('db:options:widget_text', $backups[0]['path']);
        self::assertTrue($backups[0]['metadata_complete']);
    }

    public function testSanitizeOptionResolvesSiblingScriptAndCodeFindingsForSameRow(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'widget_text', 'option_value' => '<script>eval(atob("eA=="))</script><p>Safe</p>', 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            [
                'threat_id' => 'sx_db_code',
                'rule_id' => 'SX-DB-CODE-001',
                'type' => 'database_code_injection',
                'severity' => 'critical',
                'description' => 'Executable code in option',
                'affected_path' => 'db:options:widget_text',
            ],
            [
                'threat_id' => 'sx_db_script',
                'rule_id' => 'SX-DB-SCRIPT-001',
                'type' => 'database_widget_script',
                'severity' => 'high',
                'description' => 'Script in option',
                'affected_path' => 'db:options:widget_text',
            ],
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $result = $remediation->remediate('sx_db_code', 'sanitize_option', 9);

        self::assertTrue($result['ok']);
        self::assertSame('resolved', $repository->statusFor('sx_db_code'));
        self::assertSame('resolved', $repository->statusFor('sx_db_script'));
        self::assertStringNotContainsString('<script', $wpdb->optionRows[0]['option_value']);
    }

    public function testSanitizeOptionUsesStrictAllowlistForEncodedNestedAndVbscriptPayloads(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            [
                'option_name' => 'widget_text',
                'option_value' => '<scr<script>ipt>alert(1)</scr</script>ipt><a href="&#106;avascript:alert(1)">link</a><a href="vbscript:msgbox(1)">bad</a><p onclick="alert(2)">Safe</p>',
                'autoload' => 'yes',
            ],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_encoded',
            'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script',
            'severity' => 'high',
            'description' => 'Encoded injected option script',
            'affected_path' => 'db:options:widget_text',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $result = $remediation->remediate('sx_db_encoded', 'sanitize_option', 9);

        self::assertTrue($result['ok']);
        self::assertStringContainsString('Safe', $wpdb->optionRows[0]['option_value']);
        self::assertStringNotContainsString('<script', strtolower($wpdb->optionRows[0]['option_value']));
        self::assertStringNotContainsString('javascript:', strtolower($wpdb->optionRows[0]['option_value']));
        self::assertStringNotContainsString('vbscript:', strtolower($wpdb->optionRows[0]['option_value']));
        self::assertStringNotContainsString('onclick', strtolower($wpdb->optionRows[0]['option_value']));
        self::assertStringNotContainsString('alert(', strtolower($wpdb->optionRows[0]['option_value']));
    }

    public function testDeleteCronHookKeepsOtherHooks(): void
    {
        $cron = serialize([
            1234567890 => [
                'evil_backdoor_hook' => [['args' => ['code' => 'base64_decode("x")']]],
                'wp_version_check' => [['args' => []]],
            ],
        ]);
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'cron', 'option_value' => $cron, 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_cron',
            'rule_id' => 'SX-DB-CRON-001',
            'type' => 'database_cron',
            'severity' => 'high',
            'description' => 'Suspicious cron hook',
            'affected_path' => 'db:cron:evil_backdoor_hook',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $result = $remediation->remediate('sx_db_cron', 'delete_cron_hook', 4);
        self::assertTrue($result['ok']);

        $decoded = unserialize($wpdb->optionRows[0]['option_value']);
        self::assertIsArray($decoded);
        self::assertArrayNotHasKey('evil_backdoor_hook', $decoded[1234567890]);
        self::assertArrayHasKey('wp_version_check', $decoded[1234567890]);
    }

    public function testCronOptionIssueCannotDeleteHooksOtherThanTheReportedHook(): void
    {
        $cron = serialize([
            1234567890 => [
                'shieldx_demo_payload_backdoor' => [['args' => ['url' => 'https://example.invalid/payload.php', 'code' => 'base64_decode("x")']]],
                'wp_version_check' => [['args' => []]],
            ],
            'version' => 2,
        ]);
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'cron', 'option_value' => $cron, 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            [
                'threat_id' => 'sx_db_cron_option',
                'rule_id' => 'SX-DB-CODE-001',
                'type' => 'database_code_injection',
                'severity' => 'critical',
                'description' => 'Executable code in cron option',
                'affected_path' => 'db:options:cron',
            ],
            [
                'threat_id' => 'sx_db_cron_hook',
                'rule_id' => 'SX-DB-CRON-001',
                'type' => 'database_cron_hook',
                'severity' => 'high',
                'description' => 'Suspicious cron hook',
                'affected_path' => 'db:cron:shieldx_demo_payload_backdoor',
            ],
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $preview = $remediation->previewIssue('sx_db_cron_option');
        self::assertTrue($preview['ok']);
        self::assertSame([], $preview['actions']);

        $result = $remediation->remediate('sx_db_cron_option', 'clean_cron_hooks', 4);
        self::assertFalse($result['ok']);

        $decoded = unserialize($wpdb->optionRows[0]['option_value']);
        self::assertIsArray($decoded);
        self::assertArrayHasKey('shieldx_demo_payload_backdoor', $decoded[1234567890]);
        self::assertArrayHasKey('wp_version_check', $decoded[1234567890]);
        self::assertSame(2, $decoded['version']);
        self::assertSame('active', $repository->statusFor('sx_db_cron_option'));
        self::assertSame('active', $repository->statusFor('sx_db_cron_hook'));
    }

    public function testDeleteCronHookRemovesOnlyReportedEventSignatureAndLocksCronRow(): void
    {
        $removeArgs = [(object) ['id' => 'remove']];
        $keepArgs = [(object) ['id' => 'keep']];
        $removeKey = md5(serialize($removeArgs));
        $keepKey = md5(serialize($keepArgs));
        $cron = serialize([
            1234567890 => [
                'vendor_sync' => [
                    $removeKey => ['schedule' => 'hourly', 'args' => $removeArgs],
                    $keepKey => ['schedule' => 'daily', 'args' => $keepArgs],
                ],
                'wp_version_check' => [md5(serialize([])) => ['schedule' => 'twicedaily', 'args' => []]],
            ],
            'version' => 2,
        ]);
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'cron', 'option_value' => $cron, 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_cron_signature',
            'rule_id' => 'SX-DB-CRON-001',
            'type' => 'database_cron_hook',
            'severity' => 'high',
            'description' => 'Suspicious cron event',
            'affected_path' => 'db:cron:vendor_sync:' . $removeKey,
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $result = $remediation->remediate('sx_db_cron_signature', 'delete_cron_hook', 4);

        self::assertTrue($result['ok']);
        self::assertContains('START TRANSACTION', $wpdb->queries);
        self::assertTrue((bool) array_filter($wpdb->readQueries, static function (string $query): bool {
            return strpos($query, 'FOR UPDATE') !== false;
        }));
        $decoded = unserialize($wpdb->optionRows[0]['option_value'], ['allowed_classes' => false]);
        self::assertIsArray($decoded);
        self::assertArrayHasKey('vendor_sync', $decoded[1234567890]);
        self::assertArrayNotHasKey($removeKey, $decoded[1234567890]['vendor_sync']);
        self::assertArrayHasKey($keepKey, $decoded[1234567890]['vendor_sync']);
        self::assertArrayHasKey('wp_version_check', $decoded[1234567890]);
    }

    public function testDisableAutoloadForLargeOption(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            ['option_id' => 141, 'option_name' => 'bloated_cache', 'option_value' => str_repeat('A', 250000), 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_autoload',
            'rule_id' => 'SX-DB-OPTION-001',
            'type' => 'database_autoload',
            'severity' => 'medium',
            'description' => 'Large autoload option',
            'affected_path' => 'db:options:bloated_cache',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $result = $remediation->remediate('sx_db_autoload', 'disable_autoload', 2);
        self::assertTrue($result['ok'], $result['message']);
        self::assertSame('no', $wpdb->optionRows[0]['autoload']);
        self::assertStringNotContainsString('option_value', implode("\n", $wpdb->readQueries));
        $backup = (string) file_get_contents($this->storageDir . '/db-backups/' . $result['backup_id'] . '.json');
        self::assertStringNotContainsString('option_value', $backup);
        self::assertStringNotContainsString(str_repeat('A', 100), $backup);
        self::assertSame(['autoload'], $remediation->recentBackups()[0]['scope_fields']);
        $wpdb->optionRows[0]['option_value'] = 'later edit';
        self::assertTrue($remediation->restoreBackup($result['backup_id'], 2)['ok']);
        self::assertSame('yes', $wpdb->optionRows[0]['autoload']);
        self::assertSame('later edit', $wpdb->optionRows[0]['option_value']);
    }

    public function testRemediationRefusesNonTransactionalTargetTable(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->tableEngines['wp_options'] = 'MyISAM';
        $wpdb->optionRows = [
            ['option_name' => 'widget_text', 'option_value' => '<script>alert(1)</script>Safe', 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_nontransactional',
            'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script',
            'severity' => 'high',
            'description' => 'Injected option script',
            'affected_path' => 'db:options:widget_text',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $result = $remediation->remediate('sx_db_nontransactional', 'sanitize_option', 9);

        self::assertFalse($result['ok']);
        self::assertStringContainsString('transactional storage engine', $result['message']);
        self::assertSame('<script>alert(1)</script>Safe', $wpdb->optionRows[0]['option_value']);
        self::assertNotContains('START TRANSACTION', $wpdb->queries);
        self::assertSame('active', $repository->statusFor('sx_db_nontransactional'));
        self::assertDirectoryDoesNotExist($this->storageDir . '/db-backups');
    }

    public function testRemediationRefusesWhenTransactionCannotStart(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->startTransactionResult = false;
        $wpdb->optionRows = [
            ['option_name' => 'widget_text', 'option_value' => '<script>alert(1)</script>Safe', 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_transaction_start',
            'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script',
            'severity' => 'high',
            'description' => 'Injected option script',
            'affected_path' => 'db:options:widget_text',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $result = $remediation->remediate('sx_db_transaction_start', 'sanitize_option', 9);

        self::assertFalse($result['ok']);
        self::assertStringContainsString('start a database transaction', $result['message']);
        self::assertSame('<script>alert(1)</script>Safe', $wpdb->optionRows[0]['option_value']);
        self::assertContains('START TRANSACTION', $wpdb->queries);
        self::assertNotContains('COMMIT', $wpdb->queries);
        self::assertSame('active', $repository->statusFor('sx_db_transaction_start'));
    }

    public function testDisableAutoloadIsNotOfferedForProtectedCoreOption(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'active_plugins', 'option_value' => serialize(['demo/demo.php']), 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_active_plugins',
            'rule_id' => 'SX-DB-OPTION-001',
            'type' => 'database_autoload',
            'severity' => 'medium',
            'description' => 'Large autoload option',
            'affected_path' => 'db:options:active_plugins',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $preview = $remediation->previewIssue('sx_db_active_plugins');
        $result = $remediation->remediate('sx_db_active_plugins', 'disable_autoload', 2);

        self::assertTrue($preview['ok']);
        self::assertSame([], $preview['actions']);
        self::assertFalse($result['ok']);
        self::assertSame('yes', $wpdb->optionRows[0]['autoload']);
    }

    public function testPreviewRedactsSerializedSecrets(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            [
                'option_name' => 'api_settings',
                'option_value' => serialize([
                    'auth_key' => 'should-not-leak',
                    'headers' => ['Authorization' => 'Bearer secret-token'],
                    'aws_secret_access_key' => 'AKIA1111111111111111',
                    'safe' => 'visible',
                ]),
                'autoload' => 'yes',
            ],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_secret_preview',
            'rule_id' => 'SX-DB-CODE-001',
            'type' => 'database_code_injection',
            'severity' => 'critical',
            'description' => 'Sensitive serialized option',
            'affected_path' => 'db:options:api_settings',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $preview = $remediation->previewIssue('sx_db_secret_preview');
        $json = json_encode($preview['row']['option_value']);

        self::assertTrue($preview['ok']);
        self::assertIsString($json);
        self::assertStringContainsString('[redacted]', $json);
        self::assertStringContainsString('visible', $json);
        self::assertStringNotContainsString('should-not-leak', $json);
        self::assertStringNotContainsString('secret-token', $json);
        self::assertStringNotContainsString('AKIA1111111111111111', $json);
    }

    public function testSanitizeOptionRefusesSerializedObjects(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'widget_text', 'option_value' => 'a:1:{s:7:"payload";O:8:"stdClass":0:{}}', 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_object',
            'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script',
            'severity' => 'high',
            'description' => 'Serialized object option',
            'affected_path' => 'db:options:widget_text',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $result = $remediation->remediate('sx_db_object', 'sanitize_option', 9);

        self::assertFalse($result['ok']);
        self::assertSame('a:1:{s:7:"payload";O:8:"stdClass":0:{}}', $wpdb->optionRows[0]['option_value']);
        self::assertSame('active', $repository->statusFor('sx_db_object'));
    }

    public function testMaybeUnserializeDoesNotInstantiateSerializedObjects(): void
    {
        DatabaseRemediationWakeupProbe::$wakeups = 0;

        $remediation = new DatabaseRemediation(
            new DatabaseRemediationFakeWpdb(),
            new DatabaseRemediationMemoryRepository([]),
            new FileStorage($this->storageDir)
        );
        $method = new \ReflectionMethod(DatabaseRemediation::class, 'maybeUnserialize');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $decoded = $method->invoke($remediation, serialize(new DatabaseRemediationWakeupProbe()));

        self::assertSame(0, DatabaseRemediationWakeupProbe::$wakeups);
        self::assertIsObject($decoded);
        self::assertNotInstanceOf(DatabaseRemediationWakeupProbe::class, $decoded);
    }

    public function testSanitizeStringPreservesCleanPercentEncodingAndWords(): void
    {
        $remediation = new DatabaseRemediation(
            new DatabaseRemediationFakeWpdb(),
            new DatabaseRemediationMemoryRepository([]),
            new FileStorage($this->storageDir)
        );
        $method = new \ReflectionMethod(DatabaseRemediation::class, 'sanitizeString');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertSame('100%20off description', $method->invoke($remediation, '100%20off description'));
        self::assertSame('plain description', $method->invoke($remediation, 'plain description'));
    }

    public function testRemediationHtmlAllowlistKeepsCommonContentTags(): void
    {
        $remediation = new DatabaseRemediation(
            new DatabaseRemediationFakeWpdb(),
            new DatabaseRemediationMemoryRepository([]),
            new FileStorage($this->storageDir)
        );
        $method = new \ReflectionMethod(DatabaseRemediation::class, 'allowedRemediationHtml');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $allowlist = $method->invoke($remediation);

        self::assertIsArray($allowlist);
        self::assertArrayHasKey('img', $allowlist);
        self::assertArrayHasKey('src', $allowlist['img']);
        self::assertArrayHasKey('figure', $allowlist);
        self::assertArrayHasKey('h2', $allowlist);
    }

    public function testResolvedIssueIsAuditOnlyAndCannotBeRemediatedAgain(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'widget_text', 'option_value' => '<p>Already clean</p>', 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_resolved',
            'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script',
            'severity' => 'high',
            'status' => 'resolved',
            'description' => 'Old script in option',
            'affected_path' => 'db:options:widget_text',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $preview = $remediation->previewIssue('sx_db_resolved');
        self::assertTrue($preview['ok']);
        self::assertTrue($preview['resolved']);
        self::assertSame([], $preview['actions']);

        $result = $remediation->remediate('sx_db_resolved', 'sanitize_option', 1);
        self::assertFalse($result['ok']);
        self::assertSame('resolved', $repository->statusFor('sx_db_resolved'));
    }

    public function testPreviewMissingDatabaseRowShowsStoredEvidenceAsResolvedWithoutMutatingRepository(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_missing',
            'rule_id' => 'SX-DB-CODE-001',
            'type' => 'database_code_injection',
            'severity' => 'critical',
            'description' => 'Executable code in option. Evidence: content length 35 bytes; sha256 abc123',
            'affected_path' => 'db:options:insert_shieldx_e2e_payload',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $preview = $remediation->previewIssue('sx_db_missing');

        self::assertTrue($preview['ok']);
        self::assertTrue($preview['resolved']);
        self::assertSame('resolved', $preview['issue']['status']);
        self::assertTrue($preview['stale']);
        self::assertSame([], $preview['actions']);
        self::assertStringContainsString('no longer present', $preview['notice']);
        self::assertSame('Database row no longer exists', $preview['row']['state']);
        self::assertSame('db:options:insert_shieldx_e2e_payload', $preview['row']['target']);
        self::assertStringContainsString('content length 35 bytes', $preview['row']['last_recorded_description']);
        self::assertSame('active', $repository->statusFor('sx_db_missing'));
    }

    public function testPreviewDatabaseReadErrorLeavesFindingOpen(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->nextGetRowError = 'Deadlock found when trying to get lock';
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_read_error',
            'rule_id' => 'SX-DB-CODE-001',
            'type' => 'database_code_injection',
            'severity' => 'critical',
            'description' => 'Executable code in option.',
            'affected_path' => 'db:options:widget_text',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $preview = $remediation->previewIssue('sx_db_read_error');

        self::assertFalse($preview['ok']);
        self::assertStringContainsString('left open', $preview['error']);
        self::assertSame('active', $repository->statusFor('sx_db_read_error'));
    }

    public function testSanitizePostMetaCreatesBackupAndResolvesFinding(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->postMetaRows = [
            ['meta_id' => 20, 'post_id' => 7, 'meta_key' => '_builder_data', 'meta_value' => '<script>alert(1)</script><p>Safe</p>'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_postmeta',
            'rule_id' => 'SX-DB-SCRIPT-003',
            'type' => 'database_postmeta_script',
            'severity' => 'high',
            'description' => 'Injected postmeta script',
            'affected_path' => 'db:postmeta:20',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $preview = $remediation->previewIssue('sx_db_postmeta');
        self::assertTrue($preview['ok']);
        self::assertSame('sanitize_postmeta', $preview['actions'][0]['id']);

        $result = $remediation->remediate('sx_db_postmeta', 'sanitize_postmeta', 9);

        self::assertTrue($result['ok']);
        self::assertSame('resolved', $repository->statusFor('sx_db_postmeta'));
        self::assertStringNotContainsString('<script', $wpdb->postMetaRows[0]['meta_value']);
        self::assertStringContainsString('Safe', $wpdb->postMetaRows[0]['meta_value']);
        self::assertCount(1, $remediation->recentBackups(3));
    }

    public function testSanitizeCommentCreatesBackupAndResolvesFinding(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->commentRows = [
            ['comment_ID' => 30, 'comment_post_ID' => 7, 'comment_author' => 'Visitor', 'comment_author_url' => 'javascript:alert(1)', 'comment_content' => '<iframe src="https://evil.test"></iframe>Nice'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_comment',
            'rule_id' => 'SX-DB-SCRIPT-004',
            'type' => 'database_comment_script',
            'severity' => 'high',
            'description' => 'Injected comment script',
            'affected_path' => 'db:comments:30',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $preview = $remediation->previewIssue('sx_db_comment');
        self::assertTrue($preview['ok']);
        self::assertSame('sanitize_comment', $preview['actions'][0]['id']);

        $result = $remediation->remediate('sx_db_comment', 'sanitize_comment', 9);

        self::assertTrue($result['ok']);
        self::assertSame('resolved', $repository->statusFor('sx_db_comment'));
        self::assertStringNotContainsString('<iframe', $wpdb->commentRows[0]['comment_content']);
        self::assertStringNotContainsString('javascript:', $wpdb->commentRows[0]['comment_author_url']);
    }

    public function testRestoreBackupReportsNoopWhenOriginalRowWasDeleted(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'widget_text', 'option_value' => '<script>alert(1)</script>Safe', 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_restore_deleted',
            'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script',
            'severity' => 'high',
            'description' => 'Injected option script',
            'affected_path' => 'db:options:widget_text',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));
        self::assertTrue($remediation->remediate('sx_db_restore_deleted', 'sanitize_option', 9)['ok']);
        $backup = $remediation->recentBackups(1)[0];
        $wpdb->optionRows = [];
        $beforeQueries = count($wpdb->queries);

        $restored = $remediation->restoreBackup((string) $backup['backup_id'], 9);

        self::assertFalse($restored['ok']);
        self::assertStringContainsString('could not restore', $restored['message']);
        self::assertSame([], array_values(array_filter(array_slice($wpdb->queries, $beforeQueries), static function (string $query): bool {
            return strpos($query, 'UPDATE `wp_options` SET option_value') === 0;
        })));
    }

    public function testRecheckIssueResolvesCleanDatabaseRow(): void
    {
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'widget_text', 'option_value' => '<p>Already clean</p>', 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => 'sx_db_stale_script',
            'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script',
            'severity' => 'high',
            'description' => 'Old script in option',
            'affected_path' => 'db:options:widget_text',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $result = $remediation->recheckIssue('sx_db_stale_script');

        self::assertTrue($result['ok']);
        self::assertSame('clean', $result['recheck']['status']);
        self::assertSame(0, $result['recheck']['remaining_count']);
        self::assertSame('resolved', $repository->statusFor('sx_db_stale_script'));
    }

    public function testRecheckIssueKeepsRemainingDatabaseFindingActive(): void
    {
        $threatId = 'sx-' . substr(sha1('SX-DB-SCRIPT-001|db:options:widget_text'), 0, 29);
        $wpdb = new DatabaseRemediationFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'widget_text', 'option_value' => '<script>eval(atob("eA=="))</script>', 'autoload' => 'yes'],
        ];
        $repository = new DatabaseRemediationMemoryRepository([
            'threat_id' => $threatId,
            'rule_id' => 'SX-DB-SCRIPT-001',
            'type' => 'database_widget_script',
            'severity' => 'high',
            'description' => 'Script in option',
            'affected_path' => 'db:options:widget_text',
        ]);
        $remediation = new DatabaseRemediation($wpdb, $repository, new FileStorage($this->storageDir));

        $result = $remediation->recheckIssue($threatId);

        self::assertTrue($result['ok']);
        self::assertSame('remaining', $result['recheck']['status']);
        self::assertGreaterThanOrEqual(1, $result['recheck']['remaining_count']);
        self::assertSame('active', $repository->statusFor($threatId));
    }
}

final class DatabaseRemediationMemoryRepository extends ScanRepository
{
    /** @var array<string,array<string,mixed>> */
    private $issues = [];

    /**
     * @param array<string,mixed>|array<int,array<string,mixed>> $issues
     */
    public function __construct(array $issues)
    {
        parent::__construct(null);

        if (isset($issues['threat_id'])) {
            $issues = [$issues];
        }

        foreach ($issues as $issue) {
            if (!is_array($issue)) {
                continue;
            }

            $issue['status'] = (string) ($issue['status'] ?? 'active');
            $this->issues[(string) ($issue['threat_id'] ?? '')] = $issue;
        }
    }

    public function issueByThreatId(string $threatId): ?array
    {
        return $this->issues[$threatId] ?? null;
    }

    public function markIssueStatus(string $threatId, string $status, int $userId = 0): bool
    {
        if (!isset($this->issues[$threatId])) {
            return false;
        }

        $this->issues[$threatId]['status'] = $status;
        $this->issues[$threatId]['resolved_by'] = $userId;

        return true;
    }

    /**
     * @param array<string,mixed> $issue
     */
    public function upsertIssue(array $issue): void
    {
        $threatId = (string) ($issue['threat_id'] ?? '');
        if ($threatId === '') {
            return;
        }

        $issue['status'] = 'active';
        $this->issues[$threatId] = $issue;
    }

    /**
     * @param array<int,string> $activeThreatIds
     * @param array<int,string> $inspectedPaths
     */
    public function resolveScannerIssuesForInspectedPaths(array $activeThreatIds, array $inspectedPaths): void
    {
        foreach ($this->issues as $threatId => $issue) {
            if ((string) ($issue['status'] ?? 'active') !== 'active') {
                continue;
            }

            if (!in_array((string) ($issue['affected_path'] ?? ''), $inspectedPaths, true)) {
                continue;
            }

            if (!in_array($threatId, $activeThreatIds, true)) {
                $this->issues[$threatId]['status'] = 'resolved';
            }
        }
    }

    /**
     * @param array<int,string> $paths
     * @param array<int,string> $types
     */
    public function resolveScannerIssuesForPathTypes(array $paths, array $types): void
    {
        foreach ($this->issues as $threatId => $issue) {
            if (in_array((string) ($issue['affected_path'] ?? ''), $paths, true) && in_array((string) ($issue['type'] ?? ''), $types, true)) {
                $this->issues[$threatId]['status'] = 'resolved';
            }
        }
    }

    public function statusFor(string $threatId): string
    {
        return (string) ($this->issues[$threatId]['status'] ?? '');
    }
}

final class DatabaseRemediationFakeWpdb
{
    /** @var string */
    public $prefix = 'wp_';

    /** @var string */
    public $options = 'wp_options';

    /** @var string */
    public $posts = 'wp_posts';

    /** @var string */
    public $postmeta = 'wp_postmeta';

    /** @var string */
    public $comments = 'wp_comments';

    /** @var string */
    public $users = 'wp_users';

    /** @var string */
    public $usermeta = 'wp_usermeta';

    /** @var array<int,array<string,mixed>> */
    public $optionRows = [];

    /** @var array<string,string> */
    public $optionAliases = [];

    /** @var callable|null */
    public $onMissingOptionRead;

    /** @var callable|null */
    public $beforeOptionRestoreCas;

    /** @var array<int,array<string,mixed>> */
    public $postRows = [];

    /** @var array<int,array<string,mixed>> */
    public $postMetaRows = [];

    /** @var array<int,array<string,mixed>> */
    public $commentRows = [];

    /** @var array<int,array<string,mixed>> */
    public $userRows = [];

    /** @var array<int,string> */
    public $queries = [];

    /** @var array<int,string> */
    public $readQueries = [];

    /** @var string */
    public $last_error = '';

    /** @var int */
    public $rows_affected = 0;

    /** @var string */
    public $nextGetRowError = '';

    /** @var array<string,string> */
    public $tableEngines = [
        'wp_options' => 'InnoDB',
        'wp_posts' => 'InnoDB',
        'wp_postmeta' => 'InnoDB',
        'wp_comments' => 'InnoDB',
        'wp_users' => 'InnoDB',
        'wp_usermeta' => 'InnoDB',
    ];

    /** @var bool */
    public $startTransactionResult = true;

    /**
     * @param mixed $query
     */
    public function query($query)
    {
        $this->queries[] = (string) $query;

        if ((string) $query === 'START TRANSACTION') {
            return $this->startTransactionResult;
        }

        if (strpos((string) $query, 'UPDATE `wp_options` o SET o.autoload') === 0) {
            [$desired, $key, $name, $expected] = $this->argsFromSql((string) $query);
            foreach ($this->optionRows as &$row) {
                if ((string) $row['option_id'] === $key && $row['option_name'] === $name && $row['autoload'] === $expected) {
                    $row['autoload'] = $desired;
                    return 1;
                }
            }
            return 0;
        }

        if (strpos((string) $query, 'UPDATE `wp_options` SET option_value') === 0) {
            $args = $this->argsFromSql((string) $query);
            if (is_callable($this->beforeOptionRestoreCas)) {
                ($this->beforeOptionRestoreCas)($this);
            }
            foreach ($this->optionRows as $index => $row) {
                if ((string) $row['option_name'] === (string) ($args[2] ?? '')
                    && (string) $row['option_value'] === (string) ($args[3] ?? '')
                    && (string) $row['autoload'] === (string) ($args[4] ?? '')) {
                    if ((string) $row['option_value'] === (string) ($args[0] ?? '') && (string) $row['autoload'] === (string) ($args[1] ?? '')) {
                        return 0;
                    }
                    $this->optionRows[$index]['option_value'] = (string) $args[0];
                    $this->optionRows[$index]['autoload'] = (string) $args[1];
                    return 1;
                }
            }
            return 0;
        }

        return true;
    }

    /**
     * @param mixed ...$args
     */
    public function prepare(string $sql, ...$args): string
    {
        return $sql . ' /*ARGS:' . json_encode($args) . '*/';
    }

    /**
     * @return array<string,mixed>|null
     */
    public function get_row(string $sql, $format = null): ?array
    {
        $this->readQueries[] = $sql;
        $args = $this->argsFromSql($sql);
        if (strpos($sql, 'SHOW TABLE STATUS') !== false) {
            $table = (string) ($args[0] ?? '');

            return isset($this->tableEngines[$table])
                ? ['Name' => $table, 'Engine' => $this->tableEngines[$table]]
                : null;
        }

        if ($this->nextGetRowError !== '') {
            $this->last_error = $this->nextGetRowError;
            $this->nextGetRowError = '';

            return null;
        }

        if (strpos($sql, 'SELECT option_id, option_name, autoload FROM `wp_options`') === 0) {
            foreach ($this->optionRows as $row) {
                if ($row['option_name'] === (string) ($args[0] ?? '')) {
                    return array_intersect_key($row, array_fill_keys(['option_id', 'option_name', 'autoload'], true));
                }
            }
        }

        if (strpos($sql, 'FROM wp_options') !== false) {
            $optionName = (string) ($args[0] ?? '');
            foreach ($this->optionRows as $row) {
                if ($this->optionNamesMatch((string) ($row['option_name'] ?? ''), $optionName)) {
                    return $row;
                }
            }
            if (is_callable($this->onMissingOptionRead)) {
                ($this->onMissingOptionRead)($this, $optionName);
            }
        }

        if (strpos($sql, 'FROM wp_posts') !== false) {
            $postId = (int) ($args[0] ?? 0);
            foreach ($this->postRows as $row) {
                if ((int) ($row['ID'] ?? 0) === $postId) {
                    return $row;
                }
            }
        }

        if (strpos($sql, 'FROM wp_postmeta') !== false) {
            $metaId = (int) ($args[0] ?? 0);
            foreach ($this->postMetaRows as $row) {
                if ((int) ($row['meta_id'] ?? 0) === $metaId) {
                    return $row;
                }
            }
        }

        if (strpos($sql, 'FROM wp_comments') !== false) {
            $commentId = (int) ($args[0] ?? 0);
            foreach ($this->commentRows as $row) {
                if ((int) ($row['comment_ID'] ?? 0) === $commentId) {
                    return $row;
                }
            }
        }

        if (strpos($sql, 'FROM wp_users') !== false) {
            $userId = (int) ($args[0] ?? 0);
            foreach ($this->userRows as $row) {
                if ((int) ($row['ID'] ?? 0) === $userId) {
                    return $row;
                }
            }
        }

        return null;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function get_results(string $sql, $format = null): array
    {
        if (strpos($sql, 'FROM wp_options') !== false) {
            return $this->optionRows;
        }

        if (strpos($sql, 'FROM wp_posts') !== false) {
            return $this->postRows;
        }

        if (strpos($sql, 'FROM wp_users') !== false) {
            return $this->userRows;
        }

        return [];
    }

    /**
     * @param array<string,mixed> $data
     * @param array<string,mixed> $where
     * @return int|false
     */
    public function update(string $table, array $data, array $where)
    {
        $this->rows_affected = 0;

        if ($table === $this->options && isset($where['option_name'])) {
            foreach ($this->optionRows as $index => $row) {
                if ($this->optionNamesMatch((string) ($row['option_name'] ?? ''), (string) $where['option_name'])) {
                    $this->optionRows[$index] = array_merge($row, $data);
                    $this->rows_affected = 1;
                    return 1;
                }
            }
        }

        if ($table === $this->posts && isset($where['ID'])) {
            foreach ($this->postRows as $index => $row) {
                if ((int) ($row['ID'] ?? 0) === (int) $where['ID']) {
                    $this->postRows[$index] = array_merge($row, $data);
                    $this->rows_affected = 1;
                    return 1;
                }
            }
        }

        if ($table === $this->postmeta && isset($where['meta_id'])) {
            foreach ($this->postMetaRows as $index => $row) {
                if ((int) ($row['meta_id'] ?? 0) === (int) $where['meta_id']) {
                    $this->postMetaRows[$index] = array_merge($row, $data);
                    $this->rows_affected = 1;
                    return 1;
                }
            }
        }

        if ($table === $this->comments && isset($where['comment_ID'])) {
            foreach ($this->commentRows as $index => $row) {
                if ((int) ($row['comment_ID'] ?? 0) === (int) $where['comment_ID']) {
                    $this->commentRows[$index] = array_merge($row, $data);
                    $this->rows_affected = 1;
                    return 1;
                }
            }
        }

        return 0;
    }

    /**
     * @param array<string,mixed> $data
     * @return int|false
     */
    public function insert(string $table, array $data)
    {
        return 1;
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

    private function optionNamesMatch(string $stored, string $requested): bool
    {
        return strcasecmp($stored, $this->optionAliases[$requested] ?? $requested) === 0;
    }
}

final class DatabaseRemediationWakeupProbe
{
    /** @var int */
    public static $wakeups = 0;

    public function __wakeup(): void
    {
        self::$wakeups++;
    }
}
