<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\Hardening;
use ShieldX\Security\HardeningChangePlanner;
use ShieldX\Security\HardeningSettings;
use ShieldX\Security\RateLimitSettings;

final class HardeningChangePlannerTest extends TestCase
{
    /** @var string */
    private $base;
    /** @var string */
    private $root;
    /** @var string */
    private $content;

    protected function setUp(): void
    {
        $this->base = sys_get_temp_dir() . '/shieldx-hardening-plan-' . bin2hex(random_bytes(8));
        $this->root = $this->base . '/wordpress';
        $this->content = $this->base . '/custom-content';
        mkdir($this->root, 0700, true);
        mkdir($this->content . '/uploads', 0700, true);
        mkdir($this->content . '/cache', 0700, true);
        mkdir($this->content . '/upgrade', 0700, true);
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
        $GLOBALS['shieldx_test_current_user_can'] = true;
        $GLOBALS['shieldx_test_valid_nonces'] = ['shieldx_test_hardening_write' => 'valid-hardening-nonce'];
    }

    protected function tearDown(): void
    {
        unset($_SERVER['SERVER_SOFTWARE'], $GLOBALS['shieldx_test_current_user_can'], $GLOBALS['shieldx_test_valid_nonces'], $GLOBALS['shieldx_test_options']);
        if (is_dir($this->base)) {
            $iterator = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->base, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($iterator as $item) {
                $item->isDir() && !$item->isLink() ? rmdir($item->getPathname()) : unlink($item->getPathname());
            }
            rmdir($this->base);
        }
    }

    public function testRateAndRuntimeChangesHaveNoFileTargets(): void
    {
        $before = new HardeningSettings(['admin_gate_key' => 'test-key']);
        $rate = (new RateLimitSettings())->all();
        $nextRate = $rate;
        $nextRate['request_limit'] = 121;
        $plan = HardeningChangePlanner::plan($before, $before, $rate, $nextRate, $this->rawOptions($before, $rate), '/does/not/exist');

        self::assertSame([], $plan['files']);
        self::assertSame([], $plan['file_guards']);
        self::assertFalse($plan['retry']);
        self::assertSame([[
            'option' => RateLimitSettings::OPTION_NAME,
            'path' => ['request_limit'],
            'before' => ['exists' => true, 'value' => 120],
            'after' => ['exists' => true, 'value' => 121],
            'option_before_exists' => true,
            'option_before_autoload' => 'no',
            'missing_parents' => [],
        ]], $plan['option_fields']);

        $runtime = new HardeningSettings(array_merge($before->all(), ['force_ssl_enabled' => true]));
        $plan = HardeningChangePlanner::plan($before, $runtime, $rate, $rate, $this->rawOptions($before, $rate), '/does/not/exist');
        self::assertSame([], $plan['files']);
        self::assertSame(['force_ssl_enabled'], $plan['option_fields'][0]['path']);
    }

    public function testMissingOptionsKeepRawAbsenceRatherThanSyntheticDefaults(): void
    {
        $hardening = new HardeningSettings(['admin_gate_key' => 'test-key']);
        $rate = (new RateLimitSettings())->all();
        $next = $rate;
        $next['request_limit'] = 121;
        $raw = [
            HardeningSettings::OPTION_NAME => ['exists' => false, 'value' => null, 'autoload' => null],
            RateLimitSettings::OPTION_NAME => ['exists' => false, 'value' => null, 'autoload' => null],
        ];
        $plan = HardeningChangePlanner::plan($hardening, $hardening, $rate, $next, $raw, '/does/not/exist');
        self::assertSame(['exists' => false], $plan['option_fields'][0]['before']);
        self::assertFalse($plan['option_fields'][0]['option_before_exists']);
        self::assertNull($plan['option_fields'][0]['option_before_autoload']);
        self::assertTrue($plan['hardening_initialization_required']);
        self::assertSame([], $plan['files']);
    }

    public function testSparseNestedFieldsKeepExactMissingParentAndAutoloadState(): void
    {
        $rawHardening = ['admin_gate_key' => 'test-key'];
        $hardening = new HardeningSettings($rawHardening);
        $storedRate = ['endpoint_profiles' => ['login_post' => ['enabled' => true]]];
        $rate = (new RateLimitSettings($storedRate))->all();
        $next = $rate;
        $next['endpoint_profiles']['search']['limit'] = 31;
        $raw = [
            HardeningSettings::OPTION_NAME => ['exists' => true, 'value' => $rawHardening, 'autoload' => 'yes'],
            RateLimitSettings::OPTION_NAME => ['exists' => true, 'value' => $storedRate, 'autoload' => 'auto-off'],
        ];
        $plan = HardeningChangePlanner::plan($hardening, $hardening, $rate, $next, $raw, '/does/not/exist');
        self::assertSame(['endpoint_profiles', 'search', 'limit'], $plan['option_fields'][0]['path']);
        self::assertSame(['exists' => false], $plan['option_fields'][0]['before']);
        self::assertSame([['endpoint_profiles', 'search']], $plan['option_fields'][0]['missing_parents']);
        self::assertSame('auto-off', $plan['option_fields'][0]['option_before_autoload']);
        self::assertTrue($plan['option_fields'][0]['option_before_exists']);
        self::assertTrue($plan['hardening_initialization_required']);
    }

    public function testRawScalarTypeAndAllMissingParentsArePreserved(): void
    {
        $hardening = new HardeningSettings(['admin_gate_key' => 'test-key']);
        $storedRate = ['request_limit' => '120'];
        $rate = (new RateLimitSettings($storedRate))->all();
        $next = $rate;
        $next['request_limit'] = 121;
        $next['endpoint_profiles']['search']['limit'] = 31;
        $raw = $this->rawOptions($hardening, $rate);
        $raw[RateLimitSettings::OPTION_NAME]['value'] = $storedRate;
        $plan = HardeningChangePlanner::plan($hardening, $hardening, $rate, $next, $raw, '/does/not/exist');
        self::assertSame(['exists' => true, 'value' => '120'], $plan['option_fields'][0]['before']);
        self::assertSame(['endpoint_profiles', 'search', 'limit'], $plan['option_fields'][1]['path']);
        self::assertSame([['endpoint_profiles'], ['endpoint_profiles', 'search']], $plan['option_fields'][1]['missing_parents']);
    }

    public function testLegacyHeadersAreMarkedForSeparateJournaledInitialization(): void
    {
        $legacy = ['admin_gate_key' => 'test-key', 'security_headers_enabled' => true];
        $hardening = new HardeningSettings($legacy);
        $proposed = new HardeningSettings(array_merge($hardening->all(), ['force_ssl_enabled' => true]));
        $rate = (new RateLimitSettings())->all();
        $raw = $this->rawOptions($hardening, $rate);
        $raw[HardeningSettings::OPTION_NAME]['value'] = $legacy;
        $plan = HardeningChangePlanner::plan($hardening, $proposed, $rate, $rate, $raw, '/does/not/exist');
        self::assertTrue($plan['hardening_initialization_required']);
        self::assertSame(['exists' => false], $plan['option_fields'][0]['before']);
    }

    public function testSparseAndUnknownRawKeysRequireFieldPreservingWriter(): void
    {
        $seed = new HardeningSettings(['admin_gate_key' => 'test-key']);
        $sparse = [
            'admin_gate_key' => 'test-key',
            'response_headers' => $seed->responseHeaders(),
            'unknown_legacy_setting' => 'keep-this-value',
        ];
        $before = new HardeningSettings($sparse);
        $after = new HardeningSettings(array_merge($before->all(), ['force_ssl_enabled' => true]));
        $rate = (new RateLimitSettings())->all();
        $raw = $this->rawOptions($before, $rate);
        $raw[HardeningSettings::OPTION_NAME] = ['exists' => true, 'value' => $sparse, 'autoload' => 'off'];
        $plan = HardeningChangePlanner::plan($before, $after, $rate, $rate, $raw, '/does/not/exist');
        self::assertFalse($plan['hardening_initialization_required']);
        self::assertTrue($plan['hardening_full_save_rewrites_unplanned_state']);
        self::assertSame(['force_ssl_enabled'], $plan['option_fields'][0]['path']);
        self::assertSame(['exists' => false], $plan['option_fields'][0]['before']);

        $raw = $this->rawOptions($before, $rate);
        $raw[HardeningSettings::OPTION_NAME]['autoload'] = 'off';
        $plan = HardeningChangePlanner::plan($before, $after, $rate, $rate, $raw, '/does/not/exist');
        self::assertTrue($plan['hardening_full_save_rewrites_unplanned_state'], 'A full save can change off to no on older WordPress versions.');
        $raw[HardeningSettings::OPTION_NAME]['autoload'] = 'no';
        $plan = HardeningChangePlanner::plan($before, $after, $rate, $rate, $raw, '/does/not/exist');
        self::assertTrue($plan['hardening_full_save_rewrites_unplanned_state'], 'A full save could change legacy autoload metadata.');

        $nextRate = $rate;
        $nextRate['request_limit'] = 121;
        $plan = HardeningChangePlanner::plan($before, $before, $rate, $nextRate, $raw, '/does/not/exist');
        self::assertFalse($plan['hardening_full_save_rewrites_unplanned_state'], 'An unchanged full option is not rewritten.');

        $raw[HardeningSettings::OPTION_NAME]['autoload'] = 'off';
        $raw[HardeningSettings::OPTION_NAME]['value']['unknown_legacy_setting'] = 'keep-this-value';
        $plan = HardeningChangePlanner::plan($before, $after, $rate, $rate, $raw, '/does/not/exist');
        self::assertTrue($plan['hardening_full_save_rewrites_unplanned_state'], 'A full save would remove an unknown option field.');
    }

    public function testHtaccessSupportDecisionMustStayStableAcrossPlanAndWrite(): void
    {
        $before = new HardeningSettings(['admin_gate_key' => 'test-key', 'disable_file_edit' => false]);
        $after = new HardeningSettings(array_merge($before->all(), ['block_xmlrpc' => true]));
        $rate = (new RateLimitSettings())->all();
        $raw = $this->rawOptions($before, $rate);

        $_SERVER['SERVER_SOFTWARE'] = 'nginx/1.25';
        $plan = HardeningChangePlanner::plan($before, $after, $rate, $rate, $raw, $this->root, $this->content);
        self::assertSame([], $plan['files']);
        self::assertContains(['type' => 'htaccess_support', 'supported' => false], $plan['file_guards']);
        self::assertTrue(Hardening::hardeningFileGuardsMatch($plan['file_guards']));
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
        self::assertFalse(Hardening::hardeningFileGuardsMatch($plan['file_guards']));

        $plan = HardeningChangePlanner::plan($before, $after, $rate, $rate, $raw, $this->root, $this->content);
        self::assertContains(['type' => 'htaccess_support', 'supported' => true], $plan['file_guards']);
        self::assertTrue(Hardening::hardeningFileGuardsMatch($plan['file_guards']));
        $_SERVER['SERVER_SOFTWARE'] = 'nginx/1.25';
        self::assertFalse(Hardening::hardeningFileGuardsMatch($plan['file_guards']));
    }

    public function testMissingOrStaleRawSnapshotFailsClosed(): void
    {
        $hardening = new HardeningSettings(['admin_gate_key' => 'test-key']);
        $rate = (new RateLimitSettings())->all();
        $next = $rate;
        $next['request_limit'] = 121;
        $raw = $this->rawOptions($hardening, $rate);
        $raw[RateLimitSettings::OPTION_NAME]['value']['request_limit'] = 130;
        try {
            HardeningChangePlanner::plan($hardening, $hardening, $rate, $next, $raw, '/does/not/exist');
            self::fail('A stale raw option must be rejected.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('changed', $error->getMessage());
        }
        $this->expectException(\RuntimeException::class);
        HardeningChangePlanner::plan($hardening, $hardening, $rate, $next, [], '/does/not/exist');
    }

    public function testMixedPlanMatchesActualManagedFileWritesWithoutLeakingConfig(): void
    {
        $config = $this->base . '/custom-wp-config.php';
        $secret = 'private-config-secret-never-export';
        file_put_contents($config, "<?php\ndefine('DB_PASSWORD', '$secret');\ndefine('DISALLOW_FILE_EDIT', false);\n");
        file_put_contents($this->root . '/.htaccess', "# unrelated root rule\n");
        file_put_contents($this->content . '/uploads/.htaccess', "# unrelated upload rule\n");
        $before = new HardeningSettings(['admin_gate_key' => 'test-key', 'disable_file_edit' => false]);
        $after = new HardeningSettings(array_merge($before->all(), [
            'disable_file_edit' => true,
            'block_xmlrpc' => true,
            'data_php_execution_protection' => true,
        ]));
        $rate = (new RateLimitSettings())->all();
        $nextRate = $rate;
        $nextRate['request_limit'] = 121;
        $paths = [$config, $this->root . '/.htaccess', $this->content . '/uploads/.htaccess', $this->content . '/cache/.htaccess', $this->content . '/upgrade/.htaccess'];
        $beforeHashes = $this->hashes($paths);

        $plan = HardeningChangePlanner::plan($before, $after, $rate, $nextRate, $this->rawOptions($before, $rate), $this->root, $this->content, $config);

        self::assertSame($beforeHashes, $this->hashes($paths), 'Planning must not change files.');
        self::assertCount(5, $plan['files']);
        self::assertSame($paths, array_column($plan['files'], 'path'));
        self::assertStringNotContainsString($secret, (string) json_encode($plan));
        self::assertSame(['disable_file_edit', 'block_xmlrpc', 'data_php_execution_protection', 'request_limit'], array_map(static function (array $field): string { return implode('/', $field['path']); }, $plan['option_fields']));

        $configResult = Hardening::syncFileEditConfig(true, $config, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
        self::assertTrue($configResult['ok']);
        $webResult = Hardening::syncWebServerRules($after, $this->root, $this->content, static function (string $url, string $token): array {
            unset($url);
            return ['code' => 200, 'body' => 'shield-x htaccess preflight ' . $token];
        }, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
        self::assertTrue($webResult['ok']);
        foreach ($plan['files'] as $file) {
            $actual = is_file($file['path']) ? hash_file('sha256', $file['path']) : '';
            self::assertSame($file['after']['content_hash'], $actual, $file['path']);
        }
    }

    public function testRetryPlansOnlyFilesThatStillNeedChanges(): void
    {
        $config = $this->root . '/wp-config.php';
        file_put_contents($config, "<?php\ndefine('DISALLOW_FILE_EDIT', true);\n");
        $settings = new HardeningSettings(['admin_gate_key' => 'test-key', 'block_xmlrpc' => true]);
        $rate = (new RateLimitSettings())->all();
        $planned = HardeningChangePlanner::plan($settings, $settings, $rate, $rate, $this->rawOptions($settings, $rate), $this->root, $this->content);
        self::assertTrue($planned['retry']);
        self::assertSame([], $planned['option_fields']);
        self::assertSame([$this->root . '/.htaccess'], array_column($planned['files'], 'path'));

        $result = Hardening::syncWebServerRules($settings, $this->root, $this->content, static function (string $url, string $token): array {
            unset($url);
            return ['code' => 200, 'body' => 'shield-x htaccess preflight ' . $token];
        }, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
        self::assertTrue($result['ok']);
        $planned = HardeningChangePlanner::plan($settings, $settings, $rate, $rate, $this->rawOptions($settings, $rate), $this->root, $this->content);
        self::assertSame([], $planned['files']);
    }

    public function testMissingDirectoriesAreNotPlannedAndMissingConfigFailsClosed(): void
    {
        rmdir($this->content . '/cache');
        $before = new HardeningSettings(['admin_gate_key' => 'test-key', 'disable_file_edit' => false]);
        $after = new HardeningSettings(array_merge($before->all(), ['data_php_execution_protection' => true]));
        $rate = (new RateLimitSettings())->all();
        $plan = HardeningChangePlanner::plan($before, $after, $rate, $rate, $this->rawOptions($before, $rate), $this->root, $this->content);
        self::assertSame([$this->content . '/uploads/.htaccess', $this->content . '/upgrade/.htaccess'], array_column($plan['files'], 'path'));

        $after = new HardeningSettings(array_merge($before->all(), ['disable_file_edit' => true]));
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('wp-config.php was not found');
        HardeningChangePlanner::plan($before, $after, $rate, $rate, $this->rawOptions($before, $rate), $this->root, $this->content);
    }

    public function testConfigParentFallbackAndAlreadyAppliedConfig(): void
    {
        $config = $this->base . '/wp-config.php';
        file_put_contents($config, "<?php\ndefine('DISALLOW_FILE_EDIT', false);\n");
        $before = new HardeningSettings(['admin_gate_key' => 'test-key', 'disable_file_edit' => false]);
        $after = new HardeningSettings(array_merge($before->all(), ['disable_file_edit' => true]));
        $rate = (new RateLimitSettings())->all();
        $plan = HardeningChangePlanner::plan($before, $after, $rate, $rate, $this->rawOptions($before, $rate), $this->root, $this->content);
        self::assertSame([$config], array_column($plan['files'], 'path'));

        file_put_contents($config, "<?php\ndefine('DISALLOW_FILE_EDIT', true);\n");
        $plan = HardeningChangePlanner::plan($before, $after, $rate, $rate, $this->rawOptions($before, $rate), $this->root, $this->content);
        self::assertSame([], $plan['files']);
        self::assertCount(1, $plan['option_fields']);
    }

    public function testRemovalPlansOnlyExistingManagedDataFilesAndMatchesWriter(): void
    {
        $before = new HardeningSettings(['admin_gate_key' => 'test-key', 'disable_file_edit' => false, 'data_php_execution_protection' => true]);
        $after = new HardeningSettings(array_merge($before->all(), ['data_php_execution_protection' => false]));
        $rate = (new RateLimitSettings())->all();
        file_put_contents($this->content . '/uploads/.htaccess', "# unrelated\n");
        $requester = static function (string $url, string $token): array {
            unset($url);
            return ['code' => 200, 'body' => 'shield-x htaccess preflight ' . $token];
        };
        $applied = Hardening::syncWebServerRules($before, $this->root, $this->content, $requester, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
        self::assertTrue($applied['ok']);
        unlink($this->content . '/upgrade/.htaccess');
        rmdir($this->content . '/upgrade');
        $plan = HardeningChangePlanner::plan($before, $after, $rate, $rate, $this->rawOptions($before, $rate), $this->root, $this->content);
        self::assertSame([$this->content . '/uploads/.htaccess', $this->content . '/cache/.htaccess'], array_column($plan['files'], 'path'));
        self::assertTrue($plan['files'][0]['after']['exists']);
        self::assertFalse($plan['files'][1]['after']['exists']);

        $removed = Hardening::syncWebServerRules($after, $this->root, $this->content, $requester, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
        self::assertTrue($removed['ok']);
        foreach ($plan['files'] as $file) {
            $actual = is_file($file['path']) ? hash_file('sha256', $file['path']) : '';
            self::assertSame($file['after']['content_hash'], $actual, $file['path']);
        }
    }

    public function testMalformedManagedMarkersStopPlanningWithoutWriting(): void
    {
        $path = $this->root . '/.htaccess';
        $contents = "# BEGIN SHIELD-X HARDENING ROOT RULES\ninvalid\n";
        file_put_contents($path, $contents);
        $before = new HardeningSettings(['admin_gate_key' => 'test-key', 'disable_file_edit' => false]);
        $after = new HardeningSettings(array_merge($before->all(), ['block_xmlrpc' => true]));
        $rate = (new RateLimitSettings())->all();
        try {
            HardeningChangePlanner::plan($before, $after, $rate, $rate, $this->rawOptions($before, $rate), $this->root, $this->content);
            self::fail('Malformed managed markers must not be planned.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('malformed', $error->getMessage());
        }
        self::assertSame($contents, file_get_contents($path));
    }

    public function testNoopCandidatesAndAbsentDirectoriesAreGuardedAgainstLaterChanges(): void
    {
        $config = $this->root . '/wp-config.php';
        file_put_contents($config, "<?php\ndefine('DISALLOW_FILE_EDIT', true);\n");
        rmdir($this->content . '/cache');
        $settings = new HardeningSettings(['admin_gate_key' => 'test-key']);
        $rate = (new RateLimitSettings())->all();
        $raw = $this->rawOptions($settings, $rate);
        $plan = HardeningChangePlanner::plan($settings, $settings, $rate, $rate, $raw, $this->root, $this->content);
        self::assertSame([], $plan['files']);
        self::assertNotEmpty($plan['file_guards']);
        self::assertTrue(Hardening::hardeningFileGuardsMatch($plan['file_guards']));

        $originalConfig = (string) file_get_contents($config);
        file_put_contents($config, "# another edit\n", FILE_APPEND);
        self::assertFalse(Hardening::hardeningFileGuardsMatch($plan['file_guards']), 'A changed no-op file must invalidate the plan.');
        file_put_contents($config, $originalConfig);
        self::assertTrue(Hardening::hardeningFileGuardsMatch($plan['file_guards']));
        file_put_contents($this->content . '/uploads/.htaccess', "# new content\n");
        self::assertFalse(Hardening::hardeningFileGuardsMatch($plan['file_guards']), 'A formerly absent no-op file must invalidate the plan.');
        unlink($this->content . '/uploads/.htaccess');
        self::assertTrue(Hardening::hardeningFileGuardsMatch($plan['file_guards']));
        mkdir($this->content . '/cache');
        self::assertFalse(Hardening::hardeningFileGuardsMatch($plan['file_guards']), 'A newly available data directory must invalidate the plan.');
    }

    public function testConfigFallbackIsInvalidatedIfHigherPriorityConfigAppears(): void
    {
        file_put_contents($this->base . '/wp-config.php', "<?php\ndefine('DISALLOW_FILE_EDIT', false);\n");
        $before = new HardeningSettings(['admin_gate_key' => 'test-key', 'disable_file_edit' => false]);
        $after = new HardeningSettings(array_merge($before->all(), ['disable_file_edit' => true]));
        $rate = (new RateLimitSettings())->all();
        $plan = HardeningChangePlanner::plan($before, $after, $rate, $rate, $this->rawOptions($before, $rate), $this->root, $this->content);
        self::assertSame([$this->base . '/wp-config.php'], array_column($plan['files'], 'path'));
        self::assertTrue(Hardening::hardeningFileGuardsMatch($plan['file_guards']));
        file_put_contents($this->root . '/wp-config.php', "<?php\ndefine('DISALLOW_FILE_EDIT', false);\n");
        self::assertFalse(Hardening::hardeningFileGuardsMatch($plan['file_guards']));
    }

    public function testAlreadyActiveBlockPreservesTrailingContentWithoutAWrite(): void
    {
        file_put_contents($this->root . '/wp-config.php', "<?php\ndefine('DISALLOW_FILE_EDIT', true);\n");
        $settings = new HardeningSettings(['admin_gate_key' => 'test-key', 'block_xmlrpc' => true]);
        $rate = (new RateLimitSettings())->all();
        $requester = static function (string $url, string $token): array {
            unset($url);
            return ['code' => 200, 'body' => 'shield-x htaccess preflight ' . $token];
        };
        self::assertTrue(Hardening::syncWebServerRules($settings, $this->root, $this->content, $requester, 'shieldx_test_hardening_write', 'valid-hardening-nonce')['ok']);
        file_put_contents($this->root . '/.htaccess', "# trailing unrelated rule\n", FILE_APPEND);
        $before = file_get_contents($this->root . '/.htaccess');
        self::assertSame('active', Hardening::webServerRuleStatus($settings, $this->root, $this->content)['root_status']);
        $plan = HardeningChangePlanner::plan($settings, $settings, $rate, $rate, $this->rawOptions($settings, $rate), $this->root, $this->content);
        self::assertSame([], $plan['files']);
        self::assertTrue(Hardening::hardeningFileGuardsMatch($plan['file_guards']));
        self::assertTrue(Hardening::syncWebServerRules($settings, $this->root, $this->content, $requester, 'shieldx_test_hardening_write', 'valid-hardening-nonce')['ok']);
        self::assertSame($before, file_get_contents($this->root . '/.htaccess'));
    }

    /** @param array<string,mixed> $rate @return array<string,array<string,mixed>> */
    private function rawOptions(HardeningSettings $hardening, array $rate): array
    {
        $storedHardening = $hardening->all();
        unset($storedHardening['admin_entry_url']);
        return [
            HardeningSettings::OPTION_NAME => ['exists' => true, 'value' => $storedHardening, 'autoload' => 'no'],
            RateLimitSettings::OPTION_NAME => ['exists' => true, 'value' => $rate, 'autoload' => 'no'],
        ];
    }

    /** @param array<int,string> $paths @return array<string,string> */
    private function hashes(array $paths): array
    {
        $hashes = [];
        foreach ($paths as $path) {
            $hashes[$path] = is_file($path) ? (string) hash_file('sha256', $path) : '';
        }
        return $hashes;
    }
}
