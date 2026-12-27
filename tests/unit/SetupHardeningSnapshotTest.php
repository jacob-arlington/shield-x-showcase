<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\Hardening;
use ShieldX\Security\HardeningSettings;

final class SetupHardeningSnapshotTest extends TestCase
{
    private $root;
    private $content;
    private $serverSoftware;

    protected function setUp(): void
    {
        $this->serverSoftware = $_SERVER['SERVER_SOFTWARE'] ?? null;
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
        $this->root = sys_get_temp_dir() . '/shieldx-setup-files-' . bin2hex(random_bytes(6));
        $this->content = $this->root . '/wp-content';
        mkdir($this->root);
        mkdir($this->content);
        mkdir($this->content . '/uploads');
        $GLOBALS['shieldx_test_current_user_can'] = true;
        $GLOBALS['shieldx_test_valid_nonces'] = ['shieldx_test_hardening_write' => 'valid-hardening-nonce'];
        file_put_contents($this->root . '/wp-config.php', "<?php\ndefine('DB_PASSWORD', 'private-secret');\ndefine('DISALLOW_FILE_EDIT', false);\nrequire_once ABSPATH . 'wp-settings.php';\n");
        chmod($this->root . '/wp-config.php', 0600);
        file_put_contents($this->root . '/.htaccess', "original-rule\n");
    }

    protected function tearDown(): void
    {
        if ($this->serverSoftware === null) {
            unset($_SERVER['SERVER_SOFTWARE']);
        } else {
            $_SERVER['SERVER_SOFTWARE'] = $this->serverSoftware;
        }
        foreach ([$this->root . '/wp-config.php', $this->root . '/.htaccess', $this->content . '/uploads/.htaccess'] as $path) {
            if (is_file($path) || is_link($path)) {
                unlink($path);
            }
        }
        rmdir($this->content . '/uploads');
        rmdir($this->content);
        rmdir($this->root);
        unset($GLOBALS['shieldx_test_current_user_can'], $GLOBALS['shieldx_test_valid_nonces']);
    }

    public function testScopedRestorePreservesSecretsAndUnrelatedLaterChanges(): void
    {
        $before = Hardening::captureSetupFileState($this->root, $this->content);
        self::assertStringNotContainsString('private-secret', serialize($before));
        $events = [];
        $receipt = static function (string $stage, string $path, string $kind, array $old, array $new) use (&$events): void {
            $events[] = [$stage, $kind, $old, $new];
        };
        $result = Hardening::syncFileEditConfig(true, $this->root . '/wp-config.php', 'shieldx_test_hardening_write', 'valid-hardening-nonce', $receipt);
        self::assertTrue($result['ok']);
        self::assertSame(['begin', 'complete'], array_column($events, 0));
        self::assertStringNotContainsString('private-secret', serialize($events));
        clearstatcache(true, $this->root . '/wp-config.php');
        self::assertSame(0600, fileperms($this->root . '/wp-config.php') & 0777);

        $this->applyDataRules($receipt);
        $after = Hardening::captureSetupFileState($this->root, $this->content);
        file_put_contents($this->root . '/wp-config.php', file_get_contents($this->root . '/wp-config.php') . "// unrelated later edit\n");
        file_put_contents($this->content . '/uploads/.htaccess', file_get_contents($this->content . '/uploads/.htaccess') . "custom later rule\n");

        $restored = Hardening::restoreSetupFileState($before, $after, 'shieldx_test_hardening_write', 'valid-hardening-nonce', $this->root, $this->content, null, $receipt);
        self::assertTrue($restored['ok']);
        self::assertSame(2, $restored['changed']);
        $config = file_get_contents($this->root . '/wp-config.php');
        self::assertStringContainsString("define('DB_PASSWORD', 'private-secret');", $config);
        self::assertStringContainsString("define('DISALLOW_FILE_EDIT', false);", $config);
        self::assertStringContainsString('// unrelated later edit', $config);
        self::assertStringNotContainsString('BEGIN SHIELD-X', $config);
        clearstatcache(true, $this->root . '/wp-config.php');
        self::assertSame(0600, fileperms($this->root . '/wp-config.php') & 0777);
        self::assertSame("\ncustom later rule\n", file_get_contents($this->content . '/uploads/.htaccess'));
    }

    public function testConflictStopsAllWrites(): void
    {
        $before = Hardening::captureSetupFileState($this->root, $this->content);
        Hardening::syncFileEditConfig(true, $this->root . '/wp-config.php', 'shieldx_test_hardening_write', 'valid-hardening-nonce');
        $after = Hardening::captureSetupFileState($this->root, $this->content);
        $config = file_get_contents($this->root . '/wp-config.php');
        file_put_contents($this->root . '/wp-config.php', str_replace("define( 'DISALLOW_FILE_EDIT', true );", "define( 'DISALLOW_FILE_EDIT', false );", $config));
        $changed = file_get_contents($this->root . '/wp-config.php');
        try {
            Hardening::restoreSetupFileState($before, $after, 'shieldx_test_hardening_write', 'valid-hardening-nonce', $this->root, $this->content);
            self::fail('Expected a conflicting change to block the restore.');
        } catch (\RuntimeException $error) {
            self::assertNotSame('', $error->getMessage());
        }
        self::assertSame($changed, file_get_contents($this->root . '/wp-config.php'));
        self::assertSame("original-rule\n", file_get_contents($this->root . '/.htaccess'));
    }

    public function testFailedReceiptPreventsHostWrite(): void
    {
        $before = file_get_contents($this->root . '/wp-config.php');
        try {
            Hardening::syncFileEditConfig(true, $this->root . '/wp-config.php', 'shieldx_test_hardening_write', 'valid-hardening-nonce', static function (): void {
                throw new \RuntimeException('Journal unavailable.');
            });
            self::fail('Expected the journal failure to stop the write.');
        } catch (\RuntimeException $error) {
            self::assertSame('Journal unavailable.', $error->getMessage());
        }
        self::assertSame($before, file_get_contents($this->root . '/wp-config.php'));
    }

    public function testMalformedMarkersAndNonliteralConfigFailClosed(): void
    {
        foreach ([
            ['root', "# BEGIN SHIELD-X HARDENING ROOT RULES\nmissing end"],
            ['config', "<?php define('DISALLOW_FILE_EDIT', SOME_CONSTANT);"],
            ['config', "<?php /* BEGIN SHIELD-X DISALLOW_FILE_EDIT */ password */ /* END SHIELD-X DISALLOW_FILE_EDIT */"],
        ] as [$kind, $contents]) {
            try {
                Hardening::setupFileState($kind, $contents);
                self::fail('Expected unsafe content to be rejected.');
            } catch (\RuntimeException $error) {
                self::assertNotSame('', $error->getMessage());
            }
        }
    }

    public function testPermissionChangesAfterSetupBlockRestore(): void
    {
        $before = Hardening::captureSetupFileState($this->root, $this->content);
        Hardening::syncFileEditConfig(true, $this->root . '/wp-config.php', 'shieldx_test_hardening_write', 'valid-hardening-nonce');
        $after = Hardening::captureSetupFileState($this->root, $this->content);
        chmod($this->root . '/wp-config.php', 0640);
        $this->expectException(\RuntimeException::class);
        Hardening::restoreSetupFileState($before, $after, 'shieldx_test_hardening_write', 'valid-hardening-nonce', $this->root, $this->content);
    }

    public function testRestoreReinstatesARecordedManagedFileEditorBlock(): void
    {
        $path = $this->root . '/wp-config.php';
        $nonce = 'valid-hardening-nonce';
        $action = 'shieldx_test_hardening_write';
        $receipt = static function (): void {};
        self::assertTrue(Hardening::syncFileEditConfig(true, $path, $action, $nonce, $receipt)['ok']);
        $before = Hardening::captureSetupFileState($this->root, $this->content);
        self::assertTrue(Hardening::syncFileEditConfig(false, $path, $action, $nonce, $receipt)['ok']);
        $after = Hardening::captureSetupFileState($this->root, $this->content);
        file_put_contents($path, "\n// later setting comment\n", FILE_APPEND);

        $result = Hardening::restoreSetupFileState($before, $after, $action, $nonce, $this->root, $this->content, null, $receipt);
        self::assertSame(1, $result['changed']);
        self::assertSame($before['config'], Hardening::captureSetupFileState($this->root, $this->content)['config']);
        self::assertStringContainsString('// later setting comment', (string) file_get_contents($path));
    }

    public function testParentWpConfigIsCapturedWithoutCredentialsAndRestored(): void
    {
        $site = $this->root . '/site';
        mkdir($site);
        try {
            $before = Hardening::captureSetupFileState($site, $this->content);
            self::assertStringNotContainsString('private-secret', serialize($before));
            $targets = Hardening::setupFileTargets($site, $this->content);
            self::assertSame($this->root . '/wp-config.php', $targets['config']['path']);
            $receipt = static function (): void {};
            Hardening::syncFileEditConfig(true, $targets['config']['path'], 'shieldx_test_hardening_write', 'valid-hardening-nonce', $receipt);
            $after = Hardening::captureSetupFileState($site, $this->content);
            $result = Hardening::restoreSetupFileState($before, $after, 'shieldx_test_hardening_write', 'valid-hardening-nonce', $site, $this->content, null, $receipt);
            self::assertSame(1, $result['changed']);
            self::assertStringContainsString("define('DISALLOW_FILE_EDIT', false);", file_get_contents($this->root . '/wp-config.php'));
        } finally {
            rmdir($site);
        }
    }

    public function testConflictingDataRulePreventsConfigRestore(): void
    {
        $before = Hardening::captureSetupFileState($this->root, $this->content);
        Hardening::syncFileEditConfig(true, $this->root . '/wp-config.php', 'shieldx_test_hardening_write', 'valid-hardening-nonce');
        $path = $this->content . '/uploads/.htaccess';
        $this->applyDataRules();
        $after = Hardening::captureSetupFileState($this->root, $this->content);
        $config = file_get_contents($this->root . '/wp-config.php');
        file_put_contents($path, str_replace('Deny from all', 'Allow from all', file_get_contents($path)));
        try {
            Hardening::restoreSetupFileState($before, $after, 'shieldx_test_hardening_write', 'valid-hardening-nonce', $this->root, $this->content);
            self::fail('Expected the changed managed data rule to block the restore.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('changed after setup', $error->getMessage());
        }
        self::assertSame($config, file_get_contents($this->root . '/wp-config.php'));
    }

    private function applyDataRules(?callable $receipt = null): void
    {
        $result = Hardening::syncWebServerRules(
            new HardeningSettings(['data_php_execution_protection' => true]),
            $this->root,
            $this->content,
            static function (string $url, string $token): array {
                return ['code' => 200, 'body' => 'shield-x htaccess preflight ' . $token];
            },
            'shieldx_test_hardening_write',
            'valid-hardening-nonce',
            $receipt
        );
        self::assertTrue($result['ok']);
    }

    /** @return array{0:array<string,mixed>,1:array<string,mixed>,2:string} */
    private function changeRootRules(): array
    {
        $states = [];
        foreach ([['block_xmlrpc' => true], ['block_xmlrpc' => true, 'sensitive_file_protection' => true]] as $settings) {
            $result = Hardening::syncWebServerRules(new HardeningSettings($settings), $this->root, $this->content, static function (string $url, string $token): array {
                return ['code' => 200, 'body' => 'shield-x htaccess preflight ' . $token];
            }, 'shieldx_test_hardening_write', 'valid-hardening-nonce');
            self::assertTrue($result['ok']);
            $states[] = Hardening::captureSetupFileState($this->root, $this->content);
        }
        self::assertNotSame($states[0]['root'], $states[1]['root']);
        return [$states[0], $states[1], $states[0]['root']['state']['fragment']];
    }

    private function restoreRoot(array $before, array $after, callable $requester, bool $preflightOnly, string $checked = ''): array
    {
        return Hardening::restoreSetupFileState($before, $after, 'shieldx_test_hardening_write', 'valid-hardening-nonce', $this->root, $this->content,
            $requester, static function (): void {}, $preflightOnly, [], $checked);
    }

    public static function failedServerTests(): array
    {
        return ['refused' => [403, true], 'unreachable' => [0, true], 'server error' => [500, false]];
    }

    /** @dataProvider failedServerTests */
    public function testOnlyABlockedServerTestOffersTheBrowserTest(int $code, bool $browser): void
    {
        [$before, $after] = $this->changeRootRules();
        $contents = file_get_contents($this->root . '/.htaccess');
        try {
            $this->restoreRoot($before, $after, static function () use ($code): array {
                return ['code' => $code, 'body' => ''];
            }, true);
            self::fail('Expected the failed test to stop the restore.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('safety preflight', $error->getMessage());
            self::assertSame($browser ? Hardening::RESTORE_CHECK_BLOCKED : 0, $error->getCode());
        }
        self::assertSame($contents, file_get_contents($this->root . '/.htaccess'));
        self::assertSame([], glob($this->root . '/shieldx-config-check-*') ?: []);
    }

    public function testBrowserCheckedRulesRestoreWithoutTheServerTest(): void
    {
        [$before, $after, $rules] = $this->changeRootRules();
        $calls = 0;
        $blocked = static function () use (&$calls): array {
            ++$calls;
            return ['code' => 403, 'body' => ''];
        };
        $result = $this->restoreRoot($before, $after, $blocked, false, hash('sha256', $rules));
        self::assertTrue($result['ok']);
        self::assertSame(0, $calls);
        self::assertSame($before['root'], Hardening::captureSetupFileState($this->root, $this->content)['root']);
        self::assertStringContainsString('original-rule', (string) file_get_contents($this->root . '/.htaccess'));
    }

    public function testBrowserApprovalOfOtherRulesIsNotAccepted(): void
    {
        [$before, $after] = $this->changeRootRules();
        $this->expectExceptionCode(Hardening::RESTORE_CHECK_BLOCKED);
        $this->restoreRoot($before, $after, static function (): array {
            return ['code' => 403, 'body' => ''];
        }, true, hash('sha256', $after['root']['state']['fragment']));
    }

    public function testBrowserRestoreJobIsSeparateFromASettingsJobAndUsedOnce(): void
    {
        [, , $rules] = $this->changeRootRules();
        $settings = new HardeningSettings(['block_xmlrpc' => true]);
        $action = 'shieldx_test_hardening_write';
        $nonce = 'valid-hardening-nonce';
        $GLOBALS['shieldx_test_transients'] = [];
        try {
            self::assertSame('unauthorized', Hardening::prepareBrowserRestorePreflight($rules, $this->root, $action, 'wrong')['status']);
            $save = Hardening::prepareBrowserHtaccessPreflight($settings, $this->root, $action, $nonce);
            self::assertFalse(Hardening::consumeBrowserRestorePreflight($save['job_id'], $rules, $action, $nonce)['ok']);
            $restore = Hardening::prepareBrowserRestorePreflight($rules, $this->root, $action, $nonce);
            self::assertFalse(Hardening::consumeBrowserHtaccessPreflight($restore['job_id'], $settings, $action, $nonce)['ok']);

            $restore = Hardening::prepareBrowserRestorePreflight($rules, $this->root, $action, $nonce);
            self::assertSame(['root'], array_column($restore['probes'], 'label'));
            $sandboxes = glob($this->root . '/shieldx-config-check-*') ?: [];
            self::assertCount(1, $sandboxes);
            self::assertStringContainsString($rules, (string) file_get_contents($sandboxes[0] . '/.htaccess'));
            self::assertTrue(Hardening::consumeBrowserRestorePreflight($restore['job_id'], $rules, $action, $nonce)['ok']);
            self::assertSame('browser_job_missing', Hardening::consumeBrowserRestorePreflight($restore['job_id'], $rules, $action, $nonce)['status']);
            self::assertSame([], glob($this->root . '/shieldx-config-check-*') ?: []);
        } finally {
            unset($GLOBALS['shieldx_test_transients']);
        }
    }

    public function testPreflightPlansAllChangesWithoutWriting(): void
    {
        $before = Hardening::captureSetupFileState($this->root, $this->content);
        $receipt = static function (): void {};
        Hardening::syncFileEditConfig(true, $this->root . '/wp-config.php', 'shieldx_test_hardening_write', 'valid-hardening-nonce', $receipt);
        $after = Hardening::captureSetupFileState($this->root, $this->content);
        $contents = file_get_contents($this->root . '/wp-config.php');
        $result = Hardening::restoreSetupFileState($before, $after, 'shieldx_test_hardening_write', 'valid-hardening-nonce', $this->root, $this->content, null, null, true);
        self::assertTrue($result['ok']);
        self::assertSame(1, $result['changed']);
        self::assertSame($contents, file_get_contents($this->root . '/wp-config.php'));
    }

    public function testUnchangedFileAndNewDataDirectoryDoNotBlockRestore(): void
    {
        $before = Hardening::captureSetupFileState($this->root, $this->content);
        $receipt = static function (): void {};
        Hardening::syncFileEditConfig(true, $this->root . '/wp-config.php', 'shieldx_test_hardening_write', 'valid-hardening-nonce', $receipt);
        $after = Hardening::captureSetupFileState($this->root, $this->content);
        file_put_contents($this->root . '/.htaccess', "unrelated later content\n");
        mkdir($this->content . '/cache');
        try {
            $result = Hardening::restoreSetupFileState($before, $after, 'shieldx_test_hardening_write', 'valid-hardening-nonce', $this->root, $this->content, null, $receipt);
            self::assertSame(1, $result['changed']);
            self::assertSame("unrelated later content\n", file_get_contents($this->root . '/.htaccess'));
        } finally {
            rmdir($this->content . '/cache');
        }
    }
}
