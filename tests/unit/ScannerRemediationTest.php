<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Scanner\ScanRepository;
use ShieldX\Scanner\ScannerRemediation;
use ShieldX\Storage\FileStorage;

final class ScannerRemediationTest extends TestCase
{
    public function testRuntimeLogsUseMetadataReviewWithoutShadowingLogContents(): void
    {
        self::assertTrue(ScannerRemediation::isProtectedShadowPath('error_log'));
        self::assertTrue(ScannerRemediation::isProtectedShadowPath('wp-admin/error_log'));
        self::assertFalse(ScannerRemediation::isProtectedShadowPath('wp-admin/error_log.php'));
    }

    protected function setUp(): void
    {
        if (!function_exists('get_userdata')) {
            eval('function get_userdata($id) { return (object) ["ID" => $id, "allcaps" => ["edit_plugins" => true, "edit_themes" => true]]; }');
        }
        $_REQUEST['_wpnonce'] = 'valid-scanner-nonce';
        $GLOBALS['shieldx_test_current_user_can'] = true;
        $GLOBALS['shieldx_test_valid_nonces'] = [
            'shieldx_quarantine_scan_issue' => 'valid-scanner-nonce',
            'shieldx_restore_quarantined_issue' => 'valid-scanner-nonce',
            'shieldx_ignore_scan_issue' => 'valid-scanner-nonce',
            'shieldx_remove_scan_ignore' => 'valid-scanner-nonce',
            'shieldx_repair_htaccess' => 'valid-scanner-nonce',
            'shieldx_trust_scanner_file' => 'valid-scanner-nonce',
            'shieldx_confirm_shadow_session' => 'valid-scanner-nonce',
            'shieldx_confirm_shadow_copy' => 'valid-scanner-nonce',
            'shieldx_recheck_scanner_file' => 'valid-scanner-nonce',
            'shieldx_cleanup_config_file' => 'valid-scanner-nonce',
            'shieldx_save_compared_plugin_file' => 'valid-scanner-nonce',
        ];
    }

    protected function tearDown(): void
    {
        unset($_REQUEST['_wpnonce'], $GLOBALS['shieldx_test_current_user_can'], $GLOBALS['shieldx_test_valid_nonces']);
    }

    public function testProtectedQuarantinePathListIncludesCriticalWordPressFiles(): void
    {
        self::assertTrue(ScannerRemediation::isProtectedQuarantinePath('wp-config.php'));
        self::assertTrue(ScannerRemediation::isProtectedQuarantinePath('.htaccess'));
        self::assertTrue(ScannerRemediation::isProtectedQuarantinePath('wp-login.php'));
        self::assertTrue(ScannerRemediation::isProtectedQuarantinePath('wp-admin/admin.php'));
        self::assertTrue(ScannerRemediation::isProtectedQuarantinePath('wp-includes/load.php'));
        self::assertTrue(ScannerRemediation::isProtectedQuarantinePath('wp-content/db.php'));
        self::assertTrue(ScannerRemediation::isProtectedQuarantinePath('wp-content/object-cache.php'));
        self::assertTrue(ScannerRemediation::isProtectedQuarantinePath('wp-content/mu-plugins/loader.php'));
        self::assertTrue(ScannerRemediation::isProtectedQuarantinePath('wp-content/plugins/xerotact-shield-x-security/xerotact-shield-x-security.php'));
        self::assertTrue(ScannerRemediation::isProtectedQuarantinePath('wp-content/plugins/xerotact-shield-x-extensions/xerotact-shield-x-extensions.php'));
        self::assertFalse(ScannerRemediation::isProtectedQuarantinePath('wp-content/uploads/shell.php'));
        self::assertFalse(ScannerRemediation::isProtectedQuarantinePath('wp-content/plugins/example/shell.php'));
        self::assertFalse(ScannerRemediation::isProtectedQuarantinePath('wp-content/themes/example/functions.php'));
    }

    public function testHasExistingFileRequiresAnInRootRegularFile(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-existing-file-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        mkdir($root . '/wp-content/uploads', 0777, true);
        file_put_contents($root . '/wp-content/uploads/present.php', "<?php\\n// present\\n");
        file_put_contents($base . '/outside.php', "<?php\\n// outside\\n");
        $remediation = new ScannerRemediation(new ScannerRemediationFakeRepository(), new FileStorage($storage), $root);

        try {
            self::assertTrue($remediation->hasExistingFile('wp-content/uploads/present.php'));
            self::assertFalse($remediation->hasExistingFile('wp-content/uploads/missing.php'));
            self::assertFalse($remediation->hasExistingFile('db:options:siteurl'));
            self::assertFalse($remediation->hasExistingFile('plugin:example'));
            self::assertFalse($remediation->hasExistingFile('../outside.php'));
        } finally {
            $this->removePath($base);
        }
    }

    public function testQuarantineRejectsMissingFileWithoutChangingIssueState(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-missing-quarantine-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        mkdir($root, 0777, true);
        $repository = new ScannerRemediationFakeRepository();
        $repository->issues['sx_missing'] = [
            'threat_id' => 'sx_missing',
            'rule_id' => 'SX-FILE-001',
            'type' => 'malware_signature',
            'severity' => 'critical',
            'description' => 'Missing suspicious file',
            'affected_path' => 'wp-content/uploads/missing.php',
        ];
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $result = $remediation->quarantine('sx_missing', 12);

            self::assertFalse($result['ok']);
            self::assertStringContainsString('affected file is missing', $result['message']);
            self::assertSame([], $repository->marked);
            self::assertDirectoryDoesNotExist($storage . '/quarantine');
        } finally {
            $this->removePath($base);
        }
    }

    public function testMutatingScannerRemediationRequiresValidNonceContext(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-remediation-guard-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        $path = 'wp-content/plugins/example/shell.php';
        mkdir($root . '/wp-content/plugins/example', 0777, true);
        file_put_contents($root . '/' . $path, "<?php\n// suspicious\n");
        $repository = new ScannerRemediationFakeRepository();
        $repository->issues['sx_guard'] = [
            'threat_id' => 'sx_guard',
            'rule_id' => 'SX-FILE-001',
            'type' => 'file_modified',
            'severity' => 'critical',
            'description' => 'Suspicious file',
            'affected_path' => $path,
        ];
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $result = $remediation->quarantine('sx_guard', 5, 'shieldx_quarantine_scan_issue', 'bad-nonce');

            self::assertFalse($result['ok']);
            self::assertStringContainsString('Security check failed', $result['message']);
            self::assertFileExists($root . '/' . $path);
            self::assertSame([], $repository->marked);
        } finally {
            $this->removePath($base);
        }
    }

    public function testQuarantineRejectsProtectedWordPressFile(): void
    {
        $repository = new ScannerRemediationFakeRepository();
        $repository->issues['sx_protected'] = [
            'threat_id' => 'sx_protected',
            'rule_id' => 'SX-FILE-001',
            'type' => 'file_modified',
            'severity' => 'critical',
            'description' => 'Modified config',
            'affected_path' => 'wp-config.php',
        ];
        $remediation = new ScannerRemediation($repository, new FileStorage(sys_get_temp_dir() . '/shieldx-ignore-test'), sys_get_temp_dir());

        $result = $remediation->quarantine('sx_protected', 5);

        self::assertFalse($result['ok']);
        self::assertSame('wp-config.php', $result['path']);
        self::assertSame([], $repository->marked);
    }

    public function testQuarantineLeavesLinkedOrChangedFilesInPlace(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-quarantine-identity-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        mkdir($root, 0777, true);
        $normal = $root . '/normal.txt';
        $alias = $root . '/alias.txt';
        file_put_contents($normal, 'fixture');
        $repository = new ScannerRemediationFakeRepository();
        $repository->issues['sx_alias'] = ['affected_path' => 'alias.txt', 'status' => 'active'];
        $repository->issues['sx_changed'] = ['affected_path' => 'normal.txt', 'status' => 'active', 'content_hash' => hash('sha256', 'earlier')];
        $remediation = new ScannerRemediation($repository, new FileStorage($base . '/storage'), $root);

        try {
            self::assertFalse($remediation->quarantine('sx_changed')['ok']);
            self::assertSame('fixture', file_get_contents($normal));
            if (!@symlink($normal, $alias)) {
                self::markTestSkipped('The host does not support file symlinks.');
            }
            self::assertFalse($remediation->quarantine('sx_alias')['ok']);
            self::assertTrue(is_link($alias));
            self::assertSame('fixture', file_get_contents($normal));
            self::assertSame([], $repository->marked);
        } finally {
            if (is_link($alias)) {
                unlink($alias);
            }
            $this->removePath($base);
        }
    }

    public function testRepairHtaccessReplacesWordPressBlockAndPreservesShieldXSection(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-htaccess-repair-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        mkdir($root, 0777, true);
        $contents = "# custom before\n# BEGIN WordPress\nmalicious rewrite\n# END WordPress\n\n# BEGIN SHIELD-X LOCKDOWN ROOT PROTECT\nRequire all denied\n# END SHIELD-X LOCKDOWN ROOT PROTECT\n";
        file_put_contents($root . '/.htaccess', $contents);
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $result = $remediation->repairHtaccess(11);
            $repaired = (string) file_get_contents($root . '/.htaccess');

            self::assertTrue($result['ok']);
            self::assertStringContainsString('dynamically generated', $repaired);
            self::assertStringContainsString('RewriteRule . /index.php [L]', $repaired);
            self::assertStringNotContainsString('malicious rewrite', $repaired);
            self::assertStringContainsString('# custom before', $repaired);
            self::assertStringContainsString('SHIELD-X LOCKDOWN ROOT PROTECT', $repaired);
            self::assertSame('clean', $result['recheck']['status']);
            self::assertSame('.htaccess', $repository->baselines[0]['path']);
            self::assertSame([['.htaccess', 'resolved', 11]], $repository->markedPaths);
        } finally {
            $this->removePath($base);
        }
    }

    public function testTrustCurrentFileRecordsBaselineAndResolvesPath(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-trust-file-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        mkdir($root, 0777, true);
        file_put_contents($root . '/wp-config.php', "<?php\n// reviewed\n");
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $result = $remediation->trustCurrentFile('wp-config.php', 12);

            self::assertTrue($result['ok']);
            self::assertSame('clean', $result['recheck']['status']);
            self::assertSame('wp-config.php', $repository->baselines[0]['path']);
            self::assertSame(hash_file('sha256', $root . '/wp-config.php'), $repository->baselines[0]['hash']);
            self::assertSame([['wp-config.php', 'resolved', 12]], $repository->markedPaths);
        } finally {
            $this->removePath($base);
        }
    }

    public function testTrustCurrentFileResolvesStillMatchingScannerFindings(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-trust-matching-file-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        mkdir($root . '/wp-content/plugins/example', 0777, true);
        $path = 'wp-content/plugins/example/plugin.php';
        file_put_contents($root . '/' . $path, "<?php\n\$payload = eval(base64_decode('ZXZpbA=='));\n");
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $result = $remediation->trustCurrentFile($path, 12);

            self::assertTrue($result['ok']);
            self::assertSame('trusted', $result['recheck']['status']);
            self::assertSame(0, $result['recheck']['remaining_count']);
            self::assertTrue($result['recheck']['trusted_override']);
            self::assertNotEmpty($repository->upserts);
            self::assertSame($path, $repository->baselines[0]['path']);
            self::assertSame([
                [$path, 'resolved', 12],
                [$path, 'resolved', 12],
            ], $repository->markedPaths);
        } finally {
            $this->removePath($base);
        }
    }

    public function testReplaceCurrentTextFileUsesHashGateBacksUpAndRechecks(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-compare-edit-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        $path = 'wp-content/plugins/example/readme.txt';
        $original = "Trusted package text\n";
        $replacement = "Administrator-reviewed package text\n";
        mkdir($root . '/wp-content/plugins/example', 0777, true);
        file_put_contents($root . '/' . $path, $original);
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $unchanged = $remediation->replaceCurrentTextFile(
                $path,
                hash_file('sha256', $root . '/' . $path),
                $original,
                12,
                'shieldx_save_compared_plugin_file',
                'valid-scanner-nonce'
            );
            self::assertTrue($unchanged['ok']);
            self::assertArrayNotHasKey('backup_path', $unchanged);
            self::assertDirectoryDoesNotExist($storage . '/restore/plugin-compare-edit');

            $result = $remediation->replaceCurrentTextFile(
                $path,
                hash_file('sha256', $root . '/' . $path),
                $replacement,
                12,
                'shieldx_save_compared_plugin_file',
                'valid-scanner-nonce'
            );

            self::assertTrue($result['ok']);
            self::assertSame($replacement, file_get_contents($root . '/' . $path));
            self::assertFileExists((string) $result['backup_path']);
            self::assertSame($original, file_get_contents((string) $result['backup_path']));
            self::assertSame('clean', $result['recheck']['status']);
        } finally {
            $this->removePath($base);
        }
    }

    public function testReplaceCurrentTextFileRejectsChangedBinaryButAcceptsOversizedTextContent(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-compare-edit-reject-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        $path = 'wp-content/plugins/example/readme.txt';
        $original = "Trusted package text\n";
        mkdir($root . '/wp-content/plugins/example', 0777, true);
        file_put_contents($root . '/' . $path, $original);
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $changed = $remediation->replaceCurrentTextFile(
                $path,
                str_repeat('a', 64),
                'replacement',
                12,
                'shieldx_save_compared_plugin_file',
                'valid-scanner-nonce'
            );
            $binary = $remediation->replaceCurrentTextFile(
                $path,
                hash_file('sha256', $root . '/' . $path),
                "invalid\0content",
                12,
                'shieldx_save_compared_plugin_file',
                'valid-scanner-nonce'
            );
            $oversized = $remediation->replaceCurrentTextFile(
                $path,
                hash_file('sha256', $root . '/' . $path),
                str_repeat('x', 262145),
                12,
                'shieldx_save_compared_plugin_file',
                'valid-scanner-nonce'
            );

            self::assertFalse($changed['ok']);
            self::assertStringContainsString('changed since', $changed['message']);
            self::assertFalse($binary['ok']);
            self::assertStringContainsString('valid text', $binary['message']);
            self::assertTrue($oversized['ok']);
            self::assertSame(str_repeat('x', 262145), file_get_contents($root . '/' . $path));
        } finally {
            $this->removePath($base);
        }
    }

    public function testTrustCurrentFilesBatchesExplicitlyAcceptedFilesWithoutRedundantRechecks(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-trust-files-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        $paths = [
            'wp-content/plugins/example/first.php',
            'wp-content/plugins/example/second.php',
        ];
        mkdir($root . '/wp-content/plugins/example', 0777, true);
        file_put_contents($root . '/' . $paths[0], "<?php\n\$payload = eval(base64_decode('Zmlyc3Q='));\n");
        file_put_contents($root . '/' . $paths[1], "<?php\n\$payload = eval(base64_decode('c2Vjb25k'));\n");
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);
        $remediation->useShadowCopyManager(new FileShadowCopyManager(new FileStorage($storage), $root));

        try {
            $result = $remediation->trustCurrentFiles(
                $paths,
                12,
                'shieldx_confirm_shadow_session',
                'valid-scanner-nonce'
            );

            self::assertTrue($result['ok']);
            self::assertSame(2, $result['confirmed_count']);
            self::assertSame(0, $result['failed_count']);
            self::assertSame($paths, $result['confirmed_paths']);
            self::assertSame([], $result['failed_paths']);
            self::assertCount(2, $repository->baselines);
            self::assertSame([], $repository->upserts);
            self::assertSame([], $repository->markedPaths);
            self::assertSame([[[], $paths]], $repository->resolvedInspected);
        } finally {
            $this->removePath($base);
        }
    }

    public function testShadowReviewSeparatesDeletedFilesAndKeepsFailuresPending(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-mixed-review-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = new FileStorage($base . '/storage');
        mkdir($root . '/uploads', 0777, true);
        $manager = new FileShadowCopyManager($storage, $root);
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, $storage, $root);
        $remediation->useShadowCopyManager($manager);
        $paths = ['uploads/present.txt', 'uploads/deleted.txt', 'uploads/directory.txt'];
        $scanId = str_repeat('c', 32);
        foreach ($paths as $path) {
            file_put_contents($root . '/' . $path, 'current');
            $manager->markChanged($path, $root . '/' . $path, hash('sha256', 'old'), hash('sha256', 'current'), ['scan_id' => $scanId]);
        }
        unlink($root . '/' . $paths[1]);
        unlink($root . '/' . $paths[2]);
        mkdir($root . '/' . $paths[2]);
        try {
            self::assertFalse($remediation->acknowledgeMissingFile($paths[1], 12, 'shieldx_confirm_shadow_copy', 'invalid')['ok']);
            $GLOBALS['shieldx_test_current_user_can'] = false;
            self::assertFalse($remediation->acknowledgeMissingFile($paths[1], 12)['ok']);
            $GLOBALS['shieldx_test_current_user_can'] = true;
            self::assertCount(3, $manager->allChangedForScan($scanId));

            $stale = $remediation->trustCurrentFiles([$paths[0]], 12, 'shieldx_confirm_shadow_session',
                'valid-scanner-nonce', true, [$paths[0] => hash('sha256', 'current')], $scanId, [$paths[0] => 'outdated']);
            self::assertSame([$paths[0] => 'outdated'], $stale['review_results']);
            self::assertSame([], $repository->baselines);

            $race = $remediation->trustCurrentFiles([$paths[0], $paths[1]], 12, 'shieldx_confirm_shadow_session',
                'valid-scanner-nonce', true, [], $scanId, [$paths[0] => 'missing', $paths[1] => 'available']);
            self::assertSame(0, $race['confirmed_count']);
            self::assertSame(0, $race['missing_acknowledged_count']);
            self::assertSame([$paths[0] => 'outdated', $paths[1] => 'missing'], $race['review_results']);
            self::assertCount(3, $manager->allChangedForScan($scanId));
            self::assertSame([], $repository->baselines);

            $result = $remediation->trustCurrentFiles($paths, 12, 'shieldx_confirm_shadow_session', 'valid-scanner-nonce', true);
            self::assertFalse($result['ok']);
            self::assertSame(1, $result['confirmed_count']);
            self::assertSame(1, $result['missing_acknowledged_count']);
            self::assertSame(1, $result['failed_count']);
            self::assertSame([$paths[1]], $result['missing_acknowledged_paths']);
            self::assertStringContainsString('not a regular file', $result['failures'][$paths[2]]);
            self::assertSame([$paths[2]], array_column($manager->allChangedForScan($scanId), 'path'));
            self::assertCount(1, $repository->baselines);
            self::assertSame([[[], [$paths[0]]]], $repository->resolvedInspected);
            self::assertFalse($manager->acknowledgeMissing('uploads/untracked.txt', 12)['ok']);
        } finally {
            $this->removePath($base);
        }
    }

    public function testTargetedRecheckResolvesCleanFileForInspectedPath(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-recheck-clean-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        mkdir($root . '/wp-content/themes/example', 0777, true);
        file_put_contents($root . '/wp-content/themes/example/functions.php', "<?php\nfunction shieldx_example_theme(): void {}\n");
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $result = $remediation->recheckFile('wp-content/themes/example/functions.php');

            self::assertTrue($result['ok']);
            self::assertSame('clean', $result['status']);
            self::assertStringContainsString('No remaining file finding', $result['message']);
            self::assertSame(0, $result['remaining_count']);
            self::assertSame([], $repository->upserts);
            self::assertSame([
                [[], ['wp-content/themes/example/functions.php']],
            ], $repository->resolvedInspected);
        } finally {
            $this->removePath($base);
        }
    }

    public function testTargetedRecheckReadsPhpBackupSuffixContent(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-recheck-backup-suffix-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        mkdir($root . '/wp-content/plugins/example', 0777, true);
        $path = 'wp-content/plugins/example/shell.php.bak';
        file_put_contents($root . '/' . $path, "<?php\neval(base64_decode(\$_POST['x']));\n");
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $result = $remediation->recheckFile($path);

            self::assertTrue($result['ok']);
            self::assertSame('remaining', $result['status']);
            self::assertStringContainsString('file finding still matches', $result['message']);
            self::assertGreaterThan(0, $result['remaining_count']);
            self::assertContains('SX-SCAN-MALWARE-001', array_column($repository->upserts, 'rule_id'));
            self::assertSame($path, $repository->baselines[0]['path']);
        } finally {
            $this->removePath($base);
        }
    }

    public function testTargetedRecheckKeepsRemainingFindingActive(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-recheck-remaining-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        mkdir($root, 0777, true);
        file_put_contents($root . '/wp-config.php', "<?php\n\$x = base64_decode('ZXZpbA==');\neval(\$x);\n");
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $result = $remediation->recheckFile('wp-config.php');

            self::assertTrue($result['ok']);
            self::assertSame('remaining', $result['status']);
            self::assertStringContainsString('file finding still matches', $result['message']);
            self::assertGreaterThan(0, $result['remaining_count']);
            self::assertNotEmpty($repository->upserts);
            self::assertSame(['wp-config.php'], array_values(array_unique(array_column($repository->upserts, 'affected_path'))));
            // The decoded value that is then executed is reported as well as the encoding (issue 1232).
            self::assertSame(['SX-SCAN-CONFIG-003', 'SX-SCAN-MALWARE-001'], array_column($repository->upserts, 'rule_id'));
            self::assertSame([
                [array_column($repository->upserts, 'threat_id'), ['wp-config.php']],
            ], $repository->resolvedInspected);
        } finally {
            $this->removePath($base);
        }
    }

    public function testPreviewProtectedConfigCleanupListsSuspiciousLines(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-config-preview-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        mkdir($root, 0777, true);
        file_put_contents($root . '/wp-config.php', $this->wpConfigFixture([
            "\$payload = base64_decode('ZXZpbA==');\n",
            "eval(\$payload);\n",
        ]));
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $result = $remediation->previewProtectedConfigCleanup('wp-config.php');

            self::assertTrue($result['ok']);
            self::assertSame(2, $result['candidate_count']);
            self::assertSame('Encoded or obfuscated payload', $result['candidates'][0]['reason']);
            self::assertSame('Dynamic PHP execution', $result['candidates'][1]['reason']);
        } finally {
            $this->removePath($base);
        }
    }

    public function testPreviewProtectedConfigCleanupRequiresAdminCapability(): void
    {
        $repository = new ScannerRemediationFakeRepository();
        $GLOBALS['shieldx_test_current_user_can'] = false;
        $remediation = new ScannerRemediation($repository, new FileStorage(sys_get_temp_dir() . '/shieldx-preview-guard'), sys_get_temp_dir());

        $result = $remediation->previewProtectedConfigCleanup('wp-config.php');

        self::assertFalse($result['ok']);
        self::assertStringContainsString('Administrator permission', $result['message']);
    }

    public function testPreviewProtectedConfigCleanupFlagsDockerConfigEvalHook(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-config-preview-docker-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        mkdir($root, 0777, true);
        file_put_contents($root . '/wp-config.php', $this->wpConfigFixture([
            "if (\$configExtra = getenv_docker('WORDPRESS_CONFIG_EXTRA', '')) {\n",
            "    eval(\$configExtra);\n",
            "}\n",
        ]));
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $result = $remediation->previewProtectedConfigCleanup('wp-config.php');

            self::assertTrue($result['ok']);
            self::assertSame(1, $result['candidate_count']);
            self::assertSame('Dynamic PHP execution', $result['candidates'][0]['reason']);
        } finally {
            $this->removePath($base);
        }
    }

    public function testPreviewProtectedConfigCleanupFlagsPayloadAfterSecretDefine(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-config-preview-secret-line-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        mkdir($root, 0777, true);
        file_put_contents($root . '/wp-config.php', $this->wpConfigFixture([
            "define('AUTH_KEY', 'secret-value'); eval(\$payload);\n",
            "define('SECURE_AUTH_KEY', 'secret-value');\n",
        ]));
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $result = $remediation->previewProtectedConfigCleanup('wp-config.php');

            self::assertTrue($result['ok']);
            self::assertSame(1, $result['candidate_count']);
            self::assertSame('Dynamic PHP execution', $result['candidates'][0]['reason']);
            self::assertStringContainsString('[redacted]', $result['candidates'][0]['snippet']);
        } finally {
            $this->removePath($base);
        }
    }

    public function testCleanupProtectedConfigBacksUpRemovesSelectedLinesAndRechecksClean(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-config-cleanup-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        mkdir($root, 0777, true);
        file_put_contents($root . '/wp-config.php', $this->wpConfigFixture([
            "\$payload = base64_decode('ZXZpbA==');\n",
            "eval(\$payload);\n",
        ]));
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $preview = $remediation->previewProtectedConfigCleanup('wp-config.php');
            $lines = array_map(static function (array $candidate): int {
                return (int) $candidate['line'];
            }, $preview['candidates']);

            $result = $remediation->cleanupProtectedConfig('wp-config.php', $lines, 19);
            $cleaned = (string) file_get_contents($root . '/wp-config.php');

            self::assertTrue($result['ok']);
            self::assertSame(2, $result['removed_count']);
            self::assertSame('clean', $result['recheck']['status']);
            self::assertIsString($result['backup_path']);
            self::assertFileExists($result['backup_path']);
            self::assertStringNotContainsString('base64_decode', $cleaned);
            self::assertStringNotContainsString('eval(', $cleaned);
            self::assertStringContainsString('wp-settings.php', $cleaned);
            self::assertSame([[], ['wp-config.php']], $repository->resolvedInspected[0]);
        } finally {
            $this->removePath($base);
        }
    }

    public function testCleanupProtectedConfigRejectsNonCandidateLines(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-config-cleanup-reject-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        mkdir($root, 0777, true);
        file_put_contents($root . '/wp-config.php', $this->wpConfigFixture(["// normal comment\n"]));
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $result = $remediation->cleanupProtectedConfig('wp-config.php', [2], 19);

            self::assertFalse($result['ok']);
            self::assertSame([], $repository->resolvedInspected);
        } finally {
            $this->removePath($base);
        }
    }

    public function testCleanupProtectedConfigRefusesBootstrapBreakingRemoval(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-config-cleanup-boot-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storage = $base . '/storage';
        mkdir($root, 0777, true);
        file_put_contents($root . '/wp-config.php', $this->wpConfigFixture([
            "eval('bad'); require_once ABSPATH . 'wp-settings.php';\n",
        ], false));
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage($storage), $root);

        try {
            $preview = $remediation->previewProtectedConfigCleanup('wp-config.php');
            $line = (int) $preview['candidates'][0]['line'];
            $result = $remediation->cleanupProtectedConfig('wp-config.php', [$line], 19);

            self::assertFalse($result['ok']);
            self::assertStringContainsString('refused', $result['message']);
            self::assertSame([], $repository->resolvedInspected);
        } finally {
            $this->removePath($base);
        }
    }

    public function testRemoveIgnoreRejectsEmptyValue(): void
    {
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage(sys_get_temp_dir() . '/shieldx-ignore-test'), sys_get_temp_dir());

        $result = $remediation->removeIgnore('path', '');

        self::assertFalse($result['ok']);
        self::assertSame([], $repository->removed);
    }

    public function testRemoveIgnoreDelegatesPathAndRuleRemoval(): void
    {
        $repository = new ScannerRemediationFakeRepository();
        $remediation = new ScannerRemediation($repository, new FileStorage(sys_get_temp_dir() . '/shieldx-ignore-test'), sys_get_temp_dir());

        $path = $remediation->removeIgnore('path', 'wp-content/debug.log', 7);
        $rule = $remediation->removeIgnore('rule', 'SX-FILE-001', 8);

        self::assertTrue($path['ok']);
        self::assertTrue($rule['ok']);
        self::assertSame([
            ['path', 'wp-content/debug.log', 7],
            ['rule', 'SX-FILE-001', 8],
        ], $repository->removed);
    }

    public function testQuarantineHistoryRecordsBlockedAndSuccessfulRestoreAttempts(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-quarantine-history-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storagePath = $base . '/storage';
        mkdir($root . '/wp-content/uploads', 0777, true);
        file_put_contents($root . '/wp-content/uploads/shell.php', "<?php eval(\$_GET['x']);\n");

        $repository = new ScannerRemediationFakeRepository();
        $repository->issues['sx_history'] = [
            'threat_id' => 'sx_history',
            'rule_id' => 'SX-FILE-001',
            'type' => 'malware_signature',
            'severity' => 'high',
            'description' => 'Suspicious file',
            'affected_path' => 'wp-content/uploads/shell.php',
        ];
        $remediation = new ScannerRemediation($repository, new FileStorage($storagePath), $root);

        try {
            $quarantined = $remediation->quarantine('sx_history', 21);
            self::assertTrue($quarantined['ok']);
            self::assertFileDoesNotExist($root . '/wp-content/uploads/shell.php');

            file_put_contents($root . '/wp-content/uploads/shell.php', "<?php // replacement\n");
            $blocked = $remediation->restore('sx_history', 22);
            self::assertFalse($blocked['ok']);

            unlink($root . '/wp-content/uploads/shell.php');
            $restored = $remediation->restore('sx_history', 23);
            self::assertTrue($restored['ok']);
            self::assertFileExists($root . '/wp-content/uploads/shell.php');

            $history = $remediation->quarantineHistoryForPath('wp-content/uploads/shell.php', 5);
            self::assertCount(1, $history);
            self::assertSame('restored', $history[0]['status']);
            self::assertSame('restored', $history[0]['last_event']);
            $events = array_map(static function (array $event): string {
                return (string) ($event['event'] ?? '');
            }, $history[0]['history']);
            self::assertSame(['quarantined', 'restore_blocked', 'restored'], $events);
        } finally {
            $this->removePath($base);
        }
    }

    /** The signature and the saved path of the file contain the private folder. */
    public function testQuarantineIsRestoredAfterTheAccountMoved(): void
    {
        $base = str_replace('\\', '/', (string) realpath(sys_get_temp_dir())) . '/shieldx-quarantine-move-' . bin2hex(random_bytes(4));
        mkdir($base . '/site/wp-content/uploads', 0777, true);
        $content = "<?php eval(\$_GET['x']);\n";
        file_put_contents($base . '/site/wp-content/uploads/shell.php', $content);
        $repository = new ScannerRemediationFakeRepository();
        $repository->issues['sx_moved'] = [
            'threat_id' => 'sx_moved', 'rule_id' => 'SX-FILE-001', 'type' => 'malware_signature', 'severity' => 'high',
            'description' => 'Suspicious file', 'affected_path' => 'wp-content/uploads/shell.php',
        ];

        try {
            self::assertTrue((new ScannerRemediation($repository, new FileStorage($base . '/storage'), $base . '/site'))->quarantine('sx_moved', 21)['ok']);
            rename($base, $base . '-new');
            $base .= '-new';
            $remediation = new ScannerRemediation($repository, new FileStorage($base . '/storage'), $base . '/site');
            $restored = $remediation->restore('sx_moved', 22);
            self::assertTrue($restored['ok'], $restored['message']);
            self::assertSame($content, file_get_contents($base . '/site/wp-content/uploads/shell.php'));
            self::assertSame([], glob($base . '/storage/quarantine/sx_moved/*.quarantine'));
        } finally {
            $this->removePath($base);
        }
    }

    public function testQuarantineRestoreRejectsTamperedMetadata(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-quarantine-tamper-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storagePath = $base . '/storage';
        mkdir($root . '/wp-content/uploads', 0777, true);
        file_put_contents($root . '/wp-content/uploads/shell.php', "<?php eval(\$_GET['x']);\n");

        $repository = new ScannerRemediationFakeRepository();
        $repository->issues['sx_tamper'] = [
            'threat_id' => 'sx_tamper',
            'rule_id' => 'SX-FILE-001',
            'type' => 'malware_signature',
            'severity' => 'high',
            'description' => 'Suspicious file',
            'affected_path' => 'wp-content/uploads/shell.php',
        ];
        $remediation = new ScannerRemediation($repository, new FileStorage($storagePath), $root);

        try {
            $quarantined = $remediation->quarantine('sx_tamper', 21);
            self::assertTrue($quarantined['ok']);

            $metadataPath = $storagePath . '/quarantine/sx_tamper/metadata.json';
            $metadata = json_decode((string) file_get_contents($metadataPath), true);
            self::assertIsArray($metadata);
            $metadata['original_path'] = 'wp-content/uploads/other.php';
            file_put_contents($metadataPath, json_encode($metadata, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");

            $restored = $remediation->restore('sx_tamper', 22);

            self::assertFalse($restored['ok']);
            self::assertFileDoesNotExist($root . '/wp-content/uploads/shell.php');
            self::assertFileDoesNotExist($root . '/wp-content/uploads/other.php');
        } finally {
            $this->removePath($base);
        }
    }

    public function testQuarantineRestoreRejectsTamperedQuarantineFileHash(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-quarantine-hash-' . bin2hex(random_bytes(4));
        $root = $base . '/site';
        $storagePath = $base . '/storage';
        mkdir($root . '/wp-content/uploads', 0777, true);
        file_put_contents($root . '/wp-content/uploads/shell.php', "<?php eval(\$_GET['x']);\n");

        $repository = new ScannerRemediationFakeRepository();
        $repository->issues['sx_hash'] = [
            'threat_id' => 'sx_hash',
            'rule_id' => 'SX-FILE-001',
            'type' => 'malware_signature',
            'severity' => 'high',
            'description' => 'Suspicious file',
            'affected_path' => 'wp-content/uploads/shell.php',
        ];
        $remediation = new ScannerRemediation($repository, new FileStorage($storagePath), $root);

        try {
            $quarantined = $remediation->quarantine('sx_hash', 21);
            self::assertTrue($quarantined['ok']);

            $metadataPath = $storagePath . '/quarantine/sx_hash/metadata.json';
            $metadata = json_decode((string) file_get_contents($metadataPath), true);
            self::assertIsArray($metadata);
            $quarantinedPath = (string) ($metadata['quarantined_path'] ?? '');
            self::assertFileExists($quarantinedPath);
            file_put_contents($quarantinedPath, "<?php // tampered while quarantined\n");

            $restored = $remediation->restore('sx_hash', 22);

            self::assertFalse($restored['ok']);
            self::assertFileDoesNotExist($root . '/wp-content/uploads/shell.php');
            self::assertFileExists($quarantinedPath);
            $history = $remediation->quarantineHistoryForPath('wp-content/uploads/shell.php', 5);
            self::assertSame('restore_failed', $history[0]['last_event']);
        } finally {
            $this->removePath($base);
        }
    }

    /** @return array{0:string,1:ScannerFindingsRepository,2:ScannerRemediation} */
    private function findingsSite(): array
    {
        $base = sys_get_temp_dir() . '/shieldx-findings-' . bin2hex(random_bytes(4));
        mkdir($base . '/site/wp-content/uploads', 0777, true);
        mkdir($base . '/site/wp-content/plugins/example', 0777, true);
        $repository = new ScannerFindingsRepository();

        return [$base, $repository, new ScannerRemediation($repository, new FileStorage($base . '/storage'), $base . '/site')];
    }

    public function testIssue1367TrustKeepsTheRulesVersionOnlyForContentThatWasInspected(): void
    {
        $options = $GLOBALS['shieldx_test_options'] ?? [];
        $GLOBALS['shieldx_test_options']['shieldx_restore_point_settings'] = ['enabled' => false];
        [$base, $repository, $remediation] = $this->findingsSite();
        $path = 'wp-content/plugins/example/file.php';
        $version = \ShieldX\Scanner\ScanRuleEngine::ENGINE_VERSION;
        file_put_contents($base . '/site/' . $path, '<?php eval(base64_decode($_POST["x"]));');
        $hash = (string) hash_file('sha256', $base . '/site/' . $path);
        $finding = ['threat_id' => 'sx-1', 'rule_id' => 'SX-SCAN-MALWARE-001', 'status' => 'active', 'affected_path' => $path];
        try {
            foreach ([
                [$hash, $version, $version, 'the scan read this content'],
                [str_repeat('b', 64), $version, '', 'the scan read other content'],
                ['', $version, '', 'the inspected content is unknown'],
                [$hash, '', '', 'the scan did not finish this file'],
            ] as [$found, $saved, $expected, $reason]) {
                $repository->issues = ['sx-1' => $finding + ['content_hash' => $found]];
                $repository->files = [$path => ['file_hash' => str_repeat('a', 64), 'file_size' => 1, 'engine_version' => $saved]];
                $result = $remediation->trustCurrentFiles([$path], 7, 'shieldx_confirm_shadow_session', 'valid-scanner-nonce', false, [$path => $hash]);
                self::assertTrue($result['ok'], $reason);
                self::assertSame($hash, $repository->files[$path]['file_hash'], $reason);
                self::assertSame($expected, $repository->files[$path]['engine_version'], $reason);
            }
            $repository->issues = ['sx-1' => $finding + ['content_hash' => $hash]];
            self::assertTrue($remediation->trustCurrentFile($path, 7, 'shieldx_trust_scanner_file', 'valid-scanner-nonce', $hash)['ok']);
            self::assertSame($version, $repository->files[$path]['engine_version'], 'The recheck reads the whole file with the current rules.');
        } finally {
            $GLOBALS['shieldx_test_options'] = $options;
            $this->removePath($base);
        }
    }

    public function testIssue1306RecheckFindsTheSameMalwareAsTheScan(): void
    {
        [$base, $repository, $remediation] = $this->findingsSite();
        $shell = '<?php @eval(base64_decode($_POST["x"])); system($_GET["c"]);';
        try {
            foreach (['a.php7', 'pic.ico', 'n.txt', 'ctl.php'] as $name) {
                $path = 'wp-content/uploads/' . $name;
                file_put_contents($base . '/site/' . $path, $shell);
                $result = $remediation->recheckFile($path);
                self::assertSame('remaining', $result['status'], $name);
                self::assertContains('SX-SCAN-MALWARE-002', array_column($result['issues'], 'rule_id'), $name);
                self::assertNotEmpty($repository->open($path), $name);
            }
            file_put_contents($base . '/site/wp-content/uploads/clean.txt', 'Opening hours');
            self::assertSame('clean', $remediation->recheckFile('wp-content/uploads/clean.txt')['status']);
        } finally {
            $this->removePath($base);
        }
    }

    public function testIssue1362RecheckAcceptsOnlyCleanChangesInTheCacheFolder(): void
    {
        [$base, $repository, $remediation] = $this->findingsSite();
        $path = 'wp-content/cache/page.php';
        $known = hash('sha256', '<?php return 1;');
        mkdir($base . '/site/wp-content/cache');
        try {
            foreach (['<?php return 2;' => 'clean', '<?php eval(base64_decode($_POST["x"]));' => 'remaining'] as $contents => $status) {
                $repository->files = [$path => ['file_hash' => $known, 'file_size' => 15]];
                file_put_contents($base . '/site/' . $path, $contents);
                $result = $remediation->recheckFile($path);
                self::assertSame($status, $result['status']);
                self::assertSame($status === 'remaining', in_array('SX-SCAN-INTEGRITY-001', array_column($result['issues'], 'rule_id'), true));
                self::assertSame($status === 'clean' ? hash('sha256', $contents) : $known, $repository->files[$path]['file_hash']);
            }
        } finally {
            $this->removePath($base);
        }
    }

    public function testIssue1312RecheckDoesNotAcceptAChangeThatNobodyTrusted(): void
    {
        [$base, $repository, $remediation] = $this->findingsSite();
        $path = 'wp-content/plugins/example/ok.php';
        $known = hash('sha256', '<?php echo 1;');
        try {
            file_put_contents($base . '/site/' . $path, '<?php echo 1; include "/tmp/x.dat";');
            $repository->files[$path] = ['file_hash' => $known, 'file_size' => 13];
            foreach ([1, 2] as $attempt) {
                $result = $remediation->recheckFile($path);
                self::assertSame('remaining', $result['status']);
                self::assertContains('SX-SCAN-INTEGRITY-001', array_column($result['issues'], 'rule_id'));
                self::assertSame($known, $repository->files[$path]['file_hash']);
                self::assertCount(1, $repository->open($path));
            }

            self::assertTrue($remediation->trustCurrentFile($path, 3)['ok']);
            self::assertSame(hash_file('sha256', $base . '/site/' . $path), $repository->files[$path]['file_hash']);
            self::assertSame([], $repository->open($path));
            self::assertSame('clean', $remediation->recheckFile($path)['status'], 'An unchanged trusted file must stay clean.');
        } finally {
            $this->removePath($base);
        }
    }

    public function testIssue1311RecheckClosesFindingsOnlyWhenTheFileIsCertainlyGone(): void
    {
        [$base, $repository, $remediation] = $this->findingsSite();
        $gone = 'wp-content/plugins/example/gone.php';
        $upload = 'wp-content/uploads/2026/shell.php';
        $repository->issues = [
            'sx-1' => ['threat_id' => 'sx-1', 'rule_id' => 'SX-SCAN-MALWARE-001', 'status' => 'active', 'affected_path' => $gone],
            'sx-2' => ['threat_id' => 'sx-2', 'rule_id' => 'SX-SCAN-MALWARE-002', 'status' => 'quarantined', 'affected_path' => $gone],
            'sx-3' => ['threat_id' => 'sx-3', 'rule_id' => 'SX-SCAN-MALWARE-001', 'status' => 'active', 'affected_path' => $upload],
        ];
        try {
            file_put_contents($base . '/site/wp-content/plugins/example/other.php', '<?php');
            self::assertSame('missing', $remediation->recheckFile($gone)['status']);
            self::assertSame('resolved', $repository->issues['sx-1']['status']);
            self::assertSame('quarantined', $repository->issues['sx-2']['status']);

            // An empty uploads folder is what an unmounted drive looks like.
            $result = $remediation->recheckFile($upload);
            self::assertFalse($result['ok']);
            self::assertSame('unavailable', $result['status']);
            self::assertSame('active', $repository->issues['sx-3']['status']);

            file_put_contents($base . '/site/wp-content/uploads/photo.jpg', 'x');
            self::assertSame('missing', $remediation->recheckFile($upload)['status']);
            self::assertSame('resolved', $repository->issues['sx-3']['status']);
        } finally {
            $this->removePath($base);
        }
    }

    public function testIssue1313OddFileNamesCanBeRecheckedQuarantinedAndRestored(): void
    {
        $shell = '<?php @eval(base64_decode($_POST["x"])); system($_GET["c"]);';
        foreach (["caf\xe9.php" => 'caf{xE9}.php', "nl\nx.php" => 'nl{x0A}x.php', 'plain.php' => 'plain.php'] as $name => $stored) {
            [$base, $repository, $remediation] = $this->findingsSite();
            $file = $base . '/site/wp-content/uploads/' . $name;
            $path = 'wp-content/uploads/' . $stored;
            try {
                file_put_contents($file, $shell);
                self::assertTrue($remediation->hasExistingFile($path), $stored);
                self::assertSame('remaining', $remediation->recheckFile($path)['status'], $stored);
                $ids = array_keys($repository->open($path));
                self::assertGreaterThan(1, count($ids));

                self::assertTrue($remediation->quarantine($ids[0], 4)['ok'], $stored);
                self::assertFileDoesNotExist($file);
                self::assertSame([], $repository->open($path), 'Every finding of a quarantined file must close with it.');

                self::assertTrue($remediation->restore($ids[1], 4)['ok'], 'Any finding of the file must be able to restore it.');
                self::assertSame($shell, file_get_contents($file));
                self::assertSame('active', $repository->issues[$ids[1]]['status']);
            } finally {
                $this->removePath($base);
            }
        }
    }

    private function removePath(string $path): void
    {
        if (!file_exists($path)) {
            return;
        }

        if (is_file($path) || is_link($path)) {
            @unlink($path);
            return;
        }

        $items = scandir($path);
        if (!is_array($items)) {
            return;
        }

        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }

            $this->removePath($path . DIRECTORY_SEPARATOR . $item);
        }

        @rmdir($path);
    }

    /**
     * @param array<int,string> $extraLines
     */
    private function wpConfigFixture(array $extraLines, bool $appendBootstrap = true): string
    {
        $lines = [
            "<?php\n",
            "define('DB_NAME', 'shieldx');\n",
            "define('DB_USER', 'shieldx');\n",
            "define('DB_PASSWORD', 'shieldx');\n",
            "define('DB_HOST', 'db');\n",
            "if (!defined('ABSPATH')) {\n",
            "    define('ABSPATH', __DIR__ . '/');\n",
            "}\n",
        ];

        foreach ($extraLines as $line) {
            $lines[] = $line;
        }

        if ($appendBootstrap) {
            $lines[] = "require_once ABSPATH . 'wp-settings.php';\n";
        }

        return implode('', $lines);
    }
}

final class ScannerRemediationFakeRepository extends ScanRepository
{
    /** @var array<int,array{0:string,1:string,2:int}> */
    public $removed = [];

    /** @var array<string,array<string,mixed>> */
    public $issues = [];

    /** @var array<int,array{0:string,1:string,2:int}> */
    public $marked = [];

    /** @var array<int,array<string,mixed>> */
    public $baselines = [];

    /** @var array<int,array{0:string,1:string,2:int}> */
    public $markedPaths = [];

    /** @var array<int,array<string,mixed>> */
    public $upserts = [];

    /** @var array<int,array{0:array<int,string>,1:array<int,string>}> */
    public $resolvedInspected = [];

    /**
     * @return array<string,mixed>|null
     */
    public function issueByThreatId(string $threatId): ?array
    {
        return $this->issues[$threatId] ?? null;
    }

    public function markIssueStatus(string $threatId, string $status, int $userId = 0): bool
    {
        $this->marked[] = [$threatId, $status, $userId];

        return true;
    }

    public function recordFileBaseline(array $file): void
    {
        $this->baselines[] = $file;
    }

    public function upsertIssue(array $issue): void
    {
        $this->upserts[] = $issue;
    }

    public function resolveScannerIssuesForInspectedPaths(array $activeThreatIds, array $inspectedPaths): void
    {
        $this->resolvedInspected[] = [$activeThreatIds, $inspectedPaths];
    }

    public function markScannerIssuesForPath(string $path, string $status, int $userId = 0): bool
    {
        $this->markedPaths[] = [$path, $status, $userId];

        return true;
    }

    public function removeIgnoredItem(string $type, string $value, int $userId = 0): bool
    {
        $this->removed[] = [$type === 'rule' ? 'rule' : 'path', $value, $userId];

        return true;
    }
}

/** Keeps findings and baselines by their state, like the database does. */
final class ScannerFindingsRepository extends ScanRepository
{
    /** @var array<string,array<string,mixed>> */
    public $issues = [];

    /** @var array<string,array<string,mixed>> */
    public $files = [];

    /** @return array<string,array<string,mixed>> */
    public function open(string $path): array
    {
        return array_filter($this->issues, static function (array $issue) use ($path): bool {
            return $issue['affected_path'] === $path && $issue['status'] === 'active';
        });
    }

    public function issueByThreatId(string $threatId): ?array
    {
        return $this->issues[$threatId] ?? null;
    }

    public function issuesForPath(string $path, int $limit = 10): array
    {
        return array_values($this->open($path));
    }

    public function activeIssueCountForPath(string $path): int
    {
        return count($this->open($path));
    }

    public function upsertIssue(array $issue): void
    {
        $this->issues[$issue['threat_id']] = ['status' => 'active'] + $issue;
    }

    public function markIssueStatus(string $threatId, string $status, int $userId = 0): bool
    {
        $this->issues[$threatId]['status'] = $status;

        return true;
    }

    public function markScannerIssuesForPath(string $path, string $status, int $userId = 0): bool
    {
        foreach (array_keys($this->open($path)) as $id) {
            $this->issues[$id]['status'] = $status;
        }

        return true;
    }

    public function quarantineOtherFileIssues(string $path, string $threatId, int $userId = 0): array
    {
        $ids = array_values(array_diff(array_keys($this->open($path)), [$threatId]));
        $this->markScannerIssuesForPath($path, 'quarantined');

        return $ids;
    }

    public function fileRecord(string $path): ?array
    {
        return $this->files[$path] ?? null;
    }

    public function recordFileBaseline(array $file): void
    {
        $engine = (string) ($file['engine_version'] ?? '');
        $known = $this->files[$file['path']] ?? [];
        $engine = $engine === '' && ($known['file_hash'] ?? '') === $file['hash'] ? (string) ($known['engine_version'] ?? '') : $engine;
        $this->files[$file['path']] = ['file_hash' => $file['hash'], 'file_size' => $file['size'] ?? 0, 'engine_version' => $engine];
    }

    public function resolveScannerIssuesForInspectedPaths(array $activeThreatIds, array $inspectedPaths): void
    {
        foreach ($this->issues as $id => $issue) {
            if ($issue['status'] === 'active' && in_array($issue['affected_path'], $inspectedPaths, true) && !in_array($id, $activeThreatIds, true)) {
                $this->issues[$id]['status'] = 'resolved';
            }
        }
    }
}
