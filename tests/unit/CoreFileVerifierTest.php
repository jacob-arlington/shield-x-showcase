<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Scanner\CoreFileVerifier;
use ShieldX\Storage\FileStorage;

final class CoreFileVerifierTest extends TestCase
{
    /** @var string */
    private $rootDir;

    /** @var string */
    private $storageDir;

    /** @var string */
    private $cleanDir;

    protected function setUp(): void
    {
        $base = sys_get_temp_dir() . '/shieldx-core-verify-test-' . bin2hex(random_bytes(6));
        $this->rootDir = $base . '/site';
        $this->storageDir = $base . '/storage';
        $this->cleanDir = $base . '/clean';

        mkdir($this->rootDir . '/wp-includes', 0777, true);
        mkdir($this->rootDir . '/wp-admin/includes', 0777, true);
        mkdir($this->rootDir . '/wp-content/plugins/example', 0777, true);
        mkdir($this->cleanDir . '/wp-includes', 0777, true);
        mkdir($this->cleanDir . '/wp-admin/includes', 0777, true);

        file_put_contents($this->cleanDir . '/wp-includes/version.php', "<?php\n\$wp_version = '6.8.2';\n");
        $GLOBALS['shieldx_test_current_user_can'] = true;
        $GLOBALS['shieldx_test_valid_nonces']['shieldx_restore_core_file'] = 'core-restore-ok';
        $_POST['_wpnonce'] = 'core-restore-ok';
        $_REQUEST['_wpnonce'] = 'core-restore-ok';
    }

    protected function tearDown(): void
    {
        $this->removePath(dirname($this->rootDir));
        unset($GLOBALS['shieldx_test_current_user_can'], $GLOBALS['shieldx_test_valid_nonces']);
        unset($GLOBALS['shieldx_test_locale'], $GLOBALS['wp_local_package']);
        unset($_POST['_wpnonce'], $_REQUEST['_wpnonce']);
    }

    public function testStateUsesPreparedCleanSource(): void
    {
        $verifier = $this->verifier();
        $state = $verifier->state();

        self::assertTrue($state['prepared']);
        self::assertSame('6.8.2', $state['version']);
        self::assertSame('https://wordpress.org/wordpress-6.8.2.zip', $state['archive_url']);
    }

    public function testLocalizedCoreArchiveUsesLocaleReleasePackage(): void
    {
        // Only localized packages set this. The site language does not say which package is installed.
        $GLOBALS['shieldx_test_locale'] = 'de_DE';
        self::assertSame('https://wordpress.org/wordpress-6.8.2.zip', $this->verifier()->archiveUrl());
        $GLOBALS['wp_local_package'] = 'de_DE';

        self::assertSame(
            'https://downloads.wordpress.org/release/de_DE/wordpress-6.8.2.zip',
            $this->verifier()->archiveUrl()
        );
    }

    /** Serve one English package. Any other language has none, as on WordPress.org. */
    private function stubReleaseDownloads(): void
    {
        if (!class_exists('\ZipArchive')) {
            self::markTestSkipped('ZipArchive extension is required for core archive tests.');
        }
        $GLOBALS['shieldx_core_http'] = [];
        $GLOBALS['shieldx_core_status'] = 200;
        eval('function wp_remote_get($url, $args = []) {
            $GLOBALS["shieldx_core_http"][] = $url;
            $files = ["wp-includes/version.php" => "<?php\n"];
            for ($i = 0; $i < 60; ++$i) { $files["wp-includes/f$i.php"] = "<?php // $i\n"; }
            if (strpos($url, "/checksums/") !== false) {
                return ["response" => ["code" => 200], "body" => json_encode(["checksums" => strpos($url, "locale=en_US") ? array_map("md5", $files) : false])];
            }
            if (strpos($url, "/release/") !== false) { return ["response" => ["code" => 404], "body" => ""]; }
            if ($GLOBALS["shieldx_core_status"] !== 200) { return ["response" => ["code" => $GLOBALS["shieldx_core_status"]], "body" => ""]; }
            $zip = new \ZipArchive();
            $zip->open($args["filename"], \ZipArchive::CREATE | \ZipArchive::OVERWRITE);
            foreach ($files as $name => $text) { $zip->addFromString("wordpress/" . $name, $text); }
            $zip->close();
            return ["response" => ["code" => 200], "body" => ""];
        }');
        file_put_contents($this->rootDir . '/wp-includes/f1.php', "<?php // 1\n");
        file_put_contents($this->rootDir . '/wp-includes/f2.php', "<?php // changed\n");
    }

    private function downloadingVerifier(): CoreFileVerifier
    {
        return new CoreFileVerifier(new FileStorage($this->storageDir), $this->rootDir, '6.8.3');
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testIssue1292LanguageWithoutItsOwnPackageUsesTheEnglishFiles(): void
    {
        $this->stubReleaseDownloads();
        $GLOBALS['wp_local_package'] = 'uk';
        $verifier = $this->downloadingVerifier();
        self::assertStringEndsWith('/core-hashes-uk.json', $verifier->state()['hash_manifest']);
        mkdir(dirname($verifier->state()['hash_manifest']), 0777, true);
        $old = dirname($verifier->state()['hash_manifest']) . '/core-hashes.json';
        file_put_contents($old, '{}');

        self::assertTrue($verifier->isOfficialCoreMatch('wp-includes/f1.php'));
        self::assertFalse($verifier->isOfficialCoreMatch('wp-includes/f2.php'));
        self::assertFileDoesNotExist($old);
        $requests = count($GLOBALS['shieldx_core_http']);
        self::assertSame(3, $requests);

        $again = $this->downloadingVerifier();
        self::assertTrue($again->isOfficialCoreMatch('wp-includes/f1.php'));
        self::assertSame('https://wordpress.org/wordpress-6.8.3.zip', $again->state()['archive_url']);
        self::assertCount($requests, $GLOBALS['shieldx_core_http'], 'The saved hashes must be reused.');

        // The timeout-safe refresh uses the same fallback in separate requests.
        $job = $again->startProgressivePrepare(true);
        for ($i = 0; $i < 10 && ($job['status'] ?? '') === 'running'; ++$i) {
            $job = $this->downloadingVerifier()->runProgressivePrepareBatch($job['job_id']);
        }
        self::assertSame('completed', $job['status'], (string) ($job['message'] ?? ''));
        self::assertTrue($this->downloadingVerifier()->state()['prepared']);

        // Hashes saved for one language are never used for another.
        $GLOBALS['wp_local_package'] = 'de_DE';
        self::assertFalse($this->downloadingVerifier()->state()['prepared']);
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testIssue1292InstalledPackageLanguageWinsAndOtherErrorsDoNotFallBack(): void
    {
        $this->stubReleaseDownloads();
        $GLOBALS['shieldx_test_locale'] = 'uk';
        $GLOBALS['wp_local_package'] = 'de_DE';
        self::assertStringContainsString('/release/de_DE/', $this->downloadingVerifier()->archiveUrl());
        $GLOBALS['wp_local_package'] = 'en_US';
        self::assertSame('https://wordpress.org/wordpress-6.8.3.zip', $this->downloadingVerifier()->archiveUrl());

        $GLOBALS['shieldx_core_status'] = 503;
        $verifier = $this->downloadingVerifier();
        foreach ([1, 2] as $attempt) {
            try {
                $verifier->isOfficialCoreMatch('wp-includes/f1.php');
                self::fail('An unavailable download must not look like a match.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('unexpected status', $error->getMessage());
            }
        }
        self::assertCount(1, $GLOBALS['shieldx_core_http'], 'One scan must not repeat a failed download for each file.');

        // A new background scan waits for the retry timer instead of using up its own attempts.
        if (!function_exists('wp_doing_cron')) {
            eval('function wp_doing_cron() { return !empty($GLOBALS["shieldx_core_cron"]); }');
        }
        $GLOBALS['shieldx_core_cron'] = true;
        self::assertTrue($this->downloadingVerifier()->needsDownload('wp-includes/f1.php'));
        try {
            $this->downloadingVerifier()->prepareRelease();
            self::fail('The download must fail.');
        } catch (\RuntimeException $error) {
            self::assertFalse($this->downloadingVerifier()->needsDownload('wp-includes/f1.php'));
        }
        $GLOBALS['shieldx_test_transients'] = [];
        self::assertTrue($this->downloadingVerifier()->needsDownload('wp-includes/f1.php'));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testIssue1297OnlyCronAndPermittedUsersMayPrepareOfficialHashes(): void
    {
        $this->stubReleaseDownloads();
        if (!function_exists('wp_doing_cron')) {
            eval('function wp_doing_cron() { return !empty($GLOBALS["shieldx_core_cron"]); }');
        }
        $GLOBALS['shieldx_test_current_user_can'] = false;
        try {
            $this->downloadingVerifier()->isOfficialCoreMatch('wp-includes/f1.php');
            self::fail('A page request without permission must not prepare hashes.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('permission', $error->getMessage());
        }
        self::assertSame([], $GLOBALS['shieldx_core_http']);

        $GLOBALS['shieldx_core_cron'] = true;
        self::assertTrue($this->downloadingVerifier()->isOfficialCoreMatch('wp-includes/f1.php'));
        self::assertFalse($this->downloadingVerifier()->isOfficialCoreMatch('wp-includes/f2.php'));
        $this->expectExceptionMessage('permission');
        $this->downloadingVerifier()->startProgressivePrepare();
    }

    public function testCompareDetectsChangedCoreFile(): void
    {
        file_put_contents($this->rootDir . '/wp-includes/version.php', "<?php\n\$wp_version = 'modified';\n");

        $compare = $this->verifier()->compareFile('wp-includes/version.php');

        self::assertTrue($compare['eligible']);
        self::assertTrue($compare['local_exists']);
        self::assertTrue($compare['clean_exists']);
        self::assertFalse($compare['matches']);
        self::assertSame(2, $compare['first_changed_line']);
        self::assertNotSame($compare['local_hash'], $compare['clean_hash']);
    }

    public function testCompareUsesWindowedSideBySideTextForLargeCoreFile(): void
    {
        $longLine = '// ' . str_repeat('core user api line ', 40);
        $body = "<?php\n" . $longLine . "\n" . str_repeat("// core user api line\n", 9000);
        file_put_contents($this->rootDir . '/wp-includes/user.php', $body);
        file_put_contents($this->cleanDir . '/wp-includes/user.php', $body);

        $compare = $this->verifier()->compareFile('wp-includes/user.php');

        self::assertTrue($compare['matches']);
        self::assertTrue($compare['text_comparable']);
        self::assertNotEmpty($compare['local_excerpt']);
        self::assertNotEmpty($compare['clean_excerpt']);
        self::assertSame($compare['local_excerpt'], $compare['clean_excerpt']);
        self::assertSame(500, count($compare['local_excerpt']));
        self::assertSame(500, count($compare['clean_excerpt']));
        self::assertSame(strlen($longLine), strlen($compare['local_excerpt'][1]['text']));
        self::assertTrue($compare['excerpt_windowed']);
        self::assertGreaterThan(9000, $compare['local_line_count']);
        self::assertGreaterThan(9000, $compare['clean_line_count']);
    }

    public function testOfficialHashesBuildManifestAndMatchInstalledCoreFile(): void
    {
        $body = "<?php\nfunction shieldx_test_core_user_marker() { return 'official'; }\n";
        file_put_contents($this->rootDir . '/wp-includes/user.php', $body);
        file_put_contents($this->cleanDir . '/wp-includes/user.php', $body);

        $verifier = $this->verifier();
        $hashes = $verifier->officialHashes();
        $state = $verifier->state();

        self::assertArrayHasKey('wp-includes/user.php', $hashes);
        self::assertSame((string) hash_file('sha256', $this->cleanDir . '/wp-includes/user.php'), $hashes['wp-includes/user.php']);
        self::assertTrue($verifier->isOfficialCoreMatch('wp-includes/user.php', (string) hash_file('sha256', $this->rootDir . '/wp-includes/user.php')));
        self::assertFileExists((string) $state['hash_manifest']);
        self::assertGreaterThanOrEqual(2, $state['hash_count']);
    }

    public function testCoreVerifierRetainsOnlyHashMetadataInPrivateStorage(): void
    {
        $state = $this->verifier()->state();
        $this->verifier()->officialHashes();

        self::assertFileExists((string) $state['hash_manifest']);
        self::assertFalse(is_dir($this->storageDir . '/cache/wordpress-core/6.8.2/extracted'));
        self::assertFileDoesNotExist($this->storageDir . '/cache/wordpress-core/6.8.2/wordpress-6.8.2.zip');
    }

    public function testOfficialHashesAreMemoizedWithinTheVerifierInstance(): void
    {
        $body = "<?php\nfunction shieldx_test_core_memo_marker() { return 'official'; }\n";
        file_put_contents($this->rootDir . '/wp-includes/memo.php', $body);
        file_put_contents($this->cleanDir . '/wp-includes/memo.php', $body);

        $verifier = $this->verifier();
        $hashes = $verifier->officialHashes();
        $state = $verifier->state();
        self::assertFileExists((string) $state['hash_manifest']);

        unlink((string) $state['hash_manifest']);
        unlink($this->cleanDir . '/wp-includes/memo.php');

        self::assertSame($hashes, $verifier->officialHashes());
        self::assertTrue($verifier->isOfficialCoreMatch('wp-includes/memo.php', (string) hash_file('sha256', $this->rootDir . '/wp-includes/memo.php')));
    }

    public function testTamperedCoreHashManifestIsRebuiltInsteadOfTrustingItsHashes(): void
    {
        $body = "<?php\nfunction shieldx_test_core_manifest_marker() { return 'official'; }\n";
        file_put_contents($this->rootDir . '/wp-includes/user.php', $body);
        file_put_contents($this->cleanDir . '/wp-includes/user.php', $body);
        $verifier = $this->verifier();
        $verifier->officialHashes();
        $state = $verifier->state();
        $manifest = json_decode((string) file_get_contents((string) $state['hash_manifest']), true);
        self::assertIsArray($manifest);

        file_put_contents($this->rootDir . '/wp-includes/user.php', "<?php\n// attacker replacement\n");
        $manifest['hashes']['wp-includes/user.php'] = (string) hash_file('sha256', $this->rootDir . '/wp-includes/user.php');
        file_put_contents((string) $state['hash_manifest'], (string) json_encode($manifest, JSON_PRETTY_PRINT) . "\n");

        self::assertFalse($this->verifier()->isOfficialCoreMatch('wp-includes/user.php'));
    }

    public function testReplaceCopiesOfficialCoreFileWithoutPersistingBackupCode(): void
    {
        file_put_contents($this->rootDir . '/wp-admin/includes/file.php', "<?php\n// suspicious\n");
        file_put_contents($this->cleanDir . '/wp-admin/includes/file.php', "<?php\n// clean\n");

        $result = $this->verifier()->replaceFile('wp-admin/includes/file.php');

        self::assertSame('wp-admin/includes/file.php', $result['path']);
        self::assertSame('', $result['backup_path']);
        self::assertFalse(is_dir($this->storageDir . '/restore/core-repair'));
        self::assertSame("<?php\n// clean\n", file_get_contents($this->rootDir . '/wp-admin/includes/file.php'));
    }

    public function testReplaceRequiresAdministratorNonceContext(): void
    {
        file_put_contents($this->rootDir . '/wp-admin/includes/file.php', "<?php\n// suspicious\n");
        file_put_contents($this->cleanDir . '/wp-admin/includes/file.php', "<?php\n// clean\n");
        unset($_POST['_wpnonce'], $_REQUEST['_wpnonce']);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Security check failed');

        $this->verifier()->replaceFile('wp-admin/includes/file.php');
    }

    public function testReplaceRejectsAStagedFileThatChangedAfterItsHashManifestWasBuilt(): void
    {
        file_put_contents($this->rootDir . '/wp-admin/includes/file.php', "<?php\n// suspicious\n");
        file_put_contents($this->cleanDir . '/wp-admin/includes/file.php', "<?php\n// clean\n");
        $verifier = $this->verifier();
        $verifier->officialHashes();
        file_put_contents($this->cleanDir . '/wp-admin/includes/file.php', "<?php\n// tampered\n");

        $this->expectException(\RuntimeException::class);
        try {
            $verifier->replaceFile('wp-admin/includes/file.php');
        } finally {
            self::assertSame("<?php\n// suspicious\n", file_get_contents($this->rootDir . '/wp-admin/includes/file.php'));
        }
    }

    public function testReplaceCanRestoreMissingCoreFile(): void
    {
        file_put_contents($this->cleanDir . '/wp-admin/includes/missing.php', "<?php\n// restored\n");

        $result = $this->verifier()->replaceFile('wp-admin/includes/missing.php');

        self::assertSame('wp-admin/includes/missing.php', $result['path']);
        self::assertSame('', $result['backup_path']);
        self::assertSame("<?php\n// restored\n", file_get_contents($this->rootDir . '/wp-admin/includes/missing.php'));
        self::assertSame('0644', substr(sprintf('%o', (int) fileperms($this->rootDir . '/wp-admin/includes/missing.php')), -4));
    }

    public function testPluginAndConfigFilesAreNotRestorableFromCorePackage(): void
    {
        $verifier = $this->verifier();

        self::assertFalse($verifier->isCorePath('wp-content/plugins/example/plugin.php'));
        self::assertFalse($verifier->isCorePath('wp-config.php'));

        $this->expectException(\InvalidArgumentException::class);
        $verifier->replaceFile('wp-content/plugins/example/plugin.php');
    }

    public function testTraversalPathIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->verifier()->compareFile('../wp-config.php');
    }

    public function testCoreArchiveExtractionRejectsTooManyEntries(): void
    {
        if (!class_exists('\ZipArchive')) {
            self::markTestSkipped('ZipArchive extension is required for core archive extraction tests.');
        }

        $verifier = $this->verifier();
        $workspaceMethod = new \ReflectionMethod(CoreFileVerifier::class, 'createTemporaryWorkspace');
        $extractMethod = new \ReflectionMethod(CoreFileVerifier::class, 'extractArchive');
        if (PHP_VERSION_ID < 80100) {
            $workspaceMethod->setAccessible(true);
            $extractMethod->setAccessible(true);
        }

        $workspace = (string) $workspaceMethod->invoke($verifier, 'core-release-test');
        $archive = $workspace . '/wordpress-too-many.zip';
        $destination = $workspace . '/extracted';
        mkdir($destination, 0777, true);

        $zip = new \ZipArchive();
        self::assertTrue($zip->open($archive, \ZipArchive::CREATE));
        for ($index = 0; $index < 10001; $index++) {
            $zip->addFromString('wordpress/file-' . $index . '.txt', '');
        }
        $zip->close();

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('too many files');

        $extractMethod->invoke($verifier, $archive, $destination);
    }

    private function verifier(): CoreFileVerifier
    {
        return new CoreFileVerifier(new FileStorage($this->storageDir), $this->rootDir, '6.8.2', 'https://wordpress.org', $this->cleanDir);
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
}
