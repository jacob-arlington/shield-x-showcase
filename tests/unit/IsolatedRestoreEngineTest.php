<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldXRecoveryRuntime\IsolatedRestoreEngine;

require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-recovery/templates/bin/isolated-restore-engine.php.tpl';

final class IsolatedRestoreEngineTest extends TestCase
{
    /** @var string */
    private $workspace;

    /** @var string */
    private $vault;

    /** @var string */
    private $siteRoot;

    /** @var string */
    private $secret;

    protected function setUp(): void
    {
        $this->workspace = sys_get_temp_dir() . '/shieldx-isolated-restore-' . bin2hex(random_bytes(6));
        $this->vault = $this->workspace . '/shieldx-recovery';
        // The configured WordPress document root is host-specific. It must not
        // be coupled to a host-specific directory name.
        $this->siteRoot = $this->workspace . '/tenant-document-root';
        $this->secret = bin2hex(random_bytes(32));
        mkdir($this->vault . '/snapshots', 0777, true);
        mkdir($this->siteRoot . '/wp-content/mu-plugins', 0777, true);
    }

    protected function tearDown(): void
    {
        $this->removePath($this->workspace);
    }

    public function testDefaultFileBatchUsesTheApprovedAdaptiveLimits(): void
    {
        $reflection = new \ReflectionClass(IsolatedRestoreEngine::class);

        self::assertSame(1000, $reflection->getConstant('FILE_BATCH'));
        self::assertSame(134217728, $reflection->getConstant('FILE_BATCH_MAX_BYTES'));
        self::assertSame(10.0, $reflection->getConstant('FILE_BATCH_TARGET_SECONDS'));
        self::assertSame(15.0, $reflection->getConstant('FILE_BATCH_HARD_SECONDS'));
    }

    public function testDatabaseBatchUsesPortableAdaptiveBounds(): void
    {
        $reflection = new \ReflectionClass(IsolatedRestoreEngine::class);
        self::assertSame(250, $reflection->getConstant('DATABASE_ROW_BATCH_MIN'));
        self::assertSame(1000, $reflection->getConstant('DATABASE_ROW_BATCH_MAX'));
        self::assertSame(2097152, $reflection->getConstant('DATABASE_ROW_BATCH_BYTES'));
        self::assertSame(8.0, $reflection->getConstant('DATABASE_BATCH_TARGET_SECONDS'));

        $method = new \ReflectionMethod(IsolatedRestoreEngine::class, 'nextDatabaseAdaptiveBatchSize');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $engine = $this->engine();
        self::assertSame(500, $method->invoke($engine, 250, 250, 1024, 0.1));
        self::assertSame(1000, $method->invoke($engine, 1000, 1000, 1024, 0.1));
        self::assertSame(250, $method->invoke($engine, 500, 500, 2097152, 0.1));
        self::assertSame(250, $method->invoke($engine, 500, 500, 1024, 2.0));
    }

    public function testDefaultFileBatchCheckpointsAfterOneThousandMetadataEntries(): void
    {
        $files = [];
        for ($index = 0; $index < 1001; $index++) {
            $files[] = [
                'relative_path' => 'wp-content/missing-' . $index . '.php',
                'source_path' => '',
                'existed' => false,
                'size' => 0,
                'hash' => '',
                'mode' => 0,
            ];
        }

        $start = $this->engine()->start($this->plan($files));
        self::assertTrue($start['ok']);
        $jobId = (string) $start['job_id'];

        $state = $this->engine()->step($jobId);
        $job = json_decode(
            (string) file_get_contents($this->vault . '/jobs/' . $jobId . '/job.json'),
            true
        );

        self::assertSame('preflight_files', $state['phase']);
        self::assertSame(1000, $job['cursor'] ?? null);
        self::assertSame(1000, $job['last_file_batch_files'] ?? null);
        self::assertLessThanOrEqual(15000, $job['last_file_batch_duration_ms'] ?? PHP_INT_MAX);
    }

    public function testFileBatchStopsBeforeExceedingTheCumulativeByteLimit(): void
    {
        $engine = $this->engine();
        $begin = new \ReflectionMethod(IsolatedRestoreEngine::class, 'beginFileBatch');
        $record = new \ReflectionMethod(IsolatedRestoreEngine::class, 'recordFileBatchEntry');
        $limited = new \ReflectionMethod(IsolatedRestoreEngine::class, 'fileBatchLimitReached');
        if (PHP_VERSION_ID < 80100) {
            $begin->setAccessible(true);
            $record->setAccessible(true);
            $limited->setAccessible(true);
        }

        $begin->invoke($engine);
        $record->invoke($engine, 134217727);

        self::assertFalse($limited->invoke($engine, 1));
        self::assertTrue($limited->invoke($engine, 2));
    }

    public function testRestoreResumesAcrossEngineRestartsAndFinalizes(): void
    {
        $target = $this->siteRoot . '/wp-content/example.txt';
        $source = $this->vault . '/snapshots/example.txt';
        file_put_contents($target, 'before');
        file_put_contents($source, 'after');

        $engine = $this->engine();
        $start = $engine->start($this->plan([
            $this->fileEntry('wp-content/example.txt', $source),
        ]));
        self::assertTrue($start['ok']);
        $jobId = (string) $start['job_id'];
        $job = json_decode(
            (string) file_get_contents($this->vault . '/jobs/' . $jobId . '/job.json'),
            true
        );
        self::assertSame('restore-base', $job['manifest_chain'][0]['restore_id'] ?? '');
        self::assertSame(['php', 'json'], $job['file_type_policy']['extensions'] ?? []);
        $session = $engine->exchangeBrowserToken($jobId, (string) $start['browser_token']);
        self::assertTrue($session['ok']);

        for ($iteration = 0; $iteration < 100; $iteration++) {
            $engine = $this->engine();
            $state = $engine->status($jobId);
            if ((string) ($state['phase'] ?? '') === 'health') {
                break;
            }
            self::assertTrue($state['ok'], (string) ($state['last_error'] ?? ''));
            $engine->step($jobId, 1);
        }

        $engine = $this->engine();
        $state = $engine->status($jobId);
        self::assertSame('health', $state['phase']);
        self::assertSame('after', (string) file_get_contents($target));
        self::assertFileExists($this->siteRoot . '/.maintenance');
        self::assertStringContainsString('HTTP_X_SHIELDX_RESTORE_HEALTH', (string) file_get_contents($this->siteRoot . '/.maintenance'));

        $healthToken = $engine->healthToken($jobId, (string) $session['session']);
        self::assertNotSame('', $healthToken);
        self::assertFalse($this->maintenanceEnabledForRequest('/wp-admin/', ''));
        self::assertFalse($this->maintenanceEnabledForRequest('/tenant/wp-admin/admin.php?page=shield-x-backup', ''));
        self::assertFalse($this->maintenanceEnabledForRequest('/wp-login.php?redirect_to=%2Fwp-admin%2F', ''));
        self::assertTrue($this->maintenanceEnabledForRequest('/shop/', ''));
        self::assertFalse($this->maintenanceEnabledForRequest('/shop/', $healthToken));
        $verified = $engine->confirmHealth($jobId, $healthToken);
        self::assertSame('awaiting_finalize', $verified['status']);

        $completed = $this->engine()->finalize($jobId);
        self::assertSame('completed', $completed['status']);
        self::assertSame(1, $completed['files_processed']);
        self::assertSame(1, $completed['files_total']);
        self::assertFalse($completed['rescue_available']);
        self::assertSame('http://127.0.0.1.invalid/', $completed['home_url']);
        self::assertSame(
            'http://127.0.0.1.invalid/wp-admin/admin.php?page=shield-x-backup#shieldx-restore-points',
            $completed['dashboard_url']
        );
        self::assertFileDoesNotExist($this->siteRoot . '/.maintenance');
        self::assertFileDoesNotExist($this->siteRoot . '/shieldx-restore-health-' . $jobId . '.php');
        self::assertDirectoryDoesNotExist($this->vault . '/jobs/' . $jobId . '/rescue');
    }

    public function testRestoreNeverChangesWordPressRootOrParentDirectoryPermissions(): void
    {
        $target = $this->siteRoot . '/wp-config.php';
        $source = $this->vault . '/snapshots/wp-config.php';
        file_put_contents($target, "<?php\n");
        file_put_contents($source, "<?php\n// restored\n");
        $siteParent = dirname($this->siteRoot);
        chmod($this->siteRoot, 0751);
        chmod($siteParent, 0751);

        $start = $this->engine()->start($this->plan([
            $this->fileEntry('wp-config.php', $source),
        ]));
        self::assertTrue($start['ok']);
        $this->advanceToPhase((string) $start['job_id'], 'health');

        self::assertSame(0751, fileperms($this->siteRoot) & 0777);
        self::assertSame(0751, fileperms($siteParent) & 0777);
    }

    public function testRestorePreservesExistingWordPressSubdirectoryPermissions(): void
    {
        $directory = $this->siteRoot . '/wp-content/tenant-uploads';
        $target = $directory . '/example.txt';
        $source = $this->vault . '/snapshots/tenant-example.txt';
        mkdir($directory, 0711, true);
        file_put_contents($target, 'before');
        file_put_contents($source, 'after');
        chmod($directory, 0711);

        $start = $this->engine()->start($this->plan([
            $this->fileEntry('wp-content/tenant-uploads/example.txt', $source),
        ]));
        self::assertTrue($start['ok']);
        $this->advanceToPhase((string) $start['job_id'], 'health');

        self::assertSame('after', (string) file_get_contents($target));
        self::assertSame(0711, fileperms($directory) & 0777);
    }

    public function testMatchingRestoreFileIsRecordedAsNoOpBeforeWritableTargetChecks(): void
    {
        $directory = $this->siteRoot . '/wp-content/system-managed';
        $target = $directory . '/unchanged.php';
        $source = $this->vault . '/snapshots/unchanged.php';
        mkdir($directory, 0755, true);
        file_put_contents($target, '<?php // unchanged');
        file_put_contents($source, '<?php // unchanged');

        $start = $this->engine()->start($this->plan([
            $this->fileEntry('wp-content/system-managed/unchanged.php', $source),
        ]));
        self::assertTrue($start['ok']);
        $jobId = (string) $start['job_id'];

        $this->engine()->step($jobId, 1);
        $job = json_decode(
            (string) file_get_contents($this->vault . '/jobs/' . $jobId . '/job.json'),
            true
        );

        self::assertTrue($job['files'][0]['skip_unchanged'] ?? false);
        $this->advanceToPhase($jobId, 'health');
        self::assertSame('<?php // unchanged', (string) file_get_contents($target));
        self::assertFileDoesNotExist($this->vault . '/jobs/' . $jobId . '/rescue/files/wp-content/system-managed/unchanged.php');

        $failed = $this->engine()->failHealthCheck($jobId);
        self::assertSame('failed', $failed['status']);
        $rolledBack = $this->engine()->rollback($jobId);
        self::assertSame('rolled_back', $rolledBack['status']);
        self::assertFileExists($target);
        self::assertSame('<?php // unchanged', (string) file_get_contents($target));

        unlink($target);
        $repairable = $this->engine()->status($jobId);
        self::assertTrue($repairable['can_repair_missing_unchanged']);
        self::assertSame(1, $repairable['missing_unchanged_files']);
        $repaired = $this->engine()->repairMissingUnchanged($jobId);
        self::assertFalse($repaired['can_repair_missing_unchanged']);
        self::assertSame(0, $repaired['missing_unchanged_files']);
        self::assertFileExists($target);
        self::assertSame('<?php // unchanged', (string) file_get_contents($target));
    }

    public function testMissingDeletionTargetIsRecordedAsNoOp(): void
    {
        $start = $this->engine()->start($this->plan([
            [
                'relative_path' => 'wp-content/already-missing.php',
                'source_path' => '',
                'existed' => false,
                'size' => 0,
                'hash' => '',
                'mode' => 0,
            ],
        ]));
        self::assertTrue($start['ok']);
        $jobId = (string) $start['job_id'];

        $this->engine()->step($jobId, 1);
        $job = json_decode(
            (string) file_get_contents($this->vault . '/jobs/' . $jobId . '/job.json'),
            true
        );

        self::assertTrue($job['files'][0]['skip_unchanged'] ?? false);
        $this->advanceToPhase($jobId, 'health');
        self::assertFileDoesNotExist($this->siteRoot . '/wp-content/already-missing.php');
    }

    public function testOverlayRestoreAndRollbackPreserveFilesMissingFromSnapshot(): void
    {
        $changedTarget = $this->siteRoot . '/wp-content/changed.txt';
        $changedSource = $this->vault . '/snapshots/changed.txt';
        $deletedTarget = $this->siteRoot . '/wp-content/deleted.txt';
        file_put_contents($changedTarget, 'original');
        file_put_contents($changedSource, 'replacement');
        file_put_contents($deletedTarget, 'keep me');

        $engine = $this->engine();
        $start = $engine->start($this->plan([
            $this->fileEntry('wp-content/changed.txt', $changedSource),
            [
                'relative_path' => 'wp-content/deleted.txt',
                'source_path' => '',
                'existed' => false,
                'size' => 0,
                'hash' => '',
                'mode' => 0,
            ],
        ]));
        $jobId = (string) $start['job_id'];
        $this->advanceToPhase($jobId, 'health');

        self::assertSame('replacement', (string) file_get_contents($changedTarget));
        self::assertSame('keep me', (string) file_get_contents($deletedTarget));

        $failed = $this->engine()->failHealthCheck($jobId);
        self::assertSame('failed', $failed['status']);
        self::assertTrue($failed['can_resume']);
        self::assertTrue($failed['can_rollback']);
        $resumed = $this->engine()->resume($jobId);
        self::assertSame('health', $resumed['phase']);

        $rollback = $this->engine()->rollback($jobId);
        self::assertSame('rolling_back', $rollback['status']);
        $this->advanceToStatus($jobId, 'rolled_back');

        self::assertSame('original', (string) file_get_contents($changedTarget));
        self::assertSame('keep me', (string) file_get_contents($deletedTarget));
        self::assertFileDoesNotExist($this->siteRoot . '/.maintenance');
        self::assertFalse($this->engine()->status($jobId)['rescue_available']);
        self::assertDirectoryDoesNotExist($this->vault . '/jobs/' . $jobId . '/rescue');
    }

    public function testSignedJobRejectsTampering(): void
    {
        $source = $this->vault . '/snapshots/example.txt';
        file_put_contents($source, 'after');
        $engine = $this->engine();
        $start = $engine->start($this->plan([
            $this->fileEntry('wp-content/example.txt', $source),
        ]));
        $jobId = (string) $start['job_id'];
        $jobPath = $this->vault . '/jobs/' . $jobId . '/job.json';
        $document = json_decode((string) file_get_contents($jobPath), true);
        self::assertIsArray($document);
        $document['phase'] = 'complete';
        file_put_contents($jobPath, json_encode($document, JSON_UNESCAPED_SLASHES));

        $state = $this->engine()->status($jobId);

        self::assertFalse($state['ok']);
        self::assertSame('failed', $state['status']);
    }

    public function testBrowserCredentialIsOneTimeAndSessionRequiresCsrf(): void
    {
        $source = $this->vault . '/snapshots/example.txt';
        file_put_contents($source, 'after');
        $engine = $this->engine();
        $start = $engine->start($this->plan([
            $this->fileEntry('wp-content/example.txt', $source),
        ]));
        $jobId = (string) $start['job_id'];
        $token = (string) $start['browser_token'];

        $session = $engine->exchangeBrowserToken($jobId, $token);

        self::assertTrue($session['ok']);
        self::assertFalse($engine->exchangeBrowserToken($jobId, $token)['ok']);
        self::assertFalse($engine->browserSessionValid($jobId, (string) $session['session']));
        self::assertTrue($engine->browserSessionValid($jobId, (string) $session['session'], '', false));
        self::assertTrue($engine->browserSessionValid($jobId, (string) $session['session'], (string) $session['csrf']));
        self::assertFalse($engine->browserSessionValid($jobId, (string) $session['session'], 'wrong'));

        $refreshed = $engine->refreshBrowserSession($jobId, (string) $session['session']);
        self::assertTrue($refreshed['ok']);
        self::assertFalse($engine->browserSessionValid($jobId, (string) $session['session'], (string) $session['csrf']));
        self::assertTrue($engine->browserSessionValid($jobId, (string) $session['session'], (string) $refreshed['csrf']));
    }

    public function testReissuedBrowserCredentialRevokesThePriorControllerSession(): void
    {
        $source = $this->vault . '/snapshots/reissue-browser.txt';
        file_put_contents($source, 'after');
        $engine = $this->engine();
        $start = $engine->start($this->plan([
            $this->fileEntry('wp-content/reissue-browser.txt', $source),
        ]));
        $jobId = (string) $start['job_id'];
        $session = $engine->exchangeBrowserToken($jobId, (string) $start['browser_token']);
        self::assertTrue($session['ok']);
        self::assertTrue($engine->browserSessionValid($jobId, (string) $session['session'], '', false));

        $reissued = $engine->reissueBrowserToken($jobId);

        self::assertTrue($reissued['ok']);
        self::assertNotSame('', (string) ($reissued['browser_token'] ?? ''));
        self::assertFalse($engine->browserSessionValid($jobId, (string) $session['session']));
        self::assertFalse($engine->exchangeBrowserToken($jobId, (string) $start['browser_token'])['ok']);
        self::assertTrue($engine->exchangeBrowserToken($jobId, (string) $reissued['browser_token'])['ok']);
    }

    public function testFailedRestoreCanReceiveReplacementBrowserCredential(): void
    {
        $source = $this->vault . '/snapshots/reissue-failed-browser.txt';
        file_put_contents($source, 'after');
        $engine = $this->engine();
        $start = $engine->start($this->plan([
            $this->fileEntry('wp-content/reissue-failed-browser.txt', $source),
        ]));
        $jobId = (string) $start['job_id'];
        $jobPath = $this->vault . '/jobs/' . $jobId . '/job.json';
        $job = json_decode((string) file_get_contents($jobPath), true);
        self::assertIsArray($job);
        $job['status'] = 'failed';
        $job['phase'] = 'failed';

        $writeJob = new \ReflectionMethod(IsolatedRestoreEngine::class, 'writeJob');
        if (PHP_VERSION_ID < 80100) {
            $writeJob->setAccessible(true);
        }
        $writeJob->invoke($engine, $job);

        $reissued = $engine->reissueBrowserToken($jobId);

        self::assertTrue($reissued['ok']);
        self::assertSame('failed', $reissued['status']);
        self::assertTrue($engine->exchangeBrowserToken($jobId, (string) $reissued['browser_token'])['ok']);
    }

    public function testBrowserCredentialExchangeIsRateLimitedInTheVault(): void
    {
        $source = $this->vault . '/snapshots/rate-limit.txt';
        file_put_contents($source, 'after');
        $engine = $this->engine();
        $start = $engine->start($this->plan([
            $this->fileEntry('wp-content/rate-limit.txt', $source),
        ]));
        $jobId = (string) $start['job_id'];

        for ($attempt = 0; $attempt < 10; $attempt++) {
            self::assertFalse($engine->exchangeBrowserToken($jobId, 'invalid-' . $attempt)['ok']);
        }

        self::assertFileExists($this->vault . '/jobs/' . $jobId . '/browser-attempts.json');
        self::assertFalse($engine->exchangeBrowserToken($jobId, (string) $start['browser_token'])['ok']);
    }

    public function testExpiredBrowserCredentialIsRejected(): void
    {
        $source = $this->vault . '/snapshots/expired.txt';
        file_put_contents($source, 'after');
        $engine = $this->engine();
        $start = $engine->start($this->plan([
            $this->fileEntry('wp-content/expired.txt', $source),
        ]));
        $jobId = (string) $start['job_id'];
        $jobPath = $this->vault . '/jobs/' . $jobId . '/job.json';
        $job = json_decode((string) file_get_contents($jobPath), true);
        self::assertIsArray($job);
        $job['browser_token_expires_at'] = time() - 1;

        $writeJob = new \ReflectionMethod(IsolatedRestoreEngine::class, 'writeJob');
        if (PHP_VERSION_ID < 80100) {
            $writeJob->setAccessible(true);
        }
        self::assertTrue($writeJob->invoke($engine, $job));

        $exchange = $this->engine()->exchangeBrowserToken($jobId, (string) $start['browser_token']);

        self::assertFalse($exchange['ok']);
        self::assertStringContainsString('invalid or expired', (string) $exchange['message']);
    }

    public function testOnlyOneRestoreCanBeActive(): void
    {
        $source = $this->vault . '/snapshots/concurrent.txt';
        file_put_contents($source, 'after');
        $first = $this->engine()->start($this->plan([
            $this->fileEntry('wp-content/concurrent.txt', $source),
        ]));

        $second = $this->engine()->start($this->plan([
            $this->fileEntry('wp-content/concurrent-second.txt', $source),
        ]));

        self::assertTrue($first['ok']);
        self::assertFalse($second['ok']);
        self::assertSame($first['job_id'], $second['job_id']);
        self::assertStringContainsString('already active', (string) $second['message']);
    }

    public function testFirstRestoreStepEntersMaintenanceBeforePreflightCompletes(): void
    {
        $source = $this->vault . '/snapshots/maintenance.txt';
        file_put_contents($source, 'after');
        $start = $this->engine()->start($this->plan([
            $this->fileEntry('wp-content/maintenance.txt', $source),
            $this->fileEntry('wp-content/maintenance-two.txt', $source),
            $this->fileEntry('wp-content/maintenance-three.txt', $source),
        ]));

        $state = $this->engine()->step((string) $start['job_id'], 1);
        file_put_contents($this->siteRoot . '/.maintenance', "<?php \$upgrading = 1;\n");
        $state = $this->engine()->step((string) $start['job_id'], 1);
        $maintenance = (string) file_get_contents($this->siteRoot . '/.maintenance');

        self::assertSame('running', $state['status']);
        self::assertSame('preflight_files', $state['phase']);
        self::assertTrue($state['can_rollback']);
        self::assertFileExists($this->siteRoot . '/.maintenance');
        self::assertMatchesRegularExpression('/\\$upgrading = [0-9]+;/', $maintenance);
        self::assertStringNotContainsString('$upgrading = 1;', $maintenance);
        self::assertStringContainsString('// SHIELD-X isolated restore: ' . (string) $start['job_id'], $maintenance);
        self::assertFalse($this->maintenanceEnabledForRequest('/wp-admin/'));
        self::assertFalse($this->maintenanceEnabledForRequest('/tenant/wp-admin/admin.php?page=shield-x-backup'));
        self::assertFalse($this->maintenanceEnabledForRequest('/wp-login.php?redirect_to=%2Fwp-admin%2F'));
        self::assertTrue($this->maintenanceEnabledForRequest('/'));
        self::assertTrue($this->maintenanceEnabledForRequest('/wp-admin-fake/'));

        $stopped = $this->engine()->rollback((string) $start['job_id']);
        self::assertSame('rolled_back', $stopped['status']);
        self::assertFileDoesNotExist($this->siteRoot . '/.maintenance');
    }

    public function testMaintenanceOwnershipMarkerAllowsSafeReleaseAfterCheckpointFlagLoss(): void
    {
        $source = $this->vault . '/snapshots/ownership-marker.txt';
        file_put_contents($source, 'after');
        $start = $this->engine()->start($this->plan([
            $this->fileEntry('wp-content/ownership-marker.txt', $source),
        ]));
        $jobId = (string) $start['job_id'];

        $this->engine()->step($jobId, 1);
        self::assertFileExists($this->siteRoot . '/.maintenance');

        $method = new \ReflectionMethod(IsolatedRestoreEngine::class, 'removeMaintenance');
        $method->setAccessible(true);
        $method->invoke($this->engine(), [
            'job_id' => $jobId,
            'site_root' => $this->siteRoot,
            'maintenance_created' => false,
        ]);

        self::assertFileDoesNotExist($this->siteRoot . '/.maintenance');

        file_put_contents($this->siteRoot . '/.maintenance', "<?php \$upgrading = 1;\n");
        $method->invoke($this->engine(), [
            'job_id' => $jobId,
            'site_root' => $this->siteRoot,
            'maintenance_created' => false,
        ]);
        self::assertFileExists($this->siteRoot . '/.maintenance');
    }

    public function testPreflightRejectsBlockedTargetDirectoryBeforeMaintenanceMode(): void
    {
        $source = $this->vault . '/snapshots/blocked.txt';
        file_put_contents($source, 'after');
        file_put_contents($this->siteRoot . '/wp-content/blocked', 'not a directory');
        $start = $this->engine()->start($this->plan([
            $this->fileEntry('wp-content/blocked/example.txt', $source),
        ]));
        $jobId = (string) $start['job_id'];

        $state = $this->engine()->step($jobId);

        self::assertSame('failed', $state['status']);
        self::assertStringContainsString('not writable', (string) $state['last_error']);
        self::assertTrue($state['can_rollback']);
        self::assertFileDoesNotExist($this->siteRoot . '/.maintenance');

        $ended = $this->engine()->rollback($jobId);
        self::assertSame('rolled_back', $ended['status']);
        $replacement = $this->engine()->start($this->plan([
            $this->fileEntry('wp-content/replacement.txt', $source),
        ]));
        self::assertTrue($replacement['ok']);
    }

    public function testHealthProbeDoesNotRequireWritableMuPluginsDirectory(): void
    {
        $source = $this->vault . '/snapshots/health-path.txt';
        file_put_contents($source, 'after');
        rmdir($this->siteRoot . '/wp-content/mu-plugins');
        file_put_contents($this->siteRoot . '/wp-content/mu-plugins', 'blocked');
        $start = $this->engine()->start($this->plan([
            $this->fileEntry('wp-content/health-path.txt', $source),
        ]));
        $jobId = (string) $start['job_id'];

        $this->advanceToPhase($jobId, 'health');
        $state = $this->engine()->status($jobId);
        $probe = $this->siteRoot . '/shieldx-restore-health-' . $jobId . '.php';

        self::assertSame('health', $state['phase']);
        self::assertFileExists($probe);
        self::assertStringContainsString("require __DIR__ . '/wp-load.php';", (string) file_get_contents($probe));
        self::assertSame(
            'http://127.0.0.1.invalid/shieldx-restore-health-' . $jobId . '.php',
            $state['health_url']
        );
        self::assertSame('blocked', (string) file_get_contents($this->siteRoot . '/wp-content/mu-plugins'));
    }

    public function testRestoreDatabaseModeRemovesWordPressIncompatibleStrictModes(): void
    {
        $method = new \ReflectionMethod(IsolatedRestoreEngine::class, 'restoreSqlMode');
        $method->setAccessible(true);

        self::assertSame(
            'ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION',
            $method->invoke(
                $this->engine(),
                'STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,ONLY_FULL_GROUP_BY,NO_ENGINE_SUBSTITUTION'
            )
        );
        self::assertSame('', $method->invoke($this->engine(), 'STRICT_ALL_TABLES,TRADITIONAL'));
    }

    public function testStageCreateSqlRewritesNamedForeignKeyConstraints(): void
    {
        $method = new \ReflectionMethod(IsolatedRestoreEngine::class, 'stageCreateSql');
        $method->setAccessible(true);
        $stage = 'sbNidr_userfeedback_survey_responses_sxrs_0123456789';
        $sql = <<<'SQL'
CREATE TABLE `sbNidr_userfeedback_survey_responses` (
  `id` bigint unsigned NOT NULL,
  `survey_id` bigint unsigned NOT NULL,
  `user_id` bigint unsigned NOT NULL,
  CONSTRAINT `sbNidr_userfeedback_survey_responses_ibfk_1` FOREIGN KEY (`survey_id`) REFERENCES `sbNidr_userfeedback_surveys` (`id`),
  CONSTRAINT sbNidr_userfeedback_survey_responses_ibfk_2 FOREIGN KEY (`user_id`) REFERENCES `sbNidr_users` (`ID`)
) ENGINE=InnoDB
SQL;

        $surveyStage = 'sbNidr_userfeedback_surveys_sxrs_1111111111';
        $userStage = 'sbNidr_users_sxrs_2222222222';
        $stagedSql = (string) $method->invoke($this->engine(), $sql, $stage, [
            'sbNidr_userfeedback_surveys' => ['stage' => $surveyStage, 'backup_present' => true],
            'sbNidr_users' => ['stage' => $userStage, 'backup_present' => true],
        ]);

        self::assertStringStartsWith('CREATE TABLE `' . $stage . '`', $stagedSql);
        self::assertStringContainsString('REFERENCES `' . $surveyStage . '` (`id`)', $stagedSql);
        self::assertStringContainsString('REFERENCES `' . $userStage . '` (`ID`)', $stagedSql);
        self::assertStringNotContainsString('sbNidr_userfeedback_survey_responses_ibfk_1', $stagedSql);
        self::assertStringNotContainsString('sbNidr_userfeedback_survey_responses_ibfk_2', $stagedSql);
        self::assertSame(2, preg_match_all('/CONSTRAINT `([^`]+)` FOREIGN KEY/i', $stagedSql, $matches));
        self::assertCount(2, array_unique($matches[1]));
        foreach ($matches[1] as $constraintName) {
            self::assertLessThanOrEqual(64, strlen($constraintName));
            self::assertMatchesRegularExpression('/^[A-Za-z0-9_]+$/', $constraintName);
        }
    }

    public function testRecoveryDatabaseArtifactsAreExcludedFromFutureRestores(): void
    {
        $method = new \ReflectionMethod(IsolatedRestoreEngine::class, 'isRecoveryArtifactTableName');
        $method->setAccessible(true);

        foreach (['sxrs', 'sxro', 'sxrp', 'sxrf'] as $marker) {
            self::assertTrue($method->invoke($this->engine(), 'wp_posts_' . $marker . '_0123456789'));
        }
        self::assertFalse($method->invoke($this->engine(), 'wp_posts'));
        self::assertFalse($method->invoke($this->engine(), 'wp_posts_sxro_not-a-hash'));
    }

    public function testFailedDatabasePreparationExposesRollbackAction(): void
    {
        $method = new \ReflectionMethod(IsolatedRestoreEngine::class, 'publicState');
        $method->setAccessible(true);
        $state = $method->invoke($this->engine(), [
            'job_id' => 'job-20260810-000000-' . str_repeat('a', 32),
            'restore_id' => 'restore-20260810-000000-' . str_repeat('b', 32),
            'status' => 'failed',
            'phase' => 'swap_database',
            'files' => [['relative_path' => 'wp-content/example.php']],
            'published_paths' => ['wp-content/example.php'],
            'database' => [
                'included' => true,
                'table_map' => [
                    'wp_options' => ['staging' => 'wp_options_sxrs_0123456789'],
                ],
            ],
            'database_swapped' => false,
        ]);

        self::assertTrue($state['rescue_available']);
        self::assertTrue($state['can_rollback']);
        self::assertSame('resume_or_rollback', $state['operator_action']);
    }

    private function engine(): IsolatedRestoreEngine
    {
        return new IsolatedRestoreEngine($this->vault, $this->secret, [
            'site_url' => 'http://127.0.0.1.invalid/',
        ]);
    }

    /**
     * @param array<int,array<string,mixed>> $files
     * @return array<string,mixed>
     */
    private function plan(array $files): array
    {
        return [
            'restore_id' => 'restore-20260724-000000-' . str_repeat('a', 32),
            'site_root' => $this->siteRoot,
            'site_url' => 'http://127.0.0.1.invalid/',
            'started_by' => 1,
            'files' => $files,
            'database' => ['included' => false],
            'manifest_chain' => [[
                'restore_id' => 'restore-base',
                'snapshot_mode' => 'full',
                'base_restore_id' => '',
                'manifest_hmac' => str_repeat('b', 64),
            ]],
            'file_type_policy' => [
                'extensions' => ['php', 'json'],
            ],
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private function fileEntry(string $relativePath, string $source): array
    {
        return [
            'relative_path' => $relativePath,
            'source_path' => $source,
            'existed' => true,
            'size' => (int) filesize($source),
            'hash' => (string) hash_file('sha256', $source),
            'mode' => 0,
        ];
    }

    private function advanceToPhase(string $jobId, string $phase): void
    {
        for ($iteration = 0; $iteration < 100; $iteration++) {
            $engine = $this->engine();
            $state = $engine->status($jobId);
            if ((string) ($state['phase'] ?? '') === $phase) {
                return;
            }
            self::assertTrue($state['ok'], (string) ($state['last_error'] ?? ''));
            $engine->step($jobId, 1);
        }

        self::fail('Restore did not reach phase ' . $phase . '.');
    }

    private function maintenanceEnabledForRequest(string $requestUri, string $healthHeader = ''): bool
    {
        $maintenancePath = $this->siteRoot . '/.maintenance';
        $originalRequestUri = $_SERVER['REQUEST_URI'] ?? null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
        $originalHealthHeader = $_SERVER['HTTP_X_SHIELDX_RESTORE_HEALTH'] ?? null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput
        $_SERVER['REQUEST_URI'] = $requestUri;
        if ($healthHeader === '') {
            unset($_SERVER['HTTP_X_SHIELDX_RESTORE_HEALTH']);
        } else {
            $_SERVER['HTTP_X_SHIELDX_RESTORE_HEALTH'] = $healthHeader;
        }

        try {
            return (static function (string $path): bool {
                include $path;

                return isset($upgrading);
            })($maintenancePath);
        } finally {
            if ($originalRequestUri === null) {
                unset($_SERVER['REQUEST_URI']);
            } else {
                $_SERVER['REQUEST_URI'] = $originalRequestUri;
            }
            if ($originalHealthHeader === null) {
                unset($_SERVER['HTTP_X_SHIELDX_RESTORE_HEALTH']);
            } else {
                $_SERVER['HTTP_X_SHIELDX_RESTORE_HEALTH'] = $originalHealthHeader;
            }
        }
    }

    private function advanceToStatus(string $jobId, string $status): void
    {
        for ($iteration = 0; $iteration < 100; $iteration++) {
            $engine = $this->engine();
            $state = $engine->status($jobId);
            if ((string) ($state['status'] ?? '') === $status) {
                return;
            }
            self::assertTrue($state['ok'], (string) ($state['last_error'] ?? ''));
            $engine->step($jobId, 1);
        }

        self::fail('Restore did not reach status ' . $status . '.');
    }

    private function removePath(string $path): void
    {
        if (!file_exists($path) && !is_link($path)) {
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
