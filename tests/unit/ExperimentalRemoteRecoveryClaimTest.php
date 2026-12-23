<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\ExperimentalRemoteRecoveryClaim;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Storage\FileStorage;

final class ExperimentalRemoteRecoveryClaimTest extends TestCase
{
    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testClaimBindsAdministratorReceiptAndActiveLeaseWithoutResolvingIt(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) {
            self::markTestSkipped('Durable POSIX storage is required.');
        }
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        define('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE', true);
        $base = sys_get_temp_dir() . '/shieldx-claim-' . bin2hex(random_bytes(8));
        mkdir($base . '/site', 0700, true);
        $storage = new FileStorage($base . '/storage');
        $storage->ensure();
        $priorRoot = $_SERVER['DOCUMENT_ROOT'] ?? null;
        $_SERVER['DOCUMENT_ROOT'] = $base . '/site';
        try {
            $key = 'test-only-claim-key';
            $fence = new TargetedMutationFence($storage, $base . '/site', 'claim-test', $key);
            $initial = $fence->initialize();
            $jobId = 'job-20261201-000000-' . str_repeat('a', 32);
            $token = str_repeat('b', 64);
            $fence->beginGuardedWrite($initial, $jobId, $token);
            $journal = new TargetedOptionJournal($storage, $key, static function (): bool { return false; }, static function (): string { return 'claim-test'; });
            $claim = new ExperimentalRemoteRecoveryClaim($storage, $fence, $journal, $key,
                static function (callable $operation) { return $operation(); },
                static function () { throw new \RuntimeException('Transport must not run for an unauthorized claim.'); });
            $id = 'target-20261201-000000-' . str_repeat('c', 32);
            $claim->begin($id, 7);
            $claim->begin($id, 7);
            self::assertTrue($claim->isOwner($id, 7));
            self::assertFalse($claim->isOwner($id, 8));
            try {
                $claim->step($id, 8);
                self::fail('Another administrator must not run the claim.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('does not belong', $error->getMessage());
            }
            try {
                $claim->begin('target-20261201-000000-' . str_repeat('d', 32), 7);
                self::fail('An active claim cannot be rebound to another receipt.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('different administrator or receipt', $error->getMessage());
            }
            $correctedId = 'target-20261201-000000-' . str_repeat('d', 32);
            $claim->begin($correctedId, 8, true);
            self::assertFalse($claim->isOwner($id, 7));
            self::assertTrue($claim->isOwner($correctedId, 8));
            try {
                $claim->step($correctedId, 7);
                self::fail('The former administrator must not run a transferred claim.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('does not belong', $error->getMessage());
            }
            $owner = 8;
            for ($event = 1; $event < 100; $event++) {
                $owner = $owner === 8 ? 7 : 8;
                $claim->begin($correctedId, $owner, true);
            }
            self::assertTrue($claim->isOwner($correctedId, $owner));
            try {
                $claim->begin($correctedId, $owner === 8 ? 7 : 8, true);
                self::fail('A full recovery audit must not discard earlier administrator events.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('audit is full', $error->getMessage());
            }
            self::assertSame($jobId, $fence->snapshot()['active_job_id']);
        } finally {
            if ($priorRoot === null) { unset($_SERVER['DOCUMENT_ROOT']); } else { $_SERVER['DOCUMENT_ROOT'] = $priorRoot; }
            $storage->remove();
            @rmdir($base . '/site');
            @rmdir($base);
        }
    }
}
