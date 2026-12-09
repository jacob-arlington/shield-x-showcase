<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Storage\FileStorage;

final class SetupJournalDurabilityTest extends TestCase
{
    /** @runInSeparateProcess */
    public function testExperimentalJournalIsPrivateAndSurvivesReopen(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) {
            self::markTestSkipped('The durable journal requires POSIX sync.');
        }
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $base = sys_get_temp_dir() . '/shieldx-setup-journal-' . bin2hex(random_bytes(8));
        $storage = new FileStorage($base);
        $storage->ensure();
        $id = 'restore-20261201-120000-' . str_repeat('a', 32);
        mkdir($base . '/restore-points/' . $id, 0700);
        try {
            $journal = new SetupScopeJournal($storage, 'test-key');
            $journal->create($id, ['option.example' => ['row' => null]]);
            $reopened = (new SetupScopeJournal($storage, 'test-key'))->read($id);
            self::assertSame('open', $reopened['status']);
            self::assertSame(['row' => null], $reopened['components']['option.example']['before']);
            self::assertSame(0600, fileperms($base . '/restore-points/' . $id . '/setup-scope.receipt') & 0777);
        } finally {
            $storage->remove();
        }
    }

    /** @runInSeparateProcess */
    public function testTargetedJournalCapturesChangedFieldsAndRejectsConflicts(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) {
            self::markTestSkipped('The durable journal requires POSIX sync.');
        }
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $base = sys_get_temp_dir() . '/shieldx-setup-fields-' . bin2hex(random_bytes(8));
        $storage = new FileStorage($base);
        $storage->ensure();
        $id = 'restore-20261201-120000-' . str_repeat('a', 32);
        mkdir($base . '/restore-points/' . $id, 0700);
        try {
            $journal = new SetupScopeJournal($storage, 'test-key');
            $journal->createTargeted($id);
            $name = 'shieldx_rate_limit_settings';
            self::assertFalse($journal->beginTargetedOption($id, $name, ['limit' => 120], ['limit' => 120]));
            self::assertSame([], $journal->read($id)['components']);
            self::assertTrue($journal->beginTargetedOption($id, $name, ['limit' => 120, 'other' => 'x'], ['limit' => 121, 'other' => 'x']));
            $component = $journal->read($id)['components']['option.' . $name];
            self::assertCount(1, $component['fields']);
            try {
                $journal->confirmTargetedOption($id, $name, ['limit' => 121, 'other' => 'x'], static function (): bool { return false; });
                self::fail('An unverified commit cannot be confirmed.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('verified', $error->getMessage());
            }
            $journal->confirmTargetedOption($id, $name, ['limit' => 121, 'other' => 'later'], static function (): bool { return true; });
            $newOption = 'shieldx_hardening_settings';
            self::assertTrue($journal->beginTargetedOption($id, $newOption, null, ['enabled' => true]));
            $journal->confirmTargetedOption($id, $newOption, ['enabled' => true], static function (): bool { return true; });
            $journal->seal($id);
            self::assertSame(['limit' => 120, 'other' => 'later'], $journal->targetedOptionRestore($id, $name, ['limit' => 121, 'other' => 'later'], static function (): bool { return true; }));
            self::assertNull($journal->targetedOptionRestore($id, $newOption, ['enabled' => true], static function (): bool { return true; }));
            $this->expectException(\RuntimeException::class);
            $journal->targetedOptionRestore($id, $name, ['limit' => 125, 'other' => 'later'], static function (): bool { return true; });
        } finally {
            $storage->remove();
        }
    }

    /** @runInSeparateProcess */
    public function testTargetedJournalRecordsCreationOfAnEmptyOption(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) {
            self::markTestSkipped('The durable journal requires POSIX sync.');
        }
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $base = sys_get_temp_dir() . '/shieldx-setup-empty-' . bin2hex(random_bytes(8));
        $storage = new FileStorage($base);
        $storage->ensure();
        $id = 'restore-20261201-120000-' . str_repeat('b', 32);
        mkdir($base . '/restore-points/' . $id, 0700);
        try {
            $journal = new SetupScopeJournal($storage, 'test-key');
            $journal->createTargeted($id);
            $name = 'shieldx_hardening_settings';
            self::assertTrue($journal->beginTargetedOption($id, $name, null, []));
            try {
                $journal->confirmTargetedOption($id, $name, null, static function (): bool { return true; });
                self::fail('An option that was not created cannot be confirmed.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('exist', $error->getMessage());
            }
            $journal->confirmTargetedOption($id, $name, [], static function (): bool { return true; });
            $journal->seal($id);
            self::assertNull($journal->targetedOptionRestore($id, $name, [], static function (): bool { return true; }));
            self::assertSame(['later' => 1], $journal->targetedOptionRestore($id, $name, ['later' => 1], static function (): bool { return true; }));
            try {
                $journal->targetedOptionRestore($id, $name, null, static function (): bool { return true; });
                self::fail('An option deleted after setup must be treated as a conflict.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('exist', $error->getMessage());
            }
        } finally {
            $storage->remove();
        }
    }

    /** @runInSeparateProcess */
    public function testUnboundTargetedAttemptCanBeAbandonedOnlyAfterItsWriterStops(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync')) {
            self::markTestSkipped('The durable journal requires POSIX sync.');
        }
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $base = sys_get_temp_dir() . '/shieldx-setup-abandon-' . bin2hex(random_bytes(8));
        $storage = new FileStorage($base);
        $storage->ensure();
        $id = 'restore-20261201-120000-' . str_repeat('c', 32);
        mkdir($base . '/restore-points/' . $id, 0700);
        try {
            $journal = new SetupScopeJournal($storage, 'test-key');
            $journal->createTargeted($id);
            $name = 'shieldx_rate_limit_settings';
            $journal->beginTargetedOption($id, $name, ['limit' => 120], ['limit' => 121]);
            $journal->withTargetedOperationLock($id, static function () use ($journal, $id, $name): void {
                try {
                    $journal->abandonUnboundTargetedOption($id, $name);
                    self::fail('A running setup writer must not be interrupted.');
                } catch (\RuntimeException $error) {
                    self::assertStringContainsString('busy', $error->getMessage());
                }
            });
            $journal->abandonUnboundTargetedOption($id, $name);
            self::assertSame([], $journal->read($id)['components']);
            $journal->beginTargetedOption($id, $name, ['limit' => 120], ['limit' => 121]);
            $journal->bindTargetedOptionReceipt($id, $name, 'target-20261201-120000-' . str_repeat('d', 32));
            try {
                $journal->abandonUnboundTargetedOption($id, $name);
                self::fail('A bound receipt requires guarded reconciliation.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('bound', $error->getMessage());
            }
        } finally {
            $storage->remove();
        }
    }

    /** @runInSeparateProcess */
    public function testStoppedSetupWorkerReleasesItsOperationLock(): void
    {
        if (DIRECTORY_SEPARATOR !== '/' || !function_exists('fsync') || !function_exists('proc_open')) {
            self::markTestSkipped('The POSIX process and durable sync support are required.');
        }
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $base = sys_get_temp_dir() . '/shieldx-setup-lock-' . bin2hex(random_bytes(8));
        $storage = new FileStorage($base);
        $storage->ensure();
        $id = 'restore-20261201-120000-' . str_repeat('e', 32);
        mkdir($base . '/restore-points/' . $id, 0700);
        $pipes = [];
        $process = null;
        try {
            $journal = new SetupScopeJournal($storage, 'test-key');
            $journal->createTargeted($id);
            $name = 'shieldx_rate_limit_settings';
            $journal->beginTargetedOption($id, $name, ['limit' => 120], ['limit' => 121]);
            $process = proc_open([PHP_BINARY, dirname(__DIR__) . '/fixtures/setup-targeted-lock-worker.php', $base, $id],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            self::assertIsResource($process);
            self::assertSame("locked\n", fgets($pipes[1]));
            try {
                $journal->abandonUnboundTargetedOption($id, $name);
                self::fail('Another process still holds the setup lock.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('busy', $error->getMessage());
            }
            proc_terminate($process, 9);
            foreach ($pipes as $pipe) { fclose($pipe); }
            $pipes = [];
            proc_close($process);
            $process = null;
            $journal->abandonUnboundTargetedOption($id, $name);
            self::assertSame([], $journal->read($id)['components']);
        } finally {
            if (is_resource($process)) { proc_terminate($process, 9); foreach ($pipes as $pipe) { fclose($pipe); } proc_close($process); }
            $storage->remove();
        }
    }
}
