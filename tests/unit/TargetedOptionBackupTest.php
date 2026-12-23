<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\TargetedOptionBackup;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Storage\FileStorage;

final class TargetedOptionBackupTest extends TestCase
{
    /** @var string */
    private $base;
    /** @var array<string,mixed> */
    private $state;
    /** @var TargetedOptionBackup */
    private $backup;
    /** @var int */
    private $sessionId = 1;

    protected function setUp(): void
    {
        $this->base = sys_get_temp_dir() . '/shieldx-targeted-backup-' . bin2hex(random_bytes(8));
        (new FileStorage($this->base))->ensure();
        $this->state = $this->stateFor(['request_rate_mode' => 'log_only', 'login_failure_limit' => 5]);
        $this->backup = $this->newBackup();
    }

    public function testRateOnlySaveAndRestorePreserveUnrelatedLaterChange(): void
    {
        $old = (new RateLimitSettings($this->state['value']))->all();
        $new = $old;
        $new['request_rate_mode'] = 'enforce';
        $htaccess = (string) file_get_contents($this->base . '/.htaccess');
        $result = $this->backup->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $old, $new);
        self::assertSame('prepared', $result['status']);
        $this->nextRequest();
        self::assertSame('sealed', $this->backup->reconcile($result['restore_id'])['status']);
        self::assertSame('enforce', $this->state['value']['request_rate_mode']);
        self::assertSame($htaccess, file_get_contents($this->base . '/.htaccess'));
        $this->state['value']['login_failure_limit'] = 9;
        $this->state = $this->stateFor($this->state['value']);
        $this->nextRequest();
        self::assertSame('restoring', $this->backup->restore($result['restore_id'])['status']);
        $this->nextRequest();
        self::assertSame('restored', $this->backup->reconcile($result['restore_id'])['status']);
        self::assertSame('log_only', $this->state['value']['request_rate_mode']);
        self::assertSame(9, $this->state['value']['login_failure_limit']);
        self::assertSame('restored', $this->backup->catalog()[0]['status']);
    }

    public function testRestoreRejectsConflictingField(): void
    {
        $old = (new RateLimitSettings($this->state['value']))->all();
        $new = $old;
        $new['request_limit'] = 121;
        $result = $this->backup->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $old, $new);
        $this->nextRequest();
        $this->backup->reconcile($result['restore_id']);
        $this->state['value']['request_limit'] = 122;
        $this->state = $this->stateFor($this->state['value']);
        try {
            $this->backup->restore($result['restore_id']);
            self::fail('A conflicting later edit must not be overwritten.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('changed', $error->getMessage());
        }
        self::assertSame(122, $this->state['value']['request_limit']);
    }

    public function testMissingOptionCanBeRestoredWithoutDeletingUnrelatedLaterField(): void
    {
        $this->state = $this->absentState();
        $old = (new RateLimitSettings())->all();
        $new = $old;
        $new['request_limit'] = 121;
        $result = $this->backup->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $old, $new);
        self::assertSame(121, $this->state['value']['request_limit']);
        $this->nextRequest();
        $this->backup->reconcile($result['restore_id']);
        $this->state['value']['login_failure_limit'] = 8;
        $this->state = $this->stateFor($this->state['value']);
        $this->nextRequest();
        $this->backup->restore($result['restore_id']);
        $this->nextRequest();
        self::assertSame('cleanup_pending', $this->backup->reconcile($result['restore_id'])['status']);
        $this->nextRequest();
        $this->backup->reconcile($result['restore_id']);
        self::assertSame(['login_failure_limit' => 8], $this->state['value']);
    }

    public function testRestoreRemovesOptionWhenItDidNotPreviouslyExist(): void
    {
        $this->state = $this->absentState();
        $old = (new RateLimitSettings())->all();
        $new = $old;
        $new['request_limit'] = 121;
        $result = $this->backup->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $old, $new);
        $this->nextRequest();
        $this->backup->reconcile($result['restore_id']);
        $this->nextRequest();
        $this->backup->restore($result['restore_id']);
        $this->nextRequest();
        self::assertSame('cleanup_pending', $this->backup->reconcile($result['restore_id'])['status']);
        $this->nextRequest();
        $this->backup->reconcile($result['restore_id']);
        self::assertFalse($this->state['exists']);
    }

    public function testNoChangeDoesNotCreateReceipt(): void
    {
        $old = (new RateLimitSettings($this->state['value']))->all();
        $result = $this->backup->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $old, $old);
        self::assertSame('unchanged', $result['status']);
        self::assertSame([], $this->backup->catalog());
    }

    public function testFailedStorageStopsBeforeWritingSettings(): void
    {
        $old = (new RateLimitSettings($this->state['value']))->all();
        $new = $old;
        $new['request_limit'] = 121;
        $missingStorage = new TargetedOptionJournal(new FileStorage($this->base . '/missing'), 'test-secret');
        $called = false;
        $backup = new TargetedOptionBackup($missingStorage, function (): array { return $this->state; }, function () use (&$called): bool { $called = true; return true; }, function (): array { return $this->session(); }, $this->requestId());
        try {
            $backup->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $old, $new);
            self::fail('Missing storage must stop the write.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('storage', $error->getMessage());
        }
        self::assertFalse($called);
        self::assertSame('log_only', $this->state['value']['request_rate_mode']);
    }

    public function testInterruptedAppliedWriteCanBeReconciledAndRestored(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $backup = new TargetedOptionBackup($journal, function (): array { return $this->state; }, function (array $expected, array $desired): bool {
            $this->state = $this->stateFor($desired['value']);
            throw new \RuntimeException('simulated lost acknowledgement');
        }, function (): array { return $this->session(); }, $this->requestId());
        $old = (new RateLimitSettings($this->state['value']))->all();
        $new = $old;
        $new['request_limit'] = 121;
        try {
            $backup->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $old, $new);
            self::fail('The interrupted write must report failure.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('acknowledgement', $error->getMessage());
        }
        $id = $backup->catalog()[0]['restore_id'];
        self::assertSame('writing', $journal->read($id)['status']);
        $this->nextRequest();
        self::assertSame('sealed', $this->backup->reconcile($id)['status']);
        $this->nextRequest();
        $this->backup->restore($id);
        $this->nextRequest();
        $this->backup->reconcile($id);
        self::assertArrayNotHasKey('request_limit', $this->state['value']);
    }

    public function testInterruptedBeforeWriteCanBeMarkedAborted(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $backup = new TargetedOptionBackup($journal, function (): array { return $this->state; }, function (): bool {
            throw new \RuntimeException('simulated interruption');
        }, function (): array { return $this->session(); }, $this->requestId());
        $old = (new RateLimitSettings($this->state['value']))->all();
        $new = $old;
        $new['request_limit'] = 121;
        try {
            $backup->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $old, $new);
            self::fail('The interrupted write must report failure.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('interruption', $error->getMessage());
        }
        $id = $backup->catalog()[0]['restore_id'];
        $this->nextRequest();
        $this->expectException(\RuntimeException::class);
        $this->backup->reconcile($id);
    }

    public function testInterruptedMixedStateRemainsUnresolved(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $backup = new TargetedOptionBackup($journal, function (): array { return $this->state; }, function (): bool {
            throw new \RuntimeException('simulated interruption');
        }, function (): array { return $this->session(); }, $this->requestId());
        $old = (new RateLimitSettings($this->state['value']))->all();
        $new = $old;
        $new['request_limit'] = 121;
        $new['burst_limit'] = 41;
        try {
            $backup->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $old, $new);
            self::fail('The interrupted write must report failure.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('interruption', $error->getMessage());
        }
        $id = $backup->catalog()[0]['restore_id'];
        $this->state['value']['request_limit'] = 121;
        $this->state = $this->stateFor($this->state['value']);
        $this->nextRequest();
        try {
            $this->backup->reconcile($id);
            self::fail('A mixed state must stay unresolved.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('ambiguous', $error->getMessage());
        }
        self::assertSame('writing', $journal->read($id)['status']);
    }

    public function testPreparedReceiptDoesNotSealIfIndependentWriteOnlyMatchesValue(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $backup = new TargetedOptionBackup($journal, function (): array { return $this->state; }, function (): bool {
            throw new \RuntimeException('simulated interruption');
        }, function (): array { return $this->session(); }, $this->requestId());
        $old = (new RateLimitSettings($this->state['value']))->all();
        $new = $old;
        $new['request_limit'] = 121;
        try {
            $backup->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $old, $new);
            self::fail('The interrupted write must report failure.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('interruption', $error->getMessage());
        }
        $id = $backup->catalog()[0]['restore_id'];
        $this->state['value']['request_limit'] = 121;
        $this->state = $this->stateFor($this->state['value']);
        $this->nextRequest();
        try {
            $this->backup->reconcile($id);
            self::fail('Matching value without its atomic marker is not proof.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('ambiguous', $error->getMessage());
        }
        self::assertSame('writing', $journal->read($id)['status']);
    }

    public function testPreparedReceiptRequiresDifferentSession(): void
    {
        $old = (new RateLimitSettings($this->state['value']))->all();
        $new = $old;
        $new['request_limit'] = 121;
        $result = $this->backup->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $old, $new);
        $this->expectException(\RuntimeException::class);
        $this->backup->reconcile($result['restore_id']);
    }

    public function testReconnectUnknownWriterCannotBeAbortedBeforeReplacementCommits(): void
    {
        $journal = new TargetedOptionJournal(new FileStorage($this->base), 'test-secret');
        $identityCalls = 0;
        $backup = new TargetedOptionBackup(
            $journal,
            function (): array { return $this->state; },
            function (): bool { return true; },
            function () use (&$identityCalls): array {
                $identityCalls++;
                $session = $this->session();
                if ($identityCalls > 3) {
                    $session['id'] = 9;
                }
                return $session;
            },
            $this->requestId()
        );
        $old = (new RateLimitSettings($this->state['value']))->all();
        $new = $old;
        $new['request_limit'] = 121;
        try {
            $backup->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $old, $new);
            self::fail('A changed database session must report an uncertain write.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('session changed', $error->getMessage());
        }
        $id = $backup->catalog()[0]['restore_id'];
        self::assertSame('writing', $journal->read($id)['status']);
        $this->nextRequest();
        $observer = new TargetedOptionBackup(
            $journal,
            function (): array { return $this->state; },
            function (): bool { return false; },
            function (): array { return $this->session(); },
            $this->requestId(),
            function (): array { return ['identity' => $this->session(), 'state' => $this->state, 'writer_closed' => true]; }
        );
        try {
            $observer->reconcile($id);
            self::fail('The old session closing must not abort an unknown replacement writer.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('ambiguous', $error->getMessage());
        }
        self::assertSame('writing', $journal->read($id)['status']);
        $raw = $this->state['value'];
        $raw['request_limit'] = 121;
        $raw[RateLimitSettings::TARGETED_FIELD_REVISIONS] = [RateLimitSettings::targetedFieldKey(['request_limit']) => $id];
        $this->state = $this->stateFor($raw);
        self::assertSame('sealed', $observer->reconcile($id)['status']);
    }

    public function testNewNestedFieldRestorePreservesUnrelatedSibling(): void
    {
        $this->state = $this->absentState();
        $old = (new RateLimitSettings())->all();
        $new = $old;
        $new['endpoint_profiles']['login_post']['enabled'] = true;
        $result = $this->backup->apply('pre_hardening_save', RateLimitSettings::OPTION_NAME, $old, $new);
        $this->nextRequest();
        $this->backup->reconcile($result['restore_id']);
        $raw = $this->state['value'];
        $raw['endpoint_profiles']['login_post']['limit'] = 15;
        $this->state = $this->stateFor($raw);
        $this->nextRequest();
        $this->backup->restore($result['restore_id']);
        $this->nextRequest();
        $this->backup->reconcile($result['restore_id']);
        $this->nextRequest();
        $this->backup->reconcile($result['restore_id']);
        self::assertSame(['endpoint_profiles' => ['login_post' => ['limit' => 15]]], $this->state['value']);
    }

    /** @param array<string,mixed> $value @return array<string,mixed> */
    private function stateFor(array $value): array
    {
        return ['exists' => true, 'value' => $value, 'raw' => serialize($value), 'autoload' => 'no'];
    }

    /** @return array<string,mixed> */
    private function absentState(): array
    {
        return ['exists' => false, 'value' => null, 'raw' => null, 'autoload' => null];
    }

    private function nextRequest(): void
    {
        $this->sessionId++;
        $this->backup = $this->newBackup();
    }

    private function newBackup(): TargetedOptionBackup
    {
        return new TargetedOptionBackup(
            new TargetedOptionJournal(new FileStorage($this->base), 'test-secret'),
            function (): array { return $this->state; },
            function (array $expected, array $desired): bool {
                if ($expected !== $this->state) {
                    return false;
                }
                $this->state = $desired['exists'] ? $this->stateFor($desired['value']) : $this->absentState();
                return true;
            },
            function (): array { return $this->session(); },
            $this->requestId(),
            function (): array { return ['identity' => $this->session(), 'state' => $this->state, 'writer_closed' => false]; }
        );
    }

    /** @return array{host:string,port:int,id:int,isolation:string} */
    private function session(): array
    {
        return ['host' => 'db', 'port' => 3306, 'id' => $this->sessionId, 'isolation' => 'REPEATABLE-READ', 'account' => 'shieldx@%', 'database' => 'shieldx_cas_test'];
    }

    private function requestId(): string
    {
        return sprintf('%032x', $this->sessionId);
    }
}
