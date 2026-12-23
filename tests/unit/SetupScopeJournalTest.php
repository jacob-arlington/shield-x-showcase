<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\SetupScopeJournal;
use ShieldX\Storage\FileStorage;

final class SetupScopeJournalTest extends TestCase
{
    /** @var string */
    private $base;
    /** @var string */
    private $id = 'restore-20261121-120000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    protected function setUp(): void
    {
        $this->base = sys_get_temp_dir() . '/shieldx-scope-' . bin2hex(random_bytes(8));
        $storage = new FileStorage($this->base);
        $storage->ensure();
        mkdir($this->base . '/restore-points/' . $this->id, 0700, true);
    }

    public function testJournalRequiresCompleteVerifiedReceiptsBeforeExport(): void
    {
        $journal = new SetupScopeJournal(new FileStorage($this->base), 'test-secret');
        $journal->create($this->id, ['options' => ['raw' => "s:3:\"a\\0\";"]]);
        $path = $this->base . '/restore-points/' . $this->id . '/setup-scope.receipt';
        self::assertStringNotContainsString('"raw"', (string) file_get_contents($path));
        $journal->begin($this->id, 'options', ['raw' => "s:3:\"a\\0\";"], ['raw' => 'new']);
        self::assertSame('attempted', $journal->read($this->id)['components']['options']['status']);
        try {
            $journal->seal($this->id);
            self::fail('An attempted mutation must not be sealed.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('uncertain', $error->getMessage());
        }
        $journal->complete($this->id, 'options', ['raw' => 'new']);
        $journal->seal($this->id);
        self::assertSame('sealed', $journal->read($this->id)['status']);
        self::assertSame(hash_file('sha256', $path), $journal->sealedArtifact($this->id)['sha256']);
    }

    public function testReceiptIsBoundToPointAndRejectsTampering(): void
    {
        $journal = new SetupScopeJournal(new FileStorage($this->base), 'test-secret');
        $journal->create($this->id, ['options' => ['value' => 'private']]);
        $path = $this->base . '/restore-points/' . $this->id . '/setup-scope.receipt';
        file_put_contents($path, (string) file_get_contents($path) . 'x');
        $this->expectException(\RuntimeException::class);
        $journal->read($this->id);
    }

    public function testSetupReceiptOnlyKeepsPreimagesForComponentsItChanges(): void
    {
        $journal = new SetupScopeJournal(new FileStorage($this->base), 'test-secret');
        $rate = ['row' => null];
        $unrelated = ['row' => ['value' => base64_encode('unrelated'), 'autoload' => 'no']];
        $journal->create($this->id, ['option.rate' => $rate, 'option.unrelated' => $unrelated], true);
        $prepared = $journal->read($this->id)['components'];
        self::assertArrayNotHasKey('before', $prepared['option.rate']);
        self::assertArrayNotHasKey('before', $prepared['option.unrelated']);

        $after = ['row' => ['value' => base64_encode('changed'), 'autoload' => 'no']];
        $journal->begin($this->id, 'option.rate', $rate, $after);
        $journal->completeOption($this->id, 'option.rate', $after);
        $journal->confirmUnchanged($this->id, 'option.unrelated', $unrelated);
        $journal->seal($this->id);
        $sealed = $journal->read($this->id)['components'];
        self::assertSame($rate, $sealed['option.rate']['before']);
        self::assertSame($after, $sealed['option.rate']['intent']);
        self::assertSame(['status' => 'unchanged'], $sealed['option.unrelated']);
    }

    public function testRepeatedWritesKeepOriginalBeforeAndVerifyActualOptionValue(): void
    {
        $journal = new SetupScopeJournal(new FileStorage($this->base), 'test-secret');
        $journal->create($this->id, [
            'option.sample' => ['row' => ['value' => 'MQ==', 'autoload' => 'yes']],
            'file.root' => ['state' => 'unchanged'],
        ]);
        $journal->begin($this->id, 'option.sample', ['row' => ['value' => 'MQ==', 'autoload' => 'yes']], ['row' => ['value' => 'Mg==', 'autoload' => '*']]);
        $journal->completeOption($this->id, 'option.sample', ['row' => ['value' => 'Mg==', 'autoload' => 'no']]);
        $journal->begin($this->id, 'option.sample', ['row' => ['value' => 'Mg==', 'autoload' => 'no']], ['row' => ['value' => 'Mw==', 'autoload' => '*']]);
        $journal->completeOption($this->id, 'option.sample', ['row' => ['value' => 'Mw==', 'autoload' => 'no']]);
        $journal->confirmUnchanged($this->id, 'file.root', ['state' => 'unchanged']);
        $journal->seal($this->id);
        $data = $journal->read($this->id);
        self::assertSame('MQ==', $data['components']['option.sample']['before']['row']['value']);
        self::assertSame('Mw==', $data['components']['option.sample']['intent']['row']['value']);
        self::assertSame('sealed', $data['status']);
    }

    public function testInterruptedRepeatedOptionWriteReconcilesOnlyKnownStates(): void
    {
        $journal = new SetupScopeJournal(new FileStorage($this->base), 'test-secret');
        $before = ['row' => ['value' => base64_encode('before'), 'autoload' => 'no']];
        $middle = ['row' => ['value' => base64_encode('middle'), 'autoload' => 'yes']];
        $last = ['row' => ['value' => base64_encode('last'), 'autoload' => '*']];
        $journal->create($this->id, ['option.example' => $before]);
        $journal->begin($this->id, 'option.example', $before, ['row' => ['value' => base64_encode('middle'), 'autoload' => '*']]);
        $journal->completeOption($this->id, 'option.example', $middle);
        $journal->begin($this->id, 'option.example', $middle, $last);
        $journal->reconcileAttempt($this->id, 'option.example', $middle);
        $component = $journal->read($this->id)['components']['option.example'];
        self::assertSame($before, $component['before']);
        self::assertSame($middle, $component['intent']);
        self::assertSame('completed', $component['status']);
    }

    public function testInterruptedWriteRejectsUnknownActualState(): void
    {
        $journal = new SetupScopeJournal(new FileStorage($this->base), 'test-secret');
        $before = ['row' => ['value' => base64_encode('before'), 'autoload' => 'no']];
        $journal->create($this->id, ['option.example' => $before]);
        $journal->begin($this->id, 'option.example', $before, ['row' => ['value' => base64_encode('after'), 'autoload' => '*']]);
        $this->expectException(\RuntimeException::class);
        $journal->reconcileAttempt($this->id, 'option.example', ['row' => ['value' => base64_encode('other'), 'autoload' => 'yes']]);
    }

    public function testInterruptedOptionWriteAcceptsIntendedValueAndRecordsActualAutoload(): void
    {
        $journal = new SetupScopeJournal(new FileStorage($this->base), 'test-secret');
        $before = ['row' => null];
        $actual = ['row' => ['value' => base64_encode('after'), 'autoload' => 'auto-off']];
        $journal->create($this->id, ['option.example' => $before]);
        $journal->begin($this->id, 'option.example', $before, ['row' => ['value' => base64_encode('after'), 'autoload' => '*']]);
        $journal->reconcileAttempt($this->id, 'option.example', $actual);
        self::assertSame($actual, $journal->read($this->id)['components']['option.example']['intent']);
    }
}
