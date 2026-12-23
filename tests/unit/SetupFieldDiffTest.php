<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\SetupFieldDiff;

final class SetupFieldDiffTest extends TestCase
{
    public function testRestoresOnlyChangedFieldsAndPreservesLaterChanges(): void
    {
        $before = ['rate' => ['limit' => 120, 'window' => 60], 'other' => 'keep', 'removed' => null];
        $after = ['rate' => ['limit' => 121, 'window' => 60], 'other' => 'keep', 'added' => ['x' => 1]];
        $changes = SetupFieldDiff::capture($before, $after);
        self::assertCount(3, $changes);
        $current = $after;
        $current['rate']['window'] = 90;
        $current['other'] = 'later';
        $restored = SetupFieldDiff::restore($current, $changes);
        self::assertSame(['limit' => 120, 'window' => 90], $restored['rate']);
        self::assertSame('later', $restored['other']);
        self::assertArrayHasKey('removed', $restored);
        self::assertNull($restored['removed']);
        self::assertArrayNotHasKey('added', $restored);
    }

    public function testChangedFieldConflictRejectsRestore(): void
    {
        $changes = SetupFieldDiff::capture(['setting' => ['value' => 1]], ['setting' => ['value' => 2]]);
        $this->expectException(\RuntimeException::class);
        SetupFieldDiff::restore(['setting' => ['value' => 3]], $changes);
    }

    public function testNoChangeAndUnsupportedObjects(): void
    {
        self::assertSame([], SetupFieldDiff::capture(['a' => 1], ['a' => 1]));
        $this->expectException(\RuntimeException::class);
        SetupFieldDiff::capture(['a' => new \stdClass()], ['a' => 1]);
    }

    public function testNewNestedParentPreservesUnrelatedLaterFields(): void
    {
        $changes = SetupFieldDiff::capture([], ['profiles' => ['login' => ['limit' => 30]]]);
        self::assertSame(['profiles', 'login', 'limit'], $changes[0]['path']);
        self::assertSame([['profiles'], ['profiles', 'login']], $changes[0]['missing_parents']);
        $current = ['profiles' => ['login' => ['limit' => 30, 'other' => 9]]];
        self::assertSame(['profiles' => ['login' => ['other' => 9]]], SetupFieldDiff::restore($current, $changes));
        self::assertSame([], SetupFieldDiff::restore(['profiles' => ['login' => ['limit' => 30]]], $changes));
    }

    public function testOversizedFieldNameIsRejectedBeforeCapture(): void
    {
        $name = str_repeat('a', 1048577);
        $this->expectException(\RuntimeException::class);
        SetupFieldDiff::capture([], [$name => 1]);
    }
}
