<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\TargetedRowDiff;

final class TargetedRowDiffTest extends TestCase
{
    public function testCaptureAndRestoreOnlyChangedColumns(): void
    {
        $changes = TargetedRowDiff::capture(['id' => '8', 'body' => 'old', 'status' => null], ['body' => 'new', 'status' => null]);
        self::assertSame(['body' => ['before' => 'old', 'after' => 'new']], $changes);
        self::assertSame(['body' => 'old'], TargetedRowDiff::restoreColumns(['id' => '8', 'body' => 'new', 'status' => 'later edit'], $changes));
    }

    public function testNoChangeProducesNoSnapshotAndEmptyRestoreFails(): void
    {
        self::assertSame([], TargetedRowDiff::capture(['body' => 'old'], ['body' => 'old']));
        $this->expectException(\RuntimeException::class);
        TargetedRowDiff::restoreColumns(['body' => 'old'], []);
    }

    public function testConflictInAnySelectedColumnRejectsEntireRestore(): void
    {
        $changes = TargetedRowDiff::capture(['a' => '1', 'b' => '2'], ['a' => '3', 'b' => '4']);
        $this->expectException(\RuntimeException::class);
        TargetedRowDiff::restoreColumns(['a' => '3', 'b' => '5'], $changes);
    }

    public function testNullAndBinaryValuesUseExactComparison(): void
    {
        $changes = TargetedRowDiff::capture(['payload' => "a\0b", 'other' => null], ['payload' => null, 'other' => '']);
        self::assertSame(['payload' => "a\0b", 'other' => null], TargetedRowDiff::restoreColumns(['payload' => null, 'other' => ''], $changes));
    }

    /** @dataProvider invalidScopes */
    public function testRejectsUnsupportedOrAmbiguousScope(array $current, array $intended): void
    {
        $this->expectException(\Throwable::class);
        TargetedRowDiff::capture($current, $intended);
    }

    public function invalidScopes(): array
    {
        return [
            'empty' => [[], []],
            'missing' => [[], ['field' => 'x']],
            'bad identifier' => [['x; DROP' => 'a'], ['x; DROP' => 'b']],
            'non-string value' => [['a' => '1'], ['a' => 1]],
            'too large' => [['a' => '1'], ['a' => str_repeat('x', 1048577)]],
        ];
    }
}
