<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\SetupOptionDiff;

final class SetupOptionDiffTest extends TestCase
{
    public function testCapturesChangedFieldsAndPreservesLaterEdits(): void
    {
        $before = $this->row(['mode' => 'log_only', 'allow' => ['plugin-a']]);
        $after = $this->row(['mode' => 'enforce', 'allow' => ['plugin-a']]);
        $scope = SetupOptionDiff::capture($before, $after);

        self::assertSame([['settings', 'mode']], array_column($scope['fields'], 'path'));
        self::assertNull($scope['autoload']);
        $current = $this->row(['mode' => 'enforce', 'allow' => ['plugin-b']], 'yes');
        self::assertSame($this->row(['mode' => 'log_only', 'allow' => ['plugin-b']], 'yes'), SetupOptionDiff::restore($current, $scope));

        $this->expectException(RuntimeException::class);
        SetupOptionDiff::restore($this->row(['mode' => 'disabled', 'allow' => ['plugin-b']]), $scope);
    }

    public function testCreatedOptionIsRemovedOnlyWhenNoLaterFieldsRemain(): void
    {
        $after = $this->row(['section' => ['enabled' => true]]);
        $scope = SetupOptionDiff::capture(null, $after);
        self::assertNull(SetupOptionDiff::restore($after, $scope));
        $current = $this->row(['section' => ['enabled' => true, 'delay' => 10]], 'yes');
        self::assertSame($this->row(['section' => ['delay' => 10]], 'yes'), SetupOptionDiff::restore($current, $scope));

        $this->expectException(RuntimeException::class);
        SetupOptionDiff::restore($this->row(['section' => ['enabled' => true]], 'yes'), $scope);
    }

    public function testRestoresRemovedRowAndAutoloadOnlyChange(): void
    {
        $before = $this->row(['mode' => 'log_only']);
        self::assertSame($before, SetupOptionDiff::restore(null, SetupOptionDiff::capture($before, null)));
        $scope = SetupOptionDiff::capture($before, $this->row(['mode' => 'log_only'], 'yes'));
        self::assertSame([], $scope['fields']);
        self::assertSame($this->row(['mode' => 'changed later']), SetupOptionDiff::restore($this->row(['mode' => 'changed later'], 'yes'), $scope));

        $this->expectException(RuntimeException::class);
        SetupOptionDiff::restore($this->row(['mode' => 'log_only'], 'auto-on'), $scope);
    }

    private function row(array $value, string $autoload = 'no'): array
    {
        return ['value' => base64_encode(serialize($value)), 'autoload' => $autoload];
    }
}
