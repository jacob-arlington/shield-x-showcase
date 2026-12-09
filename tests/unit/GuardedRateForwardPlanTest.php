<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\GuardedRateForwardPlan;
use ShieldX\Security\RateLimitSettings;

final class GuardedRateForwardPlanTest extends TestCase
{
    public function testPreparedFieldsAreMergedWithoutLosingUnrelatedValues(): void
    {
        $id = 'target-20261201-120000-' . str_repeat('a', 32);
        $path = ['profiles', 'login', 'limit'];
        $receipt = ['restore_id' => $id, 'status' => 'prepared', 'targets' => [[
            'option' => RateLimitSettings::OPTION_NAME, 'path' => $path, 'option_before_exists' => true,
            'before' => ['exists' => true, 'value' => 10], 'after' => ['exists' => true, 'value' => 20],
        ]]];
        $value = ['profiles' => ['login' => ['limit' => 10, 'other' => 'keep']], 'unrelated' => true];
        $actual = unserialize(GuardedRateForwardPlan::build($receipt, ['exists' => true, 'raw' => serialize($value), 'autoload' => 'off']), ['allowed_classes' => false]);
        $value['profiles']['login']['limit'] = 20;
        $value[RateLimitSettings::TARGETED_FIELD_REVISIONS] = [RateLimitSettings::targetedFieldKey($path) => $id];
        self::assertSame($value, $actual);
        $value['profiles']['login']['limit'] = 11;
        $this->expectException(\RuntimeException::class);
        GuardedRateForwardPlan::build($receipt, ['exists' => true, 'raw' => serialize($value), 'autoload' => 'off']);
    }
}
