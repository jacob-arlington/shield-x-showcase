<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\GuardedRateRestorePlan;
use ShieldX\Security\RateLimitSettings;

final class GuardedRateRestorePlanTest extends TestCase
{
    private const ID = 'target-20261201-120000-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    public function testRestoresOnlyTrackedFieldsAndPreservesOtherChanges(): void
    {
        $target = $this->target(['profiles', 'login', 'limit'], ['exists' => true, 'value' => 10], ['exists' => true, 'value' => 20], true);
        $key = RateLimitSettings::targetedFieldKey($target['path']);
        $otherKey = RateLimitSettings::targetedFieldKey(['other']);
        $value = ['profiles' => ['login' => ['limit' => 20, 'unrelated' => 'later']], 'other' => 7,
            RateLimitSettings::TARGETED_FIELD_REVISIONS => [$key => self::ID, $otherKey => 'other-receipt']];
        $plan = GuardedRateRestorePlan::build($this->receipt([$target]), ['exists' => true, 'raw' => serialize($value), 'autoload' => 'off']);
        $value['profiles']['login']['limit'] = 10;
        unset($value[RateLimitSettings::TARGETED_FIELD_REVISIONS][$key]);
        self::assertSame($value, unserialize($plan['desired_raw'], ['allowed_classes' => false]));
    }

    public function testOriginallyMissingOptionIsDeletedOnlyWhenNowEmpty(): void
    {
        $target = $this->target(['profiles', 'login', 'limit'], ['exists' => false], ['exists' => true, 'value' => 20], false);
        $target['missing_parents'] = [['profiles'], ['profiles', 'login']];
        $key = RateLimitSettings::targetedFieldKey($target['path']);
        $value = ['profiles' => ['login' => ['limit' => 20]], RateLimitSettings::TARGETED_FIELD_REVISIONS => [$key => self::ID]];
        $receipt = $this->receipt([$target]);
        self::assertNull(GuardedRateRestorePlan::build($receipt, ['exists' => true, 'raw' => serialize($value), 'autoload' => 'off'])['desired_raw']);
        $value['profiles']['login']['other'] = 'keep';
        $result = GuardedRateRestorePlan::build($receipt, ['exists' => true, 'raw' => serialize($value), 'autoload' => 'off']);
        self::assertSame(['profiles' => ['login' => ['other' => 'keep']]], unserialize($result['desired_raw'], ['allowed_classes' => false]));
    }

    public function testChangedValueOrRevisionIsRejected(): void
    {
        $target = $this->target(['limit'], ['exists' => true, 'value' => 10], ['exists' => true, 'value' => 20], true);
        $key = RateLimitSettings::targetedFieldKey($target['path']);
        foreach ([['limit' => 21, RateLimitSettings::TARGETED_FIELD_REVISIONS => [$key => self::ID]],
            ['limit' => 20, RateLimitSettings::TARGETED_FIELD_REVISIONS => [$key => 'another']]] as $value) {
            try {
                GuardedRateRestorePlan::build($this->receipt([$target]), ['exists' => true, 'raw' => serialize($value), 'autoload' => 'off']);
                self::fail('A conflicting restore must be rejected.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('changed after this backup', $error->getMessage());
            }
        }
    }

    private function receipt(array $targets): array { return ['restore_id' => self::ID, 'status' => 'sealed', 'targets' => $targets]; }
    private function target(array $path, array $before, array $after, bool $existed): array
    {
        return ['option' => RateLimitSettings::OPTION_NAME, 'path' => $path, 'before' => $before, 'after' => $after,
            'option_before_exists' => $existed, 'missing_parents' => []];
    }
}
