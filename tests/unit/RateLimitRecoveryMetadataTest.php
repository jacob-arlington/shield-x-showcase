<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\RateLimitRecoveryMetadata;
use ShieldX\Security\RateLimitSettings;

final class RateLimitRecoveryMetadataTest extends TestCase
{
    public function testOnlyRecoveryMarkersAreRemoved(): void
    {
        $value = ['request_limit' => 121, 'login_failure_limit' => 8, 'unrelated' => ['binary' => "a\0b"], RateLimitSettings::TARGETED_FIELD_REVISIONS => ['hash' => 'old-receipt']];
        $restored = unserialize(RateLimitRecoveryMetadata::stripFromSerialized(serialize($value)), ['allowed_classes' => false]);
        unset($value[RateLimitSettings::TARGETED_FIELD_REVISIONS]);
        self::assertSame($value, $restored);
    }

    public function testUnrelatedSerializedValueIsByteIdentical(): void
    {
        $raw = serialize(['comment' => RateLimitSettings::TARGETED_FIELD_REVISIONS]);
        self::assertSame($raw, RateLimitRecoveryMetadata::stripFromSerialized($raw));
    }

    public function testObjectsWithMarkersFailClosed(): void
    {
        $this->expectException(\RuntimeException::class);
        RateLimitRecoveryMetadata::stripFromSerialized(serialize(['unexpected' => new \stdClass(), RateLimitSettings::TARGETED_FIELD_REVISIONS => ['hash' => 'id']]));
    }

    public function testTrailingDataWithMarkersFailsClosed(): void
    {
        $this->expectException(\RuntimeException::class);
        RateLimitRecoveryMetadata::stripFromSerialized(serialize([RateLimitSettings::TARGETED_FIELD_REVISIONS => ['hash' => 'id']]) . 'extra');
    }
}
