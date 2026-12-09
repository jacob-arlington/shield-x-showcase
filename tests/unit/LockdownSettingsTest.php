<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\LockdownSettings;

final class LockdownSettingsTest extends TestCase
{
    public function testDefaultPolicyMatchesSharedHostingLockdownDefaults(): void
    {
        $settings = new LockdownSettings();
        $policy = $settings->policy();

        self::assertFalse($settings->enabled());
        self::assertTrue($policy['read_only_enabled']);
        self::assertTrue($policy['no_exec_enabled']);
        self::assertFalse($policy['disable_file_mods']);
        self::assertTrue($policy['directory_index_off']);
        self::assertArrayNotHasKey('disable_file_editor', $policy);
        self::assertArrayNotHasKey('security_headers_enabled', $policy);
    }

    public function testAllowlistSanitizesUnsafePaths(): void
    {
        $policy = LockdownSettings::normalizePolicy([
            'allowlist' => "wp-content/uploads/safe\n../bad\nwp-content/uploads/tool.php\n",
        ]);

        self::assertSame([
            'wp-content/uploads/safe',
            'wp-content/uploads/tool.php',
        ], $policy['allowlist']);
    }

    public function testSavingPolicyReplacesRemovedAllowlistEntries(): void
    {
        $settings = new LockdownSettings([
            'policy' => [
                'read_only_enabled' => false,
                'allowlist' => ['wp-content/uploads/a', 'wp-content/uploads/b', 'wp-content/uploads/c'],
            ],
        ]);

        $settings->save([
            'policy' => [
                'allowlist' => ['wp-content/uploads/replacement'],
            ],
        ]);

        self::assertSame(['wp-content/uploads/replacement'], $settings->policy()['allowlist']);
        self::assertFalse($settings->policy()['read_only_enabled']);
    }
}
