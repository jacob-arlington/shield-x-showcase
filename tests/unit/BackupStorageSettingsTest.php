<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\BackupStorageSettings;

final class BackupStorageSettingsTest extends TestCase
{
    public function testDefaultsToLocalStorage(): void
    {
        $settings = new BackupStorageSettings();

        self::assertSame(BackupStorageSettings::MODE_LOCAL, $settings->mode());
        self::assertFalse($settings->usesGoogle());
        self::assertTrue($settings->keepsLocal());
    }

    public function testStorageModeIsSanitized(): void
    {
        self::assertSame(BackupStorageSettings::MODE_GOOGLE, BackupStorageSettings::sanitizeMode('google'));
        self::assertSame(BackupStorageSettings::MODE_BOTH, BackupStorageSettings::sanitizeMode('both'));
        self::assertSame(BackupStorageSettings::MODE_LOCAL, BackupStorageSettings::sanitizeMode('../bad'));
    }
}
