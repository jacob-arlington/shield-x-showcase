<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\BackupStorageSettings;

final class BackupStorageSettingsTest extends TestCase
{
    public function testManagerRejectsUnknownDestination(): void
    {
        update_option(BackupStorageSettings::OPTION_NAME, ['mode' => 'both']);
        \ShieldX\Core\RequestCache::clear();
        $manager = \ShieldX\Maintenance\BackupStorageManager::fromWordPress();
        self::assertFalse($manager->saveMode('bogus')['ok']);
        self::assertSame('both', get_option(BackupStorageSettings::OPTION_NAME)['mode']);
    }

    public function testEmptyUpdateKeepsLatestStorage(): void
    {
        $original = new BackupStorageSettings(['mode' => 'local']);
        self::assertTrue((new BackupStorageSettings())->save(['mode' => 'both']));
        self::assertTrue($original->save([]));
        self::assertSame('both', get_option(BackupStorageSettings::OPTION_NAME)['mode']);
    }

    public function testInvalidDestinationDoesNotDisableDrive(): void
    {
        $settings = new BackupStorageSettings(['mode' => 'both']);
        foreach (['bogus', null, new \stdClass()] as $input) {
            self::assertFalse($settings->save(['mode' => $input]));
            self::assertSame('both', $settings->mode());
        }
    }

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
