<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\FileTypeSettings;

final class FileTypeSettingsTest extends TestCase
{
    public function testDefaultsMatchTheFocusedCodeAndConfigurationProfile(): void
    {
        self::assertSame([
            'php', 'php0', 'php1', 'php2', 'php3', 'php4', 'php5', 'php6', 'php7', 'php8', 'php9',
            'phtml', 'phar', 'inc', 'js',
            'htaccess', 'env', 'sql', 'json',
            'other',
        ], FileTypeSettings::defaultTypes());
    }

    public function testDefaultsKeepMediaAndArchivesOffForMalwareAndBackup(): void
    {
        $settings = new FileTypeSettings();

        foreach ([FileTypeSettings::CONTEXT_MALWARE, FileTypeSettings::CONTEXT_BACKUP] as $context) {
            self::assertTrue($settings->allowsPath('wp-content/plugins/demo/plugin.php', $context));
            self::assertTrue($settings->allowsPath('wp-content/uploads/obsolete-shell.php5', $context));
            self::assertTrue($settings->allowsPath('wp-content/uploads/strange-name', $context));
            self::assertFalse($settings->allowsPath('wp-config.php.bak', $context));
            self::assertFalse($settings->allowsPath('wp-content/uploads/archive.zip', $context));
            self::assertFalse($settings->allowsPath('wp-content/uploads/2026/07/photo.jpg', $context));
            self::assertFalse($settings->allowsPath('wp-content/uploads/2026/07/document.pdf', $context));
            self::assertFalse($settings->allowsPath('wp-content/uploads/2026/07/movie.mp4', $context));
        }
    }

    public function testMediaAndArchiveTypesCanBeEnabledPerContext(): void
    {
        $settings = new FileTypeSettings([
            FileTypeSettings::CONTEXT_MALWARE => array_merge(FileTypeSettings::defaultTypes(), ['jpg', 'bak']),
            FileTypeSettings::CONTEXT_BACKUP => array_merge(FileTypeSettings::defaultTypes(), ['pdf', 'zip']),
        ]);

        self::assertTrue($settings->allowsPath('wp-content/uploads/photo.jpg', FileTypeSettings::CONTEXT_MALWARE));
        self::assertFalse($settings->allowsPath('wp-content/uploads/photo.jpg', FileTypeSettings::CONTEXT_BACKUP));
        self::assertFalse($settings->allowsPath('wp-content/uploads/report.pdf', FileTypeSettings::CONTEXT_MALWARE));
        self::assertTrue($settings->allowsPath('wp-content/uploads/report.pdf', FileTypeSettings::CONTEXT_BACKUP));
        self::assertTrue($settings->allowsPath('wp-config.php.bak', FileTypeSettings::CONTEXT_MALWARE));
        self::assertFalse($settings->allowsPath('wp-config.php.bak', FileTypeSettings::CONTEXT_BACKUP));
        self::assertFalse($settings->allowsPath('wp-content/uploads/archive.zip', FileTypeSettings::CONTEXT_MALWARE));
        self::assertTrue($settings->allowsPath('wp-content/uploads/archive.zip', FileTypeSettings::CONTEXT_BACKUP));
    }

    public function testPathTokensHandleDotFilesAndUnknownExtensions(): void
    {
        self::assertSame('htaccess', FileTypeSettings::tokenForPath('/var/www/.htaccess'));
        self::assertSame('env', FileTypeSettings::tokenForPath('/var/www/.env.production'));
        self::assertSame('other', FileTypeSettings::tokenForPath('/var/www/wp-content/uploads/webshell.xyz'));
    }
}
