<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\FileTypeSettings;

final class FileTypeSettingsTest extends TestCase
{
    public function testMalwareSaveKeepsBackupSelection(): void
    {
        $settings = new FileTypeSettings();
        self::assertTrue($settings->save(['backup' => ['jpg'], 'malware' => ['php']]));
        self::assertTrue($settings->save(['malware' => ['js']]));
        self::assertSame(['jpg'], $settings->selected('backup'));
    }

    public function testRejectsMalformedExtensions(): void
    {
        $settings = new FileTypeSettings();
        self::assertTrue($settings->save(['backup' => ['.JPG']]));
        self::assertFalse($settings->save(['backup' => ['p/h/p']]));
        self::assertFalse($settings->save(['backup' => ['php', 'p/h/p']]));
        self::assertSame(['jpg'], $settings->selected('backup'));
    }

    public function testUnsupportedSelectionDoesNotResetBackupTypes(): void
    {
        $settings = new FileTypeSettings();
        self::assertTrue($settings->save(['backup' => ['jpg']]));
        self::assertFalse($settings->save(['backup' => ['jpg_typo']]));
        self::assertSame(['jpg'], $settings->selected('backup'));
        self::assertTrue($settings->save(['backup' => []]));
    }

    public function testDefaultsMatchTheFocusedCodeAndConfigurationProfile(): void
    {
        self::assertSame([
            'php', 'php0', 'php1', 'php2', 'php3', 'php4', 'php5', 'php6', 'php7', 'php8', 'php9',
            'phtml', 'pht', 'phps', 'phar', 'inc', 'js',
            'htaccess', 'env', 'sql', 'json',
            'other',
        ], FileTypeSettings::defaultTypes());
    }

    /** Issue 1373: a full site backup must be able to repair a stylesheet, but a saved choice stays as it is. */
    public function testOnlyTheBackupDefaultAddsTextFilesOfThemesAndPlugins(): void
    {
        $added = ['css', 'html', 'htm', 'txt', 'xml', 'md'];
        self::assertSame(array_merge(FileTypeSettings::defaultTypes(), $added), FileTypeSettings::defaultTypes('backup'));
        $settings = new FileTypeSettings();
        self::assertEqualsCanonicalizing(FileTypeSettings::defaultTypes('backup'), $settings->selected('backup'));
        self::assertEqualsCanonicalizing(FileTypeSettings::defaultTypes(), $settings->selected('malware'));
        self::assertTrue($settings->allowsPath('wp-content/themes/demo/style.css', 'backup'));
        self::assertFalse($settings->allowsPath('wp-content/themes/demo/style.css', 'malware'));
        // 2.7.16 saved both lists when the owner changed one of them.
        $saved = new FileTypeSettings(['backup' => FileTypeSettings::defaultTypes(), 'malware' => ['php', 'css']]);
        self::assertEqualsCanonicalizing(FileTypeSettings::defaultTypes(), $saved->selected('backup'));
    }

    /** Issues 1410 and 1420. */
    public function testBackupTreatsSimilarTypesLikeTheirCheckboxAndTheScannerDoesNot(): void
    {
        $off = ['site.tgz', 'a.tar.bz2', 'a.tbz2', 'a.txz', 'a.xz', 'a.zst', 'a.7z', 'a.RAR', 'a.wpress', 'a.daf', 'a.jpa', 'a.jps', 'a.j01', 'a.z01', 'a.zip.001',
            'v.mkv', 'v.m4v', 'p.heic', 'p.heif', 'p.tif', 'p.tiff', 'p.bmp', 'p.psd', 's.m4a', 's.flac', 'f.eot', 'f.otf',
            'error_log', 'wp-admin/error_log', 'php_errorlog', 'error_log-20261226', 'error_log.1'];
        $on = ['shell', 'x.unknown', 'my_error_log', 'error_log.php', 'error_log_backup.php7', 'notes.001', 'a.zip01x'];
        $settings = new FileTypeSettings();
        foreach ($off as $path) {
            self::assertFalse($settings->backsUp($path), $path);
        }
        foreach ($on as $path) {
            self::assertTrue($settings->backsUp($path), $path);
        }
        $all = new FileTypeSettings(['backup' => array_keys(FileTypeSettings::labels())]);
        foreach (array_merge($off, $on) as $path) {
            self::assertTrue($all->backsUp($path), $path);
            if ($path !== 'f.otf') {
                // The scanners read exactly the same files as before.
                self::assertTrue($settings->allowsPath($path, FileTypeSettings::CONTEXT_MALWARE), $path);
                self::assertTrue($settings->allowsPath($path, FileTypeSettings::CONTEXT_BACKUP), $path);
            }
        }
        self::assertTrue((new FileTypeSettings(['backup' => ['php', 'zip', 'log']]))->backsUp('a.7z'));
        self::assertFalse((new FileTypeSettings(['backup' => ['php', 'zip', 'log']]))->backsUp('p.heic'));
    }

    public function testNoticeNamesTheKindsOfFilesThatABackupLeavesOut(): void
    {
        $all = array_keys(FileTypeSettings::labels());
        self::assertSame('', FileTypeSettings::leftOutNotice($all));
        self::assertSame('These kinds of files are not included: fonts.', FileTypeSettings::leftOutNotice(array_diff($all, ['ttf', 'otf', 'woff', 'woff2'])));
        $old = FileTypeSettings::leftOutNotice(FileTypeSettings::defaultTypes());
        foreach (['pictures', 'videos', 'fonts', 'archives', 'CSS', 'HTML'] as $kind) {
            self::assertStringContainsString($kind, $old);
        }
        self::assertStringContainsString('JPG', FileTypeSettings::leftOutNotice(array_diff($all, ['jpg'])));
        self::assertStringContainsString('does not record', FileTypeSettings::leftOutNotice(null));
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
