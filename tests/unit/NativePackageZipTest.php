<?php

declare(strict_types=1);

namespace ShieldX\Maintenance {
    function microtime($asFloat = false)
    {
        if (isset($GLOBALS['shieldx_test_zip_times']) && $asFloat) {
            return array_shift($GLOBALS['shieldx_test_zip_times']);
        }
        return \microtime($asFloat);
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Maintenance\NativePackageZip;
    use ShieldX\Maintenance\PackageCaptureRequired;

    final class NativePackageZipTest extends TestCase
    {
        public function testDeadlineAfterZipClosePreservesResumableFallback(): void
        {
            if (!class_exists(\ZipArchive::class)) {
                self::markTestSkipped('ZipArchive is required.');
            }
            $dir = sys_get_temp_dir() . '/sx-zip-deadline-' . bin2hex(random_bytes(8));
            mkdir($dir, 0700);
            file_put_contents($dir . '/main.php', 'plugin');
            $entries = [];
            $GLOBALS['shieldx_test_zip_times'] = [0.0, 2.0];
            try {
                NativePackageZip::capture($dir . '/main.php', 'main.php', $dir . '/backup.zip', 1.0, $entries);
                self::fail('The deadline should have requested resumable capture.');
            } catch (PackageCaptureRequired $error) {
                self::assertStringContainsString('time budget', $error->getMessage());
                self::assertFileDoesNotExist($dir . '/backup.zip');
            } finally {
                unset($GLOBALS['shieldx_test_zip_times']);
                unlink($dir . '/main.php');
                if (is_file($dir . '/backup.zip')) {
                    unlink($dir . '/backup.zip');
                }
                rmdir($dir);
            }
        }
    }
}
