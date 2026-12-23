<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Support\PrivateStoragePath;

final class PrivateStoragePathTest extends TestCase
{
    private $root;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/shieldx-private-path-' . bin2hex(random_bytes(8));
        mkdir($this->root . '/served/wordpress', 0700, true);
        mkdir($this->root . '/served/private', 0700, true);
        mkdir($this->root . '/private', 0700, true);
    }

    protected function tearDown(): void
    {
        rmdir($this->root . '/served/wordpress');
        rmdir($this->root . '/served/private');
        rmdir($this->root . '/served');
        rmdir($this->root . '/private');
        rmdir($this->root);
    }

    public function testRejectsPublicSiblingOfWordPressAndUnknownRoots(): void
    {
        PrivateStoragePath::assertOutsideServedRoot($this->root . '/private', $this->root . '/served');
        foreach ([
            [$this->root . '/served/private', $this->root . '/served', $this->root . '/served/wordpress'],
            [$this->root . '/private', $this->root . '/missing', $this->root . '/served/wordpress'],
            [$this->root . '/served/wordpress', $this->root . '/private', $this->root . '/served/wordpress'],
        ] as [$path, $served, $wordpress]) {
            try {
                PrivateStoragePath::assertOutsideServedRoot($path, $served, $wordpress);
                self::fail('Unverified or publicly served storage must not be accepted.');
            } catch (\RuntimeException $error) {
                self::assertNotSame('', $error->getMessage());
            }
        }
    }

    /** Issue 1307: `php wp-cron.php` has no served folder, so every plugin update was refused. */
    public function testCommandLineTaskUsesTheServedFolderThatAnAdministratorRequestProved(): void
    {
        $this->withoutServerRoot(['home' => 'https://example.test/blog', 'siteurl' => 'https://example.test/blog'], function (): void {
            $wordpress = str_replace('\\', '/', (string) realpath(ABSPATH));
            $record = new \ReflectionMethod(PrivateStoragePath::class, 'recordServedRoot');
            if (PHP_VERSION_ID < 80100) {
                $record->setAccessible(true);
            }
            $this->assertCommandLineRefusal();

            // A folder that does not contain this WordPress and the running script proves nothing.
            $record->invoke(null, ['DOCUMENT_ROOT' => $this->root, 'SCRIPT_FILENAME' => __FILE__]);
            $record->invoke(null, ['DOCUMENT_ROOT' => $wordpress, 'SCRIPT_FILENAME' => $this->root]);
            $record->invoke(null, ['SCRIPT_FILENAME' => __FILE__]);
            self::assertFalse(get_option(PrivateStoragePath::SERVED_ROOT_OPTION, false));
            $this->assertCommandLineRefusal();

            $record->invoke(null, ['DOCUMENT_ROOT' => $wordpress, 'SCRIPT_FILENAME' => __FILE__]);
            self::assertSame($wordpress, PrivateStoragePath::documentRoot());
            PrivateStoragePath::assertOutsideServedRoot($this->root . '/private');
            try {
                PrivateStoragePath::assertOutsideServedRoot(__DIR__);
                self::fail('Storage inside the served folder must stay refused.');
            } catch (\RuntimeException $error) {
                self::assertSame('Private storage must be outside the served document root.', $error->getMessage());
            }

            $valid = get_option(PrivateStoragePath::SERVED_ROOT_OPTION);
            update_option(PrivateStoragePath::SERVED_ROOT_OPTION, ['root' => dirname($wordpress)] + $valid);
            $this->assertCommandLineRefusal();
            update_option(PrivateStoragePath::SERVED_ROOT_OPTION, $wordpress);
            $this->assertCommandLineRefusal();
            update_option(PrivateStoragePath::SERVED_ROOT_OPTION, $valid);
            update_option('home', 'http://example.test/blog');
            PrivateStoragePath::assertOutsideServedRoot($this->root . '/private');
            // wp-config.php can build the address from the web request, so a task sees another one.
            $GLOBALS['shieldx_test_stored_options'] = $GLOBALS['shieldx_test_options'];
            update_option('home', 'http://');
            update_option('siteurl', 'http://');
            PrivateStoragePath::assertOutsideServedRoot($this->root . '/private');
            unset($GLOBALS['shieldx_test_stored_options']);
            update_option('siteurl', 'https://example.test/blog');
            update_option('home', 'https://moved.test/blog');
            $this->assertCommandLineRefusal();
        });
    }

    public function testCommandLineTaskUsesWordPressFolderOnlyAtTheWebRoot(): void
    {
        $created = !is_dir(WP_CONTENT_DIR) && mkdir(WP_CONTENT_DIR, 0700, true);
        try {
            $this->withoutServerRoot(['home' => 'https://example.test/', 'siteurl' => 'https://example.test'], function () use ($created): void {
                PrivateStoragePath::assertOutsideServedRoot($this->root . '/private');
                update_option('siteurl', 'https://example.test/wordpress');
                $this->assertCommandLineRefusal();
                update_option('siteurl', '');
                $this->assertCommandLineRefusal();
                if ($created) {
                    // The content folder is not inside the WordPress folder, so another folder is served.
                    update_option('siteurl', 'https://example.test');
                    rmdir(WP_CONTENT_DIR);
                    $this->assertCommandLineRefusal();
                }
            });
        } finally {
            if ($created && is_dir(WP_CONTENT_DIR)) {
                rmdir(WP_CONTENT_DIR);
            }
        }
    }

    public function testAWebRequestWithoutAServedFolderIsNotACommandLineTask(): void
    {
        $command = new \ReflectionMethod(PrivateStoragePath::class, 'commandLine');
        if (PHP_VERSION_ID < 80100) {
            $command->setAccessible(true);
        }
        self::assertTrue($command->invoke(null, 'cli', []));
        foreach (['cgi-fcgi', 'litespeed'] as $sapi) {
            self::assertTrue($command->invoke(null, $sapi, []));
            self::assertFalse($command->invoke(null, $sapi, ['REQUEST_METHOD' => 'GET']));
            self::assertFalse($command->invoke(null, $sapi, ['REMOTE_ADDR' => '192.0.2.1']));
        }
        foreach (['fpm-fcgi', 'apache2handler', 'cli-server'] as $sapi) {
            self::assertFalse($command->invoke(null, $sapi, []));
        }
    }

    /** Issue 1333: the first plugin upload failed when the private storage folder was missing. */
    public function testStagingCreatesAMissingStorageFolderBeforeCheckingIt(): void
    {
        $storage = \ShieldX\Storage\FileStorage::class;
        $base = new \ReflectionProperty($storage, 'wordpressBaseDir');
        if (PHP_VERSION_ID < 80100) {
            $base->setAccessible(true);
        }
        $before = $base->getValue();
        $missing = $this->root . '/private/missing';
        $served = ABSPATH . 'shieldx-served-' . bin2hex(random_bytes(6));
        try {
            $base->setValue(null, $missing);
            self::assertSame($missing . '/targeted-file-stage', \ShieldX\Maintenance\ScopedLocalFile::stagingDirectory());
            $base->setValue(null, $served);
            try {
                \ShieldX\Maintenance\ScopedLocalFile::stagingDirectory();
                self::fail('Storage inside the served folder must stay refused.');
            } catch (\RuntimeException $error) {
                self::assertDirectoryDoesNotExist($served . '/targeted-file-stage');
            }
        } finally {
            $base->setValue(null, $before);
            (new $storage($missing))->remove();
            (new $storage($served))->remove();
        }
    }

    private function assertCommandLineRefusal(): void
    {
        try {
            PrivateStoragePath::assertOutsideServedRoot($this->root . '/private');
            self::fail('An unknown served folder must be refused.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('open any admin page once', $error->getMessage());
        }
    }

    private function withoutServerRoot(array $options, callable $check): void
    {
        $server = $_SERVER['DOCUMENT_ROOT'] ?? null;
        $previous = $GLOBALS['shieldx_test_options'] ?? null;
        $_SERVER['DOCUMENT_ROOT'] = '';
        $GLOBALS['shieldx_test_options'] = $options;
        try {
            $check();
        } finally {
            $_SERVER['DOCUMENT_ROOT'] = $server;
            $GLOBALS['shieldx_test_options'] = $previous;
            unset($GLOBALS['shieldx_test_stored_options']);
        }
    }
}
