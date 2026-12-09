<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Autoloader;

final class AutoloaderTest extends TestCase
{
    /** @var string */
    private $baseDir;

    /** @var string */
    private $outsideFile = '';

    protected function setUp(): void
    {
        $this->baseDir = sys_get_temp_dir() . '/shieldx-autoloader-test-' . bin2hex(random_bytes(6));
        mkdir($this->baseDir, 0777, true);
    }

    protected function tearDown(): void
    {
        spl_autoload_unregister([Autoloader::class, 'load']);
        if ($this->outsideFile !== '' && is_file($this->outsideFile)) {
            unlink($this->outsideFile);
        }
        $this->removePath($this->baseDir);
    }

    public function testCachesOnlyResolvedPathsInsideTheRegisteredBaseDirectory(): void
    {
        $className = 'AutoloaderCacheProbe' . bin2hex(random_bytes(4));
        $class = 'ShieldX\\' . $className;
        $file = $this->baseDir . '/' . $className . '.php';
        file_put_contents($file, "<?php\nnamespace ShieldX;\nfinal class {$className} {}\n");

        Autoloader::register($this->baseDir);

        self::assertTrue(class_exists($class));

        $property = new \ReflectionProperty(Autoloader::class, 'resolved');
        if (PHP_VERSION_ID < 80100) {
            $property->setAccessible(true);
        }

        $resolved = $property->getValue();
        self::assertIsArray($resolved);
        self::assertSame(str_replace('\\', '/', (string) realpath($file)), str_replace('\\', '/', (string) ($resolved[$class] ?? '')));

        $outsideName = 'AutoloaderOutsideProbe' . bin2hex(random_bytes(4));
        $this->outsideFile = dirname($this->baseDir) . '/' . $outsideName . '.php';
        file_put_contents($this->outsideFile, "<?php\n");
        $outsideClass = 'ShieldX\\..\\' . $outsideName;

        Autoloader::load($outsideClass);
        $resolved = $property->getValue();
        self::assertArrayNotHasKey($outsideClass, $resolved);
    }

    private function removePath(string $path): void
    {
        if (!file_exists($path)) {
            return;
        }

        if (is_file($path) || is_link($path)) {
            unlink($path);

            return;
        }

        $items = scandir($path);
        if (!is_array($items)) {
            return;
        }

        foreach ($items as $item) {
            if ($item !== '.' && $item !== '..') {
                $this->removePath($path . DIRECTORY_SEPARATOR . $item);
            }
        }

        rmdir($path);
    }
}
