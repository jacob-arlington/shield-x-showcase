<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\UpdateTargetPlanner;

final class UpdateTargetPlannerTest extends TestCase
{
    /** @var string */
    private $base;

    protected function setUp(): void
    {
        $this->base = sys_get_temp_dir() . '/shieldx-update-plan-' . bin2hex(random_bytes(8));
        mkdir($this->base . '/plugins/demo', 0700, true);
        mkdir($this->base . '/themes/example', 0700, true);
        file_put_contents($this->base . '/plugins/demo/main.php', '<?php');
        file_put_contents($this->base . '/plugins/standalone.php', '<?php');
    }

    protected function tearDown(): void
    {
        $iterator = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->base, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($iterator as $path) {
            if ($path->isDir() && !$path->isLink()) {
                rmdir($path->getPathname());
            } else {
                unlink($path->getPathname());
            }
        }
        rmdir($this->base);
    }

    public function testDisabledByDefault(): void
    {
        $result = $this->planner()->plan(['type' => 'plugin', 'action' => 'update', 'plugin' => 'demo/main.php']);
        self::assertSame('disabled', $result['status']);
        self::assertSame([], $result['targets']);
        self::assertFalse($result['safe_to_apply']);
    }

    /** @runInSeparateProcess */
    public function testPluginDirectoryAndSingleFileAreDistinctReviewOnlyScopes(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $plan = $this->planner()->plan(['type' => 'plugin', 'action' => 'update', 'plugins' => ['demo/main.php', 'standalone.php', 'demo/main.php']]);
        self::assertSame('partial', $plan['status']);
        self::assertSame([
            ['path' => realpath($this->base . '/plugins/demo'), 'kind' => 'directory'],
            ['path' => realpath($this->base . '/plugins/standalone.php'), 'kind' => 'file'],
        ], $plan['targets']);
        self::assertFalse($plan['safe_to_apply']);
        self::assertSame('unsupported', $plan['database_migrations']);
        self::assertStringContainsString('database migrations', implode(' ', $plan['warnings']));
    }

    /** @runInSeparateProcess */
    public function testThemeUsesItsOwnWordPressThemeRoot(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $plan = $this->planner()->plan(['type' => 'theme', 'action' => 'update', 'theme' => 'example']);
        self::assertSame([['path' => realpath($this->base . '/themes/example'), 'kind' => 'directory']], $plan['targets']);
        self::assertSame('partial', $plan['status']);
    }

    /**
     * @runInSeparateProcess
     * @dataProvider unsupportedMetadata
     */
    public function testUnsupportedMetadataNeverInventsPaths(array $extra): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $plan = $this->planner()->plan($extra);
        self::assertSame('unsupported', $plan['status']);
        self::assertSame([], $plan['targets']);
        self::assertFalse($plan['safe_to_apply']);
    }

    public function unsupportedMetadata(): array
    {
        return [
            'core with no file manifest' => [['type' => 'core', 'action' => 'update']],
            'install without existing target' => [['type' => 'plugin', 'action' => 'install', 'plugin' => 'new/main.php']],
            'bulk preinstall missing type' => [['plugin' => 'demo/main.php']],
            'missing plugin' => [['type' => 'plugin', 'action' => 'update']],
            'missing existing file' => [['type' => 'plugin', 'action' => 'update', 'plugin' => 'demo/missing.php']],
            'missing theme' => [['type' => 'theme', 'action' => 'update', 'theme' => 'missing']],
            'traversal' => [['type' => 'plugin', 'action' => 'update', 'plugin' => '../main.php']],
            'absolute path' => [['type' => 'plugin', 'action' => 'update', 'plugin' => '/tmp/evil.php']],
            'nested path' => [['type' => 'plugin', 'action' => 'update', 'plugin' => 'demo/sub/main.php']],
            'backslash path' => [['type' => 'plugin', 'action' => 'update', 'plugin' => 'demo\\main.php']],
            'mixed types' => [['type' => 'plugin', 'action' => 'update', 'plugin' => 'demo/main.php', 'theme' => 'example']],
            'invalid list' => [['type' => 'plugin', 'action' => 'update', 'plugins' => ['demo/main.php', false]]],
        ];
    }

    /** @runInSeparateProcess */
    public function testSymbolicLinksAreRejected(): void
    {
        if (!function_exists('symlink') || !symlink($this->base . '/themes/example', $this->base . '/themes/link')) {
            self::markTestSkipped('Symlinks are unavailable.');
        }
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $plan = $this->planner()->plan(['type' => 'theme', 'action' => 'update', 'theme' => 'link']);
        self::assertSame('unsupported', $plan['status']);
        self::assertSame([], $plan['targets']);
    }

    /** @runInSeparateProcess */
    public function testPluginSymlinkEntryAndSymlinkDirectoryAreRejected(): void
    {
        if (!function_exists('symlink') || !symlink($this->base . '/plugins/standalone.php', $this->base . '/plugins/demo/link.php')
            || !symlink($this->base . '/plugins/demo', $this->base . '/plugins/link')) {
            self::markTestSkipped('Symlinks are unavailable.');
        }
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        foreach (['demo/link.php', 'link/main.php'] as $entry) {
            $plan = $this->planner()->plan(['type' => 'plugin', 'action' => 'update', 'plugin' => $entry]);
            self::assertSame('unsupported', $plan['status']);
            self::assertSame([], $plan['targets']);
        }
    }

    private function planner(): UpdateTargetPlanner
    {
        return new UpdateTargetPlanner($this->base . '/plugins', function (): string { return $this->base . '/themes'; });
    }
}
