<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Storage\FileStorage;

final class RestoreOptionsAliasTest extends TestCase
{
    /** @dataProvider aliases */
    public function testAmbiguousOptionsTableAliasFailsClosed(string $mode, bool $blocked): void
    {
        $db = new class($mode) {
            public $prefix = 'wp_';
            public $options = 'wp_options';
            public $last_error = '';
            private $mode;
            public function __construct(string $mode) { $this->mode = $mode; }
            public function get_var(string $sql) { return $this->mode; }
        };
        $manager = new DatabaseBackupManager($db, new FileStorage(sys_get_temp_dir() . '/unused-shieldx-alias-test'));
        $method = new \ReflectionMethod($manager, 'assertTransactionalOptionsRestore');
        $method->setAccessible(true);
        if ($blocked) {
            $this->expectException(\RuntimeException::class);
        }
        $method->invoke($manager, [['name' => 'wp_Options']]);
        if (!$blocked) {
            self::assertTrue(true);
        }
    }

    /** @return array<string,array{string,bool}> */
    public static function aliases(): array
    {
        return [
            'case-sensitive database' => ['0', false],
            'case-insensitive database' => ['1', true],
            'case-preserving database' => ['2', true],
            'unknown database behavior' => ['', true],
        ];
    }

    public function testOptionsAndNontransactionalSiblingAreRejectedBeforeMutation(): void
    {
        $db = new class {
            public $prefix = 'wp_';
            public $options = 'wp_options';
            public $last_error = '';
            public function prepare(string $sql, string $name): string { return $sql . ' ' . $name; }
            public function get_row(string $sql, string $format): array { return ['Engine' => strpos($sql, 'wp_posts') !== false ? 'MyISAM' : 'InnoDB']; }
        };
        $manager = new DatabaseBackupManager($db, new FileStorage(sys_get_temp_dir() . '/unused-shieldx-alias-test'));
        $method = new \ReflectionMethod($manager, 'assertTransactionalOptionsRestore');
        $method->setAccessible(true);
        $this->expectException(\RuntimeException::class);
        $method->invoke($manager, [['name' => 'wp_options'], ['name' => 'wp_posts']]);
    }

    public function testRestoringOptionsDoesNotReplayRateReceiptMarkers(): void
    {
        $db = new class {
            public $prefix = 'wp_';
            public $options = 'wp_options';
            public $args = [];
            public function get_results(string $sql, string $format): array
            {
                return [['Field' => 'option_name', 'Extra' => ''], ['Field' => 'option_value', 'Extra' => '']];
            }
            public function prepare(string $sql, ...$args): string
            {
                $this->args = $args;
                return $sql;
            }
            public function query(string $sql): int { return 1; }
        };
        $manager = new DatabaseBackupManager($db, new FileStorage(sys_get_temp_dir() . '/unused-shieldx-alias-test'));
        $restore = new \ReflectionMethod($manager, 'restoreRows');
        $restore->setAccessible(true);
        $original = ['request_limit' => 120];
        $marked = serialize($original + [RateLimitSettings::TARGETED_FIELD_REVISIONS => ['field' => 'old-target']]);

        self::assertSame(1, $restore->invoke($manager, 'wp_Options', [[
            'option_name' => RateLimitSettings::OPTION_NAME,
            'option_value' => $marked,
        ]]));
        self::assertSame([RateLimitSettings::OPTION_NAME, serialize($original)], $db->args);
    }
}
