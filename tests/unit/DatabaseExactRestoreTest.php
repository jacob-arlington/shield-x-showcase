<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Storage\FileStorage;

/** A restore must write back every column and every character, or stop before it changes a table. */
final class DatabaseExactRestoreTest extends TestCase
{
    /** @var string */
    private $root;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/shieldx-exact-' . bin2hex(random_bytes(6));
        unset($GLOBALS['shieldx_test_filter_callbacks']['pre_get_table_charset']);
    }

    protected function tearDown(): void
    {
        $remove = static function (string $path) use (&$remove): void {
            foreach (is_dir($path) ? array_diff((array) scandir($path), ['.', '..']) : [] as $name) {
                is_dir($path . '/' . $name) ? $remove($path . '/' . $name) : unlink($path . '/' . $name);
            }
            is_dir($path) && rmdir($path);
        };
        $remove($this->root);
        unset($GLOBALS['shieldx_test_filter_callbacks']['pre_get_table_charset']);
    }

    /** @return mixed */
    private function invoke(DatabaseBackupManager $manager, string $name, ...$args)
    {
        $method = new \ReflectionMethod($manager, $name);
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        return $method->invoke($manager, ...$args);
    }

    public function testResumableVerificationAndPortableRecovery(): void
    {
        $manager = new DatabaseBackupManager(new ExactRestoreWpdb(['id']), new FileStorage($this->root));
        $id = 'db-20261222-170809-23e5058ff4be6be5dd00fad9a979d1d6';
        self::assertSame('missing', $manager->verifyArchiveIntegrity($id)['status']);
        mkdir($manager->backupDirectory(), 0700, true);
        $path = $this->invoke($manager, 'backupPath', $id, true);
        $zip = new \ZipArchive();
        self::assertTrue($zip->open($path, \ZipArchive::CREATE));
        $table = ['name' => 'wp_data', 'create_sql' => 'CREATE TABLE wp_data (id text) ENGINE=MyISAM', 'rows_exported' => 2];
        $engines = $this->invoke($manager, 'restoreEngines', [$table, ['name' => 'wp_unknown'], ['name' => 'wp_ok', 'create_sql' => 'CREATE TABLE wp_ok (id int) ENGINE=InnoDB']]);
        self::assertSame(['wp_data' => 'MYISAM', 'wp_unknown' => 'UNKNOWN', 'wp_ok' => 'INNODB'], $engines);
        foreach (['first', str_repeat('secret row', 120000)] as $n => $value) {
            $raw = json_encode([['id' => $value]]);
            $name = sprintf('parts/table-000000-page-%012d.json', $n);
            $table['pages'][] = ['path' => $name, 'bytes' => strlen($raw), 'sha256' => hash('sha256', $raw), 'rows' => 1];
            $zip->addFromString($name, $raw);
        }
        $manifest = ['backup_id' => $id, 'format' => 'shieldx-db-json-v2', 'tables' => [$table]];
        $manifest['signature'] = ['value' => $this->invoke($manager, 'signPayload', $manifest)];
        $zip->addFromString($id . '.json', json_encode($manifest));
        self::assertTrue($zip->close());
        $step = $manager->verifyArchiveIntegrity($id, 0);
        self::assertSame('running', $step['status']);
        self::assertSame('verified', $manager->verifyArchiveIntegrity($id, 0, $step['cursor'])['status']);
        self::assertSame('changed', $manager->verifyArchiveIntegrity($id, 0, ['identity' => 'old'])['status']);

        $key = \ShieldX\Maintenance\PortableBackup::key($this->root . '/key', true);
        $copy = $this->root . '/copy';
        \ShieldX\Maintenance\PortableBackup::seal($copy, $key, 'site-a', static function ($writer) use ($manager, $id) {
            return $manager->verifyArchiveIntegrity($id, 0, [], $writer);
        });
        $stored = file_get_contents($copy);
        self::assertStringNotContainsString('secret row', $stored);
        self::assertStringNotContainsString('wp_data', $stored);
        $out = $this->root . '/out';
        foreach ([[random_bytes(32), 'site-a', $stored], [$key, 'site-b', $stored], [$key, 'site-a', substr($stored, 0, -2)],
            [$key, 'site-a', $stored . '!'], [$key, 'site-a', substr_replace($stored, '!', 120, 1)]] as [$candidate, $scope, $bytes]) {
            file_put_contents($copy, $bytes);
            try {
                \ShieldX\Maintenance\PortableBackup::recover($copy, $candidate, $scope, $out);
                self::fail('Expected rejection before extraction');
            } catch (\RuntimeException $error) {
                self::assertDirectoryDoesNotExist($out);
            }
        }
        file_put_contents($copy, $stored);
        \ShieldX\Maintenance\PortableBackup::recover($copy, $key, 'site-a', $out);
        self::assertSame($raw, file_get_contents($out . '/' . $id . '/0/1.json'));
        self::assertTrue($zip->open($path));
        $zip->addFromString($name, '[]');
        $zip->close();
        self::assertSame('invalid', $manager->verifyArchiveIntegrity($id)['status']);
    }

    public function testIssue1408EveryColumnNameOfTheServerIsWrittenBack(): void
    {
        $names = ['id', 'Phone Number', "na\xC3\xAFve", 'a.b', '50%', '%s x', 'b`t', "q'x\"y", '2024'];
        $db = new ExactRestoreWpdb($names);
        $manager = new DatabaseBackupManager($db, new FileStorage($this->root));
        $row = array_combine($names, array_map('strval', array_keys($names)));

        self::assertSame(1, $this->invoke($manager, 'restoreRows', 'wp_book', [$row]));
        self::assertStringStartsWith(
            "INSERT INTO `wp_book` (`id`,`Phone Number`,`na\xC3\xAFve`,`a.b`,`50%`,`%s x`,`b``t`,`q'x\"y`,`2024`) VALUES ('0','1','2'",
            (string) end($db->queries)
        );
        self::assertStringContainsString(
            '`50%`, `%s x`',
            (string) $this->invoke(new DatabaseBackupManager(new ExactRestoreWpdb(['50%', '%s x'], ['50%', '%s x']), new FileStorage($this->root)), 'prepareTableRowsQuery', 'wp_book', 10, 0)
        );
    }

    public function testIssue1408ASavedColumnWithoutAPlaceStopsBeforeAnyChange(): void
    {
        $db = new ExactRestoreWpdb(['id', 'Phone Number']);
        $manager = new DatabaseBackupManager($db, new FileStorage($this->root));
        $table = ['name' => 'wp_book', 'create_sql' => '', 'rows' => [['id' => '1', 'Phone Number' => '555']], 'rows_exported' => 1];
        self::assertTrue($this->invoke($manager, 'restoreValidatedBackup', [], 'fixture', [$table], false)['ok']);

        $db->columns = ['id'];
        $db->queries = [];
        $result = $this->invoke($manager, 'restoreValidatedBackup', [], 'fixture', [$table], false);
        self::assertFalse($result['ok']);
        self::assertStringContainsString('wp_book', $result['message']);
        self::assertSame([], $db->queries);

        // The check looks at this site only for a restore. A download or a cleanup must accept the same archive.
        self::assertTrue($this->invoke($manager, 'archiveRowsValid', [], [$table], null));
        self::assertFalse($this->invoke($manager, 'archiveRowsValid', [], [$table], null, true));

        // The server would compute this column now, so an entered value would be lost.
        $db->columns = ['id', 'Phone Number'];
        $db->generated = 'Phone Number';
        $table['create_sql'] = "CREATE TABLE `wp_book` (\n  `id` int NOT NULL,\n  `Phone Number` varchar(20) DEFAULT NULL\n)";
        self::assertFalse($this->invoke($manager, 'archiveRowsValid', [], [$table], null, true));
        $table['create_sql'] = "CREATE TABLE `wp_book` (\n  `id` int NOT NULL,\n  `Phone Number` varchar(20) GENERATED ALWAYS AS (concat(`id`)) VIRTUAL\n)";
        self::assertTrue($this->invoke($manager, 'archiveRowsValid', [], [$table], null, true));
    }

    public function testIssue1413AKeyColumnMayHaveAnyName(): void
    {
        $db = new ExactRestoreWpdb(['Order No', '50% x', 'v'], ['Order No', '50% x']);
        $manager = new DatabaseBackupManager($db, new FileStorage($this->root));
        self::assertSame(['Order No', '50% x'], $this->invoke($manager, 'tablePrimaryKeyColumns', 'wp_book'));
        self::assertSame(' ORDER BY `Order No`, `50% x`', $this->invoke($manager, 'tableOrderBySql', 'wp_book'));
        self::assertStringEndsWith("LIMIT 5, 10", (string) $this->invoke($manager, 'prepareTableRowsQuery', 'wp_book', 10, 5));
        self::assertStringContainsString(
            'WHERE `50% x` > \'7\' ORDER BY `50% x` LIMIT 10',
            (string) $this->invoke($manager, 'prepareTableRowsKeysetQuery', 'wp_book', '50% x', '7', 10)
        );
        // PHP turns this name into a number.
        self::assertStringContainsString("`2024` > 7", (string) $this->invoke($manager, 'prepareTableRowsTupleQuery', 'wp_book', ['2024' => 'number'], '["37"]', 10));
    }

    public function testIssue1413AFailedCopyNamesItsTable(): void
    {
        $db = new ExactRestoreWpdb(['id'], ['']);
        $manager = new DatabaseBackupManager($db, new FileStorage($this->root));
        $job = $manager->startProgressiveBackup(['wp_book'], 0, false);
        $result = $manager->runProgressiveBackupBatch((string) $job['backup_id']);
        self::assertSame('failed', $result['status']);
        self::assertStringContainsString('wp_book', $result['message']);
    }

    /** @runInSeparateProcess */
    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    public function testIssue1409TextOfAMixedTableReachesTheServerUnchanged(): void
    {
        eval('function remove_filter($hook, $callback, $priority = 10) { unset($GLOBALS["shieldx_test_filter_callbacks"][$hook]); return true; }');
        $db = new ExactRestoreWpdb(['id', 'token', 'name']);
        $manager = new DatabaseBackupManager($db, new FileStorage($this->root));
        $rows = [['id' => '1', 'token' => 'abc', 'name' => "Jos\xC3\xA9 \xF0\x9F\x98\x80"]];
        self::assertSame(1, $this->invoke($manager, 'restoreRows', 'wp_book', $rows));
        self::assertStringContainsString("Jos\xC3\xA9 \xF0\x9F\x98\x80", (string) end($db->queries));
        self::assertNull(apply_filters('pre_get_table_charset', null, 'wp_book'), 'Other statements keep the check.');

        // The server stored a question mark and only left a warning.
        $db->warnings = [['Level' => 'Warning', 'Code' => '1366', 'Message' => 'Incorrect string value']];
        try {
            $this->invoke($manager, 'restoreRows', 'wp_book', $rows);
            self::fail('A changed character was accepted.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('wp_book', $error->getMessage());
            self::assertStringNotContainsString('Jos', $error->getMessage());
        }
    }

    public function testIssue1409TextWithoutUtf8KeepsTheCharacterSetOfTheConnection(): void
    {
        $db = new ExactRestoreWpdb(['id', 'name', 'raw']);
        $db->charset = 'latin1';
        $db->binary = 'raw';
        $manager = new DatabaseBackupManager($db, new FileStorage($this->root));
        $value = ['shieldx_binary_hex' => 'e9'];
        $this->invoke($manager, 'restoreRows', 'wp_book', [['id' => '1', 'name' => $value, 'raw' => $value]]);
        self::assertStringEndsWith("VALUES ('1',_latin1 X'e9',UNHEX('e9'))", (string) end($db->queries));
    }

    /** Both definitions of each pair were written by real servers for the same table. */
    public function testIssue1414OnlyARealDifferenceOfTheStructureCounts(): void
    {
        $manager = new DatabaseBackupManager(new ExactRestoreWpdb(['id']), new FileStorage($this->root));
        // The Backup page refused this table after Recovery had renamed its foreign key.
        $db = new ExactRestoreWpdb(['id']);
        $db->create = 'CREATE TABLE `wp_book` (`id` int, CONSTRAINT `sxrfk_1` FOREIGN KEY (`id`) REFERENCES `wp_other` (`id`))';
        $page = new DatabaseBackupManager($db, new FileStorage($this->root));
        $this->invoke($page, 'assertScopedRestoreTables', [['name' => 'wp_book', 'create_sql' => str_replace('sxrfk_1', 'book_other', $db->create)]]);
        try {
            $this->invoke($page, 'assertScopedRestoreTables', [['name' => 'wp_book', 'create_sql' => str_replace('wp_other', 'wp_third', $db->create)]]);
            self::fail('A different foreign key was accepted.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('wp_book', $error->getMessage());
        }

        $form = function (string $sql) use ($manager): string {
            return $this->invoke($manager, 'comparableStructure', $sql);
        };
        $mysql57 = <<<'SQL'
CREATE TABLE `wp_s1` (
  `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `active` tinyint(1) NOT NULL DEFAULT '0',
  `z` int(5) unsigned zerofill DEFAULT NULL,
  `y` year(4) DEFAULT NULL,
  `n` varchar(20) COLLATE utf8mb4_unicode_ci DEFAULT 'it''s, (x) int(11)',
  `full` varchar(50) COLLATE utf8mb4_unicode_ci GENERATED ALWAYS AS (concat(`n`,' x ',`id2`)) STORED,
  `id2` int(11) NOT NULL DEFAULT '-1',
  `code` varchar(10) CHARACTER SET utf8 DEFAULT NULL,
  `old` text CHARACTER SET latin1,
  `ts` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `n` (`n`,`id2`) USING BTREE,
  KEY `k` (`n`(5)),
  CONSTRAINT `a_second` FOREIGN KEY (`id2`) REFERENCES `wp_s2` (`id`),
  CONSTRAINT `z_first` FOREIGN KEY (`y`) REFERENCES `wp_s2` (`y`) ON DELETE NO ACTION ON UPDATE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=7 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='utf8mb3 int(11)'
SQL;
        $mysql84 = <<<'SQL'
CREATE TABLE `wp_s1` (
  `id` bigint unsigned NOT NULL AUTO_INCREMENT,
  `active` tinyint(1) NOT NULL DEFAULT '0',
  `z` int(5) unsigned zerofill DEFAULT NULL,
  `y` year DEFAULT NULL,
  `n` varchar(20) COLLATE utf8mb4_unicode_ci DEFAULT 'it''s, (x) int(11)',
  `full` varchar(50) COLLATE utf8mb4_unicode_ci GENERATED ALWAYS AS (concat(`n`,_utf8mb4' x ',`id2`)) STORED,
  `id2` int NOT NULL DEFAULT '-1',
  `code` varchar(10) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `old` text CHARACTER SET latin1 COLLATE latin1_swedish_ci,
  `ts` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `n` (`n`,`id2`) USING BTREE,
  KEY `k` (`n`(5)),
  CONSTRAINT `sxrfk_1` FOREIGN KEY (`y`) REFERENCES `wp_s2` (`y`) ON UPDATE CASCADE,
  CONSTRAINT `sxrfk_2` FOREIGN KEY (`id2`) REFERENCES `wp_s2` (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=9 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='utf8mb3 int(11)' /*!80016 DEFAULT ENCRYPTION='N' */
SQL;
        self::assertSame($form($mysql57), $form($mysql84));
        $maria = str_replace(
            ["DEFAULT '0'", "DEFAULT '-1'", 'DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP', "`old` text CHARACTER SET latin1,"],
            ['DEFAULT 0', 'DEFAULT -1', 'DEFAULT current_timestamp() ON UPDATE current_timestamp()', "`old` text CHARACTER SET latin1 COLLATE latin1_swedish_ci DEFAULT NULL,"],
            $mysql57
        );
        self::assertNotSame($mysql57, $maria);
        self::assertSame($form($mysql57), $form($maria));

        foreach ([
            ['`id2` int NOT', '`id2` bigint NOT'],
            ['`id2` int NOT', '`id2` int unsigned NOT'],
            ['`id2` int NOT NULL', '`id2` int'],
            ["DEFAULT '-1'", "DEFAULT '1'"],
            ['`n` varchar(20)', '`n` varchar(21)'],
            ['int(5) unsigned zerofill', 'int(6) unsigned zerofill'],
            ["(concat(`n`,_utf8mb4' x '", "(concat(`n`,_utf8mb4' y '"],
            ['`n` varchar(20) COLLATE utf8mb4_unicode_ci', '`n` varchar(20) COLLATE utf8mb4_bin'],
            ['utf8mb3 COLLATE utf8mb3_general_ci', 'utf8mb4 COLLATE utf8mb4_general_ci'],
            ["it''s, (x) int(11)'", "it''s, (x) int'"],
            ['  KEY `k` (`n`(5)),', ''],
            ['KEY `k` (`n`(5))', 'KEY `k` (`n`(6))'],
            ['UNIQUE KEY', 'KEY'],
            ['REFERENCES `wp_s2` (`id`)', 'REFERENCES `wp_s3` (`id`)'],
            ['REFERENCES `wp_s2` (`id`)', 'REFERENCES `wp_s2` (`id`) ON DELETE CASCADE'],
            ['ENGINE=InnoDB', 'ENGINE=MyISAM'],
            ["COMMENT='utf8mb3 int(11)'", "COMMENT='utf8 int(11)'"],
        ] as [$from, $to]) {
            $changed = str_replace($from, $to, $mysql84);
            self::assertNotSame($mysql84, $changed, $from);
            self::assertNotSame($form($mysql57), $form($changed), $from . ' => ' . $to);
        }
    }
}

/** Behaves like wpdb where the restore depends on it: prepare(), and the character set check of a whole statement. */
final class ExactRestoreWpdb
{
    public $prefix = 'wp_';
    public $charset = 'utf8mb4';
    public $last_error = '';
    public $columns;
    public $key;
    public $generated = '';
    public $binary = '';
    public $create = 'CREATE TABLE `wp_book` (`id` int)';
    public $queries = [];
    public $warnings = [];

    public function __construct(array $columns, array $key = [])
    {
        $this->columns = $columns;
        $this->key = $key;
    }

    public function esc_like(string $text): string
    {
        return $text;
    }

    public function prepare(string $query, ...$args): string
    {
        foreach ($args as $index => $arg) {
            $args[$index] = is_string($arg) ? addslashes($arg) : $arg;
        }

        // Like WordPress, quote %s and keep a doubled percent sign as one.
        return str_replace("\x01", '%', vsprintf(str_replace('%s', "'%s'", str_replace('%%', "\x01", $query)), $args));
    }

    public function query($query)
    {
        $this->queries[] = (string) $query;
        if (preg_match('/[^\x00-\x7F]/', (string) $query) === 1 && strpos((string) $query, "Jos\xC3\xA9") !== false) {
            return apply_filters('pre_get_table_charset', null, 'wp_book') === 'binary' ? 1 : false;
        }

        return 1;
    }

    public function get_var(string $query): string
    {
        return strpos($query, 'TRIGGERS') === false ? '1' : '0';
    }

    public function get_row(string $query, $format = null): array
    {
        return strpos($query, 'SHOW TABLE STATUS') === 0 ? ['Engine' => 'InnoDB'] : ['Create Table' => $this->create];
    }

    public function get_results(string $query, $format = null): array
    {
        if (strpos($query, 'SHOW FULL TABLES') === 0) {
            return [['Tables_in_wordpress' => 'wp_book', 'Table_type' => 'BASE TABLE']];
        }
        if (strpos($query, 'SHOW WARNINGS') === 0) {
            return $this->warnings;
        }
        if (strpos($query, 'SHOW KEYS') === 0) {
            $rows = [];
            foreach ($this->key as $index => $name) {
                $rows[] = ['Key_name' => 'PRIMARY', 'Seq_in_index' => $index + 1, 'Column_name' => $name];
            }

            return $rows;
        }
        if (strpos($query, 'COLUMNS FROM') === false) {
            return [];
        }

        return array_map(function (string $name): array {
            return ['Field' => $name, 'Type' => 'varchar(20)', 'Collation' => $name === $this->binary ? null : 'utf8mb4_unicode_ci',
                'Extra' => $name === $this->generated ? 'VIRTUAL GENERATED' : ($name === '%s x' ? 'INVISIBLE' : '')];
        }, $this->columns);
    }
}
