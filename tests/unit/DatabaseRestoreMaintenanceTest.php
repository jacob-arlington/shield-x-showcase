<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Maintenance\DatabaseRestoreMaintenance;

final class DatabaseRestoreMaintenanceTest extends TestCase
{
    private const ID = 'db-20261222-170809-23e5058ff4be6be5dd00fad9a979d1d6';
    private const OTHER = 'db-20261222-170809-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    protected function setUp(): void
    {
        self::assertFileDoesNotExist(self::path());
    }

    protected function tearDown(): void
    {
        @unlink(self::path());
        unset($_GET['action'], $_GET['backup_id'], $GLOBALS['upgrading']);
    }

    public function testMarkerClosesTheSiteOnlyForOthersAndExpires(): void
    {
        self::assertTrue(DatabaseRestoreMaintenance::begin(self::ID));
        self::assertTrue($this->closed('index.php'));
        self::assertTrue($this->closed('wp-cron.php'));
        self::assertTrue($this->closed('admin-post.php', ['action' => 'shieldx_continue_backup', 'backup_id' => self::OTHER]));
        self::assertTrue($this->closed('admin-post.php', ['action' => 'other', 'backup_id' => self::ID]));
        self::assertTrue($this->closed('admin-post.php', ['action' => ['shieldx_continue_backup'], 'backup_id' => [self::ID]]));
        self::assertTrue($this->closed('index.php', ['action' => 'shieldx_continue_backup', 'backup_id' => self::ID]));
        self::assertFalse($this->closed('admin-post.php', ['action' => 'shieldx_continue_backup', 'backup_id' => self::ID]));
        self::assertFalse($this->closed('admin-post.php', ['action' => 'shieldx_resume_backup', 'backup_id' => self::ID]));
        // Core ends the maintenance by itself when no step renews the marker.
        self::assertTrue($this->closed('index.php', [], 100));
        self::assertFalse($this->closed('index.php', [], 125));
        DatabaseRestoreMaintenance::end(self::OTHER);
        self::assertFileExists(self::path());
        DatabaseRestoreMaintenance::end(self::ID);
        self::assertFileDoesNotExist(self::path());
        self::assertSame([], glob(self::path() . '-shieldx-*'));
        self::assertFalse(DatabaseRestoreMaintenance::renew(self::ID));
        self::assertFileDoesNotExist(self::path());
    }

    public function testMarkerOfAnUpdateOrAnotherRestoreIsKept(): void
    {
        $update = '<?php $upgrading = ' . time() . '; ?>';
        file_put_contents(self::path(), $update);
        self::assertFalse(DatabaseRestoreMaintenance::begin(self::ID));
        self::assertFalse(DatabaseRestoreMaintenance::renew(self::ID));
        DatabaseRestoreMaintenance::end(self::ID);
        DatabaseRestoreMaintenance::removeExpired();
        self::assertSame($update, file_get_contents(self::path()));

        unlink(self::path());
        self::assertTrue(DatabaseRestoreMaintenance::begin(self::OTHER));
        self::assertFalse(DatabaseRestoreMaintenance::begin(self::ID));
        self::assertFalse(DatabaseRestoreMaintenance::begin('../x'));
    }

    public function testExpiredMarkerIsRemovedWithoutAnUpdateWarning(): void
    {
        self::assertTrue(DatabaseRestoreMaintenance::begin(self::ID));
        DatabaseRestoreMaintenance::removeExpired();
        self::assertFileExists(self::path());
        $source = (string) preg_replace('/= \d+;/', '= ' . (time() - 601) . ';', (string) file_get_contents(self::path()), 1);
        file_put_contents(self::path(), $source);
        $GLOBALS['upgrading'] = 1;
        DatabaseRestoreMaintenance::removeExpired();
        self::assertFileDoesNotExist(self::path());
        self::assertFalse(isset($GLOBALS['upgrading']));
    }

    public function testOneRestoreCannotCloseTheSiteForLong(): void
    {
        self::assertTrue(DatabaseRestoreMaintenance::begin(self::ID));
        self::assertStringNotContainsString(self::ID, (string) file_get_contents(self::path()));
        self::assertTrue(DatabaseRestoreMaintenance::renew(self::ID, 330));
        self::assertTrue($this->closed('index.php', [], 325));
        $source = (string) preg_replace('/Started \d+/', 'Started ' . (time() - 1801), (string) file_get_contents(self::path()));
        file_put_contents(self::path(), $source);
        self::assertFalse(DatabaseRestoreMaintenance::renew(self::ID));
        self::assertFileDoesNotExist(self::path());
    }

    public function testAStepAfterTheSiteReopenedCannotClaimItStayedClosed(): void
    {
        self::assertFalse(DatabaseRestoreMaintenance::active(self::ID));
        self::assertTrue(DatabaseRestoreMaintenance::begin(self::ID));
        self::assertTrue(DatabaseRestoreMaintenance::active(self::ID));
        self::assertFalse(DatabaseRestoreMaintenance::active(self::OTHER));
        file_put_contents(self::path(), (string) preg_replace('/= \d+;/', '= ' . (time() - 601) . ';', (string) file_get_contents(self::path()), 1));
        self::assertFalse(DatabaseRestoreMaintenance::active(self::ID));
        self::assertFalse(DatabaseRestoreMaintenance::renew(self::ID));
        self::assertFalse(DatabaseRestoreMaintenance::active(self::ID));
        self::assertFileDoesNotExist(self::path());
    }

    public function testRowDigestIgnoresOrderOnlyWithoutAPrimaryKey(): void
    {
        $rows = [['a' => '1', 'b' => null], ['a' => '1', 'b' => null], ['a' => '2', 'b' => ['shieldx_binary_hex' => 'ff00']]];
        $loose = "CREATE TABLE `t` (\n  `a` int COMMENT 'PRIMARY KEY (',\n  `b` blob,\n  KEY `a` (`a`)\n)";
        $keyed = "CREATE TABLE `t` (\n  `a` int,\n  `b` blob,\n  PRIMARY KEY (`a`)\n)";
        self::assertSame($this->digest($loose, $rows), $this->digest($loose, array_reverse($rows)));
        self::assertNotSame($this->digest($keyed, $rows), $this->digest($keyed, array_reverse($rows)));
        // The same rows with another number of repeats are different data.
        self::assertNotSame($this->digest($loose, $rows), $this->digest($loose, [$rows[0], $rows[2], $rows[2]]));
        self::assertNotSame($this->digest($loose, [['a' => null, 'b' => '']]), $this->digest($loose, [['a' => '', 'b' => null]]));
        // Archives of earlier versions store this exact ordered digest.
        $bytes = serialize(['a' => '1', 'b' => null]);
        self::assertSame(hash('sha256', strlen($bytes) . ':' . $bytes), $this->digest($keyed, [$rows[0]]));
    }

    private function digest(string $createSql, array $rows): string
    {
        return \Closure::bind(static function () use ($createSql, $rows): string {
            $digest = DatabaseBackupManager::startRestoreDigest($createSql);
            foreach (array_chunk($rows, 2) as $page) {
                (new DatabaseBackupManager(null, new \ShieldX\Storage\FileStorage(sys_get_temp_dir())))->updateRestoreRowDigest($digest, $page);
            }
            return DatabaseBackupManager::finishRestoreDigest($digest);
        }, null, DatabaseBackupManager::class)();
    }

    /** The decision WordPress core makes in wp_is_maintenance_mode(). */
    private function closed(string $script, array $query = [], int $later = 0): bool
    {
        $server = $_SERVER['SCRIPT_NAME'] ?? null;
        $_SERVER['SCRIPT_NAME'] = '/wp-admin/' . $script;
        $_GET = $query;
        try {
            require self::path();
            return time() + $later - $upgrading < 600;
        } finally {
            $_SERVER['SCRIPT_NAME'] = $server;
            $_GET = [];
        }
    }

    private static function path(): string
    {
        return rtrim((string) ABSPATH, '/\\') . '/.maintenance';
    }
}
