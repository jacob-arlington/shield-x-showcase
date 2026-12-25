<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;

/**
 * Sites beside each other have the same default storage folder. A copied site also has the same security keys, so it
 * used and cleaned up the backups of the original. A site that moved to another path no longer found its own backups.
 */
final class StorageOwnerTest extends TestCase
{
    /** @var string */
    private $workspace;

    /** @var array<string,array<string,mixed>> The options of every database. */
    private $options = [];

    /** @var array<string,string> The database of every site. */
    private $databases = [];

    /** @var int */
    private $tablesCreated = 0;

    /** @var array<string,int> The age of the tables of one site. */
    private $tablesOf = [];

    protected function setUp(): void
    {
        $this->workspace = str_replace('\\', '/', (string) realpath(sys_get_temp_dir())) . '/shieldx-owner-' . bin2hex(random_bytes(6));
        mkdir($this->workspace . '/srv', 0755, true);
        file_put_contents($this->workspace . '/process.php', <<<'PHP'
<?php
$sx_job = json_decode(file_get_contents(getenv('SX_JOB')), true);
define('ABSPATH', $sx_job['wordpress'] . '/');
define('WP_CONTENT_DIR', $sx_job['wordpress'] . '/wp-content');
define('DB_HOST', 'localhost');
define('DB_NAME', $sx_job['database']);
define('SECURE_AUTH_KEY', $sx_job['key']);
if ($sx_job['address'] !== '') { define('WP_SITEURL', $sx_job['address']); }
if ($sx_job['configured'] !== '') { define('SHIELDX_STORAGE_DIR', $sx_job['configured']); }
function wp_salt($scheme = 'auth') { return SECURE_AUTH_KEY . $scheme; }
function wp_upload_dir($time = null, $create = true) { return ['basedir' => WP_CONTENT_DIR . '/uploads']; }
function site_url($path = '') { return $GLOBALS['shieldx_test_options']['siteurl'] . $path; }
if (!$sx_job['cli']) { define('ShieldX\\Support\\PHP_SAPI', 'fpm-fcgi'); }
if ($sx_job['subsite']) {
    function is_multisite() { return true; }
    function get_main_site_id() { return 1; }
    function get_current_blog_id() { return 2; }
    function get_blog_option($id, $name, $default = false) { return $GLOBALS['sx_job']['main'][$name] ?? $default; }
}
require $sx_job['project'] . '/tests/bootstrap.php';
$_SERVER['DOCUMENT_ROOT'] = $sx_job['wordpress'];
if ($sx_job['cli']) { unset($_SERVER['DOCUMENT_ROOT']); }
$GLOBALS['shieldx_test_options'] = $sx_job['options'];
$GLOBALS['wpdb'] = new class($sx_job['tables']) {
    public $prefix = 'wp_';
    public $base_prefix = 'wp_';
    public $dbname = DB_NAME;
    public $last_error = '';
    private $tables;
    public function __construct($tables) { $this->tables = $tables; }
    public function prepare($sql, ...$args) { return $sql; }
    public function get_var($sql) { return strpos($sql, 'information_schema.TABLES') !== false ? $this->tables : null; }
    public function query($sql) { return 0; }
};
$storage = \ShieldX\Storage\FileStorage::fromWordPress();
$storage->ensure();
$manager = \ShieldX\Maintenance\RestorePointManager::fromWordPress();
$call = static function (string $method, ...$arguments) use ($manager) {
    $reflection = new ReflectionMethod($manager, $method);
    if (PHP_VERSION_ID < 80100) { $reflection->setAccessible(true); }
    return $reflection->invokeArgs($manager, $arguments);
};
$id = $sx_job['id'];
$folder = $manager->restoreDirectory() . '/' . $id;
$result = null;
if ($sx_job['task'] === 'point' || $sx_job['task'] === 'failed') {
    mkdir($folder, 0700, true);
    $manifest = ['format' => 'shieldx-restore-point-v2', 'restore_id' => $id, 'created_at' => '2025-11-' . substr($id, 14, 2) . 'T00:00:00+00:00', 'site_url' => site_url(), 'root' => $call('rootPath'),
        'snapshot_scope' => 'full_site', 'snapshot_mode' => 'full', 'files' => [], 'files_count' => 1, 'hashes_count' => 1, 'truncated' => false];
    if ($sx_job['task'] === 'point') {
        $result = $call('writeManifestUnlocked', $id, $manifest, $folder);
    } else {
        $job = ['restore_id' => $id, 'status' => 'failed', 'manifest' => $manifest];
        $job['job_checksum'] = $call('jobChecksum', $job);
        $result = (bool) file_put_contents($folder . '/job.json', json_encode($job, JSON_UNESCAPED_SLASHES));
    }
} elseif ($sx_job['task'] === 'prune') {
    $result = $call('pruneByRetentionPolicy');
} elseif ($sx_job['task'] === 'before') {
    $result = $manager->deleteBeforeDate('2025-12-01');
} elseif ($sx_job['task'] === 'remove_failed') {
    $call('removeFailedRestorePoints');
} elseif ($sx_job['task'] === 'restore') {
    $result = $call('restoreRootError', [json_decode(file_get_contents($folder . '/manifest.json'), true)]);
} elseif ($sx_job['task'] === 'seal' || $sx_job['task'] === 'open') {
    $on = static function (string $class, string $method, ...$arguments) use ($storage) {
        $reflection = new ReflectionClass($class);
        $object = $reflection->newInstanceWithoutConstructor();
        $property = $reflection->getProperty('storage');
        $function = $reflection->getMethod($method);
        if (PHP_VERSION_ID < 80100) { $property->setAccessible(true); $function->setAccessible(true); }
        $property->setValue($object, $storage);
        return $function->invokeArgs($object, $arguments);
    };
    $database = \ShieldX\Maintenance\DatabaseBackupManager::class;
    $scanner = \ShieldX\Scanner\ScannerRemediation::class;
    $repair = \ShieldX\Scanner\DatabaseRemediation::class;
    $approved = \ShieldX\Scanner\PluginFileVerifier::class;
    $now = gmdate('c', time() + $sx_job['later']);
    $set = $sx_job['set'];
    $archive = 'db-20251101-000000-' . str_repeat($set, 32);
    $stream = 'db-20251102-000000-' . str_repeat($set, 32);
    $quarantine = $storage->baseDir() . '/quarantine/finding-' . $set;
    $backup = str_repeat($set, 16);
    $file = $storage->baseDir() . '/profiles/approved-' . $set . '.json';
    if ($sx_job['task'] === 'seal') {
        $write = static function (string $id, string $json) use ($storage): void {
            $zip = new ZipArchive();
            $zip->open($storage->baseDir() . '/db-backups/' . $id . '.zip', ZipArchive::CREATE);
            $zip->addFromString($id . '.json', $json);
            $zip->close();
        };
        $payload = ['backup_id' => $archive, 'created_at' => $now, 'tables' => []];
        $payload['signature'] = ['alg' => 'hmac-sha256', 'value' => $on($database, 'signPayload', $payload)];
        $write($archive, json_encode($payload));
        $raw = substr(json_encode(['backup_id' => $stream, 'created_at' => $now, 'tables' => []]), 0, -1);
        $write($stream, $raw . ',"signature":{"alg":"hmac-sha256-stream-v1","value":"' . hash_hmac('sha256', $raw . '}', $on($database, 'signatureKey')) . '"}}');
        mkdir($quarantine, 0700);
        $on($scanner, 'writeMetadata', $quarantine, ['threat_id' => 'finding-' . $set, 'quarantined_at' => $now]);
        $scope = \ShieldX\Support\CryptoBox::protect('rows', $on($repair, 'repairBackupSignatureKey'), $on($repair, 'contentBackupContext', $backup));
        $on($repair, 'writeBackup', $backup, ['backup_id' => $backup, 'created_at' => $now, 'site_url' => site_url('/'), 'scope' => $scope]);
        $state = ['entry' => [], 'updated_at' => $now];
        $state['signature'] = ['alg' => 'hmac-sha256', 'value' => $on($approved, 'signPluginState', $state)];
        file_put_contents($file, json_encode($state));
    }
    $stored = $on($repair, 'backupById', $backup);
    $result = [
        'database' => $on($database, 'backupById', $archive, false) !== null,
        'database stream' => $on($database, 'backupById', $stream, false) !== null,
        'quarantine' => $on($scanner, 'metadata', 'finding-' . $set) !== null,
        'database repair' => $stored !== null && $on($repair, 'revealBackupScope', $stored, $backup, true) === 'rows',
        'approved plugin' => $on($approved, 'pluginStateSignatureValid', json_decode((string) @file_get_contents($file), true) ?: []),
    ];
}
$shared = new ReflectionMethod(\ShieldX\Core\Uninstaller::class, 'storageMayBeShared');
if (PHP_VERSION_ID < 80100) { $shared->setAccessible(true); }
$owner = new ReflectionMethod($storage, 'owner');
if (PHP_VERSION_ID < 80100) { $owner->setAccessible(true); }
$separate = is_callable([$storage, 'isOwnSeparateFolder']) && $storage->isOwnSeparateFolder();
file_put_contents(getenv('SX_JOB') . '.result', json_encode(['result' => $result, 'folder' => str_replace('\\', '/', $storage->baseDir()), 'exposed' => $storage->isExposed(), 'owner' => $owner->invoke($storage),
    'managed' => $storage->isManagedStorageRoot(), 'separate' => $separate, 'kept_on_uninstall' => $shared->invoke(null, $storage->baseDir()), 'warning' => $storage->locationWarning(), 'options' => $GLOBALS['shieldx_test_options'],
    'points' => array_map('basename', glob($manager->restoreDirectory() . '/restore-*') ?: [])]));
PHP
        );
    }

    protected function tearDown(): void
    {
        $this->removeFiles($this->workspace);
    }

    private function removeFiles(string $folder): void
    {
        $items = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($folder, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($items as $item) {
            $item->isDir() && !$item->isLink() ? rmdir($item->getPathname()) : unlink($item->getPathname());
        }
        rmdir($folder);
    }

    public function testACopyBesideTheSiteGetsItsOwnFolder(): void
    {
        $this->site('shop');
        $this->visit('shop');
        $this->point('shop', 1);
        $this->point('shop', 2);
        $before = $this->files($this->shared());
        $this->copySite('shop', 'stage');

        foreach (['cli', 'web', 'cli', 'web'] as $context) {
            $stage = $this->visit('stage', ['cli' => $context === 'cli']);
            self::assertMatchesRegularExpression('~^' . preg_quote($this->shared(), '~') . '-[a-f0-9]{16}$~', $stage['folder'], $context);
            self::assertSame([false, true, true, [], ''], [$stage['exposed'], $stage['managed'], $stage['separate'], $stage['points'], $stage['warning']], $context);
        }
        // The copy keeps two points, also when it was copied with that setting.
        foreach ([3, 4, 5, 6] as $day) {
            $this->point('stage', $day);
        }
        $this->visit('stage', ['task' => 'prune']);
        self::assertSame([$this->id(5), $this->id(6)], $this->visit('stage')['points']);

        self::assertSame($before, $this->files($this->shared()));
        $shop = $this->visit('shop');
        self::assertSame([$this->shared(), [$this->id(1), $this->id(2)], ''], [$shop['folder'], $shop['points'], $shop['warning']]);
        self::assertSame([false, true], [$this->visit('stage')['kept_on_uninstall'], $shop['kept_on_uninstall']], 'Uninstalling the copy removes only its own folder.');
        // A copy of the copy gets one as well.
        $this->copySite('stage', 'test');
        self::assertCount(3, array_unique([$this->visit('test')['folder'], $stage['folder'], $shop['folder']]));
    }

    /** The folder comes from 2.7.16, which did not record the site, and the copy opens first. */
    public function testACopyDoesNotTakeAFolderOfAnOlderVersion(): void
    {
        $this->site('shop');
        $this->visit('shop');
        $this->point('shop', 1);
        $this->olderVersion($this->shared());
        $this->copySite('shop', 'stage');
        self::assertNotSame($this->shared(), $this->visit('stage')['folder']);
        $this->tablesCreated = time() - 86400;
        self::assertSame([$this->shared(), [$this->id(1)]], [$this->visit('shop')['folder'], $this->visit('shop')['points']]);
        self::assertSame($this->workspace . '/srv/shop', $this->marker()['site_root']);
    }

    /** Both sites already used one folder. Only the original is older than the folder. */
    public function testTheOriginalClaimsAFolderThatBothSitesUsed(): void
    {
        $this->sitesThatShare();
        $stage = $this->visit('stage');
        self::assertSame($this->shared(), $stage['folder']);
        self::assertStringContainsString('cannot tell which of the two sites', $stage['warning']);
        self::assertArrayNotHasKey('site_root', $this->marker());

        $this->tablesCreated = time() - 86400;
        self::assertSame($this->shared(), $this->visit('shop')['folder']);
        self::assertSame($this->workspace . '/srv/shop', $this->marker()['site_root']);
        $this->tablesCreated = time() + 60;
        $before = $this->files($this->shared());
        $stage = $this->visit('stage');
        self::assertTrue($stage['separate']);
        self::assertStringContainsString('Older restore points of this site are still in ' . $this->shared(), $stage['warning']);
        self::assertSame($before, $this->files($this->shared()));
    }

    public function testCleanupAndRestoreLeaveThePointsOfAnotherSiteAlone(): void
    {
        $this->sitesThatShare();
        foreach ([4, 5, 6] as $day) {
            $this->point('stage', $day);
        }
        $this->visit('stage', ['task' => 'failed', 'day' => 7]);
        self::assertTrue($this->visit('stage', ['task' => 'prune'])['result']['ok']);
        // Only the points of the copy count and expire.
        self::assertSame([$this->id(1), $this->id(2), $this->id(5), $this->id(6)], $this->visit('shop')['points']);

        $this->visit('shop', ['task' => 'failed', 'day' => 8]);
        $this->visit('stage', ['task' => 'remove_failed']);
        self::assertContains($this->id(8), $this->visit('shop')['points']);
        $this->visit('shop', ['task' => 'remove_failed']);
        self::assertNotContains($this->id(8), $this->visit('shop')['points']);

        self::assertStringContainsString('belongs to another WordPress site', $this->visit('shop', ['task' => 'restore', 'day' => 5])['result']);
        self::assertStringContainsString($this->workspace . '/srv/shop', $this->visit('stage', ['task' => 'restore', 'day' => 1])['result']);
        self::assertSame('', $this->visit('shop', ['task' => 'restore', 'day' => 1])['result']);

        $cleaned = $this->visit('stage', ['task' => 'before'])['result'];
        self::assertSame([2, 2], [$cleaned['deleted_restore_points'], $cleaned['skipped_restore_points']]);
        self::assertStringContainsString('another WordPress site', $cleaned['message']);
        self::assertSame([$this->id(1), $this->id(2)], $this->visit('shop')['points']);
    }

    /** The folder of an earlier release still exists, but it has the same database. */
    public function testAnEarlierReleaseIsNotAnotherSite(): void
    {
        $this->site('release-1');
        $this->visit('release-1');
        foreach ([1, 2, 3] as $day) {
            $this->point('release-1', $day);
        }
        $this->site('release-2', 'release-1');
        self::assertSame($this->shared(), $this->visit('release-2')['folder']);
        self::assertSame('', $this->visit('release-2', ['task' => 'restore', 'day' => 1])['result']);
        $this->visit('release-2', ['task' => 'prune']);
        self::assertSame([$this->id(2), $this->id(3)], $this->visit('release-2')['points']);
    }

    /** @return array<string,array{0:bool,1:string}> */
    public static function moves(): array
    {
        return ['from this version' => [false, 'shop'], 'from 2.7.16' => [true, 'shop'], 'with a new database name' => [false, 'renamed_shop'], 'from 2.7.16 with a new database name' => [true, 'renamed_shop']];
    }

    /** @dataProvider moves */
    public function testAMovedAccountKeepsItsBackups(bool $older, string $database): void
    {
        foreach (['cli', 'web'] as $first) {
            $this->site('shop');
            $this->visit('shop');
            $this->point('shop', 1);
            if ($older) {
                $this->olderVersion($this->shared());
            }
            $created = $this->marker()['created_at'];
            rename($this->workspace . '/srv', $this->workspace . '/moved');
            $this->renameDatabase('shop', $database, $this->workspace . '/moved/shop');
            foreach ([$first, 'web', 'cli'] as $context) {
                $moved = $this->visit('shop', ['cli' => $context === 'cli', 'parent' => 'moved']);
                self::assertSame([$this->workspace . '/moved/shield-x-storage', false, [$this->id(1)], ''], [$moved['folder'], $moved['exposed'], $moved['points'], $moved['warning']], $context);
            }
            self::assertSame('', $this->visit('shop', ['task' => 'restore', 'day' => 1, 'parent' => 'moved'])['result']);
            $marker = json_decode((string) file_get_contents($this->workspace . '/moved/shield-x-storage/.shield-x-storage.json'), true);
            self::assertSame([$this->workspace . '/moved/shield-x-storage', $this->workspace . '/moved/shop', $created], [$marker['base_dir'], $marker['site_root'], $marker['created_at']]);
            $this->tearDown();
            $this->options = [];
            $this->setUp();
        }
    }

    /** @return array<string,array{0:bool,1:bool}> */
    public static function signedMoves(): array
    {
        return ['this version, web first' => [false, false], 'this version, command line first' => [false, true], '2.7.16, web first' => [true, false], '2.7.16, command line first' => [true, true]];
    }

    /**
     * Signatures contain the path of the folder, so everything from before a move was refused after it.
     *
     * @dataProvider signedMoves
     */
    public function testSignedBackupsWorkAfterEveryMove(bool $older, bool $cli): void
    {
        $this->site('shop');
        $this->visit('shop');
        self::assertSame($this->all(true), $this->visit('shop', ['task' => 'seal', 'set' => 'a'])['result']);
        if ($older) {
            $this->olderVersion($this->shared());
        }
        $from = 'srv';
        foreach (['moved' => 'b', 'again' => 'c', 'srv' => 'd'] as $to => $set) {
            rename($this->workspace . '/' . $from, $this->workspace . '/' . $to);
            $from = $to;
            foreach ([$cli, false] as $context) {
                foreach (range('a', chr(ord($set) - 1)) as $earlier) {
                    self::assertSame($this->all(true), $this->visit('shop', ['parent' => $to, 'cli' => $context, 'task' => 'open', 'set' => $earlier])['result'], $to . ' ' . $earlier);
                }
            }
            self::assertSame($this->all(true), $this->visit('shop', ['parent' => $to, 'task' => 'seal', 'set' => $set])['result']);
        }
    }

    /** Nobody claims a folder that two sites share, but its path is noted. */
    public function testSignedBackupsOfASharedFolderWorkAfterTwoMoves(): void
    {
        $this->sitesThatShare();
        $this->visit('stage', ['task' => 'seal', 'set' => 'a']);
        $this->olderVersion($this->shared());
        rename($this->workspace . '/srv', $this->workspace . '/moved');
        $moved = $this->visit('stage', ['parent' => 'moved']);
        self::assertSame($this->all(true), $this->visit('stage', ['parent' => 'moved', 'task' => 'seal', 'set' => 'b'])['result']);
        rename($this->workspace . '/moved', $this->workspace . '/again');
        foreach (['a', 'b'] as $set) {
            $again = $this->visit('stage', ['parent' => 'again', 'task' => 'open', 'set' => $set]);
            self::assertSame([$this->all(true), $this->workspace . '/again/shield-x-storage'], [$again['result'], $again['folder']], $set);
        }
        self::assertStringContainsString('cannot tell which of the two sites', $moved['warning'] . $again['warning']);
        self::assertArrayNotHasKey('site_root', json_decode((string) file_get_contents($this->workspace . '/again/shield-x-storage/.shield-x-storage.json'), true));
    }

    /** The marker names earlier paths. Only a path that is signed counts, and only for backups from before the move. */
    public function testAnEarlierPathIsNoWayAroundTheSignature(): void
    {
        $this->site('shop');
        $this->visit('shop');
        $this->visit('shop', ['task' => 'seal', 'set' => 'a']);
        // Same keys at a path that this site never used.
        mkdir($this->workspace . '/elsewhere');
        $this->copySite('shop', 'twin');
        rename($this->workspace . '/srv/twin', $this->workspace . '/elsewhere/twin');
        $this->visit('twin', ['parent' => 'elsewhere']);
        self::assertSame($this->all(true), $this->visit('twin', ['parent' => 'elsewhere', 'task' => 'seal', 'set' => 'b'])['result']);
        $other = $this->workspace . '/elsewhere/shield-x-storage';
        // A backup that says it is from after the move.
        $this->visit('shop', ['task' => 'seal', 'set' => 'c', 'later' => 3600]);
        $this->copyFiles($other, $this->shared());
        rename($this->workspace . '/srv', $this->workspace . '/moved');
        $this->visit('shop', ['parent' => 'moved']);
        $open = function (string $set): array {
            return $this->visit('shop', ['parent' => 'moved', 'task' => 'open', 'set' => $set])['result'];
        };
        self::assertSame([$this->all(true), $this->all(false), $this->all(false)], [$open('a'), $open('b'), $open('c')]);

        $file = $this->workspace . '/moved/shield-x-storage/.shield-x-storage.json';
        $marker = json_decode((string) file_get_contents($file), true);
        $marker['folders'][$other] = 0;
        file_put_contents($file, json_encode($marker));
        self::assertSame($this->all(false), $open('b'));
        $marker['folders_hmac'] = hash_hmac('sha256', 'x', 'guess');
        file_put_contents($file, json_encode($marker));
        self::assertSame($this->all(false), $open('b'));
    }

    /** The warning explains how to copy a restore point. Its database archive must be accepted in the new folder. */
    public function testACopyCanUseItsOlderBackupsFromTheSharedFolder(): void
    {
        $this->sitesThatShare();
        $this->visit('stage', ['task' => 'seal', 'set' => 'a']);
        $this->olderVersion($this->shared());
        $this->tablesCreated = time() - 86400;
        $this->visit('shop');
        $this->tablesCreated = time() + 60;
        $stage = $this->visit('stage');
        self::assertTrue($stage['separate']);
        foreach (['base_restore_id', 'database_backup', 'db-backups'] as $part) {
            self::assertStringContainsString($part, $stage['warning']);
        }
        $this->visit('shop', ['task' => 'seal', 'set' => 'b', 'later' => 60]);
        $this->copyFiles($this->shared(), $stage['folder']);
        self::assertSame($this->all(true), $this->visit('stage', ['task' => 'open', 'set' => 'a'])['result']);
        self::assertSame($this->all(false), $this->visit('stage', ['task' => 'open', 'set' => 'b'])['result'], 'Backups that the other site makes later stay its own.');
        self::assertSame('', $this->visit('stage', ['task' => 'restore', 'day' => 3])['result']);

        // A new copy never had backups in the shared folder.
        $this->copySite('shop', 'test');
        $test = $this->visit('test');
        self::assertTrue($test['separate']);
        $this->copyFiles($this->shared(), $test['folder']);
        self::assertSame($this->all(false), $this->visit('test', ['task' => 'open', 'set' => 'a'])['result']);
    }

    /** Both sites come from one template with SHIELD-X, so both are older than the folder. */
    public function testASiteFromTheSameTemplateDoesNotTakeTheFolderOfTheOther(): void
    {
        $this->site('shop');
        $this->copySite('shop', 'second');
        $this->visit('shop');
        $this->point('shop', 1);
        $this->point('shop', 2);
        $this->olderVersion($this->shared());
        $this->tablesCreated = time() - 86400;
        $second = $this->visit('second');
        self::assertSame($this->shared(), $second['folder']);
        self::assertStringContainsString('cannot tell which of the two sites', $second['warning']);
        self::assertArrayNotHasKey('site_root', $this->marker());

        $shop = $this->visit('shop');
        self::assertSame([$this->shared(), [$this->id(1), $this->id(2)], ''], [$shop['folder'], $shop['points'], $shop['warning']]);
        self::assertSame($this->workspace . '/srv/shop', $this->marker()['site_root']);
        $second = $this->visit('second');
        self::assertSame([true, []], [$second['separate'], $second['points']]);
    }

    /** Whoever opens first after the move, both sites find their own folder. */
    public function testAMovedAccountKeepsTheFoldersOfBothSites(): void
    {
        foreach ([['shop', 'stage'], ['stage', 'shop']] as $order) {
            $this->site('shop');
            $this->visit('shop');
            $this->point('shop', 1);
            $this->copySite('shop', 'stage');
            $this->visit('stage');
            $this->point('stage', 2);
            rename($this->workspace . '/srv', $this->workspace . '/moved');
            foreach (array_merge($order, $order) as $name) {
                self::assertSame([$this->id($name === 'shop' ? 1 : 2)], $this->visit($name, ['parent' => 'moved'])['points'], $name);
            }
            self::assertCount(2, glob($this->workspace . '/moved/shield-x-storage*'));
            $this->tearDown();
            $this->options = [];
            $this->setUp();
        }
    }

    /** The original gets another folder name and another database before its next visit. */
    public function testARenamedSiteKeepsItsFolderAndNobodyElseTakesIt(): void
    {
        $this->site('shop');
        $this->visit('shop');
        $this->point('shop', 1);
        $this->copySite('shop', 'stage');
        rename($this->workspace . '/srv/shop', $this->workspace . '/srv/shop-old');
        $this->options['shop-old'] = $this->options['shop'];
        $this->renameDatabase('shop-old', 'shop_old', $this->workspace . '/srv/shop-old');
        self::assertTrue($this->visit('stage')['separate']);
        // The copy even takes over the old path.
        rename($this->workspace . '/srv/stage', $this->workspace . '/srv/shop');
        $this->options['shop'] = $this->options['stage'];
        $this->databases['shop'] = $this->databases['stage'];
        self::assertTrue($this->visit('shop')['separate']);
        self::assertSame([$this->shared(), [$this->id(1)]], [$this->visit('shop-old')['folder'], $this->visit('shop-old')['points']]);
    }

    /** A copied wp-config.php names the folder of the original. */
    public function testACopyDoesNotUseTheConfiguredFolderOfTheOriginal(): void
    {
        $folder = $this->workspace . '/private/shield-x-own';
        mkdir(dirname($folder));
        $this->site('shop');
        self::assertSame($folder, $this->visit('shop', ['configured' => $folder])['folder']);
        $this->visit('shop', ['configured' => $folder, 'task' => 'point', 'day' => 1]);
        $before = $this->files($folder);
        $this->copySite('shop', 'stage');
        foreach ([false, true, false] as $cli) {
            $stage = $this->visit('stage', ['configured' => $folder, 'cli' => $cli]);
            self::assertSame([$this->shared(), false], [$stage['folder'], $stage['exposed']]);
            self::assertStringContainsString('belongs to another WordPress site on this account', $stage['warning']);
            self::assertStringNotContainsString('It must not be a link', $stage['warning']);
        }
        self::assertSame($before, $this->files($folder));
        self::assertSame([$folder, ''], [$this->visit('shop', ['configured' => $folder])['folder'], $this->visit('shop', ['configured' => $folder])['warning']]);
    }

    public function testARefusedFolderGetsItsTrueReason(): void
    {
        $this->site('shop');
        $this->visit('shop');
        // A copy of the storage folder, while the original still exists.
        mkdir($this->workspace . '/other/shield-x-storage', 0755, true);
        foreach (['.shield-x-storage.json', 'index.php'] as $file) {
            copy($this->shared() . '/' . $file, $this->workspace . '/other/shield-x-storage/' . $file);
        }
        $copied = $this->visit('shop', ['configured' => $this->workspace . '/other/shield-x-storage']);
        self::assertSame($this->shared(), $copied['folder']);
        self::assertStringContainsString('it is a copy of ' . $this->shared() . ' and that folder still exists', $copied['warning']);

        $keys = $this->visit('shop', ['key' => 'replaced']);
        self::assertTrue($keys['exposed']);
        self::assertStringContainsString($this->shared() . ', because the signature in it does not match the security keys', $keys['warning']);
    }

    /** Files in uploads belong to the site itself. Its options name them by path. */
    public function testAMovedUploadsFolderStaysInUse(): void
    {
        $this->site('shop');
        touch($this->workspace . '/srv/index.php');
        $before = $this->visit('shop');
        self::assertTrue($before['exposed']);
        $this->point('shop', 1);
        $this->visit('shop', ['task' => 'seal', 'set' => 'a']);
        rename($this->workspace . '/srv', $this->workspace . '/moved');
        unlink($this->workspace . '/moved/index.php');
        foreach ([true, false, false, true] as $cli) {
            $moved = $this->visit('shop', ['cli' => $cli, 'parent' => 'moved']);
            self::assertSame([str_replace('/srv/', '/moved/', $before['folder']), true, true, [$this->id(1)]], [$moved['folder'], $moved['exposed'], $moved['managed'], $moved['points']]);
            self::assertSame($this->all(true), $this->visit('shop', ['cli' => $cli, 'parent' => 'moved', 'task' => 'open', 'set' => 'a'])['result']);
        }
    }

    /** One network has one folder, also when a subsite is opened first after a move. */
    public function testTheSitesOfANetworkShareTheirFolder(): void
    {
        $this->site('shop');
        $this->visit('shop');
        $this->copySite('shop', 'stage');
        rename($this->workspace . '/srv', $this->workspace . '/moved');
        $this->renameDatabase('shop', 'renamed_shop', $this->workspace . '/moved/shop');
        $subsite = $this->visit('shop', ['subsite' => true, 'parent' => 'moved', 'options' => ['home' => 'https://sub.shop.test', 'siteurl' => 'https://sub.shop.test']]);
        self::assertSame($this->workspace . '/moved/shield-x-storage', $subsite['folder']);
        self::assertSame($subsite['folder'], $this->visit('shop', ['parent' => 'moved'])['folder']);
    }

    /** An unfinished restore reads the folder that both sites used. */
    public function testACopyWaitsForItsUnfinishedRestore(): void
    {
        $this->site('shop');
        $this->visit('shop');
        $this->copySite('shop', 'stage');
        mkdir($this->workspace . '/srv/shieldx-recovery-' . str_repeat('a', 16) . '/jobs', 0755, true);
        $active = $this->workspace . '/srv/shieldx-recovery-' . str_repeat('a', 16) . '/jobs/.active';
        touch($active);
        $this->options['stage']['shieldx_recovery_settings'] = ['vault_dir' => dirname($active, 2)];
        $stage = $this->visit('stage');
        self::assertSame($this->shared(), $stage['folder'], (string) json_encode($stage));
        unlink($active);
        self::assertTrue($this->visit('stage')['separate']);
    }

    /** The database of the copy replaces that of the original, so the options name the folder of the copy. */
    public function testACopyThatReplacesTheOriginalKeepsTheFolderOfTheOriginal(): void
    {
        foreach ([[false, false], [false, true], [true, false], [true, true]] as [$older, $cli]) {
            $this->site('shop');
            $this->visit('shop');
            $this->point('shop', 1);
            $this->visit('shop', ['task' => 'seal', 'set' => 'a']);
            $this->copySite('shop', 'stage');
            $folder = $this->visit('stage')['folder'];
            $this->point('stage', 2);
            $this->visit('stage', ['task' => 'seal', 'set' => 'b']);
            $older && $this->olderVersion($this->shared());
            $this->pushed('stage', 'shop');
            foreach ([$cli, false, true] as $context) {
                $shop = $this->visit('shop', ['cli' => $context]);
                self::assertSame([$this->shared(), [$this->id(1)]], [$shop['folder'], $shop['points']]);
                self::assertSame($this->all(true), $this->visit('shop', ['cli' => $context, 'task' => 'open', 'set' => 'a'])['result']);
            }
            foreach ([$folder . ' before', 'restore-points (restore points), db-backups (database backups), quarantine (quarantined files)', $folder . "');"] as $part) {
                self::assertStringContainsString($part, $shop['warning']);
            }
            $this->copyFiles($folder, $this->shared());
            self::assertSame($this->all(true), $this->visit('shop', ['task' => 'open', 'set' => 'b'])['result']);
            $shop = $this->visit('shop');
            self::assertSame([[$this->id(1), $this->id(2)], ''], [$shop['points'], $shop['warning']]);
            $this->startAgain();
        }
    }

    /** The options of 2.7.16 do not tell which site used the folder, and the copy has no restore points there. */
    public function testACopyLearnsWhereItsOtherRecordsAre(): void
    {
        foreach ([false, true] as $cli) {
            $this->twoSitesOfAnOlderVersion(['stage' => ['others']]);
            $this->tablesOf = ['shop' => time() - 86400];
            $this->point('shop', 1);
            self::assertSame('own', $this->visit('shop')['owner']);
            $stage = $this->visit('stage', ['cli' => $cli]);
            $stage = $this->visit('stage');
            self::assertSame([true, []], [$stage['separate'], $stage['points']]);
            self::assertStringContainsString($this->shared() . ' before and now uses ' . $stage['folder'], $stage['warning']);
            self::assertStringContainsString('db-backups (database backups), quarantine (quarantined files), approved', str_replace('profiles (', '', $stage['warning']));
            self::assertSame($this->all(false), $this->visit('stage', ['task' => 'open', 'set' => 'b'])['result']);
            $this->copyFiles($this->shared() . '/db-backups', $stage['folder'] . '/db-backups');
            self::assertStringNotContainsString('database backups)', $this->visit('stage')['warning']);
            $this->copyFiles($this->shared(), $stage['folder']);
            self::assertSame($this->all(true), $this->visit('stage', ['task' => 'open', 'set' => 'b'])['result']);
            self::assertStringNotContainsString('This site used the folder', $this->visit('stage')['warning']);
            $this->startAgain();
        }
    }

    /** Both sites are older than the folder, and no restore point tells who used it first. */
    public function testNobodyClaimsTheRecordsOfTwoSitesFromOneTemplate(): void
    {
        foreach ([['shop', 'stage'], ['stage', 'shop']] as $order) {
            $this->twoSitesOfAnOlderVersion(['shop' => ['others']]);
            $this->tablesCreated = time() - 86400;
            foreach (array_merge($order, $order) as $name) {
                $site = $this->visit($name);
                self::assertSame([$this->shared(), 'unsure'], [$site['folder'], $site['owner']], $name);
                self::assertStringContainsString('cannot tell which of the two sites', $site['warning']);
            }
            self::assertSame($this->all(true), $this->visit('shop', ['task' => 'open', 'set' => 'a'])['result']);
            self::assertArrayNotHasKey('site_root', $this->marker());
            $this->startAgain();
        }
    }

    /** With so many folders beside the site, the original can be one that was not looked at. */
    public function testManyFoldersBesideTheSiteAreNoProof(): void
    {
        $this->twoSitesOfAnOlderVersion(['stage' => ['others']]);
        rename($this->workspace . '/srv/stage', $this->workspace . '/srv/zshop');
        [$this->options['zshop'], $this->databases['zshop']] = [$this->options['stage'], $this->databases['stage']];
        for ($number = 0; $number < 205; ++$number) {
            mkdir($this->workspace . '/srv/t' . $number);
        }
        self::assertSame([$this->shared(), 'unsure'], [$this->visit('shop')['folder'], $this->visit('shop')['owner']]);
        $this->tablesOf = ['zshop' => time() - 86400];
        self::assertSame($this->all(true), $this->visit('zshop', ['task' => 'open', 'set' => 'b'])['result']);
        self::assertArrayNotHasKey('site_root', $this->marker());
    }

    /** The top folders of two disks have the same number, and the settings of the other site do not show its database. */
    public function testTheSameFolderNumberOnTwoDisksIsNoProof(): void
    {
        self::assertSame(fileinode($this->workspace), \ShieldX\Support\SiteIdentity::folderNumber($this->workspace));
        foreach (['/proc', '/dev/shm'] as $disk) {
            if (is_dir($disk) && stat($disk)['dev'] !== stat(dirname($disk))['dev']) {
                self::assertSame(0, \ShieldX\Support\SiteIdentity::folderNumber($disk));
            }
        }
        $this->site('shop');
        $this->visit('shop');
        $this->copySite('shop', 'stage');
        file_put_contents($this->workspace . '/srv/shop/wp-config.php', "<?php define('DB_NAME', getenv('DB_NAME'));");
        $marker = ['site_folder' => fileinode($this->workspace . '/srv/stage')] + $this->marker();
        $marker['site_hmac'] = hash_hmac('sha256', implode("\n", ['shieldx-storage-site', $marker['hmac'], $marker['site_root'], $marker['site_folder'], $marker['database']]), 'samesecure_auth');
        file_put_contents($this->shared() . '/.shield-x-storage.json', json_encode($marker));
        self::assertSame('unsure', $this->visit('stage')['owner']);
        self::assertSame([$this->shared(), 'own'], [$this->visit('shop')['folder'], $this->visit('shop')['owner']]);
        self::assertSame($this->workspace . '/srv/shop', $this->marker()['site_root']);
        self::assertTrue($this->visit('stage')['separate']);
    }

    /** A new release with another database looks like a copy while the old release exists. */
    public function testANewReleaseWithANewDatabaseLearnsWhereItsRecordsAre(): void
    {
        $this->site('release-1');
        $this->visit('release-1');
        $this->point('release-1', 1);
        $this->visit('release-1', ['task' => 'seal', 'set' => 'a']);
        $this->site('release-2', 'release-1');
        $this->renameDatabase('release-2', 'new', $this->workspace . '/srv/release-2');
        $new = $this->visit('release-2');
        self::assertSame([true, []], [$new['separate'], $new['points']]);
        foreach ([$this->shared() . ' before this site got its own folder, ' . $new['folder'], 'If this site replaces the other one', 'restore-points (restore points), db-backups (database backups)', $this->shared() . ' too, so do not delete it'] as $part) {
            self::assertStringContainsString($part, $new['warning']);
        }
        self::assertStringNotContainsString('delete the old site', $new['warning']);
        $config = ['configured' => $this->shared()];
        self::assertSame($new['folder'], $this->visit('release-2', $config)['folder'], 'The other site still exists.');
        // The two ways that the text explains.
        $this->removeSite('release-1');
        self::assertStringContainsString("define('SHIELDX_STORAGE_DIR', '" . $this->shared() . "');", $this->visit('release-2')['warning']);
        $back = $this->visit('release-2', $config);
        self::assertSame([$this->shared(), [$this->id(1)], ''], [$back['folder'], $back['points'], $back['warning']]);
        self::assertSame($this->all(true), $this->visit('release-2', $config + ['task' => 'open'])['result']);
        $this->copyFiles($this->shared(), $new['folder']);
        self::assertSame($this->all(true), $this->visit('release-2', ['task' => 'open'])['result']);
    }

    /** The copy goes live under the folder name of the original. Later the original is deleted. */
    public function testSitesThatSwapFolderNamesKeepTheirStorage(): void
    {
        foreach ([[false, 'stage', false], [true, 'stage', true], [false, 'renamed', false], [false, 'stage', true]] as [$older, $database, $third]) {
            $this->site('shop');
            $this->tablesOf = ['shop' => time() - 86400];
            $this->visit('shop');
            $this->point('shop', 1);
            foreach ($third ? ['stage', 'dev'] : ['stage'] as $copy) {
                $this->copySite('shop', $copy);
                $folder[$copy] = $this->visit($copy)['folder'];
            }
            $older && $this->olderVersion($this->shared());
            $this->renameSite('shop', 'shop-old');
            $this->renameSite('stage', 'shop');
            $this->renameDatabase('shop', $database, $this->workspace . '/srv/shop');
            $this->options['shop'] = ['home' => 'https://shop.test', 'siteurl' => 'https://shop.test'] + $this->options['shop'];
            self::assertSame($folder['stage'], $this->visit('shop')['folder']);
            $this->point('shop', 5);
            $this->visit('shop', ['task' => 'seal', 'set' => 'b']);
            // Without a visit to the old site, the marker of the shared folder still names the path that the new site has now.
            $third && self::assertSame([$this->shared(), [$this->id(1)]], [$this->visit('shop-old')['folder'], $this->visit('shop-old')['points']]);
            // The third site takes the first name, and then the first site is deleted.
            if ($third) {
                $this->renameSite('shop', 'live');
                $this->renameSite('dev', 'shop');
                self::assertSame($folder['dev'], $this->visit('shop')['folder']);
            }
            $this->removeSite('shop-old');
            foreach ([false, true, false] as $cli) {
                $shop = $this->visit($third ? 'live' : 'shop', ['cli' => $cli, 'task' => 'open', 'set' => 'b']);
                self::assertSame([$folder['stage'], [$this->id(5)], $this->all(true)], [$shop['folder'], $shop['points'], $shop['result']]);
                $third && self::assertSame($folder['dev'], $this->visit('shop', ['cli' => $cli])['folder']);
            }
            // The points in the shared folder are from the deleted site. A marker of 2.7.16 does not tell that.
            $older || self::assertStringContainsString($this->shared() . ' holds records, for example backups, of a WordPress site that no longer exists', $this->visit($third ? 'live' : 'shop')['warning']);
            $this->startAgain();
        }
    }

    /** Nobody knows whose the shared folder is. The database of the copy replaces that of the original, and the copy is deleted. */
    public function testACopyThatReplacesTheOriginalOfAnUnclearFolder(): void
    {
        foreach ([false, true] as $cli) {
            $this->site('shop');
            $this->visit('shop');
            $this->point('shop', 1);
            $this->visit('shop', ['task' => 'seal', 'set' => 'a']);
            $this->copySite('shop', 'stage');
            $this->copySite('shop', 'test');
            $this->olderVersion($this->shared());
            $separate = $this->visit('stage')['folder'];
            $this->point('stage', 5);
            $this->visit('test');
            self::assertSame('unsure', $this->visit('shop')['owner']);
            $this->pushed('stage', 'shop');
            foreach ([$cli, false, true] as $context) {
                $shop = $this->visit('shop', ['cli' => $context, 'task' => 'open', 'set' => 'a']);
                self::assertSame([$this->shared(), [$this->id(1)], $this->all(true)], [$shop['folder'], $shop['points'], $shop['result']]);
            }
            self::assertStringContainsString($separate . ' before and now uses ' . $this->shared(), $shop['warning']);
            $this->startAgain();
        }
    }

    /** The owner follows the advice for one of three sites. The other two still use the shared folder. */
    public function testNoTextSaysThatASharedFolderCanBeDeleted(): void
    {
        $this->twoSitesOfAnOlderVersion(['shop' => ['others'], 'stage' => ['others']]);
        $this->copySite('shop', 'dev');
        foreach (['stage', 'dev', 'shop'] as $name) {
            self::assertSame('unsure', $this->visit($name)['owner']);
        }
        $new = ['configured' => $this->workspace . '/srv/shield-x-storage-copy'];
        file_put_contents($this->workspace . '/srv/stage/wp-config.php', "define('SHIELDX_STORAGE_DIR', '" . $new['configured'] . "');\n", FILE_APPEND);
        foreach ([1, 2, 3] as $visit) {
            $stage = $this->visit('stage', $new);
            self::assertSame($new['configured'], $stage['folder']);
            self::assertStringNotContainsString('can delete', $stage['warning']);
            self::assertStringContainsString($this->shared() . ' too, so do not delete it', $stage['warning']);
            self::assertSame(1, substr_count($stage['warning'], $visit === 3 ? 'no longer needs' : 'This site used the folder ' . $this->shared()), $stage['warning']);
            self::assertStringNotContainsString('does not use the records', $stage['warning']);
            self::assertSame($this->all(true), $this->visit('shop', ['task' => 'open', 'set' => 'a'])['result']);
            $this->visit('dev');
            $visit === 2 && $this->copyFiles($this->shared(), $new['configured']);
        }
    }

    /** The files and the database of a new copy still have the address of the original at the first visit. */
    public function testACopyWithTheAddressOfTheOriginalGetsNoWrongText(): void
    {
        $this->site('shop');
        $this->visit('shop');
        $this->point('shop', 1);
        $live = ['home' => 'https://shop.test', 'siteurl' => 'https://shop.test'];
        $own = ['home' => 'https://stage.test', 'siteurl' => 'https://stage.test'];
        $this->copySite('shop', 'stage');
        $this->options['stage'] = $live + $this->options['stage'];
        foreach ([1, 2] as $refresh) {
            $stage = $this->visit('stage');
            self::assertTrue($stage['separate']);
            self::assertStringNotContainsString('This site used', $stage['warning']);
            self::assertStringNotContainsString('delete the old site', $stage['warning']);
            self::assertStringContainsString('If this site is a copy, you do not need to do anything', $stage['warning']);
            $this->options['stage'] = $own + $this->options['stage'];
            self::assertSame(['', ''], [$this->visit('stage')['warning'], $this->visit('stage')['warning']]);
            // A refresh replaces the options of the copy with those of the original.
            $this->options['stage'] = $this->options['shop'];
        }
        $moved = $this->workspace . '/private/shield-x-stage';
        mkdir(dirname($moved));
        $this->visit('stage');
        $this->options['stage'] = $own + $this->options['stage'];
        $this->visit('stage');
        self::assertStringNotContainsString($this->shared() . ' ', $this->visit('stage', ['configured' => $moved])['warning']);

        // Only wp-config.php has the new address.
        $this->copySite('shop', 'test');
        $this->options['test'] = $live + $this->options['test'];
        file_put_contents($this->workspace . '/srv/test/wp-config.php', "define( 'WP_SITEURL', 'https://test.test' );\n", FILE_APPEND);
        foreach ([1, 2] as $visit) {
            $test = $this->visit('test', ['address' => 'https://test.test']);
            self::assertSame([true, ''], [$test['separate'], $test['warning']]);
        }
    }

    /** After a new setting, the earlier folder gets one text, and that is still true after its records were copied. */
    public function testTheTextsAboutAnEarlierFolderDoNotContradictEachOther(): void
    {
        foreach ([false, true] as $uploads) {
            $this->site('shop');
            $uploads && touch($this->workspace . '/srv/index.php');
            $before = $this->visit('shop');
            self::assertSame($uploads, $before['exposed']);
            self::assertStringNotContainsString('only in their current folder', $before['warning']);
            $this->point('shop', 1);
            $this->visit('shop', ['task' => 'seal', 'set' => 'a']);
            $config = ['configured' => $this->workspace . '/private/shield-x-new'];
            mkdir($this->workspace . '/private');
            $this->visit('shop', $config);
            $new = $this->visit('shop', $config);
            self::assertSame(1, substr_count($new['warning'], 'This site used the folder ' . $before['folder'] . ' before and now uses ' . $new['folder']), $new['warning']);
            self::assertStringNotContainsString('does not use the records', $new['warning']);
            $this->copyFiles($before['folder'], $new['folder']);
            $new = $this->visit('shop', $config + ['task' => 'open']);
            self::assertSame([[$this->id(1)], $this->all(true)], [$new['points'], $new['result']]);
            self::assertStringContainsString('no longer needs the earlier folder', $new['warning']);
            self::assertStringNotContainsString('This site used the folder', $new['warning']);
            self::assertStringNotContainsString('does not use the records', $new['warning']);
            $this->startAgain();
        }
    }

    /** A site that moved by copying gets another folder, address and database. Then the old site is deleted. */
    public function testTheRecordsOfADeletedSiteCanBeFound(): void
    {
        foreach ([false, true] as $older) {
            $this->site('old');
            $this->visit('old');
            $this->point('old', 1);
            $this->visit('old', ['task' => 'seal', 'set' => 'a']);
            $older && $this->olderVersion($this->shared());
            $this->copySite('old', 'new');
            $new = $this->visit('new');
            self::assertSame([true, ''], [$new['separate'], $new['warning']], 'The old site still exists.');
            // The original can also have another folder name.
            if (!$older) {
                $this->renameSite('old', 'renamed');
                self::assertSame('', $this->visit('new')['warning']);
                $this->renameSite('renamed', 'old');
            }
            $this->removeSite('old');
            foreach ([1, 2] as $visit) {
                $new = $this->visit('new');
                self::assertTrue($new['separate']);
                self::assertStringContainsString($this->shared() . ' holds records, for example backups, of a WordPress site that no longer exists', $new['warning']);
                self::assertStringContainsString("define('SHIELDX_STORAGE_DIR', '" . $this->shared() . "');", $new['warning']);
            }
            $back = $this->visit('new', ['configured' => $this->shared(), 'task' => 'open']);
            self::assertSame([$this->shared(), [$this->id(1)], $this->all(true)], [$back['folder'], $back['points'], $back['result']]);
            self::assertStringNotContainsString('no longer exists', $back['warning']);
            $this->startAgain();
        }
    }

    /** The copy is opened before its wp-config.php names its own database. It then looks like a new release of the original. */
    public function testACopyThatFirstUsedTheDatabaseOfTheOriginalDoesNotKeepItsFolder(): void
    {
        $this->site('shop');
        $this->visit('shop');
        $this->point('shop', 1);
        $this->site('stage', 'shop');
        self::assertSame($this->shared(), $this->visit('stage')['folder']);
        self::assertSame($this->workspace . '/srv/stage', $this->marker()['site_root']);
        $this->renameDatabase('stage', 'stage', $this->workspace . '/srv/stage');
        $this->options['stage'] = ['home' => 'https://stage.test', 'siteurl' => 'https://stage.test'] + $this->options['stage'];
        foreach ([1, 2] as $visit) {
            self::assertTrue($this->visit('stage')['separate']);
            $shop = $this->visit('shop');
            self::assertSame([$this->shared(), [$this->id(1)], 'own'], [$shop['folder'], $shop['points'], $shop['owner']]);
        }
        self::assertSame($this->workspace . '/srv/shop', $this->marker()['site_root']);
    }

    /** @dataProvider recordKinds */
    public function testAnOldCopyWithTheEarlierDatabaseSettingsDoesNotTakeTheFolder(bool $points): void
    {
        $this->site('shop');
        $this->visit('shop');
        if ($points) {
            $this->point('shop', 1);
        }
        // The copy was never opened. The host then gives the database of the live site another name.
        $this->site('shop-old', 'shop');
        $this->renameDatabase('shop', 'shop_new', $this->workspace . '/srv/shop');
        foreach ([1, 2] as $visit) {
            $shop = $this->visit('shop');
            self::assertSame([$this->shared(), $points ? [$this->id(1)] : [], 'unsure'], [$shop['folder'], $shop['points'], $shop['owner']]);
        }
        if (!$points) {
            return;
        }
        // Somebody opens the old copy, and its database still works. The live site keeps its backups.
        $this->point('shop', 2);
        foreach (['shop-old', 'shop', 'shop-old', 'shop'] as $name) {
            $site = $this->visit($name);
            self::assertSame([$this->shared(), [$this->id(1), $this->id(2)], 'unsure'], [$site['folder'], $site['points'], $site['owner']], $name);
        }
        self::assertSame($this->workspace . '/srv/shop', $this->marker()['site_root']);
    }

    /** @return array<string,array<int,bool>> */
    public static function recordKinds(): array
    {
        return ['with a restore point' => [true], 'without restore points' => [false]];
    }

    /** Only a backup of the site that the database names proves that the folder belongs to that site. */
    public function testAnOldCopyDoesNotTakeTheFolderBecauseAThirdSiteHasTheOldestBackup(): void
    {
        $this->site('shop');
        $this->visit('shop');
        $this->site('stage');
        $this->point('shop', 1);
        $this->point('shop', 2);
        // Both sites used the folder in 2.7.16, and the oldest backup that is left is from the other one.
        $manifest = $this->shared() . '/restore-points/' . $this->id(1) . '/manifest.json';
        $text = str_replace(['srv/shop', 'srv\\/shop'], ['srv/stage', 'srv\\/stage'], (string) file_get_contents($manifest), $changed);
        self::assertGreaterThan(0, $changed);
        file_put_contents($manifest, $text);
        $this->site('shop-old', 'shop');
        $this->renameDatabase('shop', 'shop_new', $this->workspace . '/srv/shop');
        $shop = $this->visit('shop');
        self::assertSame([$this->shared(), 'unsure'], [$shop['folder'], $shop['owner']]);
        self::assertContains($this->id(2), $shop['points']);
    }

    public function testASiteThatTakesTheDatabaseOfItsCopyLearnsHowToUseItsOwnFolder(): void
    {
        $this->site('shop');
        $this->visit('shop');
        $this->point('shop', 1);
        $this->copySite('shop', 'stage');
        self::assertTrue($this->visit('stage')['separate']);
        $this->point('stage', 2);
        $this->renameDatabase('shop', 'stage', $this->workspace . '/srv/shop');
        $this->options['shop'] = $this->options['stage'];
        $shop = $this->visit('shop');
        self::assertTrue($shop['separate']);
        self::assertStringContainsString("add define('SHIELDX_STORAGE_DIR', '" . $this->shared() . "'); to wp-config.php", $shop['warning']);

        // PHP ignores a second line, so a site that has one must replace it.
        mkdir($this->workspace . '/srv/shield-x-private', 0700);
        $shop = $this->visit('shop', ['configured' => $this->workspace . '/srv/shield-x-private']);
        self::assertStringContainsString("replace the SHIELDX_STORAGE_DIR line in wp-config.php with define('SHIELDX_STORAGE_DIR', '" . $this->shared() . "');", $shop['warning']);
        self::assertStringNotContainsString('to wp-config.php, above', $shop['warning']);
    }

    /** @return array<string,array<int,mixed>> */
    public static function situations(): array
    {
        $rows = [];
        foreach (['one site', 'renamed folder', 'renamed account', 'new database name', 'new release'] as $change) {
            foreach ([['points'], ['others'], ['points', 'others']] as $kinds) {
                $rows[$change . ', ' . implode(' and ', $kinds)] = [$change, $kinds, ['shop']];
            }
        }
        foreach (['copy', 'template', 'copy, renamed account', 'copy, renamed folder', 'copy, new database name', 'copy pushed to the original', 'new release and database',
            'copy with a third site', 'copy with the same address', 'swapped folder names', 'swapped folder names, original deleted'] as $change) {
            foreach ([['points'], ['others'], ['points', 'others']] as $kinds) {
                foreach ([['shop', 'stage'], ['stage', 'shop']] as $order) {
                    $rows[$change . ', ' . implode(' and ', $kinds) . ', ' . $order[0] . ' first'] = [$change, $kinds, $order];
                }
            }
        }

        return $rows;
    }

    /**
     * Two sites with different databases never both own a folder, and every record stays usable or the owner learns
     * where it is and can copy it. An ordinary site sees no message.
     *
     * @dataProvider situations
     * @param array<int,string> $kinds
     * @param array<int,string> $order
     */
    public function testEverySituationKeepsEveryRecord(string $change, array $kinds, array $order): void
    {
        $parent = 'srv';
        $two = count($order) === 2;
        if ($change === 'new release and database') {
            $this->site('shop');
            $this->oldRecords('shop', $kinds);
            $this->site('stage', 'shop');
            $this->databases['stage'] = 'other';
            $this->renameDatabase('stage', 'other', $this->workspace . '/srv/stage');
            $sets = ['shop' => ['a'], 'stage' => ['a']];
        } elseif ($two) {
            $this->twoSitesOfAnOlderVersion(['shop' => $kinds, 'stage' => $kinds]);
            $sets = ['shop' => ['a'], 'stage' => ['b']];
        } else {
            $this->site('shop');
            $this->oldRecords('shop', $kinds);
            $sets = ['shop' => ['a']];
        }
        $this->tablesOf = ['shop' => time() - 86400, 'stage' => $change === 'template' ? time() - 86400 : time() + 60];
        if ($change === 'copy pushed to the original') {
            foreach ($order as $name) {
                $this->visit($name);
            }
            $this->pushed('stage', 'shop');
            [$order, $sets] = [['shop'], ['shop' => ['a', 'b']]];
        } elseif (strpos($change, 'swapped folder names') === 0) {
            foreach ($order as $name) {
                $this->visit($name);
            }
            $this->renameSite('shop', 'old');
            $this->renameSite('stage', 'shop');
            $this->options['shop'] = ['home' => 'https://shop.test', 'siteurl' => 'https://shop.test'] + $this->options['shop'];
            [$order, $sets] = [$order[0] === 'shop' ? ['old', 'shop'] : ['shop', 'old'], ['old' => ['a'], 'shop' => ['b']]];
            if ($change !== 'swapped folder names') {
                $order[0] === 'old' && $this->visit('old');
                $this->visit('shop');
                $this->removeSite('old');
                [$order, $sets] = [['shop'], ['shop' => ['b']]];
            }
        } elseif ($change === 'copy with a third site') {
            $this->copySite('shop', 'third');
            [$this->tablesOf['third'], $sets['third']] = [time() + 60, []];
            $order[] = 'third';
        } elseif ($change === 'copy with the same address') {
            $this->options['stage'] = ['home' => 'https://shop.test', 'siteurl' => 'https://shop.test'] + $this->options['stage'];
        } elseif (strpos($change, 'renamed account') !== false) {
            $parent = 'moved';
            rename($this->workspace . '/srv', $this->workspace . '/moved');
        } elseif (strpos($change, 'renamed folder') !== false) {
            rename($this->workspace . '/srv/shop', $this->workspace . '/srv/new');
            [$this->options['new'], $this->databases['new'], $this->tablesOf['new'], $sets['new']] = [$this->options['shop'], 'shop', time() - 86400, $sets['shop']];
            $order = array_replace($order, [(int) array_search('shop', $order, true) => 'new']);
        } elseif (strpos($change, 'new database name') !== false) {
            $this->renameDatabase('shop', 'renamed', $this->workspace . '/srv/shop');
        } elseif ($change === 'new release') {
            $this->site('new', 'shop');
            [$sets['new'], $order] = [$sets['shop'], ['new']];
        }

        $seen = [];
        foreach (array_merge($order, $order, $order) as $name) {
            $seen[$name] = $this->visit($name, ['parent' => $parent]);
            self::assertFalse($seen[$name]['exposed']);
        }
        $owned = array_column(array_filter($seen, static function (array $site): bool {
            return $site['owner'] === 'own';
        }), 'folder');
        self::assertSame(array_unique($owned), $owned, 'Two owners.');
        foreach ($seen as $site) {
            self::assertStringNotContainsString('can delete', $site['warning']);
        }
        foreach ($order as $name) {
            $site = $seen[$name];
            foreach ($sets[$name] as $set) {
                foreach ([0, 1] as $attempt) {
                    $open = $this->visit($name, ['parent' => $parent, 'task' => 'open', 'set' => $set]);
                    $missing = (in_array('points', $kinds, true) && !in_array($this->id($set === 'a' ? 1 : 2), $open['points'], true))
                        || (in_array('others', $kinds, true) && $open['result'] !== $this->all(true));
                    if (!$missing) {
                        break;
                    }
                    self::assertSame(0, $attempt, $name . ' cannot use the records after they were copied.');
                    self::assertMatchesRegularExpression('~used the folder (\S+) before|still in (\S+), which~', $site['warning'], $name . ' lost its records without a message.');
                    preg_match('~used the folder (\S+) before|still in (\S+), which~', $site['warning'], $match);
                    $this->copyFiles($match[1] !== '' ? $match[1] : $match[2], $site['folder']);
                }
            }
            if (!$two) {
                self::assertSame(['', 'own'], [$site['warning'], $site['owner']]);
            }
        }
    }

    /**
     * The records that a site made with 2.7.16, when nothing told it that another site uses the same folder.
     *
     * @param array<int,string> $kinds
     */
    private function oldRecords(string $name, array $kinds): void
    {
        $hidden = [];
        foreach (array_diff(array_keys($this->options), [$name]) as $other) {
            if (is_dir($this->workspace . '/srv/' . $other)) {
                rename($this->workspace . '/srv/' . $other, $this->workspace . '/' . $other);
                $hidden[] = $other;
            }
        }
        $set = $name === 'shop' ? 'a' : 'b';
        self::assertSame($this->shared(), $this->visit($name)['folder']);
        in_array('points', $kinds, true) && $this->point($name, $set === 'a' ? 1 : 2);
        in_array('others', $kinds, true) && self::assertSame($this->all(true), $this->visit($name, ['task' => 'seal', 'set' => $set])['result']);
        $this->olderVersion($this->shared());
        $this->options[$name]['shieldx_storage_location'] = ['configured' => '', 'used' => $this->shared()];
        foreach ($hidden as $other) {
            rename($this->workspace . '/' . $other, $this->workspace . '/srv/' . $other);
        }
    }

    /** @param array<string,array<int,string>> $records */
    private function twoSitesOfAnOlderVersion(array $records): void
    {
        $this->site('shop');
        $this->oldRecords('shop', $records['shop'] ?? []);
        $this->copySite('shop', 'stage');
        $this->oldRecords('stage', $records['stage'] ?? []);
    }

    /** The database of one site replaces that of another one, and its files are deleted. The tool corrects the address. */
    private function pushed(string $from, string $to): void
    {
        $this->options[$to] = ['home' => 'https://' . $to . '.test', 'siteurl' => 'https://' . $to . '.test'] + $this->options[$from];
        $this->removeSite($from);
    }

    private function renameSite(string $from, string $to): void
    {
        rename($this->workspace . '/srv/' . $from, $this->workspace . '/srv/' . $to);
        [$this->options[$to], $this->databases[$to]] = [$this->options[$from], $this->databases[$from]];
        if (isset($this->tablesOf[$from])) {
            $this->tablesOf[$to] = $this->tablesOf[$from];
        }
    }

    private function removeSite(string $name): void
    {
        $this->removeFiles($this->workspace . '/srv/' . $name);
    }

    private function startAgain(): void
    {
        $this->tearDown();
        $this->options = [];
        [$this->tablesCreated, $this->tablesOf] = [0, []];
        $this->setUp();
    }

    /** The original and a copy used one folder in 2.7.16. The first points are from the original. */
    private function sitesThatShare(): void
    {
        $this->site('shop');
        $this->visit('shop');
        $this->point('shop', 1);
        $this->point('shop', 2);
        // A copy finds the folder without the name of a site and with a point of its own.
        $this->copySite('shop', 'stage');
        rename($this->workspace . '/srv/shield-x-storage/restore-points/' . $this->id(1), $this->workspace . '/one');
        rename($this->workspace . '/srv/shield-x-storage/restore-points/' . $this->id(2), $this->workspace . '/two');
        rename($this->workspace . '/srv/shop', $this->workspace . '/shop');
        $this->olderVersion($this->shared());
        $this->point('stage', 3);
        rename($this->workspace . '/shop', $this->workspace . '/srv/shop');
        rename($this->workspace . '/one', $this->workspace . '/srv/shield-x-storage/restore-points/' . $this->id(1));
        rename($this->workspace . '/two', $this->workspace . '/srv/shield-x-storage/restore-points/' . $this->id(2));
        $this->olderVersion($this->shared());
        self::assertCount(3, glob($this->shared() . '/restore-points/restore-*'));
    }

    private function site(string $name, string $database = ''): void
    {
        $folder = $this->workspace . '/srv/' . $name;
        mkdir($folder . '/wp-content/uploads', 0755, true);
        mkdir($folder . '/wp-includes');
        touch($folder . '/wp-includes/version.php');
        touch($folder . '/index.php');
        $this->options[$name] = $database !== '' ? $this->options[$database] : ['home' => 'https://' . $name . '.test', 'siteurl' => 'https://' . $name . '.test',
            'shieldx_activated_at' => gmdate('c'), 'shieldx_schema_version' => 'x', 'shieldx_restore_point_settings' => ['retention_mode' => 'count', 'retention_count' => 2]];
        $this->renameDatabase($name, $database !== '' ? $database : $name, $folder);
    }

    private function renameDatabase(string $name, string $database, string $folder): void
    {
        $this->databases[$name] = $database;
        file_put_contents($folder . '/wp-config.php', "<?php\n// define('DB_NAME', 'old');\ndefine( 'DB_NAME', '" . $database . "' );\ndefine('DB_HOST', \"localhost\");\ndefine('SECURE_AUTH_KEY', 'same');\n\$table_prefix = 'wp_';\nrequire_once __DIR__ . '/wp-settings.php';\n");
    }

    /** Copy the files and the options. The copy gets its own database and address. */
    private function copySite(string $from, string $to): void
    {
        $this->site($to);
        $this->options[$to] = ['home' => 'https://' . $to . '.test', 'siteurl' => 'https://' . $to . '.test'] + $this->options[$from];
    }

    /** The marker of 2.7.16 does not name the site. */
    private function olderVersion(string $folder): void
    {
        $file = $folder . '/.shield-x-storage.json';
        $marker = json_decode((string) file_get_contents($file), true);
        unset($marker['site_root'], $marker['site_folder'], $marker['database'], $marker['site_hmac'], $marker['folders'], $marker['folders_hmac']);
        file_put_contents($file, json_encode($marker));
    }

    /** @return array<string,mixed> */
    private function marker(): array
    {
        return json_decode((string) file_get_contents($this->shared() . '/.shield-x-storage.json'), true);
    }

    private function shared(): string
    {
        return $this->workspace . '/srv/shield-x-storage';
    }

    private function id(int $day): string
    {
        return 'restore-202511' . sprintf('%02d', $day) . '-000000-' . str_repeat('a', 32);
    }

    private function point(string $name, int $day): void
    {
        self::assertTrue($this->visit($name, ['task' => 'point', 'day' => $day])['result']);
    }

    /**
     * @param array<string,mixed> $extra
     * @return array<string,mixed> One request to the site.
     */
    private function visit(string $name, array $extra = []): array
    {
        $file = $this->workspace . '/job.json';
        file_put_contents($file, json_encode($extra + [
            'project' => dirname(__DIR__, 2),
            'task' => 'show',
            'id' => $this->id($extra['day'] ?? 1),
            'wordpress' => $this->workspace . '/' . ($extra['parent'] ?? 'srv') . '/' . $name,
            'database' => $this->databases[$name],
            'options' => $this->options[$name],
            'main' => $this->options[$name],
            'tables' => $this->tablesOf[$name] ?? ($this->tablesCreated ?: time() + 60),
            'key' => 'same',
            'configured' => '',
            'address' => '',
            'set' => 'a',
            'later' => 0,
            'cli' => false,
            'subsite' => false,
        ]));
        @unlink($file . '.result');
        putenv('SX_JOB=' . $file);
        try {
            exec(escapeshellarg(PHP_BINARY) . ' -d display_errors=1 ' . escapeshellarg($this->workspace . '/process.php') . ' 2>&1', $output, $code);
        } finally {
            putenv('SX_JOB');
        }
        self::assertSame([0, []], [$code, $output], implode("\n", $output));
        $result = json_decode((string) file_get_contents($file . '.result'), true);
        if (empty($extra['subsite'])) {
            $this->options[$name] = $result['options'];
        }

        return $result;
    }

    /** @return array<string,bool> */
    private function all(bool $accepted): array
    {
        return array_fill_keys(['database', 'database stream', 'quarantine', 'database repair', 'approved plugin'], $accepted);
    }

    private function copyFiles(string $from, string $to): void
    {
        foreach (array_keys($this->files($from)) as $file) {
            $target = $to . substr(str_replace('\\', '/', $file), strlen($from));
            if (!file_exists($target)) {
                is_dir(dirname($target)) || mkdir(dirname($target), 0700, true);
                copy($file, $target);
            }
        }
    }

    /** @return array<string,string> */
    private function files(string $folder): array
    {
        $files = [];
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($folder, \FilesystemIterator::SKIP_DOTS)) as $item) {
            $files[$item->getPathname()] = (string) hash_file('sha256', $item->getPathname());
        }
        ksort($files);

        return $files;
    }
}
