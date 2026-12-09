<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Support\CryptoBox;
use ShieldX\Support\PortableDigest;
use ShieldX\Support\PrivateStoragePath;
use ShieldX\Support\Json;
use ShieldX\Storage\FileStorage;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fread,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Resumable inventory relies on local directory sync, locked streams, atomic cursor checkpoints, and exact deletion of verified archives.

/** Bounded authenticated migration of existing restore-point references. */
final class ExperimentalBackupReferenceInventory
{
    private $directory;
    private $key;
    private $provider;
    private $restorePoints;
    private $pins;
    private $databaseBackups;
    private $storage;
    private $survivorImmutability;
    private $deletionExclusion;

    public function __construct(string $directory, string $key, BackupInventoryCursorProvider $provider,
        RestorePointManager $restorePoints, ArchivePinRegistry $pins, string $documentRoot = '',
        ?DatabaseBackupManager $databaseBackups = null, ?FileStorage $storage = null,
        ?BackupSurvivorImmutability $survivorImmutability = null, ?BackupCleanupExclusion $deletionExclusion = null)
    {
        PrivateStoragePath::assertOutsideServedRoot($directory, $documentRoot);
        if (defined('ABSPATH')) { PrivateStoragePath::assertOutsideServedRoot($directory, (string) ABSPATH); }
        $real = realpath($directory);
        if (!is_string($real) || is_link($directory) || $key === '' || !CryptoBox::isAvailable() || !function_exists('fsync')) {
            throw new \RuntimeException('Private backup reference inventory storage is unavailable.');
        }
        $this->directory = $real;
        $this->key = $key;
        $this->provider = $provider;
        $this->restorePoints = $restorePoints;
        $this->pins = $pins;
        $this->databaseBackups = $databaseBackups;
        $this->storage = $storage;
        $this->survivorImmutability = $survivorImmutability;
        $this->deletionExclusion = $deletionExclusion;
    }

    public function start(): array
    {
        return $this->startInventory(null);
    }

    public function startForAdmin(int $userId, string $candidate, string $survivor, string $beforeDate, string $nonce): array
    {
        if ($userId < 1 || !function_exists('get_current_user_id') || get_current_user_id() !== $userId
            || !function_exists('current_user_can') || !current_user_can('manage_options') || !function_exists('wp_verify_nonce')
            || !wp_verify_nonce($nonce, 'shieldx_v3_database_cleanup') || !$this->databaseBackups
            || !$this->databaseBackups->canDeleteBeforeDate($beforeDate)) {
            throw new \RuntimeException('Administrator authorization and a valid cutoff are required.');
        }
        $this->assertBackupId($candidate);
        $this->assertBackupId($survivor);
        if ($candidate === $survivor) { throw new \RuntimeException('Choose a different backup to retain.'); }
        $this->pins->withExclusiveLock(function (ArchivePinRegistry $pins) use ($candidate, $survivor): void {
            if (!($this->provider instanceof ExperimentalBackupCatalog) || !$this->provider->contains('database', $candidate)
                || !$this->provider->isFullDatabase($survivor)) {
                throw new \RuntimeException('Choose an indexed backup and an indexed full backup to retain.');
            }
            if (in_array($candidate, $pins->pinnedArchiveIds(), true)) {
                throw new \RuntimeException('The selected backup is referenced or in use.');
            }
        });
        return $this->startInventory(['user_id' => $userId, 'candidate' => $candidate, 'survivor' => $survivor, 'before_date' => $beforeDate]);
    }

    private function startInventory(?array $request): array
    {
        $initial = $this->pins->withExclusiveLock(function (): array {
            $initial = $this->provider->begin();
            $this->token($initial['identity'] ?? null, false);
            $this->token($initial['cursor'] ?? null, true);
            $this->provider->assertCurrent($initial['identity']);
            return $initial;
        });
        $id = 'inventory-' . bin2hex(random_bytes(16));
        $dir = $this->directory . '/' . $id;
        if (!@mkdir($dir, 0700) || is_link($dir)) { throw new \RuntimeException('Cannot create backup reference inventory.'); }
        $this->syncDirectory($this->directory);
        $state = ['format' => 1, 'id' => $id, 'identity' => $initial['identity'], 'cursor' => $initial['cursor'],
            'count' => 0, 'pinned' => 0, 'status' => 'running', 'pending' => null];
        if ($request !== null) { $state['request'] = $request; }
        $this->write($dir, $state);
        return $this->summary($state);
    }

    /** Advance one bounded step and require the initiating administrator. */
    public function advanceForAdmin(string $id, int $userId): array
    {
        $state = $this->ownedState($id, $userId);
        if (($state['status'] ?? '') === 'cancelled') { return $this->summary($state) + ['phase' => 'cancelled']; }
        if (is_array($state['deletion'] ?? null)) { return $this->summary($state) + ['phase' => 'reconcile', 'candidate' => $state['request']['candidate']]; }
        if (!empty($state['deleted'])) { return $this->finalizeForAdmin($id, $userId); }
        if (($state['status'] ?? '') !== 'complete') { return $this->step($id) + ['phase' => 'inventory']; }
        if (!isset($state['survivor']) || ($state['survivor']['status'] ?? '') === 'preparing') {
            return $this->beginSurvivorVerification($id, $state['request']['survivor']) + ['phase' => 'verify'];
        }
        if (($state['survivor']['status'] ?? '') !== 'verified') {
            return $this->stepSurvivorVerification($id) + ['phase' => 'verify'];
        }
        return $this->summary($state) + ['phase' => 'ready', 'candidate' => $state['request']['candidate']];
    }

    public function deleteForAdmin(string $id, int $userId, string $nonce, string $confirmation): array
    {
        $state = $this->ownedState($id, $userId);
        return $this->deleteCandidate($id, $state['request']['candidate'], $state['request']['before_date'], $nonce, $confirmation);
    }

    public function reconcileForAdmin(string $id, int $userId, string $nonce, string $confirmation): array
    {
        $state = $this->ownedState($id, $userId);
        return $this->reconcileDeletion($id, $state['request']['candidate'], $nonce, $confirmation);
    }

    /** Stop an idle cleanup job without deleting or copying any backup. */
    public function cancelForAdmin(string $id, int $userId): array
    {
        $this->ownedState($id, $userId);
        $dir = $this->directory . '/' . $id;
        $lock = @fopen($dir . '/lock', 'c+b');
        if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) { throw new \RuntimeException('Backup reference inventory is busy.'); }
        try {
            $state = $this->read($dir, $id);
            if (($state['request']['user_id'] ?? null) !== $userId || is_array($state['deletion'] ?? null)) {
                throw new \RuntimeException('Reconcile the interrupted deletion before cancelling.');
            }
            return $this->pins->withExclusiveLock(function (ArchivePinRegistry $pins) use ($state, $id, $dir): array {
                $survivorId = $state['survivor']['id'] ?? '';
                $owner = substr($id, strlen('inventory-'));
                if (is_string($survivorId) && $survivorId !== '' && $pins->hasPin($survivorId, $owner)) {
                    $pins->release($survivorId, $owner);
                }
                $state['status'] = 'cancelled';
                $this->write($dir, $state);
                return $this->summary($state) + ['phase' => 'cancelled'];
            });
        } finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    private function finalizeForAdmin(string $id, int $userId): array
    {
        $this->ownedState($id, $userId);
        $dir = $this->directory . '/' . $id;
        $lock = @fopen($dir . '/lock', 'c+b');
        if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) { throw new \RuntimeException('Backup reference inventory is busy.'); }
        try {
            $state = $this->read($dir, $id);
            if (($state['request']['user_id'] ?? null) !== $userId || empty($state['deleted']) || is_array($state['deletion'] ?? null)) {
                throw new \RuntimeException('The database deletion is not durably complete.');
            }
            return $this->pins->withExclusiveLock(function (ArchivePinRegistry $pins) use ($state, $id, $dir): array {
                $survivorId = $state['survivor']['id'] ?? '';
                $owner = substr($id, strlen('inventory-'));
                if (is_string($survivorId) && $survivorId !== '' && $pins->hasPin($survivorId, $owner)) {
                    $pins->release($survivorId, $owner);
                }
                $state['survivor_pin_released'] = true;
                $this->write($dir, $state);
                return $this->summary($state) + ['phase' => 'completed'];
            });
        } finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    private function ownedState(string $id, int $userId): array
    {
        if (!preg_match('/^inventory-[a-f0-9]{32}$/D', $id) || $userId < 1 || !function_exists('get_current_user_id')
            || get_current_user_id() !== $userId || !function_exists('current_user_can') || !current_user_can('manage_options')) {
            throw new \RuntimeException('The database cleanup owner is unavailable.');
        }
        $dir = $this->directory . '/' . $id;
        if (is_link($dir) || !is_dir($dir)) { throw new \RuntimeException('Backup reference inventory is unavailable.'); }
        $state = $this->read($dir, $id);
        if (($state['request']['user_id'] ?? null) !== $userId || !is_string($state['request']['candidate'] ?? null)
            || !is_string($state['request']['survivor'] ?? null) || !is_string($state['request']['before_date'] ?? null)) {
            throw new \RuntimeException('The database cleanup belongs to another administrator.');
        }
        return $state;
    }

    /** One cursor item and at most one restore-point reference per request. */
    public function step(string $id): array
    {
        if (!preg_match('/^inventory-[a-f0-9]{32}$/D', $id)) { throw new \InvalidArgumentException('Invalid inventory ID.'); }
        $dir = $this->directory . '/' . $id;
        if (is_link($dir) || !is_dir($dir)) { throw new \RuntimeException('Backup reference inventory is unavailable.'); }
        $lock = @fopen($dir . '/lock', 'c+b');
        if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) { throw new \RuntimeException('Backup reference inventory is busy.'); }
        try {
            $state = $this->read($dir, $id);
            return $this->pins->withExclusiveLock(function (ArchivePinRegistry $pins) use ($dir, $state): array {
                $this->provider->assertCurrent($state['identity']);
                if ($state['status'] === 'complete') { return $this->summary($state); }
                if (is_array($state['pending'] ?? null)) {
                    $this->verifyPending($state, $pins);
                    $this->provider->assertCurrent($state['identity']);
                    $this->write($dir, $state);
                    return $this->summary($state);
                }
                $next = $this->provider->next($state['identity'], $state['cursor']);
                if (!is_bool($next['done'] ?? null)) { throw new \RuntimeException('Invalid backup inventory cursor result.'); }
                $this->token($next['cursor'] ?? null, true);
                if ($next['done']) {
                    if (isset($next['restore_id'])) { throw new \RuntimeException('Invalid backup inventory terminal result.'); }
                    $state['status'] = 'complete';
                } elseif (($next['skip'] ?? null) === true && !isset($next['restore_id'])) {
                    if ($next['cursor'] === $state['cursor']) { throw new \RuntimeException('The backup inventory cursor did not advance.'); }
                    $state['cursor'] = $next['cursor'];
                } else {
                    $restore = $next['restore_id'] ?? null;
                    if (!is_string($restore) || $next['cursor'] === $state['cursor']) {
                        throw new \RuntimeException('Invalid or non-advancing backup inventory cursor.');
                    }
                    $intent = $this->restorePoints->prepareDatabaseReferenceInventory($restore);
                    if (($intent['kind'] ?? '') === 'v3') {
                        $state['pending'] = ['restore_id' => $restore, 'next' => $next['cursor'], 'intent' => $intent,
                            'offset' => 0, 'digest' => PortableDigest::create('sha256')];
                    } else {
                        $backup = $intent['reference'];
                        if ($backup !== '') {
                            $pins->pin($backup, $restore, 'restore_point');
                            $state['pinned']++;
                        }
                        $state['cursor'] = $next['cursor'];
                        $state['count']++;
                    }
                }
                $this->provider->assertCurrent($state['identity']);
                $this->write($dir, $state);
                return $this->summary($state);
            });
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** Authenticate at most 256 KiB of a v3 manifest in one request. */
    private function verifyPending(array &$state, ArchivePinRegistry $pins): void
    {
        $pending = $state['pending'];
        $intent = $this->restorePoints->prepareDatabaseReferenceInventory($pending['restore_id']);
        if ($intent !== $pending['intent'] || ($intent['kind'] ?? '') !== 'v3') {
            throw new \RuntimeException('The restore-point reference changed during inventory.');
        }
        $path = $intent['path'];
        $file = !is_link($path) ? @fopen($path, 'rb') : false;
        if (!is_resource($file)) { throw new \RuntimeException('The restore-point manifest is unavailable.'); }
        try {
            $stat = fstat($file);
            $identity = is_array($stat) ? ['dev' => (int) $stat['dev'], 'ino' => (int) $stat['ino'],
                'size' => (int) $stat['size'], 'mtime' => (int) $stat['mtime'], 'ctime' => (int) $stat['ctime']] : [];
            if ($identity !== $intent['identity'] || !is_int($pending['offset']) || $pending['offset'] < 0
                || $pending['offset'] > $identity['size'] || fseek($file, $pending['offset']) !== 0) {
                throw new \RuntimeException('The restore-point manifest changed during inventory.');
            }
            $length = min(262144, $identity['size'] - $pending['offset']);
            $data = $length > 0 ? fread($file, $length) : '';
            if (!is_string($data) || strlen($data) !== $length) {
                throw new \RuntimeException('The restore-point manifest could not be read completely.');
            }
            $pending['digest'] = PortableDigest::update($pending['digest'], $data);
            $pending['offset'] += strlen($data);
        } finally { fclose($file); }
        if ($this->restorePoints->prepareDatabaseReferenceInventory($pending['restore_id']) !== $intent) {
            throw new \RuntimeException('The restore-point manifest changed during inventory.');
        }
        if ($pending['offset'] === $intent['identity']['size']) {
            if (!hash_equals($intent['sha256'], PortableDigest::finish($pending['digest']))) {
                throw new \RuntimeException('The restore-point manifest failed digest authentication.');
            }
            if ($intent['reference'] !== '') {
                $pins->pin($intent['reference'], $pending['restore_id'], 'restore_point');
                $state['pinned']++;
            }
            $state['cursor'] = $pending['next'];
            $state['count']++;
            $state['pending'] = null;
        } else {
            $state['pending'] = $pending;
        }
    }

    /** Pin a local survivor before its bounded, signed-page verification. */
    public function beginSurvivorVerification(string $id, string $backupId): array
    {
        return $this->withCompletedInventory($id, function (array &$state, ArchivePinRegistry $pins, string $dir) use ($id, $backupId): void {
            $this->assertBackupId($backupId);
            if (isset($state['survivor'])) {
                if (($state['survivor']['id'] ?? null) !== $backupId) { throw new \RuntimeException('The cleanup job already has a different survivor.'); }
                if (($state['survivor']['status'] ?? '') !== 'preparing') { return; }
            } else {
                $state['survivor'] = ['id' => $backupId, 'status' => 'preparing'];
                $this->write($dir, $state);
            }
            if (!($this->provider instanceof ExperimentalBackupCatalog) || !$this->provider->isFullDatabase($backupId)) {
                throw new \RuntimeException('The surviving backup is not a full database backup in the v3 catalog.');
            }
            $owner = substr($id, strlen('inventory-'));
            $pins->pin($backupId, $owner, 'backup');
            $measurement = $this->measureImmutableBackup($backupId);
            $backup = $this->boundedSignedBackup($backupId, $pins, $owner);
            $state['survivor'] = ['id' => $backupId, 'identity' => $this->backupIdentity($backupId),
                'measurement' => $measurement, 'table' => 0, 'page' => 0, 'table_rows' => 0, 'total_rows' => 0, 'status' => 'verifying'];
            $this->assertCompleteBackup($backup);
            if ($measurement !== $this->measureImmutableBackup($backupId)) { throw new \RuntimeException('The surviving backup changed during verification.'); }
        });
    }

    /** Verify at most one signed database page per request. */
    public function stepSurvivorVerification(string $id): array
    {
        return $this->withCompletedInventory($id, function (array &$state, ArchivePinRegistry $pins) use ($id): void {
            $survivor = $state['survivor'] ?? null;
            if (!is_array($survivor) || !in_array(($survivor['status'] ?? ''), ['verifying', 'verified'], true)
                || !$pins->hasPin($survivor['id'], substr($id, strlen('inventory-')))
                || $survivor['identity'] !== $this->backupIdentity($survivor['id'])
                || ($survivor['measurement'] ?? null) !== $this->measureImmutableBackup($survivor['id'])) {
                throw new \RuntimeException('The surviving database backup changed or lost its pin.');
            }
            if ($survivor['status'] === 'verified') { return; }
            $backup = $this->boundedSignedBackup($survivor['id'], $pins, substr($id, strlen('inventory-')));
            $this->assertCompleteBackup($backup);
            $tables = $backup['tables'];
            if ($survivor['table'] >= count($tables)) {
                if ($survivor['total_rows'] !== (int) $backup['rows_exported']) {
                    throw new \RuntimeException('The surviving backup row totals do not match.');
                }
                $state['survivor']['status'] = 'verified';
                return;
            }
            $table = $tables[$survivor['table']];
            if (!is_array($table) || !is_string($table['name'] ?? null) || $table['name'] === ''
                || !is_string($table['create_sql'] ?? null) || $table['create_sql'] === ''
                || !isset($table['rows_exported'], $table['pages']) || !is_array($table['pages'])
                || !is_numeric($table['rows_exported']) || (int) $table['rows_exported'] < 0 || !empty($table['truncated'])) {
                throw new \RuntimeException('The surviving backup table is invalid.');
            }
            $pages = array_values($table['pages']);
            if ($survivor['page'] < count($pages)) {
                $page = $pages[$survivor['page']];
                if (!is_array($page) || !preg_match('#^parts/table-[0-9]{6}-page-[0-9]{12}\.json$#D', (string) ($page['path'] ?? ''))
                    || !is_int($page['bytes'] ?? null) || $page['bytes'] < 1 || $page['bytes'] > 8388608
                    || !is_int($page['rows'] ?? null) || $page['rows'] < 0 || $page['rows'] > 1000
                    || !preg_match('/^[a-f0-9]{64}$/D', (string) ($page['sha256'] ?? ''))) {
                    throw new \RuntimeException('The surviving backup page descriptor is invalid.');
                }
                $expectedPath = 'parts/table-' . sprintf('%06d', $survivor['table']) . '-page-'
                    . sprintf('%012d', $survivor['table_rows']) . '.json';
                if ($page['path'] !== $expectedPath) { throw new \RuntimeException('The surviving backup page order is invalid.'); }
                $zip = new \ZipArchive();
                if ($zip->open($this->backupPath($survivor['id'])) !== true) { throw new \RuntimeException('The surviving backup cannot be opened.'); }
                try {
                    $part = $zip->statName($page['path']);
                    if (!is_array($part) || ($part['size'] ?? -1) !== $page['bytes']) { throw new \RuntimeException('A surviving backup page is missing.'); }
                    $raw = $zip->getFromName($page['path']);
                } finally { $zip->close(); }
                $rows = is_string($raw) ? Json::decodeArrayRaw($raw, 8388608) : null;
                if (!is_string($raw) || strlen($raw) !== $page['bytes'] || !hash_equals($page['sha256'], hash('sha256', $raw))
                    || !is_array($rows) || count($rows) !== $page['rows']) {
                    throw new \RuntimeException('A surviving backup page failed verification.');
                }
                foreach ($rows as $row) {
                    if (!is_array($row) || $row === []) { throw new \RuntimeException('A surviving backup row is invalid.'); }
                }
                $survivor['table_rows'] += $page['rows'];
                $survivor['page']++;
            }
            if ($survivor['page'] === count($pages)) {
                if ($survivor['table_rows'] !== (int) $table['rows_exported']) {
                    throw new \RuntimeException('The surviving backup table row count does not match.');
                }
                $survivor['total_rows'] += $survivor['table_rows'];
                $survivor['table_rows'] = 0;
                $survivor['page'] = 0;
                $survivor['table']++;
            }
            if ($survivor['identity'] !== $this->backupIdentity($survivor['id'])
                || $survivor['measurement'] !== $this->measureImmutableBackup($survivor['id'])) {
                throw new \RuntimeException('The surviving backup changed during verification.');
            }
            $state['survivor'] = $survivor;
        });
    }

    /** The caller must supply a fresh administrator nonce and explicit archive confirmation. */
    public function deleteCandidate(string $id, string $backupId, string $beforeDate, string $nonce, string $confirmation): array
    {
        $this->assertBackupId($backupId);
        if (!function_exists('current_user_can') || !current_user_can('manage_options') || !function_exists('wp_verify_nonce')
            || !wp_verify_nonce($nonce, 'shieldx_delete_inventoried_backup_' . $backupId) || $confirmation !== $backupId) {
            throw new \RuntimeException('Confirm and authorize this database backup deletion.');
        }
        if (!$this->databaseBackups || !$this->databaseBackups->canDeleteBeforeDate($beforeDate)) {
            throw new \RuntimeException('The database backup cutoff is invalid.');
        }
        $cutoff = strtotime($beforeDate . ' 00:00:00 UTC');
        $created = strtotime(substr($backupId, 3, 4) . '-' . substr($backupId, 7, 2) . '-' . substr($backupId, 9, 2) . ' '
            . substr($backupId, 12, 2) . ':' . substr($backupId, 14, 2) . ':' . substr($backupId, 16, 2) . ' UTC');
        if (!is_int($cutoff) || !is_int($created) || $created >= $cutoff) { throw new \RuntimeException('The backup is not older than the cutoff.'); }
        return $this->withDeletionExclusion($backupId, function (BackupCleanupExclusionLease $lease) use ($id, $backupId): array {
        return $this->withCompletedInventory($id, function (array &$state, ArchivePinRegistry $pins, string $dir) use ($id, $backupId, $lease): void {
            if (!($this->provider instanceof ExperimentalBackupCatalog) || !$this->provider->contains('database', $backupId)) {
                throw new \RuntimeException('The selected backup is not in the v3 catalog.');
            }
            $survivor = $state['survivor'] ?? null;
            if (!is_array($survivor) || ($survivor['status'] ?? '') !== 'verified' || $survivor['id'] === $backupId
                || !$pins->hasPin($survivor['id'], substr($id, strlen('inventory-')))
                || $survivor['identity'] !== $this->backupIdentity($survivor['id'])
                || ($survivor['measurement'] ?? null) !== $this->measureImmutableBackup($survivor['id'])) {
                throw new \RuntimeException('A verified surviving database backup is required.');
            }
            $this->assertCompleteBackup($this->boundedSignedBackup($survivor['id'], $pins, substr($id, strlen('inventory-'))));
            if (in_array($backupId, $pins->pinnedArchiveIds(), true)) {
                throw new \RuntimeException('The database backup is referenced or in use.');
            }
            $path = $this->backupPath($backupId);
            $intent = $state['deletion'] ?? null;
            if ($intent !== null && (!is_array($intent) || ($intent['backup_id'] ?? '') !== $backupId)) {
                throw new \RuntimeException('Another database backup deletion needs reconciliation.');
            }
            if ($intent === null) {
                $candidate = $this->boundedSignedBackup($backupId, $pins);
                if (!empty($candidate['setup_restore_id'])) { throw new \RuntimeException('Scoped setup archives cannot be deleted here.'); }
                $intent = ['backup_id' => $backupId, 'identity' => $this->backupIdentity($backupId)];
                $state['deletion'] = $intent;
                $this->write($dir, $state);
            }
            if (is_file($path) || is_link($path)) {
                $lease->assertHeld($backupId);
                if (is_link($path) || $intent['identity'] !== $this->backupIdentity($backupId) || !@unlink($path)) {
                    throw new \RuntimeException('The selected database backup changed or could not be deleted.');
                }
                $this->syncDirectory(dirname($path));
            }
            $sidecar = $this->storage->sensitiveFile(dirname($path) . '/' . $backupId . '.meta.json');
            if (is_file($sidecar) && !is_link($sidecar)) {
                $lease->assertHeld($backupId);
                if (!@unlink($sidecar)) { throw new \RuntimeException('The backup was deleted but its metadata could not be removed.'); }
            }
            $this->syncDirectory(dirname($path));
            $state['deletion'] = null;
            $state['deleted'] = (int) ($state['deleted'] ?? 0) + 1;
        });
        });
    }

    /** Keep the host exclusion until the completed deletion state is durable. */
    private function withDeletionExclusion(string $backupId, callable $operation): array
    {
        if (!$this->deletionExclusion) { throw new \RuntimeException('A verified emergency recovery exclusion is required before deletion.'); }
        $entered = false;
        $completed = false;
        $result = null;
        $active = true;
        try {
            $this->deletionExclusion->withExclusion($backupId, function ($lease) use (&$entered, &$completed, &$result, &$active, $operation, $backupId): void {
                if (!$active || $entered || !$lease instanceof BackupCleanupExclusionLease) { throw new \RuntimeException('The emergency recovery exclusion is invalid.'); }
                $entered = true;
                $lease->assertHeld($backupId);
                $result = $operation($lease);
                $lease->assertHeld($backupId);
                $completed = true;
            });
        } finally { $active = false; }
        if (!$entered || !$completed || !is_array($result)) { throw new \RuntimeException('The emergency recovery exclusion did not complete.'); }
        return $result;
    }

    /** Reconcile an interrupted deletion without deleting or replacing another backup. */
    public function reconcileDeletion(string $id, string $backupId, string $nonce, string $confirmation): array
    {
        $this->assertBackupId($backupId);
        if (!function_exists('current_user_can') || !current_user_can('manage_options') || !function_exists('wp_verify_nonce')
            || !wp_verify_nonce($nonce, 'shieldx_delete_inventoried_backup_' . $backupId) || $confirmation !== $backupId
            || !preg_match('/^inventory-[a-f0-9]{32}$/D', $id) || !$this->storage) {
            throw new \RuntimeException('Confirm and authorize this database backup reconciliation.');
        }
        $dir = $this->directory . '/' . $id;
        if (is_link($dir) || !is_dir($dir)) { throw new \RuntimeException('Backup reference inventory is unavailable.'); }
        $lock = @fopen($dir . '/lock', 'c+b');
        if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) { throw new \RuntimeException('Backup reference inventory is busy.'); }
        try {
            $state = $this->read($dir, $id);
            return $this->pins->withExclusiveLock(function () use ($dir, $state, $backupId): array {
                $intent = $state['deletion'] ?? null;
                if (!is_array($intent) || ($intent['backup_id'] ?? '') !== $backupId || !is_array($intent['identity'] ?? null)) {
                    throw new \RuntimeException('The deletion intent is unavailable.');
                }
                $path = $this->backupPath($backupId);
                if (is_link($path)) { throw new \RuntimeException('The selected backup path is unsafe.'); }
                if (is_file($path)) {
                    if ($this->backupIdentity($backupId) !== $intent['identity']) {
                        throw new \RuntimeException('The selected backup changed during deletion.');
                    }
                    $outcome = 'not_deleted';
                } else {
                    if (file_exists($path)) { throw new \RuntimeException('The selected backup path changed during deletion.'); }
                    $state['deleted'] = (int) ($state['deleted'] ?? 0) + 1;
                    $outcome = 'deleted';
                }
                $state['deletion'] = null;
                $this->write($dir, $state);
                return $this->summary($state) + ['outcome' => $outcome, 'deleted' => (int) ($state['deleted'] ?? 0)];
            });
        } finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    private function withCompletedInventory(string $id, callable $operation): array
    {
        if (!preg_match('/^inventory-[a-f0-9]{32}$/D', $id) || !$this->databaseBackups || !$this->storage || !class_exists('ZipArchive')) {
            throw new \RuntimeException('Guarded database backup cleanup is unavailable.');
        }
        $dir = $this->directory . '/' . $id;
        if (is_link($dir) || !is_dir($dir)) { throw new \RuntimeException('Backup reference inventory is unavailable.'); }
        $lock = @fopen($dir . '/lock', 'c+b');
        if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) { throw new \RuntimeException('Backup reference inventory is busy.'); }
        try {
            $state = $this->read($dir, $id);
            return $this->pins->withExclusiveLock(function (ArchivePinRegistry $pins) use ($operation, $dir, $state): array {
                if ($state['status'] !== 'complete') { throw new \RuntimeException('Backup reference inventory is incomplete.'); }
                $this->provider->assertCurrent($state['identity']);
                $operation($state, $pins, $dir);
                $this->provider->assertCurrent($state['identity']);
                $this->write($dir, $state);
                return $this->summary($state) + ['survivor_status' => (string) ($state['survivor']['status'] ?? ''),
                    'deleted' => (int) ($state['deleted'] ?? 0)];
            });
        } finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    private function assertBackupId(string $id): void
    {
        if (!preg_match('/^db-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id)) { throw new \InvalidArgumentException('Invalid database backup ID.'); }
    }

    private function backupPath(string $id): string
    {
        $this->assertBackupId($id);
        $root = $this->storage->baseDir() . '/db-backups';
        if (is_link($root) || !is_dir($root)) { throw new \RuntimeException('Private database backup storage is unavailable.'); }
        return $this->storage->sensitiveFile($root . '/' . $id . '.zip');
    }

    private function measureImmutableBackup(string $id): string
    {
        if (!$this->survivorImmutability) {
            throw new \RuntimeException('A verified immutable survivor provider is unavailable.');
        }
        $value = $this->survivorImmutability->measure($this->backupPath($id));
        if (preg_match('/^sha256:[a-f0-9]{64}$/D', $value) !== 1) {
            throw new \RuntimeException('The immutable survivor measurement is invalid.');
        }
        return $value;
    }

    private function backupIdentity(string $id): array
    {
        $path = $this->backupPath($id);
        clearstatcache(true, $path);
        $stat = !is_link($path) && is_file($path) ? @stat($path) : false;
        if (!is_array($stat)) { throw new \RuntimeException('The database backup is unavailable.'); }
        return ['dev' => (int) $stat['dev'], 'ino' => (int) $stat['ino'], 'size' => (int) $stat['size'],
            'mtime' => (int) $stat['mtime'], 'ctime' => (int) $stat['ctime']];
    }

    private function boundedSignedBackup(string $id, ArchivePinRegistry $pins, string $owner = ''): array
    {
        $path = $this->backupPath($id);
        $this->backupIdentity($id);
        $zip = new \ZipArchive();
        if ($zip->open($path) !== true) { throw new \RuntimeException('The database backup cannot be opened.'); }
        try {
            $manifest = $zip->statName($id . '.json');
            if (!is_array($manifest) || (int) ($manifest['size'] ?? 0) < 1 || (int) $manifest['size'] > 8388608) {
                throw new \RuntimeException('The database backup manifest is missing or oversized.');
            }
        } finally { $zip->close(); }
        $backup = $this->databaseBackups->backupByIdUnderArchiveLock($id, $pins, $owner);
        if (!is_array($backup) || ($backup['backup_id'] ?? '') !== $id || ($backup['_path'] ?? '') !== $path) {
            throw new \RuntimeException('The database backup failed signature verification.');
        }
        return $backup;
    }

    private function assertCompleteBackup(array $backup): void
    {
        if (($backup['format'] ?? '') !== 'shieldx-db-json-v2' || ($backup['row_export_mode'] ?? '') !== 'complete'
            || !empty($backup['setup_restore_id']) || !empty($backup['truncated_tables']) || !empty($backup['warning_count'])
            || !isset($backup['table_count'], $backup['rows_exported'], $backup['tables']) || !is_array($backup['tables'])
            || (int) $backup['table_count'] < 1 || count($backup['tables']) !== (int) $backup['table_count']
            || (int) $backup['rows_exported'] < 0) {
            throw new \RuntimeException('The surviving database backup is not a complete supported backup.');
        }
    }

    private function summary(array $state): array
    {
        return ['id' => $state['id'], 'status' => $state['status'], 'count' => $state['count'], 'pinned' => $state['pinned'],
            // Other consumers and a verified surviving copy remain mandatory.
            'cleanup_ready' => false];
    }

    private function token($value, bool $empty): void
    {
        if (!is_string($value) || (!$empty && $value === '') || strlen($value) > 2048 || preg_match('/[\x00-\x1f]/', $value)) {
            throw new \RuntimeException('Invalid backup inventory cursor token.');
        }
    }

    private function write(string $dir, array $state): void
    {
        $json = wp_json_encode($state);
        $sealed = is_string($json) ? CryptoBox::protect($json, $this->key, $state['id'] . ':state') : '';
        if ($sealed === '') { throw new \RuntimeException('Cannot authenticate backup reference inventory.'); }
        $tmp = $dir . '/state-' . bin2hex(random_bytes(8));
        $file = @fopen($tmp, 'xb');
        if (!is_resource($file)) { throw new \RuntimeException('Cannot write backup reference inventory.'); }
        try {
            if (!@chmod($tmp, 0600) || fwrite($file, $sealed) !== strlen($sealed) || !fflush($file) || !fsync($file)) {
                throw new \RuntimeException('Cannot synchronize backup reference inventory.');
            }
        } finally { fclose($file); }
        if (!@rename($tmp, $dir . '/state')) { @unlink($tmp); throw new \RuntimeException('Cannot publish backup reference inventory.'); }
        $this->syncDirectory($dir);
    }

    private function read(string $dir, string $id): array
    {
        $path = $dir . '/state';
        $size = !is_link($path) && is_file($path) ? @filesize($path) : false;
        if (!is_int($size) || $size < 1 || $size > 16384) { throw new \RuntimeException('Backup reference inventory is invalid.'); }
        $raw = file_get_contents($path);
        $plain = is_string($raw) ? CryptoBox::reveal($raw, $this->key, $id . ':state') : '';
        $state = Json::decodeArrayRaw($plain, 16384);
        if (!is_array($state) || ($state['format'] ?? null) !== 1 || ($state['id'] ?? '') !== $id
            || !in_array($state['status'] ?? '', ['running', 'complete', 'cancelled'], true)) {
            throw new \RuntimeException('Backup reference inventory failed authentication.');
        }
        return $state;
    }

    private function syncDirectory(string $dir): void
    {
        $handle = @fopen($dir, 'r');
        if (!is_resource($handle)) { throw new \RuntimeException('Cannot synchronize backup inventory directory.'); }
        try {
            if (!@fsync($handle)) { throw new \RuntimeException('Cannot synchronize backup inventory directory.'); }
        } finally { fclose($handle); }
    }
}
