<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\CryptoBox;
use ShieldX\Support\PrivateStoragePath;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Setup persists encrypted private receipts using local locks, explicit modes and durable atomic replacement.

/**
 * Private, authenticated preimages and mutation receipts for a setup point.
 */
final class SetupScopeJournal
{
    private const FORMAT = 'shieldx-setup-journal-v1';
    private const MAX_BYTES = 16777216;
    /** @var FileStorage */
    private $storage;
    /** @var string */
    private $key;

    public function __construct(FileStorage $storage, string $key)
    {
        if ($key === '' || !CryptoBox::isAvailable()) {
            throw new \RuntimeException('Secure setup journal storage is unavailable.');
        }
        $this->storage = $storage;
        $this->key = $key;
    }

    public static function fromWordPress(): self
    {
        return new self(FileStorage::fromWordPress(), function_exists('wp_salt') ? (string) wp_salt('auth') : '');
    }

    /** Initialize an empty field journal; an empty target list never expands to other data. */
    public function createTargeted(string $restoreId): void
    {
        $this->requireTargetedMode();
        $this->withLock($restoreId, function (string $dir) use ($restoreId): void {
            if ($this->readFile($dir, $restoreId) !== null) {
                throw new \RuntimeException('The setup journal already exists.');
            }
            $this->writeFile($dir, $restoreId, ['format' => self::FORMAT, 'restore_id' => $restoreId,
                'status' => 'open', 'revision' => 1, 'targeted_fields' => true, 'components' => []]);
        });
    }

    /** Record only fields changed by this write before it is sent. Returns false for no change. */
    public function beginTargetedOption(string $restoreId, string $name, ?array $before, ?array $after): bool
    {
        $this->requireTargetedMode();
        if (!in_array($name, SetupDatabaseSnapshot::optionNames(), true)) {
            throw new \InvalidArgumentException('The setup option is outside the managed scope.');
        }
        $old = $before === null && $after !== null ? ['option' => []] : ($before === null ? [] : ['option' => $before]);
        $new = $after === null ? [] : ['option' => $after];
        $fields = SetupFieldDiff::capture($old, $new);
        if ($fields === [] && ($before === null) === ($after === null)) {
            return false;
        }
        $this->withLock($restoreId, function (string $dir) use ($restoreId, $name, $fields, $before, $after): void {
            $data = $this->required($dir, $restoreId);
            if (($data['targeted_fields'] ?? false) !== true || $data['status'] !== 'open'
                || isset($data['components']['option.' . $name])) {
                throw new \RuntimeException('The targeted setup option is unavailable or already recorded.');
            }
            $data['components']['option.' . $name] = ['fields' => $fields, 'option_before_exists' => $before !== null,
                'option_after_exists' => $after !== null, 'status' => 'attempted'];
            $data['revision']++;
            $this->writeFile($dir, $restoreId, $data);
        });
        return true;
    }

    /** Bind a setup component to its independently authenticated option receipt. */
    public function bindTargetedOptionReceipt(string $restoreId, string $name, string $receiptId): void
    {
        $this->requireTargetedMode();
        if (preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $receiptId) !== 1) {
            throw new \InvalidArgumentException('The targeted option receipt identity is invalid.');
        }
        $this->withLock($restoreId, function (string $dir) use ($restoreId, $name, $receiptId): void {
            $data = $this->required($dir, $restoreId);
            $component = $data['components']['option.' . $name] ?? null;
            if (($data['targeted_fields'] ?? false) !== true || $data['status'] !== 'open'
                || !is_array($component) || ($component['status'] ?? '') !== 'attempted'
                || (isset($component['receipt_id']) && $component['receipt_id'] !== $receiptId)) {
                throw new \RuntimeException('The setup option cannot be bound to this receipt.');
            }
            $data['components']['option.' . $name]['receipt_id'] = $receiptId;
            $data['revision']++;
            $this->writeFile($dir, $restoreId, $data);
        });
    }

    /** Serialize the whole targeted component operation across its journal and guarded writer. */
    public function withTargetedOperationLock(string $restoreId, callable $operation)
    {
        $this->requireTargetedMode();
        $dir = $this->directory($restoreId);
        PrivateStoragePath::assertOutsideServedRoot($dir);
        $path = $dir . '/.setup-targeted-operation.lock';
        if (is_link($path)) { throw new \RuntimeException('The targeted setup operation lock is unsafe.'); }
        $lock = @fopen($path, 'c+b');
        if (!is_resource($lock) || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) { fclose($lock); }
            throw new \RuntimeException('The targeted setup operation is busy.');
        }
        try {
            clearstatcache(true, $path);
            $opened = fstat($lock);
            $named = @lstat($path);
            if (!is_array($opened) || !is_array($named) || is_link($path)
                || $opened['dev'] !== $named['dev'] || $opened['ino'] !== $named['ino']) {
                throw new \RuntimeException('The targeted setup operation lock changed.');
            }
            return $operation();
        } finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    /** The rate writer binds its receipt before it can commit. Caller must require administrator capability, nonce and explicit confirmation. */
    public function abandonUnboundTargetedOption(string $restoreId, string $name): void
    {
        if ($name !== \ShieldX\Security\RateLimitSettings::OPTION_NAME) {
            throw new \InvalidArgumentException('Only an unbound setup rate attempt can be abandoned.');
        }
        $this->withTargetedOperationLock($restoreId, function () use ($restoreId, $name): void {
            $this->withLock($restoreId, function (string $dir) use ($restoreId, $name): void {
                $data = $this->required($dir, $restoreId);
                $component = $data['components']['option.' . $name] ?? null;
                if (($data['targeted_fields'] ?? false) !== true || $data['status'] !== 'open'
                    || !is_array($component) || ($component['status'] ?? '') !== 'attempted'
                    || array_key_exists('receipt_id', $component)) {
                    throw new \RuntimeException('The setup attempt is bound or cannot be abandoned.');
                }
                unset($data['components']['option.' . $name]);
                $data['revision']++;
                $this->writeFile($dir, $restoreId, $data);
            });
        });
    }

    /** The verifier must independently prove the observed write committed on the intended primary. */
    public function confirmTargetedOption(string $restoreId, string $name, ?array $observed, callable $verifyCommitted): void
    {
        $this->requireTargetedMode();
        $this->withLock($restoreId, function (string $dir) use ($restoreId, $name, $observed, $verifyCommitted): void {
            $data = $this->required($dir, $restoreId);
            $component = $data['components']['option.' . $name] ?? null;
            if (($data['targeted_fields'] ?? false) !== true || $data['status'] !== 'open'
                || !is_array($component) || ($component['status'] ?? '') !== 'attempted'
                || !is_array($component['fields'] ?? null)) {
                throw new \RuntimeException('The targeted setup option is not ready for verification.');
            }
            if (!is_bool($component['option_after_exists'] ?? null) || $component['option_after_exists'] !== ($observed !== null)) {
                throw new \RuntimeException('The setup option existence could not be verified.');
            }
            SetupFieldDiff::restore($observed === null ? [] : ['option' => $observed], $component['fields']);
            if ($verifyCommitted() !== true) {
                throw new \RuntimeException('The setup option commit could not be verified.');
            }
            $data['components']['option.' . $name]['status'] = 'completed';
            $data['revision']++;
            $this->writeFile($dir, $restoreId, $data);
        });
    }

    /** Calculate a restore only after independent provenance/lease verification. */
    public function targetedOptionRestore(string $restoreId, string $name, ?array $current, callable $verifyProvenance): ?array
    {
        $this->requireTargetedMode();
        $result = null;
        $this->withLock($restoreId, function (string $dir) use ($restoreId, $name, $current, $verifyProvenance, &$result): void {
            $data = $this->required($dir, $restoreId);
            $component = $data['components']['option.' . $name] ?? null;
            if (($data['targeted_fields'] ?? false) !== true || $data['status'] !== 'sealed'
                || !is_array($component) || ($component['status'] ?? '') !== 'completed'
                || !is_array($component['fields'] ?? null) || $verifyProvenance() !== true) {
                throw new \RuntimeException('The targeted setup option restore cannot be verified.');
            }
            if (!is_bool($component['option_after_exists'] ?? null) || $component['option_after_exists'] !== ($current !== null)) {
                throw new \RuntimeException('The setup option existence changed after the backup.');
            }
            $restored = SetupFieldDiff::restore($current === null ? [] : ['option' => $current], $component['fields']);
            if (array_key_exists('option', $restored) && !is_array($restored['option'])) {
                throw new \RuntimeException('The restored setup option is invalid.');
            }
            $result = $restored['option'] ?? null;
            if (($component['option_before_exists'] ?? true) === false && $result === []) {
                $result = null;
            }
        });
        return $result;
    }

    private function requireTargetedMode(): void
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true) {
            throw new \RuntimeException('Targeted setup journals are not enabled.');
        }
    }

    /** @param array<string,array<mixed>> $before */
    public function create(string $restoreId, array $before, bool $recordChangedOnly = false): void
    {
        $this->withLock($restoreId, function (string $dir) use ($restoreId, $before, $recordChangedOnly): void {
            if ($this->readFile($dir, $restoreId) !== null || $before === [] || count($before) > 128) {
                throw new \RuntimeException('The setup journal already exists or has invalid components.');
            }
            $components = [];
            foreach ($before as $name => $value) {
                if (!$this->validName($name) || !is_array($value)) {
                    throw new \InvalidArgumentException('Invalid setup journal component.');
                }
                $baseline = $recordChangedOnly && $name !== 'lockdown'
                    ? ['before_digest' => hash('sha256', serialize($value))]
                    : ['before' => $value];
                $components[$name] = $baseline + ['intent' => null, 'status' => 'pending'];
            }
            $this->writeFile($dir, $restoreId, ['format' => self::FORMAT, 'restore_id' => $restoreId, 'status' => 'open', 'revision' => 1, 'components' => $components]);
        });
    }

    /** @param array<mixed> $before @param array<mixed> $intent */
    public function begin(string $restoreId, string $name, array $before, array $intent): void
    {
        $this->transition($restoreId, $name, static function (array $component) use ($before, $intent): array {
            $status = (string) ($component['status'] ?? '');
            $expected = $status === 'pending' ? ($component['before'] ?? null) : ($component['intent'] ?? null);
            if ($status === 'pending' && isset($component['before_digest'])
                && hash_equals($component['before_digest'], hash('sha256', serialize($before)))) {
                unset($component['before_digest']);
                $component['before'] = $expected = $before;
            }
            if (!in_array($status, ['pending', 'completed'], true) || $expected !== $before) {
                throw new \RuntimeException('Setup state changed before it could be saved.');
            }
            if ($status === 'completed') {
                $component['previous'] = $expected;
            }
            $component['intent'] = $intent;
            $component['status'] = 'attempted';
            return $component;
        });
    }

    /** @param array<mixed> $observed */
    public function complete(string $restoreId, string $name, array $observed): void
    {
        $this->transition($restoreId, $name, static function (array $component) use ($observed): array {
            if (($component['status'] ?? '') !== 'attempted' || ($component['intent'] ?? null) !== $observed) {
                throw new \RuntimeException('The setup change is uncertain and needs review.');
            }
            $component['status'] = 'completed';
            return $component;
        });
    }

    /** Bind undo to observed intermediate states from a failed native update. */
    public function completeInterruptedUpdate(string $restoreId, string $name, array $observed): void
    {
        if (!in_array($name, [TranslationUpdateBackup::COMPONENT, PackageUpdateBackup::COMPONENT], true)) {
            throw new \InvalidArgumentException('Invalid interrupted update component.');
        }
        $this->transition($restoreId, $name, static function (array $component) use ($name, $observed): array {
            $planned = $component['intent'] ?? null;
            $before = $component['before']['files'] ?? [];
            $keys = $name === PackageUpdateBackup::COMPONENT ? ['files', 'dirs'] : ['files'];
            if (($component['status'] ?? '') !== 'attempted' || !is_array($planned)
                || array_replace($observed, array_intersect_key($planned, array_flip($keys))) !== $planned
                || array_keys($observed['files']) !== array_keys($planned['files'])
                || array_keys($before) !== array_keys($planned['files'])) {
                throw new \RuntimeException('The interrupted update receipt is invalid.');
            }
            foreach ($observed['files'] as $name => $digest) {
                if ($digest !== null && $digest !== $planned['files'][$name] && $digest !== ($before[$name]['state']['sha256'] ?? null)) {
                    throw new \RuntimeException('An update file has an untracked change.');
                }
            }
            if (isset($planned['dirs'])) {
                if (array_keys($observed['dirs']) !== array_keys($planned['dirs'])) {
                    throw new \RuntimeException('The interrupted update directory scope is invalid.');
                }
                foreach ($observed['dirs'] as $path => $exists) {
                    if (!is_bool($exists)) {
                        throw new \RuntimeException('The interrupted update directory state is invalid.');
                    }
                }
                $component['planned_dirs'] = $planned['dirs'];
            }
            $component['planned_files'] = $planned['files'];
            $component['intent'] = $observed;
            $component['status'] = 'completed';
            return $component;
        });
    }

    /** Record changed fields before a setup option write, including repeated writes to the same row. */
    public function beginOption(string $restoreId, string $name, ?array $before, ?array $intended, bool $fixedAutoload = false): void
    {
        $this->transition($restoreId, $name, static function (array $component) use ($before, $intended, $fixedAutoload): array {
            $digest = self::optionDigest($before);
            $status = $component['status'] ?? '';
            if ($status === 'pending' && (($component['before_digest'] ?? '') === $digest || ($component['before'] ?? null) === ['row' => $before])) {
                $original = $before;
                $previous = null;
            } elseif ($status === 'completed' && ($component['observed_digest'] ?? '') === $digest) {
                $original = SetupOptionDiff::restore($before, $component['option_scope']);
                $previous = $component;
            } else {
                throw new \RuntimeException('An affected setup option changed before it could be saved.');
            }
            return [
                'status' => 'attempted',
                'option_scope' => SetupOptionDiff::capture($original, $intended),
                'before_write_digest' => $digest,
                'intended_value_digest' => self::optionValueDigest($intended),
                'intended_autoload' => $fixedAutoload ? $intended['autoload'] : null,
                'original_autoload' => $original['autoload'] ?? null,
                'previous' => $previous,
            ];
        });
    }

    public static function optionDigest(?array $row): string
    {
        return hash('sha256', serialize(['row' => $row]));
    }

    private static function optionValueDigest(?array $row): string
    {
        return hash('sha256', serialize($row['value'] ?? null));
    }

    private static function finishOption(array $component, ?array $actual): array
    {
        if (($component['status'] ?? '') !== 'attempted'
            || ($component['intended_value_digest'] ?? '') !== self::optionValueDigest($actual)
            || (isset($component['intended_autoload']) && $component['intended_autoload'] !== ($actual['autoload'] ?? null))) {
            throw new \RuntimeException('The setup option outcome is uncertain and requires review.');
        }
        $scope = $component['option_scope'];
        $scope['autoload'] = SetupOptionDiff::autoloadChange($component['original_autoload'], $actual['autoload'] ?? null);
        return ['status' => 'completed', 'option_scope' => $scope, 'observed_digest' => self::optionDigest($actual)];
    }

    /** @param array{row:array{value:string,autoload:string}|null} $observed */
    public function completeOption(string $restoreId, string $name, array $observed): void
    {
        if (strpos($name, 'option.') !== 0 || !array_key_exists('row', $observed)
            || ($observed['row'] !== null && (!is_array($observed['row'])
                || !is_string($observed['row']['value'] ?? null) || !is_string($observed['row']['autoload'] ?? null)))) {
            throw new \InvalidArgumentException('The setup option receipt is invalid.');
        }
        $this->transition($restoreId, $name, static function (array $component) use ($observed): array {
            $actual = $observed['row'];
            if (isset($component['option_scope'])) {
                return self::finishOption($component, $actual);
            }
            $intended = $component['intent']['row'] ?? null;
            if (($component['status'] ?? '') !== 'attempted'
                || ($intended === null) !== ($actual === null)
                || ($actual !== null && (!is_array($intended) || !isset($intended['value'])
                    || !is_string($intended['value']) || !hash_equals($intended['value'], $actual['value'])))) {
                throw new \RuntimeException('The setup option outcome is uncertain and requires review.');
            }
            $component['intent'] = $observed;
            $component['status'] = 'completed';
            return $component;
        });
    }

    /** @param array<string,mixed> $observed */
    public function completeLockdown(string $restoreId, array $observed, ?array $activation = null): void
    {
        $journal = $this->read($restoreId);
        $before = is_array($journal) ? ($journal['components']['lockdown']['before'] ?? null) : null;
        if (!is_array($before)) {
            throw new \RuntimeException('The setup Lockdown preimage is unavailable.');
        }
        $actual = \ShieldX\Security\Lockdown::fromWordPress()->captureSetupState(empty($before['present']));
        if ($actual !== $observed) {
            throw new \RuntimeException('The setup Lockdown state changed and requires review.');
        }
        if (!empty($before['present']) && (empty($observed['present']) || !isset($before['hmac'], $observed['hmac'])
            || !is_string($before['hmac']) || !is_string($observed['hmac']) || !hash_equals($before['hmac'], $observed['hmac']))) {
            throw new \RuntimeException('The pre-existing Lockdown state changed and requires review.');
        }
        $intent = $activation === null ? ['action' => 'apply'] : ['action' => 'apply', 'plan' => $activation];
        $this->transition($restoreId, 'lockdown', static function (array $component) use ($observed, $intent): array {
            if (($component['status'] ?? '') !== 'attempted' || ($component['intent'] ?? null) !== $intent) {
                throw new \RuntimeException('The setup Lockdown outcome is uncertain and requires review.');
            }
            $component['intent'] = $observed;
            $component['status'] = 'completed';
            return $component;
        });
    }

    /** Conservative space for a variable-size Lockdown manifest. */
    public function remainingPayloadBudget(string $restoreId): int
    {
        $available = 0;
        $this->withLock($restoreId, function (string $dir) use ($restoreId, &$available): void {
            $data = $this->required($dir, $restoreId);
            $available = max(0, intdiv((self::MAX_BYTES - 1024) * 3, 4) - strlen(serialize($data)) - 1048576);
        });
        return $available;
    }

    /** @param array<mixed> $observed */
    public function confirmUnchanged(string $restoreId, string $name, array $observed): void
    {
        $this->transition($restoreId, $name, static function (array $component) use ($observed): array {
            if (($component['status'] ?? '') !== 'pending') {
                throw new \RuntimeException('The setup state changed and requires review.');
            }
            if (isset($component['before_digest'])) {
                if (!hash_equals($component['before_digest'], hash('sha256', serialize($observed)))) {
                    throw new \RuntimeException('The setup state changed and requires review.');
                }
                return ['status' => 'unchanged'];
            }
            if (($component['before'] ?? null) !== $observed) {
                throw new \RuntimeException('The setup state changed and requires review.');
            }
            $component['intent'] = $observed;
            $component['status'] = 'completed';
            return $component;
        });
    }

    /** Reconcile an interrupted write only when its result is unambiguous. */
    public function reconcileAttempt(string $restoreId, string $name, array $observed): void
    {
        $this->transition($restoreId, $name, static function (array $component) use ($name, $observed): array {
            if (($component['status'] ?? '') !== 'attempted') {
                throw new \RuntimeException('The setup change does not need reconciliation.');
            }
            if (isset($component['option_scope'])) {
                if (!array_key_exists('row', $observed)) {
                    throw new \RuntimeException('The affected setup option could not be verified.');
                }
                if ($component['before_write_digest'] === self::optionDigest($observed['row'])) {
                    return $component['previous'] ?? ['status' => 'unchanged'];
                }
                return self::finishOption($component, $observed['row']);
            }
            $previous = $component['previous'] ?? ($component['before'] ?? null);
            $intent = $component['intent'] ?? null;
            $matchesIntent = $intent === $observed;
            if (strpos($name, 'option.') === 0 && is_array($intent) && is_array($observed)
                && array_key_exists('row', $intent) && array_key_exists('row', $observed)) {
                $expectedRow = $intent['row'];
                $actualRow = $observed['row'];
                $matchesIntent = $expectedRow === null && $actualRow === null;
                if (is_array($expectedRow) && is_array($actualRow)
                    && is_string($expectedRow['value'] ?? null) && is_string($actualRow['value'] ?? null)
                    && is_string($actualRow['autoload'] ?? null)) {
                    $matchesIntent = hash_equals($expectedRow['value'], $actualRow['value'])
                        && (($expectedRow['autoload'] ?? null) === '*' || ($expectedRow['autoload'] ?? null) === $actualRow['autoload']);
                }
            }
            if ($name === ScannerTrustBackup::COMPONENT && isset($previous['session'], $intent['items'], $observed['items'])
                && array_keys($intent['items']) === array_keys($observed['items'])) {
                foreach ($observed['items'] as $i => $item) {
                    if ($item !== null && $item !== $intent['items'][$i]) {
                        throw new \RuntimeException('The observed file lies outside the session backup.');
                    }
                }
                $matchesIntent = true;
            }
            if ($observed !== $previous && !$matchesIntent) {
                throw new \RuntimeException('A setup change has an ambiguous result. Review it before recovery.');
            }
            if (in_array($name, [QuarantineBackup::COMPONENT, ReviewedFileBackup::COMPONENT, CoreFileRepairBackup::COMPONENT,
                ShadowRestoreBackup::COMPONENT, LockdownChangeBackup::COMPONENT, ScannerTrustBackup::COMPONENT,
                TranslationUpdateBackup::COMPONENT], true)
                && $observed === $previous) {
                return ['status' => 'unchanged'];
            }
            $component['intent'] = $observed;
            $component['status'] = 'completed';
            unset($component['previous']);
            return $component;
        });
    }

    public function seal(string $restoreId): void
    {
        $this->withLock($restoreId, function (string $dir) use ($restoreId): void {
            $data = $this->required($dir, $restoreId);
            if ($data['status'] !== 'open') {
                throw new \RuntimeException('The setup journal is not open.');
            }
            foreach ($data['components'] as $name => $component) {
                if (!in_array(($component['status'] ?? ''), ['completed', 'unchanged'], true)) {
                    throw new \RuntimeException('Setup contains incomplete or uncertain changes.');
                }
                $option = $component['option_scope'] ?? null;
                if ((is_array($option) && $option['before_exists'] === $option['after_exists'] && $option['fields'] === [] && $option['autoload'] === null)
                    || ($name !== 'lockdown' && isset($component['before'], $component['intent'])
                    && $component['before'] === $component['intent'])) {
                    $data['components'][$name] = ['status' => 'unchanged'];
                } else {
                    unset($data['components'][$name]['previous']);
                }
            }
            $data['status'] = 'sealed';
            $data['revision']++;
            $this->writeFile($dir, $restoreId, $data);
        });
    }

    /** Export conditional restore data for each authenticated, planned component. */
    public function exportPreparedProjection(string $restoreId, array $names, string $directory): array
    {
        PrivateStoragePath::assertOutsideServedRoot($directory);
        $data = $this->read($restoreId);
        if (($data['status'] ?? '') !== 'open' || $names === [] || array_keys($data['components']) !== $names) {
            throw new \RuntimeException('The required backup does not match its planned scope.');
        }
        foreach ($data['components'] as $name => $component) {
            if (($component['status'] ?? '') !== 'attempted' || !is_array($component['before'] ?? null) || !is_array($component['intent'] ?? null)) {
                throw new \RuntimeException('The required backup has no verified before and intended states.');
            }
            $component['status'] = 'completed';
            unset($component['previous']);
            $data['components'][$name] = $component;
        }
        $data['status'] = 'sealed';
        $data['revision']++;
        $this->writeFile($directory, $restoreId, $data);
        if ($this->readFile($directory, $restoreId) !== $data) {
            throw new \RuntimeException('The encrypted update copy failed verification.');
        }
        $path = $directory . '/setup-scope.receipt';
        $size = filesize($path);
        $hash = hash_file('sha256', $path);
        if (!is_int($size) || $size < 1 || !is_string($hash)) {
            throw new \RuntimeException('The encrypted update copy could not be read.');
        }
        return ['size' => $size, 'sha256' => $hash];
    }

    /** Publish the verified receipt while retaining the staged bytes until the manifest is committed. */
    public function publishPreparedProjection(string $restoreId, array $artifact): void
    {
        $this->withLock($restoreId, function (string $dir) use ($artifact): void {
            $path = $dir . '/.pre-write-remote/setup-scope.receipt';
            $size = $artifact['size'] ?? 0;
            $hash = $artifact['sha256'] ?? '';
            if (is_link(dirname($path)) || is_link($path) || !is_file($path) || !is_int($size)
                || $size < 1 || $size > self::MAX_BYTES || !is_string($hash)) {
                throw new \RuntimeException('The staged settings receipt is unavailable.');
            }
            $stored = @file_get_contents($path, false, null, 0, $size + 1);
            if (!is_string($stored) || strlen($stored) !== $size || !hash_equals($hash, hash('sha256', $stored))) {
                throw new \RuntimeException('The staged settings receipt could not be verified.');
            }
            $this->writeDurableFile($dir, $dir . '/.setup-scope-' . bin2hex(random_bytes(16)) . '.tmp', $stored);
        });
    }

    /** @return array<string,mixed>|null */
    public function read(string $restoreId): ?array
    {
        return $this->readFile($this->directory($restoreId), $restoreId);
    }

    /** @return array{path:string,size:int,sha256:string} */
    public function sealedArtifact(string $restoreId): array
    {
        $result = [];
        $this->withLock($restoreId, function (string $dir) use ($restoreId, &$result): void {
            $data = $this->required($dir, $restoreId);
            if ($data['status'] !== 'sealed') {
                throw new \RuntimeException('Incomplete setup data cannot be exported.');
            }
            $path = $this->storage->requiredSensitiveFile($dir . '/setup-scope.receipt');
            $size = filesize($path);
            $hash = hash_file('sha256', $path);
            if (!is_int($size) || $size < 1 || $size > self::MAX_BYTES || !is_string($hash)) {
                throw new \RuntimeException('The setup receipt could not be verified.');
            }
            $result = ['path' => $path, 'size' => $size, 'sha256' => $hash];
        });
        return $result;
    }

    /** @param callable(array<string,mixed>):array<string,mixed> $change */
    private function transition(string $restoreId, string $name, callable $change): void
    {
        $this->withLock($restoreId, function (string $dir) use ($restoreId, $name, $change): void {
            $data = $this->required($dir, $restoreId);
            if ($data['status'] !== 'open' || !$this->validName($name) || !isset($data['components'][$name])) {
                throw new \RuntimeException('The setup journal component is unavailable.');
            }
            $data['components'][$name] = $change($data['components'][$name]);
            $data['revision']++;
            $this->writeFile($dir, $restoreId, $data);
        });
    }

    /** @return array<string,mixed> */
    private function required(string $dir, string $restoreId): array
    {
        $data = $this->readFile($dir, $restoreId);
        if ($data === null) {
            throw new \RuntimeException('The setup journal is missing.');
        }
        return $data;
    }

    /** @return array<string,mixed>|null */
    private function readFile(string $dir, string $restoreId): ?array
    {
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            PrivateStoragePath::assertOutsideServedRoot($dir);
        }
        $path = $this->storage->requiredSensitiveFile($dir . '/setup-scope.receipt');
        if (is_link($path)) {
            throw new \RuntimeException('The setup journal path is unsafe.');
        }
        if (!file_exists($path)) {
            return null;
        }
        $size = filesize($path);
        if (!is_file($path) || !is_readable($path) || !is_int($size) || $size < 1 || $size > self::MAX_BYTES) {
            throw new \RuntimeException('The setup journal is unavailable or too large.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reads a bounded private receipt, never a URL.
        $stored = file_get_contents($path);
        $plain = is_string($stored) ? CryptoBox::reveal($stored, $this->key, 'setup-scope/' . $restoreId) : '';
        $data = $plain !== '' ? @unserialize($plain, ['allowed_classes' => false]) : false;
        if (!is_array($data) || ($data['format'] ?? '') !== self::FORMAT || ($data['restore_id'] ?? '') !== $restoreId
            || !in_array(($data['status'] ?? ''), ['open', 'sealed'], true) || !isset($data['revision'], $data['components']) || !is_array($data['components'])) {
            throw new \RuntimeException('The setup journal failed authentication or validation.');
        }
        return $data;
    }

    /** @param array<string,mixed> $data */
    private function writeFile(string $dir, string $restoreId, array $data): void
    {
        $stored = CryptoBox::protect(serialize($data), $this->key, 'setup-scope/' . $restoreId);
        if ($stored === '' || strlen($stored) > self::MAX_BYTES) {
            throw new \RuntimeException('The setup journal cannot be encrypted or exceeds its size limit.');
        }
        $tmp = $dir . '/' . bin2hex(random_bytes(16)) . '-scope.tmp';
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            $this->writeDurableFile($dir, $tmp, $stored);
            return;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Atomically writes an encrypted private recovery receipt.
        if (file_put_contents($tmp, $stored, LOCK_EX) !== strlen($stored)) {
            throw new \RuntimeException('The setup journal could not be written.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restricts the encrypted private receipt before publishing it.
        @chmod($tmp, 0600);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Publishes an encrypted private receipt atomically.
        if (!rename($tmp, $this->storage->requiredSensitiveFile($dir . '/setup-scope.receipt', true))) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Removes only the temporary private receipt when publication fails.
            @unlink($tmp);
            throw new \RuntimeException('The setup journal could not be committed.');
        }
    }

    private function writeDurableFile(string $dir, string $tmp, string $stored): void
    {
        PrivateStoragePath::assertOutsideServedRoot($dir);
        if (DIRECTORY_SEPARATOR !== '/' || !BackupSync::available() || !($handle = @fopen($tmp, 'x+b'))) {
            throw new \RuntimeException('Durable setup journal storage is unavailable.');
        }
        try {
            if (!@chmod($tmp, 0600) || fwrite($handle, $stored) !== strlen($stored) || !fflush($handle) || !BackupSync::sync($handle)) {
                throw new \RuntimeException('The setup journal could not be synchronized.');
            }
        } catch (\Throwable $error) {
            fclose($handle);
            @unlink($tmp);
            throw $error;
        }
        fclose($handle);
        $path = $this->storage->requiredSensitiveFile($dir . '/setup-scope.receipt');
        if (is_link($path) || !@rename($tmp, $path)) {
            @unlink($tmp);
            throw new \RuntimeException('The setup journal could not be committed.');
        }
        foreach ([$dir, dirname($dir), $this->storage->baseDir(), dirname($this->storage->baseDir())] as $directory) {
            $parent = @fopen($directory, 'r');
            if (!$parent) {
                throw new \RuntimeException('The setup journal directory cannot be synchronized.');
            }
            try {
                if (!BackupSync::sync($parent)) {
                    throw new \RuntimeException('The setup journal directory cannot be synchronized.');
                }
            } finally {
                fclose($parent);
            }
        }
    }

    private function validName($name): bool
    {
        return is_string($name) && preg_match('/^[a-z][a-z0-9_.-]{0,63}$/', $name) === 1;
    }

    public function assertSealedDownload(string $restoreId): void
    {
        $dir = $this->directory($restoreId, true);
        if ($this->required($dir, $restoreId)['status'] !== 'sealed') {
            throw new \RuntimeException('The downloaded setup receipt is not sealed.');
        }
    }

    private function directory(string $restoreId, bool $download = false): string
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $restoreId) !== 1) {
            throw new \InvalidArgumentException('Invalid restore point.');
        }
        $root = $this->storage->baseDir() . '/restore-points';
        $dir = $root . '/' . ($download ? '.scope-download-' : '') . $restoreId;
        if (is_link($root) || is_link($dir) || !is_dir($dir)) {
            throw new \RuntimeException('The restore point directory is unavailable.');
        }
        return $dir;
    }

    /** @param callable(string):void $callback */
    private function withLock(string $restoreId, callable $callback): void
    {
        $dir = $this->directory($restoreId);
        $lockPath = $dir . '/.setup-scope.lock';
        if (is_link($lockPath)) {
            throw new \RuntimeException('The setup journal lock is unsafe.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Serializes writes to a private recovery receipt.
        $lock = fopen($lockPath, 'c');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes the private journal lock handle.
                fclose($lock);
            }
            throw new \RuntimeException('The setup journal is busy.');
        }
        try {
            $callback($dir);
        } finally {
            flock($lock, LOCK_UN);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Releases the private journal lock handle.
            fclose($lock);
        }
    }
}
