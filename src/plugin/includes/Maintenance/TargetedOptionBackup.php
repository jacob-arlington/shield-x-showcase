<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\RateLimitOptionStore;
use ShieldX\Security\RateLimitSettings;

defined('ABSPATH') || exit;

/** Scoped, conflict-checked recovery for rate-limit option fields. */
final class TargetedOptionBackup
{
    /** @var TargetedOptionJournal */
    private $journal;
    /** @var callable */
    private $read;
    /** @var callable */
    private $compareAndSwap;
    /** @var callable */
    private $sessionIdentity;
    /** @var callable */
    private $committedRead;
    /** @var string */
    private $requestIdentity;
    /** @var string|null */
    private static $currentRequestIdentity;

    public function __construct(TargetedOptionJournal $journal, ?callable $read = null, ?callable $compareAndSwap = null, ?callable $sessionIdentity = null, ?string $requestIdentity = null, ?callable $committedRead = null)
    {
        $this->journal = $journal;
        $this->read = $read ?: [RateLimitOptionStore::class, 'read'];
        $this->compareAndSwap = $compareAndSwap ?: [RateLimitOptionStore::class, 'compareAndSwap'];
        $this->sessionIdentity = $sessionIdentity ?: [RateLimitOptionStore::class, 'sessionIdentity'];
        $this->committedRead = $committedRead ?: [RateLimitOptionStore::class, 'readCommittedIndependent'];
        if (self::$currentRequestIdentity === null) {
            self::$currentRequestIdentity = bin2hex(random_bytes(16));
        }
        $this->requestIdentity = $requestIdentity ?: self::$currentRequestIdentity;
        if (preg_match('/^[a-f0-9]{32}$/', $this->requestIdentity) !== 1) {
            throw new \InvalidArgumentException('The targeted backup request identity is invalid.');
        }
    }

    public static function fromWordPress(): self
    {
        return new self(TargetedOptionJournal::fromWordPress());
    }

    public static function forLocalWrite(): self
    {
        global $wpdb;
        if (!is_object($wpdb) || get_class($wpdb) !== 'wpdb' || !function_exists('wp_using_ext_object_cache')
            || wp_using_ext_object_cache() || is_multisite()) {
            throw new \RuntimeException('A standard single-site WordPress database and local cache are required.');
        }
        $query = $wpdb->prepare('SHOW TABLE STATUS WHERE Name = %s', $wpdb->options);
        $table = ScopedDatabaseQuery::run($wpdb, $query, static function () use ($wpdb, $query) {
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Check the live storage engine. wpdb prepared this statement before opening its query scope.
            return $wpdb->get_row($query, ARRAY_A);
        });
        if (strtolower((string) ($table['Engine'] ?? '')) !== 'innodb') {
            throw new \RuntimeException('The WordPress options table does not support transactional recovery.');
        }
        $writer = RateLimitOptionStore::sessionIdentity();
        $observed = RateLimitOptionStore::readCommittedIndependent($writer);
        if ($observed['state'] !== RateLimitOptionStore::read()) {
            throw new \RuntimeException('The rate settings changed during the backup readiness check.');
        }
        return self::fromWordPress();
    }

    /**
     * @param array<string,mixed> $expected Normalized settings observed when the form was built.
     * @param array<string,mixed> $desired Normalized requested settings.
     * @return array{ok:bool,status:string,restore_id:string}
     */
    public function apply(string $reason, string $optionName, array $expected, array $desired): array
    {
        $prepared = $this->prepare($reason, $optionName, $expected, $desired);
        if ($prepared['write'] === null) {
            return ['ok' => true, 'status' => 'unchanged', 'restore_id' => ''];
        }
        $prepared['write']();
        // A later independent DB session must observe the operation markers before sealing.
        return ['ok' => true, 'status' => 'prepared', 'restore_id' => $prepared['restore_id']];
    }

    /**
     * Persist the exact settings scope before any part of a multi-part save writes.
     *
     * @return array{restore_id:string,fields:string[],assert_current:?callable,write:?callable}
     */
    public function prepare(string $reason, string $optionName, array $expected, array $desired): array
    {
        if ($optionName !== RateLimitSettings::OPTION_NAME) {
            throw new \InvalidArgumentException('This targeted backup does not support the selected option.');
        }
        $expected = (new RateLimitSettings($expected))->all();
        $desired = (new RateLimitSettings($desired))->all();
        $paths = [];
        $this->changedPaths($expected, $desired, [], $paths);
        if ($paths === []) {
            return ['restore_id' => '', 'fields' => [], 'assert_current' => null, 'write' => null];
        }

        $writerSession = $this->readSessionIdentity();
        $current = ($this->read)();
        if ($this->readSessionIdentity() !== $writerSession) {
            throw new \RuntimeException('The database session changed before the targeted backup.');
        }
        $this->validateRawState($current);
        $raw = $current['exists'] ? $current['value'] : [];
        $normalized = (new RateLimitSettings($raw))->all();
        $updated = $raw;
        $targets = [];
        foreach ($paths as $path) {
            if ($this->field($normalized, $path) !== $this->field($expected, $path)) {
                throw new \RuntimeException('Rate settings changed since this form was loaded. Reload and try again.');
            }
            $before = $this->field($raw, $path);
            $after = $this->field($desired, $path);
            $missingParents = $this->missingParents($raw, $path);
            $this->setField($updated, $path, $after);
            $targets[] = [
                'option' => $optionName,
                'path' => $path,
                'before' => $before,
                'after' => $after,
                'option_before_exists' => $current['exists'],
                'missing_parents' => $missingParents,
                'request_id' => $this->requestIdentity,
                'writer_session' => $writerSession,
            ];
        }

        $markers = $updated[RateLimitSettings::TARGETED_FIELD_REVISIONS] ?? [];
        if (!is_array($markers)) {
            throw new \RuntimeException('The rate settings recovery metadata is invalid.');
        }
        $id = $this->journal->create($reason, $targets);
        foreach ($targets as $target) {
            $markers[RateLimitSettings::targetedFieldKey($target['path'])] = $id;
        }
        $updated[RateLimitSettings::TARGETED_FIELD_REVISIONS] = $markers;
        $assertCurrent = function () use ($current, $writerSession): void {
            if (($this->read)() !== $current || $this->readSessionIdentity() !== $writerSession) {
                throw new \RuntimeException('Rate settings changed before the save. Reload and try again.');
            }
        };
        $write = function () use ($current, $updated, $id, $writerSession): void {
            $this->journal->withOperationLock($id, function () use ($current, $updated, $id, $writerSession): void {
                if (($this->journal->read($id)['status'] ?? '') !== 'prepared') {
                    throw new \RuntimeException('The targeted backup state changed before saving. Reload and try again.');
                }
                if ($this->readSessionIdentity() !== $writerSession) {
                    throw new \RuntimeException('The database session changed before saving the rate settings.');
                }
                $this->journal->beginWrite($id);
                if (!(($this->compareAndSwap)($current, ['exists' => true, 'value' => $updated]))) {
                    $this->journal->abort($id);
                    throw new \RuntimeException('Rate settings changed while saving. Reload and try again.');
                }
                if ($this->readSessionIdentity() !== $writerSession) {
                    throw new \RuntimeException('The database session changed while saving; the backup needs review.');
                }
                $this->journal->confirmWrite($id);
            });
        };
        $fields = array_map(static function (array $path): string { return implode('.', $path); }, $paths);
        return ['restore_id' => $id, 'fields' => $fields, 'assert_current' => $assertCurrent, 'write' => $write];
    }

    /** @return array{ok:bool,status:string,restore_id:string} */
    public function restore(string $id): array
    {
        return $this->journal->withOperationLock($id, function () use ($id): array {
            return $this->restoreLocked($id);
        });
    }

    /** @return array{ok:bool,status:string,restore_id:string} */
    private function restoreLocked(string $id): array
    {
        $receipt = $this->journal->read($id);
        if (($receipt['status'] ?? '') !== 'sealed') {
            throw new \RuntimeException('Only a verified targeted backup can be restored.');
        }
        $session = $this->readSessionIdentity();
        $current = ($this->read)();
        if ($this->readSessionIdentity() !== $session) {
            throw new \RuntimeException('The database session changed while preparing restoration.');
        }
        $this->validateRawState($current);
        if (!$current['exists']) {
            throw new \RuntimeException('The rate settings changed after this backup. Review them before restoring.');
        }
        $updated = $current['value'];
        $markers = $updated[RateLimitSettings::TARGETED_FIELD_REVISIONS] ?? null;
        if (!is_array($markers)) {
            throw new \RuntimeException('The rate settings recovery markers are unavailable.');
        }
        $beforeOptionExists = null;
        foreach ($receipt['targets'] as $target) {
            if (($target['option'] ?? '') !== RateLimitSettings::OPTION_NAME
                || !is_bool($target['option_before_exists'] ?? null) || !is_array($target['missing_parents'] ?? null)
                || ($beforeOptionExists !== null && $beforeOptionExists !== $target['option_before_exists'])) {
                throw new \RuntimeException('The targeted backup scope is invalid.');
            }
            $beforeOptionExists = $target['option_before_exists'];
            $marker = RateLimitSettings::targetedFieldKey($target['path']);
            if (($markers[$marker] ?? '') !== $id || $this->field($current['value'], $target['path']) !== $target['after']) {
                throw new \RuntimeException('Rate settings changed after this backup. Review them before restoring.');
            }
            $this->setField($updated, $target['path'], $target['before']);
            $markers[$marker] = 'restore-' . $id;
        }
        $updated[RateLimitSettings::TARGETED_FIELD_REVISIONS] = $markers;
        foreach ($receipt['targets'] as $target) {
            foreach (array_reverse($target['missing_parents']) as $parent) {
                if (!is_array($parent) || $parent === [] || count($parent) >= count($target['path'])
                    || array_slice($target['path'], 0, count($parent)) !== $parent) {
                    throw new \RuntimeException('The targeted backup parent scope is invalid.');
                }
                $value = $this->field($updated, $parent);
                if ($value === ['exists' => true, 'value' => []]) {
                    $this->setField($updated, $parent, ['exists' => false]);
                }
            }
        }
        $this->journal->beginRestore($id, $this->requestIdentity, $session);
        if (!(($this->compareAndSwap)($current, ['exists' => true, 'value' => $updated]))) {
            $this->journal->cancelRestore($id);
            throw new \RuntimeException('Rate settings changed while restoring. Reload and try again.');
        }
        if ($this->readSessionIdentity() !== $session) {
            throw new \RuntimeException('The database session changed during restoration; review the backup.');
        }
        $this->journal->confirmRestore($id);
        return ['ok' => true, 'status' => 'restoring', 'restore_id' => $id];
    }

    /** @return array{ok:bool,status:string,restore_id:string} */
    public function reconcile(string $id): array
    {
        return $this->journal->withOperationLock($id, function () use ($id): array {
            return $this->reconcileLocked($id);
        });
    }

    /** @return array{ok:bool,status:string,restore_id:string} */
    private function reconcileLocked(string $id): array
    {
        $receipt = $this->journal->read($id);
        if (!in_array(($receipt['status'] ?? ''), ['prepared', 'writing', 'restore_writing', 'restoring', 'cleanup_writing', 'cleanup_pending'], true)) {
            throw new \RuntimeException('The targeted backup does not need reconciliation.');
        }
        $first = $receipt['targets'][0] ?? [];
        $writer = in_array($receipt['status'], ['prepared', 'writing'], true) ? ($first['writer_session'] ?? null) : ($receipt['phase_writer_session'] ?? null);
        if (!is_array($writer)) {
            throw new \RuntimeException('The targeted backup writer session is unavailable.');
        }
        $proof = ($this->committedRead)($writer);
        if (!is_array($proof) || !is_array($proof['identity'] ?? null) || !is_array($proof['state'] ?? null)
            || !is_bool($proof['writer_closed'] ?? null)) {
            throw new \RuntimeException('Committed database verification is unavailable.');
        }
        $session = $proof['identity'];
        $this->validateSession($session);
        $current = $proof['state'];
        $this->validateRawState($current);
        $actual = $current['exists'] ? $current['value'] : [];
        $afterMatches = $current['exists'];
        $beforeMatches = true;
        $observed = [];
        $beforeOptionExists = null;
        $markers = $current['exists'] ? ($actual[RateLimitSettings::TARGETED_FIELD_REVISIONS] ?? null) : null;
        if (!in_array($receipt['status'], ['prepared', 'writing'], true)) {
            return $this->reconcileRestore($id, $receipt, $session, $current, $markers, $proof['writer_closed']);
        }
        foreach ($receipt['targets'] as $target) {
            if (($target['option'] ?? '') !== RateLimitSettings::OPTION_NAME
                || !is_bool($target['option_before_exists'] ?? null)
                || !is_string($target['request_id'] ?? null) || !is_array($target['writer_session'] ?? null)
                || $target['request_id'] === $this->requestIdentity
                || !$this->isIndependentSession($target['writer_session'], $session)
                || ($beforeOptionExists !== null && $beforeOptionExists !== $target['option_before_exists'])) {
                throw new \RuntimeException('An independent committed database session is required to review this backup.');
            }
            $beforeOptionExists = $target['option_before_exists'];
            $field = $current['exists'] ? $this->field($actual, $target['path']) : ['exists' => false];
            $observed[] = $field;
            $beforeMatches = $beforeMatches && $field === $target['before'];
            $marker = RateLimitSettings::targetedFieldKey($target['path']);
            $afterMatches = $afterMatches && is_array($markers) && ($markers[$marker] ?? '') === $id && $field === $target['after'];
        }
        if ($afterMatches) {
            $this->journal->seal($id, $observed);
            return ['ok' => true, 'status' => 'sealed', 'restore_id' => $id];
        }
        if ($receipt['status'] === 'prepared' && $proof['writer_closed'] && $beforeMatches && $current['exists'] === $beforeOptionExists) {
            $this->journal->abort($id);
            return ['ok' => true, 'status' => 'aborted', 'restore_id' => $id];
        }
        throw new \RuntimeException('The interrupted change is ambiguous and requires administrator review.');
    }

    /**
     * @param array<string,mixed> $receipt
     * @param array<string,mixed> $session
     * @param array<string,mixed> $current
     * @param mixed $markers
     * @return array{ok:bool,status:string,restore_id:string}
     */
    private function reconcileRestore(string $id, array $receipt, array $session, array $current, $markers, bool $writerClosed): array
    {
        if (!is_string($receipt['phase_request_id'] ?? null) || !is_array($receipt['phase_writer_session'] ?? null)
            || $receipt['phase_request_id'] === $this->requestIdentity
            || !$this->isIndependentSession($receipt['phase_writer_session'], $session)) {
            throw new \RuntimeException('An independent committed database session is required to review this restore.');
        }
        $beforeOptionExists = null;
        $updated = $current['exists'] ? $current['value'] : [];
        $priorMatches = $current['exists'];
        foreach ($receipt['targets'] as $target) {
            if (($target['option'] ?? '') !== RateLimitSettings::OPTION_NAME
                || !is_bool($target['option_before_exists'] ?? null)
                || ($beforeOptionExists !== null && $beforeOptionExists !== $target['option_before_exists'])) {
                throw new \RuntimeException('The targeted backup scope is invalid.');
            }
            $beforeOptionExists = $target['option_before_exists'];
            $field = $current['exists'] ? $this->field($current['value'], $target['path']) : ['exists' => false];
            $marker = RateLimitSettings::targetedFieldKey($target['path']);
            $restorePhase = in_array($receipt['status'], ['restoring', 'restore_writing'], true);
            $priorMarker = $restorePhase ? $id : 'restore-' . $id;
            $priorField = $restorePhase ? $target['after'] : $target['before'];
            $priorMatches = $priorMatches && is_array($markers) && ($markers[$marker] ?? '') === $priorMarker && $field === $priorField;
        }
        if ($writerClosed && $priorMatches && in_array($receipt['status'], ['restoring', 'cleanup_pending'], true)) {
            if (in_array($receipt['status'], ['restoring', 'restore_writing'], true)) {
                $this->journal->cancelRestore($id);
                return ['ok' => true, 'status' => 'sealed', 'restore_id' => $id];
            }
            $this->journal->cancelCleanup($id);
            return ['ok' => true, 'status' => 'restoring', 'restore_id' => $id];
        }
        foreach ($receipt['targets'] as $target) {
            $field = $current['exists'] ? $this->field($current['value'], $target['path']) : ['exists' => false];
            if ($field !== $target['before']) {
                throw new \RuntimeException('The restored settings are not confirmed; review them before retrying.');
            }
            $marker = RateLimitSettings::targetedFieldKey($target['path']);
            if (in_array($receipt['status'], ['restoring', 'restore_writing'], true)) {
                if (!is_array($markers) || ($markers[$marker] ?? '') !== 'restore-' . $id) {
                    throw new \RuntimeException('The restore has not been confirmed; review it before retrying.');
                }
                unset($markers[$marker]);
            } elseif (is_array($markers) && ($markers[$marker] ?? '') === 'restore-' . $id) {
                throw new \RuntimeException('The restore cleanup has not been confirmed.');
            }
        }
        if (in_array($receipt['status'], ['cleanup_pending', 'cleanup_writing'], true) || $beforeOptionExists) {
            $this->journal->markRestored($id);
            return ['ok' => true, 'status' => 'restored', 'restore_id' => $id];
        }
        if ($markers === []) {
            unset($updated[RateLimitSettings::TARGETED_FIELD_REVISIONS]);
        } else {
            $updated[RateLimitSettings::TARGETED_FIELD_REVISIONS] = $markers;
        }
        if ($receipt['status'] === 'restore_writing') {
            $this->journal->confirmRestore($id);
        }
        $cleanupSession = $this->readSessionIdentity();
        $this->journal->beginCleanup($id, $this->requestIdentity, $cleanupSession);
        $desired = ['exists' => $updated !== [], 'value' => $updated !== [] ? $updated : null];
        if (!(($this->compareAndSwap)($current, $desired))) {
            $this->journal->cancelCleanup($id);
            throw new \RuntimeException('Rate settings changed while finishing recovery. Retry the review.');
        }
        if ($this->readSessionIdentity() !== $cleanupSession) {
            throw new \RuntimeException('The database session changed during restore cleanup; review the backup.');
        }
        $this->journal->confirmCleanup($id);
        return ['ok' => true, 'status' => 'cleanup_pending', 'restore_id' => $id];
    }

    /** @return array{host:string,port:int,id:int,isolation:string} */
    private function readSessionIdentity(): array
    {
        $session = ($this->sessionIdentity)();
        $this->validateSession($session);
        return $session;
    }

    /** @param mixed $session */
    private function validateSession($session): void
    {
        if (!is_array($session) || !is_string($session['host'] ?? null) || $session['host'] === ''
            || !is_int($session['port'] ?? null) || $session['port'] < 1
            || !is_int($session['id'] ?? null) || $session['id'] < 1
            || !is_string($session['account'] ?? null) || $session['account'] === ''
            || !is_string($session['database'] ?? null) || $session['database'] === ''
            || !in_array($session['isolation'] ?? '', ['READ-COMMITTED', 'REPEATABLE-READ', 'SERIALIZABLE'], true)) {
            throw new \RuntimeException('The database session cannot prove committed changes.');
        }
    }

    /** @param array<string,mixed> $writer @param array<string,mixed> $current */
    private function isIndependentSession(array $writer, array $current): bool
    {
        return isset($writer['host'], $writer['port'], $writer['id'], $writer['account'], $writer['database'])
            && is_string($writer['host']) && is_int($writer['port']) && is_int($writer['id']) && is_string($writer['account']) && is_string($writer['database'])
            && $writer['host'] === $current['host'] && $writer['port'] === $current['port']
            && $writer['account'] === $current['account'] && $writer['database'] === $current['database']
            && $writer['id'] !== $current['id'];
    }

    /** @return array<int,array<string,mixed>> */
    public function catalog(?string $before = null, int $limit = 50): array
    {
        return $this->journal->catalog($before, $limit);
    }

    /** @param array<string,mixed> $current */
    private function validateRawState(array $current): void
    {
        if (!isset($current['exists']) || !is_bool($current['exists'])
            || ($current['exists'] && !is_array($current['value'] ?? null))
            || (!$current['exists'] && ($current['value'] ?? null) !== null)) {
            throw new \RuntimeException('The stored rate settings could not be read safely.');
        }
    }

    /** @param mixed $before @param mixed $after @param array<int,string> $path @param array<int,array<int,string>> $paths */
    private function changedPaths($before, $after, array $path, array &$paths): void
    {
        if (is_array($before) && is_array($after)) {
            $keys = array_unique(array_merge(array_keys($before), array_keys($after)));
            foreach ($keys as $key) {
                if (!is_string($key)) {
                    throw new \RuntimeException('The rate settings contain an unsupported field.');
                }
                $child = array_merge($path, [$key]);
                if (!array_key_exists($key, $before) || !array_key_exists($key, $after)) {
                    $paths[] = $child;
                } else {
                    $this->changedPaths($before[$key], $after[$key], $child, $paths);
                }
            }
        } elseif ($before !== $after) {
            $paths[] = $path;
        }
    }

    /** @param array<string,mixed> $data @param array<int,string> $path @return array{exists:bool,value?:mixed} */
    private function field(array $data, array $path): array
    {
        $value = $data;
        foreach ($path as $part) {
            if (!is_array($value) || !array_key_exists($part, $value)) {
                return ['exists' => false];
            }
            $value = $value[$part];
        }
        return ['exists' => true, 'value' => $value];
    }

    /** @param array<string,mixed> $data @param array<int,string> $path @return array<int,array<int,string>> */
    private function missingParents(array $data, array $path): array
    {
        $missing = [];
        for ($i = 1; $i < count($path); $i++) {
            $parent = array_slice($path, 0, $i);
            $state = $this->field($data, $parent);
            if (!$state['exists']) {
                $missing[] = $parent;
            } elseif (!is_array($state['value'])) {
                throw new \RuntimeException('The stored rate settings have an invalid field structure.');
            }
        }
        return $missing;
    }

    /** @param array<string,mixed> $data @param array<int,string> $path @param array{exists:bool,value?:mixed} $state */
    private function setField(array &$data, array $path, array $state): void
    {
        if ($path === []) {
            throw new \RuntimeException('An empty option field path is invalid.');
        }
        $key = array_shift($path);
        if ($path === []) {
            if ($state['exists']) {
                $data[$key] = $state['value'];
            } else {
                unset($data[$key]);
            }
            return;
        }
        if (!array_key_exists($key, $data)) {
            if (!$state['exists']) {
                return;
            }
            $data[$key] = [];
        }
        if (!is_array($data[$key])) {
            throw new \RuntimeException('An option field parent changed and requires review.');
        }
        $this->setField($data[$key], $path, $state);
    }
}
