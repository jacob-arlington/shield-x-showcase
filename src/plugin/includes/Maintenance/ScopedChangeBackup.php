<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\Hardening;
use ShieldX\Security\HardeningSettings;
use ShieldX\Security\LockdownSettings;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Security\WafSettings;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Hold a local advisory lock across the private receipt and the protected change.

/** Record the affected setting fields and managed file fragments. */
final class ScopedChangeBackup
{
    public const RATE_COMPONENT = 'option.' . RateLimitSettings::OPTION_NAME;

    /** @param array<int,array<string,mixed>> $files @return array{id:string,record:callable,lock:resource} */
    public static function prepare(array $files, int $userId, ?array $optionScope = null, array $rateScope = [], string $mode = RestorePointManager::HARDENING_FILES, ?array $activation = null, ?array $rateOptionScope = null, array $importScopes = [], ?array $profileLockdown = null): array
    {
        [$before, $intended, $namesByPath] = self::fileComponents($files);
        if ($profileLockdown !== null) {
            if ($mode !== RestorePointManager::SETUP_PROFILE) {
                throw new \InvalidArgumentException('The combined Lockdown scope requires a Setup profile.');
            }
            $before[LockdownChangeBackup::COMPONENT] = $profileLockdown['before'];
            $intended[LockdownChangeBackup::COMPONENT] = $profileLockdown['after'];
        }
        if ($optionScope !== null) {
            $component = 'option.' . self::optionName($mode);
            $before[$component] = $optionScope;
            $intended[$component] = ['written' => true];
        }
        if ($rateOptionScope !== null) {
            if ($mode !== RestorePointManager::HARDENING_FILES || $rateScope !== []) {
                throw new \InvalidArgumentException('The mixed Hardening backup scope is invalid.');
            }
            $before[self::RATE_COMPONENT] = $rateOptionScope;
            $intended[self::RATE_COMPONENT] = ['written' => true];
        }
        if ($importScopes !== [] && RestorePointManager::optionSetScopeKey($mode) === '') {
            throw new \InvalidArgumentException('The settings import backup scope is invalid.');
        }
        foreach ($importScopes as $name => $scope) {
            $before['option.' . $name] = $scope;
            $intended['option.' . $name] = ['written' => true];
        }

        $counts = [];
        if ($activation !== null) {
            $before['lockdown'] = LockdownActivationBackup::inactiveState();
            $intended['lockdown'] = ['action' => 'apply', 'plan' => $activation];
            $counts = ['rules' => count($activation['blocks']), 'permissions' => count($activation['permissions']), 'manifest' => true];
        }
        $manager = RestorePointManager::fromWordPress();
        $point = $manager->createRuntimeScopedRestorePoint($mode, $userId, $before, $rateScope, $counts);
        $id = $point['restore_id'];
        $lock = self::acquireRestorePointUseLock($manager, $id);
        $journal = SetupScopeJournal::fromWordPress();
        foreach ($before as $name => $state) {
            $journal->begin($id, $name, $state, $intended[$name]);
        }

        return ['id' => $id, 'record' => self::fileRecorder($id, $journal, $namesByPath, $before, $intended), 'lock' => $lock];
    }

    public static function resumeHardening(string $id, array $files, array $components, array $expectedFiles): array
    {
        [$before, $intended, $namesByPath] = self::fileComponents($files);
        if (array_keys($before) !== $expectedFiles) {
            throw new \RuntimeException('The Hardening file scope changed while backing up.');
        }
        foreach ($before as $name => $old) {
            $component = $components[$name] ?? [];
            if (($component['status'] ?? '') !== 'attempted' || ($component['before'] ?? null) !== $old
                || ($component['intent'] ?? null) !== $intended[$name]) {
                throw new \RuntimeException('An affected Hardening file changed while backing up.');
            }
        }
        return ['id' => $id, 'record' => self::fileRecorder($id, SetupScopeJournal::fromWordPress(), $namesByPath, $before, $intended), 'defer_seal' => true];
    }

    private static function fileComponents(array $files): array
    {
        $before = [];
        $intended = [];
        $namesByPath = [];
        foreach (($files === [] ? [] : Hardening::setupFileTargets()) as $name => $target) {
            $namesByPath[$target['path']] = 'file.' . $name;
        }
        foreach ($files as $file) {
            $path = $file['path'];
            $parent = realpath(dirname($path));
            if (!isset($namesByPath[$path]) || !is_string($parent)) {
                throw new \RuntimeException('A planned hardening file is unavailable.');
            }
            $name = $namesByPath[$path];
            $identity = ['kind' => $file['kind'], 'path_hash' => hash('sha256', str_replace('\\', '/', $parent) . '/' . basename($path))];
            $before[$name] = $identity + ['state' => $file['before']];
            $intended[$name] = $identity + ['state' => $file['after']];
            unset($before[$name]['state']['content_hash'], $intended[$name]['state']['content_hash']);
        }
        return [$before, $intended, $namesByPath];
    }

    private static function fileRecorder(string $id, SetupScopeJournal $journal, array $namesByPath, array $before, array $intended): callable
    {
        return static function (string $stage, string $path, string $kind, array $old, array $new) use ($namesByPath, $before, $intended, $journal, $id): void {
            $name = $namesByPath[$path] ?? '';
            if (!isset($before[$name]) || $before[$name]['kind'] !== $kind
                || $before[$name]['state'] !== $old || $intended[$name]['state'] !== $new) {
                throw new \RuntimeException('The hardening file or its intended change differs from the backup.');
            }
            if ($stage === 'complete') {
                $journal->complete($id, $name, $intended[$name]);
            } elseif ($stage !== 'begin') {
                throw new \RuntimeException('The hardening file backup received an invalid write receipt.');
            }
        };
    }

    public static function applyOption(array $plan, ?array $backup): void
    {
        ScopedOptionChange::apply($plan);
        if ($backup !== null) {
            SetupScopeJournal::fromWordPress()->complete($backup['id'], 'option.' . $plan['name'], ['written' => true]);
        }
    }

    /** @return array{id:string,lock:resource} */
    public static function prepareSingleHostFile(string $mode, string $name, array $before, array $after, int $userId): array
    {
        return self::prepareSingleTarget($mode, $name, $before, $after, $userId);
    }

    /** @return array{id:string,lock:resource} */
    public static function prepareSingleTarget(string $mode, string $name, array $before, array $after, int $userId, string $reservedId = ''): array
    {
        $manager = RestorePointManager::fromWordPress();
        $point = $manager->createRuntimeScopedRestorePoint($mode, $userId, [$name => $before], [], [], $reservedId);
        $id = $point['restore_id'];
        $lock = self::acquireRestorePointUseLock($manager, $id);
        SetupScopeJournal::fromWordPress()->begin($id, $name, $before, $after);
        return ['id' => $id, 'lock' => $lock];
    }

    /** Apply a verified file plan followed by the option compare and swap. */
    public static function applyHardening(
        array $filePlan,
        HardeningSettings $settings,
        ?array $optionPlan,
        ?array $backup,
        string $nonceAction,
        string $nonce = '',
        array $browserApprovals = [],
        ?array $rateOptionScope = null
    ): array {
        if ($optionPlan !== null && !ScopedOptionChange::matches($optionPlan['name'], $optionPlan['scope'], 'before')) {
            throw new \RuntimeException('The affected Hardening settings changed before the save.');
        }
        if ($rateOptionScope !== null && ($backup === null || !ScopedOptionChange::matches(RateLimitSettings::OPTION_NAME, $rateOptionScope, 'before'))) {
            throw new \RuntimeException('The affected rate settings changed before the Hardening save.');
        }
        $result = self::applyHardeningFiles($filePlan, $settings, $backup, $nonceAction, $nonce, $browserApprovals);
        if (empty($result['ok'])) {
            return $result;
        }
        if ($rateOptionScope !== null) {
            $write = static function () use ($optionPlan, $rateOptionScope, $backup): void {
                if ($optionPlan !== null) {
                    ScopedOptionChange::apply($optionPlan);
                }
                ScopedOptionChange::applyPreparedRate($rateOptionScope, $backup['id']);
            };
            if ($optionPlan === null) {
                $write();
            } else {
                SetupDatabaseSnapshot::fromWordPress()->withLockedOptions([$optionPlan['name'], RateLimitSettings::OPTION_NAME], $write);
                SetupScopeJournal::fromWordPress()->complete($backup['id'], 'option.' . $optionPlan['name'], ['written' => true]);
            }
            SetupScopeJournal::fromWordPress()->complete($backup['id'], self::RATE_COMPONENT, ['written' => true]);
        } elseif ($optionPlan !== null) {
            self::applyOption($optionPlan, $backup);
        }
        if ($backup !== null && empty($backup['defer_seal'])) {
            self::seal($backup['id']);
        }
        return ['ok' => true];
    }

    public static function applyHardeningFiles(array $filePlan, HardeningSettings $settings, ?array $backup, string $nonceAction, string $nonce, array $browserApprovals = []): array
    {
        if (!Hardening::hardeningFileGuardsMatch($filePlan['guards'])) {
            throw new \RuntimeException('The selected Hardening files changed while preparing the save.');
        }
        $kinds = array_column($filePlan['files'], 'kind');
        $record = $backup['record'] ?? null;
        if (in_array('config', $kinds, true)) {
            $result = Hardening::syncFileEditConfig($settings->disableFileEdit(), '', $nonceAction, $nonce, $record);
            if (empty($result['ok'])) {
                return ['ok' => false, 'message' => (string) ($result['message'] ?? '')];
            }
        }
        if (array_intersect(['root', 'data'], $kinds) !== []) {
            $result = Hardening::syncWebServerRules($settings, '', '', null, $nonceAction, $nonce, $record, $browserApprovals);
            if (empty($result['ok'])) {
                return ['ok' => false, 'message' => implode(' ', (array) ($result['messages'] ?? []))];
            }
        }
        return ['ok' => true];
    }

    public static function seal(string $id): void
    {
        SetupScopeJournal::fromWordPress()->seal($id);
        RestorePointManager::fromWordPress()->finalizeSetupRestorePoint($id);
    }

    public static function finishNativeUpdate(array $point, string $mode, string $component): void
    {
        if (!empty($point['remote'])) {
            RestorePointManager::fromWordPress()->finishUpdateRemoteCopy($point['id'], $mode);
            return;
        }
        SetupScopeJournal::fromWordPress()->complete($point['id'], $component, $point['after']);
        self::seal($point['id']);
    }

    /** Resolve an interrupted save by checking the protected settings and files. */
    public static function verify(string $id, string $mode = RestorePointManager::HARDENING_FILES): void
    {
        $option = self::optionName($mode);
        $optionComponent = 'option.' . $option;
        $manager = RestorePointManager::fromWordPress();
        $manifest = $manager->preparedSetupRestorePoint($id, $mode);
        $lock = self::acquireRestorePointUseLock($manager, $id);
        try {
            if (RemoteSettingsSave::awaitsMutation($id, $mode)) {
                throw new \RuntimeException('The queued change has not started. Check its progress before verifying the backup.');
            }
            $journal = SetupScopeJournal::fromWordPress();
            $data = $journal->read($id);
            if ($mode === RestorePointManager::DATABASE_REPAIR) {
                $name = \ShieldX\Scanner\DatabaseRemediation::REMOTE_COMPONENT;
                $component = $data['components'][$name] ?? [];
                \ShieldX\Scanner\DatabaseRemediation::validateRemoteReceipt($manifest, $component);
                \ShieldX\Scanner\DatabaseRemediation::fromWordPress()->restorePreparedRemote($component['before'], true);
                if (($data['status'] ?? '') === 'open') {
                    if ($component['status'] === 'attempted') {
                        $journal->complete($id, $name, $component['intent']);
                    }
                    $journal->seal($id);
                }
                $manager->finalizeSetupRestorePoint($id);
                return;
            }
            $targets = (array) ($manifest['scope_file_targets'] ?? []);
            $optionPlanned = !empty($manifest['scope_option_fields']);
            $ratePlanned = !empty($manifest['scope_rate_option_fields']);
            $importFields = (array) ($manifest[RestorePointManager::optionSetScopeKey($mode)] ?? []);
            $components = (array) ($data['components'] ?? []);
            if (in_array($mode, [RestorePointManager::PACKAGE_UPDATE, RestorePointManager::TRANSLATION_UPDATE], true)) {
                $native = $mode === RestorePointManager::PACKAGE_UPDATE ? PackageUpdateBackup::COMPONENT : TranslationUpdateBackup::COMPONENT;
                if (NativeUpdateRemoteBackup::awaitsUpdate($id, $mode, $native, $components[$native] ?? [])) {
                    throw new \RuntimeException('This backup is waiting for the update to start.');
                }
            }
            $planned = $optionPlanned ? array_merge($targets, [$optionComponent]) : $targets;
            if ($ratePlanned) {
                $planned[] = self::RATE_COMPONENT;
            }
            foreach (array_keys($importFields) as $name) {
                $planned[] = 'option.' . $name;
            }
            if ($mode === RestorePointManager::LOCKDOWN_ACTIVATION) {
                $planned[] = 'lockdown';
            }
            if ($planned === [] || array_keys($components) !== $planned) {
                throw new \RuntimeException('The interrupted backup scope is invalid.');
            }
            if (($data['status'] ?? '') === 'open') {
                $names = array_map(static function (string $name): string { return substr($name, 5); }, $targets);
                if ($mode === RestorePointManager::WORDPRESS_REWRITE) {
                    $observed = ['wordpress_rewrite' => WordPressRewriteRepair::capture()];
                } elseif ($mode === RestorePointManager::CONFIG_CLEANUP) {
                    $item = $components[ConfigCleanupBackup::COMPONENT];
                    $observed = $item === ['status' => 'unchanged'] ? []
                        : ['config_cleanup' => ConfigCleanupBackup::observe($item['before'], $item['intent'] ?? null)];
                } elseif ($mode === RestorePointManager::SCANNER_QUARANTINE) {
                    $item = $components[QuarantineBackup::COMPONENT];
                    $observed = $item === ['status' => 'unchanged'] ? []
                        : ['scanner_quarantine' => QuarantineBackup::observe($item['before'], $item['intent'] ?? null)];
                } elseif ($mode === RestorePointManager::REVIEWED_FILE_EDIT) {
                    $item = $components[ReviewedFileBackup::COMPONENT];
                    $observed = $item === ['status' => 'unchanged'] ? []
                        : ['reviewed_edit' => ReviewedFileBackup::observe($item['before'], $item['intent'] ?? null)];
                } elseif ($mode === RestorePointManager::CORE_FILE_REPAIR) {
                    $item = $components[CoreFileRepairBackup::COMPONENT];
                    $observed = $item === ['status' => 'unchanged'] ? []
                        : ['core_repair' => CoreFileRepairBackup::observe($item['before'], $item['intent'] ?? null)];
                } elseif ($mode === RestorePointManager::SHADOW_RESTORE) {
                    $item = $components[ShadowRestoreBackup::COMPONENT];
                    $observed = $item === ['status' => 'unchanged'] ? []
                        : ['shadow_restore' => ShadowRestoreBackup::observe($item['before'], $item['intent'] ?? null)];
                } elseif (RestorePointManager::isLockdownChangeMode($mode)) {
                    $item = $components[LockdownChangeBackup::COMPONENT];
                    $observed = $item === ['status' => 'unchanged'] ? []
                        : ['lockdown_change' => LockdownChangeBackup::observe($item['before'], $item['intent'] ?? null)];
                } elseif ($mode === RestorePointManager::SCANNER_TRUST) {
                    $item = $components[ScannerTrustBackup::COMPONENT];
                    $observed = $item === ['status' => 'unchanged'] ? []
                        : ['scanner_trust' => ScannerTrustBackup::observe($item['before'], $item['intent'] ?? null)];
                } elseif ($mode === RestorePointManager::TRANSLATION_UPDATE) {
                    $item = $components[TranslationUpdateBackup::COMPONENT];
                    $observed = $item === ['status' => 'unchanged'] ? []
                        : ['translation_update' => TranslationUpdateBackup::observe($item['before'], $item['intent'] ?? null)];
                } elseif ($mode === RestorePointManager::PACKAGE_UPDATE) {
                    $item = $components[PackageUpdateBackup::COMPONENT];
                    $observed = $item === ['status' => 'unchanged'] ? []
                        : ['package_update' => PackageUpdateBackup::observe($item['before'], $item['intent'] ?? null)];
                } else {
                    $profileLockdown = $mode === RestorePointManager::SETUP_PROFILE ? ($components[LockdownChangeBackup::COMPONENT] ?? null) : null;
                    if ($profileLockdown !== null) {
                        $names = array_values(array_diff($names, ['lockdown_change']));
                    }
                    $setupProjectedModes = [];
                    $observed = [];
                    if ($profileLockdown !== null && $profileLockdown !== ['status' => 'unchanged']) {
                        $observed['lockdown_change'] = RemoteSettingsSave::setupLockdownStarted($id)
                            ? LockdownChangeBackup::observe($profileLockdown['before'], $profileLockdown['intent'])
                            : $profileLockdown['before'];
                        if ($observed['lockdown_change'] === $profileLockdown['intent']) {
                            $setupProjectedModes = SetupProfileBackup::projectedModes($profileLockdown['before']);
                        }
                    }
                    foreach (($names === [] ? [] : Hardening::captureSetupFileState('', '', $names)) as $name => $file) {
                        if (isset($setupProjectedModes[$file['path_hash']])) {
                            $file['state']['mode'] = $setupProjectedModes[$file['path_hash']];
                        }
                        $observed[$name] = $file;
                    }
                }
                foreach ($components as $name => $component) {
                    $status = $component['status'] ?? '';
                    if ($status === 'unchanged') {
                        continue;
                    }
                    if ($name === 'lockdown') {
                        LockdownActivationBackup::verifyComponent($journal, $id, $component);
                        continue;
                    } elseif (strpos($name, 'option.') === 0 && isset($importFields[substr($name, 7)])) {
                        $importOption = substr($name, 7);
                        $before = $component['before'] ?? [];
                        if (ScopedOptionChange::paths($before) !== $importFields[$importOption]) {
                            throw new \RuntimeException('The import settings disagree with the recorded backup scope.');
                        }
                        if (ScopedOptionChange::matches($importOption, $before, 'before')) {
                            $state = $before;
                        } else {
                            ScopedOptionChange::restore($importOption, $before, true, $importOption === RateLimitSettings::OPTION_NAME ? $id : '');
                            $state = ['written' => true];
                        }
                    } elseif ($ratePlanned && $name === self::RATE_COMPONENT) {
                        $before = $component['before'] ?? [];
                        if (ScopedOptionChange::paths($before) !== $manifest['scope_rate_option_fields']) {
                            throw new \RuntimeException('The rate settings disagree with the recorded backup scope.');
                        }
                        if (ScopedOptionChange::matches(RateLimitSettings::OPTION_NAME, $before, 'before')) {
                            $state = $before;
                        } else {
                            ScopedOptionChange::restore(RateLimitSettings::OPTION_NAME, $before, true, $id);
                            $state = ['written' => true];
                        }
                    } elseif ($name === $optionComponent) {
                        $before = $component['before'] ?? [];
                        if (ScopedOptionChange::paths($before) !== $manifest['scope_option_fields']) {
                            throw new \RuntimeException('The settings disagree with the recorded backup scope.');
                        }
                        if (ScopedOptionChange::matches($option, $before, 'after')) {
                            $state = ['written' => true];
                        } elseif (ScopedOptionChange::matches($option, $before, 'before')) {
                            $state = $before;
                        } else {
                            throw new \RuntimeException('The settings changed after the interrupted save.');
                        }
                    } else {
                        $state = $observed[substr($name, 5)];
                    }
                    if ($status === 'attempted') {
                        if (in_array($mode, [RestorePointManager::TRANSLATION_UPDATE, RestorePointManager::PACKAGE_UPDATE], true)
                            && $state !== ($component['before'] ?? null)
                            && $state !== ($component['intent'] ?? null)) {
                            $journal->completeInterruptedUpdate($id, $name, $state);
                        } else {
                            $journal->reconcileAttempt($id, $name, $state);
                        }
                    } elseif ($status === 'pending') {
                        $journal->confirmUnchanged($id, $name, $state);
                    } elseif ($status !== 'unchanged' && ($status !== 'completed' || ($component['intent'] ?? null) !== $state)) {
                        throw new \RuntimeException('A targeted hardening file changed after the interrupted save.');
                    }
                }
                $journal->seal($id);
            }
            $manager->finalizeSetupRestorePoint($id);
        } finally {
            fclose($lock);
        }
    }

    public static function optionName(string $mode): string
    {
        if ($mode === RestorePointManager::HARDENING_FILES) {
            return HardeningSettings::OPTION_NAME;
        }
        if ($mode === RestorePointManager::RATE_OPTIONS) {
            return RateLimitSettings::OPTION_NAME;
        }
        if (in_array($mode, [RestorePointManager::LOCKDOWN_POLICY, RestorePointManager::LOCKDOWN_ACTIVATION], true)) {
            return LockdownSettings::OPTION_NAME;
        }
        if ($mode === RestorePointManager::WAF_IMPORT) {
            return WafSettings::OPTION_NAME;
        }
        if (in_array($mode, [RestorePointManager::SETTINGS_IMPORT, RestorePointManager::SETUP_PROFILE, RestorePointManager::WORDPRESS_REWRITE, RestorePointManager::CONFIG_CLEANUP, RestorePointManager::DATABASE_REPAIR,
            RestorePointManager::SCANNER_QUARANTINE, RestorePointManager::REVIEWED_FILE_EDIT, RestorePointManager::CORE_FILE_REPAIR,
            RestorePointManager::SHADOW_RESTORE, RestorePointManager::SCANNER_TRUST, RestorePointManager::TRANSLATION_UPDATE, RestorePointManager::PACKAGE_UPDATE], true)
            || RestorePointManager::isLockdownChangeMode($mode)) {
            return '';
        }
        throw new \InvalidArgumentException('The scoped settings backup mode is invalid.');
    }

    /** @return resource */
    public static function acquireRestorePointUseLock(RestorePointManager $manager, string $id)
    {
        if (preg_match('/^restore-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1) {
            throw new \InvalidArgumentException('The backup identifier is invalid.');
        }
        $root = $manager->restoreDirectory();
        \ShieldX\Support\PrivateStoragePath::assertOutsideServedRoot($root);
        $directory = $root . '/' . $id;
        $path = $directory . '/hardening-write.lock';
        if (!is_dir($directory) || is_link($directory) || is_link($path)) {
            throw new \RuntimeException('The private backup cannot be locked.');
        }
        $lock = @fopen($path, 'r+b');
        if (!is_resource($lock)) {
            throw new \RuntimeException('The private backup cannot be locked.');
        }
        if (!flock($lock, LOCK_EX | LOCK_NB)) {
            fclose($lock);
            throw new \RuntimeException('The backup is still in use.');
        }
        clearstatcache(true, $path);
        $opened = fstat($lock);
        $current = @lstat($path);
        if (!is_array($opened) || !is_array($current) || ($current['mode'] & 0170000) !== 0100000
            || $opened['dev'] !== $current['dev'] || $opened['ino'] !== $current['ino']) {
            fclose($lock);
            throw new \RuntimeException('The private backup lock has changed.');
        }
        return $lock;
    }
}
