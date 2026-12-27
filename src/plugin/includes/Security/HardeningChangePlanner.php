<?php

declare(strict_types=1);

namespace ShieldX\Security;

defined('ABSPATH') || exit;

/** Builds an explicit, read-only scope for one Hardening settings save. */
final class HardeningChangePlanner
{
    /**
     * The option fields contain in-memory values and must be stored only in a
     * protected receipt, never displayed or logged.
     *
     * @param array<string,mixed> $currentRate
     * @param array<string,mixed> $proposedRate
     * @param array<string,array<string,mixed>> $rawOptions Exact stored option states before any normalizing accessor.
     * @return array<string,mixed>
     */
    public static function plan(HardeningSettings $current, HardeningSettings $proposed, array $currentRate, array $proposedRate, array $rawOptions, string $rootDir = '', string $contentDir = '', string $configPath = '', bool $preserveModes = false): array
    {
        $before = $current->all();
        $after = $proposed->all();
        $currentRate = (new RateLimitSettings($currentRate))->all();
        $proposedRate = (new RateLimitSettings($proposedRate))->all();
        $hardeningRaw = self::rawOption($rawOptions, HardeningSettings::OPTION_NAME);
        $rateRaw = self::rawOption($rawOptions, RateLimitSettings::OPTION_NAME);
        $rawHardeningValue = $hardeningRaw['exists'] ? $hardeningRaw['value'] : [];
        $normalizationInput = $rawHardeningValue;
        $rawGate = isset($normalizationInput['admin_gate_key']) && is_scalar($normalizationInput['admin_gate_key']) ? (string) $normalizationInput['admin_gate_key'] : '';
        $needsKey = !HardeningSettings::isValidAdminGateKey($rawGate) || HardeningSettings::isReservedAdminGateKey($rawGate);
        if ($needsKey) {
            // fromWordPress() otherwise generates a different random key on each normalization.
            $normalizationInput['admin_gate_key'] = $before['admin_gate_key'];
        }
        $normalizedRawHardening = (new HardeningSettings($normalizationInput))->all();
        $normalizedRawRate = (new RateLimitSettings($rateRaw['exists'] ? $rateRaw['value'] : []))->all();
        if ($normalizedRawHardening !== $before || $normalizedRawRate !== $currentRate) {
            throw new \RuntimeException('The stored settings changed before the Hardening plan was prepared.');
        }
        $retry = $before === $after && $currentRate === $proposedRate;
        $fileChanges = self::fileChanges($before, $after, $retry);

        // This value is derived from the gate key and is not a persisted option field.
        unset($before['admin_entry_url'], $after['admin_entry_url']);
        $optionFields = [];
        self::changedFields(HardeningSettings::OPTION_NAME, $before, $after, [], $optionFields);
        self::changedFields(RateLimitSettings::OPTION_NAME, $currentRate, $proposedRate, [], $optionFields);
        foreach ($optionFields as &$field) {
            $raw = $field['option'] === HardeningSettings::OPTION_NAME ? $hardeningRaw : $rateRaw;
            $actual = $raw['exists'] ? $raw['value'] : [];
            $field['before'] = self::fieldState($actual, $field['path']);
            $field['option_before_exists'] = $raw['exists'];
            $field['option_before_autoload'] = $raw['autoload'];
            $field['missing_parents'] = self::missingParents($actual, $field['path']);
        }
        unset($field);

        // HardeningSettings::save() currently replaces the whole option. A caller
        // must use a field-preserving writer whenever this flag is true.
        $scopedHardening = $rawHardeningValue;
        foreach ($optionFields as $field) {
            if ($field['option'] === HardeningSettings::OPTION_NAME) {
                self::applyField($scopedHardening, $field['path'], $field['after']);
            }
        }
        // WordPress versions represent explicit non-autoload differently; even
        // an existing "off" can be rewritten to "no" when the value changes.
        $fullSaveRewritesUnplannedState = $scopedHardening !== $after
            || ($hardeningRaw['exists'] && $rawHardeningValue !== $after);

        $filePlan = Hardening::planFileWrites($proposed, $fileChanges['file_edit'], $fileChanges['web_rules'], $rootDir, $contentDir, $configPath, $preserveModes);
        return [
            'option_fields' => $optionFields,
            'files' => $filePlan['files'],
            'file_guards' => $filePlan['guards'],
            'retry' => $retry,
            'hardening_initialization_required' => $needsKey || ($hardeningRaw['exists'] && (!array_key_exists('response_headers', $rawHardeningValue) || array_key_exists('security_headers_enabled', $rawHardeningValue) || array_key_exists('hsts_enabled', $rawHardeningValue))),
            'hardening_full_save_rewrites_unplanned_state' => $fullSaveRewritesUnplannedState,
        ];
    }

    /** @return array{web_rules:bool,file_edit:bool} */
    public static function fileChanges(array $before, array $after, bool $retry = false): array
    {
        $webRules = $retry;
        foreach (['block_xmlrpc', 'allow_jetpack_xmlrpc', 'direct_core_access_protection', 'sensitive_file_protection', 'directory_browsing_protection', 'data_php_execution_protection', 'web_root_protection', 'well_known_paths', 'blocked_backup_folders'] as $key) {
            $webRules = $webRules || $before[$key] !== $after[$key];
        }

        return [
            'web_rules' => $webRules,
            'file_edit' => $retry || $before['disable_file_edit'] !== $after['disable_file_edit'],
        ];
    }

    /** @param array<string,array<string,mixed>> $options @return array{exists:bool,value:?array,autoload:?string} */
    private static function rawOption(array $options, string $name): array
    {
        $state = $options[$name] ?? null;
        if (!is_array($state) || !array_key_exists('exists', $state) || !is_bool($state['exists']) || !array_key_exists('value', $state) || !array_key_exists('autoload', $state)) {
            throw new \RuntimeException('An exact pre-change option snapshot is required.');
        }
        if (($state['exists'] && (!is_array($state['value']) || !is_string($state['autoload']) || $state['autoload'] === ''))
            || (!$state['exists'] && ($state['value'] !== null || $state['autoload'] !== null))) {
            throw new \RuntimeException('The pre-change option snapshot is invalid.');
        }
        return ['exists' => $state['exists'], 'value' => $state['value'], 'autoload' => $state['autoload']];
    }

    /** @param array<string,mixed> $raw @param array<int,string> $path @return array<string,mixed> */
    private static function fieldState(array $raw, array $path): array
    {
        $value = $raw;
        foreach ($path as $part) {
            if (!is_array($value) || !array_key_exists($part, $value)) {
                return ['exists' => false];
            }
            $value = $value[$part];
        }
        return ['exists' => true, 'value' => $value];
    }

    /** @param array<string,mixed> $raw @param array<int,string> $path @return array<int,array<int,string>> */
    private static function missingParents(array $raw, array $path): array
    {
        $missing = [];
        for ($length = 1; $length < count($path); $length++) {
            $parent = array_slice($path, 0, $length);
            $state = self::fieldState($raw, $parent);
            if (!$state['exists']) {
                $missing[] = $parent;
            } elseif (!is_array($state['value'])) {
                throw new \RuntimeException('A stored option field has an unsafe parent value.');
            }
        }
        return $missing;
    }

    /** @param array<string,mixed> $raw @param array<int,string> $path @param array<string,mixed> $state */
    private static function applyField(array &$raw, array $path, array $state): void
    {
        if ($path === []) {
            throw new \RuntimeException('A scoped option field path is required.');
        }
        $key = array_shift($path);
        if ($path === []) {
            if (!empty($state['exists'])) {
                $raw[$key] = $state['value'];
            } else {
                unset($raw[$key]);
            }
            return;
        }
        if (!array_key_exists($key, $raw)) {
            $raw[$key] = [];
        }
        if (!is_array($raw[$key])) {
            throw new \RuntimeException('A stored option field has an unsafe parent value.');
        }
        self::applyField($raw[$key], $path, $state);
    }

    /**
     * @param mixed $before
     * @param mixed $after
     * @param array<int,string> $path
     * @param array<int,array<string,mixed>> $fields
     */
    private static function changedFields(string $option, $before, $after, array $path, array &$fields): void
    {
        if (is_array($before) && is_array($after)) {
            $keys = array_unique(array_merge(array_keys($before), array_keys($after)));
            foreach ($keys as $key) {
                if (!is_string($key)) {
                    throw new \RuntimeException('The hardening option has an unsupported field.');
                }
                $fieldPath = array_merge($path, [$key]);
                if (!array_key_exists($key, $before) || !array_key_exists($key, $after)) {
                    $fields[] = [
                        'option' => $option,
                        'path' => $fieldPath,
                        'before' => array_key_exists($key, $before) ? ['exists' => true, 'value' => $before[$key]] : ['exists' => false],
                        'after' => array_key_exists($key, $after) ? ['exists' => true, 'value' => $after[$key]] : ['exists' => false],
                    ];
                } else {
                    self::changedFields($option, $before[$key], $after[$key], $fieldPath, $fields);
                }
            }
        } elseif ($before !== $after) {
            if ($path === []) {
                throw new \RuntimeException('The hardening option scope is invalid.');
            }
            $fields[] = [
                'option' => $option,
                'path' => $path,
                'before' => ['exists' => true, 'value' => $before],
                'after' => ['exists' => true, 'value' => $after],
            ];
        }
    }
}
