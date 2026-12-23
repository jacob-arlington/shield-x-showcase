<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

final class LogRotationSettings
{
    public const OPTION_NAME = 'shieldx_log_rotation_settings';
    private const LAST_RESULT_OPTION = 'shieldx_log_rotation_last_result';
    private const LAST_FILE_SCAN_OPTION = 'shieldx_log_rotation_last_file_scan';
    private const LAST_TEMP_CLEANUP_OPTION = 'shieldx_temp_cleanup_last_result';

    public static function fromWordPress(): self
    {
        return new self();
    }

    /**
     * @return array<string,mixed>
     */
    public function all(): array
    {
        $stored = function_exists('get_option') ? get_option(self::OPTION_NAME, []) : [];
        return self::normalize(is_array($stored) ? $stored : ['targets' => null]);
    }

    public static function normalize(array $stored): array
    {
        $configured = array_key_exists('targets', $stored);
        $validLimits = self::validLimits($stored);
        $invalid = !self::validTargets($stored) || !$validLimits
            || !self::validSwitch($stored) || !self::validExclusions($stored);
        return ($invalid ? ['invalid_targets' => true] : []) + [
            'enabled' => !array_key_exists('enabled', $stored) || filter_var($stored['enabled'], FILTER_VALIDATE_BOOLEAN),
            'retention_days' => $validLimits ? (int) ($stored['retention_days'] ?? 90) : 90,
            'max_files' => $validLimits ? (int) ($stored['max_files'] ?? 90) : 90,
            'targets' => $configured ? self::cleanTargets($invalid ? [] : $stored['targets']) : array_keys(LogRotator::targetCatalog()),
            'excluded_file_logs' => array_key_exists('excluded_file_logs', $stored) && is_array($stored['excluded_file_logs'])
                ? self::cleanFileLogNames($stored['excluded_file_logs'])
                : [],
        ];
    }

    private static function validTargets(array $settings): bool
    {
        if (!array_key_exists('targets', $settings)) {
            return true;
        }
        if (!is_array($settings['targets'])) {
            return false;
        }
        $catalog = LogRotator::targetCatalog();
        foreach ($settings['targets'] as $target) {
            if (!is_string($target) || !isset($catalog[$target])) {
                return false;
            }
        }
        return true;
    }

    private static function validLimits(array $settings): bool
    {
        foreach (['retention_days' => 3650, 'max_files' => 7300] as $key => $max) {
            if (!array_key_exists($key, $settings)) {
                continue;
            }
            $value = $settings[$key];
            if ((!is_int($value) && !is_string($value)) || !ctype_digit((string) $value)
                || (int) $value < 1 || (int) $value > $max) {
                return false;
            }
        }
        return true;
    }

    private static function validExclusions(array $settings): bool
    {
        if (!array_key_exists('excluded_file_logs', $settings)) {
            return true;
        }
        if (!is_array($settings['excluded_file_logs'])) {
            return false;
        }
        foreach ($settings['excluded_file_logs'] as $file) {
            if (!is_string($file) || (trim($file) !== '' && !self::cleanFileLogNames([$file]))) {
                return false;
            }
        }
        return true;
    }


    /**
     * @param array<string,mixed> $settings
     */
    private static function validSwitch(array $settings): bool
    {
        if (array_key_exists('enabled', $settings) && !is_bool($settings['enabled'])) {
            $enabled = $settings['enabled'];
            if ((!is_string($enabled) && !is_int($enabled)) || trim((string) $enabled) === ''
                || filter_var($enabled, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) === null) {
                return false;
            }
        }
        return true;
    }

    public function save(array $settings): bool
    {
        if (!self::validSwitch($settings) || !self::validLimits($settings) || !self::validExclusions($settings) || !self::validTargets($settings)) {
            return false;
        }
        $payload = [
            'enabled' => filter_var($settings['enabled'] ?? false, FILTER_VALIDATE_BOOLEAN),
            'retention_days' => max(1, min(3650, (int) ($settings['retention_days'] ?? 90))),
            'max_files' => max(1, min(7300, (int) ($settings['max_files'] ?? 90))),
            'targets' => self::cleanTargets(isset($settings['targets']) && is_array($settings['targets']) ? $settings['targets'] : []),
            'excluded_file_logs' => self::cleanFileLogNames(isset($settings['excluded_file_logs']) && is_array($settings['excluded_file_logs']) ? $settings['excluded_file_logs'] : []),
            'exact_log_exclusions' => true,
        ];
        // Names saved before exact matching keep protecting every spelling for as long as they stay listed.
        $caseInsensitive = array_values(array_intersect(self::caseInsensitiveExclusions(), $payload['excluded_file_logs']));
        if ($caseInsensitive) {
            $payload['case_insensitive_exclusions'] = $caseInsensitive;
        }

        if (function_exists('update_option')) {
            update_option(self::OPTION_NAME, $payload, false);
            return get_option(self::OPTION_NAME, []) === $payload;
        }
        return false;
    }

    /**
     * Older policies stored lowercase names and matched them without regard to case.
     *
     * @return array<int,string>
     */
    public static function caseInsensitiveExclusions(): array
    {
        $stored = function_exists('get_option') ? get_option(self::OPTION_NAME, []) : [];
        $exact = is_array($stored) && filter_var($stored['exact_log_exclusions'] ?? false, FILTER_VALIDATE_BOOLEAN);
        $names = is_array($stored) ? ($stored[$exact ? 'case_insensitive_exclusions' : 'excluded_file_logs'] ?? []) : [];

        return array_values(array_filter(self::cleanFileLogNames(is_array($names) ? $names : []), static function (string $name): bool {
            return $name === strtolower($name);
        }));
    }

    /**
     * @return array<string,mixed>
     */
    public function lastResult(): array
    {
        $stored = function_exists('get_option') ? get_option(self::LAST_RESULT_OPTION, []) : [];

        return is_array($stored) ? $stored : [];
    }

    /**
     * @return array<string,mixed>
     */
    public function lastFileScan(): array
    {
        $stored = function_exists('get_option') ? get_option(self::LAST_FILE_SCAN_OPTION, []) : [];

        return is_array($stored) ? $stored : [];
    }

    /**
     * @return array<string,mixed>
     */
    public function lastTempCleanup(): array
    {
        $stored = function_exists('get_option') ? get_option(self::LAST_TEMP_CLEANUP_OPTION, []) : [];

        return is_array($stored) ? $stored : [];
    }

    /**
     * @param array<string,mixed> $result
     */
    public function recordLastResult(array $result): bool
    {
        if (!function_exists('update_option')) {
            return false;
        }
        return update_option(self::LAST_RESULT_OPTION, $result, false) || $this->lastResult() === $result;
    }

    /**
     * @param array<string,mixed> $result
     */
    public function recordLastFileScan(array $result): bool
    {
        if (function_exists('update_option')) {
            update_option(self::LAST_FILE_SCAN_OPTION, $result, false);
            return $this->lastFileScan() === $result;
        }
        return false;
    }

    /**
     * @param array<string,mixed> $result
     */
    public function recordLastTempCleanup(array $result): bool
    {
        if (function_exists('update_option')) {
            try {
                update_option(self::LAST_TEMP_CLEANUP_OPTION, $result, false);
                return $this->lastTempCleanup() === $result;
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X temporary cleanup result write failed: ' . $error->getMessage());
            }
        }
        return false;
    }

    /**
     * @param array<int,mixed> $targets
     * @return array<int,string>
     */
    private static function cleanTargets(array $targets): array
    {
        $allowed = array_fill_keys(array_keys(LogRotator::targetCatalog()), true);
        $clean = [];

        foreach ($targets as $target) {
            if (!is_scalar($target)) {
                continue;
            }

            $target = (string) $target;
            if (isset($allowed[$target])) {
                $clean[$target] = $target;
            }
        }

        return array_values($clean);
    }

    /**
     * @param array<int,mixed> $files
     * @return array<int,string>
     */
    public static function cleanFileLogNames(array $files): array
    {
        $clean = [];

        foreach ($files as $file) {
            if (!is_scalar($file)) {
                continue;
            }

            $name = str_replace('\\', '/', (string) $file);
            if ($name === '' || !self::isSafeLogPath($name)) {
                continue;
            }

            $clean[$name] = $name;
        }

        return array_values($clean);
    }

    private static function isSafeLogPath(string $path): bool
    {
        $segments = explode('/', $path);
        $last = end($segments);
        if (!is_string($last)) {
            return false;
        }

        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..' || !preg_match('/^[\p{L}\p{M}\p{N} .,+_-]+$/uD', $segment)) {
                return false;
            }
        }

        return self::matchesLogPath($path);
    }

    public static function matchesLogPath(string $path): bool
    {
        $segments = explode('/', strtolower($path));
        $last = array_pop($segments);
        if (self::isDocumentationFile($last)) {
            return false;
        }

        if ($last === 'error_log' || $last === 'php_errorlog') {
            return true;
        }

        if (preg_match('/\.log(?:\.\d+)?(?:\.(?:gz|bz2|xz|zip))?$/D', $last)) {
            return true;
        }

        return self::pathHasLogDirectory($segments) && preg_match('/\.(?:txt|json|csv|jsonl|ndjson)$/', $last) === 1;
    }

    /**
     * @param array<int,string> $segments
     */
    private static function pathHasLogDirectory(array $segments): bool
    {
        foreach ($segments as $segment) {
            $segment = strtolower($segment);
            if (in_array($segment, ['log', 'logs', 'debug', 'debugs', 'wflogs'], true) || preg_match('/[-_]logs$/D', $segment)) {
                return true;
            }
        }

        return false;
    }

    private static function isDocumentationFile(string $name): bool
    {
        return preg_match('/^(?:change(?:log)?|changelog|readme|license|licence|copying|credits)(?:[-_.].*)?\.(?:txt|md|html?)$/', $name) === 1;
    }
}
