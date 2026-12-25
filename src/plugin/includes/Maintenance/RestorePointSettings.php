<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Core\RequestCache;

final class RestorePointSettings
{
    public const OPTION_NAME = 'shieldx_restore_point_settings';

    /** @var array<string,mixed> */
    private $settings;

    /** @var bool */
    private $fromWordPress = false;

    /**
     * @param array<string,mixed> $settings
     */
    public function __construct(array $settings = [])
    {
        $this->settings = self::normalize($settings);
    }

    public static function fromWordPress(): self
    {
        $cached = RequestCache::get(self::class);
        if ($cached instanceof self) {
            return $cached;
        }

        $saved = function_exists('get_option') ? get_option(self::OPTION_NAME, []) : [];

        // A stored policy without a retention mode uses the unlimited default.
        if (is_array($saved) && !array_key_exists('retention_mode', $saved)) {
            $saved['retention_mode'] = 'unlimited';
        }

        $instance = new self(is_array($saved) ? $saved : []);
        $instance->fromWordPress = true;
        RequestCache::rememberOption(self::class, self::OPTION_NAME, $instance);

        return $instance;
    }

    /**
     * @return array<string,mixed>
     */
    public function all(): array
    {
        return $this->settings;
    }

    /**
     * @param array<string,mixed> $settings
     */
    public static function validRetention(array $settings): bool
    {
        $mode = array_key_exists('retention_mode', $settings) ? $settings['retention_mode']
            : (array_key_exists('retention_count', $settings) ? 'count' : 'unlimited');
        if (!in_array($mode, ['unlimited', 'count', 'days'], true)) {
            return false;
        }
        if ($mode !== 'unlimited' && !self::validLimit($settings['retention_' . $mode] ?? null)) {
            return false;
        }
        return true;
    }

    public static function validSwitches(array $settings): bool
    {
        foreach (['enabled', 'include_database', 'allow_full_site_snapshots', 'retention_drive'] as $key) {
            if (!array_key_exists($key, $settings) || is_bool($settings[$key])) {
                continue;
            }
            $value = $settings[$key];
            if ((!is_int($value) && !is_string($value)) || trim((string) $value) === ''
                || filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) === null) {
                return false;
            }
        }
        return true;
    }

    public static function validPathTypes(array $settings): bool
    {
        if (!array_key_exists('default_paths', $settings)) {
            return true;
        }
        if (!is_array($settings['default_paths'])) {
            return false;
        }
        foreach ($settings['default_paths'] as $path) {
            if (!is_string($path) || self::cleanPath($path) === '') {
                return false;
            }
        }
        return true;
        }

        private static function cleanPath(string $path): string
        {
            $path = trim(str_replace('\\', '/', $path));
            return strpos($path, "\0") !== false || preg_match('~(^|/)\.\.?(/|$)~', $path) ? '' : $path;
    }

    public function save(array $settings): bool
    {
        if (!self::validRetention($settings) || !self::validSwitches($settings) || !self::validPathTypes($settings)) {
            return false;
        }
        $next = self::normalize($settings);
        if (array_key_exists('default_paths', $settings) && $settings['default_paths'] !== [] && !$next['default_paths']) {
            return false;
        }
        if (function_exists('update_option')) {
            $updated = update_option(self::OPTION_NAME, $next, false);
            if (!RequestCache::confirmOptionWrite(self::OPTION_NAME, $next, $updated)) {
                return false;
            }
        }

        $this->fromWordPress = function_exists('update_option');
        $this->settings = $next;
        RequestCache::rememberOption(self::class, self::OPTION_NAME, $this);
        return true;
    }

    /** Check immediately before pruning. Neither request cache sees another worker's save. */
    public function retentionStillCurrent(): bool
    {
        if (!$this->fromWordPress) {
            return true;
        }

        try {
            $stored = \ShieldX\Security\RateLimitOptionStore::read(self::OPTION_NAME)['value'];
        } catch (\Throwable $error) {
            return false;
        }

        if (!is_array($stored) || ($stored['retention_mode'] ?? '') !== $this->retentionMode()
            || ($this->retentionDrive() && empty($stored['retention_drive']))) {
            return false;
        }

        $key = $this->retentionMode() === 'days' ? 'retention_days' : 'retention_count';
        return isset($stored[$key]) && is_scalar($stored[$key]) && (string) $stored[$key] === (string) $this->settings[$key];
    }

    public function enabled(): bool
    {
        return !empty($this->settings['enabled']);
    }

    public function includeDatabase(): bool
    {
        return !empty($this->settings['include_database']);
    }

    public function maxFiles(): int
    {
        return (int) $this->settings['max_files'];
    }

    public function maxBytes(): int
    {
        return (int) $this->settings['max_bytes'];
    }

    public function retentionCount(): int
    {
        return (int) $this->settings['retention_count'];
    }

    public function retentionMode(): string
    {
        return (string) ($this->settings['retention_mode'] ?? 'unlimited');
    }

    public function retentionDays(): int
    {
        return (int) ($this->settings['retention_days'] ?? 30);
    }

    /** Off by default. Only the owner can let the limit delete copies in Google Drive. */
    public function retentionDrive(): bool
    {
        return !empty($this->settings['retention_drive']);
    }

    public function allowFullSiteSnapshots(): bool
    {
        // This policy opt-in authorizes wp-config.php capture for ordinary
        // restore points. An explicit administrator-requested full backup
        // separately authorizes complete root capture.
        return !empty($this->settings['allow_full_site_snapshots']);
    }

    /**
     * @param array<int,string> $fallback
     * @return array<int,string>
     */
    public function defaultPaths(array $fallback): array
    {
        $paths = isset($this->settings['default_paths']) && is_array($this->settings['default_paths'])
            ? array_values(array_filter(array_map('strval', $this->settings['default_paths']), 'strlen'))
            : [];

        return empty($paths) ? $fallback : $paths;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    public static function normalize(array $settings): array
    {
        $defaults = [
            'enabled' => true,
            'include_database' => true,
            'max_files' => 0,
            'max_bytes' => 0,
            'retention_mode' => 'unlimited',
            'retention_count' => 10,
            'retention_days' => 30,
            'retention_drive' => false,
            'default_paths' => [],
            'allow_full_site_snapshots' => false,
        ];

        $hasExplicitMode = array_key_exists('retention_mode', $settings);
        $hasLegacyCount = array_key_exists('retention_count', $settings);
        $settings = array_merge($defaults, $settings);
        if (!$hasExplicitMode && $hasLegacyCount) {
            // Direct callers can select count retention by passing a count alone.
            $settings['retention_mode'] = 'count';
        }
        $retentionMode = in_array($settings['retention_mode'], ['count', 'days'], true)
            ? $settings['retention_mode'] : 'unlimited';
        if ($retentionMode !== 'unlimited' && !self::validLimit($settings['retention_' . $retentionMode])) {
            $retentionMode = 'unlimited';
        }

        $paths = [];
        if (isset($settings['default_paths']) && is_array($settings['default_paths'])) {
            foreach ($settings['default_paths'] as $path) {
                if (!is_string($path)) {
                    continue;
                }

                $path = self::cleanPath($path);
                if ($path === '') {
                    continue;
                }

                $paths[$path] = $path;
            }
        }

        return [
            'enabled' => filter_var($settings['enabled'], FILTER_VALIDATE_BOOLEAN),
            'include_database' => filter_var($settings['include_database'], FILTER_VALIDATE_BOOLEAN),
            // Zero means unlimited. Ignore saved legacy caps so existing sites
            // also capture complete backups after upgrading.
            'max_files' => 0,
            'max_bytes' => 0,
            'retention_mode' => $retentionMode,
            'retention_count' => self::validLimit($settings['retention_count']) ? (int) $settings['retention_count'] : 10,
            'retention_days' => self::validLimit($settings['retention_days']) ? (int) $settings['retention_days'] : 30,
            'retention_drive' => filter_var($settings['retention_drive'], FILTER_VALIDATE_BOOLEAN),
            'default_paths' => array_values($paths),
            'allow_full_site_snapshots' => filter_var($settings['allow_full_site_snapshots'], FILTER_VALIDATE_BOOLEAN),
        ];
    }

    private static function validLimit($value): bool
    {
        return (is_int($value) || is_string($value)) && ctype_digit((string) $value)
            && filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]) !== false;
    }
}
