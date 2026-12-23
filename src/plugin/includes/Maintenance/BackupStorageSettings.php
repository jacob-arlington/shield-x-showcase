<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Core\RequestCache;

final class BackupStorageSettings
{
    public const OPTION_NAME = 'shieldx_backup_storage_settings';
    public const MODE_LOCAL = 'local';
    public const MODE_GOOGLE = 'google';
    public const MODE_BOTH = 'both';

    /** @var array<string,mixed> */
    private $settings;
    private $persisted = false;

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

        $stored = function_exists('get_option') ? get_option(self::OPTION_NAME, []) : [];

        $instance = new self(is_array($stored) ? $stored : []);
        $instance->persisted = true;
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

    public function mode(): string
    {
        return (string) ($this->settings['mode'] ?? self::MODE_LOCAL);
    }

    public function usesGoogle(): bool
    {
        return in_array($this->mode(), [self::MODE_GOOGLE, self::MODE_BOTH], true);
    }

    public function keepsLocal(string $destination = ''): bool
    {
        return !$this->matchesDrivePolicy($destination, [self::MODE_GOOGLE]);
    }

    public function allowsGoogleTransfer(string $destination): bool
    {
        return $destination !== '' && $this->matchesDrivePolicy($destination, [self::MODE_GOOGLE, self::MODE_BOTH]);
    }

    /** @param string[] $modes */
    private function matchesDrivePolicy(string $destination, array $modes): bool
    {
        if (!in_array($this->mode(), $modes, true)) {
            return false;
        }
        if (!$this->persisted) {
            return true;
        }
        // A long upload can outlive a policy change in another request. Bypass both caches.
        try {
            $stored = \ShieldX\Security\RateLimitOptionStore::read(self::OPTION_NAME)['value'];
            if (!in_array($stored['mode'] ?? '', $modes, true)) {
                return false;
            }
            if ($destination === '') {
                return true;
            }
            $drive = \ShieldX\Security\RateLimitOptionStore::read(GoogleDriveSettings::OPTION_NAME)['value'];
            $current = new GoogleDriveSettings(is_array($drive) ? $drive : []);
            return $current->connected() && ScheduledTransferQueue::destination($current) === $destination;
        } catch (\Throwable $error) {
            return false;
        }
    }

    /**
     * @param array<string,mixed> $settings
     */
    public function save(array $settings, bool $exactName = false): bool
    {
        if (!array_key_exists('mode', $settings)) {
            return true;
        }
        if (!is_string($settings['mode']) || self::sanitizeMode($settings['mode']) !== strtolower(trim($settings['mode']))) {
            return false;
        }
        $settings = self::normalize(array_merge($this->settings, $settings));

        if ($exactName) {
            \ShieldX\Security\RateLimitOptionStore::saveFromForm(self::OPTION_NAME, $settings, false);
        } elseif (function_exists('update_option')) {
            $updated = update_option(self::OPTION_NAME, $settings, false);
            if (!RequestCache::confirmOptionWrite(self::OPTION_NAME, $settings, $updated)) {
                return false;
            }
        }

        $this->settings = $settings;
        $this->persisted = true;
        RequestCache::rememberOption(self::class, self::OPTION_NAME, $this);
        return true;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function normalize(array $settings): array
    {
        $mode = is_string($settings['mode'] ?? null) ? self::sanitizeMode($settings['mode']) : self::MODE_LOCAL;

        return [
            'mode' => $mode,
        ];
    }

    public static function sanitizeMode(string $mode): string
    {
        $mode = function_exists('sanitize_key') ? sanitize_key($mode) : strtolower(preg_replace('/[^a-z0-9_\-]/', '', $mode) ?: '');

        return in_array($mode, [self::MODE_LOCAL, self::MODE_GOOGLE, self::MODE_BOTH], true) ? $mode : self::MODE_LOCAL;
    }
}
