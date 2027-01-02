<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

final class FileTypeSettings
{
    public const OPTION_NAME = 'shieldx_file_type_settings';
    public const CONTEXT_MALWARE = 'malware';
    public const CONTEXT_BACKUP = 'backup';
    private const DEFAULT_TYPES = [
        'php', 'php0', 'php1', 'php2', 'php3', 'php4', 'php5', 'php6', 'php7', 'php8', 'php9',
        'phtml', 'pht', 'phps', 'phar', 'inc', 'js',
        'htaccess', 'env', 'sql', 'json',
        'other',
    ];
    /** A backup also needs the text files that a theme or plugin cannot work without. */
    private const BACKUP_TYPES = ['css', 'html', 'htm', 'txt', 'xml', 'md'];
    /** Types without their own checkbox follow a similar one, but only for backups. A malware scan still sees them as "other". */
    private const BACKUP_SIMILAR_TYPES = [
        '7z' => 'zip', 'rar' => 'zip', 'wpress' => 'zip', 'daf' => 'zip', 'jpa' => 'zip', 'jps' => 'zip',
        'tgz' => 'gz', 'tbz' => 'gz', 'tbz2' => 'gz', 'txz' => 'gz', 'bz2' => 'gz', 'xz' => 'gz', 'zst' => 'gz',
        'heic' => 'jpg', 'heif' => 'jpg', 'tif' => 'jpg', 'tiff' => 'jpg', 'bmp' => 'jpg', 'psd' => 'jpg',
        'mkv' => 'mp4', 'm4v' => 'mp4', 'm4a' => 'mp3', 'flac' => 'mp3', 'eot' => 'woff',
    ];

    /** @var array<string,mixed> */
    private $settings;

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

        $instance = new self(is_array($saved) ? $saved : []);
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
    public function save(array $settings): bool
    {
        if (!self::validSelections($settings)) {
            return false;
        }
        $current = function_exists('get_option') ? get_option(self::OPTION_NAME, $this->settings) : $this->settings;
        $next = self::normalize($settings + (is_array($current) ? $current : $this->settings));
        if (function_exists('update_option')) {
            $updated = update_option(self::OPTION_NAME, $next, false);
            if (!RequestCache::confirmOptionWrite(self::OPTION_NAME, $next, $updated)) {
                return false;
            }
        }

        $this->settings = $next;
        RequestCache::rememberOption(self::class, self::OPTION_NAME, $this);
        return true;
    }

    /**
     * @return array<int,string>
     */
    public function selected(string $context): array
    {
        $context = self::sanitizeContext($context);

        return (array) ($this->settings[$context] ?? self::defaultTypes($context));
    }

    public function allowsPath(string $path, string $context): bool
    {
        $token = self::tokenForPath($path);
        $selected = array_fill_keys($this->selected($context), true);

        return isset($selected[$token]);
    }

    /** Whether a restore point copies this file. A malware scan uses allowsPath(). */
    public function backsUp(string $path): bool
    {
        return in_array(self::backupTokenForPath($path), $this->selected(self::CONTEXT_BACKUP), true);
    }

    /** The checkbox that decides about a file in a backup. */
    public static function backupTokenForPath(string $path): string
    {
        $token = self::tokenForPath($path);
        if ($token !== 'other') {
            return $token;
        }
        $name = strtolower(basename(str_replace('\\', '/', $path)));
        // The server writes to these logs all the time. They can also have a date or a number at the end.
        if (preg_match('/^(?:error_log|php_errorlog)(?:[._-]\d+)*$/D', $name) === 1) {
            return 'log';
        }
        // Parts of a split archive: .z01, .r00, .j01, and .zip.001.
        if (preg_match('/\.(?:[zrj]\d{2,3}|(?:zip|7z|rar|tar|gz|tgz|bz2|xz|zst)\.\d{3})$/D', $name) === 1) {
            return 'zip';
        }

        return self::BACKUP_SIMILAR_TYPES[pathinfo($name, PATHINFO_EXTENSION)] ?? $token;
    }

    /**
     * @return array<string,array<string,mixed>>
     */
    public static function catalog(bool $translate = true): array
    {
        return [
            'code' => [
                'label' => $translate ? __('Code & executable', 'xerotact-shield-x-security') : 'Code & executable',
                'description' => $translate ? __('PHP, plugin/theme code, web assets, and script-bearing files.', 'xerotact-shield-x-security') : 'PHP, plugin/theme code, web assets, and script-bearing files.',
                'media' => false,
                'types' => [
                    'php' => 'PHP',
                    'php0' => 'PHP0',
                    'php1' => 'PHP1',
                    'php2' => 'PHP2',
                    'php3' => 'PHP3',
                    'php4' => 'PHP4',
                    'php5' => 'PHP5',
                    'php6' => 'PHP6',
                    'php7' => 'PHP7',
                    'php8' => 'PHP8',
                    'php9' => 'PHP9',
                    'phtml' => 'PHTML',
                    'pht' => 'PHT',
                    'phps' => 'PHPS',
                    'phar' => 'PHAR',
                    'inc' => 'INC',
                    'js' => 'JavaScript',
                    'css' => 'CSS',
                    'html' => 'HTML',
                    'htm' => 'HTM',
                ],
            ],
            'config' => [
                'label' => $translate ? __('Config, text & data', 'xerotact-shield-x-security') : 'Config, text & data',
                'description' => $translate ? __('Configuration files, logs, dumps, manifests, and text formats.', 'xerotact-shield-x-security') : 'Configuration files, logs, dumps, manifests, and text formats.',
                'media' => false,
                'types' => [
                    'htaccess' => '.htaccess',
                    'env' => '.env',
                    'txt' => 'TXT',
                    'log' => 'LOG',
                    'sql' => 'SQL',
                    'xml' => 'XML',
                    'json' => 'JSON',
                    'md' => 'Markdown',
                ],
            ],
            'archives' => [
                'label' => $translate ? __('Backups & archives', 'xerotact-shield-x-security') : 'Backups & archives',
                'description' => $translate ? __('Backup suffixes and archive formats. Off by default to avoid scanning large or stale archive payloads.', 'xerotact-shield-x-security') : 'Backup suffixes and archive formats. Off by default to avoid scanning large or stale archive payloads.',
                'media' => false,
                'default_selected' => false,
                'types' => [
                    'bak' => 'BAK',
                    'old' => 'OLD',
                    'orig' => 'ORIG',
                    'save' => 'SAVE',
                    'swp' => 'SWP',
                    'zip' => 'ZIP',
                    'tar' => 'TAR',
                    'gz' => 'GZ',
                ],
            ],
            'media' => [
                'label' => $translate ? __('Media & generated assets', 'xerotact-shield-x-security') : 'Media & generated assets',
                'description' => $translate ? __('Large uploads and generated assets. Off by default for faster scans and backups.', 'xerotact-shield-x-security') : 'Large uploads and generated assets. Off by default for faster scans and backups.',
                'media' => true,
                'types' => [
                    'jpg' => 'JPG',
                    'jpeg' => 'JPEG',
                    'png' => 'PNG',
                    'gif' => 'GIF',
                    'webp' => 'WEBP',
                    'avif' => 'AVIF',
                    'svg' => 'SVG',
                    'ico' => 'ICO',
                    'pdf' => 'PDF',
                    'mp3' => 'MP3',
                    'wav' => 'WAV',
                    'ogg' => 'OGG',
                    'mp4' => 'MP4',
                    'mov' => 'MOV',
                    'avi' => 'AVI',
                    'webm' => 'WEBM',
                    'ttf' => 'TTF',
                    'otf' => 'OTF',
                    'woff' => 'WOFF',
                    'woff2' => 'WOFF2',
                ],
            ],
            'other' => [
                'label' => $translate ? __('Other / extensionless', 'xerotact-shield-x-security') : 'Other / extensionless',
                'description' => $translate ? __('Unlisted extensions and files without an extension. Kept on by default so unusual webshell names are not missed.', 'xerotact-shield-x-security') : 'Unlisted extensions and files without an extension. Kept on by default so unusual webshell names are not missed.',
                'media' => false,
                'types' => [
                    'other' => $translate ? __('Other', 'xerotact-shield-x-security') : 'Other',
                ],
            ],
        ];
    }

    /**
     * @return array<string,string>
     */
    public static function labels(): array
    {
        $labels = [];
        foreach (self::catalog(false) as $group) {
            foreach ((array) ($group['types'] ?? []) as $token => $label) {
                $labels[(string) $token] = (string) $label;
            }
        }

        return $labels;
    }

    /**
     * @return array<int,string>
     */
    public static function defaultTypes(string $context = self::CONTEXT_MALWARE): array
    {
        return $context === self::CONTEXT_BACKUP ? array_merge(self::DEFAULT_TYPES, self::BACKUP_TYPES) : self::DEFAULT_TYPES;
    }

    /**
     * Say which kinds of files a backup leaves out. Empty when it leaves out nothing.
     *
     * @param mixed $selected File types saved with the backup. Older Google Drive copies do not have this list.
     */
    public static function leftOutNotice($selected): string
    {
        $selected = is_array($selected) ? self::selectedTypes($selected) : [];
        if ($selected === []) {
            return __('This older backup does not record its kinds of files. Pictures, videos, fonts, archives, CSS and HTML files are probably not included.', 'xerotact-shield-x-security');
        }
        $missing = array_diff_key(self::labels(), array_flip($selected));
        $kinds = [
            [__('pictures', 'xerotact-shield-x-security'), ['jpg', 'jpeg', 'png', 'gif', 'webp', 'avif', 'svg', 'ico']],
            [__('videos', 'xerotact-shield-x-security'), ['mp4', 'mov', 'avi', 'webm']],
            [__('audio', 'xerotact-shield-x-security'), ['mp3', 'wav', 'ogg']],
            [__('fonts', 'xerotact-shield-x-security'), ['ttf', 'otf', 'woff', 'woff2']],
            [__('PDF files', 'xerotact-shield-x-security'), ['pdf']],
            [__('archives', 'xerotact-shield-x-security'), ['zip', 'tar', 'gz']],
            [__('old file copies', 'xerotact-shield-x-security'), ['bak', 'old', 'orig', 'save', 'swp']],
            [__('log files', 'xerotact-shield-x-security'), ['log']],
            [__('files of an unknown type', 'xerotact-shield-x-security'), ['other']],
        ];
        $names = [];
        foreach ($kinds as [$name, $types]) {
            if (array_diff($types, array_keys($missing)) === []) {
                $names[] = $name;
                $missing = array_diff_key($missing, array_flip($types));
            }
        }
        $names = array_merge($names, array_values($missing));

        /* translators: %s: list of kinds of files, for example: pictures, videos, fonts. */
        return $names === [] ? '' : sprintf(__('These kinds of files are not included: %s.', 'xerotact-shield-x-security'), implode(', ', $names));
    }

    /**
     * @return array<int,string>
     */
    public static function mediaTypes(): array
    {
        $media = [];
        foreach (self::catalog(false) as $group) {
            if (empty($group['media'])) {
                continue;
            }

            foreach ((array) ($group['types'] ?? []) as $token => $label) {
                $media[] = (string) $token;
            }
        }

        return $media;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    public static function normalize(array $settings): array
    {
        return [
            self::CONTEXT_MALWARE => self::sanitizeTypes((array) ($settings[self::CONTEXT_MALWARE] ?? self::defaultTypes())),
            self::CONTEXT_BACKUP => self::sanitizeTypes((array) ($settings[self::CONTEXT_BACKUP] ?? []), self::CONTEXT_BACKUP),
        ];
    }

    /**
     * @param array<int,mixed> $types
     * @return array<int,string>
     */
    public static function sanitizeTypes(array $types, string $context = self::CONTEXT_MALWARE): array
    {
        return self::selectedTypes($types) ?: self::defaultTypes($context);
    }

    public static function validSelections(array $settings): bool
    {
        foreach ([self::CONTEXT_MALWARE, self::CONTEXT_BACKUP] as $context) {
            if (!array_key_exists($context, $settings)) {
                continue;
            }
            if (!is_array($settings[$context])) {
                return false;
            }
            foreach ($settings[$context] as $type) {
                if (!self::selectedTypes([$type])) {
                    return false;
                }
            }
        }
        return true;
    }

    private static function selectedTypes(array $types): array
    {
        $allowed = array_fill_keys(array_keys(self::labels()), true);
        $selected = [];

        foreach ($types as $type) {
            if (!is_scalar($type)) {
                continue;
            }

            $type = strtolower(trim((string) $type));
            if (substr($type, 0, 1) === '.') {
                $type = substr($type, 1);
            }
            if ($type !== '' && isset($allowed[$type])) {
                $selected[$type] = $type;
            }
        }

        return array_values($selected);
    }

    public static function tokenForPath(string $path): string
    {
        $path = str_replace('\\', '/', strtolower($path));
        $basename = basename($path);
        if ($basename === '.htaccess') {
            return 'htaccess';
        }

        if ($basename === '.env' || strpos($basename, '.env.') === 0) {
            return 'env';
        }

        $extension = pathinfo($basename, PATHINFO_EXTENSION);
        $extension = is_string($extension) ? strtolower($extension) : '';
        $labels = self::labels();

        return $extension !== '' && isset($labels[$extension]) ? $extension : 'other';
    }

    private static function sanitizeContext(string $context): string
    {
        return $context === self::CONTEXT_BACKUP ? self::CONTEXT_BACKUP : self::CONTEXT_MALWARE;
    }
}
