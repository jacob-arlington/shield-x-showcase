<?php

declare(strict_types=1);

if (!defined('ABSPATH')) {
    define('ABSPATH', dirname(__DIR__) . '/');
}

// Tests use temporary private storage outside this existing fixture root.
if (empty($_SERVER['DOCUMENT_ROOT'])) {
    $_SERVER['DOCUMENT_ROOT'] = rtrim((string) ABSPATH, '/\\');
}

if (!defined('WP_CONTENT_DIR')) {
    define('WP_CONTENT_DIR', rtrim((string) ABSPATH, '/\\') . '/wp-content');
}

if (!defined('WP_PLUGIN_DIR')) {
    define('WP_PLUGIN_DIR', rtrim((string) WP_CONTENT_DIR, '/\\') . '/plugins');
}

if (!defined('ARRAY_A')) {
    define('ARRAY_A', 'ARRAY_A');
}

if (!defined('SHIELDX_CONTENT_DIR')) {
    define('SHIELDX_CONTENT_DIR', rtrim(str_replace('\\', '/', (string) WP_CONTENT_DIR), '/') . '/');
}

if (!defined('SHIELDX_PLUGINS_DIR')) {
    define('SHIELDX_PLUGINS_DIR', rtrim(str_replace('\\', '/', (string) WP_PLUGIN_DIR), '/') . '/');
}

require dirname(__DIR__) . '/vendor/autoload.php';

if (!function_exists('wp_salt')) {
    function wp_salt($scheme = 'auth'): string
    {
        return 'shieldx-test-salt-' . (string) $scheme;
    }
}

if (!function_exists('plugin_basename')) {
    function plugin_basename($file)
    {
        $file = str_replace('\\', '/', $file);
        $root = defined('WP_PLUGIN_DIR') ? rtrim(str_replace('\\', '/', WP_PLUGIN_DIR), '/') . '/' : '';
        return $root !== '' && strpos($file, $root) === 0 ? substr($file, strlen($root)) : basename($file);
    }
}

if (!function_exists('wp_json_encode')) {
    function wp_json_encode($data, $options = 0, $depth = 512)
    {
        return json_encode($data, (int) $options, (int) $depth);
    }
}

if (!function_exists('current_user_can')) {
    function current_user_can($capability): bool
    {
        if (!array_key_exists('shieldx_test_current_user_can', $GLOBALS)) {
            return true;
        }

        $capabilities = $GLOBALS['shieldx_test_current_user_can'] ?? [];
        if (is_array($capabilities)) {
            $capability = (string) $capability;
            if (!empty($capabilities[$capability])) {
                return true;
            }

            $manageCapability = defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_shieldx';
            if (($capability === $manageCapability || $capability === 'manage_shieldx') && !empty($capabilities['manage_options'])) {
                return true;
            }

            if ($capability === 'edit_user' && !empty($capabilities['manage_options'])) {
                return true;
            }

            return false;
        }

        return (bool) $capabilities;
    }
}

if (!function_exists('wp_verify_nonce')) {
    function wp_verify_nonce($nonce, $action)
    {
        return (string) $nonce === (string) ($GLOBALS['shieldx_test_valid_nonces'][(string) $action] ?? '') ? 1 : false;
    }
}

if (!function_exists('get_locale')) {
    function get_locale(): string
    {
        return (string) ($GLOBALS['shieldx_test_locale'] ?? 'en_US');
    }
}

if (!function_exists('current_time')) {
    function current_time($type, $gmt = false): string
    {
        unset($gmt);

        return (string) $type === 'timestamp' ? (string) time() : gmdate('Y-m-d H:i:s');
    }
}

if (!function_exists('wp_unslash')) {
    function wp_unslash($value)
    {
        if (is_array($value)) {
            return array_map('wp_unslash', $value);
        }

        return is_string($value) ? stripslashes($value) : $value;
    }
}

if (!function_exists('map_deep')) {
    function map_deep($value, $callback)
    {
        if (is_array($value)) {
            foreach ($value as $index => $item) {
                $value[$index] = map_deep($item, $callback);
            }

            return $value;
        }

        if (is_object($value)) {
            foreach (get_object_vars($value) as $property => $item) {
                $value->{$property} = map_deep($item, $callback);
            }

            return $value;
        }

        return call_user_func($callback, $value);
    }
}

if (!function_exists('sanitize_text_field')) {
    function sanitize_text_field($value): string
    {
        $value = strip_tags((string) $value);
        $value = preg_replace('/[\r\n\t\0\x0B]+/', '', $value);

        return trim(is_string($value) ? $value : '');
    }
}

if (!function_exists('__')) {
    function __($text, $domain = 'default')
    {
        return $text;
    }
}

if (!function_exists('_n')) {
    function _n($single, $plural, $number, $domain = 'default')
    {
        return (int) $number === 1 ? $single : $plural;
    }
}

if (!function_exists('esc_html__')) {
    function esc_html__($text, $domain = 'default')
    {
        return $text;
    }
}

if (!function_exists('esc_attr')) {
    function esc_attr($text): string
    {
        return htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
    }
}

if (!function_exists('esc_textarea')) {
    function esc_textarea($text): string
    {
        return htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
    }
}

if (!isset($GLOBALS['shieldx_test_options']) || !is_array($GLOBALS['shieldx_test_options'])) {
    $GLOBALS['shieldx_test_options'] = [];
}

if (!function_exists('get_option')) {
    function get_option($name, $default = false)
    {
        $options = $GLOBALS['shieldx_test_options'] ?? [];

        return is_array($options) && array_key_exists((string) $name, $options) ? $options[(string) $name] : $default;
    }
}

if (!function_exists('wp_load_alloptions')) {
    /** The stored rows. Set shieldx_test_stored_options when wp-config.php or a filter changes what get_option() returns. */
    function wp_load_alloptions(): array
    {
        return (array) ($GLOBALS['shieldx_test_stored_options'] ?? $GLOBALS['shieldx_test_options'] ?? []);
    }
}

if (!function_exists('update_option')) {
    function update_option($name, $value, $autoload = null): bool
    {
        if (in_array($name, $GLOBALS['shieldx_test_refused_writes'] ?? [], true)) {
            return false;
        }
        if (!isset($GLOBALS['shieldx_test_options']) || !is_array($GLOBALS['shieldx_test_options'])) {
            $GLOBALS['shieldx_test_options'] = [];
        }
        $GLOBALS['shieldx_test_options'][(string) $name] = $value;
        if (class_exists('\\ShieldX\\Core\\RequestCache')) {
            \ShieldX\Core\RequestCache::forgetOption((string) $name);
        }

        return true;
    }
}

if (!function_exists('delete_option')) {
    function delete_option($name): bool
    {
        if (in_array($name, $GLOBALS['shieldx_test_refused_deletes'] ?? [], true)) {
            return false;
        }
        if (!isset($GLOBALS['shieldx_test_options']) || !is_array($GLOBALS['shieldx_test_options'])) {
            $GLOBALS['shieldx_test_options'] = [];
        }
        unset($GLOBALS['shieldx_test_options'][(string) $name]);
        if (class_exists('\\ShieldX\\Core\\RequestCache')) {
            \ShieldX\Core\RequestCache::forgetOption((string) $name);
        }

        return true;
    }
}

if (!function_exists('add_option')) {
    function add_option($name, $value = '', $deprecated = '', $autoload = 'yes'): bool
    {
        unset($deprecated, $autoload);
        $key = (string) $name;
        if (!isset($GLOBALS['shieldx_test_options']) || !is_array($GLOBALS['shieldx_test_options'])) {
            $GLOBALS['shieldx_test_options'] = [];
        }
        if (array_key_exists($key, $GLOBALS['shieldx_test_options'])) {
            return false;
        }

        $GLOBALS['shieldx_test_options'][$key] = $value;
        if (class_exists('\\ShieldX\\Core\\RequestCache')) {
            \ShieldX\Core\RequestCache::forgetOption($key);
        }

        return true;
    }
}

if (!function_exists('wp_raise_memory_limit')) {
    function wp_raise_memory_limit($context = 'admin')
    {
        $GLOBALS['shieldx_test_raised_memory'] = (string) $context;

        return false;
    }
}

if (!function_exists('get_transient')) {
    function get_transient($key)
    {
        $record = $GLOBALS['shieldx_test_transients'][(string) $key] ?? null;
        if (!is_array($record) || !array_key_exists('value', $record)) {
            return $record ?? false;
        }

        if (!empty($record['expires']) && (int) $record['expires'] < time()) {
            unset($GLOBALS['shieldx_test_transients'][(string) $key]);

            return false;
        }

        return $record['value'];
    }
}

if (!function_exists('set_transient')) {
    function set_transient($key, $value, $expiration = 0): bool
    {
        if (in_array($key, $GLOBALS['shieldx_test_refused_transients'] ?? [], true)) {
            return false;
        }
        $GLOBALS['shieldx_test_transients'][(string) $key] = [
            'value' => $value,
            'expires' => $expiration > 0 ? time() + (int) $expiration : 0,
        ];

        return empty($GLOBALS['shieldx_test_set_transient_returns_false']);
    }
}

if (!function_exists('delete_transient')) {
    function delete_transient($key): bool
    {
        unset($GLOBALS['shieldx_test_transients'][(string) $key]);

        return true;
    }
}

if (!function_exists('plugins_api')) {
    function plugins_api($action, $args = [])
    {
        $GLOBALS['shieldx_test_plugins_api_calls'] = (int) ($GLOBALS['shieldx_test_plugins_api_calls'] ?? 0) + 1;
        if (!empty($GLOBALS['shieldx_test_plugins_api_error'])) {
            throw new \Error((string) $GLOBALS['shieldx_test_plugins_api_error']);
        }

        if ((string) $action !== 'plugin_information') {
            return null;
        }

        $slug = is_array($args) ? (string) ($args['slug'] ?? '') : '';
        $fixtures = $GLOBALS['shieldx_test_plugins_api'] ?? [];
        if (!is_array($fixtures) || !isset($fixtures[$slug]) || !is_array($fixtures[$slug])) {
            return null;
        }

        return (object) $fixtures[$slug];
    }
}

if (!function_exists('themes_api')) {
    function themes_api($action, $args = [])
    {
        $GLOBALS['shieldx_test_themes_api_calls'] = (int) ($GLOBALS['shieldx_test_themes_api_calls'] ?? 0) + 1;
        if (!empty($GLOBALS['shieldx_test_themes_api_error'])) {
            throw new \Error((string) $GLOBALS['shieldx_test_themes_api_error']);
        }

        if ((string) $action !== 'theme_information') {
            return null;
        }

        $slug = is_array($args) ? (string) ($args['slug'] ?? '') : '';
        $fixtures = $GLOBALS['shieldx_test_themes_api'] ?? [];
        if (!is_array($fixtures) || !isset($fixtures[$slug]) || !is_array($fixtures[$slug])) {
            return null;
        }

        return (object) $fixtures[$slug];
    }
}

if (!function_exists('wp_cache_get')) {
    function wp_cache_get($key, $group = '')
    {
        $group = (string) $group;
        $key = (string) $key;
        if (!isset($GLOBALS['shieldx_test_object_cache'][$group]) || !array_key_exists($key, $GLOBALS['shieldx_test_object_cache'][$group])) {
            return false;
        }

        return $GLOBALS['shieldx_test_object_cache'][$group][$key];
    }
}

if (!function_exists('wp_cache_delete')) {
    function wp_cache_delete($key, $group = ''): bool
    {
        unset($GLOBALS['shieldx_test_object_cache'][$group][$key]);
        return true;
    }
}

if (!function_exists('wp_cache_set')) {
    function wp_cache_set($key, $data, $group = '', $expire = 0): bool
    {
        unset($expire);

        $group = (string) $group;
        if (!isset($GLOBALS['shieldx_test_object_cache'][$group])) {
            $GLOBALS['shieldx_test_object_cache'][$group] = [];
        }

        $GLOBALS['shieldx_test_object_cache'][$group][(string) $key] = $data;

        return true;
    }
}

if (!function_exists('add_action')) {
    function add_action($hookName, $callback, $priority = 10, $acceptedArgs = 1): bool
    {
        $hookName = (string) $hookName;
        if (!isset($GLOBALS['shieldx_test_action_callbacks'][$hookName])) {
            $GLOBALS['shieldx_test_action_callbacks'][$hookName] = [];
        }

        $GLOBALS['shieldx_test_action_callbacks'][$hookName][] = [
            'callback' => $callback,
            'accepted_args' => max(0, (int) $acceptedArgs),
        ];

        return true;
    }
}

if (!function_exists('remove_action')) {
    function remove_action($hookName, $callback, $priority = 10): bool
    {
        unset($priority);

        $hookName = (string) $hookName;
        if (empty($GLOBALS['shieldx_test_action_callbacks'][$hookName])) {
            return true;
        }

        $GLOBALS['shieldx_test_action_callbacks'][$hookName] = array_values(array_filter(
            (array) $GLOBALS['shieldx_test_action_callbacks'][$hookName],
            static function ($registration) use ($callback): bool {
                return !is_array($registration) || ($registration['callback'] ?? null) !== $callback;
            }
        ));

        return true;
    }
}

if (!function_exists('add_filter')) {
    function add_filter($hookName, $callback, $priority = 10, $acceptedArgs = 1): bool
    {
        $hookName = (string) $hookName;
        if (!isset($GLOBALS['shieldx_test_filter_callbacks'][$hookName])) {
            $GLOBALS['shieldx_test_filter_callbacks'][$hookName] = [];
        }

        $GLOBALS['shieldx_test_filter_callbacks'][$hookName][] = [
            'callback' => $callback,
            'accepted_args' => max(1, (int) $acceptedArgs),
        ];

        return true;
    }
}

if (!function_exists('apply_filters')) {
    function apply_filters($hookName, $value, ...$args)
    {
        $hookName = (string) $hookName;
        foreach ((array) ($GLOBALS['shieldx_test_filter_callbacks'][$hookName] ?? []) as $registration) {
            if (!is_array($registration) || !isset($registration['callback']) || !is_callable($registration['callback'])) {
                continue;
            }

            $acceptedArgs = max(1, (int) ($registration['accepted_args'] ?? 1));
            $value = call_user_func_array($registration['callback'], array_slice(array_merge([$value], $args), 0, $acceptedArgs));
        }

        if ($hookName === 'shieldx_google_drive_client_id' && isset($GLOBALS['shieldx_test_google_client_id'])) {
            return $GLOBALS['shieldx_test_google_client_id'];
        }

        if ($hookName === 'shieldx_google_drive_client_secret' && isset($GLOBALS['shieldx_test_google_client_secret'])) {
            return $GLOBALS['shieldx_test_google_client_secret'];
        }

        return $value;
    }
}

if (!function_exists('do_action')) {
    function do_action($hookName, ...$args): void
    {
        $hookName = (string) $hookName;
        if (!isset($GLOBALS['shieldx_test_actions'])) {
            $GLOBALS['shieldx_test_actions'] = [];
        }

        $GLOBALS['shieldx_test_actions'][] = [
            'hook' => $hookName,
            'args' => $args,
        ];

        foreach ((array) ($GLOBALS['shieldx_test_action_callbacks'][$hookName] ?? []) as $registration) {
            if (!is_array($registration) || !isset($registration['callback']) || !is_callable($registration['callback'])) {
                continue;
            }

            $acceptedArgs = max(0, (int) ($registration['accepted_args'] ?? count($args)));
            call_user_func_array($registration['callback'], array_slice($args, 0, $acceptedArgs));
        }
    }
}

if (!function_exists('shieldx_test_cron_key')) {
    /**
     * @param mixed $args
     */
    function shieldx_test_cron_key($hookName, $args = []): string
    {
        return md5((string) $hookName . '|' . serialize(array_values((array) $args)));
    }
}

if (!function_exists('wp_next_scheduled')) {
    /**
     * @param mixed $args
     * @return int|false
     */
    function wp_next_scheduled($hookName, $args = [])
    {
        $key = shieldx_test_cron_key($hookName, $args);
        $event = $GLOBALS['shieldx_test_cron_events'][$key] ?? null;

        return is_array($event) && !empty($event['timestamp']) ? (int) $event['timestamp'] : false;
    }
}

if (!function_exists('wp_get_schedule')) {
    /**
     * @param mixed $args
     * @return string|false
     */
    function wp_get_schedule($hookName, $args = [])
    {
        $key = shieldx_test_cron_key($hookName, $args);
        $event = $GLOBALS['shieldx_test_cron_events'][$key] ?? null;

        return is_array($event) && isset($event['recurrence']) ? (string) $event['recurrence'] : false;
    }
}

if (!function_exists('wp_schedule_event')) {
    /**
     * @param mixed $args
     */
    function wp_schedule_event($timestamp, $recurrence, $hookName, $args = []): bool
    {
        if (in_array($hookName, $GLOBALS['shieldx_test_refused_recurring_events'] ?? [], true)) {
            return false;
        }
        $normalizedArgs = array_values((array) $args);
        $key = shieldx_test_cron_key($hookName, $normalizedArgs);
        $GLOBALS['shieldx_test_cron_events'][$key] = [
            'timestamp' => (int) $timestamp,
            'recurrence' => (string) $recurrence,
            'hook' => (string) $hookName,
            'args' => $normalizedArgs,
        ];
        $GLOBALS['shieldx_test_cron_mutations'][] = [
            'operation' => 'schedule',
            'hook' => (string) $hookName,
            'args' => $normalizedArgs,
        ];

        return true;
    }
}

if (!function_exists('wp_schedule_single_event')) {
    /**
     * @param mixed $args
     */
    function wp_schedule_single_event($timestamp, $hookName, $args = []): bool
    {
        if (in_array($hookName, $GLOBALS['shieldx_test_refused_single_events'] ?? [], true)) {
            return false;
        }
        $normalizedArgs = array_values((array) $args);
        $key = shieldx_test_cron_key($hookName, $normalizedArgs);
        $GLOBALS['shieldx_test_cron_events'][$key] = [
            'timestamp' => (int) $timestamp,
            'recurrence' => '',
            'hook' => (string) $hookName,
            'args' => $normalizedArgs,
        ];
        $GLOBALS['shieldx_test_cron_mutations'][] = [
            'operation' => 'schedule_single',
            'hook' => (string) $hookName,
            'args' => $normalizedArgs,
        ];

        return true;
    }
}

if (!function_exists('wp_clear_scheduled_hook')) {
    /**
     * @param mixed $args
     */
    function wp_clear_scheduled_hook($hookName, $args = []): int
    {
        $hookName = (string) $hookName;
        $events = isset($GLOBALS['shieldx_test_cron_events']) && is_array($GLOBALS['shieldx_test_cron_events'])
            ? $GLOBALS['shieldx_test_cron_events']
            : [];
        $cleared = 0;

        if (func_num_args() < 2) {
            foreach ($events as $key => $event) {
                if (is_array($event) && (string) ($event['hook'] ?? '') === $hookName) {
                    unset($events[$key]);
                    $cleared++;
                }
            }
        } else {
            $key = shieldx_test_cron_key($hookName, $args);
            if (isset($events[$key])) {
                unset($events[$key]);
                $cleared = 1;
            }
        }

        $GLOBALS['shieldx_test_cron_events'] = $events;
        $GLOBALS['shieldx_test_cron_mutations'][] = [
            'operation' => 'clear',
            'hook' => $hookName,
            'args' => array_values((array) $args),
            'cleared' => $cleared,
        ];

        return $cleared;
    }
}

if (!function_exists('deactivate_plugins')) {
    function deactivate_plugins($plugins, $silent = false, $networkWide = null): void
    {
        $GLOBALS['shieldx_test_deactivated_plugins'][] = [
            'plugins' => array_values((array) $plugins),
            'silent' => (bool) $silent,
            'network_wide' => $networkWide,
        ];
    }
}

if (!function_exists('wp_mkdir_p')) {
    function wp_mkdir_p($target): bool
    {
        if (isset($GLOBALS['shieldx_test_wp_mkdir_p_callback']) && is_callable($GLOBALS['shieldx_test_wp_mkdir_p_callback'])) {
            return (bool) $GLOBALS['shieldx_test_wp_mkdir_p_callback']((string) $target);
        }

        // Like WordPress: another process may create the folder at the same moment.
        return is_dir($target) || @mkdir((string) $target, 0755, true) || is_dir($target);
    }
}

if (!function_exists('wp_is_writable')) {
    function wp_is_writable($path): bool
    {
        return is_writable($path);
    }
}

if (!class_exists('ShieldX_Test_Filesystem')) {
    final class ShieldX_Test_Filesystem
    {
        public function get_contents($path)
        {
            return file_get_contents((string) $path);
        }

        public function mkdir($path, $mode = false): bool
        {
            return mkdir((string) $path, $mode ?: 0755);
        }

        public function chmod($path, $mode, $recursive = false): bool
        {
            unset($recursive);

            return chmod((string) $path, (int) $mode);
        }

        public function put_contents($path, $contents, $mode = false): bool
        {
            $directory = dirname((string) $path);
            if ($directory !== '' && !is_dir($directory)) {
                mkdir($directory, 0755, true);
            }

            $written = file_put_contents((string) $path, (string) $contents, LOCK_EX);
            if ($written === false) {
                return false;
            }

            if (is_int($mode) && $mode > 0) {
                chmod((string) $path, $mode);
            }

            return true;
        }

        public function copy($source, $destination, $overwrite = false, $mode = false): bool
        {
            if (!$overwrite && file_exists((string) $destination)) {
                return false;
            }

            $directory = dirname((string) $destination);
            if ($directory !== '' && !is_dir($directory)) {
                mkdir($directory, 0755, true);
            }

            $ok = copy((string) $source, (string) $destination);
            if ($ok && is_int($mode) && $mode > 0) {
                chmod((string) $destination, $mode);
            }

            return $ok;
        }

        public function delete($path, $recursive = false, $type = false): bool
        {
            unset($recursive);
            if (!file_exists((string) $path) && !is_link((string) $path)) {
                return true;
            }

            return $type === 'd' ? rmdir((string) $path) : unlink((string) $path);
        }

        public function move($source, $destination, $overwrite = false): bool
        {
            if (!$overwrite && file_exists((string) $destination)) {
                return false;
            }

            return rename((string) $source, (string) $destination);
        }
    }
}

if (!class_exists('WP_Filesystem_Direct')) {
    class_alias(ShieldX_Test_Filesystem::class, 'WP_Filesystem_Direct');
}

if (!function_exists('WP_Filesystem')) {
    function WP_Filesystem($args = false, $context = false, $allowRelaxedFileOwnership = false): bool
    {
        unset($args, $context, $allowRelaxedFileOwnership);
        $GLOBALS['wp_filesystem'] = new ShieldX_Test_Filesystem();

        return true;
    }
}

if (!class_exists('WP_Error')) {
    class WP_Error
    {
        /** @var string */
        private $code;

        /** @var string */
        private $message;

        /** @var array<string,string> */
        private $more = [];

        public function __construct($code = '', $message = '', $data = '')
        {
            unset($data);
            $this->code = (string) $code;
            $this->message = (string) $message;
        }

        public function get_error_code(): string
        {
            return $this->code;
        }

        public function get_error_message(): string
        {
            return $this->message;
        }

        /** @return array<int,string> */
        public function get_error_codes(): array
        {
            return array_merge($this->code !== '' ? [$this->code] : [], array_keys($this->more));
        }

        /** @return array<int,string> */
        public function get_error_messages($code = ''): array
        {
            return $code === '' || $code === $this->code ? [$this->message] : [$this->more[$code]];
        }

        public function get_error_data($code = '')
        {
            unset($code);

            return null;
        }

        public function add($code, $message, $data = ''): void
        {
            unset($data);
            $this->more[(string) $code] = (string) $message;
        }
    }
}

if (!function_exists('is_wp_error')) {
    function is_wp_error($thing): bool
    {
        return $thing instanceof WP_Error;
    }
}

if (!function_exists('wp_remote_retrieve_response_code')) {
    /** @param mixed $response */
    function wp_remote_retrieve_response_code($response): int
    {
        return is_array($response) ? (int) ($response['response']['code'] ?? 0) : 0;
    }
}

if (!function_exists('wp_remote_retrieve_body')) {
    /** @param mixed $response */
    function wp_remote_retrieve_body($response): string
    {
        return is_array($response) ? (string) ($response['body'] ?? '') : '';
    }
}

if (!defined('PCLZIP_ATT_FILE_NAME')) {
    define('PCLZIP_ATT_FILE_NAME', 79001);
}
if (!defined('PCLZIP_ATT_FILE_NEW_FULL_NAME')) {
    define('PCLZIP_ATT_FILE_NEW_FULL_NAME', 79003);
}

if (!class_exists('PclZip')) {
    class PclZip
    {
        /** @var string */
        private $path;

        /** @var string */
        private $error = '';

        public function __construct($path)
        {
            $this->path = (string) $path;
        }

        public function create($file)
        {
            if (!class_exists('ZipArchive')) {
                $this->error = 'ZipArchive is unavailable in the test runtime.';

                return 0;
            }

            $source = $file[0][PCLZIP_ATT_FILE_NAME] ?? '';
            $name = $file[0][PCLZIP_ATT_FILE_NEW_FULL_NAME] ?? basename($source);

            $zip = new ZipArchive();
            if ($zip->open($this->path, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
                $this->error = 'Could not open ZIP archive.';

                return 0;
            }

            if (!$zip->addFile($source, $name)) {
                $zip->close();
                $this->error = 'Could not add file to ZIP archive.';

                return 0;
            }

            if (!$zip->close()) {
                $this->error = 'Could not close ZIP archive.';

                return 0;
            }

            return [['filename' => $name]];
        }

        public function errorInfo($full = false): string
        {
            unset($full);

            return $this->error;
        }
    }
}

if (!function_exists('unzip_file')) {
    function unzip_file($file, $to)
    {
        if (!class_exists('ZipArchive')) {
            return new WP_Error('zip_missing', 'ZipArchive is unavailable in the test runtime.');
        }

        $zip = new ZipArchive();
        if ($zip->open((string) $file) !== true) {
            return new WP_Error('zip_open_failed', 'Could not open ZIP archive.');
        }

        if (!is_dir((string) $to)) {
            mkdir((string) $to, 0755, true);
        }

        $ok = $zip->extractTo((string) $to);
        $zip->close();

        return $ok ? true : new WP_Error('zip_extract_failed', 'Could not extract ZIP archive.');
    }
}

if (!function_exists('wp_parse_url')) {
    function wp_parse_url($url, $component = -1)
    {
        return parse_url((string) $url, $component);
    }
}

if (!function_exists('wp_rand')) {
    function wp_rand($min = 0, $max = 0)
    {
        if ($max > $min) {
            return random_int((int) $min, (int) $max);
        }

        return random_int(0, PHP_INT_MAX);
    }
}

if (!function_exists('home_url')) {
    function home_url($path = '', $scheme = null): string
    {
        unset($scheme);

        return ($GLOBALS['shieldx_test_home_url'] ?? 'https://example.test') . (string) $path;
    }
}

if (!function_exists('rest_url')) {
    function rest_url($path = '', $scheme = 'rest'): string
    {
        unset($scheme);

        return 'https://example.test/wp-json' . (string) $path;
    }
}

if (!function_exists('admin_url')) {
    function admin_url($path = '', $scheme = 'admin'): string
    {
        unset($scheme);

        return ($GLOBALS['shieldx_test_admin_url'] ?? 'https://example.test/wp-admin/') . ltrim((string) $path, '/');
    }
}

if (!function_exists('get_current_user_id')) {
    function get_current_user_id(): int
    {
        return (int) ($GLOBALS['shieldx_test_current_user_id'] ?? 0);
    }
}

if (!function_exists('wp_get_session_token')) {
    function wp_get_session_token(): string
    {
        return (string) ($GLOBALS['shieldx_test_session_token'] ?? '');
    }
}

if (!function_exists('wp_validate_auth_cookie')) {
    function wp_validate_auth_cookie($cookie = '', $scheme = '')
    {
        return $scheme === 'logged_in' ? ($GLOBALS['shieldx_test_cookie_user'] ?? false) : false;
    }
}

if (!function_exists('is_user_logged_in')) {
    function is_user_logged_in(): bool
    {
        if (array_key_exists('shieldx_test_is_user_logged_in', $GLOBALS)) {
            return !empty($GLOBALS['shieldx_test_is_user_logged_in']);
        }

        return get_current_user_id() > 0;
    }
}

if (!function_exists('sanitize_key')) {
    function sanitize_key($key): string
    {
        return strtolower(preg_replace('/[^a-z0-9_\-]/', '', (string) $key) ?: '');
    }
}
