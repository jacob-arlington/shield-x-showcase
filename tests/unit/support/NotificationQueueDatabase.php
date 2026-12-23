<?php

declare(strict_types=1);

namespace {
    if (!function_exists('maybe_serialize')) {
        function maybe_serialize($value) { return is_array($value) ? serialize($value) : $value; }
    }
    if (!function_exists('maybe_unserialize')) {
        function maybe_unserialize($value) { return unserialize($value, ['allowed_classes' => false]); }
    }
}

namespace ShieldX\Tests {
    final class NotificationQueueDatabase
    {
        public $options = 'wp_options';
        public $last_error = '';
        public $beforeWrite;
        public $uncachedOptions = [];

        public function prepare($sql, ...$args): array
        {
            return [$sql, $args];
        }

        public function get_var($statement)
        {
            $value = $this->uncachedOptions[$statement[1][1]] ?? get_option($statement[1][1], null);
            return $value === null ? null : maybe_serialize($value);
        }

        public function query($statement): int
        {
            if ($this->beforeWrite) {
                $callback = $this->beforeWrite;
                $this->beforeWrite = null;
                $callback();
            }
            [$sql, $args] = $statement;
            if (strpos($sql, 'DELETE FROM') === 0) {
                [, $key, $expected] = $args;
                return (string) maybe_serialize(get_option($key, '')) === $expected && delete_option($key) ? 1 : 0;
            }
            if (strpos($sql, 'INSERT IGNORE') === 0) {
                [, $key, $new] = $args;
                $expected = null;
            } else {
                [, $new, $key, $expected] = $args;
            }
            $current = get_option($key, null);
            if (($current === null ? null : maybe_serialize($current)) !== $expected) {
                return 0;
            }
            update_option($key, maybe_unserialize($new), false);
            return 1;
        }
    }
}
