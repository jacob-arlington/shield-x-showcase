<?php

declare(strict_types=1);

namespace ShieldX\Security {
    function maybe_serialize($value) { return serialize($value); }
    function maybe_unserialize($value) { return unserialize($value, ['allowed_classes' => false]); }
    function sanitize_option($name, $value) { return $value; }
}

namespace ShieldX\Tests {
    use ShieldX\Security\WafSettings;

    final class ReputationFeedDatabase
    {
        public $options = 'wp_options';
        public $beforeSecondRead;
        public $beforeWrite;
        private $reads = 0;

        public function prepare(string $sql, ...$values): array
        {
            return $values;
        }

        public function get_row(array $values, string $format): array
        {
            if (++$this->reads === 2 && $this->beforeSecondRead) {
                ($this->beforeSecondRead)();
            }
            return ['option_name' => $values[1], 'option_value' => serialize(get_option($values[1])), 'autoload' => 'yes'];
        }

        public function query(array $values): int
        {
            if ($this->beforeWrite) {
                ($this->beforeWrite)();
            }
            if ($values[2] !== WafSettings::OPTION_NAME || $values[4] !== serialize(get_option($values[2]))) {
                return 0;
            }
            update_option($values[2], unserialize($values[1], ['allowed_classes' => false]));
            return 1;
        }
    }
}
