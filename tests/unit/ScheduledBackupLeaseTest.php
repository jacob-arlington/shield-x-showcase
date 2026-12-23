<?php

declare(strict_types=1);

namespace {
    if (!function_exists('maybe_serialize')) {
        function maybe_serialize($value)
        {
            return is_array($value) ? serialize($value) : $value;
        }
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Maintenance\ScheduledBackupRunner;
    use ShieldX\Maintenance\ScheduledRestorePointRunner;

    final class ScheduledBackupLeaseTest extends TestCase
    {
        public function testBothCronWorkersReclaimExpiredLeasesAndProtectTheNewOwner(): void
        {
            $previous = $GLOBALS['wpdb'] ?? null;
            $GLOBALS['wpdb'] = new class {
                public $options = 'wp_options';
                public $replacement;

                public function prepare($query, ...$args) { return $args; }
                public function query(array $args) {
                    return add_option($args[1], unserialize($args[2], ['allowed_classes' => false])) ? 1 : 0;
                }
                public function update($table, $data, $where) {
                    if ($this->replacement !== null) {
                        update_option($where['option_name'], $this->replacement);
                        $this->replacement = null;
                    }
                    if (serialize(get_option($where['option_name'])) !== $where['option_value']) {
                        return 0;
                    }
                    update_option($where['option_name'], unserialize($data['option_value'], ['allowed_classes' => false]));
                    return 1;
                }
                public function delete($table, $where) {
                    return serialize(get_option($where['option_name'])) === $where['option_value'] && delete_option($where['option_name']);
                }
            };
            try {
                foreach ([ScheduledBackupRunner::class, ScheduledRestorePointRunner::class] as $type) {
                    $reflection = new \ReflectionClass($type);
                    $runner = $reflection->newInstanceWithoutConstructor();
                    $claim = $reflection->getMethod('acquireLock');
                    $release = $reflection->getMethod('releaseOwnedLock');
                    $claim->setAccessible(true);
                    $release->setAccessible(true);
                    $key = $reflection->getConstant('LOCK_KEY');
                    $stale = ['owner' => 'stopped', 'expires' => time() - 3600];
                    update_option($key, $stale);
                    self::assertTrue($claim->invoke($runner));
                    self::assertNotSame('stopped', get_option($key)['owner']);
                    $release->invoke($runner);
                    self::assertFalse(get_option($key));
                    update_option($key, $stale);
                    $fresh = ['owner' => 'other-worker', 'expires' => time() + 3600];
                    $GLOBALS['wpdb']->replacement = $fresh;
                    self::assertFalse($claim->invoke($runner));
                    self::assertSame($fresh, get_option($key));
                    delete_option($key);
                }
            } finally {
                $GLOBALS['wpdb'] = $previous;
            }
        }
    }
}
