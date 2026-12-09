<?php

declare(strict_types=1);

namespace {
    if (!function_exists('maybe_serialize')) {
        function maybe_serialize($value)
        {
            return is_array($value) || is_object($value) ? serialize($value) : $value;
        }
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Maintenance\SetupDatabaseSnapshot;
    use ShieldX\Maintenance\SetupOptionRecorder;
    use ShieldX\Maintenance\SetupScopeJournal;
    use ShieldX\Storage\FileStorage;

    final class SetupOptionRecorderTest extends TestCase
    {
        private $storage;
        private $journal;
        private $database;
        private $db;
        private $id = 'restore-20261121-120000-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

        protected function setUp(): void
        {
            $base = sys_get_temp_dir() . '/shieldx-option-recorder-' . bin2hex(random_bytes(8));
            $this->storage = new FileStorage($base);
            $this->storage->ensure();
            mkdir($base . '/restore-points/' . $this->id, 0700, true);
            $this->db = new SetupOptionRecorderFakeDb();
            $this->db->rows['shieldx_waf_settings'] = ['option_name' => 'shieldx_waf_settings', 'option_value' => serialize(['mode' => 'log_only', 'fixture_unrelated' => 'keep']), 'autoload' => 'no'];
            $this->database = new SetupDatabaseSnapshot($this->db);
            $this->journal = new SetupScopeJournal($this->storage, 'test-secret');
            $components = [];
            foreach ($this->database->captureOptions() as $name => $row) {
                $components['option.' . $name] = ['row' => $row];
            }
            $this->journal->create($this->id, $components, true);
        }

        protected function tearDown(): void
        {
            $this->storage->remove();
        }

        public function testRecordsActualWritesWithoutCapturingOtherOptions(): void
        {
            $recorder = new SetupOptionRecorder($this->database, $this->journal, $this->id);
            $recorder->beforeUpdate('unrelated', 'one', 'two');
            $recorder->afterWrite('unrelated');
            $old = ['mode' => 'log_only', 'fixture_unrelated' => 'keep'];
            $new = ['mode' => 'enforce', 'fixture_unrelated' => 'keep'];
            $recorder->beforeUpdate('shieldx_waf_settings', $old, $new);
            $started = $this->journal->read($this->id)['components']['option.shieldx_waf_settings'];
            self::assertSame('attempted', $started['status']);
            self::assertStringNotContainsString('fixture_unrelated', serialize($started));
            self::assertSame([['settings', 'mode']], array_column($started['option_scope']['fields'], 'path'));
            $this->db->rows['shieldx_waf_settings']['option_value'] = serialize($new);
            $this->db->rows['shieldx_waf_settings']['autoload'] = 'yes';
            $recorder->afterWrite('shieldx_waf_settings');

            $component = $this->journal->read($this->id)['components']['option.shieldx_waf_settings'];
            self::assertSame('completed', $component['status']);
            $scope = $component['option_scope'];
            self::assertSame(['exists' => true, 'value' => 'log_only'], $scope['fields'][0]['before']);
            self::assertSame(['exists' => true, 'value' => 'enforce'], $scope['fields'][0]['after']);
            self::assertSame(['before' => 'no', 'after' => 'yes'], $scope['autoload']);
        }

        public function testRejectsOptionChangedAfterSnapshot(): void
        {
            $recorder = new SetupOptionRecorder($this->database, $this->journal, $this->id);
            $this->db->rows['shieldx_waf_settings']['option_value'] = 'someone else';
            $this->expectException(\RuntimeException::class);
            $recorder->beforeUpdate('shieldx_waf_settings', 'someone else', 'new');
        }

        public function testRecordsAutoloadOnlyChanges(): void
        {
            $recorder = new SetupOptionRecorder($this->database, $this->journal, $this->id);
            $recorder->recordAutoload('begin', 'shieldx_waf_settings');
            $this->db->rows['shieldx_waf_settings']['autoload'] = 'on';
            $recorder->recordAutoload('complete', 'shieldx_waf_settings');
            $component = $this->journal->read($this->id)['components']['option.shieldx_waf_settings'];
            self::assertSame([], $component['option_scope']['fields']);
            self::assertSame(['before' => 'no', 'after' => 'on'], $component['option_scope']['autoload']);
        }

        public function testInterruptedSecondWriteKeepsTheFirstFieldDiff(): void
        {
            $name = 'shieldx_waf_settings';
            $recorder = new SetupOptionRecorder($this->database, $this->journal, $this->id);
            $old = ['mode' => 'log_only', 'fixture_unrelated' => 'keep'];
            $changed = ['mode' => 'enforce', 'fixture_unrelated' => 'keep'];
            $recorder->beforeUpdate($name, $old, $changed);
            $this->db->rows[$name]['option_value'] = serialize($changed);
            $recorder->afterWrite($name);

            $first = $this->journal->read($this->id)['components']['option.' . $name];
            $recorder->beforeUpdate($name, $changed, $changed + ['additional' => true]);
            $this->journal->reconcileAttempt($this->id, 'option.' . $name, ['row' => $this->database->captureOptions([$name])[$name]]);
            self::assertSame($first, $this->journal->read($this->id)['components']['option.' . $name]);
        }

        public function testInterruptedWriteCannotBeSealed(): void
        {
            $recorder = new SetupOptionRecorder($this->database, $this->journal, $this->id);
            $recorder->beforeDelete('shieldx_waf_settings');
            self::assertSame('attempted', $this->journal->read($this->id)['components']['option.shieldx_waf_settings']['status']);
            $this->expectException(\RuntimeException::class);
            $this->journal->seal($this->id);
        }
    }

    final class SetupOptionRecorderFakeDb
    {
        public $prefix = 'wp_';
        public $options = 'wp_options';
        public $last_error = '';
        public $rows = [];

        public function prepare(string $sql, ...$args): string
        {
            return $sql;
        }

        public function get_results(string $sql, $format): array
        {
            return array_values($this->rows);
        }
    }
}
