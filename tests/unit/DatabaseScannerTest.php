<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Scanner\DatabaseScanner;
use ShieldX\Scanner\ProgressiveDatabaseScanner;

final class DatabaseScannerTest extends TestCase
{
    protected function setUp(): void
    {
        $GLOBALS['shieldx_test_options'] = [
            'wp_user_roles' => [
                'administrator' => ['capabilities' => ['manage_options' => true]],
                'custom' => ['capabilities' => ['edit_users' => true]],
            ],
        ];
    }

    public function testBaselineDetectsCredentialPluginAndIndependentUrlChanges(): void
    {
        $db = new DatabaseScannerFakeWpdb();
        $db->adminRows = [['ID' => 4, 'capabilities' => serialize(['custom' => true]), 'user_email' => 'sample@example.test', 'user_login' => 'owner', 'user_pass' => 'first']];
        $db->optionRows = [
            ['option_name' => 'active_plugins', 'option_value' => serialize([])],
            ['option_name' => 'home', 'option_value' => 'https://public.test'],
            ['option_name' => 'siteurl', 'option_value' => 'https://admin.test'],
        ];
        $scanner = new DatabaseScanner($db, [4]);
        $scanner->scan();
        $db->adminRows[0]['user_pass'] = 'changed';
        $db->optionRows[0]['option_value'] = serialize(['example/example.php']);
        $db->optionRows[2]['option_value'] .= '/changed';
        $ids = array_column($scanner->scan()['issues'], 'rule_id');
        self::assertContains('SX-DB-USER-003', $ids);
        self::assertContains('SX-DB-PLUGIN-001', $ids);
        self::assertContains('SX-DB-REDIRECT-002', $ids);
    }

    public function testDatabaseScannerDetectsStoredThreats(): void
    {
        add_option('shieldx_db_signal_siteurl', hash_hmac('sha256', 'https://original.test', wp_salt('auth')));
        $cron = serialize([
            time() => [
                'evil_backdoor_hook' => [
                    [
                        'args' => [
                            'url' => 'https://evil.test/payload.php',
                            'code' => 'base64_decode("x")',
                        ],
                    ],
                ],
            ],
        ]);
        $wpdb = new DatabaseScannerFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'widget_text', 'option_value' => '<script>eval(atob("x"))</script>', 'autoload' => 'yes'],
            ['option_name' => 'bloated_cache', 'option_value' => str_repeat('A', 250000), 'autoload' => 'yes'],
            ['option_name' => 'cron', 'option_value' => $cron, 'autoload' => 'yes'],
            ['option_name' => 'siteurl', 'option_value' => 'https://evil.test', 'autoload' => 'yes'],
        ];
        $wpdb->postRows = [
            ['ID' => 7, 'post_type' => 'page', 'post_title' => 'Home', 'post_content' => '<meta http-equiv="refresh" content="0;url=https://evil.test">', 'post_excerpt' => ''],
        ];
        $wpdb->postMetaRows = [
            ['meta_id' => 20, 'post_id' => 7, 'meta_key' => '_builder_data', 'meta_value' => '<script src="https://evil.xyz/gate"></script>'],
        ];
        $wpdb->commentRows = [
            ['comment_ID' => 30, 'comment_post_ID' => 7, 'comment_author' => 'Visitor', 'comment_author_url' => 'https://evil.test/dropper.php', 'comment_content' => 'Nice post'],
        ];
        $wpdb->adminRows = [
            ['ID' => 1, 'user_login' => 'owner', 'user_email' => 'owner@example.com', 'user_registered' => '2026-01-01 00:00:00', 'capabilities' => serialize(['administrator' => true])],
            ['ID' => 2, 'user_login' => 'admin2', 'user_email' => '', 'user_registered' => '2026-06-01 00:00:00', 'capabilities' => serialize(['administrator' => true])],
        ];

        $result = (new DatabaseScanner($wpdb, [1], 'https://example.com/'))->scan();
        $ruleIds = array_column($result['issues'], 'rule_id');

        self::assertGreaterThan(0, $result['items_scanned']);
        self::assertContains('SX-DB-SCRIPT-001', $ruleIds);
        self::assertContains('SX-DB-OPTION-001', $ruleIds);
        self::assertContains('SX-DB-CRON-001', $ruleIds);
        self::assertContains('SX-DB-REDIRECT-002', $ruleIds);
        self::assertContains('SX-DB-REDIRECT-003', $ruleIds);
        self::assertContains('SX-DB-SCRIPT-003', $ruleIds);
        self::assertContains('SX-DB-REDIRECT-005', $ruleIds);
        self::assertContains('SX-DB-USER-001', $ruleIds);
        self::assertContains('SX-DB-USER-002', $ruleIds);
        foreach ($result['issues'] as $issue) {
            self::assertStringNotContainsString('<script>', (string) ($issue['evidence'] ?? ''));
            self::assertStringNotContainsString('base64_decode', (string) ($issue['evidence'] ?? ''));
        }
    }

    public function testAdminUserEvidenceHashesLoginAndEmail(): void
    {
        $wpdb = new DatabaseScannerFakeWpdb();
        $wpdb->adminRows = [
            ['ID' => 2, 'user_login' => 'admin2', 'user_email' => 'admin2@example.com', 'user_registered' => '2026-06-01 00:00:00', 'capabilities' => serialize(['administrator' => true])],
        ];

        $result = (new DatabaseScanner($wpdb, [1], 'https://example.com/'))->scan();
        $evidence = implode("\n", array_map(static function (array $issue): string {
            return (string) ($issue['evidence'] ?? '');
        }, $result['issues']));

        self::assertStringContainsString('login_sha256=', $evidence);
        self::assertStringContainsString('email_sha256=', $evidence);
        self::assertStringNotContainsString('admin2@example.com', $evidence);
        self::assertStringNotContainsString('login=admin2', $evidence);
    }

    public function testCleanDatabaseRowsDoNotCreateIssues(): void
    {
        $wpdb = new DatabaseScannerFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'siteurl', 'option_value' => 'https://example.com', 'autoload' => 'yes'],
            ['option_name' => 'home', 'option_value' => 'https://example.com', 'autoload' => 'yes'],
            ['option_name' => 'cron', 'option_value' => serialize([time() => ['wp_version_check' => [[]]]]), 'autoload' => 'yes'],
            ['option_name' => 'cron_safe_random', 'option_value' => serialize([time() => ['cron_deadbeefdead' => [['args' => []]]]]), 'autoload' => 'yes'],
        ];
        $wpdb->postRows = [
            ['ID' => 5, 'post_type' => 'post', 'post_title' => 'Hello', 'post_content' => '<p>Hello world</p>', 'post_excerpt' => ''],
        ];
        $wpdb->postMetaRows = [
            ['meta_id' => 11, 'post_id' => 5, 'meta_key' => '_subtitle', 'meta_value' => 'Plain metadata'],
        ];
        $wpdb->commentRows = [
            ['comment_ID' => 12, 'comment_post_ID' => 5, 'comment_author' => 'Reader', 'comment_author_url' => 'https://example.com', 'comment_content' => 'Looks good'],
        ];
        $wpdb->adminRows = [
            ['ID' => 1, 'user_login' => 'owner', 'user_email' => 'owner@example.com', 'user_registered' => '2026-01-01 00:00:00', 'capabilities' => serialize(['administrator' => true])],
        ];

        $result = (new DatabaseScanner($wpdb, [1], 'https://example.com/'))->scan();

        self::assertSame([], $result['issues']);
        self::assertGreaterThanOrEqual(5, $result['items_scanned']);
    }

    public function testTrustedIframeEmbedDoesNotCreateHighScriptFinding(): void
    {
        $wpdb = new DatabaseScannerFakeWpdb();
        $wpdb->postRows = [
            ['ID' => 9, 'post_type' => 'post', 'post_title' => 'Video', 'post_content' => '<iframe src="https://www.youtube.com/embed/abc123"></iframe>', 'post_excerpt' => ''],
        ];

        $result = (new DatabaseScanner($wpdb, [1], 'https://example.com/'))->scan();

        self::assertNotContains('SX-DB-SCRIPT-002', array_column($result['issues'], 'rule_id'));
    }

    public function testScanPathsCanRecheckCronOptionAndItsHooks(): void
    {
        $wpdb = new DatabaseScannerFakeWpdb();
        $wpdb->optionRows = [
            [
                'option_name' => 'cron',
                'option_value' => serialize([
                    1234567890 => [
                        'shieldx_demo_payload_backdoor' => [['args' => ['code' => 'base64_decode("x")']]],
                        'wp_version_check' => [['args' => []]],
                    ],
                ]),
                'autoload' => 'yes',
            ],
        ];

        $result = (new DatabaseScanner($wpdb, [1], 'https://example.com/'))->scanPaths(['db:options:cron']);

        self::assertContains('db:options:cron', $result['inspected_paths']);
        self::assertContains('db:cron:shieldx_demo_payload_backdoor', $result['inspected_paths']);
        self::assertContains('SX-DB-CODE-001', array_column($result['issues'], 'rule_id'));
        self::assertContains('SX-DB-CRON-001', array_column($result['issues'], 'rule_id'));
    }

    public function testCronFindingsIncludeEventSignatureWhenAvailable(): void
    {
        $args = ['code' => 'base64_decode("x")'];
        $signature = md5(serialize($args));
        $wpdb = new DatabaseScannerFakeWpdb();
        $wpdb->optionRows = [
            [
                'option_name' => 'cron',
                'option_value' => serialize([
                    1234567890 => [
                        'vendor_sync' => [
                            $signature => ['schedule' => 'hourly', 'args' => $args],
                        ],
                    ],
                ]),
                'autoload' => 'yes',
            ],
        ];

        $result = (new DatabaseScanner($wpdb, [1], 'https://example.com/'))->scanPaths(['db:options:cron']);

        self::assertContains('db:cron:vendor_sync', $result['inspected_paths']);
        self::assertContains('db:cron:vendor_sync:' . $signature, $result['inspected_paths']);
        self::assertContains('db:cron:vendor_sync:' . $signature, array_column($result['issues'], 'affected_path'));
    }

    public function testScanPathsDoesNotClaimUninspectedRequestedPath(): void
    {
        $wpdb = new DatabaseScannerFakeWpdb();

        $result = (new DatabaseScanner($wpdb, [1], 'https://example.com/'))->scanPaths(['db:options:missing_payload']);

        self::assertSame([], $result['inspected_paths']);
        self::assertSame([], $result['issues']);
    }

    public function testDatabaseScannerDoesNotInstantiateSerializedOptionObjects(): void
    {
        DatabaseScannerWakeupProbe::$wakeups = 0;

        $wpdb = new DatabaseScannerFakeWpdb();
        $wpdb->optionRows = [
            ['option_name' => 'cron', 'option_value' => serialize(new DatabaseScannerWakeupProbe()), 'autoload' => 'yes'],
        ];

        (new DatabaseScanner($wpdb, [1], 'https://example.com/'))->scan();

        self::assertSame(0, DatabaseScannerWakeupProbe::$wakeups);
    }

    public function testOptionScannerUsesIndexFriendlyOptionNamePredicates(): void
    {
        $wpdb = new DatabaseScannerFakeWpdb();

        (new DatabaseScanner($wpdb, [1], 'https://example.com/'))->scan();

        self::assertStringNotContainsString("LIKE '%redirect%'", $wpdb->optionSql);
        self::assertStringNotContainsString("LIKE '%insert%'", $wpdb->optionSql);
        self::assertStringNotContainsString('LEFT(option_value, 262144) AS option_value', $wpdb->optionSql);
        self::assertStringContainsString('ORDER BY option_name ASC', $wpdb->optionSql);
        self::assertStringContainsString('LIMIT 250', $wpdb->optionSql);
        self::assertStringContainsString("option_name LIKE 'redirect%'", $wpdb->optionSql);
        self::assertStringContainsString("option_name LIKE 'insert%'", $wpdb->optionSql);
    }

    public function testQuickAndDeepScannersFindPayloadBeyondFormerOptionLimit(): void
    {
        $wpdb = new DatabaseScannerFakeWpdb();
        for ($index = 1; $index <= 850; $index++) {
            $wpdb->optionRows[] = [
                'option_name' => sprintf('deep_option_%04d', $index),
                'option_value' => $index === 850 ? '<script>eval(atob("late"))</script>' : 'clean',
                'autoload' => 'no',
            ];
        }

        $scanner = new DatabaseScanner($wpdb, [1], 'https://example.com/');
        $quick = $scanner->scan();
        self::assertContains('SX-DB-SCRIPT-001', array_column($quick['issues'], 'rule_id'));
        self::assertGreaterThanOrEqual(850, $quick['items_scanned']);

        $engine = new ProgressiveDatabaseScanner($scanner);
        $state = $engine->start();
        $steps = 0;
        while ((string) ($state['status'] ?? '') === 'running' && $steps < 50) {
            $step = $engine->step($state, 125);
            $state = json_decode((string) json_encode($step['state']), true);
            $steps++;
        }

        $result = $engine->result($state);
        self::assertSame('completed', $result['status']);
        self::assertGreaterThanOrEqual(850, $result['items_scanned']);
        self::assertContains('SX-DB-SCRIPT-001', array_column($result['issues'], 'rule_id'));
        self::assertGreaterThan(1, $steps);
    }

    public function testDeepScannerKeepsErrorAndCancelState(): void
    {
        $wpdb = new DatabaseScannerFakeWpdb();
        $scanner = new DatabaseScanner($wpdb, [1], 'https://example.com/');
        $engine = new ProgressiveDatabaseScanner($scanner);

        $cancelled = $engine->cancel($engine->start());
        self::assertSame('cancelled', $engine->status($cancelled)['status']);

        $wpdb->failDeepQueries = true;
        $failed = $engine->step($engine->start());
        self::assertSame('failed', $failed['state']['status']);
        self::assertSame('Deep database scan query failed.', $failed['state']['error']);
    }
}

final class DatabaseScannerFakeWpdb
{
    /** @var string */
    public $last_error = '';

    /** @var bool */
    public $failDeepQueries = false;

    /** @var string */
    public $prefix = 'wp_';

    /** @var string */
    public $options = 'wp_options';

    /** @var string */
    public $posts = 'wp_posts';

    /** @var string */
    public $postmeta = 'wp_postmeta';

    /** @var string */
    public $comments = 'wp_comments';

    /** @var string */
    public $users = 'wp_users';

    /** @var string */
    public $usermeta = 'wp_usermeta';

    /** @var array<int,array<string,mixed>> */
    public $optionRows = [];

    /** @var array<int,array<string,mixed>> */
    public $postRows = [];

    /** @var array<int,array<string,mixed>> */
    public $postMetaRows = [];

    /** @var array<int,array<string,mixed>> */
    public $commentRows = [];

    /** @var array<int,array<string,mixed>> */
    public $adminRows = [];

    /** @var string */
    public $optionSql = '';

    /**
     * @return array<int,array<string,mixed>>
     */
    public function get_results(string $sql, $format = null): array
    {
        if (strpos($sql, 'FROM wp_options') !== false) {
            $this->optionSql = $sql;

            if (strpos($sql, 'ORDER BY option_name ASC') !== false) {
                if ($this->failDeepQueries) {
                    $this->last_error = 'forced';

                    return [];
                }

                return $this->deepRows($this->optionRows, 'option_name', $sql, true);
            }

            return array_slice($this->optionRows, 0, $this->queryLimit($sql, count($this->optionRows)));
        }

        if (strpos($sql, 'FROM wp_posts') !== false) {
            if (strpos($sql, 'ORDER BY ID ASC') !== false) {
                return $this->deepRows($this->postRows, 'ID', $sql);
            }

            return $this->postRows;
        }

        if (strpos($sql, 'FROM wp_postmeta') !== false) {
            if (strpos($sql, 'ORDER BY meta_id ASC') !== false) {
                return $this->deepRows($this->postMetaRows, 'meta_id', $sql);
            }

            return $this->postMetaRows;
        }

        if (strpos($sql, 'FROM wp_comments') !== false) {
            if (strpos($sql, 'ORDER BY comment_ID ASC') !== false) {
                return $this->deepRows($this->commentRows, 'comment_ID', $sql);
            }

            return $this->commentRows;
        }

        if (strpos($sql, 'FROM wp_users') !== false) {
            if (strpos($sql, 'ORDER BY u.ID ASC') !== false) {
                return $this->deepRows($this->adminRows, 'ID', $sql);
            }

            return $this->adminRows;
        }

        return [];
    }

    public function prepare(string $sql, ...$args): string
    {
        foreach ($args as $arg) {
            $value = "'" . str_replace("'", "''", (string) $arg) . "'";
            $sql = preg_replace('/%s/', $value, $sql, 1);
        }

        return is_string($sql) ? $sql : '';
    }

    /**
     * @param array<int,array<string,mixed>> $rows
     * @return array<int,array<string,mixed>>
     */
    private function deepRows(array $rows, string $key, string $sql, bool $stringCursor = false): array
    {
        $cursor = $stringCursor ? '' : 0;
        $pattern = $stringCursor
            ? "/option_name > '([^']*)'/"
            : '/(?:u\.)?' . preg_quote($key, '/') . " > '?(\\d+)'?/";
        if (preg_match($pattern, $sql, $matches) === 1) {
            $cursor = $stringCursor ? (string) $matches[1] : (int) $matches[1];
        }

        $rows = array_values(array_filter($rows, static function (array $row) use ($key, $cursor, $stringCursor): bool {
            return $stringCursor
                ? strcmp((string) ($row[$key] ?? ''), (string) $cursor) > 0
                : (int) ($row[$key] ?? 0) > (int) $cursor;
        }));
        usort($rows, static function (array $left, array $right) use ($key, $stringCursor): int {
            return $stringCursor
                ? strcmp((string) ($left[$key] ?? ''), (string) ($right[$key] ?? ''))
                : (int) ($left[$key] ?? 0) <=> (int) ($right[$key] ?? 0);
        });

        return array_slice($rows, 0, $this->queryLimit($sql, count($rows)));
    }

    private function queryLimit(string $sql, int $fallback): int
    {
        return preg_match('/LIMIT\s+(\d+)/i', $sql, $matches) === 1 ? (int) $matches[1] : $fallback;
    }
}

final class DatabaseScannerWakeupProbe
{
    /** @var int */
    public static $wakeups = 0;

    public function __wakeup(): void
    {
        self::$wakeups++;
    }
}
