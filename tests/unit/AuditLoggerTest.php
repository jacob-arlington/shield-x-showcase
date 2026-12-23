<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\AuditLogger;
use ShieldX\Security\IncidentTimeline;
use ShieldX\Storage\FileStorage;

final class AuditLoggerTest extends TestCase
{
    /** @var string */
    private $baseDir;

    protected function setUp(): void
    {
        FileStorage::clearRuntimeCache();
        $this->baseDir = sys_get_temp_dir() . '/shieldx-audit-test-' . bin2hex(random_bytes(6));
        $GLOBALS['shieldx_test_actions'] = [];
    }

    protected function tearDown(): void
    {
        (new FileStorage($this->baseDir))->remove();
        FileStorage::clearRuntimeCache();
        $GLOBALS['shieldx_test_actions'] = [];
    }

    public function testAuditWritesAreBufferedUntilFlushButActionFiresImmediately(): void
    {
        $storage = new FileStorage($this->baseDir);
        $logger = new AuditLogger($storage);

        $logger->warning('waf.match', ['ip' => '203.0.113.10']);

        self::assertFileDoesNotExist($storage->logFile());
        self::assertSame('shieldx_audit_event', $GLOBALS['shieldx_test_actions'][0]['hook']);
        self::assertSame('waf.match', $GLOBALS['shieldx_test_actions'][0]['args'][1]);

        $logger->flush();

        $contents = (string) file_get_contents($storage->logFile());
        self::assertStringContainsString('"event":"waf.match"', $contents);
        self::assertStringContainsString('"203.0.113.10"', $contents);
    }

    public function testCriticalEventsPreserveCriticalSeverity(): void
    {
        $storage = new FileStorage($this->baseDir);
        $logger = new AuditLogger($storage);

        $logger->critical('pulse.website_down', ['path' => '/']);
        $logger->flush();

        self::assertSame('critical', $GLOBALS['shieldx_test_actions'][0]['args'][0] ?? null);
        self::assertStringContainsString('"severity":"critical"', (string) file_get_contents($storage->logFile()));
    }

    public function testAuditRecordsRedactSensitiveContextBeforeHooksAndDiskWrites(): void
    {
        $storage = new FileStorage($this->baseDir);
        $logger = new AuditLogger($storage);

        $logger->warning('license.check', [
            'license_key' => 'SX-SECRET-1234',
            'recovery_email' => 'owner@example.test',
            'headers' => [
                'Authorization' => 'Bearer abc.def.ghi',
            ],
            'message' => 'token=plain-secret safe=visible',
        ]);
        $logger->flush();

        $hookContext = $GLOBALS['shieldx_test_actions'][0]['args'][2] ?? [];
        $hookRecord = $GLOBALS['shieldx_test_actions'][0]['args'][3] ?? [];
        self::assertIsArray($hookContext);
        self::assertIsArray($hookRecord);
        self::assertSame('[redacted]', $hookContext['license_key'] ?? '');
        self::assertSame('[redacted]', $hookContext['recovery_email'] ?? '');
        self::assertSame('[redacted]', $hookContext['headers']['Authorization'] ?? '');
        self::assertSame('token=[redacted] safe=visible', $hookContext['message'] ?? '');
        self::assertSame($hookContext, $hookRecord['context'] ?? null);

        $contents = (string) file_get_contents($storage->logFile());
        self::assertStringNotContainsString('SX-SECRET-1234', $contents);
        self::assertStringNotContainsString('owner@example.test', $contents);
        self::assertStringNotContainsString('Bearer abc.def.ghi', $contents);
        self::assertStringContainsString('token=[redacted] safe=visible', $contents);
    }

    public function testAuditRecordsMaskCredentialParametersInUris(): void
    {
        $storage = new FileStorage($this->baseDir);
        $logger = new AuditLogger($storage);

        $logger->warning('waf.match', [
            'uri' => '/wp-login.php?action=rp&key=XYZ&code=ABC&signature=SIG&session_id=SID&jwt=JWT&auth=AUTH&state=STATE',
        ]);
        $logger->flush();

        $contents = (string) file_get_contents($storage->logFile());
        foreach (['XYZ', 'ABC', 'SIG', 'SID', 'JWT', 'AUTH', 'STATE'] as $secret) {
            self::assertStringNotContainsString($secret, $contents);
        }
        self::assertStringContainsString('key=[redacted]', $contents);
        self::assertStringContainsString('code=[redacted]', $contents);
    }

    /** Issue 1270: WooCommerce, recovery, sign-in and nonce values must not reach the log. */
    public function testAuditRecordsMaskPrefixedCredentialParametersAndKeepOrdinaryOnes(): void
    {
        $storage = new FileStorage($this->baseDir);
        $logger = new AuditLogger($storage);
        $names = ['consumer_key', 'consumer_secret', 'shieldx_recovery_token', 'shieldx_magic_token', '_wpnonce', 'access_token', 'user_pass', 'token', 'api_key', 'authorization', 'x_authorization', 'authorisation'];
        foreach ($names as $index => $name) {
            $logger->warning('waf.match', ['uri' => '/x?page=2&' . $name . '=LEAK' . $index . '&tab=main', 'note' => $name . '=LEAK' . $index]);
        }
        $ordinary = ['author=7', 'author_name=anna', 'post_author=3', 'keyword=shoes', 'orderby=date', 'post_status=publish', 'postcode=1011AB', 'monkey=yes'];
        $logger->info('waf.match', ['uri' => '/shop?' . implode('&', $ordinary)]);
        $logger->flush();

        $contents = str_replace('\\/', '/', (string) file_get_contents($storage->logFile()));
        self::assertStringNotContainsString('LEAK', $contents);
        foreach ($names as $name) {
            self::assertStringContainsString($name . '=[redacted]', $contents);
        }
        foreach (array_merge($ordinary, ['page=2', 'tab=main']) as $kept) {
            self::assertStringContainsString($kept, $contents);
        }
    }

    public function testAuditRedactionKeepsOrdinaryMetaKeysAndMasksCredentialMetaKeysEverywhere(): void
    {
        $storage = new FileStorage($this->baseDir);
        $logger = new AuditLogger($storage);

        $logger->info('activity.post_meta_updated', [
            'meta_key' => 'twitter_card',
            'changed_fields' => 'custom field: twitter_card',
        ]);
        $logger->warning('activity.post_meta_updated', [
            'meta_key' => 'auth_key',
            'changed_fields' => 'custom field: auth_key',
        ]);
        $logger->flush();

        $contents = (string) file_get_contents($storage->logFile());
        self::assertStringContainsString('twitter_card', $contents);
        self::assertStringNotContainsString('auth_key', $contents);
        self::assertStringContainsString('custom field: [redacted]', $contents);
    }

    public function testAuditFlushSubstitutesInvalidUtf8AndSummarizesWrittenRecord(): void
    {
        $storage = new FileStorage($this->baseDir);
        $wpdb = new AuditLoggerFakeWpdb();
        $logger = new AuditLogger($storage, $wpdb);

        $logger->warning('scan.completed', ['uri' => "/invalid-\xB1\x31"]);
        $logger->flush();

        $record = json_decode(trim((string) file_get_contents($storage->logFile())), true);
        self::assertIsArray($record);
        self::assertSame("/invalid-\u{FFFD}1", $record['context']['uri'] ?? null);
        self::assertCount(1, $wpdb->prepared);
        self::assertSame('scan.completed', $wpdb->prepared[0][2]);
    }

    public function testAuditFlushAggregatesDailyEventSummaries(): void
    {
        $storage = new FileStorage($this->baseDir);
        $wpdb = new AuditLoggerFakeWpdb();
        $logger = new AuditLogger($storage, $wpdb);

        $logger->info('visit.page', ['path' => '/']);
        $logger->info('visit.page', ['path' => '/about']);
        $logger->warning('waf.match', [
            'ip' => '203.0.113.10',
            'action' => 'log',
            'would_block' => true,
            'score' => 60,
            'reason' => 'reputation_user_agent_blocklist',
        ]);
        $logger->flush();

        self::assertCount(6, $wpdb->prepared);
        self::assertSame('wp_shieldx_event_summaries', $wpdb->prepared[0][0]);
        self::assertSame([
            'visit.page',
            'waf.match',
            'waf.hit',
            'waf.action.would_block',
            'waf.severity.critical',
            'waf.category.reputation',
        ], array_column($wpdb->prepared, 2));
        self::assertSame(['info', 'warning', 'warning', 'warning', 'warning', 'warning'], array_column($wpdb->prepared, 3));
        self::assertSame([2, 1, 1, 1, 1, 1], array_column($wpdb->prepared, 4));
    }

    public function testAuditFlushInvalidatesTheDashboardAggregateCache(): void
    {
        $storage = new FileStorage($this->baseDir);
        $wpdb = new AuditLoggerFakeWpdb();
        $cacheKeyMethod = new \ReflectionMethod(IncidentTimeline::class, 'dashboardActivityCacheKey');
        if (PHP_VERSION_ID < 80100) {
            $cacheKeyMethod->setAccessible(true);
        }

        $cacheKey = (string) $cacheKeyMethod->invoke(null, 365, 'wp_shieldx_event_summaries');
        set_transient($cacheKey, ['cached' => true], 300);

        $logger = new AuditLogger($storage, $wpdb);
        $logger->info('visit.page', ['path' => '/']);
        $logger->flush();

        self::assertFalse(get_transient($cacheKey));
    }

    public function testAuditFlushDoesNotDuplicateRuleBlockFollowupsInWafTrendCounters(): void
    {
        $storage = new FileStorage($this->baseDir);
        $wpdb = new AuditLoggerFakeWpdb();
        $logger = new AuditLogger($storage, $wpdb);
        $context = [
            'action' => 'block',
            'reason' => 'rule_match',
            'rules' => ['SX-WAF-TEST'],
            'score' => 60,
        ];

        $logger->warning('waf.match', $context);
        $logger->warning('waf.block', $context);
        $logger->flush();

        self::assertSame([
            'waf.match',
            'waf.hit',
            'waf.action.blocked',
            'waf.severity.critical',
            'waf.category.rule_match',
            'waf.block',
        ], array_column($wpdb->prepared, 2));
    }

    public function testAuditFlushFallsBackWhenIdentifierPlaceholdersAreMissing(): void
    {
        $storage = new FileStorage($this->baseDir);
        $wpdb = new AuditLoggerFakeWpdb();
        $wpdb->supportsIdentifierPlaceholders = false;
        $logger = new AuditLogger($storage, $wpdb);

        $logger->info('activity.user_login', ['user_id' => 5]);
        $logger->flush();

        self::assertSame(['identifier_placeholders'], $wpdb->capabilityChecks);
        self::assertStringContainsString('INSERT INTO `wp_shieldx_event_summaries`', $wpdb->queries[0]);
        self::assertStringNotContainsString('%i', $wpdb->queries[0]);
        self::assertSame('activity.user_login', $wpdb->prepared[0][1]);
    }

    public function testOversizedDailyAuditLogRotatesInsteadOfBeingBlanked(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $file = $storage->logFile();
        $oversizedBytes = 10485760;
        file_put_contents($file, str_repeat('A', $oversizedBytes));

        $logger = new AuditLogger($storage);
        $logger->warning('waf.match', ['ip' => '203.0.113.10']);
        $logger->flush();

        self::assertFileExists($file . '.1');
        self::assertSame($oversizedBytes, filesize($file . '.1'));

        $contents = (string) file_get_contents($file);
        self::assertStringContainsString('"event":"waf.match"', $contents);
        self::assertLessThan(2048, strlen($contents));
    }

    public function testOversizedDailyAuditLogRetainsFiveRotatedGenerations(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $file = $storage->logFile();
        file_put_contents($file, str_repeat('A', 10485760));
        file_put_contents($file . '.1', 'first generation');
        file_put_contents($file . '.4', 'fourth generation');
        file_put_contents($file . '.5', 'oldest generation');

        $logger = new AuditLogger($storage);
        $logger->warning('waf.match', ['ip' => '203.0.113.10']);
        $logger->flush();

        self::assertSame(10485760, filesize($file . '.1'));
        self::assertSame('first generation', file_get_contents($file . '.2'));
        self::assertSame('fourth generation', file_get_contents($file . '.5'));
    }

    public function testOversizedDailyAuditLogRotatesWithoutWordPressFilesystem(): void
    {
        $hadFilesystem = array_key_exists('wp_filesystem', $GLOBALS);
        $originalFilesystem = $GLOBALS['wp_filesystem'] ?? null;
        $GLOBALS['wp_filesystem'] = new \stdClass();

        try {
            $storage = new FileStorage($this->baseDir);
            $storage->ensure();
            $file = $storage->logFile();
            file_put_contents($file, str_repeat('A', 10485760));
            file_put_contents($file . '.1', 'first generation');
            file_put_contents($file . '.4', 'fourth generation');
            file_put_contents($file . '.5', 'oldest generation');

            $logger = new AuditLogger($storage);
            $logger->warning('waf.match', ['ip' => '203.0.113.10']);
            $logger->flush();

            self::assertSame(10485760, filesize($file . '.1'));
            self::assertSame('first generation', file_get_contents($file . '.2'));
            self::assertSame('fourth generation', file_get_contents($file . '.5'));
        } finally {
            if ($hadFilesystem) {
                $GLOBALS['wp_filesystem'] = $originalFilesystem;
            } else {
                unset($GLOBALS['wp_filesystem']);
            }
        }
    }

    public function testFailedGenerationShiftDoesNotPreventActiveLogRotation(): void
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        $file = $storage->logFile();
        file_put_contents($file, str_repeat('A', 10485760));
        file_put_contents($file . '.4', 'fourth generation');
        mkdir($file . '.5');

        $logger = new AuditLogger($storage);
        $logger->warning('waf.match', ['ip' => '203.0.113.10']);
        $logger->flush();

        self::assertFileExists($file . '.1');
        self::assertSame(10485760, filesize($file . '.1'));
        self::assertStringContainsString('"event":"waf.match"', (string) file_get_contents($file));
        self::assertSame(0600, fileperms($file) & 0777);
        self::assertSame(0600, fileperms($file . '.1') & 0777);
        self::assertSame(0600, fileperms(dirname($file) . '/.shieldx-audit.lock') & 0777);
        self::assertSame(0700, fileperms(dirname($file)) & 0777);
    }

    public function testAuditWriteFailureIsRetriedAndReportedAfterStorageRecovers(): void
    {
        $storage = new FileStorage($this->baseDir);
        $wpdb = new AuditLoggerFakeWpdb();
        $logger = new AuditLogger($storage, $wpdb);
        $storage->ensure();
        $file = $storage->logFile();
        mkdir($file);

        $logger->warning('scan.completed', ['scope' => 'files']);
        $logger->flush();

        self::assertSame([], $wpdb->prepared);
        self::assertDirectoryExists($file);

        rmdir($file);
        $logger->flush();

        $contents = (string) file_get_contents($file);
        self::assertStringContainsString('"event":"scan.completed"', $contents);
        self::assertStringContainsString('"event":"audit.write_failed"', $contents);
        self::assertCount(2, $wpdb->prepared);
    }
}

final class AuditLoggerFakeWpdb
{
    /** @var string */
    public $prefix = 'wp_';

    /** @var array<int,array<int,mixed>> */
    public $prepared = [];

    /** @var array<int,string> */
    public $queries = [];

    /** @var bool */
    public $supportsIdentifierPlaceholders = true;

    /** @var array<int,string> */
    public $capabilityChecks = [];

    /**
     * @param mixed ...$args
     */
    public function prepare(string $query, ...$args): string
    {
        $this->prepared[] = $args;

        return $query;
    }

    public function has_cap(string $capability): bool
    {
        $this->capabilityChecks[] = $capability;

        return $capability === 'identifier_placeholders' && $this->supportsIdentifierPlaceholders;
    }

    public function query(string $query): int
    {
        $this->queries[] = $query;

        return 1;
    }
}
