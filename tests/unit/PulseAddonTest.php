<?php

declare(strict_types=1);

namespace {
    if (!defined('SHIELDX_PULSE_VERSION')) {
        define('SHIELDX_PULSE_VERSION', '1.1.8');
    }

    if (!function_exists('home_url')) {
        function home_url($path = ''): string
        {
            return 'https://example.test' . (string) $path;
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Core\SchedulerBridge;
    use ShieldX\Support\ExternalRunnerToken;
    use ShieldXPulse\CronPulse;
    use ShieldXPulse\EarlyWafPulse;
    use ShieldXPulse\MailPulse;
    use ShieldXPulse\PulsePlugin;
    use ShieldXPulse\PulseRepository;
    use ShieldXPulse\PulseSettings;
    use ShieldXPulse\TrafficPulse;
    use ShieldXPulse\WebsitePulse;

    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-pulse/includes/CronPulse.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-pulse/includes/EarlyWafPulse.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-pulse/includes/MailPulse.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-pulse/includes/PulsePlugin.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-pulse/includes/PulseSettings.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-pulse/includes/PulseRepository.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-pulse/includes/TrafficPulse.php';
    require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-pulse/includes/WebsitePulse.php';

    final class PulseAddonTest extends TestCase
    {
        /** @var string */
        private $baseDir;

        protected function setUp(): void
        {
            $this->baseDir = sys_get_temp_dir() . '/shieldx-pulse-test-' . bin2hex(random_bytes(4));
            $GLOBALS['shieldx_test_actions'] = [];
            $GLOBALS['shieldx_test_object_cache'] = [];
            $GLOBALS['shieldx_test_options'] = [];
            $GLOBALS['shieldx_test_transients'] = [];
        }

        protected function tearDown(): void
        {
            $this->removePath($this->baseDir);
            unset(
                $GLOBALS['shieldx_test_action_callbacks'],
                $GLOBALS['shieldx_test_actions'],
                $GLOBALS['shieldx_test_cron_events'],
                $GLOBALS['shieldx_test_cron_mutations'],
                $GLOBALS['shieldx_test_object_cache'],
                $GLOBALS['shieldx_test_options'],
                $GLOBALS['shieldx_test_transients']
            );
        }

        public function testNotificationCatalogMarksMailAndEarlyWafAnomaliesCritical(): void
        {
            $events = (new PulsePlugin())->registerNotificationEvents([]);

            self::assertArrayHasKey('pulse.website_down', $events);
            self::assertArrayHasKey('pulse.mail_anomaly', $events);
            self::assertArrayHasKey('pulse.early_waf_anomaly', $events);
            self::assertTrue($events['pulse.website_down']['critical']);
            self::assertTrue($events['pulse.mail_anomaly']['critical']);
            self::assertTrue($events['pulse.early_waf_anomaly']['critical']);
            self::assertFalse($events['pulse.traffic_anomaly']['critical']);
            self::assertFalse($events['pulse.website_anomaly']['critical']);
        }

        public function testOpenAnomalyActionsLeadToTheRelevantInvestigationScreen(): void
        {
            $method = new \ReflectionMethod(PulsePlugin::class, 'anomalyAction');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $plugin = new PulsePlugin();

            self::assertSame([
                'label' => 'Open profiler',
                'path' => 'admin.php?page=shield-x-activity',
            ], $method->invoke($plugin, ['source' => 'traffic', 'type' => 'country_shift']));
            self::assertSame([
                'label' => 'Open Firewall',
                'path' => 'admin.php?page=shield-x-waf',
            ], $method->invoke($plugin, ['source' => 'traffic', 'type' => 'waf_near_miss']));
            self::assertSame([
                'label' => 'Open Scheduler',
                'path' => 'admin.php?page=shield-x-scheduler',
            ], $method->invoke($plugin, ['source' => 'cron']));
        }

        public function testIgnoreOpenAnomalyRemovesItFromTheOpenQueue(): void
        {
            $repository = new PulseRepository($this->baseDir);
            $state = PulseRepository::emptyState();
            $state['anomalies'] = [
                'traffic:user_agent_shift' => [
                    'status' => 'open',
                    'source' => 'traffic',
                    'type' => 'user_agent_shift',
                    'message' => 'User-agent mix shifted sharply',
                ],
                'traffic:traffic_spike' => [
                    'status' => 'open',
                    'source' => 'traffic',
                    'type' => 'traffic_spike',
                    'message' => 'Unexpected traffic spike',
                ],
            ];
            self::assertTrue($repository->saveState($state));

            self::assertTrue($repository->ignoreOpenAnomaly('traffic:user_agent_shift', 17));

            $saved = $repository->readState();
            self::assertSame('ignored', $saved['anomalies']['traffic:user_agent_shift']['status'] ?? null);
            self::assertSame(17, $saved['anomalies']['traffic:user_agent_shift']['ignored_by'] ?? null);
            self::assertNotEmpty($saved['anomalies']['traffic:user_agent_shift']['ignored_at'] ?? '');
            self::assertSame(1, $repository->summary()['open_anomalies']);
            self::assertFalse($repository->ignoreOpenAnomaly('traffic:missing', 17));
        }

        public function testSettingsSanitizeUrlsAndThresholds(): void
        {
            $settings = new PulseSettings([
                'enabled' => '1',
                'recurrence' => 'every-second',
                'custom_interval_minutes' => 9999,
                'timeout_seconds' => 99,
                'slow_min_ms' => 10,
                'content_change_percent' => 2,
                'traffic_spike_multiplier' => 0.5,
                'traffic_min_requests' => -5,
                'traffic_sample_rate' => 999,
                'monitored_urls' => [
                    ['path' => 'https://example.test/about?x=1', 'label' => 'About page', 'expected_statuses' => [200, 999, 302]],
                    ['path' => 'bad path with spaces', 'label' => 'Bad'],
                ],
            ]);

            self::assertTrue($settings->enabled());
            self::assertTrue($settings->cronEnabled());
            self::assertSame('hourly', $settings->recurrence());
            self::assertSame(1440, $settings->customIntervalMinutes());
            self::assertSame(30, $settings->timeoutSeconds());
            self::assertSame(300, $settings->slowMinMs());
            self::assertSame(5, $settings->contentChangePercent());
            self::assertSame(1.5, $settings->trafficSpikeMultiplier());
            self::assertSame(5, $settings->trafficMinRequests());
            self::assertSame(100, $settings->trafficSampleRate());
            self::assertSame('/about', $settings->monitoredUrls()[0]['path']);
            self::assertSame([200, 302], $settings->monitoredUrls()[0]['expected_statuses']);
        }

        public function testSettingsRejectsEncodedTraversalPathsAndTruncatesLabels(): void
        {
            $settings = new PulseSettings([
                'monitored_urls' => [
                    ['path' => '/safe-status', 'label' => str_repeat('A', 120)],
                    ['path' => '/wp-content/%2e%2e/wp-config.php', 'label' => 'Encoded traversal'],
                    ['path' => '/wp-content/../wp-config.php', 'label' => 'Dot traversal'],
                ],
            ]);

            $urls = $settings->monitoredUrls();

            self::assertCount(1, $urls);
            self::assertSame('/safe-status', $urls[0]['path']);
            self::assertSame(str_repeat('A', 80), $urls[0]['label']);
        }

        public function testCustomMinuteCadenceIsAcceptedAndMappedToCronSchedule(): void
        {
            $settings = new PulseSettings([
                'recurrence' => PulseSettings::RECURRENCE_CUSTOM,
                'custom_interval_minutes' => 1,
            ]);

            self::assertSame(PulseSettings::RECURRENCE_CUSTOM, $settings->recurrence());
            self::assertSame(PulseSettings::CRON_CUSTOM_RECURRENCE, $settings->cronRecurrence());
            self::assertSame(1, $settings->customIntervalMinutes());
            self::assertSame(60, $settings->customIntervalSeconds());
            self::assertSame(60, $settings->firstRunDelaySeconds());

            $longInterval = new PulseSettings([
                'recurrence' => PulseSettings::RECURRENCE_CUSTOM,
                'custom_interval_minutes' => 1440,
            ]);
            self::assertSame(300, $longInterval->firstRunDelaySeconds());

            $GLOBALS['shieldx_test_options'][PulseSettings::OPTION_NAME] = $settings->all();
            $schedules = PulsePlugin::instance()->registerCronSchedules([]);

            self::assertArrayHasKey(PulseSettings::CRON_CUSTOM_RECURRENCE, $schedules);
            self::assertSame(60, $schedules[PulseSettings::CRON_CUSTOM_RECURRENCE]['interval']);
        }

        public function testWeeklyCadenceIsRetainedAndRegistered(): void
        {
            $settings = new PulseSettings([
                'recurrence' => 'weekly',
            ]);

            self::assertSame('weekly', $settings->recurrence());
            self::assertSame('weekly', $settings->cronRecurrence());
            self::assertSame(7 * 24 * 60 * 60, $settings->cronExpectedIntervalSeconds());

            $schedules = PulsePlugin::instance()->registerCronSchedules([]);
            self::assertArrayHasKey('weekly', $schedules);
            self::assertSame(7 * 24 * 60 * 60, $schedules['weekly']['interval']);
        }

        public function testRepositoryCreatesPrivateStateAndSummarizesOpenAnomalies(): void
        {
            $repository = new PulseRepository($this->baseDir);
            self::assertTrue($repository->ensure());

            $state = PulseRepository::emptyState();
            $state['anomalies']['traffic:spike'] = ['status' => 'open', 'type' => 'traffic_spike'];
            $state['last_run_at'] = '2026-07-05T00:00:00+00:00';
            $state['website']['total_checks'] = 12;
            $state['website']['urls'] = [
                'home' => ['history' => [['ok' => true]]],
                'login' => ['history' => [['ok' => true]]],
            ];
            $repository->saveState($state);

            $summary = $repository->summary();
            self::assertSame(1, $summary['open_anomalies']);
            self::assertSame('2026-07-05T00:00:00+00:00', $summary['last_run_at']);
            self::assertSame(12, $summary['website_checks']);
            self::assertSame(2, $summary['monitored_urls']);
            self::assertSame('not_installed', $summary['early_waf_status']);
            self::assertFileExists($this->baseDir . '/pulse-state.json');
            self::assertFileExists($this->baseDir . '/.htaccess');
        }

        public function testRepositoryDefersNestedWritesUntilTheFinalFlush(): void
        {
            $repository = new PulseRepository($this->baseDir);
            $repository->beginDeferredWrites();
            $repository->beginDeferredWrites();

            $traffic = PulseRepository::emptyState();
            $traffic['traffic']['hours']['2026-07-16 00:00'] = ['total' => 4];
            self::assertTrue($repository->saveStateBranches($traffic, ['traffic'], ['traffic:']));

            $mail = $repository->readState();
            $mail['mail']['hours']['2026-07-16 00:00'] = ['attempted' => 2];
            self::assertTrue($repository->saveStateBranches($mail, ['mail'], ['mail:']));
            self::assertFileDoesNotExist($this->baseDir . '/pulse-state.json');

            self::assertTrue($repository->flushDeferredWrites());
            self::assertFileDoesNotExist($this->baseDir . '/pulse-state.json');

            self::assertTrue($repository->flushDeferredWrites());
            self::assertFileExists($this->baseDir . '/pulse-state.json');
            $state = $repository->readState();
            self::assertSame(4, $state['traffic']['hours']['2026-07-16 00:00']['total'] ?? null);
            self::assertSame(2, $state['mail']['hours']['2026-07-16 00:00']['attempted'] ?? null);
        }

        public function testRepositoryCapsStoredEvents(): void
        {
            $repository = new PulseRepository($this->baseDir);
            $state = PulseRepository::emptyState();
            for ($i = 0; $i < 70; $i++) {
                $state['events'][] = ['id' => $i];
            }

            self::assertTrue($repository->saveState($state));
            $stored = $repository->readState();

            self::assertCount(50, $stored['events']);
            self::assertSame(20, $stored['events'][0]['id']);
            self::assertSame(69, $stored['events'][49]['id']);
        }

        public function testRepositoryReadStateUsesWordPressObjectCache(): void
        {
            $repository = new PulseRepository($this->baseDir);
            $state = PulseRepository::emptyState();
            $state['last_status'] = 'from-file';
            self::assertTrue($repository->saveState($state));

            $stateFile = $this->baseDir . '/pulse-state.json';
            $mtime = @filemtime($stateFile);
            $size = @filesize($stateFile);
            self::assertIsInt($mtime);
            self::assertIsInt($size);

            $cacheKey = 'state_' . md5(str_replace('\\', '/', $stateFile) . '|' . $mtime . ':' . $size);
            $GLOBALS['shieldx_test_object_cache']['shieldx_pulse'][$cacheKey] = [
                'version' => SHIELDX_PULSE_VERSION,
                'last_status' => 'from-object-cache',
            ];

            $freshRepository = new PulseRepository($this->baseDir);
            $cached = $freshRepository->readState();

            self::assertSame('from-object-cache', $cached['last_status']);
        }

        public function testStatusSummaryReturnsCachedTransientWithoutStorageRead(): void
        {
            set_transient('shieldx_pulse_status_summary', [
                'last_status' => 'cached-summary',
                'open_anomalies' => 3,
            ], 30);

            $summary = (new PulsePlugin())->statusSummary();

            self::assertSame('cached-summary', $summary['last_status']);
            self::assertSame(3, $summary['open_anomalies']);
        }

        public function testUrlsTextareaLogsInvalidMonitoredUrls(): void
        {
            $method = new \ReflectionMethod(PulsePlugin::class, 'parseUrlsTextarea');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $urls = $method->invoke(new PulsePlugin(), "/health|Health|200,302\n/wp-content/%2e%2e/wp-config.php|Encoded traversal|200\nbad path with spaces|Bad|200\n");

            self::assertCount(1, $urls);
            self::assertSame('/health', $urls[0]['path']);
            self::assertSame('Health', $urls[0]['label']);
            self::assertSame([200, 302], $urls[0]['expected_statuses']);

            $events = array_values(array_filter((array) ($GLOBALS['shieldx_test_actions'] ?? []), static function (array $action): bool {
                return ($action['hook'] ?? '') === 'shieldx_audit_event'
                    && (($action['args'][1] ?? '') === 'pulse.invalid_monitored_url');
            }));

            self::assertCount(2, $events);
            self::assertSame('/wp-content/%2e%2e/wp-config.php', $events[0]['args'][2]['value'] ?? '');
            self::assertSame('bad path with spaces', $events[1]['args'][2]['value'] ?? '');
        }

        public function testMailPreemptedPulseRecordsOnlyStrictBooleanResults(): void
        {
            $settings = new PulseSettings([
                'enabled' => true,
                'mail_enabled' => true,
            ]);
            $repository = new PulseRepository($this->baseDir);
            $pulse = new MailPulse();

            self::assertSame('1', $pulse->recordPreemptedMail($settings, $repository, '1', []));
            $pulse->recordAttempt($settings, $repository, []);
            self::assertTrue($pulse->recordPreemptedMail($settings, $repository, true, []));

            $state = $repository->readState();
            $bucket = $state['mail']['hours'][gmdate('Y-m-d H:00')] ?? [];

            self::assertSame(1, $bucket['attempted'] ?? null);
            self::assertSame(1, $bucket['preempted'] ?? null);
            self::assertSame(1, $bucket['succeeded'] ?? null);
            self::assertSame(0, $bucket['failed'] ?? null);
        }

        public function testPendingMailAttemptFlushesWhenNoTerminalHookRuns(): void
        {
            $settings = new PulseSettings([
                'enabled' => true,
                'mail_enabled' => true,
            ]);
            $repository = new PulseRepository($this->baseDir);
            $pulse = new MailPulse();

            $pulse->recordAttempt($settings, $repository, []);
            self::assertSame([], $repository->readState()['mail']['hours']);

            $pulse->flushPendingAttempts($settings, $repository);
            $state = $repository->readState();
            $bucket = $state['mail']['hours'][gmdate('Y-m-d H:00')] ?? [];

            self::assertSame(1, $bucket['attempted'] ?? null);
            self::assertSame(0, $bucket['succeeded'] ?? null);
            self::assertSame(0, $bucket['failed'] ?? null);
        }

        public function testTrafficSamplesCanBeWeighted(): void
        {
            $repository = new PulseRepository($this->baseDir);

            $repository->recordTrafficSample([
                'time' => strtotime('2026-07-07 00:15:00 UTC'),
                'status' => 200,
                'ua_family' => 'chrome',
                'referrer_host' => 'direct',
                'country' => 'unknown',
                'sample_weight' => 10,
            ]);

            $state = $repository->readState();
            $bucket = $state['traffic']['hours']['2026-07-07 00:00'] ?? [];

            self::assertSame(10, $bucket['total'] ?? null);
            self::assertSame(10, $bucket['status']['200'] ?? null);
            self::assertSame(10, $bucket['ua']['chrome'] ?? null);
        }

        public function testTrafficDistributionShiftRecoversWhenTheMixReturnsToBaseline(): void
        {
            $settings = new PulseSettings([
                'enabled' => true,
                'traffic_enabled' => true,
                'traffic_min_requests' => 40,
            ]);
            $repository = new PulseRepository($this->baseDir);
            $state = PulseRepository::emptyState();
            $currentHour = gmdate('Y-m-d H:00', time() - 3600);

            for ($offset = 4; $offset >= 2; $offset--) {
                $state['traffic']['hours'][gmdate('Y-m-d H:00', time() - ($offset * 3600))] = [
                    'total' => 100,
                    'login' => 0,
                    'admin' => 0,
                    'not_found' => 0,
                    'waf_near_miss' => 0,
                    'status' => ['200' => 100],
                    'ua' => ['chrome' => 100],
                    'referrer_hosts' => ['direct' => 100],
                    'countries' => ['unknown' => 100],
                ];
            }
            $state['traffic']['hours'][$currentHour] = [
                'total' => 100,
                'login' => 0,
                'admin' => 0,
                'not_found' => 0,
                'waf_near_miss' => 0,
                'status' => ['200' => 100],
                'ua' => ['other' => 80, 'chrome' => 20],
                'referrer_hosts' => ['direct' => 100],
                'countries' => ['unknown' => 100],
            ];
            self::assertTrue($repository->saveState($state));

            $events = [];
            $notify = static function (string $severity, string $event, array $context) use (&$events): void {
                $events[] = [$severity, $event, $context];
            };
            $pulse = new TrafficPulse();

            self::assertSame('completed', $pulse->analyze($settings, $repository, $notify)['status']);
            self::assertSame('open', $repository->readState()['anomalies']['traffic:user_agent_shift']['status'] ?? null);

            $insufficientState = $repository->readState();
            $insufficientState['traffic']['hours'][$currentHour]['total'] = 20;
            $insufficientState['traffic']['hours'][$currentHour]['ua'] = ['other' => 20];
            self::assertTrue($repository->saveState($insufficientState));

            self::assertSame('completed', $pulse->analyze($settings, $repository, $notify)['status']);
            self::assertSame('open', $repository->readState()['anomalies']['traffic:user_agent_shift']['status'] ?? null);

            $recoveredState = $repository->readState();
            $recoveredState['traffic']['hours'][$currentHour]['total'] = 100;
            $recoveredState['traffic']['hours'][$currentHour]['ua'] = ['chrome' => 100];
            self::assertTrue($repository->saveState($recoveredState));

            self::assertSame('completed', $pulse->analyze($settings, $repository, $notify)['status']);
            self::assertSame('recovered', $repository->readState()['anomalies']['traffic:user_agent_shift']['status'] ?? null);
            self::assertSame('pulse.traffic_recovered', $events[1][1] ?? null);
            self::assertSame('user_agent_shift', $events[1][2]['type'] ?? null);
        }

        public function testTrustCurrentBaselinesKeepsTrafficAnomaliesClosedDuringImmediateFollowUpRun(): void
        {
            $settings = new PulseSettings([
                'enabled' => true,
                'traffic_enabled' => true,
                'traffic_min_requests' => 40,
            ]);
            $repository = new PulseRepository($this->baseDir);
            $state = PulseRepository::emptyState();
            $currentHour = gmdate('Y-m-d H:00', time() - 3600);

            for ($offset = 4; $offset >= 2; $offset--) {
                $state['traffic']['hours'][gmdate('Y-m-d H:00', time() - ($offset * 3600))] = [
                    'total' => 100,
                    'login' => 0,
                    'admin' => 0,
                    'not_found' => 0,
                    'waf_near_miss' => 0,
                    'status' => ['200' => 100],
                    'ua' => ['chrome' => 100],
                    'referrer_hosts' => ['direct' => 100],
                    'countries' => ['unknown' => 100],
                ];
            }
            $state['traffic']['hours'][$currentHour] = [
                'total' => 100,
                'login' => 0,
                'admin' => 0,
                'not_found' => 0,
                'waf_near_miss' => 0,
                'status' => ['200' => 100],
                'ua' => ['other' => 80, 'chrome' => 20],
                'referrer_hosts' => ['direct' => 100],
                'countries' => ['unknown' => 100],
            ];
            self::assertTrue($repository->saveState($state));

            $pulse = new TrafficPulse();
            $notify = static function (string $severity, string $event, array $context): void {
                unset($severity, $event, $context);
            };
            self::assertSame('completed', $pulse->analyze($settings, $repository, $notify)['status']);
            self::assertSame('open', $repository->readState()['anomalies']['traffic:user_agent_shift']['status'] ?? null);

            self::assertTrue($repository->trustCurrentBaselines());
            self::assertSame($currentHour, $repository->readState()['traffic']['baseline_started_hour'] ?? null);
            self::assertArrayNotHasKey('traffic:user_agent_shift', $repository->readState()['anomalies']);

            self::assertSame('trusted_baseline', $pulse->analyze($settings, $repository, $notify)['status']);
            $trusted = $repository->readState();
            self::assertArrayNotHasKey('traffic:user_agent_shift', $trusted['anomalies']);
            self::assertSame([], $trusted['traffic']['pending']);

            $persisted = json_decode((string) file_get_contents($this->baseDir . '/pulse-state.json'), true);
            self::assertIsArray($persisted);
            self::assertArrayNotHasKey('traffic:user_agent_shift', (array) ($persisted['anomalies'] ?? []));
            self::assertSame($currentHour, $persisted['traffic']['baseline_started_hour'] ?? null);
        }

        public function testTrustedTrafficBaselineUsesOnlySamplesCollectedAfterTrust(): void
        {
            $settings = new PulseSettings([
                'enabled' => true,
                'traffic_enabled' => true,
                'traffic_min_requests' => 40,
            ]);
            $repository = new PulseRepository($this->baseDir);
            $state = PulseRepository::emptyState();
            $currentTimestamp = time() - 3600;
            $currentHour = gmdate('Y-m-d H:00', $currentTimestamp);

            for ($offset = 15; $offset >= 5; $offset--) {
                $state['traffic']['hours'][gmdate('Y-m-d H:00', $currentTimestamp - ($offset * 3600))] = [
                    'total' => 100,
                    'login' => 0,
                    'admin' => 0,
                    'not_found' => 0,
                    'waf_near_miss' => 0,
                    'status' => ['200' => 100],
                    'ua' => ['chrome' => 100],
                    'referrer_hosts' => ['direct' => 100],
                    'countries' => ['unknown' => 100],
                ];
            }

            $baselineStartedHour = gmdate('Y-m-d H:00', $currentTimestamp - (4 * 3600));
            $state['traffic']['baseline_started_hour'] = $baselineStartedHour;
            for ($offset = 4; $offset >= 2; $offset--) {
                $state['traffic']['hours'][gmdate('Y-m-d H:00', $currentTimestamp - ($offset * 3600))] = [
                    'total' => 100,
                    'login' => 0,
                    'admin' => 0,
                    'not_found' => 0,
                    'waf_near_miss' => 0,
                    'status' => ['200' => 100],
                    'ua' => ['other' => 100],
                    'referrer_hosts' => ['direct' => 100],
                    'countries' => ['unknown' => 100],
                ];
            }
            $state['traffic']['hours'][$currentHour] = [
                'total' => 100,
                'login' => 0,
                'admin' => 0,
                'not_found' => 0,
                'waf_near_miss' => 0,
                'status' => ['200' => 100],
                'ua' => ['other' => 100],
                'referrer_hosts' => ['direct' => 100],
                'countries' => ['unknown' => 100],
            ];
            self::assertTrue($repository->saveState($state));

            $notify = static function (string $severity, string $event, array $context): void {
                unset($severity, $event, $context);
            };
            self::assertSame('completed', (new TrafficPulse())->analyze($settings, $repository, $notify)['status']);
            self::assertArrayNotHasKey('traffic:user_agent_shift', $repository->readState()['anomalies']);
        }

        public function testCronPulseOpensAndRecoversStaleHeartbeatAnomaly(): void
        {
            $settings = new PulseSettings([
                'enabled' => true,
                'cron_enabled' => true,
                'recurrence' => PulseSettings::RECURRENCE_CUSTOM,
                'custom_interval_minutes' => 1,
            ]);
            $repository = new PulseRepository($this->baseDir);
            $state = PulseRepository::emptyState();
            $state['cron']['monitor_started_at'] = gmdate('c', time() - 600);
            $repository->saveState($state);
            $events = [];

            $result = (new CronPulse())->analyze($settings, $repository, static function (string $severity, string $event, array $context) use (&$events): void {
                $events[] = [$severity, $event, $context];
            });

            self::assertSame('completed', $result['status']);
            self::assertSame(1, $result['opened']);
            $missed = $repository->readState();
            self::assertSame('open', $missed['anomalies']['cron:wp_cron_pending_visit']['status'] ?? null);
            self::assertSame('pulse.cron_anomaly', $events[0][1] ?? null);

            (new CronPulse())->recordHeartbeat($settings, $repository);
            $result = (new CronPulse())->analyze($settings, $repository, static function (string $severity, string $event, array $context) use (&$events): void {
                $events[] = [$severity, $event, $context];
            });

            self::assertSame('completed', $result['status']);
            $recovered = $repository->readState();
            self::assertSame('recovered', $recovered['anomalies']['cron:wp_cron_pending_visit']['status'] ?? null);
            self::assertSame('pulse.cron_recovered', $events[1][1] ?? null);
            self::assertSame('wp-cron', $recovered['cron']['last_heartbeat_source'] ?? null);
        }

        public function testEarlyWafPulseOpensAndRecoversHeartbeatAnomaly(): void
        {
            $settings = new PulseSettings([
                'enabled' => true,
                'recurrence' => PulseSettings::RECURRENCE_CUSTOM,
                'custom_interval_minutes' => 1,
            ]);
            $repository = new PulseRepository($this->baseDir);
            $events = [];

            $result = (new EarlyWafPulse(static function (): array {
                return [
                    'early_waf_installed' => true,
                    'early_waf_active' => false,
                    'early_waf_configured_value' => '',
                    'early_waf_last_heartbeat_at' => '',
                    'early_waf_last_heartbeat_path' => '',
                ];
            }))->analyze($settings, $repository, static function (string $severity, string $event, array $context) use (&$events): void {
                $events[] = [$severity, $event, $context];
            });

            self::assertSame('early_waf_inactive', $result['status']);
            self::assertSame(1, $result['opened']);
            $inactive = $repository->readState();
            self::assertSame('open', $inactive['anomalies']['recovery:early_waf_heartbeat']['status'] ?? null);
            self::assertSame('inactive', $inactive['recovery']['early_waf']['status'] ?? null);
            self::assertSame('pulse.early_waf_anomaly', $events[0][1] ?? null);

            $heartbeat = gmdate('c');
            $result = (new EarlyWafPulse(static function () use ($heartbeat): array {
                return [
                    'early_waf_installed' => true,
                    'early_waf_active' => true,
                    'early_waf_configured_value' => '/tmp/early-waf.php',
                    'early_waf_last_heartbeat_at' => $heartbeat,
                    'early_waf_seconds_since_heartbeat' => 0,
                    'early_waf_last_heartbeat_path' => '/',
                ];
            }))->analyze($settings, $repository, static function (string $severity, string $event, array $context) use (&$events): void {
                $events[] = [$severity, $event, $context];
            });

            self::assertSame('healthy', $result['status']);
            $recovered = $repository->readState();
            self::assertSame('recovered', $recovered['anomalies']['recovery:early_waf_heartbeat']['status'] ?? null);
            self::assertSame('healthy', $repository->summary()['early_waf_status']);
            self::assertSame('pulse.early_waf_recovered', $events[1][1] ?? null);
        }

        public function testEarlyWafPulseSyncRefreshesSummaryWithoutManualRun(): void
        {
            $settings = new PulseSettings([
                'enabled' => true,
                'recurrence' => PulseSettings::RECURRENCE_CUSTOM,
                'custom_interval_minutes' => 1,
            ]);
            $repository = new PulseRepository($this->baseDir);
            $repository->saveState(PulseRepository::emptyState());

            self::assertSame('not_installed', $repository->summary()['early_waf_status']);

            $heartbeat = gmdate('c');
            $sync = (new EarlyWafPulse(static function () use ($heartbeat): array {
                return [
                    'early_waf_installed' => true,
                    'early_waf_active' => true,
                    'early_waf_configured_value' => '/tmp/early-waf.php',
                    'early_waf_last_heartbeat_at' => $heartbeat,
                    'early_waf_seconds_since_heartbeat' => 0,
                    'early_waf_last_heartbeat_path' => '/',
                ];
            }))->sync($settings, $repository);

            $summary = $repository->summary();
            self::assertSame('healthy', $sync['status']);
            self::assertSame('healthy', $summary['early_waf_status']);
            self::assertSame($heartbeat, $summary['early_waf_last_heartbeat_at']);
            self::assertSame(0, $summary['open_anomalies']);
        }

        public function testTrustCurrentBaselinesClearsWebsiteAndTrafficAnomalies(): void
        {
            $repository = new PulseRepository($this->baseDir);
            $state = PulseRepository::emptyState();
            $state['website']['urls']['login'] = [
                'last_sample' => [
                    'path' => '/wp-login.php',
                    'status_code' => 200,
                    'ok' => true,
                    'title' => 'Challenge',
                    'h1' => 'Challenge',
                    'size_bytes' => 5000,
                    'text_hash' => str_repeat('a', 64),
                ],
                'baseline' => [
                    'path' => '/wp-login.php',
                    'status_code' => 200,
                    'ok' => true,
                    'title' => 'Log In',
                    'h1' => 'Log In',
                    'size_bytes' => 4500,
                    'text_hash' => str_repeat('b', 64),
                ],
                'pending' => [
                    'content_changed' => ['count' => 2],
                ],
            ];
            $state['anomalies'] = [
                'website:login:content_changed' => [
                    'status' => 'open',
                    'source' => 'website',
                    'type' => 'content_changed',
                ],
                'website:login:redirect_changed' => [
                    'status' => 'open',
                    'source' => 'website',
                    'type' => 'redirect_changed',
                ],
                'traffic:spike' => [
                    'status' => 'open',
                    'source' => 'traffic',
                    'type' => 'traffic_spike',
                ],
                'traffic:user_agent_shift' => [
                    'status' => 'open',
                    'source' => 'traffic',
                    'type' => 'user_agent_shift',
                ],
            ];
            $state['traffic']['pending'] = ['traffic_spike' => ['count' => 2]];
            $repository->saveState($state);

            self::assertTrue($repository->trustCurrentBaselines());

            $trusted = $repository->readState();
            self::assertSame($state['website']['urls']['login']['last_sample'], $trusted['website']['urls']['login']['baseline']);
            self::assertArrayNotHasKey('pending', $trusted['website']['urls']['login']);
            self::assertArrayNotHasKey('website:login:content_changed', $trusted['anomalies']);
            self::assertArrayNotHasKey('website:login:redirect_changed', $trusted['anomalies']);
            self::assertArrayNotHasKey('traffic:spike', $trusted['anomalies']);
            self::assertArrayNotHasKey('traffic:user_agent_shift', $trusted['anomalies']);
            self::assertSame([], $trusted['traffic']['pending']);
            self::assertSame(gmdate('Y-m-d H:00', time() - 3600), $trusted['traffic']['baseline_started_hour']);
        }

        public function testExternalUrlUsesIndexPhpTriggerWhenPermalinksArePlain(): void
        {
            $GLOBALS['shieldx_test_options']['permalink_structure'] = '';
            $settings = new PulseSettings(['external_token' => str_repeat('a', 48)]);

            self::assertSame(
                'https://example.test/autopulse',
                $this->externalUrl($settings)
            );
        }

        public function testExternalRunnerThrottleUsesGlobalCredentialKey(): void
        {
            $plugin = (new \ReflectionClass(PulsePlugin::class))->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod(PulsePlugin::class, 'externalRunnerThrottle');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $first = $method->invoke($plugin, 'external-token');
            $second = $method->invoke($plugin, 'external-token');

            self::assertFalse($first['limited']);
            self::assertTrue($second['limited']);
            self::assertGreaterThan(0, $second['retry_after']);
        }

        public function testExternalRunnerAcceptsOnlyTheCurrentTokenHeader(): void
        {
            $originalGet = $_GET;
            $originalServer = $_SERVER;
            try {
                $token = str_repeat('a', 48);
                $plugin = (new \ReflectionClass(PulsePlugin::class))->newInstanceWithoutConstructor();
                $method = new \ReflectionMethod(PulsePlugin::class, 'externalTokenFromRequest');
                if (PHP_VERSION_ID < 80100) {
                    $method->setAccessible(true);
                }

                $_GET = ['shieldx_token' => $token];
                $_SERVER = [];
                self::assertSame('', $method->invoke($plugin, '/autopulse'));

                $_GET = [];
                $_SERVER = ['HTTP_X_SHIELD_X_TOKEN' => $token];
                self::assertSame($token, $method->invoke($plugin, '/autopulse'));
            } finally {
                $_GET = $originalGet;
                $_SERVER = $originalServer;
            }
        }

        public function testExternalRunnerRequiresTheMasterPulseToggle(): void
        {
            $plugin = (new \ReflectionClass(PulsePlugin::class))->newInstanceWithoutConstructor();
            $method = new \ReflectionMethod(PulsePlugin::class, 'externalRunnerStatus');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $token = str_repeat('a', 48);
            $enabled = new PulseSettings([
                'enabled' => true,
                'external_runner_enabled' => true,
                'external_token' => $token,
            ]);
            $paused = new PulseSettings([
                'enabled' => false,
                'external_runner_enabled' => true,
                'external_token' => $token,
            ]);

            self::assertSame('allowed', $method->invoke($plugin, $enabled, $token));
            self::assertSame('pulse_disabled', $method->invoke($plugin, $paused, $token));
            self::assertSame('forbidden', $method->invoke($plugin, $enabled, str_repeat('b', 48)));
        }

        public function testExternalRunnerEndpointMatchesSubdirectoryInstallPath(): void
        {
            self::assertTrue(ExternalRunnerToken::matchesEndpointPath(
                '/security/autopulse/',
                '/autopulse',
                'https://example.test/security'
            ));
            self::assertTrue(ExternalRunnerToken::matchesEndpointPath(
                '/security/autoscan',
                '/autoscan',
                'https://example.test/security/'
            ));
            self::assertFalse(ExternalRunnerToken::matchesEndpointPath(
                '/autoscan',
                '/autoscan',
                'https://example.test/security'
            ));
        }

        public function testWebsitePulseStopsBeforeProbingWhenManualBudgetIsExhausted(): void
        {
            $settings = new PulseSettings([
                'enabled' => true,
                'website_enabled' => true,
                'monitored_urls' => [
                    ['path' => '/', 'label' => 'Home', 'expected_statuses' => [200]],
                    ['path' => '/login', 'label' => 'Login', 'expected_statuses' => [200]],
                ],
            ]);
            $repository = new PulseRepository($this->baseDir);

            $result = (new WebsitePulse())->run(
                $settings,
                $repository,
                static function (string $severity, string $event, array $context): void {
                    unset($severity, $event, $context);
                },
                microtime(true) - 0.01
            );

            self::assertSame('time_budget_reached', $result['status']);
            self::assertSame(0, $result['checked']);
            self::assertSame(2, $result['skipped']);
        }

        public function testWebsitePulseCapsResponseChunksWithoutGrowingTheBuffer(): void
        {
            $method = new \ReflectionMethod(WebsitePulse::class, 'capResponseChunk');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $result = $method->invoke(null, 'abc', 'defgh', 5);

            self::assertSame('abcde', $result['body']);
            self::assertTrue($result['truncated']);
        }

        public function testWebsitePulseDoesNotTreatTheIntentionalResponseCapAsATransportFailure(): void
        {
            $method = new \ReflectionMethod(WebsitePulse::class, 'normalizedCurlError');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertSame('', $method->invoke(
                null,
                false,
                true,
                CURLE_WRITE_ERROR,
                'Failure writing output to destination'
            ));
            self::assertSame(
                'cURL error ' . CURLE_WRITE_ERROR . ': Failure writing output to destination',
                $method->invoke(null, false, false, CURLE_WRITE_ERROR, 'Failure writing output to destination')
            );
            self::assertSame('curl_exec_failed', $method->invoke(null, false, false, 0, ''));
        }

        public function testWebsiteAvailabilityRequiresThreeSpacedFailuresWithinFifteenMinutes(): void
        {
            $method = new \ReflectionMethod(WebsitePulse::class, 'advancePendingConfirmation');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $pulse = new WebsitePulse();
            $first = $method->invoke($pulse, [], true, 1000);
            self::assertSame(1, $first['pending']['count']);
            self::assertFalse($first['confirmed']);
            self::assertTrue($first['retry_needed']);
            self::assertSame(300, $first['retry_after_seconds']);

            $tooSoon = $method->invoke($pulse, $first['pending'], true, 1100);
            self::assertSame(1, $tooSoon['pending']['count']);
            self::assertFalse($tooSoon['confirmed']);
            self::assertSame(200, $tooSoon['retry_after_seconds']);

            $second = $method->invoke($pulse, $tooSoon['pending'], true, 1300);
            self::assertSame(2, $second['pending']['count']);
            self::assertFalse($second['confirmed']);

            $third = $method->invoke($pulse, $second['pending'], true, 1600);
            self::assertSame(3, $third['pending']['count']);
            self::assertTrue($third['confirmed']);
            self::assertFalse($third['retry_needed']);

            $expired = $method->invoke($pulse, $first['pending'], true, 1901);
            self::assertSame(1, $expired['pending']['count']);
            self::assertSame(1901, $expired['pending']['first_attempt_at']);
            self::assertFalse($expired['confirmed']);
        }

        public function testAvailabilityRetrySchedulesOneEventAndClearsItWhenHealthy(): void
        {
            $GLOBALS['shieldx_test_cron_events'] = [];
            $GLOBALS['shieldx_test_cron_mutations'] = [];
            $method = new \ReflectionMethod(PulsePlugin::class, 'reconcileAvailabilityRetry');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $plugin = new PulsePlugin();
            $method->invoke($plugin, [
                'availability_retry_needed' => true,
                'availability_retry_after_seconds' => 300,
            ], 1000);

            self::assertSame(1300, wp_next_scheduled(PulsePlugin::AVAILABILITY_RETRY_HOOK));

            $method->invoke($plugin, [
                'availability_retry_needed' => true,
                'availability_retry_after_seconds' => 300,
            ], 1000);
            $scheduled = array_values(array_filter(
                $GLOBALS['shieldx_test_cron_mutations'],
                static function (array $mutation): bool {
                    return ($mutation['operation'] ?? '') === 'schedule_single'
                        && ($mutation['hook'] ?? '') === PulsePlugin::AVAILABILITY_RETRY_HOOK;
                }
            ));
            self::assertCount(1, $scheduled);

            $method->invoke($plugin, ['availability_retry_needed' => false], 1000);
            self::assertFalse(wp_next_scheduled(PulsePlugin::AVAILABILITY_RETRY_HOOK));
        }

        public function testPulseNoticeIncludesTokenRotationAndTimeBudgetMessages(): void
        {
            $method = new \ReflectionMethod(PulsePlugin::class, 'noticeText');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            $plugin = new PulsePlugin();
            self::assertSame('Pulse external runner token rotated.', $method->invoke($plugin, 'token_rotated'));
            self::assertStringContainsString('time budget', (string) $method->invoke($plugin, 'partial'));
        }

        public function testRunPulseRecordsCompletionWhenWebsiteChecksAreDisabled(): void
        {
            $plugin = new PulsePlugin();
            $method = new \ReflectionMethod(PulsePlugin::class, 'runPulse');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $repository = new PulseRepository($this->baseDir);
            $settings = new PulseSettings([
                'enabled' => true,
                'website_enabled' => false,
                'traffic_enabled' => false,
                'mail_enabled' => false,
                'cron_enabled' => false,
            ]);

            $result = $method->invoke($plugin, $settings, $repository);
            $summary = $repository->summary();

            self::assertSame('disabled', $result['website']['status'] ?? null);
            self::assertNotSame('', $summary['last_run_at']);
            self::assertSame('completed', $summary['last_status']);
        }

        public function testExternalUrlUsesIndexPhpTriggerWhenPermalinksAreEnabled(): void
        {
            $GLOBALS['shieldx_test_options']['permalink_structure'] = '/%postname%/';
            $settings = new PulseSettings(['external_token' => str_repeat('b', 48)]);

            self::assertSame(
                'https://example.test/autopulse',
                $this->externalUrl($settings)
            );
        }

        public function testBootDefersScheduleReconciliationUntilSelfHeal(): void
        {
            $GLOBALS['shieldx_test_action_callbacks'] = [];
            $plugin = new PulsePlugin();

            $plugin->boot();

            $callbacks = $GLOBALS['shieldx_test_action_callbacks']['init'] ?? [];
            $registered = false;
            foreach ($callbacks as $callback) {
                if (
                    is_array($callback)
                    && isset($callback['callback'])
                    && is_array($callback['callback'])
                    && isset($callback['callback'][1])
                    && $callback['callback'][1] === 'ensureScheduledOnLoad'
                ) {
                    $registered = true;
                    break;
                }
            }

            self::assertFalse($registered);

            $shutdownCallbacks = $GLOBALS['shieldx_test_action_callbacks']['shutdown'] ?? [];
            $flushRegistered = false;
            foreach ($shutdownCallbacks as $callback) {
                if (
                    is_array($callback)
                    && isset($callback['callback'])
                    && is_array($callback['callback'])
                    && isset($callback['callback'][1])
                    && $callback['callback'][1] === 'flushPendingMailAttempts'
                ) {
                    $flushRegistered = true;
                    break;
                }
            }

            self::assertTrue($flushRegistered);

            $retryCallbacks = $GLOBALS['shieldx_test_action_callbacks'][PulsePlugin::AVAILABILITY_RETRY_HOOK] ?? [];
            $retryRegistered = false;
            foreach ($retryCallbacks as $callback) {
                if (
                    is_array($callback)
                    && isset($callback['callback'])
                    && is_array($callback['callback'])
                    && isset($callback['callback'][1])
                    && $callback['callback'][1] === 'runAvailabilityRetry'
                ) {
                    $retryRegistered = true;
                    break;
                }
            }

            self::assertTrue($retryRegistered);

            $selfHealCallbacks = $GLOBALS['shieldx_test_action_callbacks'][SchedulerBridge::SELF_HEAL_ACTION] ?? [];
            $selfHealRegistered = false;
            foreach ($selfHealCallbacks as $callback) {
                if (
                    is_array($callback)
                    && isset($callback['callback'])
                    && is_array($callback['callback'])
                    && isset($callback['callback'][1])
                    && $callback['callback'][1] === 'maybeSelfHealScheduled'
                ) {
                    $selfHealRegistered = true;
                    break;
                }
            }

            self::assertTrue($selfHealRegistered);
        }

        private function removePath(string $path): void
        {
            if (!file_exists($path)) {
                return;
            }

            if (is_file($path) || is_link($path)) {
                unlink($path);
                return;
            }

            $items = scandir($path);
            if (is_array($items)) {
                foreach ($items as $item) {
                    if ($item !== '.' && $item !== '..') {
                        $this->removePath($path . DIRECTORY_SEPARATOR . $item);
                    }
                }
            }

            rmdir($path);
        }

        private function externalUrl(PulseSettings $settings): string
        {
            $method = new \ReflectionMethod(PulsePlugin::class, 'externalUrl');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            return (string) $method->invoke(PulsePlugin::instance(), $settings);
        }
    }
}
