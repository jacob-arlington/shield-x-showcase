<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\VirtualPatchBundleVerifier;
use ShieldX\Security\VirtualPatchCatalogVerifier;

final class ThreatIntelligencePipelineTest extends TestCase
{
    /** @var string */
    private $directory;

    protected function setUp(): void
    {
        parent::setUp();
        if (!function_exists('proc_open')) {
            self::markTestSkipped('proc_open is required for the private pipeline integration test.');
        }
        $this->directory = sys_get_temp_dir() . '/shieldx-ti-' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir($this->directory, 0700, true));
    }

    protected function tearDown(): void
    {
        if (is_dir($this->directory)) {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($this->directory, \FilesystemIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::CHILD_FIRST
            );
            foreach ($iterator as $item) {
                $item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
            }
            rmdir($this->directory);
        }
        parent::tearDown();
    }

    public function testDeterministicCandidateApprovalSigningAndCoreVerification(): void
    {
        $input = $this->directory . '/advisories.json';
        $candidates = $this->directory . '/candidates.json';
        $approvals = $this->directory . '/approvals.json';
        $fixtures = $this->directory . '/fixtures.json';
        $report = $this->directory . '/test-report.json';
        $private = $this->directory . '/private.pem';
        $public = $this->directory . '/public.pem';
        $bundle = $this->directory . '/current.json';
        $incrementalBundle = $this->directory . '/incremental.json';
        $shardRoot = $this->directory . '/published';
        file_put_contents($input, json_encode([
            'advisories' => [
                [
                    'id' => 'CVE-2026-10001',
                    'revision' => 1,
                    'title' => 'Example bounded REST vulnerability',
                    'severity' => 'critical',
                    'cves' => ['CVE-2026-10001'],
                    'component' => ['type' => 'plugin', 'slug' => 'example-plugin', 'affected_versions' => '<=1.2.0', 'fixed_in' => '1.2.1'],
                    'request_surface' => [
                        'methods' => ['POST'],
                        'path_prefixes' => ['/wp-json/example/v1/submit'],
                        'fields' => ['body'],
                        'patterns' => ['~(?:<script|onerror\\s*=)~i'],
                        'cloudflare_expression' => '(http.request.method eq "POST" and starts_with(http.request.uri.path, "/wp-json/example/v1/submit"))',
                    ],
                    'evidence' => ['references' => ['https://wordpress.org/support/plugin/example-plugin/'], 'public_exploit' => true],
                ],
                [
                    'id' => 'CVE-2026-10002',
                    'title' => 'Evidence without a request surface',
                    'component' => ['type' => 'plugin', 'slug' => 'unknown-plugin', 'affected_versions' => '<=1.0.0'],
                    'evidence' => ['references' => ['https://wordpress.org/']],
                ],
            ],
        ], JSON_UNESCAPED_SLASHES));

        $this->runPipeline(['candidates', '--input=' . $input, '--output=' . $candidates]);
        $candidatePayload = json_decode((string) file_get_contents($candidates), true);
        self::assertCount(1, $candidatePayload['candidates']);
        self::assertCount(1, $candidatePayload['rejected']);
        $candidate = $candidatePayload['candidates'][0];
        $benign = ['method' => 'GET', 'path' => '/', 'surfaces' => ['body' => 'normal']];
        $fixtureRows = [
            ['context' => 'malicious', 'request' => ['method' => 'POST', 'path' => '/wp-json/example/v1/submit', 'surfaces' => ['body' => '<script>alert(1)</script>']], 'expected_matches' => [$candidate['id']]],
            ['context' => 'benign', 'request' => ['method' => 'POST', 'path' => '/wp-json/example/v1/submit', 'surfaces' => ['body' => 'normal form text']], 'expected_matches' => []],
        ];
        foreach (['admin', 'login', 'rest', 'ajax', 'cron', 'checkout', 'recovery'] as $context) {
            $fixtureRows[] = ['context' => $context, 'request' => $benign, 'expected_matches' => []];
        }
        file_put_contents($fixtures, json_encode(['fixtures' => $fixtureRows], JSON_UNESCAPED_SLASHES));
        $this->runPipeline(['validate', '--input=' . $candidates, '--fixtures=' . $fixtures, '--output=' . $report]);
        $reportPayload = json_decode((string) file_get_contents($report), true);
        self::assertTrue($reportPayload['all_passed']);
        file_put_contents($approvals, json_encode([
            'approvals' => [[
                'id' => $candidate['id'],
                'definition_hash' => $candidate['definition_hash'],
                'approved' => true,
                'approved_by' => 'Xerotact release review',
                'test_report' => $reportPayload['report_hash'],
            ]],
            'revocations' => [[
                'id' => 'SX-VP-REMOVED-EXAMPLE',
                'revision' => 1,
                'repository_id' => 'plugin:removed-plugin',
                'selector' => '<=1.0.0',
                'reason' => 'The matcher could not distinguish a legitimate plugin action.',
                'approved' => true,
                'approved_by' => 'Xerotact release review',
                'test_report' => $reportPayload['report_hash'],
            ]],
        ], JSON_UNESCAPED_SLASHES));

        $this->runPipeline(['generate-key', '--private=' . $private, '--public=' . $public]);
        $this->runPipeline([
            'build',
            '--input=' . $candidates,
            '--approvals=' . $approvals,
            '--test-report=' . $report,
            '--private=' . $private,
            '--output=' . $bundle,
            '--sequence=1',
            '--version=2026.08.13.1',
        ]);

        self::assertFileExists($bundle . '.sha256');
        $verified = (new VirtualPatchBundleVerifier([
            'xerotact-ti-2026-01' => (string) file_get_contents($public),
        ]))->verifyJson((string) file_get_contents($bundle));
        self::assertTrue($verified['ok'], (string) $verified['message']);
        self::assertSame($candidate['definition_hash'], $verified['bundle']['definitions'][0]['definition_hash']);

        $this->runPipeline([
            'build',
            '--input=' . $candidates,
            '--approvals=' . $approvals,
            '--test-report=' . $report,
            '--private=' . $private,
            '--output=' . $incrementalBundle,
            '--type=incremental',
            '--base-sequence=1',
            '--sequence=2',
            '--version=2026.08.13.2',
        ]);
        self::assertFileExists($incrementalBundle . '.sha256');
        $incremental = (new VirtualPatchBundleVerifier([
            'xerotact-ti-2026-01' => (string) file_get_contents($public),
        ]))->verifyJson((string) file_get_contents($incrementalBundle), 1);
        self::assertTrue($incremental['ok'], (string) $incremental['message']);
        self::assertSame('incremental', $incremental['bundle']['type']);
        self::assertSame(1, $incremental['bundle']['base_sequence']);
        self::assertSame(2, $incremental['bundle']['sequence']);

        $this->runPipeline([
            'build-shards',
            '--input=' . $candidates,
            '--approvals=' . $approvals,
            '--test-report=' . $report,
            '--private=' . $private,
            '--output-root=' . $shardRoot,
            '--sequence=1',
            '--version=2026.08.13.3',
        ]);
        $catalogPath = $shardRoot . '/catalog/current.json';
        $repositoryPath = $shardRoot . '/repositories/plugin/example-plugin/current.json';
        $revocationRepositoryPath = $shardRoot . '/repositories/plugin/removed-plugin/current.json';
        self::assertFileExists($catalogPath);
        self::assertFileExists($catalogPath . '.sha256');
        self::assertFileExists($repositoryPath);
        self::assertFileExists($repositoryPath . '.sha256');
        self::assertFileExists($revocationRepositoryPath);
        self::assertFileExists($revocationRepositoryPath . '.sha256');
        $publicKeys = ['xerotact-ti-2026-01' => (string) file_get_contents($public)];
        $catalogResult = (new VirtualPatchCatalogVerifier($publicKeys))->verifyJson((string) file_get_contents($catalogPath));
        self::assertTrue($catalogResult['ok'], (string) $catalogResult['message']);
        $entry = $catalogResult['catalog']['repositories'][0];
        self::assertSame('plugin:example-plugin', $entry['repository_id']);
        self::assertSame(hash_file('sha256', $repositoryPath), $entry['sha256']);
        self::assertSame(filesize($repositoryPath), $entry['bytes']);
        $repositoryResult = (new VirtualPatchBundleVerifier($publicKeys))->verifyJson(
            (string) file_get_contents($repositoryPath),
            0,
            $entry
        );
        self::assertTrue($repositoryResult['ok'], (string) $repositoryResult['message']);
        $revocationEntry = null;
        foreach ($catalogResult['catalog']['repositories'] as $catalogEntry) {
            if ((string) ($catalogEntry['repository_id'] ?? '') === 'plugin:removed-plugin') {
                $revocationEntry = $catalogEntry;
                break;
            }
        }
        self::assertIsArray($revocationEntry);
        $revocationResult = (new VirtualPatchBundleVerifier($publicKeys))->verifyJson(
            (string) file_get_contents($revocationRepositoryPath),
            0,
            $revocationEntry
        );
        self::assertTrue($revocationResult['ok'], (string) $revocationResult['message']);
        self::assertSame([], $revocationResult['bundle']['definitions']);
        self::assertSame('SX-VP-REMOVED-EXAMPLE', $revocationResult['bundle']['revocations'][0]['id']);

        $this->runPipeline([
            'build-shards',
            '--input=' . $candidates,
            '--approvals=' . $approvals,
            '--test-report=' . $report,
            '--private=' . $private,
            '--output-root=' . $shardRoot,
            '--sequence=2',
            '--version=2026.08.13.4',
        ]);
        $rebuilt = json_decode((string) file_get_contents($repositoryPath), true);
        self::assertSame(2, $rebuilt['sequence']);
    }

    public function testBuildShardsPublishesARevocationWithoutReplacementDefinitions(): void
    {
        $candidates = $this->directory . '/revocation-candidates.json';
        $approvals = $this->directory . '/revocation-approvals.json';
        $report = $this->directory . '/revocation-report.json';
        $private = $this->directory . '/revocation-private.pem';
        $public = $this->directory . '/revocation-public.pem';
        $bundle = $this->directory . '/revocation-current.json';
        $shardRoot = $this->directory . '/revocation-published';

        file_put_contents($candidates, json_encode([
            'schema' => 'shieldx.virtual-patch-candidates.v1',
            'candidates' => [],
        ], JSON_UNESCAPED_SLASHES));
        $reportForHash = [
            'all_passed' => true,
            'definitions' => [],
            'schema' => 'shieldx.virtual-patch-test-report.v1',
        ];
        $reportPayload = $reportForHash;
        $reportPayload['report_hash'] = hash('sha256', (string) json_encode($reportForHash, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        file_put_contents($report, json_encode($reportPayload, JSON_UNESCAPED_SLASHES));
        file_put_contents($approvals, json_encode([
            'approvals' => [],
            'revocations' => [[
                'id' => 'SX-VP-UNSAFE-REMOVED',
                'revision' => 2,
                'repository_id' => 'plugin:unsafe-plugin',
                'selector' => '<=2.0.0',
                'reason' => 'The previous matcher could block a legitimate request.',
                'approved' => true,
                'approved_by' => 'Xerotact release review',
                'test_report' => $reportPayload['report_hash'],
            ]],
        ], JSON_UNESCAPED_SLASHES));

        $this->runPipeline(['generate-key', '--private=' . $private, '--public=' . $public]);
        $this->runPipeline([
            'build',
            '--input=' . $candidates,
            '--approvals=' . $approvals,
            '--test-report=' . $report,
            '--private=' . $private,
            '--output=' . $bundle,
            '--sequence=1',
            '--version=2026.08.15.1',
        ]);
        $aggregateResult = (new VirtualPatchBundleVerifier([
            'xerotact-ti-2026-01' => (string) file_get_contents($public),
        ]))->verifyJson((string) file_get_contents($bundle));
        self::assertTrue($aggregateResult['ok'], (string) $aggregateResult['message']);
        self::assertSame([], $aggregateResult['bundle']['definitions']);
        self::assertSame('SX-VP-UNSAFE-REMOVED', $aggregateResult['bundle']['revocations'][0]['id']);
        self::assertArrayNotHasKey('approved', $aggregateResult['bundle']['revocations'][0]);
        self::assertArrayNotHasKey('approved_by', $aggregateResult['bundle']['revocations'][0]);
        self::assertArrayNotHasKey('test_report', $aggregateResult['bundle']['revocations'][0]);

        $this->runPipeline([
            'build-shards',
            '--input=' . $candidates,
            '--approvals=' . $approvals,
            '--test-report=' . $report,
            '--private=' . $private,
            '--output-root=' . $shardRoot,
            '--sequence=1',
            '--version=2026.08.15.1',
        ]);

        $catalogPath = $shardRoot . '/catalog/current.json';
        $repositoryPath = $shardRoot . '/repositories/plugin/unsafe-plugin/current.json';
        self::assertFileExists($catalogPath);
        self::assertFileExists($repositoryPath);
        $publicKeys = ['xerotact-ti-2026-01' => (string) file_get_contents($public)];
        $catalogResult = (new VirtualPatchCatalogVerifier($publicKeys))->verifyJson((string) file_get_contents($catalogPath));
        self::assertTrue($catalogResult['ok'], (string) $catalogResult['message']);
        self::assertSame('plugin:unsafe-plugin', $catalogResult['catalog']['repositories'][0]['repository_id']);
        $repositoryResult = (new VirtualPatchBundleVerifier($publicKeys))->verifyJson(
            (string) file_get_contents($repositoryPath),
            0,
            $catalogResult['catalog']['repositories'][0]
        );
        self::assertTrue($repositoryResult['ok'], (string) $repositoryResult['message']);
        self::assertSame([], $repositoryResult['bundle']['definitions']);
        self::assertSame('SX-VP-UNSAFE-REMOVED', $repositoryResult['bundle']['revocations'][0]['id']);
        self::assertArrayNotHasKey('approved', $repositoryResult['bundle']['revocations'][0]);
    }

    /** @param array<int,string> $arguments */
    private function runPipeline(array $arguments): void
    {
        $command = array_merge([
            PHP_BINARY,
            dirname(__DIR__, 2) . '/scripts/threat-intelligence/pipeline.php',
        ], $arguments);
        $pipes = [];
        $process = proc_open($command, [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ], $pipes, dirname(__DIR__, 2));
        self::assertIsResource($process);
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exit = proc_close($process);
        self::assertSame(0, $exit, trim((string) $stdout . "\n" . (string) $stderr));
    }
}
