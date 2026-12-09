<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\VirtualPatchBundleVerifier;
use ShieldX\Security\VirtualPatchCatalogVerifier;

final class ThreatIntelligencePublishedArtifactTest extends TestCase
{
    public function testPublishedCatalogAndRepositoriesVerifyWithPinnedCoreKey(): void
    {
        $root = dirname(__DIR__, 2) . '/scripts/threat-intelligence/published';
        $catalogPath = $root . '/catalog/current.json';
        self::assertFileExists($catalogPath);
        $catalogPayload = (string) file_get_contents($catalogPath);
        $catalogResult = (new VirtualPatchCatalogVerifier())->verifyJson($catalogPayload);
        self::assertTrue($catalogResult['ok'], (string) $catalogResult['message']);

        foreach ($catalogResult['catalog']['repositories'] as $entry) {
            self::assertIsArray($entry);
            $component = $entry['component'];
            $path = (string) $entry['repository_id'] === 'platform'
                ? $root . '/repositories/platform/current.json'
                : $root . '/repositories/' . $component['type'] . '/' . $component['slug'] . '/current.json';
            self::assertFileExists($path);
            $payload = (string) file_get_contents($path);
            self::assertSame((int) $entry['bytes'], strlen($payload));
            self::assertSame((string) $entry['sha256'], hash('sha256', $payload));
            $verified = (new VirtualPatchBundleVerifier())->verifyJson($payload, 0, $entry);
            self::assertTrue($verified['ok'], (string) $verified['message']);
        }
    }

    public function testPublishedReleaseMatchesTheApprovedReleaseManifest(): void
    {
        $root = dirname(__DIR__, 2);
        $result = $this->runReleaseVerifier([
            $root . '/scripts/threat-intelligence/release.json',
            $root . '/scripts/threat-intelligence/published',
        ]);

        self::assertSame(0, $result['code'], $result['error']);
        self::assertStringContainsString('9 definitions, 4 revocations', $result['output']);
    }

    public function testPublishedReleaseRejectsAStaleCatalog(): void
    {
        $root = dirname(__DIR__, 2);
        $manifest = json_decode(
            (string) file_get_contents($root . '/scripts/threat-intelligence/release.json'),
            true
        );
        self::assertIsArray($manifest);
        $manifest['catalog_sequence'] = (int) $manifest['catalog_sequence'] + 1;
        $temporary = tempnam($root . '/scripts/threat-intelligence', 'shieldx-ti-release-');
        self::assertIsString($temporary);
        file_put_contents($temporary, json_encode($manifest, JSON_UNESCAPED_SLASHES));

        try {
            $result = $this->runReleaseVerifier([
                $temporary,
                $root . '/scripts/threat-intelligence/published',
            ]);
            self::assertSame(1, $result['code']);
            self::assertStringContainsString('does not match the release manifest', $result['error']);
        } finally {
            unlink($temporary);
        }
    }

    /** @param array<int,string> $arguments
     * @return array{code:int,output:string,error:string}
     */
    private function runReleaseVerifier(array $arguments): array
    {
        $command = array_merge([
            PHP_BINARY,
            dirname(__DIR__, 2) . '/scripts/verify-threat-intelligence-release.php',
        ], $arguments);
        $pipes = [];
        $process = proc_open($command, [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ], $pipes, dirname(__DIR__, 2));
        self::assertIsResource($process);
        fclose($pipes[0]);
        $output = stream_get_contents($pipes[1]);
        $error = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);

        return [
            'code' => proc_close($process),
            'output' => is_string($output) ? $output : '',
            'error' => is_string($error) ? $error : '',
        ];
    }
}
