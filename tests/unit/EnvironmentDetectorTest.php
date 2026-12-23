<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\EnvironmentDetector;

final class EnvironmentDetectorTest extends TestCase
{
    public function testReadinessRequiresSupportedWordPressAndItsDatabaseLayer(): void
    {
        foreach (['6.4' => false, '6.5' => true] as $version => $ready) {
            $summary = EnvironmentDetector::compatibilityFromSignals([
                'wp_version' => $version, 'wpdb_available' => $ready, 'extensions' => ['mysqli' => true],
            ]);
            $checks = array_column($summary['checks'], 'status', 'id');
            self::assertSame($ready ? 'ready' : 'missing', $checks['wordpress_version']);
            self::assertSame($ready ? 'ready' : 'warning', $checks['database']);
        }
    }

    public function testReadinessUsesAvailableFunctionsAndTheSelectedStorage(): void
    {
        foreach ([true, false] as $writable) {
            $signals = ['extensions' => ['curl' => true, 'mbstring' => true],
                'functions' => ['curl_init' => false, 'mb_strlen' => false, 'file_put_contents' => true, 'flock' => true],
                'content_writable' => !$writable, 'storage_writable' => $writable];
            $checks = array_column(EnvironmentDetector::compatibilityFromSignals($signals)['checks'], 'status', 'id');
            self::assertSame('warning', $checks['curl']);
            self::assertSame('warning', $checks['mbstring']);
            self::assertSame($writable ? 'ready' : 'missing', $checks['file_state']);
        }
    }

    public function testParseMemoryLimit(): void
    {
        self::assertSame(134217728, EnvironmentDetector::parseSizeToBytes('128M'));
        self::assertSame(1073741824, EnvironmentDetector::parseSizeToBytes('1G'));
        self::assertSame(262144, EnvironmentDetector::parseSizeToBytes('256K'));
        self::assertSame(-1, EnvironmentDetector::parseSizeToBytes('-1'));
    }

    public function testDetectReturnsTierAndCapabilities(): void
    {
        $detector = new EnvironmentDetector(sys_get_temp_dir());
        $result = $detector->detect();

        self::assertArrayHasKey('tier', $result);
        self::assertArrayHasKey('php_version', $result);
        self::assertArrayHasKey('capabilities', $result);
        self::assertArrayHasKey('waf', $result['capabilities']);
        self::assertSame('scheduled', $result['capabilities']['file_monitor']);
        self::assertSame('heuristic', $result['capabilities']['rasp']);
        self::assertArrayHasKey('compatibility', $result);
        self::assertArrayHasKey('php_extensions', $result['compatibility']);
    }

    public function testCompatibilityReportsMissingRequiredRuntimeParts(): void
    {
        $compatibility = EnvironmentDetector::compatibilityFromSignals($this->signals([
            'php_version' => '7.3.33',
            'extensions' => [
                'json' => false,
                'pcre' => false,
            ],
            'functions' => [
                'preg_match' => false,
                'json_encode' => false,
                'json_decode' => false,
            ],
            'content_writable' => false,
        ]));

        self::assertSame('missing', $compatibility['summary']['status']);
        self::assertGreaterThan(0, $compatibility['summary']['missing']);
        self::assertSame('missing', $this->statusForCheck($compatibility['checks'], 'php_version'));
        self::assertSame('missing', $this->statusForCheck($compatibility['checks'], 'json'));
        self::assertSame('missing', $this->statusForModule($compatibility['modules'], 'Web Application Firewall'));
    }

    public function testCompatibilityAllowsSharedHostingFallbacksWithoutMissingStatus(): void
    {
        $compatibility = EnvironmentDetector::compatibilityFromSignals($this->signals([
            'extensions' => [
                'apcu' => false,
                'redis' => false,
                'inotify' => false,
                'ffi' => false,
            ],
        ]));

        self::assertSame(0, $compatibility['summary']['missing']);
        self::assertSame(0, $compatibility['summary']['module_missing']);
        self::assertSame('ready', $this->statusForModule($compatibility['modules'], 'Rate Limiting'));
        self::assertSame('warning', $this->statusForModule($compatibility['modules'], 'File Integrity Monitor'));
    }

    /**
     * @param array<string,mixed> $overrides
     * @return array<string,mixed>
     */
    private function signals(array $overrides = []): array
    {
        $extensions = array_fill_keys([
            'json',
            'pcre',
            'mysqli',
            'pdo_mysql',
            'curl',
            'mbstring',
            'openssl',
            'sodium',
            'zlib',
            'zip',
            'gd',
            'imagick',
            'fileinfo',
            'dom',
            'xml',
            'libxml',
            'apcu',
            'redis',
            'inotify',
            'uopz',
            'ffi',
            'swoole',
            'shieldx_native',
        ], true);
        $functions = array_fill_keys([
            'preg_match',
            'json_encode',
            'json_decode',
            'file_put_contents',
            'flock',
            'hash_hmac',
            'random_bytes',
            'curl_init',
            'mb_strlen',
            'openssl_encrypt',
            'sodium_crypto_generichash',
            'wp_next_scheduled',
        ], true);
        $signals = [
            'php_version' => '8.3.0',
            'wp_version' => '6.5',
            'php_sapi' => 'cli',
            'memory_limit' => '256M',
            'memory_limit_bytes' => EnvironmentDetector::parseSizeToBytes('256M'),
            'max_execution_time' => 30,
            'extensions' => $extensions,
            'functions' => $functions,
            'content_writable' => true,
            'has_auto_prepend' => false,
            'capabilities' => [
                'rate_limit' => 'file_db',
            ],
            'wpdb_available' => true,
            'wp_cron_disabled' => false,
        ];

        foreach ($overrides as $key => $value) {
            if ($key === 'extensions' && is_array($value)) {
                $signals['extensions'] = array_merge($signals['extensions'], $value);
                continue;
            }

            if ($key === 'functions' && is_array($value)) {
                $signals['functions'] = array_merge($signals['functions'], $value);
                continue;
            }

            $signals[$key] = $value;
        }

        return $signals;
    }

    /**
     * @param array<int,array<string,mixed>> $checks
     */
    private function statusForCheck(array $checks, string $id): string
    {
        foreach ($checks as $check) {
            if (($check['id'] ?? '') === $id) {
                return (string) ($check['status'] ?? '');
            }
        }

        return '';
    }

    /**
     * @param array<int,array<string,mixed>> $modules
     */
    private function statusForModule(array $modules, string $moduleName): string
    {
        foreach ($modules as $module) {
            if (($module['module'] ?? '') === $moduleName) {
                return (string) ($module['status'] ?? '');
            }
        }

        return '';
    }
}
