<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;

final class DockerProxyConfigTest extends TestCase
{
    public function testPublicCanonicalRedirectNeverPublishesOrCachesDockerPort(): void
    {
        $source = file_get_contents(dirname(__DIR__, 2) . '/docker/caddy/Caddyfile');

        self::assertIsString($source);
        self::assertStringContainsString('redir https://localhost:8080{uri} 302', $source);
        self::assertStringContainsString('header Cache-Control "no-store, max-age=0"', $source);
        self::assertStringNotContainsString('redir https://localhost:8080{uri} permanent', $source);
        self::assertStringNotContainsString('https://localhost:8080:8080', $source);
        self::assertStringContainsString('/.well-known/shieldx-clear-browser-cache', $source);
        self::assertStringContainsString('header Clear-Site-Data "\\"cache\\""', $source);
        self::assertSame(3, substr_count($source, 'import shieldx_browser_cache_reset'));
    }

    public function testWordPressPublicUrlDoesNotIncludeTheDockerPort(): void
    {
        $source = file_get_contents(dirname(__DIR__, 2) . '/docker-compose.yml');

        self::assertIsString($source);
        self::assertStringContainsString("define('WP_HOME', 'https://' . \$\$shieldxTunnelHost);", $source);
        self::assertStringContainsString("define('WP_SITEURL', 'https://' . \$\$shieldxTunnelHost);", $source);
        self::assertStringNotContainsString('https://localhost:8080:8080', $source);
    }
}
