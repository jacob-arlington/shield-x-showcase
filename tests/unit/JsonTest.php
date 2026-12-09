<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Support\Json;

final class JsonTest extends TestCase
{
    public function testDecodeArrayAcceptsUtf8BomPrefixedJson(): void
    {
        self::assertSame(
            ['ok' => true, 'message' => 'ready'],
            Json::decodeArray("\xEF\xBB\xBF" . '{"ok":true,"message":"ready"}')
        );
    }

    public function testDecodeArrayEnforcesOriginalByteLimitBeforeBomCleanup(): void
    {
        self::assertNull(Json::decodeArray("\xEF\xBB\xBF" . '{"ok":true}', 11));
    }

    public function testRawDecodePreservesSignedArtifactControlCharacters(): void
    {
        $json = '{"row":"hello\u001bworld\u007f"}';

        self::assertSame(['row' => 'helloworld'], Json::decodeArray($json));
        self::assertSame(['row' => "hello\x1Bworld\x7F"], Json::decodeArrayRaw($json));
    }

    public function testRawStringDecodeAcceptsJsonlStringRecords(): void
    {
        self::assertSame('/var/www/html/wp-content/uploads/example.php', Json::decodeStringRaw('"/var/www/html/wp-content/uploads/example.php"'));
        self::assertNull(Json::decodeStringRaw('{"path":"/unsafe/shape"}'));
    }
}
