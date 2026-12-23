<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Support\CryptoBox;

require_once dirname(__DIR__, 2) . '/src/plugin/includes/Support/CryptoBox.php';

final class CryptoBoxTest extends TestCase
{
    public function testContextBoundCiphertextRoundTripsOnlyInItsOwnContext(): void
    {
        $encrypted = CryptoBox::protect('private-value', 'shared-key', 'shieldx:test:first');

        self::assertStringStartsWith(CryptoBox::PREFIX_V3, $encrypted);
        self::assertSame('private-value', CryptoBox::reveal($encrypted, 'shared-key', 'shieldx:test:first'));
        self::assertSame('', CryptoBox::reveal($encrypted, 'shared-key', 'shieldx:test:second'));
    }

    public function testLegacyCiphertextRemainsReadableDuringMigration(): void
    {
        $legacy = CryptoBox::protect('legacy-value', 'shared-key');

        self::assertStringStartsWith(CryptoBox::PREFIX_V2, $legacy);
        self::assertSame('legacy-value', CryptoBox::reveal($legacy, 'shared-key', 'shieldx:test:first'));
    }

    public function testCiphertextCannotBeCopiedBetweenAddonSecretFields(): void
    {
        $aiSecret = CryptoBox::protect('shared-secret', 'wordpress-salt', 'shieldx:ai:openrouter-api-key');

        self::assertSame('shared-secret', CryptoBox::reveal($aiSecret, 'wordpress-salt', 'shieldx:ai:openrouter-api-key'));
        self::assertSame('', CryptoBox::reveal($aiSecret, 'wordpress-salt', 'shieldx:cloudflare:access-token'));
    }
}
