<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\WPCLI\ManualRestoreConfirmation;

final class ManualRestoreConfirmationTest extends TestCase
{
    public function testAcceptsOnlyTheExactDangerPhrase(): void
    {
        self::assertSame('', ManualRestoreConfirmation::error([], " RESTORE LIVE SITE\n"));
        self::assertStringContainsString('confirmation phrase', ManualRestoreConfirmation::error([], 'RESTORE THE LIVE SITE'));
    }

    public function testRejectsYesEvenWhenTheDangerPhraseWouldOtherwiseMatch(): void
    {
        self::assertStringContainsString(
            '--yes',
            ManualRestoreConfirmation::error(['yes' => true], ManualRestoreConfirmation::DANGER_PHRASE)
        );
    }
}
