<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\QrCode;

final class QrCodeTest extends TestCase
{
    public function testMatrixIsSquareAndContainsFinderPatterns(): void
    {
        $matrix = QrCode::matrix('otpauth://totp/SHIELD-X:test?secret=JBSWY3DPEHPK3PXP');

        self::assertNotEmpty($matrix);
        self::assertCount(count($matrix), $matrix[0]);
        self::assertTrue($matrix[0][0]);
        self::assertTrue($matrix[6][6]);
        self::assertTrue($matrix[0][count($matrix) - 7]);
        self::assertTrue($matrix[count($matrix) - 7][0]);
    }

    public function testSvgRendersInlineQrImage(): void
    {
        $svg = QrCode::svg('otpauth://totp/SHIELD-X:test?secret=JBSWY3DPEHPK3PXP');

        self::assertStringStartsWith('<svg', $svg);
        self::assertStringContainsString('class="shieldx-qr"', $svg);
        self::assertStringContainsString('<path fill="#101517"', $svg);
    }
}
