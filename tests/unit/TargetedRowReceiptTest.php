<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\TargetedRowReceipt;

final class TargetedRowReceiptTest extends TestCase
{
    public function testEncryptedReceiptBindsSiteIdentityAndExactColumns(): void
    {
        $codec = new TargetedRowReceipt('site-secret', 'site-a');
        $id = str_repeat('a', 32);
        $encrypted = $codec->encode($id, 'wp_posts', ['ID' => '42'], ['ID' => '42', 'post_content' => 'private old', 'post_title' => 'unchanged'], ['post_content' => 'private new']);
        self::assertStringNotContainsString('private old', $encrypted);
        self::assertStringNotContainsString('private new', $encrypted);
        $receipt = $codec->decode($id, $encrypted);
        self::assertSame(['ID' => '42'], $receipt['key']);
        self::assertSame(['post_content' => ['before' => 'private old', 'after' => 'private new']], $receipt['changes']);
        $this->expectException(\RuntimeException::class);
        (new TargetedRowReceipt('site-secret', 'site-b'))->decode($id, $encrypted);
    }

    public function testTamperedReceiptFailsAuthentication(): void
    {
        $codec = new TargetedRowReceipt('site-secret', 'site-a');
        $id = str_repeat('b', 32);
        $encrypted = $codec->encode($id, 'wp_posts', ['ID' => '42'], ['ID' => '42', 'value' => 'old'], ['value' => 'new']);
        $encrypted[intdiv(strlen($encrypted), 2)] = $encrypted[intdiv(strlen($encrypted), 2)] === 'a' ? 'b' : 'a';
        $this->expectException(\RuntimeException::class);
        $codec->decode($id, $encrypted);
    }

    public function testCannotModifyIdentityColumn(): void
    {
        $codec = new TargetedRowReceipt('site-secret', 'site-a');
        $this->expectException(\InvalidArgumentException::class);
        $codec->encode(str_repeat('c', 32), 'wp_posts', ['ID' => '42'], ['ID' => '42'], ['ID' => '43']);
    }

    public function testEmptyChangeCannotCreateReceipt(): void
    {
        $codec = new TargetedRowReceipt('site-secret', 'site-a');
        $this->expectException(\InvalidArgumentException::class);
        $codec->encode(str_repeat('c', 32), 'wp_posts', ['ID' => '42'], ['ID' => '42', 'value' => 'same'], ['value' => 'same']);
    }

    public function testReceiptRejectsWrongRowIdentity(): void
    {
        $codec = new TargetedRowReceipt('site-secret', 'site-a');
        $this->expectException(\InvalidArgumentException::class);
        $codec->encode(str_repeat('d', 32), 'wp_posts', ['ID' => '42'], ['ID' => '43', 'value' => 'old'], ['value' => 'new']);
    }
}
