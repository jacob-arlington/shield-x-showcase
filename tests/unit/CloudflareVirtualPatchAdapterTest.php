<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldXCloudflare\CloudflareVirtualPatchAdapter;

require_once dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-cloudflare/includes/CloudflareVirtualPatchAdapter.php';

final class CloudflareVirtualPatchAdapterTest extends TestCase
{
    public function testOnlyExplicitSignedEdgeExpressionsAreCompatible(): void
    {
        $adapter = new CloudflareVirtualPatchAdapter();

        self::assertFalse($adapter->compatible(['matcher' => ['path_prefixes' => ['/wp-json/']]]));
        self::assertTrue($adapter->compatible([
            'edge' => ['cloudflare_expression' => '(http.request.method eq "POST")'],
        ]));
        self::assertFalse($adapter->compatible([
            'edge' => ['cloudflare_expression' => str_repeat('x', 4097)],
        ]));
    }

    public function testAdapterUsesOwnedRulesProtectedPathsAndSeparateApplyConfirmation(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/addons/shieldx-cloudflare/includes/CloudflareVirtualPatchAdapter.php');

        self::assertStringContainsString("'type' => 'create_rule'", $source);
        self::assertStringContainsString('CloudflarePolicy::protectedPathExpression()', $source);
        self::assertStringContainsString("empty(\$_POST['confirm_apply'])", $source);
        self::assertStringContainsString("'description' => 'SHIELD-X Cloudflare | virtual-patch-'", $source);
        self::assertStringNotContainsString("update_rule'", $source);
        self::assertStringNotContainsString("delete_rule'", $source);
    }
}
