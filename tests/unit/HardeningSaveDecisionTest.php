<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Admin\AdminPage;
use ShieldX\Security\HardeningSettings;

final class HardeningSaveDecisionTest extends TestCase
{
    public function testRuntimeChangesDoNotApplyUnrelatedFileRules(): void
    {
        $before = new HardeningSettings(['admin_gate_key' => 'test-key']);
        $changedRuntime = new HardeningSettings(array_merge($before->all(), ['force_ssl_enabled' => true]));
        self::assertSame(['web_rules' => false, 'file_edit' => false], $this->decision($before, $changedRuntime, false));
    }

    public function testFileChangesAndExplicitReapplyAreTheOnlyFileOperations(): void
    {
        $before = new HardeningSettings(['admin_gate_key' => 'test-key']);
        foreach (['block_xmlrpc', 'direct_core_access_protection', 'sensitive_file_protection', 'directory_browsing_protection', 'data_php_execution_protection'] as $key) {
            $after = new HardeningSettings(array_merge($before->all(), [$key => !$before->all()[$key]]));
            self::assertSame(['web_rules' => true, 'file_edit' => false], $this->decision($before, $after, false), $key);
        }
        $changedEditor = new HardeningSettings(array_merge($before->all(), ['disable_file_edit' => false]));
        self::assertSame(['web_rules' => false, 'file_edit' => true], $this->decision($before, $changedEditor, false));
        self::assertSame(['web_rules' => false, 'file_edit' => false], $this->decision($before, $before, false));
        self::assertSame(['web_rules' => true, 'file_edit' => true], $this->decision($before, $before, true));
    }

    /** @return array<string,bool> */
    private function decision(HardeningSettings $before, HardeningSettings $after, bool $reapply): array
    {
        $method = new \ReflectionMethod(AdminPage::class, 'hardeningFileChanges');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        return $method->invoke(null, $before, $after, $reapply);
    }
}
