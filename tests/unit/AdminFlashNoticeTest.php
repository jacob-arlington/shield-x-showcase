<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Support\AdminFlashNotice;

final class AdminFlashNoticeTest extends TestCase
{
    protected function setUp(): void
    {
        $GLOBALS['shieldx_test_current_user_id'] = 7;
        $GLOBALS['shieldx_test_session_token'] = 'admin-session';
        $GLOBALS['shieldx_test_transients'] = [];
    }

    protected function tearDown(): void
    {
        unset(
            $GLOBALS['shieldx_test_current_user_id'],
            $GLOBALS['shieldx_test_session_token'],
            $GLOBALS['shieldx_test_transients']
        );
    }

    public function testProtectQueryMovesDetailedMessageOutOfUrl(): void
    {
        $message = 'wp-config.php already defines DISALLOW_FILE_EDIT with a different value.';
        $query = AdminFlashNotice::protectQuery([
            'shieldx_test_error' => $message,
            'shieldx_saved' => '1',
        ], ['shieldx_test_error']);

        self::assertSame('1', $query['shieldx_test_error']);
        self::assertSame('1', $query['shieldx_saved']);
        self::assertSame($message, AdminFlashNotice::consume('shieldx_test_error'));
        self::assertSame([], $GLOBALS['shieldx_test_transients']);
    }

    public function testProtectQueryPreservesLiteralPercentSequences(): void
    {
        $message = 'Path contains literal %2F text.';
        AdminFlashNotice::protectQuery(
            ['shieldx_test_error' => $message],
            ['shieldx_test_error']
        );

        self::assertSame($message, AdminFlashNotice::consume('shieldx_test_error'));
    }

    public function testStoredMessageIsScopedToCurrentAdminSession(): void
    {
        AdminFlashNotice::store('shieldx_test_error', 'Sensitive filesystem detail.');
        $GLOBALS['shieldx_test_session_token'] = 'different-admin-session';

        self::assertSame('', AdminFlashNotice::consume('shieldx_test_error'));

        $GLOBALS['shieldx_test_session_token'] = 'admin-session';
        self::assertSame('Sensitive filesystem detail.', AdminFlashNotice::consume('shieldx_test_error'));
    }

    public function testAffectedAdminControllersUseSharedFlashProtection(): void
    {
        $root = dirname(__DIR__, 2);
        $sources = [
            $root . '/src/plugin/includes/Admin/AdminPage.php',
            $root . '/src/plugin/addons/shieldx-recovery/includes/RecoveryPlugin.php',
            $root . '/src/plugin/addons/shieldx-scheduler/includes/SchedulerPlugin.php',
            $root . '/src/plugin/addons/shieldx-updates/includes/UpdatesPlugin.php',
        ];

        foreach ($sources as $sourcePath) {
            $source = file_get_contents($sourcePath);
            self::assertIsString($source);
            self::assertStringContainsString('AdminFlashNotice', $source);
            self::assertDoesNotMatchRegularExpression(
                '/shieldx_[a-z0-9_]*(?:error|notice|warning)[^\r\n]*rawurlencode/i',
                $source
            );
        }

        self::assertStringContainsString(
            'AdminFlashNotice::protectQuery($query, self::FLASH_QUERY_KEYS)',
            (string) file_get_contents($sources[2])
        );
        self::assertStringContainsString(
            'AdminFlashNotice::protectQuery($query, self::FLASH_QUERY_KEYS)',
            (string) file_get_contents($sources[3])
        );
        self::assertStringContainsString(
            "return \$value === '1' ? AdminFlashNotice::consume(\$key) : '';",
            (string) file_get_contents($sources[1])
        );
    }
}
