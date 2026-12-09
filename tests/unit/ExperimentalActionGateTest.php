<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Admin\AdminPage;

final class ExperimentalActionGateTest extends TestCase
{
    /** @runInSeparateProcess */
    public function testUnmigratedActionsStopBeforeBackupOrMutation(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        eval('if (!function_exists("check_admin_referer")) { function check_admin_referer($action) {} } if (!function_exists("__")) { function __($s, $domain = null) { return $s; } } if (!function_exists("esc_html__")) { function esc_html__($s, $domain = null) { return $s; } } if (!function_exists("wp_die")) { function wp_die($message, $title = "", $args = []) { throw new RuntimeException($message); } } if (!function_exists("sanitize_text_field")) { function sanitize_text_field($value) { return $value; } } if (!function_exists("sanitize_textarea_field")) { function sanitize_textarea_field($value) { return $value; } }');
        $page = (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
        $methods = ['restoreManualDatabaseBackup', 'restoreCoreFile', 'quarantineScanIssue',
            'repairHtaccess', 'cleanupConfigFile', 'remediateDatabaseIssue', 'restoreDatabaseBackup'];
        foreach ($methods as $method) {
            try {
                $page->$method();
                self::fail($method . ' must stop before accessing the backup manager or writer.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('No changes were made', $error->getMessage(), $method);
            }
        }
        $_POST['bulk_scan_action'] = 'quarantine';
        try {
            $page->bulkScanAction();
            self::fail('Bulk quarantine must stop before backup or mutation.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('No changes were made', $error->getMessage());
        }
    }

    /** @runInSeparateProcess */
    public function testDirectFileWritersAlsoFailBeforeAccessingStorage(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $GLOBALS['shieldx_test_valid_nonces']['fixture'] = 'valid';
        $scanner = (new \ReflectionClass(\ShieldX\Scanner\ScannerRemediation::class))->newInstanceWithoutConstructor();
        foreach ([
            static function () use ($scanner): array { return $scanner->quarantine('sx-aaaaaaaaaaaaaaaa', 1, 'fixture', 'valid'); },
            static function () use ($scanner): array { return $scanner->restore('sx-aaaaaaaaaaaaaaaa', 1, 'fixture', 'valid'); },
            static function () use ($scanner): array { return $scanner->repairHtaccess(1, 'fixture', 'valid'); },
            static function () use ($scanner): array { return $scanner->cleanupProtectedConfig('wp-config.php', [1], 1, 'fixture', 'valid'); },
        ] as $operation) {
            $result = $operation();
            self::assertFalse($result['ok']);
            self::assertStringContainsString('targeted', strtolower($result['message']));
        }
        $core = (new \ReflectionClass(\ShieldX\Scanner\CoreFileVerifier::class))->newInstanceWithoutConstructor();
        try {
            $core->replaceFile('wp-login.php', 'fixture', 'valid');
            self::fail('A direct core restore must be blocked before filesystem access.');
        } catch (\RuntimeException $error) {
            self::assertStringContainsString('targeted', strtolower($error->getMessage()));
        }
    }

    /** @runInSeparateProcess */
    public function testDirectDatabaseRepairAndRestoreStopBeforeReadingOrWriting(): void
    {
        define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
        $GLOBALS['shieldx_test_valid_nonces']['fixture'] = 'valid';
        $remediation = (new \ReflectionClass(\ShieldX\Scanner\DatabaseRemediation::class))->newInstanceWithoutConstructor();
        foreach ([
            static function () use ($remediation): array { return $remediation->remediate('sx-aaaaaaaaaaaaaaaa', 'sanitize_option', 1, 'fixture', 'valid'); },
            static function () use ($remediation): array { return $remediation->restoreBackup('1234567890abcdef', 1, 'fixture', 'valid'); },
            static function () use ($remediation): array { return $remediation->recheckIssue('sx-aaaaaaaaaaaaaaaa', 'fixture', 'valid'); },
        ] as $operation) {
            $result = $operation();
            self::assertFalse($result['ok']);
            self::assertStringContainsString('targeted backup', strtolower($result['message']));
        }
    }
}
