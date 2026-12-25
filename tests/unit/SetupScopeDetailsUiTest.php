<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use ShieldX\Admin\AdminPage;

if (!function_exists('esc_html')) {
    function esc_html($value) { return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8'); }
}
if (!function_exists('esc_url')) {
    function esc_url($value) { return esc_html($value); }
}
if (!function_exists('esc_js')) {
    function esc_js($value) { return addslashes((string) $value); }
}
if (!function_exists('wp_nonce_field')) {
    function wp_nonce_field($action = -1, $name = '_wpnonce', $referer = true, $display = true): string
    {
        $field = '<input type="hidden" name="' . esc_attr($name) . '" value="test-nonce">';
        if ($display) { echo $field; }
        return $field;
    }
}
if (!function_exists('disabled')) {
    function disabled($disabled, $current = true, $display = true): string
    {
        $result = (string) $disabled === (string) $current ? ' disabled="disabled"' : '';
        if ($display) { echo $result; }
        return $result;
    }
}

final class SetupScopeDetailsUiTest extends TestCase
{
    /** @dataProvider eventCoverage */
    public function testRestorePointDescribesVerifiedEventCoverage(array $detail, string $description, string $confirmation): void
    {
        $page = (new ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
        $render = new ReflectionMethod(AdminPage::class, 'renderSetupScopeDetails');
        if (PHP_VERSION_ID < 80100) {
            $render->setAccessible(true);
        }

        ob_start();
        try {
            $render->invoke($page, $detail + ['scope_status' => 'sealed'], false);
            $html = (string) ob_get_contents();
        } finally {
            ob_end_clean();
        }

        self::assertStringContainsString($description, $html);
        self::assertStringContainsString($confirmation, $html);
    }

    public function testHistoryNamesASmallBackupHonestlyAndShowsRealUpdateSizes(): void
    {
        $page = (new ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
        $label = new ReflectionMethod(AdminPage::class, 'importantFilesLabel');
        $source = (string) file_get_contents((string) (new ReflectionClass(AdminPage::class))->getFileName());
        if (PHP_VERSION_ID < 80100) {
            $label->setAccessible(true);
        }
        self::assertSame('Important files and database', $label->invoke($page, true));
        self::assertSame('Important files', $label->invoke($page, false));
        $item = substr($source, (int) strpos($source, 'private function renderRestorePointItem('), 8000);
        self::assertStringContainsString("['encrypted_bytes'] ?? 0)", $item);
        self::assertStringContainsString('$this->renderBackupCoverage($restorePoint)', $item);
        $coverage = new ReflectionMethod(AdminPage::class, 'renderBackupCoverage');
        if (PHP_VERSION_ID < 80100) {
            $coverage->setAccessible(true);
        }
        $show = static function (array $point) use ($coverage, $page): string {
            ob_start();
            $coverage->invoke($page, $point);
            return (string) ob_get_clean();
        };
        self::assertStringContainsString('Not enough free disk space', $show(['snapshot_scope' => 'important_files', 'space_limited' => true]));
        self::assertStringContainsString('does not contain all site files', $show(['snapshot_scope' => 'important_files']));
        self::assertSame('', $show(['snapshot_scope' => 'setup_changes']));
        $defaults = \ShieldX\Core\FileTypeSettings::defaultTypes('backup');
        $full = $show(['snapshot_scope' => 'full_site', 'file_types' => $defaults]);
        self::assertStringContainsString('These kinds of files are not included: pictures, videos, audio, fonts, PDF files, archives,', $full);
        self::assertStringContainsString('page=shield-x-system#shieldx-file-type-policy', $full);
        self::assertStringContainsString('probably not included', $show(['snapshot_scope' => 'full_site']));
        $outside = $show(['snapshot_scope' => 'important_files', 'folders_outside' => ['/srv/<content>'], 'file_types' => $defaults]);
        self::assertStringContainsString('not a full site backup', $outside);
        self::assertStringContainsString('/srv/&lt;content&gt;', $outside);
        foreach (['renderIsolatedRestoreConfirmationModal', 'renderManualCliRestoreModal'] as $dialog) {
            $modal = substr($source, (int) strpos($source, 'private function ' . $dialog . '('), 7000);
            self::assertStringContainsString('$this->renderBackupCoverage($restorePoint)', $modal);
        }
        self::assertStringContainsString('The count is for backups of the whole site.', $source);
    }

    /**
     * Issue 1390: the page repeats the same restore request until the download is complete, and it can continue after a stop.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testDriveRestoreProgressRepeatsTheSameRequest(): void
    {
        foreach (['status_header', 'nocache_headers', 'language_attributes', 'bloginfo'] as $name) {
            function_exists($name) || eval('function ' . $name . '() {}');
        }
        function_exists('esc_attr__') || eval('function esc_attr__($text) { return esc_attr($text); }');
        function_exists('wp_create_nonce') || eval('function wp_create_nonce() { return "fresh"; }');
        function_exists('wp_print_inline_script_tag') || eval('function wp_print_inline_script_tag($code) { echo "<script>" . $code . "</script>"; }');
        $page = (new ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
        $render = new ReflectionMethod(AdminPage::class, 'renderDriveRestoreProgress');
        if (PHP_VERSION_ID < 80100) {
            $render->setAccessible(true);
        }
        $_POST = ['action' => 'shieldx_restore_restore_point', 'restore_source' => 'google', 'restore_files' => ['a.php', '"><script>b'], '_wpnonce' => 'old', 'shieldx_current_password' => 'secret'];
        $show = static function (array $step) use ($render, $page): string {
            ob_start();
            $render->invoke($page, $step);
            return (string) ob_get_clean();
        };
        $running = $show(['ok' => false, 'continues' => true, 'done' => 30, 'total' => 60]);
        self::assertStringContainsString('aria-valuenow="50"', $running);
        self::assertStringContainsString('submit.call(document.getElementById("shieldx-drive-restore"))', $running);
        self::assertStringContainsString('name="restore_files[]" value="a.php"', $running);
        self::assertStringNotContainsString('"><script>b', $running);
        self::assertStringNotContainsString('secret', $running);
        self::assertStringNotContainsString('value="old"', $running);
        self::assertStringContainsString('Continue restore', $running);

        $paused = $show(['ok' => false, 'resumable' => true, 'message' => 'Google Drive <b>did not answer.']);
        self::assertStringContainsString('Google Drive &lt;b&gt;did not answer.', $paused);
        self::assertStringContainsString('Continue restore', $paused);
        self::assertStringNotContainsString('submit.call', $paused);
    }

    /** Issue 1391: the owner can delete a Drive-only copy after a clear warning, and the limit names Drive. */
    public function testDriveOnlyPointAndRetentionTextsNameGoogleDrive(): void
    {
        $source = (string) file_get_contents((string) (new ReflectionClass(AdminPage::class))->getFileName());
        self::assertStringContainsString("disabled(!\$localAvailable && !\$googleAvailable)", $source);
        self::assertStringContainsString('This backup is only in Google Drive. SHIELD-X deletes the files that it uploaded', $source);
        self::assertStringContainsString("name=\"restore_copy\" value=\"<?php echo esc_attr(\$localAvailable ? 'local' : 'google'); ?>\"", $source);
        self::assertStringContainsString('Copies in Google Drive are kept, unless you select the option below.', $source);
        self::assertStringContainsString('Older copies are always kept: backups made by version 2.7.16 or older', $source);
        self::assertStringContainsString('SHIELD-X cannot tell the two sites apart. Disconnect Google Drive in the copy', $source);
        self::assertMatchesRegularExpression('/if \(!\$localAvailable && empty\(\$restorePoint\[\'made_here\'\]\)\) : \?>\s*<strong><\?php echo esc_html__\(\'This backup may belong to another site\./', $source);
        self::assertStringContainsString("name=\"restore_retention_drive\" value=\"1\" <?php checked(!empty(\$restorePolicy['retention_drive'])); ?>>", $source);
    }

    public static function eventCoverage(): array
    {
        return [
            'legacy events captured' => [['scope_events' => ['status' => 'captured']], 'visitor events, and managed file changes', 'This can restore previously deleted visitor events.'],
            'history unchanged' => [['scope_events' => ['status' => 'unchanged']], 'Visitor history is not included.', 'Restore these setup changes? Visitor history is not included.'],
            'empty capture' => [['scope_events' => ['status' => 'captured_empty']], 'Visitor history is not included.', 'Restore these setup changes? Visitor history is not included.'],
            'remote or missing manifest' => [[], 'Visitor-event coverage cannot be determined until its manifest is available and verified.', 'This may restore visitor events if the point includes them.'],
            'unknown future status' => [['scope_events' => ['status' => 'future']], 'Visitor-event coverage cannot be determined until its manifest is available and verified.', 'This may restore visitor events if the point includes them.'],
        ];
    }
}
