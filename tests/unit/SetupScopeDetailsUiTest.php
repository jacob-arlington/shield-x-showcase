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
