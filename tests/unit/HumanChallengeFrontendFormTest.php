<?php

declare(strict_types=1);

namespace ShieldX\Security {
    if (!function_exists(__NAMESPACE__ . '\\esc_url')) {
        function esc_url($url): string
        {
            return (string) $url;
        }
    }

    if (!function_exists(__NAMESPACE__ . '\\esc_attr')) {
        function esc_attr($text): string
        {
            return (string) $text;
        }
    }

    if (!function_exists(__NAMESPACE__ . '\\esc_attr__')) {
        function esc_attr__($text, $domain = 'default'): string
        {
            unset($domain);

            return esc_attr($text);
        }
    }
}

namespace ShieldX\Tests {

use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use ShieldX\Security\HumanChallenge;
use ShieldX\Security\HumanChallengeSettings;

final class HumanChallengeFrontendFormTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $GLOBALS['shieldx_test_action_callbacks'] = [];
        $GLOBALS['shieldx_test_filter_callbacks'] = [];
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['shieldx_test_action_callbacks'], $GLOBALS['shieldx_test_filter_callbacks']);
        parent::tearDown();
    }

    public function testBootRegistersTheGenericFrontendBridgeWithoutExtensionHooks(): void
    {
        (new HumanChallenge(new HumanChallengeSettings()))->boot();

        self::assertArrayHasKey('wp_enqueue_scripts', $GLOBALS['shieldx_test_action_callbacks']);
        self::assertArrayHasKey('wp_footer', $GLOBALS['shieldx_test_action_callbacks']);
        self::assertArrayNotHasKey('woocommerce_login_form', $GLOBALS['shieldx_test_action_callbacks']);
        self::assertArrayNotHasKey('woocommerce_lostpassword_form', $GLOBALS['shieldx_test_action_callbacks']);
    }

    public function testFrontendTemplatesContainLoginAndPasswordResetWidgets(): void
    {
        if (!HumanChallengeSettings::secretStorageReady()) {
            self::markTestSkipped('OpenSSL or WordPress salts are not available.');
        }

        $challenge = $this->configuredChallenge([
            'login_enabled' => true,
            'login_fullscreen_enabled' => true,
            'password_reset_enabled' => true,
        ]);

        ob_start();
        $challenge->renderFrontendFormWidgetTemplates();
        $html = (string) ob_get_clean();

        self::assertStringContainsString('data-shieldx-cap-template="login"', $html);
        self::assertStringContainsString('data-shieldx-cap-template="password_reset"', $html);
        self::assertSame(2, substr_count($html, '<cap-widget'));
    }

    public function testFullscreenPreludeIsLimitedToNativeWordPressLoginRequests(): void
    {
        $challenge = new HumanChallenge(new HumanChallengeSettings());
        $method = new ReflectionMethod(HumanChallenge::class, 'isNativeWordPressLoginRequest');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $previousServer = $_SERVER;
        try {
            $_SERVER['REQUEST_URI'] = '/my-account/';
            self::assertFalse((bool) $method->invoke($challenge));

            $_SERVER['REQUEST_URI'] = '/wp-login.php';
            self::assertTrue((bool) $method->invoke($challenge));
        } finally {
            $_SERVER = $previousServer;
        }
    }

    /**
     * @param array<string,mixed> $overrides
     */
    private function configuredChallenge(array $overrides): HumanChallenge
    {
        return new HumanChallenge(new HumanChallengeSettings(array_merge([
            'provider' => 'cap',
            'endpoint_url' => 'https://captcha.example.test',
            'site_key' => 'site-key-123',
            'secret_key' => 'secret-key-456',
        ], $overrides)));
    }
}
}
