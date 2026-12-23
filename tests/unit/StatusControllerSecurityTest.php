<?php

declare(strict_types=1);

namespace {
    if (!function_exists('current_user_can')) {
        function current_user_can($capability): bool
        {
            if (!array_key_exists('shieldx_test_current_user_can', $GLOBALS)) {
                return true;
            }

            return !empty($GLOBALS['shieldx_test_current_user_can']);
        }
    }

    if (!function_exists('wp_verify_nonce')) {
        function wp_verify_nonce($nonce, $action)
        {
            return (string) $nonce === (string) ($GLOBALS['shieldx_test_valid_nonces'][(string) $action] ?? '') ? 1 : false;
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ReflectionClass;
    use ShieldX\Api\StatusController;
    use ShieldX\Core\Plugin;

    final class StatusControllerSecurityTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_current_user_can'] = true;
            $GLOBALS['shieldx_test_valid_nonces'] = ['wp_rest' => 'valid-rest-nonce'];
        }

        protected function tearDown(): void
        {
            unset($GLOBALS['shieldx_test_current_user_can'], $GLOBALS['shieldx_test_valid_nonces']);
        }

        public function testWritePermissionRequiresCapabilityAndRestNonce(): void
        {
            $controller = new StatusController((new ReflectionClass(Plugin::class))->newInstanceWithoutConstructor());

            self::assertFalse($controller->canWrite(new StatusControllerFakeRequest([], [])));
            self::assertFalse($controller->canWrite(new StatusControllerFakeRequest(['X-WP-Nonce' => 'bad'], [])));
            self::assertTrue($controller->canWrite(new StatusControllerFakeRequest(['X-WP-Nonce' => 'valid-rest-nonce'], [])));

            $GLOBALS['shieldx_test_current_user_can'] = false;
            self::assertFalse($controller->canWrite(new StatusControllerFakeRequest(['X-WP-Nonce' => 'valid-rest-nonce'], [])));
        }

        public function testWritePermissionAcceptsNonceFromPayload(): void
        {
            $controller = new StatusController((new ReflectionClass(Plugin::class))->newInstanceWithoutConstructor());

            self::assertTrue($controller->canWrite(new StatusControllerFakeRequest([], ['_wpnonce' => 'valid-rest-nonce'])));
        }
    }

    final class StatusControllerFakeRequest
    {
        /** @var array<string,string> */
        private $headers;

        /** @var array<string,mixed> */
        private $params;

        /**
         * @param array<string,string> $headers
         * @param array<string,mixed>  $params
         */
        public function __construct(array $headers, array $params)
        {
            $this->headers = $headers;
            $this->params = $params;
        }

        public function get_header(string $name): string
        {
            return (string) ($this->headers[$name] ?? '');
        }

        /**
         * @return array<string,mixed>
         */
        public function get_json_params(): array
        {
            return [];
        }

        /**
         * @return array<string,mixed>
         */
        public function get_params(): array
        {
            return $this->params;
        }
    }
}
