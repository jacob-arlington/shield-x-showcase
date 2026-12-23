<?php

declare(strict_types=1);

namespace {
    function has_action($hook): bool
    {
        return !empty($GLOBALS['shieldx_test_action_callbacks'][$hook]);
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Security\RateLimiter;
    use ShieldX\Security\RateLimitSettings;
    use ShieldX\Storage\FileStorage;

    final class WooCommerceRateLimiterTest extends TestCase
    {
        private const REVIEW = '/?wc-ajax=update_order_review';
        private const CART = '/?wc-ajax=get_refreshed_fragments';

        /** @var FileStorage */
        private $storage;

        protected function setUp(): void
        {
            $this->storage = new FileStorage(sys_get_temp_dir() . '/shieldx-wc-rate-' . bin2hex(random_bytes(6)));
            $GLOBALS['shieldx_test_action_callbacks'] = [];
            add_action('wc_ajax_update_order_review', 'unused');
            add_action('wc_ajax_get_refreshed_fragments', 'unused');
        }

        protected function tearDown(): void
        {
            $this->storage->remove();
            unset($GLOBALS['shieldx_test_home_url'], $GLOBALS['shieldx_test_action_callbacks']);
        }

        /** @param array<string,mixed> $settings */
        private function limiter(array $settings = []): RateLimiter
        {
            return new RateLimiter($this->storage, new RateLimitSettings($settings + [
                'request_rate_mode' => 'enforce',
                'request_limit' => 60,
                'burst_limit' => 20,
            ]));
        }

        /** @return array<string,string> */
        private function request(string $uri, string $method = 'POST'): array
        {
            return ['method' => $method, 'ip' => '192.0.2.31', 'uri' => $uri, 'query_string' => wp_parse_url($uri, PHP_URL_QUERY) ?: ''];
        }

        public function testFourShoppersBehindOneAddressCanRefreshWithoutExhaustingPageBurst(): void
        {
            $limiter = $this->limiter();
            foreach (['/', self::CART, '/currency/', '/product/', '/checkout/', self::REVIEW] as $uri) {
                for ($i = 0; $i < 4; $i++) {
                    $result = $limiter->assessRequest($this->request($uri, strpos($uri, '?') === false ? 'GET' : 'POST'));
                    self::assertSame('allow', $result['action']);
                }
            }
            self::assertSame(24, $result['count']);
            self::assertSame(8, $result['burst_count']);
            self::assertSame(17, $limiter->assessRequest($this->request('/'))['burst_count']);
        }

        public function testBothRefreshActionsShareOneBoundedBurstAndClearWithIp(): void
        {
            $limiter = $this->limiter(['burst_limit' => 5]);
            for ($i = 0; $i < 5; $i++) {
                self::assertSame('allow', $limiter->assessRequest($this->request($i % 2 ? self::CART : self::REVIEW))['action']);
            }
            $denied = $limiter->assessRequest($this->request(self::CART));
            self::assertSame('block', $denied['action']);
            self::assertSame('burst', $denied['reason']);
            self::assertGreaterThan(0, $denied['retry_after']);
            self::assertSame('allow', $limiter->assessRequest($this->request('/'))['action']);
            $limiter->clearIp('192.0.2.31');
            self::assertSame(1, $limiter->assessRequest($this->request(self::REVIEW))['count']);
        }

        public function testSustainedLimitCoversBothKindsOfTrafficAndLogOnlyMode(): void
        {
            $limiter = $this->limiter(['request_limit' => 10, 'request_rate_mode' => 'log_only']);
            for ($i = 0; $i < 10; $i++) {
                $limiter->assessRequest($this->request($i % 2 ? self::CART : '/'));
            }
            foreach ([self::REVIEW, '/'] as $uri) {
                $result = $limiter->assessRequest($this->request($uri));
                self::assertSame('log', $result['action']);
                self::assertSame('sustained', $result['reason']);
                self::assertSame(11, $result['count']);
            }
        }

        public function testAggregateCapIncludesOverflowFromBothHistories(): void
        {
            $limiter = $this->limiter(['request_limit' => 140, 'burst_limit' => 100]);
            for ($i = 0; $i < 140; $i++) {
                $result = $limiter->assessRequest($this->request($i % 2 ? self::REVIEW : '/'));
                self::assertSame($i + 1, $result['count']);
                self::assertSame('allow', $result['action']);
            }
            foreach (['/', self::CART] as $uri) {
                $result = $limiter->assessRequest($this->request($uri));
                self::assertSame(141, $result['count']);
                self::assertSame('block', $result['action']);
                self::assertSame('sustained', $result['reason']);
                self::assertGreaterThan(0, $result['retry_after']);
            }
        }

        public function testRefreshBurstDoesNotReplaceLoginProtectionOrUseCookieKeys(): void
        {
            $limiter = $this->limiter(['burst_limit' => 5, 'endpoint_profiles' => [
                'login_post' => ['enabled' => true, 'mode' => 'enforce', 'limit' => 2],
            ]]);
            for ($i = 0; $i < 6; $i++) {
                $request = $this->request(self::REVIEW);
                $request['headers'] = ['cookie' => 'session=' . $i];
                $result = $limiter->assessRequest($request);
                self::assertSame('woocommerce_refresh', $result['profile']);
                self::assertSame($i === 5 ? 'block' : 'allow', $result['action']);
            }
            $login = $this->request('/wp-login.php?wc-ajax=update_order_review');
            self::assertSame('login_post', $limiter->assessRequest($login)['profile']);
            self::assertSame('allow', $limiter->assessRequest($login)['action']);
            self::assertSame('block', $limiter->assessRequest($login)['action']);
        }

        public function testOnlyRegisteredRefreshPostsAtTheShopRootQualify(): void
        {
            $limiter = $this->limiter(['burst_limit' => 5]);
            for ($i = 0; $i < 5; $i++) {
                $limiter->assessRequest($this->request('/'));
            }
            foreach (['/?wc-ajax=checkout', '/?wc-ajax=add_to_cart', self::CART . '&add-to-cart=1',
                '/wp-login.php?wc-ajax=update_order_review', '/other' . self::CART, self::REVIEW . '&wc-ajax=checkout'] as $uri) {
                self::assertSame('block', $limiter->assessRequest($this->request($uri))['action']);
            }
            self::assertSame('block', $limiter->assessRequest($this->request(self::CART, 'GET'))['action']);
            unset($GLOBALS['shieldx_test_action_callbacks']['wc_ajax_update_order_review']);
            self::assertSame('block', $limiter->assessRequest($this->request(self::REVIEW))['action']);
            $GLOBALS['shieldx_test_home_url'] = 'https://example.test/shop';
            self::assertSame('block', $limiter->assessRequest($this->request(self::CART))['action']);
            self::assertSame('allow', $limiter->assessRequest($this->request('/shop' . self::CART))['action']);
        }
    }
}
