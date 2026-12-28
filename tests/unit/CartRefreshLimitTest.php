<?php

declare(strict_types=1);

namespace {
    if (!function_exists('has_action')) {
        function has_action($hook): bool
        {
            return !empty($GLOBALS['shieldx_test_action_callbacks'][$hook]);
        }
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Security\RateLimiter;
    use ShieldX\Security\RateLimitSettings;
    use ShieldX\Storage\FileStorage;

    /**
     * All traffic here is made up. It has the shape of the reported case: several shop tabs refresh the cart together.
     *
     * @runTestsInSeparateProcesses
     * @preserveGlobalState disabled
     */
    final class CartRefreshLimitTest extends TestCase
    {
        private const START = 1800000000;
        private const CART = '/?wc-ajax=get_refreshed_fragments';
        private const REVIEW = '/?wc-ajax=update_order_review';

        /** @var FileStorage[] */
        private $storages = [];

        protected function setUp(): void
        {
            require_once dirname(__DIR__) . '/fixtures/rate-limiter-clock.php';
            $GLOBALS['shieldx_test_clock'] = self::START;
            add_action('wc_ajax_update_order_review', 'unused');
            add_action('wc_ajax_get_refreshed_fragments', 'unused');
        }

        protected function tearDown(): void
        {
            foreach ($this->storages as $storage) {
                $storage->remove();
            }
        }

        /** @param array<string,mixed> $settings */
        private function limiter(array $settings = [], ?FileStorage $storage = null): RateLimiter
        {
            $storage = $storage ?? new FileStorage(sys_get_temp_dir() . '/shieldx-cart-limit-' . bin2hex(random_bytes(6)));
            $this->storages[] = $storage;

            return new RateLimiter($storage, new RateLimitSettings($settings + [
                'request_rate_mode' => 'enforce', 'request_limit' => 60, 'burst_limit' => 1000, 'limit_cart_refreshes_early' => true,
            ]));
        }

        /** @return array<string,mixed> */
        private function ask(RateLimiter $limiter, int $second, string $uri, string $method = 'POST', string $ip = '192.0.2.31'): array
        {
            $GLOBALS['shieldx_test_clock'] = self::START + $second;

            return $limiter->assessRequest(['method' => $method, 'ip' => $ip, 'uri' => $uri, 'query_string' => (string) parse_url($uri, PHP_URL_QUERY)]);
        }

        /** @return array<string,int> Blocked requests by kind, and the most requests allowed in one minute. */
        private function replay(RateLimiter $limiter, int $tabs): array
        {
            $blocked = ['cart' => 0, 'review' => 0, 'page' => 0, 'most' => 0];
            $allowed = [];
            for ($second = 0; $second < 180; ++$second) {
                $requests = $second % 5 === 0 ? array_fill(0, $tabs, ['cart', self::CART, 'POST']) : [];
                if ($second % 10 === 3) {
                    $requests[] = ['review', self::REVIEW, 'POST'];
                }
                if ($second % 6 === 5) {
                    $requests[] = ['page', '/product/subscription/', 'GET'];
                }
                foreach ($requests as [$kind, $uri, $method]) {
                    if ($this->ask($limiter, $second, $uri, $method)['action'] === 'block') {
                        ++$blocked[$kind];
                    } else {
                        $allowed[] = $second;
                    }
                }
            }
            foreach ($allowed as $end) {
                $blocked['most'] = max($blocked['most'], count(array_filter($allowed, static function (int $second) use ($end): bool {
                    return $second > $end - 60 && $second <= $end;
                })));
            }

            return $blocked;
        }

        public function testPagesAndCheckoutStayOpenWithinTheSameTotalLimit(): void
        {
            $before = $this->replay($this->limiter(['limit_cart_refreshes_early' => false]), 6);
            self::assertGreaterThan(0, $before['page'], 'The reported problem.');
            self::assertGreaterThan(0, $before['review']);
            self::assertSame(60, $before['most']);

            $after = $this->replay($this->limiter(), 6);
            self::assertSame(0, $after['page']);
            self::assertSame(0, $after['review']);
            self::assertGreaterThan(0, $after['cart']);
            self::assertLessThanOrEqual($before['most'], $after['most']);
        }

        public function testOneTabNeverNoticesTheEarlyLimit(): void
        {
            self::assertSame(['cart' => 0, 'review' => 0, 'page' => 0], array_slice($this->replay($this->limiter(), 1), 0, 3));
        }

        public function testOnlyTheCartRefreshStopsEarlyAndTheTotalLimitStillHolds(): void
        {
            $limiter = $this->limiter();
            for ($i = 0; $i < 40; ++$i) {
                self::assertSame('allow', $this->ask($limiter, 0, self::CART)['action']);
            }
            $refused = $this->ask($limiter, 0, self::CART);
            self::assertSame(['block', 'woocommerce_refresh', 'cart_refresh', 41, 40, true], [
                $refused['action'], $refused['profile'], $refused['reason'], $refused['count'], $refused['limit'], $refused['log_event'],
            ]);
            self::assertFalse($this->ask($limiter, 1, self::CART)['log_event'], 'One warning per minute is enough.');
            self::assertSame('allow', $this->ask($limiter, 1, self::CART, 'POST', '192.0.2.32')['action'], 'Another address has its own limit.');
            // Refused refreshes used nothing: the other 20 requests are left for pages and the checkout.
            for ($i = 0; $i < 20; ++$i) {
                self::assertSame('allow', $this->ask($limiter, 1, ...($i % 2 ? [self::REVIEW] : ['/product/', 'GET']))['action']);
            }
            foreach ([[self::REVIEW], ['/product/', 'GET'], [self::CART]] as $request) {
                $full = $this->ask($limiter, 1, ...$request);
                self::assertSame(['block', 'sustained', 60], [$full['action'], $full['reason'], $full['limit']]);
            }
        }

        public function testRetryTimeIsTheFirstMomentThatWorks(): void
        {
            // More than 64 requests, so the oldest ones are only counted in groups.
            foreach ([60 => 40, 150 => 100] as $limit => $cartLimit) {
                foreach ([0, 7] as $reviews) {
                    $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-cart-limit-' . bin2hex(random_bytes(6)));
                    $limiter = $this->limiter(['request_limit' => $limit], $storage);
                    for ($i = 0; $i < $cartLimit; ++$i) {
                        self::assertSame('allow', $this->ask($limiter, intdiv($i, 4), self::CART)['action']);
                    }
                    $last = intdiv($cartLimit, 4);
                    for ($i = 0; $i < $reviews; ++$i) {
                        self::assertSame('allow', $this->ask($limiter, $last, self::REVIEW)['action']);
                    }
                    $retry = $this->ask($limiter, $last, self::CART)['retry_after'];
                    self::assertSame('block', $this->ask($limiter, $last + $retry - 1, self::CART)['action'], "$limit/$reviews: one second early");
                    self::assertSame('allow', $this->ask($limiter, $last + $retry, self::CART)['action'], "$limit/$reviews: at the time given");
                }
            }
        }

        public function testSwitchWorksBothWaysOnTheSameCounters(): void
        {
            $storage = new FileStorage(sys_get_temp_dir() . '/shieldx-cart-limit-' . bin2hex(random_bytes(6)));
            $off = $this->limiter(['limit_cart_refreshes_early' => false], $storage);
            for ($i = 0; $i < 45; ++$i) {
                self::assertSame('allow', $this->ask($off, 0, self::CART)['action']);
            }
            self::assertSame('cart_refresh', $this->ask($this->limiter([], $storage), 1, self::CART)['reason']);
            $again = $this->ask($off, 2, self::CART);
            self::assertSame(['allow', 46, 60], [$again['action'], $again['count'], $again['limit']]);
        }

        public function testLogOnlyModeBlocksNothing(): void
        {
            $limiter = $this->limiter(['request_rate_mode' => 'log_only']);
            for ($i = 0; $i < 41; ++$i) {
                $result = $this->ask($limiter, 0, self::CART);
            }
            self::assertSame(['log', 'cart_refresh'], [$result['action'], $result['reason']]);
        }
    }
}
