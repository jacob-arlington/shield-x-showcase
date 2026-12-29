<?php

declare(strict_types=1);

namespace ShieldX\Admin;

if (!function_exists('ShieldX\Admin\esc_html')) {
    function esc_html($text): string
    {
        return htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
    }
}

if (!function_exists('ShieldX\Admin\esc_html__')) {
    function esc_html__($text, $domain = 'default'): string
    {
        unset($domain);

        return htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
    }
}

if (!function_exists('ShieldX\Admin\esc_attr')) {
    function esc_attr($text): string
    {
        return htmlspecialchars((string) $text, ENT_QUOTES, 'UTF-8');
    }
}

if (!function_exists('ShieldX\Admin\sanitize_textarea_field')) {
    function sanitize_textarea_field($text): string
    {
        return trim((string) $text);
    }
}

namespace ShieldX\Security;

if (!function_exists('ShieldX\Security\add_option')) {
    function add_option($name, $value = '', $deprecated = '', $autoload = 'yes'): bool
    {
        $hook = $GLOBALS['shieldx_limits_add_option'] ?? null;

        return ($hook === null || $hook((string) $name)) && \add_option($name, $value, $deprecated, $autoload);
    }
}

if (!function_exists('ShieldX\Security\get_transient')) {
    /** Like WordPress: what was missing once is missing until its name leaves the "notoptions" list. */
    function get_transient($key)
    {
        if (empty($GLOBALS['shieldx_limits_notoptions'])) {
            return \get_transient($key);
        }
        $missing = \wp_cache_get('notoptions', 'options') ?: [];
        if (isset($missing['_transient_' . $key])) {
            return false;
        }
        $value = \get_transient($key);
        if ($value === false) {
            \wp_cache_set('notoptions', $missing + ['_transient_' . $key => true], 'options');
        }

        return $value;
    }
}

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Admin\AdminPage;
use ShieldX\Core\Plugin;
use ShieldX\Security\ClientIpResolver;
use ShieldX\Security\MinimalWaf;
use ShieldX\Security\RateLimiter;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Security\WafSettings;
use ShieldX\Storage\FileStorage;

/** Request limits, automatic blocks and the proxy warning: gaps found by the firewall coverage review. */
final class FirewallLimitsCoverageTest extends TestCase
{
    private const EDGE = '172.70.80.10';
    private const VISITOR = '198.51.100.66';

    /** @var string */
    private $baseDir;

    /** @var array<int,array<string,mixed>> */
    private $globals;

    protected function setUp(): void
    {
        $this->baseDir = sys_get_temp_dir() . '/shieldx-limits-' . bin2hex(random_bytes(6));
        $this->globals = [$_SERVER, $_POST, $_GET];
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_current_user_can'] = [];
    }

    protected function tearDown(): void
    {
        [$_SERVER, $_POST, $_GET] = $this->globals;
        (new FileStorage($this->baseDir))->remove();
        unset($GLOBALS['shieldx_test_current_user_can'], $GLOBALS['shieldx_test_cache'], $GLOBALS['shieldx_limits_add_option'], $GLOBALS['shieldx_limits_notoptions'], $GLOBALS['shieldx_test_object_cache']['options'], $GLOBALS['shieldx_test_refused_transients']);
        \ShieldX\Core\RequestCache::clear();
    }

    // Endpoint profiles.

    /** @return array<string,array{0:string,1:string,2:string,3?:array<string,string>,4?:array<string,mixed>}> */
    public static function abusedEndpoints(): array
    {
        return [
            'WooCommerce login' => ['login_post', 'POST', '/my-account/', ['username' => 'admin', 'password' => 'x', 'login' => 'Log in']],
            'WooCommerce login, translated address' => ['login_post', 'POST', '/mein-konto/', ['username' => 'admin', 'password' => 'x', 'login' => 'Anmelden']],
            'WooCommerce registration' => ['login_post', 'POST', '/my-account/', ['email' => 'a@example.test', 'woocommerce-register-nonce' => 'n', 'register' => 'Register']],
            'WooCommerce lost password' => ['password_reset', 'POST', '/my-account/lost-password/', ['user_login' => 'admin', 'wc_reset_password' => 'true']],
            'AJAX login' => ['login_post', 'POST', '/wp-admin/admin-ajax.php', ['action' => 'ajaxlogin', 'username' => 'admin', 'password' => 'x']],
            'AJAX lost password' => ['password_reset', 'POST', '/wp-admin/admin-ajax.php', ['action' => 'ajax_lost_password', 'user_login' => 'admin']],
            'Ultimate Member login' => ['login_post', 'POST', '/login/', ['username-12' => 'admin', 'user_password-12' => 'x']],
            'JWT login' => ['login_post', 'POST', '/wp-json/jwt-auth/v1/token'],
            'JWT login, plain permalinks' => ['login_post', 'POST', '/?rest_route=/jwt-auth/v1/token'],
            'Network sign-up' => ['login_post', 'POST', '/wp-signup.php', ['user_name' => 'x', 'user_email' => 'a@example.test']],
            'REST comment' => ['comment_submission', 'POST', '/wp-json/wp/v2/comments'],
            'REST comment sent as GET' => ['comment_submission', 'GET', '/wp-json/wp/v2/comments?_method=POST'],
            'REST search' => ['search', 'GET', '/wp-json/wp/v2/search?search=a&per_page=100'],
            'REST post search' => ['search', 'GET', '/index.php/wp-json/wp/v2/posts?search=a'],
            'REST product search' => ['search', 'GET', '/?rest_route=/wc/store/v1/products&search=a'],
            'Search page address' => ['search', 'GET', '/search/shoes/'],
            'Search page address with index.php' => ['search', 'GET', '/index.php/search/shoes/page/2/'],
            'Search with HEAD' => ['search', 'HEAD', '/?s=shoes'],
            'Search with POST' => ['search', 'POST', '/?s=shoes', ['x' => '1']],
            'Search in a posted field' => ['search', 'POST', '/', ['s' => 'shoes']],
            'Classic checkout' => ['shop_checkout', 'POST', '/?wc-ajax=checkout', ['billing_first_name' => 'A']],
            'Classic checkout without scripts' => ['shop_checkout', 'POST', '/checkout/', ['woocommerce-process-checkout-nonce' => 'n']],
            'Pay for an order' => ['shop_checkout', 'POST', '/checkout/order-pay/12/', ['woocommerce_pay' => '1']],
            'Old checkout action' => ['shop_checkout', 'POST', '/wp-admin/admin-ajax.php?action=woocommerce_checkout', ['a' => 'b']],
            'Classic coupon with a tag in the action' => ['shop_checkout', 'POST', '/?wc-ajax=apply_%3Cb%3Ecoupon', ['coupon_code' => 'SAVE10']],
            'Cart page coupon with a route field' => ['shop_checkout', 'POST', '/cart/', ['coupon_code' => 'SAVE10', 'apply_coupon' => 'Apply coupon', 'rest_route' => '/x'], ['posted_rest_route' => '/x']],
            'WooCommerce login with a route field' => ['login_post', 'POST', '/my-account/', ['username' => 'admin', 'password' => 'x', 'rest_route' => '/x'], ['posted_rest_route' => '/x']],
            'WooCommerce login with a route in the query' => ['login_post', 'POST', '/my-account/?rest_route=/wp/v2/users', ['username' => 'admin', 'password' => 'x']],
            'WooCommerce login with an encoded REST address' => ['login_post', 'POST', '/my-account/..%2fwp-json%2fx', ['username' => 'admin', 'password' => 'x']],
            'WooCommerce login with coupon fields' => ['login_post', 'POST', '/my-account/', ['username' => 'admin', 'password' => 'x', 'apply_coupon' => '1', 'coupon_code' => 'x']],
            'WooCommerce lost password with coupon fields' => ['password_reset', 'POST', '/my-account/lost-password/', ['user_login' => 'admin', 'wc_reset_password' => 'true', 'apply_coupon' => '1', 'coupon_code' => 'x']],
            'WooCommerce login on the comment address' => ['login_post', 'POST', '/wp-comments-post.php', ['username' => 'admin', 'password' => 'x']],
            'WooCommerce login below a page named wp-admin' => ['login_post', 'POST', '/x/wp-admin/', ['username' => 'admin', 'password' => 'x'], ['script' => '/index.php']],
            'Comment with coupon fields' => ['comment_submission', 'POST', '/wp-comments-post.php', ['comment' => 'Hi', 'apply_coupon' => '1', 'coupon_code' => 'x']],
            'User list through a posted route' => ['rest_user_enumeration', 'POST', '/?_method=GET', ['rest_route' => '/wp/v2/users'], ['posted_rest_route' => '/wp/v2/users']],
            'Classic coupon' => ['shop_checkout', 'POST', '/?wc-ajax=apply_coupon', ['coupon_code' => 'SAVE10']],
            'Cart page coupon' => ['shop_checkout', 'POST', '/cart/', ['coupon_code' => 'SAVE10', 'apply_coupon' => 'Apply coupon']],
            'Block checkout' => ['shop_checkout', 'POST', '/wp-json/wc/store/v1/checkout'],
            'Block checkout without version' => ['shop_checkout', 'POST', '/wp-json/wc/store/checkout?_locale=user'],
            'Block coupon' => ['shop_checkout', 'POST', '/wp-json/wc/store/v1/cart/apply-coupon'],
            'Coupons in one batch' => ['shop_checkout', 'POST', '/wp-json/wc/store/v1/batch', [], ['body' => '{"requests":[{"path":"\/wc\/store\/v1\/cart\/apply-coupon"}]}']],
        ];
    }

    /**
     * @dataProvider abusedEndpoints
     * @param array<string,string> $fields
     * @param array<string,mixed> $extra
     */
    public function testEnabledProfilesStopFloodsOnTheseEndpoints(string $profile, string $method, string $uri, array $fields = [], array $extra = []): void
    {
        $request = $extra + $this->request($method, $uri, $fields);
        self::assertSame($profile, RateLimiter::endpointProfileForRequest($request));

        $actions = $this->actions($this->limiter(['endpoint_profiles' => $this->profiles()]), array_fill(0, 60, $request));
        self::assertSame(0, $actions['log']);
        self::assertGreaterThanOrEqual(30, $actions['block']);

        // Profiles stay off until the owner turns them on.
        self::assertSame(['allow' => 60, 'log' => 0, 'block' => 0], $this->actions($this->limiter(['burst_limit' => 1000, 'request_rate_mode' => 'enforce']), array_fill(0, 60, $request)));
    }

    /** @return array<string,array{0:string,1:string,2?:array<string,string>,3?:array<string,mixed>}> */
    public static function ordinaryRequests(): array
    {
        return [
            'Home page' => ['GET', '/'],
            'Page about searching' => ['GET', '/research/shoes/'],
            'Page named search' => ['GET', '/search/'],
            'Empty search' => ['GET', '/?s='],
            'Long ad link' => ['GET', '/shop/?utm_source=a&gclid=' . str_repeat('Ab1-', 100) . '&fbclid=IwAR0'],
            'Contact form' => ['POST', '/contact/', ['name' => 'Anna', 'email' => 'a@example.test', 'message' => 'My password and login do not work']],
            'Newsletter' => ['POST', '/', ['email' => 'a@example.test']],
            'Order tracking' => ['POST', '/order-tracking/', ['orderid' => '12', 'order_email' => 'a@example.test', 'track' => 'Track']],
            'Account details' => ['POST', '/my-account/edit-account/', ['account_email' => 'a@example.test', 'password_current' => 'a', 'password_1' => 'b', 'password_2' => 'b']],
            'Checkout totals' => ['POST', '/?wc-ajax=update_order_review', ['security' => 'n', 'post_data' => 'billing_email=a%40example.test']],
            'Cart quantity' => ['POST', '/cart/', ['update_cart' => 'Update cart', 'coupon_code' => '', 'cart' => 'x']],
            'Add to cart' => ['POST', '/?wc-ajax=add_to_cart', ['product_id' => '5', 'quantity' => '1']],
            'Block cart quantity' => ['POST', '/wp-json/wc/store/v1/cart/update-item'],
            'Block batch' => ['POST', '/wp-json/wc/store/v1/batch', [], ['body' => '{"requests":[{"path":"/wc/store/v1/cart/add-item"}]}']],
            'Block checkout opens' => ['GET', '/wp-json/wc/store/v1/checkout'],
            'Block checkout address changes' => ['PUT', '/wp-json/wc/store/v1/checkout?__experimental_calc_totals=true'],
            'JWT check by an app' => ['POST', '/wp-json/jwt-auth/v1/token/validate'],
            'Editor saves a post' => ['POST', '/wp-json/wp/v2/posts/12'],
            'Editor changes a comment' => ['POST', '/wp-json/wp/v2/comments/12'],
            'Comments are read' => ['GET', '/wp-json/wp/v2/comments?post=5'],
            'Editor looks up a link while typing' => ['GET', '/wp-json/wp/v2/search?search=pri&type=post', [], ['signed_in_editor' => true]],
            'Editor looks up a picture' => ['GET', '/wp-json/wp/v2/media?search=logo', [], ['signed_in_editor' => true]],
            'AJAX without a login' => ['POST', '/wp-admin/admin-ajax.php', ['action' => 'load_more', 'page' => '2']],
            'AJAX search widget field' => ['POST', '/wp-admin/admin-ajax.php', ['action' => 'my_filter', 's' => 'shoe']],
            'App creates a customer with form fields' => ['POST', '/wp-json/wc/v3/customers', ['username' => 'a', 'email' => 'a@example.test', 'password' => 'b']],
            'Form with a route field' => ['POST', '/contact/', ['email' => 'a@example.test', 'rest_route' => '/x'], ['posted_rest_route' => '/x']],
            'Other WooCommerce action with a tag' => ['POST', '/?wc-ajax=add_%3Cb%3Eto_cart', ['product_id' => '5']],
            'Mail settings, server names the file' => ['POST', '/wp-admin/options-general.php?page=mail', ['username' => 'a', 'password' => 'b'], ['script' => '/wp-admin/options-general.php']],
            'Mail settings in the dashboard' => ['POST', '/wp-admin/admin.php?page=mail', ['username' => 'a', 'password' => 'b']],
        ];
    }

    /**
     * @dataProvider ordinaryRequests
     * @param array<string,string> $fields
     * @param array<string,mixed> $extra
     */
    public function testOrdinaryRequestsBelongToNoProfile(string $method, string $uri, array $fields = [], array $extra = []): void
    {
        self::assertSame('', RateLimiter::endpointProfileForRequest($extra + $this->request($method, $uri, $fields)));
    }

    public function testShoppersNeverReachTheEnabledProfiles(): void
    {
        $limiter = $this->limiter(['endpoint_profiles' => $this->profiles()]);
        $visit = [
            $this->request('POST', '/my-account/', ['username' => 'anna', 'password' => 'wrong']),
            $this->request('POST', '/my-account/', ['username' => 'anna', 'password' => 'wrong']),
            $this->request('POST', '/my-account/', ['username' => 'anna', 'password' => 'right']),
            $this->request('GET', '/?s=blue+shirt'),
            $this->request('POST', '/?wc-ajax=apply_coupon', ['coupon_code' => 'SAVE']),
            $this->request('POST', '/?wc-ajax=apply_coupon', ['coupon_code' => 'SAVE10']),
            $this->request('POST', '/?wc-ajax=checkout', ['billing_email' => '']),
            $this->request('POST', '/?wc-ajax=checkout', ['billing_email' => 'a@example.test']),
        ];
        // A search box asks once per letter, and the visitor then opens the result page.
        for ($i = 1; $i <= 14; $i++) {
            $visit[] = $this->request('GET', '/wp-json/wc/store/v1/products?search=' . substr('blue shirt long', 0, $i));
        }
        $visit[] = $this->request('GET', '/?s=blue+shirt+long');

        self::assertSame(['allow' => count($visit), 'log' => 0, 'block' => 0], $this->actions($limiter, $visit));
    }

    // Orders and coupons in a REST batch.

    /** @return array<string,array{0:int,1:array<string,mixed>}> number of orders and coupons in the batch, and the request */
    public static function shopBatches(): array
    {
        $json = static function (string $entries, string $uri = '/wp-json/wc/store/v1/batch'): array {
            return ['uri' => $uri, 'body' => '{"requests":[' . $entries . ']}'];
        };
        $form = 'requests[0][path]=/wc/store/v1/cart/add-item&requests[1][path]=%2Fwc%2Fstore%2Fv1%2Fcheckout&requests[1][method]=POST';
        $parsed = [];
        parse_str($form, $parsed);
        $coupon = '{"path":"/wc/store/v1/cart/apply\u002dcoupon","method":"POST","body":{"code":"a"}}';

        return [
            'Order after a cart change' => [1, $json('{"path":"/wc/store/v1/cart/add-item","method":"POST"},{"path":"/wc/store/v1/checkout","method":"POST"}')],
            'Two orders' => [2, $json('{"path":"/wc/store/v1/checkout"},{"path":"\/wc\/store\/checkout"}')],
            'Order that exists already' => [1, $json('{"path":"/wc/store/v1/checkout/12?key=a"}')],
            'Escaped coupon' => [1, $json($coupon)],
            'Coupon list' => [1, $json('{"path":"/wc/store/v1/cart/coupons","method":"POST"}')],
            'Escaped letters and upper case' => [1, $json('{"\u0070ath":"/WC/Store/v1/\u0063heckOut"}')],
            'Query and host around the path' => [3, $json('{"path":"/wc/store/v1/checkout?a=/x"},{"path":"//x/wc/store/v1/checkout"},{"path":"https://x/wc/store/v1/checkout#a"}')],
            'Doubled slashes' => [1, $json('{"path":"/wc//store/v1/checkout"}')],
            'Batch named in the address' => [1, $json($coupon, '/?rest_route=/wc/store/v1/batch')],
            'Batch without version' => [1, $json($coupon, '/index.php/wp-json/wc/store/batch/')],
            'Batch of WordPress' => [1, $json($coupon, '/wp-json/batch/v1')],
            'Form body' => [1, ['body' => $form, 'content_type' => 'application/x-www-form-urlencoded']],
            'Form with files' => [1, ['body' => '', 'content_type' => 'multipart/form-data; boundary=x', 'posted_fields' => $parsed]],
            'List in the address' => [1, ['uri' => '/wp-json/wc/store/v1/batch?' . $form, 'body' => '{}']],
            'Twenty coupons' => [20, $json(implode(',', array_fill(0, 20, $coupon)))],
            // WooCommerce refuses this one. Only the first 25 entries are read.
            'Huge batch' => [25, $json(implode(',', array_fill(0, 1500, $coupon)))],
        ];
    }

    /**
     * @dataProvider shopBatches
     * @param array<string,mixed> $request
     */
    public function testEachOrderAndCouponInABatchCounts(int $orders, array $request): void
    {
        $request += $this->request('POST', $request['uri'] ?? '/wp-json/wc/store/v1/batch');
        self::assertSame('shop_checkout', RateLimiter::endpointProfileForRequest($request));

        // Room for two batches and one order. A third batch fits only when it holds one order.
        $limiter = $this->shopLimiter(2 * $orders + 1);
        $counts = [];
        for ($i = 0; $i < 3; $i++) {
            $result = $limiter->assessRequest($request);
            $counts[] = [$result['action'], $result['count'], $result['burst_count']];
        }
        self::assertSame([
            ['allow', $orders, $orders],
            ['allow', 2 * $orders, 2 * $orders],
            [$orders === 1 ? 'allow' : 'block', 3 * $orders, $orders === 1 ? 3 : 2 * $orders],
        ], $counts);
        $single = $this->request('POST', '/wp-json/wc/store/v1/checkout');
        self::assertSame($orders === 1 ? 'block' : 'allow', $limiter->assessRequest($single)['action'], 'Orders sent alone and in a batch share one counter.');
        self::assertSame('block', $limiter->assessRequest($single)['action']);
    }

    public function testABatchOverTheLimitNeverPassesAndSaysWhenThereIsRoom(): void
    {
        $batch = $this->batch(array_fill(0, 5, ['path' => '/wc/store/v1/checkout']));
        foreach (['limiter', 'fallbackLimiter'] as $create) {
            (new FileStorage($this->baseDir))->remove();
            $limiter = $this->shopLimiter(4, $create);
            self::assertSame(['allow' => 0, 'log' => 0, 'block' => 10], $this->actions($limiter, array_fill(0, 10, $batch)));
            self::assertGreaterThanOrEqual(60, $limiter->assessRequest($batch)['retry_after']);
            // A refused batch made no order, so it does not use up the limit.
            $single = $this->batch([['path' => '/wc/store/v1/checkout']]);
            self::assertSame(['allow' => 4, 'log' => 0, 'block' => 1], $this->actions($limiter, array_fill(0, 5, $single)));
        }
    }

    public function testABlockCheckoutWithCartBatchesIsNotCounted(): void
    {
        $limiter = $this->shopLimiter(2);
        $cart = $this->batch([
            ['path' => '/wc/store/v1/cart/update-customer', 'method' => 'POST', 'body' => ['billing_address' => ['company' => 'apply-coupon /wc/store/v1/checkout']]],
            ['path' => '/wc/store/v1/cart/select-shipping-rate', 'method' => 'POST'],
            ['path' => '/wc/store/v1/cart/remove-coupon', 'method' => 'POST'],
            ['path' => '/wc/store/v1/cart/coupons', 'method' => 'DELETE'],
            ['path' => '/wc/store/v1/checkout?__experimental_calc_totals=true', 'method' => 'PUT'],
        ]);
        self::assertSame('', RateLimiter::endpointProfileForRequest($cart));
        $visit = array_fill(0, 30, $cart);
        $visit[] = $this->batch([['path' => '/wc/store/v1/cart/apply-coupon', 'method' => 'POST']]);
        $visit[] = $this->request('POST', '/wp-json/wc/store/v1/checkout');
        self::assertSame(['allow' => 32, 'log' => 0, 'block' => 0], $this->actions($limiter, $visit));
    }

    public function testBatchesWithoutAReadableListKeepTheirBehaviour(): void
    {
        foreach ([
            '', 'null', '[]', '{"requests":"a"}', '{"requests":[{"path":"/wc/store/v1/cart/add-item"',
            '{"requests":[1,null,"/wc/store/v1/checkout",{"path":["/wc/store/v1/checkout"]},{"path":"///"},{"path":"/wc/store/v1/checkout","method":["POST"]}]}',
        ] as $body) {
            self::assertSame('', RateLimiter::endpointProfileForRequest(['body' => $body] + $this->batch([])), $body);
        }
        $cut = ['body' => '{"requests":[{"path":"/wc/store/v1/cart/apply-coupon"},{"path":"/wc/store/v1/cart/apply-coupon"'] + $this->batch([]);
        self::assertSame(1, $this->shopLimiter(5)->assessRequest($cut)['count']);
        // Only the start of a very long body is known. An order can stand after it.
        $long = ['body' => '{"a":"' . str_repeat('x', 5000), 'body_truncated' => true] + $this->batch([]);
        self::assertSame('shop_checkout', RateLimiter::endpointProfileForRequest($long));
        self::assertSame(25, $this->shopLimiter(60)->assessRequest($long)['count']);
        self::assertSame('', RateLimiter::endpointProfileForRequest($long + ['posted_fields' => ['requests' => [['path' => '/wc/store/v1/cart/add-item']]]]));
        self::assertSame('', RateLimiter::endpointProfileForRequest(['uri' => '/wp-json/wc/store/v1/cart/add-item'] + $long));
        // Without the shop profile a batch is one ordinary request.
        $batch = $this->batch(array_fill(0, 20, ['path' => '/wc/store/v1/checkout']));
        $result = $this->limiter(['request_rate_enabled' => true, 'request_rate_mode' => 'enforce'])->assessRequest($batch);
        self::assertSame(['global', 1], [$result['profile'], $result['count']]);
    }

    public function testOneExtraFieldDoesNotHideARequestFromTheEnabledProfile(): void
    {
        $fields = ['username' => 'a', 'password' => 'b', 'woocommerce_pay' => '1'];
        foreach (['login_post', 'shop_checkout'] as $profile) {
            $limiter = $this->limiter(['endpoint_profiles' => array_intersect_key($this->profiles(), [$profile => 1])]);
            self::assertSame($profile, $limiter->assessRequest($this->request('POST', '/x/', $fields))['profile']);
        }
        // A password reset still counts as a login when only the login profile is on.
        $limiter = $this->limiter(['endpoint_profiles' => array_intersect_key($this->profiles(), ['login_post' => 1])]);
        self::assertSame('login_post', $limiter->assessRequest($this->request('POST', '/my-account/lost-password/', ['wc_reset_password' => 'true', 'user_login' => 'a']))['profile']);
    }

    /** Without a client address and without profiles, a login still has its own counter, whatever fields are added. */
    public function testOneExtraFieldDoesNotHideALoginWithoutAClientAddress(): void
    {
        foreach ([[], ['woocommerce_pay' => '1']] as $extra) {
            $limiter = $this->limiter(['mode' => 'enforce', 'request_rate_enabled' => true, 'request_rate_mode' => 'enforce', 'request_limit' => 20, 'burst_limit' => 10]);
            $request = ['ip' => 'unknown'] + $this->request('POST', '/x/', ['username' => 'a', 'password' => 'b'] + $extra);
            $result = $limiter->assessRequest($request);
            self::assertSame(['login_post', false], [$result['profile'], !empty($result['skipped'])], (string) json_encode($extra));
        }
        $order = ['ip' => 'unknown'] + $this->request('POST', '/x/', ['woocommerce_pay' => '1']);
        self::assertTrue($this->limiter(['request_rate_enabled' => true])->assessRequest($order)['skipped']);
    }

    public function testAFailedStorageNeverClosesTheCheckout(): void
    {
        $limiter = $this->fallbackLimiter(['endpoint_profiles' => $this->profiles()]);
        $GLOBALS['shieldx_test_options']['shieldx_rl_lock_requests'] = ['token' => 'other', 'until' => time() + 60];
        self::assertSame('allow', $limiter->assessRequest($this->request('POST', '/?wc-ajax=checkout', ['a' => 'b']))['action']);
        self::assertSame('block', $limiter->assessRequest($this->request('POST', '/my-account/', ['username' => 'a', 'password' => 'b']))['action']);
    }

    // OPTIONS and robots.txt.

    public function testOptionsAndRobotsFloodsAreLimited(): void
    {
        foreach ([
            ['OPTIONS', '/?s=term'], ['options', '/wp-json/wp/v2/posts?per_page=100&_embed=1'], ['OPTIONS', '/wp-login.php'],
            ['GET', '/robots.txt?s=term'], ['POST', '/robots.txt'], ['GET', '/ROBOTS.TXT'], ['OPTIONS', '/robots.txt'],
        ] as [$method, $uri]) {
            $limiter = $this->limiter(['request_rate_mode' => 'enforce', 'request_limit' => 60, 'burst_limit' => 20]);
            $actions = $this->actions($limiter, array_fill(0, 200, $this->request($method, $uri)));
            self::assertGreaterThanOrEqual(160, $actions['block'], $method . ' ' . $uri);
            // The support action for one address frees every counter.
            $limiter->clearIp(self::VISITOR);
            self::assertSame('allow', $limiter->assessRequest($this->request($method, $uri))['action'], $method . ' ' . $uri);
        }
    }

    public function testCrossOriginShopIsNotLimitedSoonerByItsPreflights(): void
    {
        $limiter = $this->limiter(['request_rate_mode' => 'enforce', 'request_limit' => 120, 'burst_limit' => 40]);
        $requests = [];
        for ($i = 0; $i < 40; $i++) {
            $preflight = $this->request('OPTIONS', '/wp-json/wc/store/v1/cart');
            $preflight['headers'] = ['origin' => 'https://shop.example', 'access-control-request-method' => 'GET'];
            array_push($requests, $preflight, $this->request('GET', '/wp-json/wc/store/v1/cart'));
        }
        self::assertSame(['allow' => 80, 'log' => 0, 'block' => 0], $this->actions($limiter, $requests));
    }

    public function testAnotherMethodInTheAddressDoesNotUseTheOptionsLimit(): void
    {
        $limiter = $this->limiter(['request_rate_mode' => 'enforce', 'endpoint_profiles' => $this->profiles()]);
        self::assertSame('rest_user_enumeration', $limiter->assessRequest($this->request('OPTIONS', '/wp-json/wp/v2/users?_method=GET'))['profile']);
        self::assertSame('options', $limiter->assessRequest($this->request('OPTIONS', '/wp-json/wp/v2/users'))['profile']);
    }

    public function testPlainRobotsFileStaysFree(): void
    {
        foreach (['GET', 'HEAD'] as $method) {
            self::assertTrue(RateLimiter::isSkippedRequest(['script' => '/index.php'] + $this->request($method, '/robots.txt')));
        }
    }

    // Database fallback.

    public function testFallbackWritesLessAndABlockedVisitorNeedsNoLock(): void
    {
        $limiter = $this->fallbackLimiter(['request_rate_mode' => 'enforce', 'request_limit' => 10]);
        for ($i = 0; $i < 256; $i++) {
            $limiter->assessRequest(['ip' => '192.0.2.' . $i] + $this->request('GET', '/'));
        }
        self::assertLessThan(50000, strlen(serialize(get_transient('shieldx_rl_state_requests'))));

        $actions = $this->actions($limiter, array_fill(0, 15, $this->request('GET', '/')));
        self::assertSame(['allow' => 10, 'log' => 0, 'block' => 5], $actions);

        // Another worker holds the lock.
        $stored = get_transient('shieldx_rl_state_requests');
        $GLOBALS['shieldx_test_options']['shieldx_rl_lock_requests'] = ['token' => 'other', 'until' => time() + 60];
        $blocked = $limiter->assessRequest($this->request('GET', '/'));
        self::assertSame(['block', true], [$blocked['action'], $blocked['storage_ready']]);
        self::assertFalse($limiter->assessRequest(['ip' => '203.0.113.99'] + $this->request('GET', '/'))['storage_ready']);
        self::assertSame($stored, get_transient('shieldx_rl_state_requests'));
    }

    public function testFallbackLoginCheckRefusesALockedVisitorWithoutTheLockAndFailsClosedForOthers(): void
    {
        $limiter = $this->fallbackLimiter(['login_failure_limit' => 2]);
        $busy = ['token' => 'other', 'until' => time() + 60];
        $GLOBALS['shieldx_test_options']['shieldx_rl_lock_logins'] = $busy;
        self::assertFalse($limiter->loginLockoutStatus(self::VISITOR, 'admin')['storage_ready'], 'No stored state can also mean a failed read.');

        unset($GLOBALS['shieldx_test_options']['shieldx_rl_lock_logins']);
        $limiter->recordLoginFailure(self::VISITOR, 'admin');
        $limiter->recordLoginFailure(self::VISITOR, 'admin');
        $GLOBALS['shieldx_test_options']['shieldx_rl_lock_logins'] = $busy;
        $owner = $limiter->loginLockoutStatus('203.0.113.5', 'owner');
        self::assertSame([false, false], [$owner['storage_ready'], $owner['locked']], 'The next failure could not be stored.');
        self::assertTrue($limiter->loginLockoutStatus(self::VISITOR, 'admin')['locked']);
        self::assertFalse($limiter->recordLoginFailure('203.0.113.6', 'admin')['storage_ready'], 'A new failure still needs the lock.');
    }

    public function testNoPasswordIsCheckedWhileFailuresCannotBeStored(): void
    {
        $limiter = $this->fallbackLimiter([]);
        $limiter->recordLoginFailure('203.0.113.50', 'someone');
        $guesses = function () use ($limiter): int {
            $reached = 0;
            for ($i = 0; $i < 20; $i++) {
                $status = $limiter->loginLockoutStatus(self::VISITOR, 'admin');
                if ($status['storage_ready'] && !$status['locked']) {
                    $reached++;
                    $limiter->recordLoginFailure(self::VISITOR, 'admin');
                }
            }

            return $reached;
        };

        $GLOBALS['shieldx_test_options']['shieldx_rl_lock_logins'] = ['token' => 'other', 'until' => time() + 60];
        self::assertSame(0, $guesses(), 'Another worker holds the lock.');

        unset($GLOBALS['shieldx_test_options']['shieldx_rl_lock_logins']);
        $GLOBALS['shieldx_test_refused_transients'] = ['shieldx_rl_state_logins'];
        $GLOBALS['shieldx_limits_add_option'] = static function (): bool {
            return false;
        };
        self::assertSame(0, $guesses(), 'The database refuses writes.');

        unset($GLOBALS['shieldx_test_refused_transients'], $GLOBALS['shieldx_limits_add_option']);
        self::assertSame(5, $guesses(), 'With a working database the normal limit counts.');
    }

    public function testFirstFallbackRowKeepsTheCountsOfAnotherWorker(): void
    {
        $limiter = $this->fallbackLimiter(['request_rate_mode' => 'enforce']);
        $other = ['requests' => ['other' => ['ip' => '192.0.2.9', 'last_seen' => time(), 'events' => [time()]]], 'logins' => [], 'updated_at' => 0];
        $GLOBALS['shieldx_limits_notoptions'] = true;
        wp_cache_set('notoptions', ['unrelated' => true, 'shieldx_rl_lock_requests' => true], 'options');
        // The other worker stores its row after this request looked and before this request gets the lock.
        $GLOBALS['shieldx_limits_add_option'] = static function (string $name) use ($other): bool {
            self::assertArrayNotHasKey($name, wp_cache_get('notoptions', 'options'));
            set_transient('shieldx_rl_state_requests', $other, 60);

            return true;
        };
        $limiter->assessRequest($this->request('GET', '/'));

        self::assertCount(2, \get_transient('shieldx_rl_state_requests')['requests']);
        self::assertSame(['unrelated' => true], wp_cache_get('notoptions', 'options'));
    }

    // Automatic blocks.

    public function testAutomaticBlockCoversTheWholeIpv6Connection(): void
    {
        $blocks = [];
        for ($i = 1; $i <= 50; $i++) {
            $blocks = WafSettings::addAutomaticBlock($blocks, '2a02:8108:1:2::' . dechex($i), time() + 300, 'Test')['blocks'];
        }
        self::assertSame(['2a02:8108:1:2::/64'], array_column($blocks, 'value'));
        $settings = new WafSettings(['mode' => 'temporary', 'temporary_blocks' => $blocks]);
        self::assertSame('block', $settings->assessRequest(['ip' => '2a02:8108:1:2:8d3f:91aa:7c1:55e2'])['action']);
        self::assertSame('inspect', $settings->assessRequest(['ip' => '2a02:8108:1:3::1'])['action']);

        // Translated IPv4 visitors share one /64, and IPv4 blocks stay exact.
        foreach (['64:ff9b::c633:6407', '198.51.100.7'] as $ip) {
            self::assertSame([$ip], array_column(WafSettings::addAutomaticBlock([], $ip, time() + 300, 'Test')['blocks'], 'value'));
        }

        // The administrator removes it with the address from the log, and cannot block the own connection by its range.
        $page = $this->page();
        self::assertSame([], $this->call($page, 'removeTemporaryIpBlocks', $blocks, '2a02:8108:1:2::7'));
        self::assertSame($blocks, $this->call($page, 'removeTemporaryIpBlocks', $blocks, '2a02:8108:1:3::7'));
        self::assertTrue($this->call($page, 'isCurrentWafClientIp', '2a02:8108:1:2::/64', ['ip' => '2a02:8108:1:2::7']));
        self::assertFalse($this->call($page, 'isCurrentWafClientIp', '2a02:8108:1:2::/64', ['ip' => '2a02:8108:1:3::7']));
        self::assertSame(1, $settings->emergencySafeModeForIp('2a02:8108:1:2::7')['temporary_blocks_removed']);
    }

    public function testActionsForOneAddressKeepTheOwnersNetworkBlock(): void
    {
        $page = $this->page();
        $_SERVER = ['REMOTE_ADDR' => '203.0.113.9', 'REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-admin/admin-post.php'];
        $ip = '2a02:8108:1:2::1';
        $single = ['id' => 'single', 'type' => 'ip', 'value' => $ip, 'expires_at' => time() + 300];
        $manual = ['id' => 'manual', 'type' => 'ip', 'value' => '2a02:8108:1:2::/64', 'expires_at' => time() + 86400];
        $automatic = WafSettings::addAutomaticBlock([], $ip, time() + 300, 'Test')['blocks'][0];
        $method = new \ReflectionMethod($page, 'applyWafAccessAction');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        foreach (['block_ip' => [$manual, $automatic], 'allow_ip' => [$manual], 'remove_ip_blocks' => [$manual]] as $action => $kept) {
            $allow = $block = $reputation = '';
            $blocks = [$single, $manual, $automatic];
            $arguments = [$action . '|' . $this->call($page, 'wafAccessEncodeActionValue', $ip), &$allow, &$block, &$reputation, &$blocks];
            self::assertSame('', $method->invokeArgs($page, $arguments), $action);
            self::assertSame($kept, $blocks, $action);
        }
    }

    public function testAutomaticBlockNeverHitsASharedProxyAddress(): void
    {
        $unset = [];
        $listed = ['trusted_proxy_header' => 'cf_connecting_ip', 'trusted_proxy_cidrs' => ['172.64.0.0/13']];
        $forwarded = ['HTTP_X_FORWARDED_FOR' => self::VISITOR];
        foreach ([
            'Cloudflare' => [$unset, self::EDGE, ['HTTP_CF_CONNECTING_IP' => self::VISITOR]],
            'Cloudflare, visitor names the edge' => [$unset, self::EDGE, ['HTTP_CF_CONNECTING_IP' => self::VISITOR, 'HTTP_X_FORWARDED_FOR' => self::EDGE]],
            'Load balancer in the data centre' => [$unset, '10.0.0.5', $forwarded],
            'Load balancer without headers' => [$unset, '10.0.0.5', []],
            'Carrier network' => [$unset, '100.64.0.9', []],
            'Other CDN' => [$unset, '151.101.1.10', $forwarded],
            'Other CDN with X-Real-IP' => [$unset, '151.101.1.10', ['HTTP_X_REAL_IP' => self::VISITOR]],
            'Other CDN with Forwarded' => [$unset, '151.101.1.10', ['HTTP_FORWARDED' => 'for="[2001:db8::7]";proto=https']],
            'Listed proxy without its header' => [$listed, self::EDGE, []],
            'Picture on another website' => [$unset, self::VISITOR, ['HTTP_SEC_FETCH_SITE' => 'cross-site', 'HTTP_SEC_FETCH_DEST' => 'image']],
        ] as $case => [$settings, $peer, $headers]) {
            self::assertSame('', $this->automaticBlock($settings, $peer, $headers), $case);
        }

        foreach ([
            'Direct attacker' => [$unset, self::VISITOR, []],
            'Attack from a page of this site' => [$unset, self::VISITOR, ['HTTP_SEC_FETCH_SITE' => 'same-origin']],
            'Address restored by the server' => [$unset, self::VISITOR, ['HTTP_CF_CONNECTING_IP' => self::VISITOR] + $forwarded],
            'Restored behind two proxies' => [$unset, self::VISITOR, ['HTTP_X_FORWARDED_FOR' => self::VISITOR . ', 151.101.1.10', 'HTTP_X_FORWARDED_PROTO' => 'https']],
            'Listed proxy' => [$listed, self::EDGE, ['HTTP_CF_CONNECTING_IP' => self::VISITOR]],
            'Direct attacker who invents headers although the proxies are listed' => [$listed, self::VISITOR, ['HTTP_X_FORWARDED_FOR' => '203.0.113.1']],
        ] as $case => [$settings, $peer, $headers]) {
            self::assertSame(self::VISITOR, $this->automaticBlock($settings, $peer, $headers), $case);
        }
    }

    // Proxy warning.

    public function testCloudflareWithoutSettingsIsNamedAndTheButtonFixesIt(): void
    {
        $server = ['REMOTE_ADDR' => self::EDGE, 'HTTP_CF_CONNECTING_IP' => self::VISITOR, 'HTTP_X_FORWARDED_FOR' => self::VISITOR];
        $proxy = $this->proxy([], $server);
        self::assertSame(['cf_connecting_ip', true], [$proxy['header'], $proxy['cloudflare']]);
        self::assertSame(self::EDGE, $this->globalsRequest([], $server)['ip'], 'No header is trusted by itself.');

        $page = $this->page();
        $html = $this->warning($page, $proxy);
        foreach ([self::EDGE, 'CF-Connecting-IP', 'Trusted proxy CIDRs', 'name="use_cloudflare_proxy"', 'form="shieldx-waf-settings-form"'] as $text) {
            self::assertStringContainsString($text, $html);
        }

        // Enter in a field presses the first submit button of the form, also one that stands above it. That must be the save.
        self::assertSame(2, preg_match_all('/<button type="submit"[^>]*>/', $html, $buttons));
        self::assertStringContainsString('form="shieldx-waf-settings-form"', $buttons[0][0]);
        self::assertStringNotContainsString('name=', $buttons[0][0]);
        self::assertStringContainsString('name="use_cloudflare_proxy"', $buttons[0][1]);

        $_POST = ['use_cloudflare_proxy' => '1', 'trusted_proxy_header' => '', 'trusted_proxy_cidrs' => '10.0.0.5'];
        $saved = (new WafSettings($this->call($page, 'postedTrustedProxy', [], $proxy)))->all();
        self::assertSame('cf_connecting_ip', $saved['trusted_proxy_header']);
        self::assertEqualsCanonicalizing(array_merge(['10.0.0.5'], ClientIpResolver::CLOUDFLARE_RANGES), $saved['trusted_proxy_cidrs']);
        self::assertSame(self::VISITOR, $this->globalsRequest($saved, $server)['ip']);
        self::assertSame([], $this->proxy($saved, $server), 'The warning goes away.');

        // The button does nothing when this request did not come from Cloudflare.
        self::assertSame('', $this->call($page, 'postedTrustedProxy', [], $this->proxy([], ['REMOTE_ADDR' => self::VISITOR, 'HTTP_CF_CONNECTING_IP' => '203.0.113.1']))['trusted_proxy_header']);
        $_POST = ['trusted_proxy_header' => 'x_real_ip', 'trusted_proxy_cidrs' => '10.0.0.5'];
        self::assertSame(['trusted_proxy_header' => 'x_real_ip', 'trusted_proxy_cidrs' => '10.0.0.5'], $this->call($page, 'postedTrustedProxy', [], $proxy));
    }

    public function testOtherProxiesNameTheSettingWithoutAButton(): void
    {
        $chain = self::VISITOR . ', ' . self::EDGE;
        foreach ([
            [['REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => self::VISITOR], 'x_forwarded_for'],
            [['REMOTE_ADDR' => '151.101.1.10', 'HTTP_X_REAL_IP' => self::VISITOR], 'x_real_ip'],
            [['REMOTE_ADDR' => '10.0.0.5', 'HTTP_X_FORWARDED_FOR' => $chain, 'HTTP_CF_CONNECTING_IP' => self::VISITOR], 'x_forwarded_for'],
        ] as [$server, $header]) {
            $proxy = $this->proxy([], $server);
            self::assertSame($header, $proxy['header']);
            $html = $this->warning($this->page(), $proxy);
            self::assertStringContainsString($server['REMOTE_ADDR'], $html);
            self::assertStringNotContainsString('<button', $html);
            // What the notice says really gives the visitor address.
            $settings = ['trusted_proxy_header' => $proxy['header'], 'trusted_proxy_cidrs' => $proxy['ranges']];
            self::assertSame(self::VISITOR, $this->globalsRequest($settings, $server)['ip']);
        }
    }

    public function testNoProxyWarningForCorrectAddresses(): void
    {
        foreach ([
            'No proxy' => ['REMOTE_ADDR' => self::VISITOR],
            'Restored by the server' => ['REMOTE_ADDR' => self::VISITOR, 'HTTP_CF_CONNECTING_IP' => self::VISITOR, 'HTTP_X_FORWARDED_FOR' => self::VISITOR],
            'Restored IPv6, other spelling' => ['REMOTE_ADDR' => '2001:db8::7', 'HTTP_CF_CONNECTING_IP' => '2001:0db8:0:0::0007'],
            'Only the scheme' => ['REMOTE_ADDR' => self::VISITOR, 'HTTP_X_FORWARDED_PROTO' => 'https', 'HTTP_VIA' => '1.1 varnish'],
            'Unreadable header' => ['REMOTE_ADDR' => self::VISITOR, 'HTTP_X_FORWARDED_FOR' => 'unknown'],
            'Office proxy of the visitor' => ['REMOTE_ADDR' => self::VISITOR, 'HTTP_X_FORWARDED_FOR' => '192.168.1.20', 'HTTP_VIA' => '1.1 squid'],
        ] as $case => $server) {
            self::assertSame('', $this->warning($this->page(), $this->proxy([], $server)), $case);
        }
    }

    /**
     * @param array<string,mixed> $settings
     * @param array<string,string> $server
     * @return array<string,mixed>
     */
    private function globalsRequest(array $settings, array $server): array
    {
        $_SERVER = $server + ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'QUERY_STRING' => '', 'SCRIPT_NAME' => '/index.php'];

        return MinimalWaf::requestFromGlobals(new WafSettings($settings), false);
    }

    /**
     * @param array<string,mixed> $settings
     * @param array<string,string> $server
     * @return array<string,mixed>
     */
    private function proxy(array $settings, array $server): array
    {
        return (new WafSettings($settings))->unlistedProxy($this->globalsRequest($settings, $server));
    }

    /**
     * The address that the firewall stores after a match in temporary mode.
     *
     * @param array<string,mixed> $settings
     * @param array<string,string> $headers
     */
    private function automaticBlock(array $settings, string $peer, array $headers): string
    {
        require_once __DIR__ . '/support/ReputationFeedDatabase.php';
        $old = $GLOBALS['wpdb'] ?? null;
        try {
            $GLOBALS['wpdb'] = new ReputationFeedDatabase();
            $settings += ['mode' => 'temporary'];
            update_option(WafSettings::OPTION_NAME, $settings);
            \ShieldX\Core\RequestCache::clear();
            $plugin = (new \ReflectionClass(Plugin::class))->newInstanceWithoutConstructor();
            $this->call($plugin, 'syncWafRuleTemporaryBlock', $this->globalsRequest($settings, ['REMOTE_ADDR' => $peer] + $headers), ['blocking_rules' => ['SX-WAF-CRS-001']]);

            return implode(',', array_column(get_option(WafSettings::OPTION_NAME)['temporary_blocks'] ?? [], 'value'));
        } finally {
            $GLOBALS['wpdb'] = $old;
        }
    }

    /** @param array<string,mixed> $proxy */
    private function warning(AdminPage $page, array $proxy): string
    {
        ob_start();
        $this->call($page, 'renderUnlistedProxyWarning', $proxy);

        return trim((string) ob_get_clean());
    }

    private function page(): AdminPage
    {
        return (new \ReflectionClass(AdminPage::class))->newInstanceWithoutConstructor();
    }

    /** @return mixed */
    private function call(object $object, string $name, ...$arguments)
    {
        $method = new \ReflectionMethod($object, $name);
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        return $method->invoke($object, ...$arguments);
    }

    /** @return array<string,array<string,mixed>> Every profile on, with the limits that the settings page suggests. */
    private function profiles(): array
    {
        return array_fill_keys(RateLimitSettings::ENDPOINT_PROFILES, ['enabled' => true, 'mode' => 'enforce']);
    }

    private function shopLimiter(int $limit, string $create = 'limiter'): RateLimiter
    {
        return $this->$create(['endpoint_profiles' => ['shop_checkout' => ['enabled' => true, 'mode' => 'enforce', 'limit' => $limit, 'window_seconds' => 60, 'burst_limit' => 1000, 'burst_window_seconds' => 60]]]);
    }

    /**
     * @param array<int,array<string,mixed>> $entries
     * @return array<string,mixed>
     */
    private function batch(array $entries): array
    {
        return ['body' => (string) json_encode(['requests' => $entries])] + $this->request('POST', '/wp-json/wc/store/v1/batch');
    }

    /** @param array<string,mixed> $settings */
    private function limiter(array $settings): RateLimiter
    {
        (new FileStorage($this->baseDir))->remove();

        return new RateLimiter(new FileStorage($this->baseDir), new RateLimitSettings($settings));
    }

    /** @param array<string,mixed> $settings */
    private function fallbackLimiter(array $settings): RateLimiter
    {
        $storage = new FileStorage($this->baseDir);
        $storage->ensure();
        file_put_contents($this->baseDir . '/cache/rate-limit-state', 'unavailable');

        return new RateLimiter($storage, new RateLimitSettings($settings));
    }

    /**
     * @param array<string,string> $fields
     * @return array<string,mixed>
     */
    private function request(string $method, string $uri, array $fields = []): array
    {
        return [
            'method' => $method,
            'uri' => $uri,
            'path' => (string) parse_url($uri, PHP_URL_PATH),
            'query_string' => (string) parse_url($uri, PHP_URL_QUERY),
            'script' => '',
            'ip' => self::VISITOR,
            'headers' => [],
            'body' => http_build_query($fields),
            'content_type' => $fields !== [] ? 'application/x-www-form-urlencoded; charset=UTF-8' : 'application/json',
        ];
    }

    /**
     * @param array<int,array<string,mixed>> $requests
     * @return array{allow:int,log:int,block:int}
     */
    private function actions(RateLimiter $limiter, array $requests): array
    {
        $actions = ['allow' => 0, 'log' => 0, 'block' => 0];
        foreach ($requests as $request) {
            $actions[$limiter->assessRequest($request)['action']]++;
        }

        return $actions;
    }
}
