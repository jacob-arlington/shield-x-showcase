<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use ShieldX\Security\HumanChallenge;
use ShieldX\Security\HumanChallengeSettings;

final class HumanChallengeReturnUriTest extends TestCase
{
    /** @var HumanChallenge */
    private $challenge;
    /** @var array<string,mixed> */
    private $server;

    protected function setUp(): void
    {
        $this->challenge = new HumanChallenge(new HumanChallengeSettings());
        $this->server = $_SERVER;
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->server;
    }

    public function testRequestUriKeepsEncodedLoginRedirectAndQueryParameters(): void
    {
        foreach ([
            '/wp-login.php?redirect_to=https%3A%2F%2Fsmokcigs.com%2Fwp-admin%2F&reauth=1',
            '/wp-login.php?redirect_to=https%3A%2F%2Fsmokcigs.com%2Fwp-admin%2Fedit.php%3Fpost_type%3Dshop_order%26paged%3D2&reauth=1',
        ] as $uri) {
            $_SERVER['REQUEST_URI'] = $uri;
            $request = $this->invoke('requestFromServer');
            self::assertSame($uri, $request['uri']);
            $signed = $this->invoke('encodeContext', [[
                'uri' => $request['uri'], 'path' => '/wp-login.php', 'method' => 'GET', 'rules' => [], 'created_at' => time(),
            ]]);
            self::assertSame($uri, $this->invoke('decodeContext', [$signed])['uri']);
            self::assertTrue($this->invoke('safeLocalUri', [$uri]));
        }
    }

    public function testUnsafeContextIsNeverStoredOrAcceptedForReturn(): void
    {
        $context = ['uri' => '//evil.example/path', 'path' => '/path', 'method' => 'GET', 'rules' => [], 'created_at' => time()];
        $encoded = $this->invoke('encodeContext', [$context]);
        self::assertSame('/', $this->invoke('decodeContext', [$encoded])['uri']);
        $signedUnsafe = $this->invoke('signPayload', [wp_json_encode($context)]);
        self::assertSame([], $this->invoke('decodeContext', [$signedUnsafe]));
    }

    public function testRequestUriUnslashesWordPressEscapedQuotes(): void
    {
        $uri = "/wp-login.php?redirect_to=%2Fwp-admin%2Fedit.php%3Fs%3DO'Brien&reauth=1";
        $_SERVER['REQUEST_URI'] = addslashes($uri);

        self::assertSame($uri, $this->invoke('serverRequestUri', ['/wp-login.php']));
    }

    /** @dataProvider unsafeUris */
    public function testUnsafeOrMalformedUrisAreRejected(string $uri): void
    {
        $_SERVER['REQUEST_URI'] = addslashes($uri);
        self::assertFalse($this->invoke('safeLocalUri', [$uri]));
        self::assertSame('/wp-login.php', $this->invoke('serverRequestUri', ['/wp-login.php']));
    }

    public static function unsafeUris(): array
    {
        return [
            ['https://evil.example/wp-admin/'],
            ['//evil.example/path'],
            ['/\\evil.example/path'],
            ['/%2f%2fevil.example/path'],
            ['/%252f%252fevil.example/path'],
            ['/%5cevil.example/path'],
            ['/wp-login.php?x=%0d%0aLocation%3Aevil'],
            ['/wp-login.php?x=%250d%250aLocation%3Aevil'],
            ['/wp-login.php?redirect_to=%ZZ'],
            ["/wp-login.php\r\nLocation: https://evil.example/"],
            ['relative/path'],
            ['/path#fragment'],
        ];
    }

    /** @param array<int,mixed> $arguments @return mixed */
    private function invoke(string $name, array $arguments = [])
    {
        $method = new ReflectionMethod($this->challenge, $name);
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        return $method->invokeArgs($this->challenge, $arguments);
    }

    /**
     * Issue 1448: every address and every unknown action that opens the WordPress login needs the full-screen challenge.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testIssue1448EveryLoginAddressAndUnknownActionNeedsTheChallenge(): void
    {
        eval('namespace { function has_filter($hook) { return $hook === "login_form_shop_2fa" ? 10 : false; } }');
        $this->challenge = new HumanChallenge(new HumanChallengeSettings([
            'provider' => 'cap', 'endpoint_url' => 'https://cap.example.test', 'site_key' => 'sx-cap-test', 'secret_key' => 'test-secret', 'login_fullscreen_enabled' => true,
        ]));
        foreach (['/wp-login.php', '/wp-login.php/x?action=foo', '/wp-login%2Ephp?action=foo', '//wp-login.php?action=foo', '/wp-login.php/x.php', '/blog/WP-login.php/'] as $uri) {
            $_SERVER['REQUEST_URI'] = $uri;
            self::assertTrue($this->invoke('isNativeWordPressLoginRequest'), $uri);
            $result = $this->challenge->enforceLoginChallenge(null, 'admin', 'secret');
            self::assertInstanceOf(\WP_Error::class, $result, $uri);
        }
        foreach (['/', '/my-account/', '/how-to-use-wp-login.php-today/'] as $uri) {
            $_SERVER['REQUEST_URI'] = $uri;
            self::assertFalse($this->invoke('isNativeWordPressLoginRequest'), $uri);
        }
        $_SERVER['SCRIPT_NAME'] = '/wp-login.php';
        self::assertTrue($this->invoke('isNativeWordPressLoginRequest'));
        unset($_SERVER['SCRIPT_NAME']);
        $GLOBALS['pagenow'] = 'wp-login.php';
        self::assertTrue($this->invoke('isNativeWordPressLoginRequest'), 'a custom login address');

        foreach ([[], ['action' => 'login'], ['action' => ''], ['action' => 'foo'], ['action' => 'LOGOUT'], ['action' => 'log.in'], ['action' => ['logout']]] as $query) {
            $_GET = $query;
            self::assertTrue($this->invoke('isLoginPreludeScreen'), json_encode($query));
        }
        foreach (['logout', 'lostpassword', 'retrievepassword', 'rp', 'resetpass', 'postpass', 'register', 'confirm_admin_email', 'confirmaction', 'shop_2fa'] as $action) {
            $_GET = ['action' => $action];
            self::assertFalse($this->invoke('isLoginPreludeScreen'), $action);
        }
        $_POST = ['action' => 'foo'];
        $_GET = ['action' => 'logout'];
        self::assertTrue($this->invoke('isLoginPreludeScreen'), 'WordPress uses the posted action first');
        $_GET = $_POST = [];
    }
}
