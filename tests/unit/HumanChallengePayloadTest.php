<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use ShieldX\Security\HumanChallenge;
use ShieldX\Security\HumanChallengeSettings;

final class HumanChallengePayloadTest extends TestCase
{
    public function testInvalidTokenHidesPasswordValidity(): void
    {
        $challenge = new HumanChallenge(new HumanChallengeSettings([
            'endpoint_url' => 'https://cap.example.org', 'login_enabled' => true, 'site_key' => 'sx-test', 'secret_key' => 'test-secret',
        ]));
        foreach ([new \WP_Error('incorrect_password'), new \stdClass()] as $coreResult) {
            $early = $challenge->enforceLoginChallenge(null, 'fixture', '');
            self::assertInstanceOf(\WP_Error::class, $early);
            self::assertSame('shieldx_human_challenge_required', $early->get_error_code());
            self::assertSame($early, $challenge->finishLoginChallenge($coreResult));
        }
    }

    public function testForwardedHeadersStillCountAgainstPeerQuota(): void
    {
        $previous = $_SERVER;
        $_SERVER = ['REMOTE_ADDR' => '192.0.2.65', 'HTTP_X_FORWARDED_FOR' => '192.0.2.41'];
        try {
            self::assertSame('192.0.2.65', $this->invokePrivate(new HumanChallenge(new HumanChallengeSettings()), 'localChallengeIssueClient'));
        } finally {
            $_SERVER = $previous;
        }
    }

    public function testLocalPayloadSanitizerKeepsOnlyExpectedScalarAndNumericValues(): void
    {
        $challenge = new HumanChallenge(new HumanChallengeSettings());

        $payload = $this->invokePrivate($challenge, 'sanitizeLocalPayload', [[
            'token' => " abc<script>alert(1)</script>\n",
            'response' => ' verify-token ',
            'solutions' => ['12', 'not-numeric', 42, ['nested'], '7.9'],
            'nested' => ['not' => 'allowed'],
            '' => 'ignored',
        ]]);

        self::assertSame('abcalert(1)', $payload['token']);
        self::assertSame('verify-token', $payload['response']);
        self::assertSame([12, 42, 7], $payload['solutions']);
        self::assertArrayNotHasKey('nested', $payload);
        self::assertArrayNotHasKey('', $payload);
    }

    public function testUnauthenticatedLocalChallengeIssuanceIsRateLimited(): void
    {
        $challenge = new HumanChallenge(new HumanChallengeSettings());
        $previousServer = $_SERVER;
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_options'] = [];
        $_SERVER = ['REMOTE_ADDR' => '198.51.100.42'];

        try {
            for ($attempt = 0; $attempt < 20; $attempt++) {
                self::assertTrue((bool) $this->invokePrivate($challenge, 'consumeLocalChallengeIssueQuota'));
            }

            self::assertFalse((bool) $this->invokePrivate($challenge, 'consumeLocalChallengeIssueQuota'));
        } finally {
            $_SERVER = $previousServer;
        }
    }

    public function testLocalVerifyTokenIsSingleUseAndFailsClosedDuringConcurrentClaim(): void
    {
        $challenge = new HumanChallenge(new HumanChallengeSettings());
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_options'] = [];

        $transientKey = (string) $this->invokePrivate($challenge, 'localVerifyTransientKey', ['verify-id', 'verify-secret']);
        set_transient($transientKey, '1', 1200);

        self::assertTrue((bool) $this->invokePrivate($challenge, 'localValidateVerifyToken', ['verify-id:verify-secret']));
        self::assertFalse((bool) $this->invokePrivate($challenge, 'localValidateVerifyToken', ['verify-id:verify-secret']));

        set_transient($transientKey, '1', 1200);
        $GLOBALS['shieldx_test_options'][$transientKey . '_lock'] = time();

        self::assertFalse((bool) $this->invokePrivate($challenge, 'localValidateVerifyToken', ['verify-id:verify-secret']));
        self::assertSame('1', get_transient($transientKey));
    }

    /**
     * @param array<int,mixed> $args
     * @return mixed
     */
    private function invokePrivate(object $object, string $methodName, array $args = [])
    {
        $method = new ReflectionMethod($object, $methodName);
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        return $method->invokeArgs($object, $args);
    }
}
