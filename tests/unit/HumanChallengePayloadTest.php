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

    public function testSignedChallengesIssueWithoutPersistentStateAndRejectInvalidTokens(): void
    {
        $challenge = new HumanChallenge(new HumanChallengeSettings());
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_options'] = [];
        $expiry = time() + 60;
        $first = $this->invokePrivate($challenge, 'createLocalChallengeToken', [$expiry]);
        $second = $this->invokePrivate($challenge, 'createLocalChallengeToken', [$expiry]);
        self::assertNotSame($first, $second);
        self::assertSame($expiry, $this->invokePrivate($challenge, 'localChallengeExpiry', [$first]));
        self::assertSame(0, $this->invokePrivate($challenge, 'localChallengeExpiry', [$first . '0']));
        $expired = $this->invokePrivate($challenge, 'createLocalChallengeToken', [time() - 1]);
        self::assertSame(0, $this->invokePrivate($challenge, 'localChallengeExpiry', [$expired]));
        self::assertSame([], $GLOBALS['shieldx_test_transients']);
        self::assertSame([], $GLOBALS['shieldx_test_options']);
    }

    public function testSignedProofAllocatesOnlyOneDurableReceiptAfterVerification(): void
    {
        $old = $GLOBALS['wpdb'] ?? null;
        $GLOBALS['wpdb'] = $db = new class {
            public $options = 'wp_options';
            public $receipts = [];

            public function prepare(string $sql, ...$arguments): array
            {
                return [$sql, $arguments];
            }

            public function esc_like(string $prefix): string
            {
                return addcslashes($prefix, '_%\\');
            }

            public function query(array $statement): int
            {
                if (strpos($statement[0], 'INSERT IGNORE') !== 0) {
                    return 0;
                }
                $key = $statement[1][1];
                if (isset($this->receipts[$key])) {
                    return 0;
                }
                $this->receipts[$key] = $statement[1][2];
                return 1;
            }
        };
        $challenge = new HumanChallenge(new HumanChallengeSettings());
        $token = $this->invokePrivate($challenge, 'createLocalChallengeToken', [time() + 60]);
        try {
            self::assertFalse($this->invokePrivate($challenge, 'claimSignedLocalChallenge', [$token, static function (): bool { return false; }])['success']);
            self::assertSame([], $db->receipts);
            $approvedProof = static function (): bool { return true; };
            self::assertTrue($this->invokePrivate($challenge, 'claimSignedLocalChallenge', [$token, $approvedProof])['success']);
            self::assertFalse($this->invokePrivate($challenge, 'claimSignedLocalChallenge', [$token, $approvedProof])['success']);
            self::assertCount(1, $db->receipts);
        } finally {
            $GLOBALS['wpdb'] = $old;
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

    public function testAnAlreadyVerifiedProofCanMintOnlyOneVerificationToken(): void
    {
        $previous = $GLOBALS['wpdb'] ?? null;
        $GLOBALS['wpdb'] = $db = new class {
            public $options = 'wp_options';
            public $locked = false;
            public $contender;

            public function prepare(string $sql, string $name): string
            {
                return str_replace('%s', $name, $sql);
            }

            public function get_var(string $sql): string
            {
                if (strpos($sql, 'RELEASE_LOCK') !== false) {
                    $this->locked = false;
                    return '1';
                }
                if ($this->locked) {
                    return '0';
                }
                $this->locked = true;
                if ($this->contender !== null) {
                    ($this->contender)();
                }
                return '1';
            }
        };
        $challenge = new HumanChallenge(new HumanChallengeSettings());
        $key = 'shieldx_proof_fixture';
        $record = ['expires' => time() + 30, 'challenge' => ['c' => 1]];
        $verify = static function (array $fixture): bool {
            return $fixture === ['c' => 1];
        };
        set_transient($key, $record, 30);

        try {
            $db->contender = function () use ($challenge, $key, $verify): void {
                self::assertSame([], $this->invokePrivate($challenge, 'claimLocalChallenge', [$key, $verify]));
            };
            $issued = $this->invokePrivate($challenge, 'claimLocalChallenge', [$key, $verify]);
            self::assertTrue($issued['success']);
            self::assertFalse($db->locked);
            self::assertFalse(get_transient($key));
            $db->contender = null;
            self::assertFalse($this->invokePrivate($challenge, 'claimLocalChallenge', [$key, $verify])['success']);
            self::assertTrue($this->invokePrivate($challenge, 'localValidateVerifyToken', [$issued['token']]));
        } finally {
            $GLOBALS['wpdb'] = $previous;
        }
    }

    private function loginChallenge(): HumanChallenge
    {
        return new HumanChallenge(new HumanChallengeSettings([
            'endpoint_url' => 'https://cap.example.org', 'login_enabled' => true, 'password_reset_enabled' => true, 'site_key' => 'sx-test', 'secret_key' => 'test-secret',
        ]));
    }

    /** Issue 1404: opening the login page is not a failed login. A real attempt without the challenge still is. */
    public function testIssue1404FirstVisitShowsNoErrorAndAttemptsStayRefused(): void
    {
        $server = $_SERVER;
        try {
            foreach (['GET', 'HEAD'] as $method) {
                $_SERVER['REQUEST_METHOD'] = $method;
                $challenge = $this->loginChallenge();
                self::assertNull($challenge->enforceLoginChallenge(null, '', ''), $method);
                $core = new \WP_Error('empty_username', 'core');
                self::assertSame($core, $challenge->finishLoginChallenge($core));
            }
            foreach ([['POST', '', ''], ['GET', 'admin', ''], ['GET', '', 'secret'], ['POST', 'admin', 'secret']] as [$method, $name, $password]) {
                $_SERVER['REQUEST_METHOD'] = $method;
                $challenge = $this->loginChallenge();
                self::assertSame('shieldx_human_challenge_required', $challenge->enforceLoginChallenge(null, $name, $password)->get_error_code());
                self::assertSame('shieldx_human_challenge_required', $challenge->finishLoginChallenge((object) ['ID' => 7])->get_error_code());
            }

            // Another plugin that signs somebody in on this page still needs the challenge.
            $_SERVER['REQUEST_METHOD'] = 'GET';
            $challenge = $this->loginChallenge();
            $challenge->enforceLoginChallenge(null, '', '');
            self::assertSame('shieldx_human_challenge_required', $challenge->finishLoginChallenge((object) ['ID' => 7])->get_error_code());
            $GLOBALS['shieldx_test_current_user_id'] = 7;
            $user = (object) ['ID' => 7];
            $challenge->enforceLoginChallenge(null, '', '');
            self::assertSame($user, $challenge->finishLoginChallenge($challenge->holdLoginChallenge($user)));
        } finally {
            unset($GLOBALS['shieldx_test_current_user_id']);
            $_SERVER = $server;
        }
    }

    /** Issue 1398: without the challenge, an unknown name gets the same answer as a known one. */
    public function testIssue1398ResetChallengeAnswersAlikeForUnknownAccounts(): void
    {
        $saved = [$_SERVER, $_POST, $_REQUEST];
        try {
            $_SERVER['REQUEST_METHOD'] = 'POST';
            $_SERVER['REQUEST_URI'] = '/wp-login.php?action=lostpassword';
            $_SERVER['SCRIPT_NAME'] = '/wp-login.php';
            $_POST = ['user_login' => 'someone'];
            $_REQUEST = $_POST + ['action' => 'lostpassword'];
            $challenge = $this->loginChallenge();
            $known = $challenge->enforcePasswordResetChallenge(true, 7);
            self::assertInstanceOf(\WP_Error::class, $known);
            foreach ([new \WP_Error('invalid_email'), new \WP_Error('shieldx_generic_password_reset'), new \WP_Error()] as $errors) {
                $unknown = $challenge->enforceUnknownAccountResetChallenge($errors, false);
                self::assertSame([$known->get_error_code(), $known->get_error_message()], [$unknown->get_error_code(), $unknown->get_error_message()]);
            }
            // A known account is checked once, by allow_password_reset. Other errors stay as they are.
            $errors = new \WP_Error();
            self::assertSame($errors, $challenge->enforceUnknownAccountResetChallenge($errors, (object) ['ID' => 7]));
            $empty = new \WP_Error('empty_username');
            self::assertSame($empty, $challenge->enforceUnknownAccountResetChallenge($empty, false));
        } finally {
            [$_SERVER, $_POST, $_REQUEST] = $saved;
        }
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
