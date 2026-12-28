<?php

declare(strict_types=1);

namespace {
    if (!defined('SHIELDX_PLUGIN_URL')) {
        define('SHIELDX_PLUGIN_URL', 'https://example.test/wp-content/plugins/xerotact-shield-x-security/');
    }

    if (!function_exists('esc_html')) {
        function esc_html($text): string
        {
            return htmlspecialchars((string) $text, ENT_QUOTES);
        }
    }

    if (!function_exists('get_user_meta')) {
        function get_user_meta($userId, $key = '', $single = false)
        {
            return $GLOBALS['shieldx_test_user_meta'][(int) $userId][(string) $key] ?? '';
        }
    }

    if (!function_exists('update_user_meta')) {
        function update_user_meta($userId, $key, $value): bool
        {
            $GLOBALS['shieldx_test_user_meta'][(int) $userId][(string) $key] = $value;

            return true;
        }
    }

    if (!function_exists('delete_user_meta')) {
        function delete_user_meta($userId, $key): bool
        {
            unset($GLOBALS['shieldx_test_user_meta'][(int) $userId][(string) $key]);

            return true;
        }
    }

    if (!function_exists('get_user_by')) {
        function get_user_by($field, $value)
        {
            $field = (string) $field;
            $value = (string) $value;

            foreach (($GLOBALS['shieldx_test_users'] ?? []) as $user) {
                if (!is_object($user) || !isset($user->ID)) {
                    continue;
                }

                if ($field === 'id' && (int) $user->ID === (int) $value) {
                    return $user;
                }

                if ($field === 'login' && isset($user->user_login) && (string) $user->user_login === $value) {
                    return $user;
                }

                if ($field === 'email' && isset($user->user_email) && (string) $user->user_email === $value) {
                    return $user;
                }
            }

            return false;
        }
    }

    if (!function_exists('get_userdata')) {
        function get_userdata($userId)
        {
            return $GLOBALS['shieldx_test_users'][(int) $userId] ?? false;
        }
    }

    if (!function_exists('get_users')) {
        function get_users($args = []): array
        {
            $users = array_values($GLOBALS['shieldx_test_users'] ?? []);
            if (($args['role'] ?? '') === 'administrator') {
                return array_values(array_filter($users, static function ($user): bool {
                    return is_object($user)
                        && !empty($user->allcaps)
                        && !empty($user->allcaps['manage_options']);
                }));
            }

            return $users;
        }
    }

    if (!function_exists('set_transient')) {
        function set_transient($key, $value, $expiration = 0): bool
        {
            $GLOBALS['shieldx_test_transients'][(string) $key] = [
                'value' => $value,
                'expires' => $expiration > 0 ? time() + (int) $expiration : 0,
            ];

            return true;
        }
    }

    if (!function_exists('get_transient')) {
        function get_transient($key)
        {
            $record = $GLOBALS['shieldx_test_transients'][(string) $key] ?? null;
            if (!is_array($record)) {
                return false;
            }

            if (!empty($record['expires']) && (int) $record['expires'] < time()) {
                unset($GLOBALS['shieldx_test_transients'][(string) $key]);
                return false;
            }

            return $record['value'];
        }
    }

    if (!function_exists('delete_transient')) {
        function delete_transient($key): bool
        {
            unset($GLOBALS['shieldx_test_transients'][(string) $key]);

            return true;
        }
    }

    if (!function_exists('wp_mail')) {
        function wp_mail($to, $subject, $message, $headers = '', $attachments = []): bool
        {
            $GLOBALS['shieldx_test_mail'][] = [
                'to' => $to,
                'subject' => $subject,
                'message' => $message,
                'headers' => $headers,
                'attachments' => $attachments,
            ];

            return (bool) ($GLOBALS['shieldx_test_mail_send_ok'] ?? true);
        }
    }

    if (!function_exists('current_user_can')) {
        function current_user_can($capability): bool
        {
            return !empty($GLOBALS['shieldx_test_current_user_can'][(string) $capability]);
        }
    }

    if (!function_exists('wp_salt')) {
        function wp_salt($scheme = 'auth'): string
        {
            return 'test-salt-' . (string) $scheme;
        }
    }

    if (!function_exists('get_bloginfo')) {
        function get_bloginfo($show = ''): string
        {
            return 'Example Site';
        }
    }

    if (!function_exists('sanitize_email')) {
        function sanitize_email($email): string
        {
            return filter_var(trim((string) $email), FILTER_SANITIZE_EMAIL) ?: '';
        }
    }

    if (!function_exists('esc_html__')) {
        function esc_html__($text, $domain = 'default')
        {
            return $text;
        }
    }

    if (!function_exists('__')) {
        function __($text, $domain = 'default')
        {
            return $text;
        }
    }

    if (!function_exists('wp_clear_auth_cookie')) {
        function wp_clear_auth_cookie(): void
        {
            $GLOBALS['shieldx_test_auth_cookie_cleared'] = true;
        }
    }

    if (!class_exists('WP_Session_Tokens')) {
        final class WP_Session_Tokens
        {
            /** @var int */
            private $userId;

            public function __construct(int $userId)
            {
                $this->userId = $userId;
            }

            public static function get_instance($userId): self
            {
                return new self((int) $userId);
            }

            public function get($token)
            {
                return $GLOBALS['shieldx_test_sessions'][$this->userId][(string) $token] ?? false;
            }

            public function get_all(): array
            {
                return $GLOBALS['shieldx_test_sessions'][$this->userId] ?? [];
            }

            public function update($token, $session): void
            {
                $GLOBALS['shieldx_test_sessions'][$this->userId][(string) $token] = $session;
            }

            public function destroy($token): void
            {
                unset($GLOBALS['shieldx_test_sessions'][$this->userId][(string) $token]);
            }

            public function destroy_others($token): void
            {
                $token = (string) $token;
                $current = $GLOBALS['shieldx_test_sessions'][$this->userId][$token] ?? null;
                $GLOBALS['shieldx_test_sessions'][$this->userId] = $current === null ? [] : [$token => $current];
            }

            public function destroy_all(): void
            {
                $GLOBALS['shieldx_test_sessions'][$this->userId] = [];
            }
        }
    }

    if (!class_exists('WP_Error')) {
        final class WP_Error
        {
            /** @var string */
            private $code;

            /** @var string */
            private $message;

            public function __construct(string $code = '', string $message = '')
            {
                $this->code = $code;
                $this->message = $message;
            }

            public function get_error_code(): string
            {
                return $this->code;
            }

            public function get_error_message(): string
            {
                return $this->message;
            }
        }
    }
}

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;
    use ShieldX\Security\LoginSecurity;
    use ShieldX\Security\LoginSecuritySettings;
    use ShieldX\Security\TwoFactor;

    final class LoginSecurityResetTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['shieldx_test_mail'] = [];
            $GLOBALS['shieldx_test_mail_send_ok'] = true;
            $GLOBALS['shieldx_test_options'] = [];
            $GLOBALS['shieldx_test_transients'] = [];
            $GLOBALS['shieldx_test_current_user_can'] = ['manage_options' => true, 'activate_plugins' => true];
            $GLOBALS['shieldx_test_current_user_id'] = 0;
            $GLOBALS['shieldx_test_session_token'] = '';
            $GLOBALS['shieldx_test_sessions'] = [];
            $GLOBALS['shieldx_test_auth_cookie_cleared'] = false;
            $_SERVER['REMOTE_ADDR'] = '203.0.113.9';
            $GLOBALS['shieldx_test_users'] = [
                7 => (object) [
                    'ID' => 7,
                    'user_login' => 'admin',
                    'user_email' => 'admin@example.test',
                    'allcaps' => ['manage_options' => true],
                    'roles' => ['administrator'],
                ],
                8 => (object) [
                    'ID' => 8,
                    'user_login' => 'editor',
                    'user_email' => 'editor@example.test',
                    'allcaps' => [],
                    'roles' => ['editor'],
                ],
                9 => (object) [
                    'ID' => 9,
                    'user_login' => 'magic',
                    'user_email' => 'magic@example.test',
                    'allcaps' => ['manage_options' => true],
                    'roles' => ['administrator'],
                ],
            ];
            $GLOBALS['shieldx_test_user_meta'] = [
                7 => [
                    'shieldx_2fa_enabled' => '1',
                    'shieldx_2fa_secret' => $this->encryptedTotpSecret('JBSWY3DPEHPK3PXP'),
                    'shieldx_2fa_recovery_used_at' => '2026-06-27T00:00:00+00:00',
                ],
                8 => [],
            ];
        }

        protected function tearDown(): void
        {
            $_GET = [];
            $_POST = [];
            unset($_SERVER['REMOTE_ADDR'], $GLOBALS['errors'], $GLOBALS['shieldx_test_mail'], $GLOBALS['shieldx_test_mail_send_ok'], $GLOBALS['shieldx_test_options'], $GLOBALS['shieldx_test_transients'], $GLOBALS['shieldx_test_current_user_can'], $GLOBALS['shieldx_test_current_user_id'], $GLOBALS['shieldx_test_session_token'], $GLOBALS['shieldx_test_sessions'], $GLOBALS['shieldx_test_auth_cookie_cleared'], $GLOBALS['shieldx_test_users'], $GLOBALS['shieldx_test_user_meta']);
        }

        public function testSessionPolicyExpiresMaximumAgeAndClearsCookie(): void
        {
            $GLOBALS['shieldx_test_current_user_id'] = 7;
            $GLOBALS['shieldx_test_session_token'] = 'current-token';
            $GLOBALS['shieldx_test_sessions'][7]['current-token'] = [
                'login' => time() - 3700,
                'expiration' => time() + 3600,
                'shieldx_last_seen' => time() - 10,
            ];
            $security = new LoginSecurity(new LoginSecuritySettings([
                'session_policy_enabled' => true,
                'session_protected_roles' => ['administrator'],
                'session_maximum_age' => 3600,
                'session_idle_timeout' => 7200,
            ]));

            $security->enforceSessionPolicy();

            self::assertArrayNotHasKey('current-token', $GLOBALS['shieldx_test_sessions'][7]);
            self::assertTrue($GLOBALS['shieldx_test_auth_cookie_cleared']);
        }

        public function testSessionLastSeenWritesAreThrottledForFiveMinutes(): void
        {
            $GLOBALS['shieldx_test_current_user_id'] = 7;
            $GLOBALS['shieldx_test_session_token'] = 'current-token';
            $GLOBALS['shieldx_test_sessions'][7]['current-token'] = [
                'login' => time() - 600,
                'expiration' => time() + 3600,
                'shieldx_last_seen' => time() - 301,
            ];
            $security = new LoginSecurity(new LoginSecuritySettings([
                'session_policy_enabled' => true,
                'session_protected_roles' => ['administrator'],
                'session_maximum_age' => 7200,
                'session_idle_timeout' => 7200,
            ]));

            $security->enforceSessionPolicy();
            $updated = $GLOBALS['shieldx_test_sessions'][7]['current-token']['shieldx_last_seen'];
            $security->enforceSessionPolicy();

            self::assertGreaterThanOrEqual(time() - 1, $updated);
            self::assertSame($updated, $GLOBALS['shieldx_test_sessions'][7]['current-token']['shieldx_last_seen']);
        }

        public function testSessionRevocationPreservesCurrentAdministratorSession(): void
        {
            $GLOBALS['shieldx_test_current_user_id'] = 7;
            $GLOBALS['shieldx_test_session_token'] = 'current-token';
            $GLOBALS['shieldx_test_sessions'][7] = [
                'current-token' => ['login' => time()],
                'other-token' => ['login' => time()],
            ];
            $security = new LoginSecurity(new LoginSecuritySettings([
                'session_policy_enabled' => true,
                'session_protected_roles' => ['administrator'],
            ]));

            self::assertTrue($security->revokeAllSessionsForUser(7));
            self::assertSame(['current-token'], array_keys($GLOBALS['shieldx_test_sessions'][7]));
        }

        public function testEndingTheSessionsOfAnotherUserNeedsThePermissionToEditThatUser(): void
        {
            $GLOBALS['shieldx_test_current_user_id'] = 7;
            $GLOBALS['shieldx_test_sessions'][1] = ['network-admin' => ['login' => time()]];
            $security = new LoginSecurity(new LoginSecuritySettings());
            // On a network WordPress does not give edit_user to the administrator of one site.
            $GLOBALS['shieldx_test_current_user_can'] = ['manage_shieldx' => true, 'edit_user' => false];
            self::assertFalse($security->revokeAllSessionsForUser(1));
            self::assertSame(['network-admin'], array_keys($GLOBALS['shieldx_test_sessions'][1]));

            $GLOBALS['shieldx_test_current_user_can']['edit_user'] = true;
            self::assertTrue($security->revokeAllSessionsForUser(1));
            self::assertSame([], $GLOBALS['shieldx_test_sessions'][1]);
        }

        public function testEmailResetCodeDisablesTwoFactorOnlyAfterMatchingCode(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings([
                'magic_login_enabled' => true,
                'recovery_email' => 'owner@example.test',
            ]));

            $sent = $security->requestTwoFactorResetCode(7);

            self::assertTrue($sent['sent']);
            self::assertSame('owner@example.test', $sent['email']);
            self::assertCount(1, $GLOBALS['shieldx_test_mail']);

            $code = $this->codeFromMail((string) $GLOBALS['shieldx_test_mail'][0]['message']);

            $wrong = $security->confirmTwoFactorResetCode(7, 'BADCODE1');
            self::assertFalse($wrong['ok']);
            self::assertSame('1', get_user_meta(7, 'shieldx_2fa_enabled', true));

            $confirmed = $security->confirmTwoFactorResetCode(7, strtolower(substr($code, 0, 4) . ' ' . substr($code, 4)));

            self::assertTrue($confirmed['ok']);
            self::assertSame('', get_user_meta(7, 'shieldx_2fa_enabled', true));
            self::assertSame('', get_user_meta(7, 'shieldx_2fa_secret', true));
            self::assertSame('', get_user_meta(7, 'shieldx_2fa_recovery_used_at', true));
        }

        public function testTwoFactorResetCodeRequestsAreThrottledPerTargetUser(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings([
                'recovery_email' => 'owner@example.test',
            ]));

            $first = $security->requestTwoFactorResetCode(7);
            $second = $security->requestTwoFactorResetCode(7);

            self::assertTrue($first['sent']);
            self::assertFalse($second['sent']);
            self::assertStringContainsString('requested recently', $second['error']);
            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
        }

        public function testTwoFactorResetThrottleFailsClosedDuringConcurrentClaim(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings([
                'recovery_email' => 'owner@example.test',
            ]));
            $requestKey = (string) $this->invokePrivate($security, 'resetCodeRequestTransientKey', [7]);
            $lockKey = (string) $this->invokePrivate($security, 'transientLockKey', [$requestKey]);
            $GLOBALS['shieldx_test_options'][$lockKey] = time();

            $result = $security->requestTwoFactorResetCode(7);

            self::assertFalse($result['sent']);
            self::assertStringContainsString('requested recently', $result['error']);
            self::assertCount(0, $GLOBALS['shieldx_test_mail']);
        }

        public function testDisableForUserClearsOnlyTargetAuthenticatorState(): void
        {
            update_user_meta(7, 'shieldx_2fa_pending_secret', 'pending-secret');
            update_user_meta(7, 'shieldx_2fa_recovery_hashes', ['hash-one']);
            update_user_meta(7, 'shieldx_2fa_enabled_at', '2026-06-27T00:00:00+00:00');
            update_user_meta(9, 'shieldx_2fa_enabled', '1');
            $userNineSecret = $this->encryptedTotpSecret('JBSWY3DPEHPK3PXP');
            update_user_meta(9, 'shieldx_2fa_secret', $userNineSecret);

            $security = new LoginSecurity(new LoginSecuritySettings([
                'recovery_email' => 'owner@example.test',
            ]));

            $security->disableForUser(7);

            foreach (LoginSecurity::userMetaKeys() as $key) {
                self::assertSame('', get_user_meta(7, $key, true));
            }
            self::assertSame('1', get_user_meta(9, 'shieldx_2fa_enabled', true));
            self::assertSame($userNineSecret, get_user_meta(9, 'shieldx_2fa_secret', true));
        }

        public function testRequiredAdminTwoFactorEmailsPendingAdminsSetupLinkWithoutSeedMaterial(): void
        {
            if (!function_exists('openssl_encrypt') || !function_exists('openssl_decrypt')) {
                self::markTestSkipped('OpenSSL is required for encrypted pending 2FA setup secrets.');
            }

            $security = new LoginSecurity(new LoginSecuritySettings([
                'enabled' => true,
                'two_factor_required_roles' => ['administrator'],
                'recovery_email' => 'owner@example.test',
            ]));

            $summary = $security->sendTwoFactorSetupEmailsToPendingUsers();

            self::assertSame(1, $summary['sent']);
            self::assertSame(0, $summary['failed']);
            self::assertSame(1, $summary['total']);
            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
            self::assertSame('magic@example.test', $GLOBALS['shieldx_test_mail'][0]['to']);

            $message = (string) $GLOBALS['shieldx_test_mail'][0]['message'];
            self::assertStringContainsString('SHIELD-X', $message);
            self::assertStringContainsString('assets/images/shield-x-email-logo.webp', $message);
            self::assertStringContainsString('WordPress security notification', $message);
            self::assertStringNotContainsString('https://xerotact.com/assets/shield-x-logo.png', $message);
            self::assertStringContainsString('<tr><td style="background:#ffffff;padding:22px 26px 20px;color:#101935;">', $message);
            self::assertStringContainsString('<tr><td style="padding:28px 26px 10px;">', $message);
            self::assertStringContainsString('<tr><td style="padding:16px 26px;background:#ffffff;color:#4b5d7d;font-size:12px;">', $message);
            self::assertStringContainsString('Open SHIELD-X 2FA setup', $message);
            self::assertStringNotContainsString('<svg', $message);
            self::assertStringNotContainsString('Manual setup key</', $message);
            self::assertStringNotContainsString('otpauth://', $message);
            self::assertSame('', get_user_meta(9, 'shieldx_2fa_pending_secret', true));
        }

        public function testRecoveryCodesEmailIsSentAfterTwoFactorEnable(): void
        {
            if (!function_exists('openssl_encrypt') || !function_exists('openssl_decrypt')) {
                self::markTestSkipped('OpenSSL is required for encrypted pending 2FA setup secrets.');
            }

            $security = new LoginSecurity(new LoginSecuritySettings([
                'enabled' => true,
                'two_factor_required_roles' => ['administrator'],
                'recovery_email' => 'owner@example.test',
            ]));
            $secret = $security->pendingSecret(9);
            $enabled = $security->enableForUser(9, TwoFactor::totp($secret));

            self::assertTrue($enabled['ok']);
            self::assertCount(10, $enabled['codes']);

            $email = $security->sendRecoveryCodesEmail(9, $enabled['codes']);

            self::assertTrue($email['sent']);
            self::assertSame('magic@example.test', $email['email']);
            self::assertCount(1, $GLOBALS['shieldx_test_mail']);

            $message = (string) $GLOBALS['shieldx_test_mail'][0]['message'];
            self::assertStringContainsString('SHIELD-X', $message);
            self::assertStringContainsString('assets/images/shield-x-email-logo.webp', $message);
            self::assertStringContainsString('WordPress security notification', $message);
            self::assertStringNotContainsString('https://xerotact.com/assets/shield-x-logo.png', $message);
            self::assertStringContainsString('Backup codes', $message);
            self::assertStringContainsString((string) $enabled['codes'][0], $message);
            self::assertStringContainsString((string) $enabled['codes'][9], $message);
            self::assertSame([
                'Content-Type: text/html; charset=UTF-8',
                'From: SHIELD-X <shield-x@example.test>',
            ], $GLOBALS['shieldx_test_mail'][0]['headers']);
        }

        public function testEncryptedTotpSecretVerifies(): void
        {
            if (!function_exists('openssl_encrypt') || !function_exists('openssl_decrypt')) {
                self::markTestSkipped('OpenSSL is required for encrypted 2FA secret storage.');
            }

            $security = new LoginSecurity(new LoginSecuritySettings([
                'recovery_email' => 'owner@example.test',
            ]));
            $code = TwoFactor::totp('JBSWY3DPEHPK3PXP');
            $storedBefore = (string) get_user_meta(7, 'shieldx_2fa_secret', true);

            self::assertTrue($security->verifyLoginCode(7, $code));

            $stored = (string) get_user_meta(7, 'shieldx_2fa_secret', true);
            self::assertStringStartsWith('enc:v2:', $stored);
            self::assertNotSame('JBSWY3DPEHPK3PXP', $stored);
            self::assertSame($storedBefore, $stored);
        }

        public function testLettersOnlyAuthenticatorCodeFailsClosedAcrossVerificationPaths(): void
        {
            if (!function_exists('openssl_encrypt') || !function_exists('openssl_decrypt')) {
                self::markTestSkipped('OpenSSL is required for encrypted 2FA secret storage.');
            }

            $security = new LoginSecurity(new LoginSecuritySettings([
                'enabled' => true,
                'magic_login_enabled' => true,
                'recovery_email' => 'owner@example.test',
            ]));

            // 2FA setup validates a pending authenticator secret.
            $setup = $security->enableForUser(9, 'letters-only');
            self::assertFalse($setup['ok']);

            // The standard password-login hook must reach the same verifier.
            $_POST['shieldx_totp_code'] = 'letters-only';
            $login = $security->enforceTwoFactor(
                (object) ['ID' => 7, 'allcaps' => ['manage_options' => true]],
                'admin',
                'password'
            );
            self::assertInstanceOf(\WP_Error::class, $login);
            self::assertSame('shieldx_2fa_required', $login->get_error_code());

            // Magic Login is passwordless first, but still requires the same 2FA verifier.
            $request = $security->requestMagicLogin('admin');
            self::assertTrue($request['sent']);
            $token = $this->magicTokenFromMail((string) $GLOBALS['shieldx_test_mail'][0]['message']);
            $magic = $security->verifyMagicLoginToken($token);
            self::assertTrue($magic['requires_2fa']);
            $magicResult = $security->completeMagicLoginSession((string) $magic['session'], 'letters-only');
            self::assertFalse($magicResult['ok']);
            self::assertTrue($magicResult['requires_2fa']);

            // The emergency recovery challenge must also return a normal failed result.
            $emergency = $security->verifyEmergencyCodeForAdmin('admin', 'letters-only');
            self::assertFalse($emergency['ok']);
        }

        public function testUnreadableEnrolledSecretDoesNotSilentlyDisableTwoFactor(): void
        {
            update_user_meta(7, 'shieldx_2fa_secret', 'enc:v2:invalid');
            $security = new LoginSecurity(new LoginSecuritySettings([
                'enabled' => true,
                'recovery_email' => 'owner@example.test',
            ]));
            $admin = (object) ['ID' => 7, 'allcaps' => ['manage_options' => true]];

            self::assertTrue($security->isTwoFactorEnabled(7));
            self::assertFalse($security->applicationPasswordsAvailableForUser(true, $admin));

            $result = $security->enforceTwoFactor($admin, 'admin', 'password');
            self::assertInstanceOf(\WP_Error::class, $result);
            self::assertSame('shieldx_2fa_secret_storage_unavailable', $result->get_error_code());
        }

        public function testPendingEditorRestSessionIsRejectedUntilEnrolled(): void
        {
            $GLOBALS['shieldx_test_current_user_id'] = 8;
            $security = new LoginSecurity(new LoginSecuritySettings([
                'enabled' => true,
                'two_factor_required_roles' => ['editor'],
            ]));
            $error = $security->requireEnrolmentForRest(null);
            self::assertSame('shieldx_2fa_enrolment_required', $error->get_error_code());
            self::assertSame('1', get_user_meta(8, 'shieldx_2fa_enrolment_pending', true));
            update_user_meta(8, 'shieldx_2fa_enabled', '1');
            self::assertNull($security->requireEnrolmentForRest(null));
            self::assertSame('', get_user_meta(8, 'shieldx_2fa_enrolment_pending', true));
        }

        public function testApplicationPasswordsAreUnavailableForTwoFactorUsersOnly(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings([
                'recovery_email' => 'owner@example.test',
            ]));

            self::assertFalse($security->applicationPasswordsAvailableForUser(true, (object) ['ID' => 7]));
            self::assertTrue($security->applicationPasswordsAvailableForUser(true, (object) ['ID' => 8]));
        }

        public function testOwnerRecoveryTokenRequiresDedicatedPostField(): void
        {
            $token = 'owner-recovery-token-123';
            $settings = new LoginSecuritySettings([
                'recovery_email' => 'owner@example.test',
                'owner_recovery_token_hash' => LoginSecuritySettings::hashOwnerRecoveryToken($token),
                'owner_recovery_token_created_at' => gmdate('c'),
                'owner_recovery_token_expires_at' => gmdate('c', time() + 3600),
                'owner_recovery_token_ip_hash' => LoginSecuritySettings::hashOwnerRecoveryIp('203.0.113.9'),
            ]);
            $security = new LoginSecurity($settings);
            $admin = (object) ['ID' => 7, 'allcaps' => ['manage_options' => true]];

            $_GET['shieldx_recovery_token'] = $token;
            $_POST['shieldx_totp_code'] = '';
            $security->enforceTwoFactor($admin, 'admin', 'password');

            self::assertSame(LoginSecuritySettings::hashOwnerRecoveryToken($token), $settings->ownerRecoveryTokenHash());

            $_GET = [];
            $_POST['shieldx_totp_code'] = $token;
            $security->enforceTwoFactor($admin, 'admin', 'password');

            self::assertSame(LoginSecuritySettings::hashOwnerRecoveryToken($token), $settings->ownerRecoveryTokenHash());

            $_POST['shieldx_totp_code'] = '';
            $_POST['shieldx_recovery_token'] = $token;
            $security->enforceTwoFactor($admin, 'admin', 'password');

            self::assertSame('', $settings->ownerRecoveryTokenHash());
            self::assertSame('', (string) ($settings->all()['owner_recovery_token_ip_hash'] ?? ''));
            self::assertNotSame('', (string) ($settings->all()['owner_recovery_token_used_at'] ?? ''));
            self::assertNotSame('', get_user_meta(7, 'shieldx_2fa_recovery_used_at', true));
        }

        public function testLoginSecurityUsesTrustedProxyClientIpForBindings(): void
        {
            update_option('shieldx_waf_settings', [
                'trusted_proxy_header' => 'x_forwarded_for',
                'trusted_proxy_cidrs' => ['198.41.0.0/16'],
            ], false);
            $_SERVER['REMOTE_ADDR'] = '198.41.10.10';
            $_SERVER['HTTP_X_FORWARDED_FOR'] = '1.1.1.1, 198.41.10.10';

            $method = new \ReflectionMethod(LoginSecurity::class, 'serverRemoteAddress');
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            self::assertSame('1.1.1.1', $method->invoke(new LoginSecurity(new LoginSecuritySettings())));

            unset($_SERVER['HTTP_X_FORWARDED_FOR']);
            delete_option('shieldx_waf_settings');
        }

        public function testMagicLoginCodeErrorsAreGenericForUnknownAccountsAndBadCodes(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings([
                'recovery_email' => 'owner@example.test',
            ]));

            $security->requestMagicLogin('magic');

            $unknown = $security->verifyMagicLoginCode('nobody@example.test', '000000');
            $bad = $security->verifyMagicLoginCode('magic', '000000');

            self::assertFalse($unknown['ok']);
            self::assertFalse($bad['ok']);
            self::assertSame($unknown['error'], $bad['error']);
            self::assertStringContainsString('could not be verified', $bad['error']);
        }

        public function testLoginFieldIsHiddenUntilTwoFactorChallengeIsActive(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings([
                'recovery_email' => 'owner@example.test',
            ]));

            $_POST['log'] = 'admin';

            self::assertStringNotContainsString('shieldx_totp_code', $this->renderLoginField($security));
            self::assertStringNotContainsString('shieldx_recovery_token', $this->renderLoginField($security));

            $GLOBALS['errors'] = $this->loginErrors(['incorrect_password']);
            self::assertStringNotContainsString('shieldx_totp_code', $this->renderLoginField($security));
            self::assertStringNotContainsString('shieldx_recovery_token', $this->renderLoginField($security));

            $GLOBALS['errors'] = $this->loginErrors(['shieldx_2fa_required']);
            self::assertStringContainsString('shieldx_totp_code', $this->renderLoginField($security));
            self::assertStringContainsString('shieldx_recovery_token', $this->renderLoginField($security));
        }

        public function testLoginFieldRechecksCurrentTwoFactorStateAfterReset(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings([
                'recovery_email' => 'owner@example.test',
            ]));

            $_POST['log'] = 'admin';
            $GLOBALS['errors'] = $this->loginErrors(['shieldx_2fa_required']);

            self::assertStringContainsString('shieldx_totp_code', $this->renderLoginField($security));
            self::assertStringContainsString('shieldx_recovery_token', $this->renderLoginField($security));

            $security->disableForUser(7);

            self::assertStringNotContainsString('shieldx_totp_code', $this->renderLoginField($security));
            self::assertStringNotContainsString('shieldx_recovery_token', $this->renderLoginField($security));
        }

        /** Issue 1239: every account that must enter a code gets the field, by login name or email address. */
        public function testTwoFactorFieldAppearsForEveryRoleAndLoginForm(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings(['recovery_email' => 'owner@example.test']));
            $meta = $GLOBALS['shieldx_test_user_meta'][7];
            foreach ([8 => ['editor', 'editor@example.test'], 11 => ['old-name@example.test'], 12 => ['20240101']] as $id => $names) {
                if ($id > 9) {
                    $GLOBALS['shieldx_test_users'][$id] = (object) ['ID' => $id, 'user_login' => $names[0], 'user_email' => 'new' . $id . '@example.test', 'allcaps' => [], 'roles' => ['editor']];
                }
                $GLOBALS['shieldx_test_user_meta'][$id] = $meta;
                foreach ($names as $name) {
                    $_POST['log'] = $name;
                    $GLOBALS['errors'] = $this->loginErrors(['shieldx_2fa_required']);
                    self::assertStringContainsString('shieldx_totp_code', $this->renderLoginField($security), $name);
                    $GLOBALS['errors'] = $this->loginErrors(['incorrect_password']);
                    self::assertStringNotContainsString('shieldx_totp_code', $this->renderLoginField($security), $name);
                }
            }

            // Controls: no field for an account without a second factor or an unknown name.
            foreach (['magic', 'nobody'] as $name) {
                $_POST['log'] = $name;
                $GLOBALS['errors'] = $this->loginErrors(['shieldx_2fa_required']);
                self::assertStringNotContainsString('shieldx_totp_code', $this->renderLoginField($security), $name);
            }
        }

        /** Issue 1239: magic login uses the same lookup and still serves administrators only. */
        public function testMagicLoginFindsAdministratorsByLoginThenEmailAndRefusesOtherRoles(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings(['magic_login_enabled' => true, 'recovery_email' => 'owner@example.test']));
            $GLOBALS['shieldx_test_users'][11] = (object) ['ID' => 11, 'user_login' => 'old-boss@example.test', 'user_email' => 'boss@example.test', 'allcaps' => ['manage_options' => true], 'roles' => ['administrator']];
            $GLOBALS['shieldx_test_users'][12] = (object) ['ID' => 12, 'user_login' => '7', 'user_email' => 'seven@example.test', 'allcaps' => ['manage_options' => true], 'roles' => ['administrator']];
            $lookup = function (string $name) use ($security): int {
                $user = $this->invokePrivate($security, 'adminUserByIdentifier', [$name]);
                return is_object($user) ? (int) $user->ID : 0;
            };

            self::assertSame(11, $lookup('old-boss@example.test'));
            self::assertSame(11, $lookup('boss@example.test'));
            self::assertSame(12, $lookup('7'), 'A login name wins over a user number.');
            self::assertSame(9, $lookup('9'));
            self::assertSame(0, $lookup('editor'));
            self::assertSame(0, $lookup('editor@example.test'));
            self::assertSame(0, $lookup('8'));
            self::assertSame(0, $lookup('nobody'));
        }

        /** Issue 1243: a renamed sign-in page that loads wp-login.php is an interactive sign-in. */
        public function testRenamedLoginPageLetsUsersReachRequiredTwoFactorSetup(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings([
                'enabled' => true,
                'recovery_email' => 'owner@example.test',
                'two_factor_required_roles' => ['administrator', 'editor'],
            ]));
            $server = $_SERVER;
            $hadPage = array_key_exists('pagenow', $GLOBALS);
            $page = $GLOBALS['pagenow'] ?? null;
            $editor = $GLOBALS['shieldx_test_users'][8];
            try {
                foreach ([
                    ['/wp-login.php', 'wp-login.php', true],
                    ['/my-login/', 'wp-login.php', true],
                    ['/my-account/', 'index.php', false],
                    ['/xmlrpc.php', 'xmlrpc.php', false],
                ] as [$uri, $current, $allowed]) {
                    $_SERVER['REQUEST_URI'] = $uri;
                    $GLOBALS['pagenow'] = $current;
                    self::assertSame($allowed, $security->enforceTwoFactor($editor, 'editor', 'password') === $editor, $uri);
                }
            } finally {
                $_SERVER = $server;
                unset($GLOBALS['pagenow']);
                if ($hadPage) {
                    $GLOBALS['pagenow'] = $page;
                }
            }
        }

        public function testMagicLoginEmailContainsOneTimeLinkQrAndCode(): void
        {
            $settings = new LoginSecuritySettings([
                'magic_login_enabled' => true,
                'recovery_email' => 'owner@example.test',
            ]);
            $security = new LoginSecurity($settings);

            $request = $security->requestMagicLogin('magic');

            self::assertTrue($request['requested']);
            self::assertTrue($request['sent']);
            self::assertSame('magic@example.test', $request['email']);
            self::assertSame(900, $request['expires_in']);
            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
            self::assertSame('sent', $settings->all()['magic_login_email_status']);
            self::assertSame('', $settings->all()['magic_login_email_error']);
            self::assertNotSame('', $settings->all()['last_magic_login_email_sent_at']);

            $message = (string) $GLOBALS['shieldx_test_mail'][0]['message'];
            self::assertStringContainsString('shieldx_magic_confirm=1#shieldx_magic_token=', $message);
            self::assertStringNotContainsString('&amp;shieldx_magic_token=', $message);
            self::assertStringContainsString('<svg', $message);

            $code = $this->magicCodeFromMail($message);
            $token = $this->magicTokenFromMail($message);

            self::assertMatchesRegularExpression('/^[0-9]{6}$/', $code);
            self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $token);

            $staleMagicTransients = $GLOBALS['shieldx_test_transients'];
            $verified = $security->verifyMagicLoginCode('magic', $code);
            self::assertTrue($verified['ok']);
            self::assertFalse($verified['requires_2fa']);
            self::assertSame(9, $verified['user_id']);

            $reused = $security->verifyMagicLoginCode('magic', $code);
            self::assertFalse($reused['ok']);
            $GLOBALS['shieldx_test_transients'] = $staleMagicTransients;
            self::assertFalse($security->verifyMagicLoginToken($token)['ok']);
        }

        public function testRecoveryCodeCannotBeReusedFromStaleConcurrentMeta(): void
        {
            $code = 'ABCD-EFGH-IJKL-MNOP';
            $hash = TwoFactor::hashRecoveryCode($code);
            update_user_meta(7, 'shieldx_2fa_secret', '');
            update_user_meta(7, 'shieldx_2fa_recovery_hashes', [$hash]);

            $security = new LoginSecurity(new LoginSecuritySettings([
                'recovery_email' => 'owner@example.test',
            ]));

            self::assertTrue($security->verifyLoginCode(7, $code));

            update_user_meta(7, 'shieldx_2fa_recovery_hashes', [$hash]);

            self::assertFalse($security->verifyLoginCode(7, $code));
        }

        public function testMagicLoginThrottlesFailClosedDuringConcurrentClaims(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings([
                'magic_login_enabled' => true,
                'recovery_email' => 'owner@example.test',
            ]));

            $requestKey = (string) $this->invokePrivate($security, 'magicRequestTransientKey', [9]);
            $GLOBALS['shieldx_test_options'][(string) $this->invokePrivate($security, 'transientLockKey', [$requestKey])] = time();
            $request = $security->requestMagicLogin('magic');

            self::assertTrue($request['requested']);
            self::assertFalse($request['sent']);
            self::assertSame('', $request['error']);
            self::assertNotSame('', $request['message']);
            self::assertCount(0, $GLOBALS['shieldx_test_mail']);

            $userBudgetKey = (string) $this->invokePrivate($security, 'magicUserBudgetTransientKey', [9, 'request']);
            $GLOBALS['shieldx_test_options'][(string) $this->invokePrivate($security, 'transientLockKey', [$userBudgetKey])] = time();
            self::assertTrue((bool) $this->invokePrivate($security, 'magicLoginUserBudgetExceeded', [9, 'request', 20]));

            $ipKey = (string) $this->invokePrivate($security, 'magicIpTransientKey');
            $GLOBALS['shieldx_test_options'][(string) $this->invokePrivate($security, 'transientLockKey', [$ipKey])] = time();
            self::assertTrue((bool) $this->invokePrivate($security, 'magicLoginIpThrottled'));
        }

        public function testMagicLoginRecordsWordPressMailFailure(): void
        {
            $settings = new LoginSecuritySettings([
                'magic_login_enabled' => true,
                'recovery_email' => 'owner@example.test',
            ]);
            $security = new LoginSecurity($settings);
            $GLOBALS['shieldx_test_mail_send_ok'] = false;

            $request = $security->requestMagicLogin('magic');

            self::assertTrue($request['requested']);
            self::assertFalse($request['sent']);
            self::assertStringContainsString('could not send', $request['error']);
            self::assertCount(1, $GLOBALS['shieldx_test_mail']);
            foreach (array_keys($GLOBALS['shieldx_test_transients']) as $key) {
                self::assertTrue(
                    strpos((string) $key, 'shieldx_magic_request_') === 0 || strpos((string) $key, 'shieldx_magic_user_request_') === 0,
                    'Unexpected Magic Login transient: ' . (string) $key
                );
            }
            self::assertSame('failed', $settings->all()['magic_login_email_status']);
            self::assertStringContainsString('wp_mail()', $settings->all()['magic_login_email_error']);
            self::assertSame('', $settings->all()['last_magic_login_email_sent_at']);
        }

        public function testMagicLoginRequiresAuthenticatorForTwoFactorUsers(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings([
                'magic_login_enabled' => true,
                'recovery_email' => 'owner@example.test',
            ]));

            $request = $security->requestMagicLogin('admin');

            self::assertTrue($request['sent']);
            $token = $this->magicTokenFromMail((string) $GLOBALS['shieldx_test_mail'][0]['message']);

            $verified = $security->verifyMagicLoginToken($token);
            self::assertTrue($verified['ok']);
            self::assertTrue($verified['requires_2fa']);
            self::assertSame(7, $verified['user_id']);
            self::assertNotSame('', $verified['session']);

            self::assertFalse($security->verifyMagicLoginToken($token)['ok']);

            $wrong = $security->completeMagicLoginSession($verified['session'], '000000');
            self::assertFalse($wrong['ok']);
            self::assertTrue($wrong['requires_2fa']);

            $complete = $security->completeMagicLoginSession($verified['session'], TwoFactor::totp('JBSWY3DPEHPK3PXP'));
            self::assertTrue($complete['ok']);
            self::assertFalse($complete['requires_2fa']);
            self::assertSame(7, $complete['user_id']);
        }

        private function codeFromMail(string $message): string
        {
            self::assertMatchesRegularExpression('/<code>([A-F0-9]{8})<\/code>/', $message);
            preg_match('/<code>([A-F0-9]{8})<\/code>/', $message, $matches);

            return (string) ($matches[1] ?? '');
        }

        private function magicCodeFromMail(string $message): string
        {
            self::assertMatchesRegularExpression('/<code>([0-9]{6})<\/code>/', $message);
            preg_match('/<code>([0-9]{6})<\/code>/', $message, $matches);

            return (string) ($matches[1] ?? '');
        }

        private function magicTokenFromMail(string $message): string
        {
            self::assertMatchesRegularExpression('/shieldx_magic_token=([a-f0-9]{64})/', $message);
            preg_match('/shieldx_magic_token=([a-f0-9]{64})/', $message, $matches);

            return (string) ($matches[1] ?? '');
        }

        private function encryptedTotpSecret(string $secret): string
        {
            $security = new LoginSecurity(new LoginSecuritySettings([
                'magic_login_enabled' => true,
                'recovery_email' => 'owner@example.test',
            ]));

            return (string) $this->invokePrivate($security, 'protectSecret', [$secret]);
        }

        /**
         * @param array<int,mixed> $args
         * @return mixed
         */
        private function invokePrivate(LoginSecurity $security, string $methodName, array $args = [])
        {
            $method = new \ReflectionMethod(LoginSecurity::class, $methodName);
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }

            return $method->invokeArgs($security, $args);
        }

        private function renderLoginField(LoginSecurity $security): string
        {
            ob_start();
            $security->renderLoginField();

            return (string) ob_get_clean();
        }

        /**
         * @param array<int,string> $codes
         * @return object
         */
        private function loginErrors(array $codes)
        {
            return new class($codes) {
                /** @var array<int,string> */
                private $codes;

                /**
                 * @param array<int,string> $codes
                 */
                public function __construct(array $codes)
                {
                    $this->codes = $codes;
                }

                /**
                 * @return array<int,string>
                 */
                public function get_error_codes(): array
                {
                    return $this->codes;
                }
            };
        }

        /**
         * Run the authenticate filters of SHIELD-X in the order in which WordPress runs them.
         *
         * @param array<int,object> $objects
         * @return mixed
         */
        private function authenticate(array $objects, object $user, string $name)
        {
            $filters = [];
            foreach ($objects as $object) {
                $file = (string) (new \ReflectionClass($object))->getFileName();
                preg_match_all('/add_filter\(\'authenticate\', \[\$this, \'(\w+)\'\], (\w+), (\d)\)/', (string) file_get_contents($file), $found, PREG_SET_ORDER);
                self::assertNotSame([], $found);
                foreach ($found as [, $method, $priority, $count]) {
                    $filters[] = [$priority === 'PHP_INT_MAX' ? PHP_INT_MAX : (int) $priority, count($filters), [$object, $method], (int) $count];
                }
            }
            // WordPress checks the password at priority 20.
            $filters[] = [20, count($filters), static function () use ($user) { return $user; }, 1];
            sort($filters);
            $result = null;
            foreach ($filters as [, , $callback, $count]) {
                $result = $callback(...array_slice([$result, $name, 'password'], 0, $count));
            }

            return $result;
        }

        /** Issue 1381: a login that is refused anyway must not use up a recovery code or an owner recovery token. */
        public function testIssue1381RefusedLoginKeepsSingleUseCodes(): void
        {
            $code = 'ABCD-EFGH-IJKL-MNOP';
            $token = 'owner-recovery-token-123';
            update_user_meta(7, 'shieldx_2fa_recovery_hashes', [TwoFactor::hashRecoveryCode($code)]);
            $settings = new LoginSecuritySettings([
                'recovery_email' => 'owner@example.test',
                'owner_recovery_token_hash' => LoginSecuritySettings::hashOwnerRecoveryToken($token),
                'owner_recovery_token_created_at' => gmdate('c'),
                'owner_recovery_token_expires_at' => gmdate('c', time() + 3600),
                'owner_recovery_token_ip_hash' => LoginSecuritySettings::hashOwnerRecoveryIp('203.0.113.9'),
            ]);
            $rates = new \ShieldX\Security\RateLimitSettings(['login_protection_enabled' => true]);
            $storage = new \ShieldX\Storage\FileStorage(sys_get_temp_dir() . '/shieldx-1381-' . bin2hex(random_bytes(6)));
            $limiter = new \ShieldX\Security\RateLimiter($storage, $rates);
            $plugin = (new \ReflectionClass(\ShieldX\Core\Plugin::class))->newInstanceWithoutConstructor();
            $challenge = static function (bool $on): \ShieldX\Security\HumanChallenge {
                return new \ShieldX\Security\HumanChallenge(new \ShieldX\Security\HumanChallengeSettings([
                    'endpoint_url' => 'https://cap.example.org', 'login_enabled' => $on, 'site_key' => 'sx-test', 'secret_key' => 'test-secret',
                ]));
            };
            foreach (['rateLimitSettings' => $rates, 'rateLimiter' => $limiter, 'logger' => new \ShieldX\Security\AuditLogger($storage), 'humanChallenge' => $challenge(false)] as $name => $value) {
                $property = new \ReflectionProperty($plugin, $name);
                if (PHP_VERSION_ID < 80100) {
                    $property->setAccessible(true);
                }
                $property->setValue($plugin, $value);
            }
            $user = (object) ['ID' => 7, 'user_login' => 'admin', 'allcaps' => ['manage_options' => true]];
            $server = $_SERVER;
            $_SERVER['REQUEST_METHOD'] = 'POST';
            $try = function (bool $challengeOn, array $post) use ($challenge, $settings, $plugin, $user) {
                $_POST = $post;

                return $this->authenticate([$challenge($challengeOn), new LoginSecurity($settings), $plugin], $user, 'admin');
            };
            try {
                foreach ([['shieldx_totp_code' => $code], ['shieldx_recovery_token' => $token]] as $post) {
                    $refused = $try(true, $post);
                    self::assertInstanceOf(\WP_Error::class, $refused);
                    self::assertSame('shieldx_human_challenge_required', $refused->get_error_code());
                }
                for ($i = 0; $i < 50 && empty($limiter->loginLockoutStatus('203.0.113.9', 'admin')['locked']); $i++) {
                    $limiter->recordLoginFailure('203.0.113.9', 'admin');
                }
                foreach ([['shieldx_totp_code' => $code], ['shieldx_recovery_token' => $token]] as $post) {
                    self::assertSame('shieldx_login_locked', $try(false, $post)->get_error_code());
                }
                self::assertCount(1, (array) get_user_meta(7, 'shieldx_2fa_recovery_hashes', true));
                self::assertNotSame('', $settings->ownerRecoveryTokenHash());

                $limiter->clearLoginFailures('203.0.113.9', 'admin');
                $limiter->clearIp('203.0.113.9');
                self::assertSame($user, $try(false, ['shieldx_totp_code' => $code]));
                self::assertSame('shieldx_2fa_required', $try(false, ['shieldx_totp_code' => $code])->get_error_code());
                self::assertSame($user, $try(false, ['shieldx_recovery_token' => $token]));
            } finally {
                $_SERVER = $server;
            }
        }

        /** Issue 1382: codes are shown once on the profile page, with an honest mail result, and every role can get the mail. */
        public function testIssue1382ProfileShowsNewRecoveryCodesOnce(): void
        {
            $settings = new LoginSecuritySettings(['enabled' => true, 'two_factor_required_roles' => ['editor'], 'recovery_email' => 'owner@example.test']);
            $GLOBALS['shieldx_test_current_user_id'] = 8;
            $GLOBALS['shieldx_test_current_user_can'] = true;
            foreach (['The codes were also sent to your account email.' => true, 'could not be sent' => false] as $text => $mail) {
                $GLOBALS['shieldx_test_mail_send_ok'] = $mail;
                $GLOBALS['shieldx_test_mail'] = [];
                $security = new LoginSecurity($settings);
                $security->disableForUser(8);
                $_POST = ['shieldx_totp' => TwoFactor::totp($security->pendingSecret(8)), 'shieldx_profile_2fa_nonce' => 'ok', '_wpnonce' => 'ok'];
                $GLOBALS['shieldx_test_valid_nonces'] = ['shieldx_profile_2fa_8' => 'ok', 'shieldx_profile_2fa' => 'ok', 'update-user_8' => 'ok'];
                $security->handleProfileTwoFactorSetup(8);
                self::assertTrue($security->isTwoFactorEnabled(8));
                self::assertSame('editor@example.test', $GLOBALS['shieldx_test_mail'][0]['to']);
                self::assertStringNotContainsString('administrator account', $GLOBALS['shieldx_test_mail'][0]['message']);
                $pages = [];
                for ($i = 0; $i < 2; $i++) {
                    ob_start();
                    $security->renderProfileTwoFactor($GLOBALS['shieldx_test_users'][8]);
                    $pages[] = (string) ob_get_clean();
                }
                self::assertSame(10, preg_match_all('~<code>[A-Z0-9]{4}(?:-[A-Z0-9]{4}){3}</code>~', $pages[0]));
                self::assertStringContainsString($text, $pages[0]);
                self::assertStringNotContainsString('<code>', $pages[1]);
            }
        }

        /** Issue 1382: administrators see the other roles with 2FA that they may edit. */
        public function testIssue1382OtherRolesWithTwoFactorAreListed(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings(['recovery_email' => 'owner@example.test']));
            $GLOBALS['shieldx_test_users'] = [8 => $GLOBALS['shieldx_test_users'][8]];
            $GLOBALS['shieldx_test_current_user_can'] = ['edit_user' => true, 'manage_options' => true];
            self::assertSame([], $security->otherTwoFactorUsers());
            update_user_meta(8, 'shieldx_2fa_enabled', '1');
            update_user_meta(8, 'shieldx_2fa_secret', $this->encryptedTotpSecret('JBSWY3DPEHPK3PXP'));
            self::assertSame([8], array_column($security->otherTwoFactorUsers(), 'user_id'));
            $GLOBALS['shieldx_test_current_user_can'] = [];
            self::assertSame([], $security->otherTwoFactorUsers());
        }

        /** Issue 1387: the emailed link carries a pass for the Login Entry Gate. It is not the token. */
        public function testIssue1387MagicLinkCarriesAPassThatIsNotTheToken(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings(['magic_login_enabled' => true, 'recovery_email' => 'owner@example.test']));
            $security->requestMagicLogin('magic');
            $message = (string) $GLOBALS['shieldx_test_mail'][0]['message'];
            self::assertSame(1, preg_match('/shieldx_magic_pass=([a-f0-9]{32})/', $message, $match));
            self::assertStringNotContainsString($match[1], $this->magicTokenFromMail($message));
            self::assertNotFalse(get_transient('shieldx_magic_token_' . $match[1]));
            self::assertFalse($security->verifyMagicLoginToken($match[1])['ok']);
        }

        /** Issue 1305: only the first step, with no code or token, has its own result. */
        public function testIssue1305FirstPromptDiffersFromAWrongCode(): void
        {
            $security = new LoginSecurity(new LoginSecuritySettings(['recovery_email' => 'owner@example.test']));
            $admin = (object) ['ID' => 7, 'allcaps' => ['manage_options' => true]];
            foreach ([
                'shieldx_2fa_prompt' => [],
                'shieldx_2fa_required' => ['shieldx_totp_code' => 'letters-only'],
            ] as $code => $post) {
                $_POST = $post;
                $result = $security->enforceTwoFactor($admin, 'admin', 'password');
                self::assertInstanceOf(\WP_Error::class, $result);
                self::assertSame($code, $result->get_error_code());
                $_POST = ['log' => 'admin'];
                $GLOBALS['errors'] = $this->loginErrors([$code]);
                self::assertStringContainsString('shieldx_totp_code', $this->renderLoginField($security));
            }
            $_POST = ['shieldx_recovery_token' => 'wrong-token'];
            self::assertSame('shieldx_2fa_required', $security->enforceTwoFactor($admin, 'admin', 'password')->get_error_code());
        }

        /** Issue 1334: an address that is someone else's username is not cleared by this sign-in. */
        public function testIssue1334EmailThatIsAnotherUsernameIsNotCleared(): void
        {
            $settings = new \ShieldX\Security\RateLimitSettings(['login_protection_enabled' => true]);
            $limiter = new \ShieldX\Security\RateLimiter(new \ShieldX\Storage\FileStorage(sys_get_temp_dir() . '/shieldx-1334-' . bin2hex(random_bytes(6))), $settings);
            $plugin = (new \ReflectionClass(\ShieldX\Core\Plugin::class))->newInstanceWithoutConstructor();
            foreach (['rateLimitSettings' => $settings, 'rateLimiter' => $limiter] as $name => $value) {
                $property = new \ReflectionProperty($plugin, $name);
                if (PHP_VERSION_ID < 80100) {
                    $property->setAccessible(true);
                }
                $property->setValue($plugin, $value);
            }
            $_SERVER['REMOTE_ADDR'] = '192.0.2.10';
            $limiter->recordLoginFailure('192.0.2.10', 'admin');
            foreach ([1 => 0, 7 => 1] as $id => $known) {
                $plugin->clearLoginFailures('member', (object) ['ID' => $id, 'user_login' => 'member', 'user_email' => 'admin']);
                $peers = count(array_filter(array_keys($GLOBALS['shieldx_test_transients'] ?? []), static function ($key): bool {
                    return strpos((string) $key, 'shieldx_login_peer_') === 0;
                }));
                self::assertSame(1 + $known, $peers);
            }
        }

        /**
         * Issue 1447: one site's switch must not remove the second factor of a network administrator.
         *
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testIssue1447NetworkAdministratorKeepsTwoFactorOnEverySite(): void
        {
            eval('namespace {
                function is_multisite() { return true; }
                function is_main_site() { return true; }
                function is_super_admin($id = false) { return ($id === false ? $GLOBALS["shieldx_test_current_user_id"] : $id) === 7; }
            }');
            $GLOBALS['shieldx_test_filter_callbacks'] = [];
            $GLOBALS['shieldx_test_action_callbacks'] = [];
            $security = new LoginSecurity(new LoginSecuritySettings(['enabled' => false]));
            $security->boot();
            self::assertArrayHasKey('authenticate', $GLOBALS['shieldx_test_filter_callbacks']);
            self::assertArrayHasKey('login_form', $GLOBALS['shieldx_test_action_callbacks']);
            self::assertArrayNotHasKey('admin_notices', $GLOBALS['shieldx_test_action_callbacks']);

            $networkAdmin = get_userdata(7);
            $_POST = [];
            self::assertSame('shieldx_2fa_prompt', $security->enforceTwoFactor($networkAdmin, 'admin', 'password')->get_error_code());
            self::assertFalse($security->applicationPasswordsAvailableForUser(true, $networkAdmin));
            $_POST['shieldx_totp_code'] = TwoFactor::totp('JBSWY3DPEHPK3PXP');
            self::assertSame($networkAdmin, $security->enforceTwoFactor($networkAdmin, 'admin', 'password'));

            // The switch still counts for everybody else, and for a network administrator without 2FA.
            $_POST = [];
            $GLOBALS['shieldx_test_user_meta'][9] = ['shieldx_2fa_enabled' => '1'];
            self::assertSame(get_userdata(9), $security->enforceTwoFactor(get_userdata(9), 'magic', 'password'));
            self::assertTrue($security->applicationPasswordsAvailableForUser(true, get_userdata(9)));
            $GLOBALS['shieldx_test_user_meta'][7] = [];
            self::assertSame($networkAdmin, $security->enforceTwoFactor($networkAdmin, 'admin', 'password'));
        }

        /**
         * Issue 1447: a site administrator can send recovery tokens to the own mailbox. Such a token is not the second
         * factor of a network administrator. A token that a network administrator sent still works.
         *
         * @runInSeparateProcess
         * @preserveGlobalState disabled
         */
        public function testIssue1447SiteRecoveryTokenDoesNotOpenANetworkAdministratorAccount(): void
        {
            eval('namespace {
                function is_multisite() { return true; }
                function is_main_site() { return true; }
                function is_super_admin($id = false) { return ($id === false ? $GLOBALS["shieldx_test_current_user_id"] : $id) === 7; }
            }');
            $GLOBALS['shieldx_test_user_meta'][9] = ['shieldx_2fa_enabled' => '1'];
            foreach ([[9, 7, false], [9, 9, true], [7, 7, true]] as [$sender, $user, $works]) {
                $GLOBALS['shieldx_test_current_user_id'] = $sender;
                $settings = new LoginSecuritySettings(['recovery_email' => 'recovery@example.test']);
                $_POST = ['shieldx_recovery_token' => $settings->rotateOwnerRecoveryToken(LoginSecuritySettings::hashOwnerRecoveryIp('203.0.113.9'))];
                $GLOBALS['shieldx_test_current_user_id'] = 0;
                $result = (new LoginSecurity($settings))->enforceTwoFactor(get_userdata($user), 'x', 'password');
                self::assertSame($works, $result === get_userdata($user), $sender . ' for ' . $user);
            }
            // A token saved by an older version has no mark.
            self::assertFalse((new LoginSecuritySettings(['owner_recovery_token_hash' => str_repeat('a', 64)]))->ownerRecoveryTokenFitsNetworkAdministrators());
        }
    }
}
