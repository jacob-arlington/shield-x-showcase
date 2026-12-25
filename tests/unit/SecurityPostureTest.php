<?php

declare(strict_types=1);

namespace {
    function get_plugins(): array
    {
        return ['first/main.php' => [], 'second/main.php' => []];
    }

    function wp_get_themes(): array
    {
        return ['child' => [], 'parent' => []];
    }

    function get_stylesheet(): string
    {
        return 'child';
    }

    function get_template(): string
    {
        return 'parent';
    }

    if (!function_exists('get_users')) {
        function get_users($args = []): array
        {
            $users = array_values($GLOBALS['shieldx_test_users'] ?? []);
            if (($args['role'] ?? '') !== '') {
                $role = (string) $args['role'];

                return array_values(array_filter($users, static function ($user) use ($role): bool {
                    return is_object($user)
                        && isset($user->roles)
                        && is_array($user->roles)
                        && in_array($role, $user->roles, true);
                }));
            }

            if (!empty($args['role__in'])) {
                $users = array_values(array_filter($users, static fn($user) => array_intersect($user->roles, $args['role__in'])));
            }
            if (is_array($args['fields'] ?? null)) {
                $users = array_map(static fn($user) => (object) ['ID' => $user->ID], $users);
            }
            return array_slice($users, $args['offset'] ?? 0, $args['number'] ?? null);
        }
    }

    if (!function_exists('get_user_meta')) {
        function get_user_meta($userId, $key = '', $single = false)
        {
            $meta = $GLOBALS['shieldx_test_user_meta'][(int) $userId] ?? [];
            if ((string) $key === '') {
                return $meta;
            }

            $value = $meta[(string) $key] ?? ($single ? '' : []);

            return $single ? $value : (is_array($value) ? $value : [$value]);
        }
    }
}

namespace ShieldX\Tests {

use PHPUnit\Framework\TestCase;
use ShieldX\Core\SecurityPosture;
use ShieldX\Scanner\ComponentProvenance;
use ShieldX\Scanner\PluginFileVerifier;
use ShieldX\Security\LoginSecurity;
use ShieldX\Security\LoginSecuritySettings;
use ShieldX\Storage\FileStorage;
use ShieldX\Storage\StorageOwner;

final class SecurityPostureTest extends TestCase
{
    /** @var string */
    private $baseDir;

    protected function setUp(): void
    {
        $this->baseDir = sys_get_temp_dir() . '/shieldx-posture-test-' . bin2hex(random_bytes(6));
        $GLOBALS['shieldx_test_options'] = [];
        $GLOBALS['shieldx_test_sessions'] = [];
        $GLOBALS['shieldx_test_users'] = [
            8 => (object) [
                'ID' => 8,
                'user_login' => 'editor',
                'display_name' => 'Editor',
                'roles' => ['editor'],
                'allcaps' => [],
            ],
        ];
        $GLOBALS['shieldx_test_user_meta'] = [8 => []];
        $GLOBALS['table_prefix'] = 'wp_';
        // The storage folder lies beside this project. Other tests leave records of sites there that are gone.
        FileStorage::fromWordPress();
        $GLOBALS['shieldx_test_options'] = [];
        FileStorage::fromWordPress()->locationWarning();
        $owners = new \ReflectionProperty(StorageOwner::class, 'known');
        if (PHP_VERSION_ID < 80100) {
            $owners->setAccessible(true);
        }
        $owners->setValue(null, array_fill_keys(array_keys($owners->getValue()), StorageOwner::OWN));
    }

    protected function tearDown(): void
    {
        (new FileStorage($this->baseDir))->remove();
        FileStorage::clearRuntimeCache();
        unset(
            $GLOBALS['shieldx_test_options'],
            $GLOBALS['shieldx_test_sessions'],
            $GLOBALS['shieldx_test_users'],
            $GLOBALS['shieldx_test_user_meta'],
            $GLOBALS['table_prefix']
        );
    }

    public function testRoleFiltersPrecedeLimitsAndLoginEvidenceMustBeAbsolute(): void
    {
        $admin = (object) ['ID' => 900, 'roles' => ['administrator'], 'user_login' => 'z-owner'];
        $GLOBALS['shieldx_test_users'] = array_fill(0, 250, (object) ['ID' => 5, 'roles' => ['subscriber']]);
        $GLOBALS['shieldx_test_users'][] = $admin;
        $login = new LoginSecurity(new LoginSecuritySettings(['two_factor_required_roles' => ['administrator']]));
        self::assertSame(1, $login->summary()['required_users_pending']);
        self::assertSame([900], array_column($login->sessionReview(250), 'user_id'));
        foreach (['now', new \stdClass()] as $date) {
            $GLOBALS['shieldx_test_user_meta'][900][LoginSecurity::META_LAST_LOGIN_AT] = $date;
            $findings = array_column((new SecurityPosture($login))->report(), null, 'id');
            self::assertSame('unavailable', $findings['stale_privileged_accounts']['status']);
        }
    }

    public function testRuntimeDisplayAndEffectiveComponentInventory(): void
    {
        $original = ini_get('display_errors');
        ini_set('display_errors', '0');
        if (!defined('WP_DEBUG')) {
            define('WP_DEBUG', false);
        }
        if (!defined('WP_DEBUG_DISPLAY')) {
            define('WP_DEBUG_DISPLAY', true);
        }
        $GLOBALS['shieldx_test_users'][8]->roles = ['administrator'];
        $GLOBALS['shieldx_test_user_meta'][8][LoginSecurity::META_LAST_LOGIN_AT] = gmdate('c', time() + 86400);
        update_option('active_plugins', ['first/main.php', 'missing/main.php']);
        try {
            $findings = array_column((new SecurityPosture())->report(), null, 'id');
            self::assertSame('healthy', $findings['php_error_display']['status']);
            self::assertSame('unavailable', $findings['stale_privileged_accounts']['status']);
            self::assertSame('1 inactive plugin(s) and 0 inactive theme(s) are installed.', $findings['inactive_components']['evidence']);
        } finally {
            ini_set('display_errors', (string) $original);
        }
    }

    public function testReportUsesDisplaySafeSchemaAndFlagsMissingTwoFactorAndProvenance(): void
    {
        $loginSecurity = new LoginSecurity(new LoginSecuritySettings([
            'two_factor_required_roles' => ['editor'],
            'session_protected_roles' => ['editor'],
        ]));
        $verifier = new PluginFileVerifier(
            new FileStorage($this->baseDir),
            $this->baseDir . '/wordpress',
            $this->baseDir . '/wordpress/wp-content/plugins',
            static function (): array {
                return [
                    'example/example.php' => [
                        'Name' => 'Example Plugin',
                        'Version' => '1.0.0',
                    ],
                ];
            }
        );
        $posture = new SecurityPosture($loginSecurity, new ComponentProvenance($verifier));
        $findings = [];

        foreach ($posture->report() as $finding) {
            self::assertSame(
                ['id', 'severity', 'title', 'evidence', 'remediation_url', 'status'],
                array_keys($finding)
            );
            $findings[$finding['id']] = $finding;
        }

        self::assertCount(10, $findings);
        self::assertSame('warning', $findings['missing_required_2fa']['status']);
        self::assertSame('warning', $findings['component_provenance']['status']);
        self::assertSame('informational', $findings['database_prefix']['status']);
        self::assertStringNotContainsString($this->baseDir, json_encode($findings) ?: '');

        $summary = $posture->summary();
        self::assertSame(10, $summary['total']);
        self::assertGreaterThanOrEqual(2, $summary['attention']);
        self::assertSame(1, $summary['provenance']['unverified']);
    }
}
}
