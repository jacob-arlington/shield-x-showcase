<?php

declare(strict_types=1);

namespace {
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

            return $users;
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
    }

    protected function tearDown(): void
    {
        (new FileStorage($this->baseDir))->remove();
        unset(
            $GLOBALS['shieldx_test_options'],
            $GLOBALS['shieldx_test_sessions'],
            $GLOBALS['shieldx_test_users'],
            $GLOBALS['shieldx_test_user_meta'],
            $GLOBALS['table_prefix']
        );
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
