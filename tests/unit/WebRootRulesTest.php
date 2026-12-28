<?php

declare(strict_types=1);

namespace ShieldX\Security {
    // Only these rules ask for the two addresses, and the shared bootstrap has no stand-in for them.
    if (!function_exists('ShieldX\Security\site_url')) {
        function site_url(string $path = ''): string
        {
            return 'https://example.test' . $path;
        }
    }
    if (!function_exists('ShieldX\Security\rest_url')) {
        function rest_url(string $path = ''): string
        {
            return 'https://example.test/wp-json' . $path;
        }
    }
}

namespace ShieldX\Tests {

use PHPUnit\Framework\TestCase;
use ShieldX\Security\Hardening;
use ShieldX\Security\HardeningChangePlanner;
use ShieldX\Security\HardeningSettings;
use ShieldX\Security\WebRootRules;

final class WebRootRulesTest extends TestCase
{
    private const WORDPRESS = "# BEGIN WordPress\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n</IfModule>\n# END WordPress\n";
    private const BEGIN = '# BEGIN SHIELD-X HARDENING ROOT RULES';

    private $root;
    private $server;

    protected function setUp(): void
    {
        $this->server = $_SERVER['SERVER_SOFTWARE'] ?? null;
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
        $GLOBALS['shieldx_test_transients'] = [];
        $GLOBALS['shieldx_test_current_user_can'] = true;
        $GLOBALS['shieldx_test_valid_nonces'] = ['shieldx_test_hardening_write' => 'valid-hardening-nonce'];
        $this->root = sys_get_temp_dir() . '/shieldx-web-root-' . bin2hex(random_bytes(6));
        mkdir($this->root . '/wp-content/uploads', 0700, true);
        mkdir($this->root . '/wp-content/updraft', 0700, true);
        file_put_contents($this->root . '/.htaccess', self::WORDPRESS);
    }

    protected function tearDown(): void
    {
        if ($this->server === null) {
            unset($_SERVER['SERVER_SOFTWARE']);
        } else {
            $_SERVER['SERVER_SOFTWARE'] = $this->server;
        }
        unset($GLOBALS['shieldx_test_current_user_can'], $GLOBALS['shieldx_test_valid_nonces'], $GLOBALS['shieldx_test_options']);
        $GLOBALS['shieldx_test_transients'] = [];
        foreach (['/wp-content/updraft', '/wp-content/uploads', '/wp-content', ''] as $folder) {
            @unlink($this->root . $folder . '/.htaccess');
            rmdir($this->root . $folder);
        }
    }

    private function apply(array $settings, ?callable $live = null): array
    {
        return Hardening::syncWebServerRules(
            new HardeningSettings($settings),
            $this->root,
            $this->root . '/wp-content',
            static function (string $url, string $token): array {
                return ['http_code' => 200, 'body' => 'shield-x htaccess preflight ' . $token];
            },
            'shieldx_test_hardening_write',
            'valid-hardening-nonce',
            null,
            [],
            $live
        );
    }

    /** @return callable Answers every address with the status of the current round. */
    private function answers(array $rounds, int &$round = 0): callable
    {
        return static function (array $urls) use ($rounds, &$round): array {
            $status = $rounds[min($round++, count($rounds) - 1)];
            return array_fill_keys($urls, [$status, '', '']);
        };
    }

    private function file(string $folder = ''): string
    {
        return (string) @file_get_contents($this->root . $folder . '/.htaccess');
    }

    public function testControlIsOffByDefaultAndIndependentOfTheOlderSwitches(): void
    {
        $settings = new HardeningSettings();
        self::assertFalse($settings->webRootProtection());
        self::assertSame('', $settings->wellKnownPaths());
        self::assertSame([], $settings->blockedBackupFolders());
        self::assertTrue($this->apply(['sensitive_file_protection' => true])['ok']);
        self::assertStringNotContainsString('well-known', $this->file());
        self::assertNotContains('web_root', array_column(Hardening::securityMeasures($settings), 'id'));
        self::assertContains('web_root', array_column(Hardening::securityMeasures(new HardeningSettings(['web_root_protection' => true])), 'id'));
    }

    public function testRulesRunBeforeWordPressAndCanBeRemoved(): void
    {
        self::assertTrue($this->apply(['web_root_protection' => true, 'sensitive_file_protection' => true])['ok']);
        $rules = $this->file();
        self::assertLessThan(strpos($rules, '# BEGIN WordPress'), strpos($rules, self::BEGIN));
        self::assertStringContainsString(self::WORDPRESS, $rules);
        self::assertStringContainsString('[R=404,L]', $rules);
        self::assertStringContainsString("script-src 'none'", $this->file('/wp-content/uploads'));
        self::assertStringNotContainsString('RemoveHandler', $this->file('/wp-content/uploads'));
        self::assertSame('', $this->file('/wp-content/updraft'));

        $settings = new HardeningSettings(['web_root_protection' => true, 'sensitive_file_protection' => true]);
        $status = Hardening::webServerRuleStatus($settings, $this->root, $this->root . '/wp-content');
        self::assertSame('active', $status['root_status']);
        self::assertFalse($this->apply($settings->all())['changed']);

        self::assertTrue($this->apply([])['ok']);
        self::assertSame(trim(self::WORDPRESS), trim($this->file()));
        self::assertFileDoesNotExist($this->root . '/wp-content/uploads/.htaccess');
    }

    public function testRulesAtTheEndOfTheFileAreReportedAndMoved(): void
    {
        $this->apply(['web_root_protection' => true]);
        $rules = $this->file();
        $block = substr($rules, 0, strpos($rules, '# BEGIN WordPress'));
        file_put_contents($this->root . '/.htaccess', self::WORDPRESS . "\n" . trim($block) . "\n");
        $settings = new HardeningSettings(['web_root_protection' => true]);
        self::assertSame('needs_apply', Hardening::webServerRuleStatus($settings, $this->root, $this->root . '/wp-content')['root_status']);
        self::assertTrue($this->apply($settings->all())['changed']);
        self::assertStringStartsWith(self::BEGIN, $this->file());
    }

    public function testOnlySelectedBackupFolderIsClosed(): void
    {
        self::assertTrue($this->apply(['blocked_backup_folders' => 'updraft'])['ok']);
        self::assertStringContainsString('Require all denied', $this->file('/wp-content/updraft'));
        self::assertSame('', $this->file('/wp-content/uploads'));
        self::assertTrue($this->apply([])['ok']);
        self::assertFileDoesNotExist($this->root . '/wp-content/updraft/.htaccess');
        self::assertSame(['updraft', 'ai1wm-backups'], (new HardeningSettings(['blocked_backup_folders' => 'ai1wm-backups,../x,updraft']))->blockedBackupFolders());
    }

    public function testBrokenSiteGetsItsEarlierFileBack(): void
    {
        $round = 0;
        $result = $this->apply(['web_root_protection' => true], $this->answers([200, 500], $round));
        self::assertFalse($result['ok']);
        self::assertStringContainsString('put the previous .htaccess file back', implode(' ', $result['messages']));
        self::assertSame(self::WORDPRESS, $this->file());
        self::assertSame(3, $round, 'A failure is confirmed once before the file is put back.');
    }

    /** Issue 1444: every change of the root rules is checked on the real pages, not only the rules for missing paths. */
    public function testIssue1444BrokenSiteGetsItsFileBackForEveryRootRule(): void
    {
        foreach (['sensitive_file_protection', 'direct_core_access_protection', 'block_xmlrpc'] as $setting) {
            self::assertFalse($this->apply([$setting => true], $this->answers([200, 403]))['ok'], $setting);
            self::assertSame(self::WORDPRESS, $this->file(), $setting);
        }
        self::assertTrue($this->apply(['sensitive_file_protection' => true], $this->answers([200]))['ok']);
    }

    public function testBrokenSiteLeavesTheBackupStepOpen(): void
    {
        $stages = [];
        $result = Hardening::syncWebServerRules(new HardeningSettings(['web_root_protection' => true]), $this->root, $this->root . '/wp-content', static function (string $url, string $token): array {
            return ['http_code' => 200, 'body' => $token];
        }, 'shieldx_test_hardening_write', 'valid-hardening-nonce', static function (string $stage) use (&$stages): void {
            $stages[] = $stage;
        }, [], $this->answers([200, 404]));
        self::assertFalse($result['ok']);
        self::assertSame(['begin'], $stages);
        self::assertSame(self::WORDPRESS, $this->file());
    }

    public function testOneSlowAnswerOrAnUnreachableSiteKeepsTheRules(): void
    {
        self::assertTrue($this->apply(['web_root_protection' => true], $this->answers([200, 0, 200]))['ok']);
        self::assertStringContainsString(self::BEGIN, $this->file());
        $this->apply([]);
        self::assertTrue($this->apply(['web_root_protection' => true], $this->answers([0]))['ok']);
        self::assertStringContainsString(self::BEGIN, $this->file());
    }

    public function testOnlyRealBreakageCounts(): void
    {
        self::assertSame([], WebRootRules::brokenAddresses(['ajax' => 400, 'rest' => 401, 'home' => 301], ['ajax' => 400, 'rest' => 401, 'home' => 200]));
        self::assertSame([], WebRootRules::brokenAddresses(['robots' => 404, 'home' => 503], ['robots' => 404, 'home' => 500]));
        self::assertSame(['home', 'rest'], WebRootRules::brokenAddresses(['home' => 200, 'rest' => 200], ['home' => 403, 'rest' => 0]));
    }

    public function testDetectionKeepsEverythingTheSiteDidNotDeny(): void
    {
        $requester = static function (array $urls): array {
            $answers = [];
            foreach ($urls as $url) {
                if ($url === 'https://example.test/') {
                    $answers[$url] = [200, '<a href="/.well-known/custom/doc.json">', "link: <https://example.test/.well-known/api-catalog>; rel=x\n"];
                } elseif (substr($url, -12) === 'security.txt') {
                    $answers[$url] = [200, 'Contact: x', ''];
                } elseif (substr($url, -8) === 'mcp.json') {
                    $answers[$url] = [0, '', ''];
                } else {
                    $answers[$url] = [404, '', ''];
                }
            }
            return $answers;
        };
        self::assertSame("api-catalog\ncustom/doc.json\nmcp.json\nsecurity.txt", WebRootRules::detectPaths($requester));
        self::assertSame("api-catalog\ncustom/doc.json\nmcp.json\nsecurity.txt", WebRootRules::detectPaths(), 'The save that follows the test must use the same list.');
    }

    public function testDetectionAsksTheFolderThatGetsTheRules(): void
    {
        self::assertSame('https://example.test', WebRootRules::rootUrl());
        $home = 'https://home.example.test';
        $GLOBALS['shieldx_test_options'] = ['home' => $home, 'siteurl' => $home . '/' . basename(rtrim((string) ABSPATH, '/\\'))];
        self::assertSame($home, WebRootRules::rootUrl());
        $asked = [];
        $paths = WebRootRules::detectPaths(static function (array $urls) use (&$asked, $home): array {
            $asked = array_merge($asked, $urls);
            $answers = array_fill_keys($urls, [404, '', '']);
            if (isset($answers[$home . '/.well-known/did.json'])) {
                $answers[$home . '/.well-known/did.json'] = [200, '{}', ''];
            }
            return $answers;
        });
        self::assertSame('did.json', $paths);
        self::assertSame([], preg_grep('~^' . preg_quote($home, '~') . '/(\.well-known/.+)?$~', $asked, PREG_GREP_INVERT));
    }

    public function testRestoredRulesForMissingPathsStandBeforeWordPress(): void
    {
        $requester = static function (string $url, string $token): array {
            return ['http_code' => 200, 'body' => 'shield-x htaccess preflight ' . $token];
        };
        $states = [];
        $files = [];
        foreach ([true, false] as $on) {
            $settings = new HardeningSettings(['sensitive_file_protection' => true, 'web_root_protection' => $on]);
            self::assertTrue(Hardening::syncWebServerRules($settings, $this->root, $this->root . '/wp-content', $requester, 'shieldx_test_hardening_write', 'valid-hardening-nonce', null, [], static function (): string { return ''; })['ok']);
            $states[] = Hardening::captureSetupFileState($this->root, $this->root . '/wp-content', ['root']);
            $files[] = (string) file_get_contents($this->root . '/.htaccess');
        }
        self::assertGreaterThan(strpos($files[1], '# BEGIN WordPress'), strpos($files[1], '# BEGIN SHIELD-X'), 'Without these rules the block stands after WordPress.');
        self::assertTrue(Hardening::restoreSetupFileState($states[0], $states[1], 'shieldx_test_hardening_write', 'valid-hardening-nonce', $this->root, $this->root . '/wp-content', $requester, static function (): void {})['ok']);
        $restored = (string) file_get_contents($this->root . '/.htaccess');
        self::assertLessThan(strpos($restored, '# BEGIN WordPress'), strpos($restored, '# BEGIN SHIELD-X'));
        self::assertSame(1, substr_count($restored, '# BEGIN SHIELD-X'));
        self::assertStringContainsString(trim(self::WORDPRESS), $restored);
    }

    public function testPathsCannotCarryServerDirectives(): void
    {
        $value = "/.well-known/security.txt\r\nmatrix/client/\n../up\n.hidden\nbad|path\n\"]\n</IfModule>\na(b\nsecurity.txt";
        self::assertSame("matrix/client\nsecurity.txt", WebRootRules::normalizePaths($value));
        self::assertStringContainsString('host-meta\.json|security\.txt)(/|$)', WebRootRules::rootBody('security.txt', false));
    }

    public function testNetworkLeavesMissingFilesToWordPress(): void
    {
        $rules = WebRootRules::rootBody('', true);
        self::assertStringNotContainsString('R=404', $rules);
        self::assertStringContainsString('(?!well-known', $rules);
    }

    public function testEveryNewFieldPlansAFileChange(): void
    {
        $before = new HardeningSettings(['admin_gate_key' => 'test-key', 'web_root_protection' => true]);
        foreach (['web_root_protection' => false, 'well_known_paths' => 'security.txt', 'blocked_backup_folders' => 'updraft'] as $key => $value) {
            $after = new HardeningSettings(array_merge($before->all(), [$key => $value]));
            self::assertTrue(HardeningChangePlanner::fileChanges($before->all(), $after->all())['web_rules'], $key);
        }
    }

    public function testAnswerOfWordPressIsNotCountedAsServerAnswer(): void
    {
        self::assertTrue(WebRootRules::answeredByServer([404, '<h1>Not Found</h1>', "Server: Apache\n"]));
        self::assertFalse(WebRootRules::answeredByServer([404, '', "link: <https://example.test/wp-json/>\n"]));
        self::assertFalse(WebRootRules::answeredByServer([200, '', '']));
    }
}
}
