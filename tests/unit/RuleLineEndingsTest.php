<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\Hardening;
use ShieldX\Security\HardeningSettings;

/** A release may be packed with other line endings than the one that wrote the rules on a site. */
final class RuleLineEndingsTest extends TestCase
{
    /** @var string */
    private $root;

    protected function setUp(): void
    {
        $this->root = (string) realpath(sys_get_temp_dir()) . '/shieldx-line-endings-' . bin2hex(random_bytes(8));
        mkdir($this->root . '/wp-admin', 0700, true);
        mkdir($this->root . '/wp-content/uploads', 0700, true);
        $_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4';
    }

    protected function tearDown(): void
    {
        unset($_SERVER['SERVER_SOFTWARE']);
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->root, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $item) {
            $item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
        }
        rmdir($this->root);
    }

    /** @return array<string,array{0:bool,1:bool}> */
    public static function endings(): array
    {
        return [
            'LF code, LF file' => [false, false], 'LF code, CRLF file' => [false, true],
            'CRLF code, LF file' => [true, false], 'CRLF code, CRLF file' => [true, true],
        ];
    }

    /** @dataProvider endings */
    public function testUpdateRulesAreRecognisedWithEitherLineEnding(bool $windowsCode, bool $windowsFile): void
    {
        $source = str_replace("\r\n", "\n", (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/PluginUpdateProtection.php'));
        self::assertSame(1, preg_match("/const RULES = <<<'RULES'\n(.*?)\nRULES;/s", $source, $rules));
        self::assertSame(1, preg_match("/const ADMIN_RULES = <<<'RULES'\n(.*?)\nRULES;/s", $source, $adminRules));
        $ending = static function (string $text, bool $windows): string {
            return $windows ? str_replace("\n", "\r\n", $text) : $text;
        };
        file_put_contents($this->root . '/class.php', $ending($source, $windowsCode));
        file_put_contents($this->root . '/.htaccess', "# host\n" . $ending($rules[1], $windowsFile) . "# WordPress\n");
        file_put_contents($this->root . '/wp-admin/.htaccess', "# SHIELD-X created wp-admin/.htaccess\n" . $ending($adminRules[1], $windowsFile));
        file_put_contents($this->root . '/run.php', '<?php
            define("ABSPATH", __DIR__ . "/");
            $loader = require ' . var_export(dirname(__DIR__, 2) . '/vendor/autoload.php', true) . ';
            require __DIR__ . "/class.php";
            function wp_is_writable($path) { return is_writable($path); }
            $class = ShieldX\Core\PluginUpdateProtection::class;
            $sync = new ReflectionMethod($class, "sync"); PHP_VERSION_ID < 80100 && $sync->setAccessible(true);
            $block = new ReflectionMethod($class, "ownedBlock"); PHP_VERSION_ID < 80100 && $block->setAccessible(true);
            echo json_encode([
                $sync->invoke(null, true),
                $block->invoke(null, file_get_contents(ABSPATH . ".htaccess"), false),
                $block->invoke(null, file_get_contents(ABSPATH . "wp-admin/.htaccess"), true),
                $block->invoke(null, str_replace("noabort:1", "noabort:0", file_get_contents(ABSPATH . ".htaccess")), false),
            ]);');
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($this->root . '/run.php') . ' 2>&1', $output, $code);
        self::assertSame(0, $code, implode("\n", $output));
        $result = json_decode(implode("\n", $output), true);

        self::assertTrue($result[0], 'Rules that are already in the file must be recognised.');
        self::assertSame($ending($rules[1], $windowsFile), $result[1]);
        self::assertSame("# SHIELD-X created wp-admin/.htaccess\n" . $ending($adminRules[1], $windowsFile), $result[2]);
        self::assertNull($result[3], 'A locally edited block belongs to the administrator.');
    }

    /** LiteSpeed can use the earlier rules for some seconds. A first test in that time must not give a warning. */
    public function testNewUpdateRulesAreTestedAgainBeforeAWarning(): void
    {
        file_put_contents($this->root . '/.htaccess', "# rules\n");
        file_put_contents($this->root . '/run.php', '<?php
            namespace {
            define("ABSPATH", __DIR__ . "/"); define("HOUR_IN_SECONDS", 3600); define("MINUTE_IN_SECONDS", 60);
            require ' . var_export(dirname(__DIR__, 2) . '/vendor/autoload.php', true) . ';
            function admin_url($path = "") { return "http://site.test/wp-admin/" . $path; }
            function wp_hash($text) { return md5($text); }
            function get_transient($key) { return $GLOBALS["kept"]; }
            function set_transient($key, $value, $time) { $GLOBALS["kept"] = $value; $GLOBALS["saved"] = [$value["ok"], $time]; return true; }
            function wp_safe_remote_post($url, $args) {
                $ready = ++$GLOBALS["asked"] > $GLOBALS["old"];
                return ["code" => 200, "body" => json_encode(["success" => true, "data" => ["challenge" => substr($args["headers"]["X-ShieldX-Route"], 0, 43), "protected" => $ready]])];
            }
            function wp_safe_remote_get($url, $args) { return ["code" => 200, "body" => ""]; }
            function wp_remote_retrieve_response_code($response) { return $response["code"]; }
            function wp_remote_retrieve_body($response) { return $response["body"]; }
            $verify = new ReflectionMethod(ShieldX\Core\PluginUpdateProtection::class, "verifyAdminRoutes"); PHP_VERSION_ID < 80100 && $verify->setAccessible(true);
            foreach ([[true, 99], [false, 0], [false, 99]] as [$fresh, $old]) {
                $GLOBALS["asked"] = 0; $GLOBALS["old"] = $old; $GLOBALS["kept"] = false;
                $out[] = [$verify->invoke(null, $fresh), $GLOBALS["saved"], $verify->invoke(null, false), $GLOBALS["asked"]];
            }
            echo json_encode($out); }');
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($this->root . '/run.php') . ' 2>&1', $output);
        self::assertSame([
            [true, [false, 60], true, 2],
            [true, [true, 43200], true, 2],
            [false, [false, 300], false, 2],
        ], json_decode((string) end($output), true), implode("\n", $output));
    }

    public function testHardeningRulesWithWindowsLineEndingsStayActive(): void
    {
        $settings = new HardeningSettings(['direct_core_access_protection' => true, 'sensitive_file_protection' => true, 'directory_browsing_protection' => true]);
        $body = new \ReflectionMethod(Hardening::class, 'rootHtaccessBody');
        $marked = new \ReflectionMethod(Hardening::class, 'markedHtaccessBlock');
        $project = new \ReflectionMethod(Hardening::class, 'projectMarkedHtaccess');
        foreach ([$body, $marked, $project] as $method) {
            PHP_VERSION_ID < 80100 && $method->setAccessible(true);
        }
        $marker = 'SHIELD-X HARDENING ROOT RULES';
        $rules = $body->invoke(null, $settings);
        self::assertSame(
            $marked->invoke(null, $marker, str_replace("\r\n", "\n", $rules)),
            $marked->invoke(null, $marker, str_replace("\n", "\r\n", str_replace("\r\n", "\n", $rules))),
            'New rules are always written with the same line endings.'
        );

        $file = str_replace("\n", "\r\n", $marked->invoke(null, $marker, $rules)) . "\n# BEGIN WordPress\n# END WordPress\n";
        file_put_contents($this->root . '/.htaccess', $file);
        self::assertSame('active', Hardening::webServerRuleStatus($settings, $this->root, $this->root . '/wp-content')['root_status']);
        $plan = $project->invoke(null, $file, $marker, $rules, false);
        self::assertFalse($plan['changed'], 'Other line endings are no reason to write the file again.');
    }

    public function testShippedTextUsesOneLineEnding(): void
    {
        $wrong = [];
        $base = dirname(__DIR__, 2) . '/src/plugin';
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($base, \FilesystemIterator::SKIP_DOTS)) as $file) {
            $path = str_replace('\\', '/', substr($file->getPathname(), strlen($base) + 1));
            if (preg_match('/(?:^|\.)(?:php|tpl|htaccess|js|css|txt|md|pem|pot|json|html)$/', $path) === 1
                && strpos($path, 'assets/vendor/cap/') !== 0 && strpos((string) file_get_contents($file->getPathname()), "\r\n") !== false) {
                $wrong[] = $path;
            }
        }
        self::assertSame([], $wrong, 'These files would be shipped with Windows line endings.');
    }
}
