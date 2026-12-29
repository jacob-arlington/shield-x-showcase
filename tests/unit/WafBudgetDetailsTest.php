<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;

/** The log must show why an inspection stopped, and must not change what the firewall decides. */
final class WafBudgetDetailsTest extends TestCase
{
    /** @return array<string,array<string,mixed>> */
    private function results(): array
    {
        $file = tempnam(sys_get_temp_dir(), 'shieldx-budget-');
        file_put_contents($file, '<?php
            namespace ShieldX\Security {
                // A clock that the test moves. Every look at it takes 0.01 ms.
                function hrtime($number = false) {
                    $GLOBALS["clock"] += 0.00001;
                    if (++$GLOBALS["looks"] === $GLOBALS["pauseAt"]) { $GLOBALS["clock"] += $GLOBALS["pause"]; $GLOBALS["cpu"] += $GLOBALS["work"]; }
                    return $GLOBALS["clock"] * 1e9;
                }
                function getrusage() {
                    return $GLOBALS["cpu"] === null ? false : ["ru_utime.tv_sec" => 0, "ru_utime.tv_usec" => (int) round($GLOBALS["cpu"] * 1e6), "ru_stime.tv_sec" => 0, "ru_stime.tv_usec" => 0];
                }
            }
            namespace {
            require ' . var_export(dirname(__DIR__) . '/bootstrap.php', true) . ';
            use ShieldX\Security\{MinimalWaf, WafSettings};
            $rule = static function ($id, $count, $match = "~never~") { return ["id" => $id, "name" => $id, "category" => "test", "severity" => "low", "fields" => ["query_string"], "patterns" => array_fill(0, $count, $match), "score" => 1, "action" => "block"]; };
            $context = new ReflectionMethod(ShieldX\Core\Plugin::class, "wafBudgetContext"); PHP_VERSION_ID < 80100 && $context->setAccessible(true);
            $out = [];
            foreach ([
                "paused" => [40, 0.2, 0.001, 0.0, 5, "enforce"], "busy" => [40, 0.05, 0.04, 0.0, 5, "enforce"], "unknown" => [40, 0.05, 0.0, null, 5, "enforce"],
                "short" => [40, 0.06, 0.001, 0.0, 5, "enforce"], "prepare" => [2, 0.2, 0.001, 0.0, 5, "enforce"], "patterns" => [0, 0.0, 0.0, 0.0, 600, "monitor"], "fine" => [0, 0.0, 0.0, 0.0, 5, "enforce"],
            ] as $name => [$pauseAt, $pause, $work, $cpu, $count, $mode]) {
                $clock = 100.0; $looks = 0;
                $rules = []; for ($i = 1; $i <= 10; $i++) { $rules[] = $rule("SX-WAF-TEST-" . $i, $count); }
                $request = ["method" => "POST", "uri" => "/wp-admin/admin-ajax.php?email=jane@example.test", "path" => "/wp-admin/admin-ajax.php", "query_string" => "email=jane@example.test", "body" => "secret=12345", "ip" => "192.0.2.7", "user_agent" => "Private Browser", "headers" => ["cookie" => "wp=private"]];
                $result = (new MinimalWaf($rules, new WafSettings(["mode" => $mode])))->evaluate($request);
                $out[$name] = ["action" => $result["action"], "exhausted" => $result["budget_exhausted"], "details" => $result["budget_details"], "log" => $context->invoke(null, $request, $result)];
            }
            echo json_encode($out);
            }');
        try {
            exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($file) . ' 2>&1', $output);
        } finally {
            unlink($file);
        }
        $result = json_decode((string) end($output), true);
        self::assertIsArray($result, implode("\n", $output));

        return $result;
    }

    public function testTheLogShowsWhyAnInspectionStopped(): void
    {
        $result = $this->results();

        // The server paused PHP: much time went by, but PHP hardly worked.
        $paused = $result['paused']['log'];
        self::assertSame('block', $result['paused']['action']);
        self::assertSame('time_limit', $paused['budget_exhausted_reason']);
        self::assertTrue($paused['cpu_available']);
        self::assertEqualsWithDelta(1.0, $paused['cpu_ms'], 0.01);
        self::assertGreaterThan(200, $paused['elapsed_ms']);
        self::assertGreaterThan(199, $paused['longest_step_ms']);
        self::assertSame($paused['longest_step_ms'], $paused['last_step_ms']);
        self::assertStringStartsWith('SX-WAF-TEST-', $paused['longest_step']);
        self::assertSame([35, 125, 512], [$paused['time_limit_ms'], $paused['wait_limit_ms'], $paused['pattern_limit']]);
        self::assertTrue($paused['budget_only']);

        // PHP itself needed the time.
        self::assertSame('block', $result['busy']['action']);
        self::assertEqualsWithDelta(40.0, $result['busy']['log']['cpu_ms'], 0.01);

        // An unknown processor time is not zero.
        self::assertSame('block', $result['unknown']['action']);
        self::assertFalse($result['unknown']['log']['cpu_available']);
        self::assertNull($result['unknown']['log']['cpu_ms']);

        self::assertSame('prepare', $result['prepare']['log']['longest_step']);
        self::assertGreaterThan(199, $result['prepare']['log']['prepare_ms']);
        self::assertSame(['log', 'pattern_limit'], [$result['patterns']['action'], $result['patterns']['log']['budget_exhausted_reason']]);

        // A short pause is still allowed, and a normal inspection adds nothing.
        foreach (['short', 'fine'] as $name) {
            self::assertSame(['log', false, []], [$result[$name]['action'], $result[$name]['exhausted'], $result[$name]['details']], $name);
        }
    }

    public function testTheLogHoldsNothingAboutTheVisitorOrTheRequest(): void
    {
        $log = $this->results()['paused']['log'];
        self::assertSame(['POST', 'admin_ajax', 'up to 1 KB'], [$log['method'], $log['route'], $log['body_size']]);
        $text = (string) json_encode($log);
        foreach (['jane', 'secret', '12345', '192.0.2.7', 'Private', 'admin-ajax.php'] as $private) {
            self::assertStringNotContainsString($private, $text);
        }
    }

    public function testTheRelatedLogLinesShareOneRandomValue(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/plugin/includes/Core/Plugin.php');
        self::assertSame(2, substr_count($source, '] + $inspection'), 'The match and block lines carry the value of the warning.');
        self::assertStringContainsString("warning('waf.budget_exhausted', \$inspection + ", $source);
    }
}
