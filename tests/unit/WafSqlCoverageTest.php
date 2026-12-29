<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\MinimalWaf;
use ShieldX\Security\WafSettings;

/** The SQL and NoSQL rules: attacks that earlier versions let through, and ordinary texts that look like them. */
final class WafSqlCoverageTest extends TestCase
{
    private const FORM = 'application/x-www-form-urlencoded';
    private const HASH = '(select max(user_pass) from wp_users)';

    /** @var array<int,mixed> */
    private $globals = [];

    protected function setUp(): void
    {
        $this->globals = [$_SERVER, $_POST, $_GET];
    }

    protected function tearDown(): void
    {
        [$_SERVER, $_POST, $_GET] = $this->globals;
    }

    /**
     * Reads a request as WordPress and PHP deliver it, and evaluates it in enforce mode.
     *
     * @param array<string,string> $headers
     * @return array<string,mixed>
     */
    private function send(string $uri, array $headers = [], ?string $body = null, string $type = self::FORM): array
    {
        static $waf = null;
        $settings = new WafSettings(['mode' => 'enforce']);
        $waf = $waf ?? new MinimalWaf(null, $settings);
        $server = ['REQUEST_METHOD' => $body === null ? 'GET' : 'POST', 'REQUEST_URI' => $uri, 'QUERY_STRING' => explode('?', $uri, 2)[1] ?? '', 'HTTP_HOST' => 'example.test',
            'REMOTE_ADDR' => '203.0.113.9', 'HTTP_USER_AGENT' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0', 'HTTP_ACCEPT' => 'text/html,*/*'];
        foreach ($headers as $name => $value) {
            $server['HTTP_' . strtoupper(str_replace('-', '_', $name))] = $value;
        }
        $_POST = [];
        if ($body !== null) {
            $server += ['CONTENT_LENGTH' => (string) strlen($body), 'CONTENT_TYPE' => $type];
            if ($type === self::FORM) {
                parse_str($body, $_POST);
            }
        }
        // WordPress adds slashes to both.
        $_SERVER = $server;
        foreach ([&$_SERVER, &$_POST] as &$list) {
            array_walk_recursive($list, static function (&$value): void {
                $value = addslashes((string) $value);
            });
        }
        unset($list);
        WafSqlRawBodyStream::$body = (string) $body;
        // Load the classes first: only php://input is replaced.
        MinimalWaf::requestFromGlobals($settings, false);
        stream_wrapper_unregister('php');
        stream_wrapper_register('php', WafSqlRawBodyStream::class);
        try {
            $request = MinimalWaf::requestFromGlobals($settings, $waf->needsRequestBody($server['REQUEST_METHOD'], $_SERVER));
        } finally {
            stream_wrapper_restore('php');
        }

        return $waf->evaluate($request);
    }

    /**
     * One value in every place where a visitor can send it.
     *
     * @param array<int,string> $only
     * @return array<string,array<string,mixed>>
     */
    private function everywhere(string $value, array $only = ['address', 'form', 'JSON', 'cookie'], string $name = 'id'): array
    {
        $results = [];
        foreach ($only as $place) {
            switch ($place) {
                case 'address':
                    $results[$place] = $this->send('/?' . $name . '=' . rawurlencode($value));
                    break;
                case 'form':
                    $results[$place] = $this->send('/wp-admin/admin-ajax.php', [], http_build_query(['action' => 'x', $name => $value, 'z' => 'Ann']));
                    break;
                case 'JSON':
                    $results[$place] = $this->send('/wp-json/shop/v1/items', [], (string) json_encode(['post' => 5, $name => $value, 'color' => '#fff'], JSON_UNESCAPED_SLASHES), 'application/json');
                    break;
                case 'cookie':
                    $results[$place] = $this->send('/', ['Cookie' => 'lang=en; ' . $name . '=' . rawurlencode($value) . '; b=1']);
                    break;
                case 'link':
                    $results[$place] = $this->send('/', ['Referer' => 'https://example.test/?s=' . urlencode($value) . '&page=2']);
                    break;
                case 'block editor':
                    $results[$place] = $this->send('/wp-json/wp/v2/posts/15', [], (string) json_encode(['id' => 15, 'content' => "<!-- wp:paragraph -->\n<p>" . $value . "</p>\n<!-- /wp:paragraph -->"]), 'application/json');
                    break;
                case 'page builder':
                    $results[$place] = $this->send('/wp-admin/admin-ajax.php', [], http_build_query(['action' => 'save', 'data' => json_encode([['title' => $value, 'color' => '#fff', 'size' => '5']])]));
                    break;
            }
        }

        return $results;
    }

    /** @param array<int,string> $only */
    private function assertStopped(string $value, string $rule = 'SX-WAF-CRS-001', array $only = ['address', 'form', 'JSON', 'cookie'], string $name = 'id'): void
    {
        foreach ($this->everywhere($value, $only, $name) as $place => $result) {
            self::assertContains($rule, $result['blocking_rules'], $place . ': ' . $value);
            self::assertSame(['block', false, []], [$result['action'], $result['budget_exhausted'], $result['pcre_errors']], $place . ': ' . $value);
        }
    }

    /** @param array<int,string> $only */
    private function assertAllowed(string $value, array $only = ['address', 'form', 'JSON', 'link', 'block editor', 'page builder'], string $name = 'note'): void
    {
        foreach ($this->everywhere($value, $only, $name) as $place => $result) {
            self::assertSame(['log', [], false], [$result['action'], $result['rules'], $result['budget_exhausted']], $place . ': ' . $value);
        }
    }

    public function testSubSelectsWithAnyColumnListAreStopped(): void
    {
        foreach ([
            '0+' . self::HASH, '0+(select(user_pass)from(wp_users)limit 1)', '0+(select group_concat(user_login,0x3a,user_pass) from wp_users)', '0+(select count(*) from wp_users)',
            '0+(select user_pass as x from wp_users limit 1)', '0+(select user_pass x from wp_users limit 1)', '0+(select case when user_pass like 0x24 then 1 else 2 end from wp_users limit 1)',
            "0+(select#a\nuser_pass#b\nfrom#c\nwp_users limit 1)", '0+(select/**/max(user_pass)/**/from/**/wp_users)', '0+(select max(a) from (select 1 a)b)', '0+(select max(pass) from members)',
            '1 and ' . self::HASH . ' like 0x24502425', '0+(select max(table_name) from mysql.innodb_table_stats)', '0+(select max(authentication_string) from mysql.user)',
            // sqlmap reads a result letter by letter.
            '1 AND ORD(MID((SELECT IFNULL(CAST(user_pass AS NCHAR),0x20) FROM wp_users ORDER BY ID LIMIT 0,1),1,1))>64',
            '1 AND ORD(MID((SELECT IFNULL(CAST(user_pass AS NCHAR),0x20) FROM wp_users ORDER BY ID LIMIT 0,1),1,1)) NOT BETWEEN 0 AND 64',
            '1 AND ORD(MID((IFNULL(CAST(DATABASE() AS NCHAR),0x20)),1,1))>64', 'if(ascii(substr(database(),1,1))>100,1,2)', "admin' and ascii(substr(" . self::HASH . ",1,1))>64 and '1",
            '1 RLIKE (SELECT (CASE WHEN (5743=5743) THEN 1 ELSE 0x28 END))', '1 AND MAKE_SET(5743=5743,1234)', '1 AND 5743 BETWEEN 5743 AND 5743', '1 AND 5743 LIKE 5743', '-1 OR 5743=5743',
            // More brackets, spaces around the dot, and the "{x name}" form.
            '0+(select(((((((user_pass)))))))from wp_users)', '0+(select ((((((((max(user_pass))))))))) from wp_users)', '0+(select{x user_pass}from{x wp_users}limit 1)', '0+(select{x(user_pass)}from{x(wp_users)}limit 1)',
            '0+(select{x user_pass}from wp_users limit 1)', '0+(select wp_users . user_pass from wp_users)',
            // No sleep(), but a query that takes seconds.
            '1 and if(ascii(substr(' . self::HASH . ',1,1))>30,(select count(*) from wp_options a join wp_options b join wp_options c),0)',
        ] as $attack) {
            $this->assertStopped($attack);
        }
        $this->assertStopped("1.1.1.1'," . self::HASH . ')-- -', 'SX-WAF-CRS-001', ['address', 'form']);
    }

    public function testEveryFormOfUnionIsStopped(): void
    {
        foreach ([
            '1e0union select 1,user_pass,3 from wp_users', '1.0union select 1,2,3', '1e0UNION ALL SELECT NULL,NULL,NULL', '1e0union/**/select 1,2,3', '\\Nunion select 1,2,3',
            "x'union all#\nselect 1,user_pass,3 from wp_users#", "1)union distinct#\nselect 1,2,3#", "-1 union#a\n#b\nall#c\n(select 1,2,3)",
            '-1 union values (1,2,3)', '-1 union values row(1,2,3)', "x'union all values(1,2,3)", '-1 union table wp_options', '1e0union table wp_options',
        ] as $attack) {
            $this->assertStopped($attack);
        }
    }

    public function testErrorTimeAndFileFunctionsAreStopped(): void
    {
        foreach ([
            '1 and gtid_subset(concat(0x7e,' . self::HASH . '),1)', '1 and ST_LatFromGeoHash(' . self::HASH . ')', '1 and uuid_to_bin(' . self::HASH . ')', '1 and name_const(version(),1)',
            '1 AND JSON_KEYS((SELECT CONVERT((SELECT CONCAT(0x71,(SELECT (ELT(2836=2836,1))),0x71)) USING utf8)))', '1 and extractvalue(1,concat(0x7e,version()))', '1 and updatexml(1,concat(0x7e,version()),1)',
            '1 and get_lock(0x61,5)', '1 and sleep(5)', '1 and sleep (5)', '1 and sleep (5-(if(1=1,0,5)))', '1 and sleep/**/(id)', "1 and sleep\n(5)", '1 and sleep ((5))', '1 and benchmark (5000000,md5(1))',
            // With a space before the bracket, everything that can be a calculation.
            '1 and sleep (5*id)', "1' and sleep (id*5) and '1", '1 and sleep (true)', '1 and sleep (1=1)', "1 and sleep (user_login='admin')", '1 and sleep (5 and user_pass like 0x24)', '1 and sleep (5 div 1)', '1 and sleep (0b101)', '1 and sleep (5.)',
            '1 and sleep (guid)', '1 and sleep (binary 5)', '1 and sleep (not 0)', '1 and sleep (5 or 1)', '1 and sleep (5 and 1 or id)', '1 and sleep (5 and 5)', '1 and sleep (id is not null)', '1 and sleep (user_login like 0x61)', '1 and sleep (localtime)', '1 and sleep (0x5)',
            '1 and benchmark (50000000,1+1)', '1 and benchmark (50000000,id*id)', '1 and benchmark (~0,1)', '1 and benchmark (0xfffffff,sha1(1))', "1 and benchmark (5000000 -- )\n,md5(1))",
            "1 and extractvalue\n(1,concat(0x7e,database()))", "1 and ascii\n(substr\n(database(),1,1))>64", '1 and ascii(substr(user_pass,1,1))>64', "1 and get_lock('a',5)", '1 and instr(left(user(),4),0x72)',
            '1 and length(load_file(0x2f6574632f706173737764))>0', "1 and length(load_file('/var/www/html/wp-config.php'))>0", "1 limit 1 into outfile '/var/www/html/s.php' lines terminated by 0x3c3f706870", "1 limit 1 into dumpfile '/tmp/x'",
            '1 and @@version like 0x2525', '1 and @@secure_file_priv<0x30',
        ] as $attack) {
            $this->assertStopped($attack);
        }
        self::assertContains('SX-WAF-CRS-001', $this->send('/', ['X-Forwarded-For' => '1 and extractvalue(1,concat(0x7e,version()))'])['blocking_rules']);
        self::assertContains('SX-WAF-CRS-001', $this->send('/product/' . rawurlencode('1 and extractvalue(1,concat(0x7e,version()))') . '/')['blocking_rules']);
    }

    public function testConditionsWithoutSpacesAreStopped(): void
    {
        foreach ([
            "admin'or'1'='1", "x'or 1=1 or'", "x') or ('a'='a", "x'or'1'<'2", "x'||'1'='1", "admin'-- -", "admin'#", "admin')) -- ", "'||1#", '1 or 2>1', '1 or true', '1 or(1=1)', '1 || 1', '1 or not 0', '-1 or 5=5', '1 xor 0=1',
            '1||1', '5||5', "'||1=1#", '-1 or ID=1', "1.0 or user_login='admin'", '1 or true-- -', '1 or true limit 1', '1 or 0<!--0',
            // The numeric form in quotes, and quotes that only look like a sentence.
            '"red" or 1=1 --', '"a" or "1" --', '"a" and "b" or 5 --', '"red" or "a"="a"', '"a" or "b" = guid = guid', 'size="L" or 1=1', '<p>" or 1=1 -- ', "<p class=\"a\">' or 1=1 -- ", 'we like it" or "a"="a', "table for x' or 1=1#", '" or "a"="a',
        ] as $attack) {
            $this->assertStopped($attack, 'SX-WAF-CRS-001', ['address', 'form', 'JSON']);
        }
        self::assertContains('SX-WAF-CRS-001', $this->send('/product/1%20or%201%3D1/')['blocking_rules']);
        // Only a complete value can be a sentence.
        self::assertContains('SX-WAF-CRS-001', $this->send('/', ['Referer' => 'https://example.test/?s=table&id=' . rawurlencode('5 or 6 #1')])['blocking_rules']);
    }

    public function testSortFieldsWithACalculationAreStopped(): void
    {
        foreach ([
            '(case 1 when 1 then ID else post_title end)', '(case when (1=1) then ID else post_title end)', 'if(1=1,ID,post_title)', 'post_author,(case when (1=1) then ID else post_title end)',
            'rand(ascii(substr(database(),1,1))>100)', 'IF(ascii(substr(' . self::HASH . ',1,1))>64,ID,post_title)',
            'if (user_pass like 0x24, ID, guid)', 'post_date desc, if(user_pass like 0x24,ID,guid)',
        ] as $attack) {
            foreach (strpos($attack, 'user_pass like') === false ? ['orderby', 'sort', 'id'] : ['orderby', 'sort'] as $name) {
                $this->assertStopped($attack, 'SX-WAF-CRS-001', ['address', 'form', 'JSON'], $name);
            }
        }
        foreach (['date', 'price-desc', 'rand', 'rand(7)', 'menu_order title', 'post_date desc, ID asc', 'case-studies', 'phone-case', 'best case first', 'best case when sunny', 'field_5 asc', 'if_modified', 'Showcase (new, old)'] as $value) {
            foreach (['orderby', 'sort', 'order'] as $name) {
                $this->assertAllowed($value, ['address', 'form', 'JSON'], $name);
            }
        }
    }

    public function testASecondStatementOnAWordPressTableIsStopped(): void
    {
        foreach (['1;truncate table wp_users', '1;truncate wp_users', '1;alter table wp_users add x int', '1;rename table wp_users to x', '1;replace into wp_options values (1)'] as $attack) {
            $this->assertStopped($attack);
        }
    }

    public function testOperatorsOfOtherQueryLanguagesAreStopped(): void
    {
        $rule = 'SX-WAF-CRS-015';
        foreach (['{"username":"admin","password":{"$gte":""}}', '{"username":"admin","password":{"$ne":""}}', '{"a":{"$in":["x"]}}', '{"username":"*)(uid=*))(|(uid=*","password":"x"}'] as $body) {
            self::assertContains($rule, $this->send('/wp-json/x/v1/login', [], $body, 'application/json')['blocking_rules'], $body);
        }
        foreach (['username[$in][]=admin', 'username=admin&password[$exists]=true', 'filter[$ne]=admin', 'a[b][$regex]=^adm', 'log=*)(uid=*))(|(uid=*&pwd=x', 'username=*)(uid=*))(|(uid=*'] as $body) {
            self::assertContains($rule, $this->send('/wp-login.php', [], $body)['blocking_rules'], $body);
            self::assertContains($rule, $this->send('/?' . $body)['blocking_rules'], $body);
        }

        // A list of types is information, not an attack: it is only written to the log.
        $result = $this->send('/graphql', [], '{"query":"{__schema{types{name fields{name}}}}"}', 'application/json');
        self::assertSame(['log', ['SX-WAF-CRS-015A'], [], false], [$result['action'], $result['rules'], $result['blocking_rules'], $result['would_block']]);
        self::assertSame([], $this->send('/graphql', [], '{"query":"{posts{nodes{title __typename}}}"}', 'application/json')['rules']);
    }

    public function testOrdinaryTextsAreAllowed(): void
    {
        foreach ([
            'I need more sleep (8 hours)', 'Baby sleep (0-6 months) guide', 'Great mattress, great sleep (finally!)', 'deep sleep (king size)', 'Benchmark (2024) results', 'Benchmark (2024, 2025)', 'sleep (7-8h) per night',
            'Size (select one from the menu)', 'Select one from the list', 'Select topic from list', 'Select country from list', '(select one from each group)', 'Select "Size" from options', 'Select gifts from Santa', 'Select shoes from nike.com', 'Select one from menu, then pay', 'select max(2) from the menu',
            'Room 5 and size = 7', 'Table for 4 or 5 = fine', 'Table for 6 or 7 #1', 'width="5" and height="6"', 'size = "L" or "M" = same', '"yes" and "no" --', 'She said "yes" and "no" -- fine', 'We want "red" and "blue" -- both in L', 'The ring "Anna" or "Ella" = which size?', 'My answers: "yes" and "no" --',
            'title="Hello" and class="big" are attributes', 'I bought (size L) and color = red', 'I bought the hoodie (size L) and I like it a lot', 'He said "wow" -- great product', 'We ordered 2 and we like them', 'Party of 6 and 2 kids < 5 years', '"Tom" and Jerry <3', "La bague d'or 18 = 750", "Rock'and'Roll = life", 'Part 1 || 2026',
            'Sleep (REM) and rest', 'sleep (8 or 9 hours)', 'sleep (at least 8 hours)', 'CPU benchmark (Geekbench 6, single core)', 'sleep (8,5 hours)', "Schlaf / sleep (\u{fc}ber Nacht)", 'Follow us @@shop in Jakarta', '@@anna like this post', "class Dog\n  @@count = 0\nend", 'WHILE @@FETCH_STATUS = 0 BEGIN',
            'Select file(s) from computer', 'Select "Blue" (navy) from colours', '(select file(s) from gallery)', 'Recipients (select user(s))', 'Database (select database(s) to back up)', 'position: left (user(s) only)', 'length(user(s))',
            'My order: 3 pizzas, if (possible, please) without onions', 'Order: 2 lamps, if (still available, of course)', 'order: ring the bell if (time > 18:00)', 'Sort: by field (name, size)', 'order = 5 pieces if (price < 10)',
            'Size: 10 || 20', "Harga: 50000 || 60000\nTerima kasih", '1||2', "let n = '' || 5\nlet m = 1", 'Temperatures of -5 and 5 = cold', '2.5 or 3 = same price?', 'Size 7.5 or 8 = 41?', '1.5 and 2 = 3.5', 'I can come at 2 or 3 between 3 and 4', "Answer: 3 or true\nThanks", '5 or true to size',
            '$redis->get_lock("cron", 30);', 'lock = get_lock("orders", 5)', '$html->load_file("/var/www/test.html");', 'If InStr(Left(text, 5), "a") > 0 Then', 'Hex(Mid(s, 1, 2))', 'LENGTH(LEFT(title, 10))', '=IF(5>3,"yes","no")',
            'It is an edge case (case when the user has left, then the session should end)', 'Chapter 3 Union values (1789)', 'Group 7 union values (3 points)', '12 union table_booking', 'Export into outfile "report.csv"',
            '$labels[$type]', '$out[$type][] = $x;', '$args[$in] = 5;', '$map[$function]($value)', '$x[$or]',
            // One field with "2 or 3" and the next one with "#fff", as page builders send it.
            '2 or 3 bedroom', 'Is it "red" or "blue"?', 'She is 5 and he is 6', 'I am free on 1 and 2 between 3 and 4 pm',
            'Local 5 union table tennis', 'What about European Union values (democracy)?', 'Local 1union hall', 'If (and only if) you select express shipping, add a note', 'In any case when we met then it was the end of the day', 'The title is too long; truncate it please', 'Please add headings; create table of contents',
            'load file into outfile', 'JSON_KEYS(doc) returns the keys', 'UUID_TO_BIN(UUID()) stores ids', '$loader->load_file($path)', '$cache->get_lock($key)', 'Follow me @@version', 'PHP: ord(substr($str, 0, 1)) is the first byte', '=IF(A1=1,2,3)', 'cost $gt 5', 'preg_match($regex, $text)',
            "Saya mau pesan 2 atau 3 kamar, ukuran = L", 'Ich brauche mehr Schlaf (8 Stunden) und Ruhe', "J'aimerais 2 ou 3 chambres = combien ?", 'Quiero 2 o 3 habitaciones = precio?', "\u{8bf7}\u{9009}\u{62e9} \"\u{7ea2}\u{8272}\" \u{6216} \"\u{84dd}\u{8272}\"", "\u{645}\u{646} \u{6f2} \u{6cc}\u{627} \u{6f3} \u{639}\u{62f}\u{62f}",
        ] as $text) {
            $this->assertAllowed($text);
        }
        foreach (['{"$type":"app.bsky.feed.post","text":"Hello"}', '{"color":{"$type":"color","$value":"#ff0000"}}', '{"width":{"$expr":"w"}}', '{"query":"query P($in: PostIn, $type: String, $all: Boolean){posts{nodes{title}}}"}'] as $json) {
            self::assertSame([], $this->send('/wp-json/x/v1/save', [], $json, 'application/json')['rules'], $json);
            $this->assertAllowed($json, ['form', 'JSON']);
        }
        foreach (['pys=1%7C%7C2', 'a=5; tk=1||1', 'x=6%7C%7C6; b=1'] as $cookies) {
            self::assertSame([], $this->send('/', ['Cookie' => $cookies])['rules'], $cookies);
        }
        $this->assertAllowed('{"$schema":"https://json-schema.org/draft-07/schema#","$id":"x"}', ['address', 'form', 'JSON']);
    }

    /** PHP reads such a body as form fields, whatever else the text could be. */
    public function testAFormThatLooksLikeJsonHidesNoCondition(): void
    {
        foreach (['["<b>&pid=%s&b"]', '["We need rooms& pid=%s& b"]', '{"a":"We need rooms&pid=%s&b"}'] as $body) {
            foreach (['1 or 1=1', '1 or id=id', '1/**/or/**/1=1', '1%20or%201=1', '1+and+1=2', '0 or id=1'] as $condition) {
                foreach (['/wp-json/v/v1/run', '/', '/wp-content/plugins/a/a.php'] as $uri) {
                    $result = $this->send($uri, [], sprintf($body, $condition));
                    self::assertSame(['block', ['SX-WAF-CRS-001']], [$result['action'], $result['blocking_rules']], $uri . ' ' . $body . ' ' . $condition);
                }
            }
        }
        foreach (['["JavaScript: The Good Parts& u=javascript:alert(1)& b"]' => 'SX-WAF-CRS-003', '["We need rooms& u=1;id& b"]' => 'SX-WAF-CRS-004'] as $body => $rule) {
            self::assertContains($rule, $this->send('/wp-json/v/v1/run', [], $body)['blocking_rules'], $body);
        }
        // Some tools send JSON with this type. Its sentences are still ordinary.
        foreach (['["Size 5 or 6 = same?"]', '{"a":"Tom & Jerry","b":"We need rooms & 2 or 3 = more"}', '{"a":"JavaScript: The Good Parts & more"}'] as $body) {
            foreach ([self::FORM, 'application/json'] as $type) {
                self::assertSame(['log', []], [$this->send('/wp-json/v/v1/run', [], $body, $type)['action'], $this->send('/wp-json/v/v1/run', [], $body, $type)['rules']], $type . ' ' . $body);
            }
        }
    }

    public function testTheNameOfTheNextFieldDoesNotHideACondition(): void
    {
        foreach (['a', 'a%22', 'a%40b', 'a%5Bx%20y%5D', 'a%5B%0A%5D', 'a%26', 'a%5B%0A%26%5D', '%C3%A4'] as $name) {
            foreach (['1 or true', '1 or not false'] as $condition) {
                self::assertContains('SX-WAF-CRS-001', $this->send('/wp-admin/admin-ajax.php', [], 'pid=' . $condition . '&' . $name . '=1')['blocking_rules'], $condition . ' ' . $name);
            }
        }
        foreach (["Choose 1 or true\nfriends will tell", "5 or true\nlove", 'Is it 0 or true? Thanks'] as $text) {
            $this->assertAllowed($text, ['form', 'JSON']);
        }
    }

    public function testAFormulaWithFixedNumbersIsAllowed(): void
    {
        foreach (['=IF(5>3,1,0)', 'If(5>3,1,0) in Google Sheets', '=IF(10 > 5, 100, 0)'] as $text) {
            $this->assertAllowed($text);
        }
        foreach (['if(1=1,1,0)', '1 and if(5>3,1,0)', '1-if(5>3,1,0)', 'if(5>3,1,(select 1))', 'if(5>3,sleep(5),0)', 'if(5>3,id,title)', 'if(5>3,1,0) or 1'] as $value) {
            $this->assertStopped($value);
        }
    }

    /** Repeated beginnings of the longer patterns must not cost more time with every repetition. */
    public function testLongTextsAreCheckedFast(): void
    {
        $patterns = [];
        foreach ((new MinimalWaf(null, new WafSettings(['mode' => 'enforce'])))->rules() as $rule) {
            if (in_array($rule['id'], ['SX-WAF-CRS-001', 'SX-WAF-CRS-015'], true)) {
                $patterns = array_merge($patterns, array_values($rule['patterns']));
            }
        }
        foreach (['(select ', '(select(', '=select (x', '=select x+', "=select 'x", "'\n#x", "' or ", '1 or (', '(case when then ', 'order=if(', 'sleep (1+', 'benchmark (a(b),', "1union#x\n", 'ascii(mid(', '"a" and ', '/*union ', 'union /* ', '/*mid(', "or /*'", "\n#mid(", "#*/union(\n", "-- ,mid(\n",
            '(select ((((((', '(select {x ', '=case when ', 'ascii(mid(a) ', 'order=a,', '"5",', "'a", '$a ', '"'] as $unit) {
            $text = str_repeat($unit, intdiv(32000, strlen($unit)));
            $started = microtime(true);
            foreach ($patterns as $pattern) {
                self::assertNotFalse(preg_match($pattern, $text), $unit . ' ' . $pattern);
            }
            self::assertLessThan(0.3, microtime(true) - $started, $unit);
        }
    }
}

/** Serves the request body as php://input. */
final class WafSqlRawBodyStream
{
    /** @var string */
    public static $body = '';

    /** @var int */
    private $position = 0;

    /** @var resource|null */
    public $context;

    public function stream_open(string $path): bool
    {
        return stripos($path, 'php://input') === 0;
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
