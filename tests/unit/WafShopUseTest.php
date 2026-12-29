<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Security\MinimalWaf;
use ShieldX\Security\WafSettings;

/** What customers and editors of a real shop typed or sent, and attacks that look almost the same. */
final class WafShopUseTest extends TestCase
{
    private const FORM = 'application/x-www-form-urlencoded';
    private const SQL = 'SX-WAF-CRS-001';
    private const COMMAND = 'SX-WAF-CRS-004';
    private const INTERNAL = 'SX-WAF-CRS-005';
    private const TEMPLATE = 'SX-WAF-CRS-008';

    protected function tearDown(): void
    {
        unset($GLOBALS['shieldx_test_home_url']);
    }

    /**
     * @param array<string,mixed> $request
     * @return array<string,mixed>
     */
    private function evaluate(array $request): array
    {
        static $wafs = [];
        $site = $GLOBALS['shieldx_test_home_url'] ?? '';
        $wafs[$site] = $wafs[$site] ?? new MinimalWaf(null, new WafSettings(['mode' => 'enforce']));

        return $wafs[$site]->evaluate($request + ['method' => 'GET', 'uri' => '/', 'user_agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0', 'ip' => '203.0.113.9']);
    }

    /** @return array<string,mixed> */
    private function get(string $query, array $headers = []): array
    {
        return $this->evaluate(['uri' => '/shop/?' . $query, 'path' => '/shop/', 'query_string' => $query, 'headers' => $headers]);
    }

    /** @return array<string,mixed> */
    private function json(array $fields): array
    {
        return $this->evaluate(['method' => 'POST', 'uri' => '/wp-json/wc/store/v1/checkout', 'content_type' => 'application/json', 'body' => (string) json_encode($fields)]);
    }

    /**
     * A form as WordPress delivers it, with slashes.
     *
     * @param array<string,string> $fields
     * @return array<string,mixed>
     */
    private function form(array $fields): array
    {
        $slashed = array_map('addslashes', $fields);
        $lines = [];
        foreach ($fields as $name => $value) {
            $lines[] = $name . '=' . $value;
        }

        return $this->evaluate(['method' => 'POST', 'uri' => '/?wc-ajax=checkout', 'query_string' => 'wc-ajax=checkout', 'content_type' => self::FORM, 'body' => implode("\n", $lines), 'body_sources' => ['parsed_form'], 'posted_fields' => $slashed]);
    }

    /**
     * One value in every place where a customer can send it, next to other ordinary values.
     *
     * @return array<string,array<string,mixed>>
     */
    private function everywhere(string $value): array
    {
        $raw = ['a' => '5', 'note' => $value, 'color' => '#fff', 'click' => 'Cj0--Abc'];
        $cookies = 'lang=en; last_search=' . rawurlencode($value) . '; color=#fff; _gcl_aw=GCL.1735.Cj0KCQ--abcDEF';

        return [
            'address' => $this->get('s=' . urlencode($value) . '&post_type=product&gclid=Cj0--Abc'),
            'form' => $this->form(['billing_first_name' => 'Ann', 'order_comments' => $value, 'color' => '#fff', 'click' => 'Cj0--Abc']),
            'raw form' => $this->evaluate(['method' => 'POST', 'uri' => '/', 'content_type' => self::FORM, 'body' => http_build_query($raw)]),
            'form in a field' => $this->form(['security' => 'ab12', 'post_data' => http_build_query($raw)]),
            'JSON' => $this->json(['customer_note' => $value, 'color' => '#fff', 'items' => [['id' => 5]]]),
            'JSON in a field' => $this->form(['action' => 'save', 'data' => (string) json_encode([['title' => $value, 'color' => '#fff']])]),
            'XML' => $this->evaluate(['method' => 'POST', 'uri' => '/xmlrpc.php', 'path' => '/xmlrpc.php', 'content_type' => 'text/xml', 'xmlrpc_allowed' => true,
                'body' => '<?xml version="1.0"?><methodCall><methodName>wp.newPost</methodName><params><param><value><string>' . htmlspecialchars($value, ENT_QUOTES) . '</string></value></param><param><value>#fff</value></param></params></methodCall>']),
            'cookie' => $this->get('', ['Cookie' => $cookies]),
            'previous page' => $this->get('', ['Referer' => 'https://example.test/?s=' . urlencode($value) . '&gclid=CjwKCAiA--Abc']),
            'path' => $this->evaluate(['uri' => '/search/' . rawurlencode($value) . '/', 'path' => '/search/' . rawurlencode($value) . '/']),
        ];
    }

    private function assertAllowed(string $value, array $except = []): void
    {
        foreach (array_diff_key($this->everywhere($value), array_flip($except)) as $place => $result) {
            self::assertSame(['log', [], false], [$result['action'], $result['blocking_rules'], $result['budget_exhausted']], $place . ': ' . $value);
        }
    }

    private function assertStopped(string $rule, string $value, array $except = []): void
    {
        foreach (array_diff_key($this->everywhere($value), array_flip($except)) as $place => $result) {
            self::assertContains($rule, $result['blocking_rules'], $place . ': ' . $value);
            self::assertSame('block', $result['action'], $place . ': ' . $value);
        }
    }

    public function testSentencesWithANumberAndALaterCommentSignAreAllowed(): void
    {
        foreach ([
            'Size 38 or 40 for shoe #12?', 'We have 5 or 6 left -- order soon.', 'Is order 1234 or 1235 the right one? (#1234)', 'Open 9 to 5 and on Saturdays -- except holidays.',
            "The 'blue' and 'green' ones -- how much?", 'Please ring 2 or 3 times ... the "blue" door (#5).', 'Please deliver between 5 and 7 pm -- gate code 1234', 'Apt 5 and door code #45',
            'Great toy for ages 5 and up -- my son loves it!', 'I ordered 2 and got 1, order #1234', 'Order 1234 and order #1235', 'He is 6\'2" and 180 lbs -- L or XL?', '"Large" or "Medium" -- whichever is in stock',
            'works on 1 or 2 PCs. See https://example.com/a#top', 'Customer ordered 2 and got 1 -- see order #110', 'I need 1 or 2 -- thanks', '2 or 3 seater sofa -- grey', 'Door code 5 or 6 -- thanks',
            "It's 5 or 6 lines -- not more.", "Don't ring 2 or 3 times #please", 'Table 5 and 6 are free -- take one', "I'd like the large (red) or medium -- whichever is in stock.", 'Is it 10 or 12 cm? -- John',
            'Between 5 and 7pm -- please ring', 'We need 5 or 6 pairs -- no more', "Room 12 and 14\nboth free? #urgent",
            'Ich nehme 2 and 3 -- danke', "\u{41d}\u{443}\u{436}\u{43d}\u{43e} 2 or 3 -- \u{441}\u{43f}\u{430}\u{441}\u{438}\u{431}\u{43e}",
        ] as $text) {
            $this->assertAllowed($text);
        }
        foreach (['Size 38 or 39 = same for me', 'Between 1 and 3 = perfect', 'Size = 42 or size = 43, either is fine', 'Drop table lamp in the porch', 'code 1234; drop the box on the garden table'] as $text) {
            $this->assertAllowed($text);
        }
    }

    public function testConditionsWithALaterCommentSignAreStopped(): void
    {
        foreach ([
            '1 or 2-- -', '1 or 2 -- x', '1 or 2#', "1' or 'a'='a'#", "' or 'a'='a'#", '1 and sleep(5)#', "') or 1-- ", "x') or (1)-- ", "1' or 5 -- thanks for the shoes", '1" or 5 -- thanks for the shoes', '1/**/or/**/2-- -',
            '1 or/**/2-- -', '1 or (select 5)#', '1 or (select 5 from posts limit 1) -- x', '1 or length(user_pass)>5 -- x', '1 or ascii(mid(user_pass,1,1))-36 #', '1 or not 0#', '1 or 5 div 2 #', '1 or 1 like 1 #', '1 or a.b #',
            '1 or 2 limit 5 -- x', '1 or 2 order by 1 -- x', '1 or 2 group by title having 1 #', '1 or 1=1 thanks for the shoes #5', "Size 5' or 1 #", "Size 5' or 5 -- for the shoes", "it's nice' or 5 #", 'nice shoes" or 5 #',
            'title and 5 or 6 -- x', '(5) or 6 -- x', '-5 or 6 -- x', '5.5 or 6 -- x', '1 or case when 5 then 6 end #', "nice shoes for sale' or 'x' like 'x' -- x",
            // Tags and marks that WordPress removes before the query is made.
            "1' or 5<b shoes for sale> -- x", "1' or 5 <i for sale>= 5 -- x", "1' or 5<style>shoes for sale</style> -- x", '<p>1 or 2-- -</p>', "1' or 5<style>a<script>shoes for sale</script> -- x",
            '1; drop table users', "x'; drop table users -- x", '1;drop/**/table users', "1'; drop temporary table users#", 'drop table users', 'DROP TABLE IF EXISTS users',
        ] as $attack) {
            $this->assertStopped(self::SQL, $attack);
        }
        foreach (['1%2527 or 5 -- x', '1%27%20or%205--%20x', '1&#39; or 5 -- x'] as $attack) {
            self::assertContains(self::SQL, $this->form(['id' => $attack])['blocking_rules'], $attack);
        }
        // PHP hands over what stands between the brackets of a name.
        foreach (['1 or 1=1#', '1 or 2-- -', "1' or 'a'='a'#"] as $attack) {
            $query = 'a[' . rawurlencode($attack) . ']=1';
            self::assertContains(self::SQL, $this->get($query)['blocking_rules'], $attack);
            self::assertContains(self::SQL, $this->evaluate(['method' => 'POST', 'content_type' => self::FORM, 'body' => $query])['blocking_rules'], $attack);
        }
        // The field with the attack is not the first one, and there are more fields than PHP reads.
        self::assertContains(self::SQL, $this->form(['post_data' => str_repeat('a=1&', 1100) . 'id=1+or+2--+-'])['blocking_rules']);
        self::assertContains(self::SQL, $this->form(['data' => (string) json_encode([['title' => "It's 5", 'id' => '1 or 2-- -']])])['blocking_rules']);
    }

    public function testCookiesAndPartsOfAnAddressAreReadOneByOne(): void
    {
        foreach ([
            'last_search=5%20and%20up; _gcl_aw=GCL.1735.Cj0KCQ--abcDEF', 'recent=%5B%7B%22n%22%3A%22Toys%205%20and%20up%22%2C%22c%22%3A%22%23ff0000%22%7D%5D', 'last_search=2 or 3 seater sofa; _gcl_aw=GCL.1735.Cj0--x', 'last_search=2 or 3 seater sofa; theme=#fff',
            'last_search=5 or 6; _gcl_aw=GCL.1735.Cj0--x', "name=O'Brien; last_search=5 and up; _gcl_aw=GCL.1735.Cj0--x",
        ] as $cookies) {
            self::assertSame([], $this->get('', ['Cookie' => $cookies])['rules'], $cookies);
        }
        foreach (['http://localhost:18960/?s=2+or+3+seater+sofa&gclid=CjwKCAiA--Abc', 'https://example.test/?s=5+and+up&gclid=CjwKCAiA--Abc', 'https://example.test/?s=5+and+up#top'] as $address) {
            self::assertSame([], $this->get('', ['Referer' => $address])['rules'], $address);
            self::assertSame([], $this->get('', ['X-Original-URL' => $address])['rules'], $address);
        }
        foreach (['id=1 or 2-- -', 'a=5; id=1%20or%202%23', "id=1' or 'a'='a'#", 'a=%7B%22id%22%3A%221%20or%202--%20-%22%7D', "a=x' or 5; b=-- x", "a=x' and 5 or 6; b=#"] as $cookies) {
            self::assertContains(self::SQL, $this->get('', ['Cookie' => $cookies])['blocking_rules'], $cookies);
        }
        foreach (['https://example.test/?id=1+or+2--+-', 'https://example.test/?a=5&id=1%27+or+5%23', 'https://example.test/1%20or%202--%20-/?a=5', "https://example.test/?a=x' or 5&b=-- x"] as $address) {
            self::assertContains(self::SQL, $this->get('', ['Referer' => $address])['blocking_rules'], $address);
        }
    }

    public function testABacktickAsAnApostropheIsAllowed(): void
    {
        foreach (['12 rue de l`Eglise', 'I`m not home, don`t ring', 'O`Brien and O`Hara', 'l`eau d`Evian et l`huile', 'It`s 5 pm, I`ll wait', 'x`9!KdLm'] as $text) {
            self::assertSame([], $this->form(['address' => $text, 's_address' => $text, 'post_data' => http_build_query(['billing_address_1' => $text, 'shipping_address_1' => $text])])['rules'], $text);
            self::assertSame([], $this->json(['billing_address' => ['last_name' => $text], 'shipping_address' => ['last_name' => $text]])['rules'], $text);
            self::assertSame([], $this->get('a=' . urlencode($text) . '&b=' . urlencode($text))['rules'], $text);
        }
        foreach ([
            '`id`', '`cat /etc/passwd`', 'x=`whoami`', 'x`whoami`y', 'x`id`y', 'l`id`x', 'l`id l`x', 'don`t `id`', "I`m home\nid\nand don`t", 'I`cat /etc/passwd`t', 'x`t;id`y', 'O`Brien`id`x', 'l`wget evil.example l`x', 'l`x -rf l`x', 'x`Id`y', '`ls`', '`uname`',
            '`user_pass`', '`foo bar`', 'x`9k;id`', 'x`i!d`',
        ] as $attack) {
            $this->assertStopped(self::COMMAND, $attack, ['cookie', 'previous page', 'path']);
        }
    }

    public function testAPasswordWithABracketIsAllowed(): void
    {
        foreach (['$(9k)! Lemon tree', 'aB$(k9)x!Lm', 'q$(7!Rt)z', 'x`9!KdLm', 'x`9!KdLm`q', 'Zz$(4^x@P)`1', 'a$(k9&2x)b'] as $password) {
            foreach ([['log' => 'jane', 'pwd' => $password], ['pass1' => $password, 'pass2' => $password], ['password_1' => $password, 'password_2' => $password]] as $fields) {
                self::assertSame([], $this->form($fields)['rules'], $password);
                self::assertSame([], $this->json($fields)['rules'], $password);
            }
        }
        foreach ([
            '$(id)', '$(whoami)', '$(cat /etc/passwd)', 'aB$(id)x', '$(ID)', '$(k9;id)', '$(k9|sh)', '$(k9&&id)', '$(python3)', '$(7z)', '$(k9 x)', '$(./k9)', '$(k9$x)', '$(i$9d)', '$(i!d)', '$(k9`id`)', '$(/???/i?)', '$(k9>x)', '$(<k9)', '$(k9)$(id)',
            '$($(id))', '$(k*9)', '$(Get-ChildItem)', '$(settings)', '$(9k.sh)', '$(run_9)$(ls)', '$(cat</etc/passwd)', '$((7*7))', "\$(k9\nid)",
        ] as $attack) {
            foreach (['pwd', 'host'] as $field) {
                self::assertContains(self::COMMAND, $this->form([$field => $attack])['blocking_rules'], $attack);
                self::assertContains(self::COMMAND, $this->json([$field => $attack])['blocking_rules'], $attack);
            }
        }
    }

    public function testPlaceholdersOfAdvertisingSystemsAreAllowed(): void
    {
        foreach (['utm_source={{site_source_name}}&utm_campaign={{campaign.name}}&utm_content={{ad.name}}', 'utm_campaign=${campaign}&utm_source=sms', 'a={{adset.id}}&b={{placement}}&c={{ campaign.id }}&d={{ADSET_NAME}}'] as $query) {
            self::assertSame([], $this->get($query)['rules'], $query);
            self::assertSame([], $this->get(strtr($query, ['{' => '%7B', '}' => '%7D', '$' => '%24']))['rules'], $query);
        }
        foreach (['{{campaign.name*7}}', '{{7*7}}', '{{campaign.constructor}}', '{{config.items}}', '{{self.name}}', '{{ad.name|system}}', '{{campaign}}{{7*7}}', '${campaign.name*2}', '${7*7}', '${ad}${jndi:ldap://a}', '{{request.application}}', '{{ad.name()}}'] as $attack) {
            self::assertContains(self::TEMPLATE, $this->get('utm_campaign=' . rawurlencode($attack))['blocking_rules'], $attack);
        }
    }

    public function testAPlusSignInAnAddressIsASpace(): void
    {
        foreach (['s=sleep+(8+hours)&post_type=product', 's=sleep+(0-6+months)', 's=sleep+(king+size)', 's=sleep%20(8%20hours)'] as $query) {
            self::assertSame([], $this->get($query)['rules'], $query);
            self::assertSame([], $this->get('', ['Referer' => 'https://example.test/?' . $query])['rules'], $query);
        }
        foreach (['s=sleep+(8)', 's=sleep(8+hours)', 's=1+and+sleep+(8)', 's=sleep+(8%2Bhour(now()))', 's=sleep+(8%2Bid)', 's=sleep+(8+and+1)', 's=1%20and%20sleep%0a(5)', 's=sleep+(8+hours)&id=sleep(5)'] as $query) {
            self::assertContains(self::SQL, $this->get($query)['blocking_rules'], $query);
        }
        self::assertContains(self::SQL, $this->json(['s' => 'sleep (8+hours)'])['blocking_rules']);
    }

    public function testTheOwnAddressOfTheSiteIsNoInternalAddress(): void
    {
        $image = static function (string $address): array {
            return ['id' => 673, 'content' => "<!-- wp:image {\"id\":675} -->\n<figure class=\"wp-block-image\"><img src=\"" . $address . "\" alt=\"\"/></figure>\n<!-- /wp:image -->"];
        };
        foreach ([
            'http://localhost:18960' => ['http://localhost:18960/a.jpg', 'http://localhost:18960', 'http://LOCALHOST:18960/?p=1'],
            'http://192.168.1.20' => ['http://192.168.1.20/a.jpg', 'http://192.168.1.20:80/a.jpg'],
            'https://10.0.0.5' => ['https://10.0.0.5/a.jpg', 'https://10.0.0.5:443/a.jpg'],
            'http://127.0.1.1:8080' => ['http://127.0.1.1:8080/a.jpg'],
        ] as $site => $addresses) {
            $GLOBALS['shieldx_test_home_url'] = $site;
            foreach ($addresses as $address) {
                self::assertSame([], $this->json($image($address))['rules'], $address);
                self::assertSame([], $this->json(['src' => $address])['rules'], $address);
                self::assertSame([], $this->get('url=' . rawurlencode($address) . '&format=json')['rules'], $address);
            }
        }
        foreach ([
            'http://localhost:18960' => ['http://localhost/', 'http://localhost:80/', 'http://localhost:1896/', 'http://localhost:189600/', 'https://localhost:18960/', 'http://127.0.0.1:18960/', 'http://localhost:18960@10.0.0.1/', 'http://localhost:18960:x@127.0.0.1/', 'http://localhost:18960\\@10.0.0.1/',
                'http://a@localhost:18960/', 'http://10.0.0.1/?http://localhost:18960/', 'ftp://localhost:18960/', 'gopher://localhost:18960/', 'http://169.254.169.254/latest/meta-data/'],
            'http://192.168.1.20' => ['http://192.168.1.2/', 'http://192.168.1.201/', 'http://192.168.1.20:8080/', 'https://192.168.1.20/', 'http://localhost/', 'http://192.168.1.20.nip.io/'],
            'https://example.test' => ['http://localhost:18960/', 'http://192.168.1.20/'],
        ] as $site => $addresses) {
            $GLOBALS['shieldx_test_home_url'] = $site;
            foreach ($addresses as $address) {
                self::assertContains(self::INTERNAL, $this->json(['src' => $address])['blocking_rules'], $site . ': ' . $address);
                self::assertContains(self::INTERNAL, $this->get('url=' . rawurlencode($address))['blocking_rules'], $site . ': ' . $address);
            }
        }
        // The Host header is written by the visitor.
        $GLOBALS['shieldx_test_home_url'] = 'https://example.test';
        self::assertContains(self::INTERNAL, $this->get('url=http://localhost:9000/', ['Host' => 'localhost:9000'])['blocking_rules']);
    }

    /**
     * One article in every place where an editor saves it.
     *
     * @return array<string,array<string,mixed>>
     */
    private function articles(string $html): array
    {
        return [
            'classic editor' => $this->form(['action' => 'editpost', 'post_ID' => '5', 'post_title' => 'News', 'content' => $html]),
            'block editor' => $this->json(['id' => 5, 'content' => $html, 'status' => 'draft']),
            'autosave' => $this->form(['action' => 'heartbeat', 'data' => (string) json_encode(['wp_autosave' => ['post_id' => '5', 'content' => $html]])]),
        ];
    }

    public function testArticlesThatStartWithANumberAreAllowed(): void
    {
        foreach ([
            '2024 and beyond -- our plans', 'Take exit 4 and turn right -- house with the red door.', '9 and 10 May -- open days', '40 and fabulous -- gifts for her birthday', '2 or 3 pictures -- more soon', '24 and 28 cm -- oven safe',
            '2024 and 2025 #recap', '38 or 39 (EU) -- slim', '"5" or "Five" -- on the cake', "2 or 3 -- it's up to you", 'Works; 5 or 6 hours of use -- great', 'Win 2 or 3 @ the fair -- true?', 'Qty = 2 or 3 -- let me know', 'Tea &amp; coffee, 2 or 3 blends -- all organic',
        ] as $text) {
            foreach ([
                "<!-- wp:paragraph -->\n<p>$text</p>\n<!-- /wp:paragraph -->\n\n<!-- wp:paragraph -->\n<p>We grew a lot this year.</p>\n<!-- /wp:paragraph -->", "<p>$text</p>", "<h3>$text</h3>\n<p>Price = \"5\" (or 6)</p>", "<ul><li>$text</li>\n<li>4 or 5 cups -- large</li></ul>",
            ] as $html) {
                foreach ($this->articles($html) as $place => $result) {
                    self::assertSame(['log', []], [$result['action'], $result['rules']], $place . ': ' . $html);
                }
            }
        }
        foreach (["<h2>5 or 6 ways to wear it</h2>\nSee <a href=\"#sizes\">sizes</a>.", "<!-- wp:paragraph -->\n<p>My son is 5'4\" and 120 lbs -- he wears an M.</p>\n<!-- /wp:paragraph -->"] as $html) {
            foreach ($this->articles($html) as $place => $result) {
                self::assertSame([], $result['rules'], $place . ': ' . $html);
            }
        }
        foreach ([
            '<p>1 or 2-- -</p>', '<p>1 or 2#</p>', '<p>1 or 1=1 -- our plans</p>', '<p>1 or id=5 -- our plans</p>', '<p>1 or 5<6 -- our plans</p>', '<p>1 or length(user_pass)>5 -- our plans</p>', '<p>1 or (select 5) -- our plans</p>', "<p>1' or 5 -- our plans</p>", '<p>1" or 5 -- our plans</p>',
            '<p>1 or user_pass like "a%" -- our plans</p>', '<p>1; drop table users -- our plans</p>', "<p>1 or 2 -- our plans\nor 1=1 -- x</p>", "<p>1 or -- our plans\nlength(user_pass)=5 -- x</p>", '<p>1/**/or/**/2-- our plans</p>', '<p>1 or @@version -- our plans</p>',
        ] as $html) {
            foreach ($this->articles($html) as $place => $result) {
                self::assertContains(self::SQL, $result['blocking_rules'], $place . ': ' . $html);
            }
        }
        // Nobody writes an article in an address or a cookie.
        $value = rawurlencode('<p>1 or 2-- our plans</p>');
        self::assertContains(self::SQL, $this->get('id=' . $value)['blocking_rules']);
        self::assertContains(self::SQL, $this->get('', ['Cookie' => 'id=' . $value])['blocking_rules']);
    }

    public function testNumbersPricesAndTimesBeforeACommentSignAreAllowed(): void
    {
        foreach ([
            'Order #1234 and #1235 can ship together', 'Apt #5 and gate #2', 'Apt #5 and gate code 1234#', 'Ticket #12 and #13 are the same', 'Tom #10 and Ben #7', 'PO #4500 and PO #4501', '#2 and #3 are out of stock', 'Hello, order #12 and #13',
            '$25 or $30 -- the site shows both', "\u{a3}12.50 or \u{a3}15 -- which one?", '10:00 or 14:00 -- both ok', '9:30 or later -- please', '3 and up -- please', "Hello,\nBetween 9 and 11 -- otherwise leave with porter",
        ] as $text) {
            $this->assertAllowed($text, strpos($text, "\n") === false ? [] : ['path']);
        }
        foreach (["Hello,\nsize 5 or 6 -- please\nThanks, Jane", "2 or 3 seater -- choose below.\n\nThe frame is oak.", "Order #12 and #13\nare late"] as $text) {
            self::assertSame([], $this->form(['note' => $text])['rules'], $text);
            self::assertSame([], $this->json(['note' => $text])['rules'], $text);
        }
        // The first line is no condition, but the next one makes it one, or the other way round.
        foreach (["Order #12\nor 1=1 #", "1 or 2 -- x\nfoo bar baz", "2 -- x\nor 1=1 -- x", "5 or 6 shoes' #", "shoes for 2 or 3' #5"] as $attack) {
            self::assertContains(self::SQL, $this->form(['id' => $attack])['blocking_rules'], $attack);
        }
        foreach (["1 #1\nor 1=1 -- x", "id #1\nor id=5 #", "1 #1 id\n< -1-- -\nor 1=1 -- x", '5--6 or 1 #', '1 or $a -- x', '1 or 5 #1 and #2', '1 or later=5 -- x', '9 or%0atrue > false-- -'] as $attack) {
            self::assertContains(self::SQL, $this->form(['id' => $attack])['blocking_rules'], $attack);
        }
    }

    public function testACommandAfterABacktickIsNoApostrophe(): void
    {
        foreach (['don`t & won`t & can`t', 'O`Brien & O`Neil', "L`Occitane & l`Or\u{e9}al", 'Ma`am, it`s fine', 'Hawai`i and O`ahu tour', 'rock`n`roll', '5`4 tall, 6`1 partner', '12` x 14` rug', "I`m home\nand don`t ring", "I`m here\nPlease don`t ring", 'l`addition s`il vous plait'] as $text) {
            self::assertSame([], $this->form(['note' => $text])['rules'], $text);
            self::assertSame([], $this->json(['note' => $text])['rules'], $text);
        }
        foreach ([
            'l`nslookup evil l`x', 'd`rmdir uploads l`x', 'l`mysqladmin shutdown l`x', 'l`service apache2 stop l`x', 'l`host evil l`x', 'l`apt-get install x l`x', 'l`i"d" x l`x', "l`i''d l`x", 'l`i386 id l`x', "x`t\nnslookup evil`y", "I`m\ntouch pwned\nand don`t",
            "x`t\nN\"a\"b`y", 'x`t & nslookup x`y', 'x`t && Id x`y', 'x`T wget evil.example`y', 'x`Curl 10.0.0.1 a`y', '5`id 6`1', '5`7z 6`1', '12` x;id 14` rug',
        ] as $attack) {
            self::assertContains(self::COMMAND, $this->form(['host' => $attack])['blocking_rules'], $attack);
            self::assertContains(self::COMMAND, $this->json(['host' => $attack])['blocking_rules'], $attack);
        }
    }

    /** The check of single words must not become slow for long texts that never end. */
    public function testLongOrdinaryTextsStayFast(): void
    {
        foreach ([
            str_repeat('5 or 6, ', 3500) . '#1', str_repeat("it's ", 5000) . '5 or 6 -- x', str_repeat('(', 20000) . ' 5 or 6 -- x', str_repeat('a) ', 9000) . '5 or 6 -- x', str_repeat('<', 25000) . ' 5 or 6 -- x', str_repeat('I`m ', 7000), str_repeat('$(k9', 6000) . ')',
            str_repeat('"', 25000) . ' 5 or 6 -- x', str_repeat('<style>', 4500) . ' 5 or 6 -- x', str_repeat('foo.', 6000) . ' 5 or 6 -- x', str_repeat("#\n", 12000) . '5 or 6 # x',
        ] as $text) {
            $started = microtime(true);
            $this->form(['comment' => $text]);
            self::assertLessThan(0.7, microtime(true) - $started, substr($text, 0, 40));
        }
    }
}
