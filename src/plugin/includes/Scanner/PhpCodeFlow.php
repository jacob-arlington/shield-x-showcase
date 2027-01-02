<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

defined('ABSPATH') || exit;

/**
 * Reads PHP code as tokens. The code is never run. It answers two questions that patterns cannot answer:
 *
 * 1. Adding: does data from the visitor reach a command, an evaluation, a written file or a new administrator? The answer is
 *    'high' only when the data itself stands in the call, see isDirect(). Every other way is 'medium'.
 * 2. Lowering: does a pattern still match when comments, page text and methods are taken out? See level(). A finding is never
 *    removed, because no list of functions can prove that a file does not use its own text as code.
 *
 * step() and keep() hold all limits for time, memory and kept text. After a limit the first answer stays as it is, and
 * nothing is proved harmless.
 */
final class PhpCodeFlow
{
    /** The value comes from the visitor through functions that are not known, or from ordinary headers. */
    private const WEAK = 1;
    /** The value comes from the visitor and is only cut, joined or decoded. */
    private const STRONG = 2;
    private const MAX_STEPS = 400000;
    private const MAX_DEPTH = 40;
    private const MAX_ARGUMENTS = 32;
    private const MAX_TEXT = 4096;
    private const MAX_KEPT_TEXT = 262144;

    private const REQUEST = ['$_get', '$_post', '$_request', '$_cookie', '$_files'];
    private const REQUEST_NAMES = ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES'];
    /** Headers and addresses that ordinary code uses for logs, caches and links. */
    private const ORDINARY_SERVER = '~^(?:HTTP_(?:HOST|USER_AGENT|REFERER|ACCEPT\w*|CONNECTION|CACHE_CONTROL|IF_\w+|X_FORWARDED_\w+|X_REAL_IP|CLIENT_IP|CF_\w+|ORIGIN|RANGE|X_REQUESTED_WITH|X_WP_NONCE)|(?:REDIRECT_)?(?:REQUEST_URI|QUERY_STRING|URL)|UNENCODED_URL|REQUEST_METHOD|CONTENT_TYPE|(?:ORIG_)?PATH_INFO|PHP_SELF)$~D';
    private const CLEAN_FILTER = '~^FILTER_(?:VALIDATE_(?:INT|FLOAT|BOOL|BOOLEAN|IP|EMAIL)|SANITIZE_NUMBER_\w+)$~D';
    private const DECODERS = '~^(?:base64_decode|gz(?:inflate|uncompress|decode)|str_rot13|hex2bin|strrev|convert_uudecode|(?:raw)?urldecode)$~D';
    /** These functions keep, cut or decode a text. */
    private const KEEPERS = '~^(?:base64_decode|gz\w+|str_rot13|hex2bin|strrev|convert_uudecode|(?:raw)?urldecode|[lr]?trim|chop|strip(?:c)?slashes|wp_unslash|strval|basename|str_i?replace|preg_replace|(?:mb_)?substr|strtok|(?:mb_)?strto(?:lower|upper)|v?sprintf|implode|join|explode|(?:wp_)?json_(?:de|en)code|(?:maybe_)?(?:un)?serialize|file_get_contents|fopen|fread|fgets|stream_get_contents|reset|current|end|next|array_(?:shift|pop|values|filter|merge|slice|reverse|search)|array|list|pathinfo|html_entity_decode|htmlspecialchars_decode|sanitize_text(?:area)?_field|wp_normalize_path|realpath|path_join|trailingslashit|untrailingslashit|filter_var)$~D';
    /** The answer of these functions is a number, a yes or no, a digest or a cleaned name. */
    private const CLEANERS = '~^(?:isset|empty|unset|exit|die|(?:int|float|double|bool)val|absint|round|floor|ceil|number_format|count|sizeof|(?:mb_)?strlen|md5\w*|sha1\w*|hash\w*|wp_hash\w*|crc32|is_\w+|in_array|array_key_exists|preg_match\w*|str\w*cmp|str_(?:contains|starts_with|ends_with)|(?:mb_)?str[ir]*pos|ord|filesize|file_exists|filemtime|time'
        . '|escapeshell(?:arg|cmd)|sanitize_(?:key|file_name|title\w*|html_class|user|email)|wp_unique_filename|wp_handle_\w+|media_handle_\w+|wp_upload_bits|wp_verify_nonce|current_user_can|username_exists|email_exists|wp_generate_password|function_exists|class_exists|method_exists|defined|random_\w+|rand|mt_rand)$~D';

    private const COMMANDS = ['shell_exec', 'system', 'passthru', 'proc_open', 'popen', 'exec', 'pcntl_exec'];
    private const EVALUATORS = ['eval', 'assert', 'create_function'];
    private const WRITERS = ['move_uploaded_file', 'copy', 'file_put_contents', 'fwrite', 'fputs'];
    private const CALLERS = ['call_user_func', 'call_user_func_array', 'array_map', 'array_walk', 'array_walk_recursive', 'array_reduce', 'array_filter', 'usort', 'uasort', 'uksort', 'register_shutdown_function', 'register_tick_function', 'ob_start', 'header_register_callback', 'forward_static_call', 'forward_static_call_array', 'preg_replace_callback'];

    /** WordPress functions that find an account by its id, name or address. */
    private const ACCOUNT_FINDERS = ['wp_user', 'get_userdata', 'get_user_by', 'get_userdatabylogin', 'username_exists', 'email_exists', 'absint', 'intval'];
    /** The name or password of a new account comes from the visitor, or is written in the file. */
    private const NEW_FROM_REQUEST = 1;
    private const NEW_FIXED = 2;
    /** The account was handed to this function. */
    private const RECEIVED = 4;
    /** With such a call, a new administrator that the visitor names is less certain. */
    private const PERMISSION = '~^(?:(?:current_)?user_can\w*|author_can|has_cap|is_super_admin|is_user_logged_in|auth_redirect|check_(?:admin|ajax)_referer|wp_verify_nonce|hash_equals|add_\w+_page)$~D';

    /**
     * For isPlainReader() only. A file that has anything outside these lists is not a plain reader. So a new way to run or
     * store something needs no change here.
     */
    private const PLAIN_WORDS = ['if', 'else', 'elseif', 'for', 'foreach', 'while', 'do', 'break', 'continue', 'return', 'echo', 'print', 'exit', 'die', 'function', 'fn', 'static', 'use', 'as', 'array', 'isset', 'empty', 'and', 'or', 'declare',
        'include', 'include_once', 'require', 'require_once', '__DIR__', '__FILE__'];
    private const PLAIN_SIGNS = [';', ',', '(', ')', '[', ']', '{', '}', '{"', '"}', '=', '.', '.=', '+', '-', '*', '/', '%', '++', '--', '+=', '-=', '?', ':', '??', '!', '==', '===', '!=', '!==', '<', '>', '<=', '>=', '&&', '||', '=>', '@', '(string)', '(array)'];
    /** Variables of PHP, WordPress and the visitor. */
    private const SPECIAL_VARIABLES = '~^\$(?:_|globals$|this$|wp|http_|arg[cv]$|php_|shortcode_tags$|table_prefix$|plugin|mu_plugin|network_plugin|blog_id$|current_|merged_filters$|allowed)~i';
    /** In the file itself, outside a function, a variable belongs to WordPress too. These names have a meaning there, and so may every name with "_". */
    private const WORDPRESS_VARIABLES = '~^(?!\$(?:cache_\w+|file)$).*_|^\$(?:id|action|allowed\w*|annotation|authordata|auto\w+|blog\w*|builtin|capability|cat|class|comment|compat|content|count|credits|current\w*|custom|debug|default|descriptions|doaction|domain|editing|editor|errors?|etag|feeds|from|global|help|hook|importers|invalid|is|key|l10n|languages?|link|load|locale|locations?|login|m|maxdeep|menu|messages?|mime|modes?|months?|monthnum|more|multipage|names|new|nonce|notice|numpages|opml|options|order\w*|out|page\w*|path|permalink|phpmailer|plugins?|posts?|preview|previous\w*|protocol|public|query|ratings|redirect\w*|referer|registered|request|return|role|rtl|s|screen|script|search|self|sendback|settings|shortcode|sidebars|single|split|status|step|stylesheet|submenu|submitted|super|switched|tab|tables?|tabs|tag|targets|tax\w*|terms?|text\w*|theme|time\w+|title|to|totals|translations|type\w*|tz\w*|update\w*|upgrading|urls?|user\w*|var|viewable|weekday|withcomments|wp\w*|xmlrpc|year)$~iD';
    /** WordPress uses such a function of a must-use plugin in place of its own, for example to check a password. */
    private const REPLACEABLE = '~^(?:wp_.*|auth_redirect|check_(?:admin|ajax)_referer|get_user\w*|get_currentuserinfo|set_current_user|is_user_logged_in|cache_users|get_avatar|define|add_action|add_filter)$~D';
    /** WordPress runs or includes nothing that comes back from these hooks. */
    private const PLAIN_HOOKS = ['init', 'wp_loaded', 'plugins_loaded', 'muplugins_loaded', 'after_setup_theme', 'template_redirect', 'wp_head', 'wp_footer', 'wp_body_open', 'wp_enqueue_scripts', 'admin_init', 'admin_head', 'admin_footer', 'admin_notices', 'admin_enqueue_scripts',
        'login_head', 'login_footer', 'login_enqueue_scripts', 'the_title', 'the_content', 'the_excerpt', 'body_class', 'admin_body_class', 'admin_footer_text', 'login_headertext', 'login_headerurl', 'document_title_parts'];
    private const PLAIN_FUNCTIONS = '~^(?:json_decode|json_encode|wp_json_encode|(?:un)?trailingslashit|dirname|basename|plugin_dir_path|is_(?:file|readable|dir|array|string|admin|numeric|int|bool)|file_exists|filesize|filemtime|time|gmdate|header|headers_sent|http_response_code|status_header|nocache_headers'
        . '|esc_(?:html|attr|url|js|textarea)(?:__|_e)?|__|_e|_x|_n|wp_kses(?:_post)?|sanitize_(?:key|text_field)|absint|intval|(?:l|r)?trim|strto(?:lower|upper)|str(?:len|pos|ipos|rpos)|substr|str_replace|explode|implode|in_array|array_(?:key_exists|keys|values|merge|slice|unique)|count|md5|sha1|crc32|defined|function_exists|class_exists|number_format|get_locale|home_url|file|readfile|file_get_contents)$~D';
    private const FIXED_FOLDERS = ['__DIR__', '__FILE__', 'ABSPATH', 'WPINC', 'WP_CONTENT_DIR', 'WP_PLUGIN_DIR', 'WPMU_PLUGIN_DIR'];
    private const FOLDER_FUNCTIONS = ['dirname', 'plugin_dir_path', 'trailingslashit'];
    private const DIGESTS = ['md5', 'sha1', 'crc32'];
    /** Functions that only read the variable they get. */
    private const VARIABLE_READERS = ['file_get_contents', 'is_file', 'is_readable', 'file_exists', 'filesize', 'filemtime', 'dirname', 'trailingslashit', 'require', 'require_once', 'include', 'include_once', 'isset', 'empty'];

    /** @var array<int,string> v: variable, s: quoted text, n: name, k: keyword, c: cast to a number, o: anything else */
    private $kinds = [];
    /** @var array<int,string> */
    private $texts = [];
    /** @var array<int,string> The same, but empty for quoted text. Only this may be compared with an operator, a bracket or a word of PHP. */
    private $code = [];
    /** @var int */
    private $total = 0;
    /** @var array<int,int> Position of the closing bracket for each opening one. */
    private $pairs = [];
    /** @var array<int,int> Position of the opening bracket for each closing one. */
    private $starts = [];
    /** @var array<int,int> Opening bracket of the array that holds this account field. */
    private $fields = [];
    /** @var array<string,bool> Functions of this file outside a class. They can have the name of a function that is usually safe. */
    private $own = [];
    /** @var array<int,string> Quoted text as it is written, where that is different. */
    private $written = [];
    /** @var bool The file has the old form "${...}" in quoted text. Its inside can be a name or an expression. */
    private $oldText = false;
    /** @var array<string,bool> Functions that come from a namespace. */
    private $imported = [];
    /** @var array<int,array{0:int,1:int,2:array<string,bool>,3:array<string,bool>}> For each function keyword: end, scope, parameters and variables from outside. */
    private $functions = [];
    /** @var array<int,int> Scope of each variable. */
    private $home = [];
    /** @var array<int,array<string,array<int,int>>> Positions of each variable in each scope. */
    private $places = [];

    /** @var bool A function uses variables of the file itself. */
    private $globals = false;

    /** @var int */
    private $memory;
    /** @var int */
    private $steps = 0;
    /** @var int */
    private $kept = 0;
    /** @var bool Every token was read, and other servers read the same tokens. */
    private $provable = true;
    /** @var array<int,bool> */
    private $importedInput = [];
    /** @var bool */
    private $inlineEvaluation = false;
    /** @var bool|null Null before the data was followed. */
    private $followed;

    /** @var int */
    private $scope = 0;
    /** @var array<int,array<string,array{0:int,1:int}>> Data from the visitor in variables: how it got there, and the block. */
    private $tainted = [];
    /** @var array<int,array<string,bool>> Variables that are set once, to the data itself, and used once. */
    private $direct = [];
    /** @var array<int,array<string,string>> */
    private $fixed = [];
    /** @var array<string,string> */
    private $constants = [];
    /** @var array{evaluation:string,command:string,write:string} */
    private $found = ['evaluation' => '', 'command' => '', 'write' => ''];

    /** @var bool */
    private $accounts = false;
    /** @var bool */
    private $permission = false;
    /** @var array<string,array<int,int>> Scopes of the functions of this file by name. */
    private $named = [];
    /** @var array<int,array<string,int>> Variables that hold a new or received account. */
    private $holders = [];
    /** @var array<int,array<string,array{account:int,administrator:bool}>> Account fields in an array variable. */
    private $arrays = [];
    /** @var array<int,array<string,int>> Names and addresses of new accounts. */
    private $logins = [];
    /** @var array<int,bool> Functions that make a received account an administrator. */
    private $promoting = [];
    /** @var array<int,array<int,array{0:string,1:int}>> Functions that a function hands an account to. */
    private $handed = [];
    /** @var int */
    private $administrator = 0;

    /** @param int $memory The analysis stops when PHP uses more bytes than this. */
    public function __construct(string $contents, int $memory = PHP_INT_MAX)
    {
        $this->memory = $memory;
        try {
            $this->read($contents);
            $this->pair();
            $this->survey();
            // Another server can have another setting for short tags. Data after the end of the code can be code too.
            $this->provable = $this->provable && preg_match('~<\?(?!php\s|=|xml\s+version\b)|__halt_compiler~i', $contents) === 0;
        } catch (\OverflowException $limit) {
            $this->followed = $this->provable = false;
        }
    }

    /** All limits for time and memory. Each loop calls this before it goes on. */
    private function step(int $count = 1): void
    {
        $this->steps += $count;
        if ($this->steps > self::MAX_STEPS || \memory_get_usage() > $this->memory) {
            throw new \OverflowException('Too large to follow.');
        }
    }

    /** Every text that is kept passes here. Null when it is too long, alone or together with the others. */
    private function keep(?string $text): ?string
    {
        if ($text === null || strlen($text) > self::MAX_TEXT || $this->kept + strlen($text) > self::MAX_KEPT_TEXT) {
            return null;
        }
        $this->kept += strlen($text);

        return $text;
    }

    /** Everything was followed. If not, a missing answer proves nothing. */
    public function isComplete(): bool
    {
        $this->follow();

        return $this->followed === true;
    }

    /** 'high', 'medium' or an empty text for 'evaluation' and 'command'. A 'write' is never more than 'medium'. */
    public function severity(string $sink): string
    {
        $this->follow();

        return $this->found[$sink];
    }

    /**
     * An administrator whose name or password is held in a variable or constant with a fixed text ('critical'), or comes from
     * the visitor ('critical', or 'medium' when the file has a permission check). Otherwise an empty text.
     */
    public function administratorSeverity(): string
    {
        $this->follow();
        if ($this->administrator === self::NEW_FROM_REQUEST && $this->permission) {
            return 'medium';
        }

        return $this->administrator === 0 ? '' : 'critical';
    }

    // Reading.

    private function read(string $contents): void
    {
        $open = [];
        $names = [T_NS_SEPARATOR => true, T_STRING => true];
        foreach (defined('T_NAME_QUALIFIED') ? [T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED, T_NAME_RELATIVE] : [] as $type) {
            $names[$type] = true;
        }
        foreach (@token_get_all($contents) as $token) {
            [$type, $text] = is_array($token) ? $token : [0, $token];
            if ($type === T_INLINE_HTML && preg_match('~\b(?:eval|assert|create_function)\s*\(~i', $text)) {
                $this->inlineEvaluation = true;
            }
            if ($type === T_WHITESPACE || $type === T_COMMENT || $type === T_DOC_COMMENT) {
                // For PHP 8 this is no comment.
                $this->provable = $this->provable && strpos($text, '#[') !== 0;
                continue;
            }
            $this->step();
            if ($type === 0 && strpos('bB"`{}', $text[0]) === false) {
                $this->add('o', $text);
            } elseif ($type === T_VARIABLE || $type === T_STRING_VARNAME) {
                $this->add('v', $type === T_VARIABLE ? $text : '$' . $text);
            } elseif (isset($names[$type])) {
                $this->addName($text, $type);
            } elseif ($type === T_CONSTANT_ENCAPSED_STRING || $type === T_ENCAPSED_AND_WHITESPACE) {
                $value = $this->unquote($text, $type, (string) end($open));
                if (strpos($text, '\\') !== false) {
                    $this->written[$this->total] = $text;
                }
                $this->add('s', $value);
            } elseif ($type === T_OPEN_TAG || $type === T_CLOSE_TAG || $type === T_INLINE_HTML) {
                $this->add('o', ';');
            } elseif ($type === T_INT_CAST || $type === T_DOUBLE_CAST || $type === T_BOOL_CAST) {
                $this->add('c', $text);
            } elseif ($text === '"' || $text === 'b"' || $text === 'B"' || $type === T_START_HEREDOC || $type === T_END_HEREDOC) {
                // A text with variables is one value, like a group in brackets.
                $heredoc = $type === T_START_HEREDOC || $type === T_END_HEREDOC;
                $ends = $heredoc ? $type === T_END_HEREDOC : end($open) === '"';
                $ends ? array_pop($open) : $open[] = !$heredoc ? '"' : (strpos($text, "'") === false ? 'heredoc' : 'nowdoc');
                $this->add('o', $ends ? '"}' : '{"');
            } elseif ($text === '`') {
                $ends = end($open) === '`';
                $ends ? array_pop($open) : $open[] = '`';
                $this->add('o', $ends ? '"}' : '`');
            } elseif ($text === '{' || $type === T_CURLY_OPEN || $type === T_DOLLAR_OPEN_CURLY_BRACES) {
                $open[] = $type === 0 ? '{' : 'inner';
                $this->oldText = $this->oldText || $type === T_DOLLAR_OPEN_CURLY_BRACES;
                $this->add('o', $type === 0 ? '{' : '{"');
            } elseif ($text === '}') {
                $this->add('o', array_pop($open) === 'inner' ? '"}' : '}');
            } else {
                $this->add($type !== 0 && preg_match('~^[a-z_]+$~iD', $text) ? 'k' : 'o', strpos($text, '__') === 0 ? strtoupper($text) : strtolower($text));
            }
        }
        $namespace = false;
        foreach ($this->kinds as $at => $kind) {
            if ($kind === 'k' && $this->code[$at] === 'namespace') {
                $namespace = $namespace || strpos($this->code[$at + 1] ?? '', '\\') !== 0;
            } elseif ($kind === 'n' && strpos($this->texts[$at], '\\') !== false) {
                $relative = stripos($this->texts[$at], 'namespace\\') === 0 || ($this->texts[$at][0] === '\\' && ($this->code[$at - 1] ?? '') === 'namespace');
                $this->code[$at] = $this->texts[$at] = (string) preg_replace('~^(?:namespace)?\\\\~i', '', $this->texts[$at]);
                if ($relative && $namespace) {
                    $this->imported[strtolower($this->code[$at])] = true;
                }
            }
        }
    }

    private function add(string $kind, string $text): void
    {
        $this->kinds[] = $kind;
        $this->texts[] = $text;
        $this->code[] = $kind === 's' ? '' : $text;
        ++$this->total;
    }

    private function addName(string $text, int $type): void
    {
        $last = $this->total - 1;
        // PHP 7 splits a name with a namespace into parts.
        if ($last >= 0 && $this->kinds[$last] === 'n' && ($type === T_NS_SEPARATOR || substr($this->texts[$last], -1) === '\\')) {
            // Each part copies the name again.
            $this->step(1 + (strlen($this->texts[$last]) >> 6));
            $this->texts[$last] .= $text;
            $this->code[$last] = $this->texts[$last];
        } else {
            $this->add('n', $text);
        }
    }

    /** The value of quoted text. Only what PHP itself decodes may change. */
    private function unquote(string $text, int $type, string $inside): string
    {
        $quote = $inside === 'nowdoc' || $inside === 'heredoc' ? '' : $inside;
        if ($type === T_CONSTANT_ENCAPSED_STRING) {
            $text = ltrim($text, 'bB');
            $quote = $text[0];
            $text = (string) substr($text, 1, -1);
            if ($quote === "'") {
                return str_replace(["\\'", '\\\\'], ["'", '\\'], $text);
            }
        }
        if ($inside === 'nowdoc' || strpos($text, '\\') === false) {
            return $text;
        }

        return (string) preg_replace_callback('~\\\\(?:u\{0*([0-9a-fA-F]{1,8})\}|[xX]([0-9a-fA-F]{1,2})|([0-7]{1,3})|(.))~s', static function (array $match) use ($quote): string {
            if (isset($match[4])) {
                $known = ['n' => "\n", 'r' => "\r", 't' => "\t", 'v' => "\v", 'e' => "\e", 'f' => "\f", '\\' => '\\', '$' => '$'];

                return $known[$match[4]] ?? ($match[4] === $quote ? $quote : $match[0]);
            }
            $code = isset($match[3]) ? octdec($match[3]) & 255 : hexdec(isset($match[2]) ? $match[2] : $match[1]);

            // Longer characters do not matter for any pattern.
            return $code < 128 || !isset($match[1]) || $match[1] === '' ? chr((int) $code) : $match[0];
        }, $text);
    }

    private function pair(): void
    {
        $open = [];
        $class = -1;
        $classes = [];
        foreach ($this->code as $at => $text) {
            if ($this->kinds[$at] === 's' && $open !== [] && in_array($this->texts[$at], ['user_login', 'user_pass'], true)) {
                $this->fields[$at] = end($open);
            } elseif ($this->kinds[$at] === 'k') {
                $before = $this->code[$at - 1] ?? '';
                if ($text === 'use' && ($this->code[$at + 1] ?? '') === 'function') {
                    for ($next = $at + 2; $next < $this->total && $this->code[$next] !== ';'; ++$next) {
                        $this->step();
                        $name = strtolower($this->code[$next]);
                        $this->imported[(string) substr($name, (int) strrpos('\\' . $name, '\\'))] = true;
                    }
                } elseif (in_array($text, ['class', 'trait', 'interface', 'enum'], true) && $before !== '::') {
                    $class = count($open);
                } elseif ($text === 'function' && $before !== '::' && !isset($classes[end($open)])) {
                    $this->own[strtolower($this->code[$at + (($this->code[$at + 1] ?? '') === '&' ? 2 : 1)] ?? '')] = true;
                }
            } elseif ($this->kinds[$at] === 'o') {
                if ($text === '{' && $class === count($open)) {
                    $classes[$at] = true;
                    $class = -1;
                }
                if (in_array($text, ['(', '[', '{', '{"', '`', '#['], true)) {
                    $open[] = $at;
                } elseif (in_array($text, [')', ']', '}', '"}'], true) && $open !== []) {
                    $start = (int) array_pop($open);
                    $this->pairs[$start] = $at;
                    $this->starts[$at] = $start;
                }
            }
        }
        foreach ($open as $at) {
            $this->pairs[$at] = $this->total;
        }
    }

    /** Which variable belongs to which function, and a few words that matter for the whole file. */
    private function survey(): void
    {
        $this->steps = 0;
        $ends = [];
        $scope = 0;
        for ($at = 0; $at < $this->total; ++$at) {
            $this->step();
            while ($ends !== [] && $at > end($ends)[0]) {
                $scope = array_pop($ends)[1];
            }
            $text = $this->code[$at];
            if ($this->kinds[$at] === 'v') {
                $this->home[$at] = $scope;
                $this->places[$scope][$text][] = $at;
                $this->globals = $this->globals || $text === '$GLOBALS';
            } elseif ($text === 'global') {
                $this->globals = true;
            } elseif ($text === 'function' && $this->kinds[$at] === 'k' && ($function = $this->functionAt($at)) !== null) {
                foreach ($function[3] as $name => $shared) {
                    $this->places[$scope][$name][] = $at;
                }
                $ends[] = [$function[0], $scope];
                $scope = $function[1];
                $this->functions[$at] = $function;
            } elseif ($this->kinds[$at] === 'n' && ($this->code[$at + 1] ?? '') === '(') {
                $name = strtolower($text);
                $this->accounts = $this->accounts || $name === 'wp_create_user' || $name === 'wp_insert_user';
                $this->permission = $this->permission || (preg_match(self::PERMISSION, $name) === 1 && (!isset($this->own[$name]) || $this->isMember($at)));
            } elseif ($this->kinds[$at] === 's' && ($this->code[$at + 1] ?? '') === '=>' && $this->texts[$at] === 'permission_callback') {
                $this->permission = true;
            }
        }
    }

    /** @return array{0:int,1:int,2:array<string,bool>,3:array<string,bool>}|null */
    private function functionAt(int $at): ?array
    {
        $next = $at + 1;
        $next += ($this->code[$next] ?? '') === '&' ? 1 : 0;
        $name = ($this->code[$next] ?? '') === '(' ? '' : strtolower($this->code[$next] ?? '');
        $next += $name === '' ? 0 : 1;
        $lists = [[], []];
        for ($list = 0; $list < 2 && ($this->code[$next] ?? '') === '('; ++$list) {
            for ($inner = $next + 1; $inner < $this->close($next); ++$inner) {
                $this->step();
                if ($this->kinds[$inner] === 'v') {
                    $lists[$list][$this->code[$inner]] = true;
                }
            }
            $next = $this->close($next) + 1;
            $next += $list === 0 && ($this->code[$next] ?? '') === 'use' ? 1 : 0;
        }
        while ($list > 0 && $next < $this->total && !in_array($this->code[$next], ['{', ';'], true)) {
            $this->step();
            ++$next;
        }
        if ($list === 0 || ($this->code[$next] ?? '') !== '{') {
            return null;
        }
        $scope = count($this->functions) + 1;
        if ($name !== '') {
            $this->named[$name][] = $scope;
        }

        return [$this->close($next), $scope, $lists[0], $lists[1]];
    }

    // Lowering: what is left of a finding of a pattern when the harmless parts are taken out.

    /**
     * 'high' while the pattern matches code or quoted text, because quoted text can be stored or run. 'medium' when it matches only
     * comments, page text, methods or declarations, or with $reads when the file only reads fixed local files.
     */
    public function level(string $pattern, bool $reads = false): string
    {
        if (!$this->provable) {
            return 'high';
        }
        $this->steps = 0;
        try {
            if (preg_match($pattern, $this->rest(false, !$reads)) === 0) {
                if (!$reads && !$this->inlineEvaluation && preg_match($pattern, $this->rest(false, true, true)) === 0 && preg_match('~(?:[\w$)\]}]\s*\(|__FILE__|__DIR__|\b(?:include|require|new|class|function)\b)~i', $this->rest(false, true, true)) === 0) {
                    return '';
                }
                return 'medium';
            }

            return $reads && $this->isPlainReader() && preg_match($pattern, $this->rest(true)) === 0 ? 'medium' : 'high';
        } catch (\OverflowException $limit) {
            return 'high';
        }
    }

    /** A role and visitor input in separate functions are weaker evidence than both in one scope. */
    public function separateRoleInputs(): bool
    {
        if (!$this->provable) {
            return false;
        }
        $this->steps = 0;
        $found = false;
        foreach ($this->home as $at => $scope) {
            $this->step();
            if (($this->code[$at - 1] ?? '') !== '(' || !in_array(strtolower($this->code[$at - 2] ?? ''), ['set_role', 'add_role'], true)) {
                continue;
            }
            if (!$scope || array_intersect_key($this->places[$scope], array_flip(['$_GET', '$_POST', '$_COOKIE', '$_REQUEST', '$_FILES', '$GLOBALS']))) {
                return false;
            }
            $found = true;
        }
        return $found;
    }

    private function booleanAssertion(int $open): bool
    {
        $args = $this->arguments($open);
        if (!isset($args[0]) || count($args) > 2) {
            return false;
        }
        [$from, $to] = $args[0];
        $first = $this->code[$from] ?? '';
        if ($to === $from + 1 && in_array($first, ['true', 'false'], true)) {
            return true;
        }
        if ($first === '!' && ($this->kinds[$from + 1] ?? '') === 'v' && $this->variable($from + 1)[1] === $to) {
            return true;
        }
        if (($this->code[$from + 1] ?? '') === '(' && ($this->pairs[$from + 1] ?? -1) === $to - 1
            && in_array($first, ['isset', 'empty', 'is_array', 'is_object', 'is_string', 'is_bool', 'is_int', 'is_numeric', 'is_null', 'in_array'], true)) {
            return true;
        }
        $comparison = false;
        for ($i = $from; $i < $to; ++$i) {
            $this->step();
            if (isset($this->pairs[$i])) {
                $i = $this->pairs[$i];
            } elseif (in_array($this->code[$i], ['?', '??', '=', '=>', 'yield', 'fn', '...'], true)) {
                return false;
            } elseif (in_array($this->code[$i], ['===', '!==', '==', '!=', 'instanceof', '<', '>', '<=', '>='], true)) {
                $comparison = true;
            }
        }
        return $comparison;
    }

    private function rest(bool $withoutReads, bool $skipChecks = false, bool $keepMethods = false): string
    {
        $rest = '';
        for ($at = 0; $at < $this->total; ++$at) {
            $this->step();
            $text = $this->texts[$at];
            if ($skipChecks && strtolower($text) === 'assert' && $this->kinds[$at] === 'n' && !$this->isMember($at)
                && ($this->code[$at + 1] ?? '') === '(' && $this->booleanAssertion($at + 1)) {
                $text = '';
            }
            if ($this->kinds[$at] !== 's' && ($this->code[$at + 1] ?? '') === '('
                && ((!$keepMethods && $this->isMember($at)) || ($withoutReads && strtolower($text) === 'file_get_contents'))) {
                $text = '_';
            }
            $rest .= $text . ' ' . (isset($this->written[$at]) ? $this->written[$at] . ' ' : '');
        }

        return $rest;
    }

    /** The file has only plain code: no data of the visitor, no classes, and no function that is not on the lists. It reads only files with a fixed local name. */
    private function isPlainReader(): bool
    {
        if ($this->oldText) {
            return false;
        }
        $depth = 0;
        for ($at = 0; $at < $this->total; ++$at) {
            $this->step();
            $kind = $this->kinds[$at];
            $text = $this->code[$at];
            $before = $this->code[$at - 1] ?? '';
            $next = $this->code[$at + 1] ?? '';
            if ($kind === 'v') {
                $plain = $next !== '(' && ($this->isDigestOfAddress($at) || (preg_match(self::SPECIAL_VARIABLES, $text) === 0 && ($this->home[$at] !== 0 || preg_match(self::WORDPRESS_VARIABLES, $text) === 0)));
            } elseif ($kind === 's') {
                $plain = $next !== '(' && preg_match('~<\?|\b(?:php|phar)\s*:~i', $this->texts[$at]) === 0;
            } elseif ($kind === 'k') {
                $plain = $this->isPlainWord($text, $at, $depth);
            } elseif ($kind === 'n') {
                // A name before a colon is a named argument.
                $plain = strpos($text, '\\') === false && preg_match('~^(?!(?:' . implode('|', self::FIXED_FOLDERS) . '|ENT_\w+|JSON_\w+|PHP_EOL)$)[A-Z][A-Z0-9_]+$~D', $text) === 0 && !($next === ':' && ($before === '(' || $before === ',')) && ($next !== '(' || $this->isPlainCall(strtolower($text), $at));
            } elseif ($kind === 'o') {
                $depth += (int) ($text === '{') - (int) ($text === '}');
                $plain = (in_array($text, self::PLAIN_SIGNS, true) || preg_match('~^\.?\d[\w.]*$~D', $text) === 1)
                    && ($next !== '(' || !in_array($text, [']', ')', '}', '"}'], true)
                        || ($text === ')' && in_array($this->code[($this->starts[$at] ?? 0) - 1] ?? '', ['if', 'elseif', 'while', 'for', 'foreach'], true)));
            } else {
                $plain = $kind === 'c';
            }
            if (!$plain) {
                return false;
            }
        }

        return true;
    }

    private function isPlainWord(string $word, int $at, int $depth): bool
    {
        $next = $this->code[$at + 1] ?? '';
        if (!in_array($word, self::PLAIN_WORDS, true) || ($next === ':' && $word !== 'else')) {
            return false;
        }
        if ($word === 'function' && $next !== '(') {
            // Inside a condition, the function may never exist, and its name can belong to another one.
            return $depth === 0 && in_array($this->code[$at - 1] ?? '', [';', '}', ''], true) && preg_match(self::PLAIN_FUNCTIONS, strtolower($next)) === 0 && preg_match(self::REPLACEABLE, strtolower($next)) === 0;
        }
        if ($word === 'static') {
            return $next === 'function' || $next === 'fn';
        }
        if ($word === 'use') {
            return ($this->code[$at - 1] ?? '') === ')';
        }
        if (strpos($word, 'include') === 0 || strpos($word, 'require') === 0) {
            $path = $this->fixedPath($at + 1, $this->expressionEnd($at + 1), false);

            return $this->isOrdinaryPath($path) && substr($path, -4) === '.php' && stripos($path, 'uploads') === false;
        }

        return true;
    }

    private function isPlainCall(string $name, int $at): bool
    {
        if (($this->code[$at - 1] ?? '') === 'function') {
            return true;
        }
        $arguments = $this->arguments($at + 1);
        if ($name === 'add_action' || $name === 'add_filter') {
            if (count($arguments) < 2 || $this->kinds[$at + 2] !== 's' || $arguments[0][1] !== $at + 3 || !in_array($this->texts[$at + 2], self::PLAIN_HOOKS, true)) {
                return false;
            }
            [$from, $to] = $arguments[1];
            if ($this->kinds[$from] === 's') {
                return $to === $from + 1 && isset($this->own[strtolower($this->texts[$from])]);
            }
            $from += $this->code[$from] === 'static' ? 1 : 0;
            if ($this->code[$from] !== 'function') {
                return $this->code[$from] === 'fn';
            }
            // The function must be the whole argument.
            while ($from < $to && $this->code[$from] !== '{') {
                $this->step();
                $from = ($this->pairs[$from] ?? $from) + 1;
            }

            return $from < $to && $this->close($from) + 1 === $to;
        }
        if (in_array($name, ['file_get_contents', 'file', 'readfile'], true)) {
            return $arguments !== [] && $this->isOrdinaryPath($this->fixedPath($arguments[0][0], $arguments[0][1], true));
        }

        return isset($this->own[$name]) || preg_match(self::PLAIN_FUNCTIONS, $name) === 1;
    }

    /** The path starts in a folder of WordPress, stays there and does not hold passwords. */
    private function isOrdinaryPath(?string $path): bool
    {
        return $path !== null && strpos($path, '/folder') === 0 && preg_match('~\.\.|\\\\|wp-config|/\.|\.(?:env|sql|log|key|pem)\b~i', $path) === 0;
    }

    /** A page cache finds its file by a digest of the address, such as md5($_SERVER['REQUEST_URI']). */
    private function isDigestOfAddress(int $at): bool
    {
        return $this->code[$at] === '$_SERVER' && in_array($this->texts[$at + 2] ?? '', ['REQUEST_URI', 'HTTP_HOST'], true) && ($this->code[$at + 1] ?? '') === '[' && ($this->code[$at + 3] ?? '') === ']'
            && ($this->code[$at + 4] ?? '') === ')' && ($this->code[$at - 3] ?? '') === '.' && ($this->code[$at - 1] ?? '') === '(' && in_array(strtolower($this->code[$at - 2] ?? ''), self::DIGESTS, true);
    }

    /** The path when the expression has only quoted text, known folders and variables with such a path. Otherwise null. */
    private function fixedPath(int $from, int $to, bool $digests, int $depth = 0): ?string
    {
        $this->step($depth > self::MAX_DEPTH ? self::MAX_STEPS : 1);
        $path = '';
        for ($at = $from; $at < $to; ++$at) {
            $this->step();
            $text = $this->code[$at];
            $name = strtolower($text);
            if ($this->kinds[$at] === 's') {
                $path .= $this->texts[$at];
            } elseif (in_array($text, self::FIXED_FOLDERS, true) && in_array($this->code[$at + 1] ?? '', ['.', ',', ')', ';'], true)) {
                $path .= $text === 'WPINC' ? 'wp-includes' : '/folder';
            } elseif ($this->kinds[$at] === 'v') {
                $value = $this->variablePath($at, $digests, $depth + 1);
                if ($value === null) {
                    return null;
                }
                $path .= $value;
            } elseif ($this->kinds[$at] === 'n' && ($this->code[$at + 1] ?? '') === '(' && !isset($this->own[$name])) {
                $value = $digests && in_array($name, self::DIGESTS, true) ? '0' : null;
                if (in_array($name, self::FOLDER_FUNCTIONS, true) && ($arguments = $this->arguments($at + 1)) !== []) {
                    // Only a part of the text comes back, so it must be a folder whatever is cut off.
                    $value = $this->fixedPath($arguments[0][0], $arguments[0][1], $digests, $depth + 1);
                    $value = $value !== null && strpos($value, '/folder') === 0 ? '/folder' : null;
                }
                if ($value === null) {
                    return null;
                }
                $path .= $value;
                $at = $this->close($at + 1);
            } elseif (!in_array($text, ['.', '(', ')', '{"', '"}'], true)) {
                return null;
            }
            if (strlen($path) > self::MAX_TEXT) {
                return null;
            }
        }

        // An address such as https://, data: or a computer on the network is not a file on this server. PHP drops the last line break of a long text.
        return $path === '' || strpbrk($path, "\r\n") !== false || preg_match('~://|^\s*(?:[a-z][a-z0-9.+-]+:|[/\\\\]{2})|\x00~i', $path) === 1 ? null : $path;
    }

    /** A variable has a fixed path when its function sets it once, before this place and in the same block, and otherwise only reads it. */
    private function variablePath(int $at, bool $digests, int $depth): ?string
    {
        $set = null;
        foreach ($this->places[$this->home[$at]][$this->code[$at]] as $place) {
            $this->step();
            $before = $this->code[$place - 1] ?? '';
            $next = $this->code[$place + 1] ?? '';
            if ($next === '=' && in_array($before, [';', '{', '}'], true) && $set === null) {
                $set = $place;
            } elseif (!in_array($next, ['.', ')', ';', '"}', ''], true)
                || !($before === '.' || $before === '{"' || $before === '' || $before === 'echo' || $before === 'return' || ($next === '.' && in_array($before, ['(', '=', ','], true))
                    || ($before === '(' && in_array(strtolower($this->code[$place - 2] ?? ''), self::VARIABLE_READERS, true)) || in_array($before, ['include', 'include_once', 'require', 'require_once'], true))) {
                return null;
            }
        }
        // Another function can change a variable of the file itself.
        if ($set === null || $set > $at || ($this->globals && $this->home[$at] === 0)) {
            return null;
        }
        for ($depthOfBlock = 0, $place = $set; $place < $at; ++$place) {
            $this->step();
            $text = $this->code[$place];
            $depthOfBlock += (int) ($text === '{') - (int) ($text === '}');
            // The block of the variable ends, or the code can jump over it.
            if ($depthOfBlock < 0 || in_array($text, ['goto', 'case', 'default', 'include', 'include_once', 'require', 'require_once'], true) || strpos($text, 'end') === 0) {
                return null;
            }
        }

        return $this->fixedPath($set + 2, $this->expressionEnd($set + 2), $digests, $depth);
    }

    // Adding: follow the data of the visitor.

    private function follow(): void
    {
        if ($this->followed !== null) {
            return;
        }
        $this->followed = false;
        $this->steps = 0;
        try {
            $this->readConstants();
            $this->followCode();
            $this->handOver();
            $this->followed = true;
        } catch (\OverflowException $limit) {
            // What was found so far stays.
            $this->followed = false;
        }
    }

    private function readConstants(): void
    {
        for ($at = 0; $at < $this->total; ++$at) {
            $this->step();
            if (strtolower($this->code[$at]) === 'define' && ($this->code[$at + 1] ?? '') === '(' && !$this->isMember($at) && ($this->kinds[$at + 2] ?? '') === 's' && ($this->code[$at + 3] ?? '') === ',') {
                $this->noteConstant($this->texts[$at + 2], $at + 4);
            } elseif ($this->kinds[$at] === 'k' && $this->code[$at] === 'const' && ($this->code[$at - 1] ?? '') !== 'use') {
                do {
                    // The first name can stand after a type.
                    $equals = ($this->code[$at + 2] ?? '') === '=' ? $at + 2 : $at + 3;
                    if (($this->code[$equals] ?? '') !== '=') {
                        break;
                    }
                    $this->noteConstant($this->texts[$equals - 1], $equals + 1);
                    $at = $this->expressionEnd($equals + 1);
                } while (($this->code[$at] ?? '') === ',');
            }
        }
    }

    private function noteConstant(string $name, int $from): void
    {
        $value = $this->keep($this->text($from, $this->expressionEnd($from)));
        if ($value !== null) {
            $this->constants[$name] = $value;
        }
    }

    private function followCode(): void
    {
        $ends = [];
        $blocks = [];
        for ($at = 0; $at < $this->total; ++$at) {
            $this->step();
            while ($ends !== [] && $at > end($ends)[0]) {
                $this->scope = array_pop($ends)[1];
            }
            $kind = $this->kinds[$at];
            $text = $this->code[$at];
            $next = $this->code[$at + 1] ?? '';
            if ($kind === 'v') {
                $this->followVariable($at, (int) end($blocks));
            } elseif ($kind === 's') {
                if ($next === '=>' && isset($this->fields[$at]) && $this->accounts) {
                    $fields = $this->accountFields($this->fields[$at]);
                    $this->administrator |= $fields['administrator'] ? $fields['account'] : 0;
                }
            } elseif ($kind === 'n') {
                if ($next === '(' && !in_array($this->code[$at - 1] ?? '', ['function', 'new'], true)) {
                    $this->call(strtolower($text), $at, $at + 1);
                }
            } elseif ($text === '{') {
                $blocks[] = $at;
            } elseif ($text === '}') {
                array_pop($blocks);
            } elseif ($text === '[') {
                $this->followList($at, $this->close($at), (int) end($blocks));
            } elseif ($text === '`') {
                $this->report('command', $at + 1, $this->close($at));
            } elseif ($text === 'eval' && $next === '(' && !$this->isMember($at)) {
                $this->call('eval', $at, $at + 1);
            } elseif ($text === 'list' && $next === '(') {
                $this->followList($at + 1, $this->close($at + 1), (int) end($blocks));
            } elseif ($text === 'foreach' && $next === '(') {
                $this->followLoop($at + 1, (int) end($blocks));
            } elseif (isset($this->functions[$at])) {
                [$end, $scope, $parameters, $shared] = $this->functions[$at];
                $ends[] = [$end, $this->scope];
                $this->tainted[$scope] = $this->fixed[$scope] = $holders = [];
                // Only the names in "use (...)": the outer code can have thousands of others.
                foreach ($shared as $name => $used) {
                    $this->step();
                    if (isset($this->tainted[$this->scope][$name])) {
                        $this->tainted[$scope][$name] = $this->tainted[$this->scope][$name];
                    }
                    if (isset($this->fixed[$this->scope][$name])) {
                        $this->fixed[$scope][$name] = $this->fixed[$this->scope][$name];
                    }
                    if (isset($this->holders[$this->scope][$name])) {
                        $holders[$name] = $this->holders[$this->scope][$name];
                    }
                }
                if ($this->accounts) {
                    $this->holders[$scope] = array_fill_keys(array_keys($parameters), self::RECEIVED) + $holders;
                }
                $this->scope = $scope;
            }
        }
    }

    private function followLoop(int $open, int $block): void
    {
        $as = $open + 1;
        while ($as < $this->close($open) && $this->code[$as] !== 'as') {
            $this->step();
            $as = ($this->pairs[$as] ?? $as) + 1;
        }
        $this->taintAll($as + 1, $this->close($open), $this->flow($open + 1, $as), $block);
    }

    private function followList(int $open, int $close, int $block): void
    {
        if (($this->code[$close + 1] ?? '') === '=') {
            $this->taintAll($open + 1, $close, $this->flow($close + 2, $this->expressionEnd($close + 2)), $block);
        }
    }

    private function taintAll(int $from, int $to, int $flow, int $block): void
    {
        for ($at = $from; $at < $to; ++$at) {
            $this->step();
            if ($this->kinds[$at] === 'v') {
                $this->taint($this->code[$at], $flow, $block, in_array($this->code[$at + 1] ?? '', [',', ')', ']', '=>'], true));
            }
        }
    }

    /** With $replaces, the variable gets a complete new value. It loses its mark, unless only a part of the code sets the value. */
    private function taint(string $key, int $flow, int $block, bool $replaces = false): void
    {
        if ($replaces && ($this->tainted[$this->scope][$key][1] ?? -1) >= $block) {
            unset($this->tainted[$this->scope][$key]);
        }
        if ($flow > ($this->tainted[$this->scope][$key][0] ?? 0)) {
            $this->tainted[$this->scope][$key] = [$flow, $block];
        }
    }

    private function followVariable(int $at, int $block): void
    {
        [$key, $end] = $this->variable($at);
        $operator = $this->code[$end] ?? '';
        if ($operator === '(' && $end === $at + 1 && !$this->isMember($at)) {
            // A function name in a variable, such as $name = 'str' . 'len'.
            $this->call(strtolower(ltrim($this->fixed[$this->scope][$key] ?? '', '\\')), $at, $end, true);
        }
        if (!in_array($operator, ['=', '.=', '??='], true)) {
            return;
        }
        $from = $end + 1 + (int) (($this->code[$end + 1] ?? '') === '&');
        $to = $this->expressionEnd($from);
        $index = ($this->code[$end - 1] ?? '') === ']';
        $flow = $this->flow($from, $to);
        $value = $this->text($from, $to);
        if ($operator === '=' && $end === $at + 1 && count($this->places[$this->scope][$key] ?? []) === 2 && $this->isDirect($from, $to, false)) {
            $this->direct[$this->scope][$key] = true;
        }
        $this->taint($key, $flow, $block, $operator === '=' && !$index && !in_array($this->code[$at - 1] ?? '', [')', 'else', ':'], true));
        if ($this->accounts) {
            $this->holdAccount($key, $index ? ($this->kinds[$end - 2] === 's' ? $this->texts[$end - 2] : '') : null, $from, $to);
        }
        if ($index) {
            return;
        }
        if ($operator === '.=' && $value !== null) {
            $before = $this->fixed[$this->scope][$key] ?? null;
            $value = $before === null || strlen($before) + strlen($value) > self::MAX_TEXT ? null : $before . $value;
        }
        $value = $this->keep($value);
        if ($value !== null) {
            $this->fixed[$this->scope][$key] = $value;
        } elseif ($operator !== '??=') {
            unset($this->fixed[$this->scope][$key]);
        }
    }

    /** @param bool $variable The name of the function is held in a variable. */
    private function call(string $name, int $at, int $open, bool $variable = false): void
    {
        if ($name === '') {
            return;
        }
        $arguments = $this->arguments($open);
        if ($this->accounts) {
            $this->accountCall($name, $at, $arguments);
        }
        if ($this->isMember($at)) {
            return;
        }
        // A function of a plugin can have the name of a command.
        $resolved = $variable && !isset($this->own[$name]) && !isset($this->imported[$name]);
        $variable = $variable || isset($this->own[$name]) || isset($this->imported[$name]);
        if ($name === 'assert' && !$variable && $this->booleanAssertion($open)) {
            return;
        }
        if (($name === 'extract' || ($name === 'parse_str' && count($arguments) === 1)) && isset($arguments[0]) && $this->flow(...$arguments[0]) === self::STRONG) {
            $this->importedInput[$this->scope] = true;
        }
        if (in_array($name, self::EVALUATORS, true)) {
            foreach ($arguments as [$from, $to]) {
                $this->report('evaluation', $from, $to, $variable, $resolved);
            }
        } elseif (in_array($name, self::COMMANDS, true)) {
            // The other arguments, such as the environment of the program, are no command.
            foreach (array_slice($arguments, 0, $name === 'pcntl_exec' ? 2 : 1) as [$from, $to]) {
                $this->report('command', $from, $to, $variable, $resolved);
            }
        } elseif (in_array($name, self::CALLERS, true) && count($arguments) > 1) {
            foreach (array_slice($arguments, 0, 2) as $argument) {
                $callback = strtolower((string) $this->text(...$argument));
                $sink = in_array($callback, self::COMMANDS, true) ? 'command' : ($callback === 'assert' ? 'evaluation' : '');
                foreach ($sink === '' ? [] : $arguments as [$from, $to]) {
                    $this->report($sink, $from, $to, true);
                }
            }
        } elseif (in_array($name, self::WRITERS, true) && isset($arguments[1])) {
            $moves = $name === 'move_uploaded_file' || $name === 'copy';
            $this->write($arguments[$moves ? 1 : 0], $arguments[$moves ? 0 : 1]);
        } elseif (in_array($name, ['preg_match', 'preg_match_all', 'parse_str'], true)) {
            $target = $arguments[$name === 'parse_str' ? 1 : 2][0] ?? -1;
            if (($this->kinds[$target] ?? '') === 'v') {
                $this->taint($this->code[$target], min($name === 'parse_str' ? self::STRONG : self::WEAK, $this->flow(...$arguments[$name === 'parse_str' ? 0 : 1])), PHP_INT_MAX);
            }
        }
    }

    private function indirectRequest(int $at): bool
    {
        return ($this->code[$at] ?? '') === '$' && ($this->code[$at + 1] ?? '') === '{' && isset($this->pairs[$at + 1])
            && in_array($this->text($at + 2, $this->pairs[$at + 1]), ['_GET', '_POST', '_COOKIE', '_REQUEST', '_FILES'], true);
    }

    /** The only place that decides between high and medium. */
    private function report(string $sink, int $from, int $to, bool $indirect = false, bool $resolved = false): void
    {
        if ((!$indirect && $this->isDirect($from, $to, true))
            || ($resolved && ($this->kinds[$from] ?? '') === 'v' && $this->source($from) === self::STRONG)
            || (!empty($this->importedInput[$this->scope]) && $to === $from + 1 && $this->kinds[$from] === 'v')
            || $this->indirectRequest($from)) {
            $this->found[$sink] = 'high';
        } elseif ($this->found[$sink] === '' && $this->flow($from, $to) !== 0) {
            $this->found[$sink] = 'medium';
        }
    }

    /** The visitor decides the content and the name, or the content of a PHP file. @param array{0:int,1:int} $target @param array{0:int,1:int} $data */
    private function write(array $target, array $data): void
    {
        if ($this->flow(...$data) === self::STRONG
            && ($this->flow(...$target) === self::STRONG || preg_match('~\.(?:php[0-9]?|phtml|phar)$~iD', $this->ending(...$target)) === 1)) {
            $this->found['write'] = 'medium';
        }
    }

    /** Last fixed text of a file name. */
    private function ending(int $from, int $to): string
    {
        if (strtolower($this->code[$from] ?? '') === 'fopen' && ($this->code[$from + 1] ?? '') === '(') {
            $from += 2;
            $to = min($to, $this->expressionEnd($from));
        }

        return ($this->kinds[$to - 1] ?? '') === 's' ? $this->texts[$to - 1] : (string) $this->text($from, $to);
    }

    /**
     * The data of the visitor itself, only decoded or joined with other text. With $once, it may also be held in one variable that
     * is set once and used once, so nothing can check or change it. Any other function, operator or word gives false.
     */
    private function isDirect(int $from, int $to, bool $once, int $depth = 0): bool
    {
        $this->step($depth > self::MAX_DEPTH ? self::MAX_STEPS : 1);
        $found = false;
        for ($at = $from; $at < $to; ++$at) {
            $this->step();
            $text = $this->code[$at];
            $name = strtolower($text);
            if ($this->kinds[$at] === 's' || in_array($name, ['.', ')', '{"', '"}', '@', '(string)'], true)
                || ($text === '(' && ($at === $from || in_array($this->code[$at - 1], ['.', '(', '@', '(string)'], true)))) {
                continue;
            }
            if ($this->kinds[$at] === 'v') {
                [$key, $end] = $this->variable($at);
                $found = $found || $this->source($at) !== 0 || ($once && $key === $text && isset($this->direct[$this->scope][$text]));
                $at = $end - 1;
            } elseif ($this->kinds[$at] === 'n' && ($this->code[$at + 1] ?? '') === '(' && !isset($this->own[$name])) {
                $arguments = $this->arguments($at + 1);
                if (preg_match(self::DECODERS, $name) === 1 && $arguments !== []) {
                    $inner = $this->isDirect($arguments[0][0], $arguments[0][1], $once, $depth + 1);
                } else {
                    $inner = $this->functionSource($name, $arguments) !== null;
                }
                if (!$inner) {
                    return false;
                }
                $found = true;
                $at = $this->close($at + 1);
                $at = ($this->code[$at + 1] ?? '') === '[' ? $this->close($at + 1) : $at;
            } elseif ($this->kinds[$at] !== 'n' || in_array($this->code[$at + 1] ?? '', ['(', '::'], true)) {
                return false;
            }
        }

        return $found;
    }

    /**
     * Data of the visitor that a function reads by itself, or null when it reads none or cleans it.
     *
     * @param array<int,array{0:int,1:int}> $arguments
     */
    private function functionSource(string $name, array $arguments): ?int
    {
        $first = isset($arguments[0]) ? (string) $this->text(...$arguments[0]) : '';
        if ($name === 'getallheaders' || $name === 'apache_request_headers') {
            return self::STRONG;
        }
        if ($name === 'getenv') {
            return $this->serverFlow($first) ?: null;
        }
        if ($name === 'file_get_contents' || $name === 'fopen') {
            return stripos($first, 'php://input') === 0 ? self::STRONG : null;
        }
        if (($name !== 'filter_input' && $name !== 'filter_input_array') || !isset($arguments[0])) {
            return null;
        }
        $filter = $arguments[$name === 'filter_input' ? 2 : 1] ?? null;
        if ($filter !== null && ($filter[1] !== $filter[0] + 1 || !in_array($this->code[$filter[0]], ['FILTER_DEFAULT', 'FILTER_UNSAFE_RAW'], true))) {
            return null;
        }
        if ($this->code[$arguments[0][0]] === 'INPUT_SERVER' && $name === 'filter_input') {
            return $this->serverFlow(isset($arguments[1]) ? (string) $this->text(...$arguments[1]) : '') ?: null;
        }

        return self::STRONG;
    }

    private function source(int $at): int
    {
        $name = strtolower($this->code[$at]);
        if (in_array($name, self::REQUEST, true) || $name === '$http_raw_post_data') {
            return self::STRONG;
        }
        if (($name !== '$_server' && $name !== '$globals') || ($this->code[$at + 1] ?? '') !== '[') {
            return 0;
        }
        $index = (string) $this->firstIndex($at);

        return $name === '$_server' ? $this->serverFlow($index) : (in_array($index, self::REQUEST_NAMES, true) ? self::STRONG : 0);
    }

    /** The fixed text in the first brackets after a variable. */
    private function firstIndex(int $at): ?string
    {
        if (($this->code[$at + 1] ?? '') !== '[') {
            return null;
        }
        $end = $this->close($at + 1);

        // In a text such as "$_SERVER[NAME]" the name has no quotes.
        return $this->text($at + 2, $end) ?? ($end === $at + 3 && $this->kinds[$at + 2] === 'n' ? $this->code[$at + 2] : null);
    }

    private function serverFlow(string $name): int
    {
        if (preg_match(self::ORDINARY_SERVER, $name) === 1) {
            return self::WEAK;
        }

        return strpos($name, 'HTTP_') === 0 || strpos($name, 'PHP_AUTH_') === 0 ? self::STRONG : 0;
    }

    /** How data of the visitor reaches the value of an expression: 0, WEAK or STRONG. */
    private function flow(int $from, int $to, int $depth = 0): int
    {
        $this->step($depth > self::MAX_DEPTH ? self::MAX_STEPS : 1);
        $to = min($to, $this->total);
        $start = $from;
        $compares = false;
        for ($at = $from; $at < $to; ++$at) {
            $this->step();
            if (isset($this->pairs[$at])) {
                $at = $this->pairs[$at];
            } elseif ($this->code[$at] === '?') {
                // The question itself does not reach the value.
                $start = ($this->code[$at + 1] ?? '') === ':' ? $start : $at + 1;
                $compares = false;
                break;
            } else {
                $compares = $compares || in_array($this->code[$at], ['==', '===', '!=', '!==', '<>', '<', '>', '<=', '>=', '<=>', '&&', '||', 'xor', 'instanceof'], true);
            }
        }
        $flow = 0;
        // The answer of a comparison is yes or no.
        for ($at = $compares ? $to : $start; $at < $to && $flow !== self::STRONG; ++$at) {
            $this->step();
            $cleaned = $this->kinds[$at] === 'c' || $this->code[$at] === '!';
            while ($at + 1 < $to && ($this->kinds[$at] === 'c' || $this->code[$at] === '!')) {
                $this->step();
                ++$at;
            }
            [$part, $at] = $this->value($at, $to, $depth);
            $flow = max($flow, $cleaned ? 0 : $part);
        }

        return $flow;
    }

    /** @return array{0:int,1:int} The flow of one part of an expression, and its last position. */
    private function value(int $at, int $to, int $depth): array
    {
        $kind = $this->kinds[$at];
        $text = $this->code[$at];
        if ($this->indirectRequest($at)) {
            return [self::STRONG, $this->pairs[$at + 1]];
        }
        if ($kind === 's') {
            return [0, $at];
        }
        if (isset($this->functions[$at])) {
            return [0, $this->functions[$at][0]];
        }
        if ($kind === 'v') {
            [$key, $end] = $this->variable($at);
            $flow = max($this->source($at), $this->tainted[$this->scope][$key][0] ?? 0, $this->tainted[$this->scope][$text][0] ?? 0);
            if (strtolower($text) === '$_server' && $flow === 0 && $this->firstIndex($at) === null) {
                // All headers, or one that is not known.
                $flow = self::WEAK;
            }
            if (in_array($this->code[$end] ?? '', ['->', '?->', '::'], true) && ($this->code[$end + 2] ?? '') === '(') {
                $flow = min(self::WEAK, max($flow, $this->listFlow($end + 3, $this->close($end + 2), $depth + 1)));
                $end = $this->close($end + 2) + 1;
            }

            return [$flow, $end - 1];
        }
        if (isset($this->pairs[$at])) {
            $end = $this->pairs[$at];
            $index = $text === '[' && in_array($this->code[$at - 1] ?? '', [')', ']'], true);

            return [$index ? 0 : $this->listFlow($at + 1, min($end, $to), $depth + 1), $end];
        }
        if (($kind !== 'n' && $kind !== 'k') || ($this->code[$at + 1] ?? '') !== '(') {
            return [0, $at];
        }
        $end = $this->close($at + 1);
        $name = strtolower($text);
        $known = !$this->isMember($at) && !isset($this->own[$name]);
        if ($known && preg_match(self::CLEANERS, $name) === 1) {
            return [0, $end];
        }
        $source = $known ? $this->functionSource($name, $this->arguments($at + 1)) : null;
        if ($source !== null) {
            return [$source, $end];
        }
        if ($known && in_array($name, ['filter_var', 'filter_input', 'filter_input_array'], true)) {
            $filter = $this->arguments($at + 1)[$name === 'filter_input' ? 2 : 1] ?? null;
            if ($filter !== null && $filter[1] === $filter[0] + 1 && preg_match(self::CLEAN_FILTER, $this->code[$filter[0]]) === 1) {
                return [0, $end];
            }
            if ($name !== 'filter_var') {
                return [self::WEAK, $end];
            }
        }
        $flow = $this->listFlow($at + 2, $end, $depth + 1);

        return [$known && preg_match(self::KEEPERS, $name) === 1 ? $flow : min(self::WEAK, $flow), $end];
    }

    private function listFlow(int $from, int $to, int $depth): int
    {
        $flow = 0;
        for ($at = $from; $at < $to; $at = $end + 1) {
            $end = min($to, $this->expressionEnd($at));
            $flow = max($flow, $this->flow($at, $end, $depth));
        }

        return $flow;
    }

    /** The complete text of an expression that has only fixed parts. */
    private function text(int $from, int $to): ?string
    {
        $text = '';
        if ($to <= $from) {
            return null;
        }
        for ($at = $from; $at < $to; ++$at) {
            $this->step();
            $kind = $this->kinds[$at];
            $value = $this->texts[$at];
            $next = $this->code[$at + 1] ?? '';
            if ($kind === 'o' && $value === '~' && $at + 1 < $to && $this->kinds[$at + 1] === 's') {
                $text .= ~$this->texts[++$at];
            } elseif ($kind === 's' && $next === '^' && $at + 2 < $to && $this->kinds[$at + 2] === 's') {
                $text .= ($value ^ $this->texts[$at + 2]);
                $at += 2;
            } elseif ($kind === 'n' && strtolower($value) === 'pack' && $next === '(' && $at + 5 < $to
                && $this->kinds[$at + 2] === 's' && in_array($this->texts[$at + 2], ['H*', 'h*'], true)
                && $this->code[$at + 3] === ',' && $this->kinds[$at + 4] === 's' && $this->code[$at + 5] === ')'
                && preg_match('/^[0-9a-f]{1,512}$/Di', $this->texts[$at + 4])) {
                $text .= pack($this->texts[$at + 2], $this->texts[$at + 4]);
                $at += 5;
            } elseif ($kind === 's') {
                $text .= $value;
            } elseif ($kind === 'v') {
                [$key, $end] = $this->variable($at);
                if (!isset($this->fixed[$this->scope][$key]) || $this->code[$end - 1] === ']') {
                    return null;
                }
                $text .= $this->fixed[$this->scope][$key];
                $at = $end - 1;
            } elseif ($kind === 'n' && strtolower($value) === 'chr' && $next === '(' && is_numeric($this->texts[$at + 2] ?? '') && ($this->code[$at + 3] ?? '') === ')') {
                $text .= chr((int) $this->texts[$at + 2] & 255);
                $at += 3;
            } elseif ($kind === 'n' && strtolower($value) === 'fopen' && $next === '(') {
                // An open file stands for its name.
                $text = '';
                $to = min($to, $this->expressionEnd($at + 2));
                ++$at;
            } elseif ($kind === 'n' && isset($this->constants[$value]) && $next !== '(') {
                $text .= $this->constants[$value];
            } elseif (in_array($value, ['self', 'static'], true) && $next === '::') {
                ++$at;
            } elseif ($kind !== 'o' || !in_array($value, ['.', '(', ')', '{"', '"}'], true)) {
                return null;
            }
            if (strlen($text) > self::MAX_TEXT) {
                return null;
            }
        }

        return $text;
    }

    // New administrators.

    /** @return array{account:int,administrator:bool} Where the name or password of an account in an array comes from, and its fixed role. */
    private function accountFields(int $open): array
    {
        $result = ['account' => 0, 'administrator' => false];
        $close = $this->close($open);
        for ($at = $open + 1; $at < $close; ++$at) {
            $this->step();
            if (isset($this->pairs[$at])) {
                $at = $this->pairs[$at];
            } elseif ($this->kinds[$at] === 's' && ($this->code[$at + 1] ?? '') === '=>') {
                $end = $this->expressionEnd($at + 2);
                $this->accountField($result, $this->texts[$at], $at + 2, $end);
                $at = $end;
            }
        }

        return $result;
    }

    /** @param array{account:int,administrator:bool} $fields */
    private function accountField(array &$fields, string $name, int $from, int $to): void
    {
        if ($name === 'role') {
            $fields['administrator'] = $fields['administrator'] || $this->text($from, $to) === 'administrator';
        } elseif ($name === 'user_login' || $name === 'user_pass') {
            $fields['account'] |= $this->identity($from, $to);
        }
        if ($name === 'user_login' || $name === 'user_email') {
            $this->noteLogin($from, $to);
        }
    }

    /** Whether a name or password is written in the file or comes from the visitor. */
    private function identity(int $from, int $to): int
    {
        if ((string) $this->text($from, $to) !== '') {
            return self::NEW_FIXED;
        }

        return $this->flow($from, $to) === self::STRONG ? self::NEW_FROM_REQUEST : 0;
    }

    /** A later search with the same name or address finds the new account. */
    private function noteLogin(int $from, int $to): void
    {
        $identity = $this->identity($from, $to);
        foreach ($identity === 0 ? [] : $this->loginKeys($from, $to) as $key) {
            $this->logins[$this->scope][$key] = $identity;
        }
    }

    /** @return array<int,string> */
    private function loginKeys(int $from, int $to): array
    {
        $keys = [];
        if (($this->kinds[$from] ?? '') === 'v' && $this->variable($from)[1] === $to) {
            $keys[] = (string) $this->keep(implode(' ', array_slice($this->texts, $from, min(16, $to - $from))));
        }
        $text = (string) $this->text($from, $to);

        return array_filter($text === '' ? $keys : array_merge($keys, ['=' . $text]));
    }

    /** Follow the id or object of an account, and the fields of an account in an array. $field is null for a complete value. */
    private function holdAccount(string $key, ?string $field, int $from, int $to): void
    {
        $owner = $this->owner($from, $to);
        $this->holders[$this->scope][$key] = $field === null ? $owner : ($this->holders[$this->scope][$key] ?? 0) | $owner;
        if ($field === null) {
            $open = $from + (int) (($this->code[$from] ?? '') === 'array');
            $array = in_array($this->code[$open] ?? '', ['[', '('], true);
            $this->arrays[$this->scope][$key] = $array ? $this->accountFields($open) : ['account' => 0, 'administrator' => false];

            return;
        }
        $fields = $this->arrays[$this->scope][$key] ?? ['account' => 0, 'administrator' => false];
        $this->accountField($fields, $field, $from, $to);
        $this->arrays[$this->scope][$key] = $fields;
        $this->administrator |= $fields['administrator'] ? $fields['account'] : 0;
    }

    /** Which account an expression stands for: a new one, a received one, or 0 for any other. */
    private function owner(int $from, int $to): int
    {
        $owner = 0;
        for ($at = $from; $at < $to; ++$at) {
            $this->step();
            if ($this->kinds[$at] === 'v') {
                [$key, $end] = $this->variable($at);
                $owner |= ($this->holders[$this->scope][$key] ?? 0) | ($this->holders[$this->scope][$this->code[$at]] ?? 0);
                $at = $end - 1;
            } elseif ($this->kinds[$at] === 'n' && ($this->code[$at + 1] ?? '') === '(') {
                $name = strtolower($this->code[$at]);
                if ($name === 'wp_create_user' || $name === 'wp_insert_user') {
                    $owner |= $this->newAccount($name, $this->arguments($at + 1));
                }
                if (!in_array($name, self::ACCOUNT_FINDERS, true)) {
                    $at = $this->close($at + 1);
                    continue;
                }
                foreach ($this->arguments($at + 1) as [$start, $end]) {
                    foreach ($this->loginKeys($start, $end) as $key) {
                        $owner |= $this->logins[$this->scope][$key] ?? 0;
                    }
                }
            }
        }

        return $owner;
    }

    /** @param array<int,array{0:int,1:int}> $arguments */
    private function newAccount(string $name, array $arguments): int
    {
        if ($name === 'wp_insert_user') {
            return isset($arguments[0]) ? $this->arrayFields(...$arguments[0])['account'] : 0;
        }
        foreach (isset($arguments[2]) ? [$arguments[0], $arguments[2]] : array_slice($arguments, 0, 1) as $argument) {
            $this->noteLogin(...$argument);
        }

        return (isset($arguments[0]) ? $this->identity(...$arguments[0]) : 0) | (isset($arguments[1]) ? $this->identity(...$arguments[1]) : 0);
    }

    /** @return array{account:int,administrator:bool} Account fields of an array that is written here or held in a variable. */
    private function arrayFields(int $from, int $to): array
    {
        $open = $from + (int) (($this->code[$from] ?? '') === 'array');
        if (in_array($this->code[$open] ?? '', ['[', '('], true)) {
            return $this->accountFields($open);
        }

        return $this->arrays[$this->scope][$this->code[$from] ?? ''] ?? ['account' => 0, 'administrator' => false];
    }

    /** These lines make an account an administrator. */
    private function promote(int $owner): void
    {
        $this->administrator |= $owner & ~self::RECEIVED;
        if (($owner & self::RECEIVED) !== 0) {
            $this->promoting[$this->scope] = true;
        }
    }

    /** @param array<int,array{0:int,1:int}> $arguments */
    private function accountCall(string $name, int $at, array $arguments): void
    {
        if ($this->isMember($at) && ($name === 'set_role' || $name === 'add_role') && isset($arguments[0]) && $this->text(...$arguments[0]) === 'administrator') {
            $start = $at - 2;
            if (isset($this->starts[$start])) {
                $start = $this->starts[$start];
                $start -= (int) (($this->kinds[$start - 1] ?? '') === 'n');
            }
            while ($start > 1 && in_array($this->code[$start - 1], ['->', '?->'], true)) {
                $this->step();
                $start -= 2;
            }
            $this->promote($this->owner(max(0, $start), $at - 1));
        } elseif ($name === 'wp_create_user') {
            // The answer is not always kept. The name can find the account later.
            $this->newAccount($name, $arguments);
        } elseif ($name === 'add_user_to_blog' && isset($arguments[2]) && $this->text(...$arguments[2]) === 'administrator') {
            $this->promote($this->owner(...$arguments[1]));
        } elseif ($name === 'update_user_meta' && isset($arguments[2]) && $this->grantsAdministrator($arguments)) {
            $this->promote($this->owner(...$arguments[0]));
        } elseif (($name === 'wp_update_user' || $name === 'wp_insert_user') && isset($arguments[0]) && $this->arrayFields(...$arguments[0])['administrator']) {
            $this->promote($this->owner(...$arguments[0]));
        }
        foreach ($arguments as $argument) {
            $owner = $this->owner(...$argument);
            if ($owner !== 0) {
                $this->handed[$this->scope][] = [$name, $owner];
            }
        }
    }

    /** A new account can also become an administrator in a function of this file that receives it. */
    private function handOver(): void
    {
        $waiting = [];
        foreach ($this->handed as $calls) {
            foreach ($calls as [$name, $owner]) {
                $waiting[] = [$name, $owner & ~self::RECEIVED];
            }
        }
        $seen = [];
        while ($waiting !== []) {
            $this->step();
            [$name, $owner] = array_pop($waiting);
            foreach ($owner === 0 ? [] : $this->named[$name] ?? [] as $scope) {
                $this->step();
                if ((($seen[$scope] ?? 0) & $owner) === $owner) {
                    continue;
                }
                $seen[$scope] = ($seen[$scope] ?? 0) | $owner;
                $this->administrator |= isset($this->promoting[$scope]) ? $owner : 0;
                foreach ($this->handed[$scope] ?? [] as [$next, $received]) {
                    $this->step();
                    if (($received & self::RECEIVED) !== 0) {
                        $waiting[] = [$next, $owner];
                    }
                }
            }
        }
    }

    /** @param array<int,array{0:int,1:int}> $arguments */
    private function grantsAdministrator(array $arguments): bool
    {
        $capabilities = false;
        $this->step($arguments[2][1] - $arguments[1][0]);
        for ($at = $arguments[1][0]; $at < $arguments[1][1]; ++$at) {
            $capabilities = $capabilities || ($this->kinds[$at] === 's' && substr($this->texts[$at], -12) === 'capabilities');
        }
        for ($at = $arguments[2][0]; $capabilities && $at < $arguments[2][1]; ++$at) {
            if ($this->kinds[$at] === 's' && in_array($this->texts[$at], ['administrator', 'manage_options'], true) && ($this->code[$at + 1] ?? '') === '=>') {
                return true;
            }
        }

        return false;
    }

    // Positions.

    /** A method, or the name in a declaration. A property or constant can have the name "function" too. */
    private function isMember(int $at): bool
    {
        return in_array($this->code[$at - 1] ?? '', ['->', '?->', '::'], true) || $this->isFunctionWord($at - (($this->code[$at - 1] ?? '') === '&' ? 2 : 1));
    }

    private function isFunctionWord(int $at): bool
    {
        return ($this->code[$at] ?? '') === 'function' && $this->kinds[$at] === 'k' && ($this->code[$at - 1] ?? '') !== '::';
    }

    /** Closing bracket of the group that starts here, or the end of the text. */
    private function close(int $at): int
    {
        return $this->pairs[$at] ?? $this->total;
    }

    /** @return array{0:string,1:int} Name of a variable or property, and the position after its indexes. */
    private function variable(int $at): array
    {
        $key = $this->code[$at];
        for ($next = $at + 1; $next < $this->total; ++$next) {
            $this->step();
            $text = $this->code[$next];
            if ($text === '[') {
                $next = $this->close($next);
            } elseif (($text === '->' || $text === '?->') && ($this->kinds[$next + 1] ?? '') === 'n' && ($this->code[$next + 2] ?? '') !== '(' && strlen($key) < 256) {
                ++$next;
                $key .= '->' . $this->code[$next];
            } else {
                break;
            }
        }

        return [$key, min($next, $this->total)];
    }

    /** Position after an expression: a comma, a semicolon or a closing bracket on the same level. */
    private function expressionEnd(int $from): int
    {
        for ($at = $from; $at < $this->total; ++$at) {
            $this->step();
            if (isset($this->pairs[$at])) {
                $at = $this->pairs[$at];
            } elseif (in_array($this->code[$at], [';', ',', ')', ']', '}', '"}', 'or', 'and'], true)) {
                return $at;
            }
        }

        return $this->total;
    }

    /** @return array<int,array{0:int,1:int}> Start and end of the first arguments. */
    private function arguments(int $open): array
    {
        $arguments = [];
        $close = $this->close($open);
        for ($at = $open + 1; $at < $close && count($arguments) < self::MAX_ARGUMENTS; $at = $end + 1) {
            $end = min($close, $this->expressionEnd($at));
            // A named argument starts with its name.
            $arguments[] = [($this->code[$at + 1] ?? '') === ':' && $this->kinds[$at] === 'n' ? min($end, $at + 2) : $at, $end];
        }

        return $arguments;
    }
}
