<?php

declare(strict_types=1);

namespace ShieldX\Security;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The WAF intentionally inspects raw request/server surfaces before WordPress normalizes them.

use ShieldX\Support\Json;
use ShieldX\Support\RequestPath;

final class MinimalWaf
{
    public const ENGINE_VERSION = 'shieldx-regex-waf-v7';
    public const TRUNCATED_BODY_RULE = 'SHIELDX-WAF-BODY-TRUNCATED';
    public const MAX_BODY_BYTES = WafSettings::DEFAULT_MAX_BODY_INSPECTION_BYTES;
    public const TRUNCATED_ADDRESS_RULE = 'SHIELDX-WAF-REQUEST-TRUNCATED';
    // Web servers accept 8 to 16 KB for one header line, but join several lines with the same name into one value.
    private const MAX_HEADER_VALUE_BYTES = 65536;
    // Allowed pattern checks for each text copy of the body. One value can need several decoded copies, so an
    // ordinary form can need more than one share. The time limits below apply to every request.
    private const MAX_PATTERN_EVALUATIONS = 512;
    private const MAX_BODY_COPY_SHARES = 4;
    // Extra checks for every further part of a long address or of long headers. See packCopies().
    private const PATTERN_EVALUATIONS_PER_EXTRA_PART = 128;
    private const MAX_EXTRA_PARTS = 8;
    // Time for a body of up to 32 KB. A larger body, possible only after the owner raised the size limit, gets more.
    private const MAX_EVALUATION_TIME_MS = 35;
    private const MAX_EVALUATION_WALL_MS = 125;
    // Large sets of cookies and long addresses are ordinary too. Above 2 KB they add time, 35 ms for every 16 KB.
    private const FREE_ADDRESS_BYTES = 2048;
    private const ADDRESS_BYTES_PER_SHARE = 16384;
    private const MAX_EXTRA_ADDRESS_TIME_MS = 70;
    private const PCRE_LIMIT_MATCH = 50000;
    private const PCRE_LIMIT_RECURSION = 10000;
    // Spaces, plus signs, and comments that can separate SQL words. JSON may write a slash as "\/".
    private const SQL_COMMENT = '\\\\?/\*[^*]*+(?:\*(?!\\\\?/)[^*]*+)*+\*\\\\?/';
    private const SQL_GAP = '(?:[\s\xA0\xC2+]++|' . self::SQL_COMMENT . '|(?:\#|--(?=[\s\xA0\xC2+]))[^\r\n\\\\]{0,200}+(?:[\r\n]|\\\\[rn]))*+';
    // The same for patterns that start with a short or common sign. With at most 16 short comments in a row, a long text of
    // unclosed comments cannot make every start search the whole text again. Longer comments are gone in the normalized copy.
    private const SQL_SHORT_GAP = '[\s\xA0\xC2+]*+(?:((?:\\\\?/\*[^*]{0,200}+(?:\*(?!\\\\?/)[^*]{0,200}+){0,4}+\*\\\\?/|(?:\#|--(?=[\s\xA0\xC2+]))[^\r\n\\\\]{0,200}+(?:[\r\n]|\\\\[rn]))[\s\xA0\xC2+]*+)(?-1){0,15}+)?+';
    // Up to the bracket of a call. In JSON a line break there is still written as \n.
    private const SQL_CALL = self::SQL_SHORT_GAP . '(?:\\\\[nr]\s*+)*+\(';
    private const SQL_COLUMN = '[\w$.@\x60"\[\]\\\\\x80-\xff]{1,128}';
    // A table name, but not a word that shows the text is an ordinary sentence.
    private const SQL_TABLE = '(?!(?:is|was|are|were|has|had|have|been|be|and|or|it|its|them|all|my|the|your|our|this|that|now|then|to|not)\b)[\w$.@\x60"\[\]()\\\\\x80-\xff]{1,128}';
    // Names that a form shows, as in "Select a size from the list". No table of a WordPress site is called like this.
    private const SQL_NOT_A_TABLE = '(?:(?:the|my|your|our|this|that|these|those|an?|each|any|all|both|either|every|some|one|two|which|below|above|here|there)\s+(?!' . self::SQL_AFTER_TABLE . ')[a-z]'
        . '|(?:lists?|menus?|charts?|drop-?downs?|options?|columns?|tables?|catalogu?es?|calendar|below|above|here|each|any|both|these|those|range)\b(?!\s*(?:' . self::SQL_AFTER_TABLE . '|[(\#]|--|/\*)))';
    // "Select gifts from Santa" and "Select file(s) from computer". A column and a table of plain letters, at the start of a value and with nothing after them.
    private const SQL_PLAIN_SELECT = 'select\s+(?:[a-z]++(?:\(e?s\))?|"[a-z ]++")(?:\s+\([a-z ,]{1,40}\))?\s+from\s+[a-z]++(?:\.(?:com|net|org|shop|de|fr|nl|eu|uk|id)\b)?(?:\s*(?:\z|[\r\n&"\'.,;!?\\\\])|\s+(?!' . self::SQL_AFTER_TABLE . ')[a-z_])';
    private const SQL_AFTER_TABLE = '(?:as|join|inner|left|right|cross|natural|straight_join|where|limit|order\s+by|group\s+by|having|union|procedure|into|for)\b';
    // The arguments of a function or a sub-query, with up to five levels of brackets.
    private const SQL_BRACKETS = '\((?:[^()]++|\((?:[^()]++|' . self::SQL_INNER_BRACKETS . ')*+\))*+\)';
    private const SQL_INNER_BRACKETS = '\((?:[^()]++|\((?:[^()]++|\([^()]*+\))*+\))*+\)';
    // Everything that can stand between SELECT and FROM. Two words in a row are a column with its alias, never a sentence.
    private const SQL_SELECT_LIST = '(?<item>' . self::SQL_SHORT_GAP . '(?:[,*/|^%<>=!\~:}-]|\.(?!\.)|(?!\(e?s\))' . self::SQL_BRACKETS . '|\((?=[\s(])|(?<=\))\)|\{\s*\w+(?=[\s(])|\'[^\'\r\n]{0,200}+\'|"[^"\r\n]{0,200}+"|(?!from\b)(?:' . self::SQL_LIST_WORD . '\b|[\w$.@\x60\\\\\x80-\xff]++(?=\+[\w.]+\(|' . self::SQL_SHORT_GAP
        . '(?:[^\w$.@\x60\\\\\x80-\xff]|\.|\z|' . self::SQL_LIST_WORD . '\b|from\b|[\w$.@\x60\\\\\x80-\xff]++' . self::SQL_SHORT_GAP . '(?:,|from\b))))))(?&item){0,60}+' . self::SQL_SHORT_GAP;
    private const SQL_LIST_WORD = '(?:all|and|as|between|binary|case|collate|distinct(?:row)?|div|else|end|high_priority|in|interval|is|like|mod|not|null|or|regexp|rlike|sql_(?:no_cache|calc_found_rows|big_result|small_result|buffer_result)|straight_join|then|when|xor)';
    // The 2 in "1+1=2" is the result of a calculation and not the value of a field.
    private const SQL_NOT_A_RESULT = '(?<![\s\d+*/-]\d=)(?<!^\d=)';
    // Ordinary text in the brackets of "sleep (8 hours)", "sleep (0-6 months)" and "sleep (king size)". A number and a word, or two
    // words, in a row are an error in SQL, unless one of them is an operator. One word is ordinary too: "sleep (naps)".
    private const SQL_OPERATOR_WORD = '(?:and|or|xor|div|mod|r?like|regexp|is|in|not|between|collate|sounds|member|escape|as|at|over)\b';
    // Words that can stand before a value, or are one.
    private const SQL_PREFIX_WORD = '(?:not|binary|case|exists|interval|select|all|distinct|row|date|time|timestamp|true|false|null|n|x|b)\b';
    private const SQL_LETTERS = '(?:[a-z]|[\xC3-\xF4][\x80-\xBF]++|\\\\u(?!00[0-9ab])[\da-f]{4})++';
    private const SQL_ORDINARY_BRACKET = '[\s\~]*+(?:\d++(?:[.,]\d++)*+\s*+(?:(?:-|/|(?:to|or|and|bis)\b|\xE2\x80\x93)\s*+\d++(?:[.,]\d++)*+\s*+)?+(?:(?!' . self::SQL_OPERATOR_WORD . '|x[\da-f]+\b)' . self::SQL_LETTERS . '(?![\w(])|\([a-z])'
        . '|(?!' . self::SQL_PREFIX_WORD . ')' . self::SQL_LETTERS . '(?:[!?](?!=)|\s++(?:\d|(?!' . self::SQL_OPERATOR_WORD . ')' . self::SQL_LETTERS . '(?![\w(])))|(?!' . self::SQL_PREFIX_WORD . '|guid\b|localtime)[a-z]{3,}+\))';
    // The end of a value: also a bracket, a comment, or the name of the next field, which can hold any sign. See appendParsedFields().
    private const SQL_VALUE_END = '\s*(?:\z|[&")\#]|--|(?<=[\r\n])[^=&]{1,2000}+=|(?<=\s)(?:[\w.\[\]-]+[:=]|limit\s+\d|order\s+by\b))';
    // The start of a number that is written as a text in a JSON object or list: {"id":"5 or 1=1"} and ["5 or 1=1"].
    private const JSON_NUMBER_TEXT = '(?:[{,]\s*"[^"\\\\]{1,64}"\s*:|\[\s*(?:(?:"[^"\\\\]{0,64}"|[\w.-]{1,20})\s*,\s*){0,20}?)\s*"\d+';
    // The start of a text in JSON.
    private const JSON_TEXT_START = '[{,:\[]\s*"';
    private const SQL_DELETE = 'delete\b' . self::SQL_GAP . '(?:(?:low_priority|quick|ignore|top' . self::SQL_GAP . '\([^()]{1,40}\))' . self::SQL_GAP . ')*+';
    // Event attributes of HTML, SVG, and older browsers. A field with one of these names is still inspected.
    private const EVENT_NAMES = '(?:(?:after|animation|before|cell|content|context|data|device|drag|error|focus|fullscreen|gamepad|gesture|key|layout|load|media|message|mouse|move|moz|ms|page(?:hide|reveal|show|swap)|play|pointer|property|row|scroll|seek|select|touch|transition|webkit)[a-z]*'
        . '|abort|activate|appinstalled|auxclick|begin|blur|bounce|cancel|canplay(?:through)?|change|click|close|command|connect|controlselect|copy|cuechange|cut|dblclick|deactivate|disconnect|drop|durationchange|emptied|encrypted|end|ended|enter[a-z]*|fetch|filterchange|finish'
        . '|formdata|freeze|gotpointercapture|hashchange|help|input|install|interest|invalid|languagechange|leave[a-z]*|lose(?:capture|interest)|lostpointercapture|offline|online|open|orientationchange|outofsync|paste|pause|popstate|progress|push|ratechange|readystatechange|redo|rejectionhandled'
        . '|repeat|reset|resize|resume|reverse|search|securitypolicyviolation|show|slotchange|stalled|start|stop|storage|submit|suspend|syncrestored|time(?:error|update)|toggle|trackchange|undo|unhandledrejection|unload|urlflip|visibilitychange|volumechange|waiting(?:forkey)?|wheel|zoom)';
    // "?onsale=1" and "&onsale=1" are field names. Text there cannot start an attribute, except when a page prints the
    // name itself, so known event names, values with a script call and very long values still count.
    private const EVENT_ATTRIBUTE = '~[?&][\w.-]*(?<!\w)on(?!' . self::EVENT_NAMES . '\s*=)[a-z]{3,48}\s*=(?=[^&\s]{0,256}+(?:[&\s]|\z))(?![^&\s]{0,256}(?:[\w$\]]\(|\x60))(*SKIP)(*FAIL)'
        . '|' . self::EVENT_NAME . '~i';
    // The name of an event, as short or long as browsers may have it. The same check marks the field names of a form.
    private const EVENT_NAME = '\bon(?!' . self::PLAIN_ON_WORDS . '\s*=)[a-z]{3,48}\s*=';
    // "online = yes", "onsite = no" and "onion = 2" are ordinary text. No browser has an event with one of these names.
    private const PLAIN_ON_WORDS = '(?:line|site|going|sale|time|ion|board(?:ing)?)';
    // Browsers ignore tabs and line breaks inside the word "javascript" of an address.
    private const URL_GAP = '(?:[\t\r\n]|\\\\++[nrt])*+';
    private const SCRIPT_URL = '(?:\b|(?<=\\\\[nrt]))j' . self::URL_GAP . 'a' . self::URL_GAP . 'v' . self::URL_GAP . 'a' . self::URL_GAP . 's' . self::URL_GAP . 'c' . self::URL_GAP . 'r' . self::URL_GAP . 'i' . self::URL_GAP . 'p' . self::URL_GAP . 't' . self::URL_GAP . '\s*:';
    private const TAG_ADDRESS = '\s*+=\s*+\\\\*+["\']?\s*+[^ &"\'>]{0,200}[/.:?%]';
    // One letter or digit. The bytes of special spaces and line ends are not included.
    private const TITLE_LETTER = '(?:[a-z0-9\x80-\xbf\xc3-\xe0\xe4-\xee\xf0-\xf4]|\xe1(?!\x9a)|\xe3(?!\x80))';
    private const SCRIPT_KEYWORD = '(?-i:async|await|case|class|const|debugger|default|delete|do|else|export|extends|finally|for|function|get|if|import|in|instanceof|let|new|of|return|set|static|switch|throw|try|typeof|using|var|void|while|with|yield)(?!' . self::TITLE_LETTER . ')';
    // "JavaScript: The Good Parts" cannot run: two names in a row, or a typographic sign, make the whole script invalid.
    // Before them only signs may stand that start no text, comment or new line. "i" before a line break can become "in".
    private const SCRIPT_TITLE = '(?:\s|%20)*+(?:' . self::TITLE_LETTER . '|[ ,.-]|%20){0,80}?(?:(?<![a-z0-9\x80-\xff])(?!' . self::SCRIPT_KEYWORD . ')' . self::TITLE_LETTER . '++(?:\'(?:s|t|re|ll|ve|m|d)\b)?(?:[ ]|%20)++'
        . '(?!(?:in|instanceof|of|extends)(?!' . self::TITLE_LETTER . ')|[ie][a-z]*+[\t\r\n\\\\])' . self::TITLE_LETTER . '|\xe2\x80[\x90-\xa6]|\xef\xbc[\x81-\x8f\x9a-\xa0]|\xe3\x80[\x81-\x83\x88-\x91])';
    // Functions that a template must not call. A template has no semicolon before its last bracket, but a program has.
    private const TEMPLATE_FUNCTION = '(?:system|passthru|shell_exec|exec|popen|proc_open|phpinfo|assert|file_get_contents|file_put_contents|readfile|show_source|highlight_file|call_user_func(?:_array)?)';
    // Smarty, Blade and ERB: such a call inside {...}, {!! ... !!} or <%= ... %>, and the Smarty filter {'...'|system}.
    // No example of a call here, because the scanner would report this file. Smarty reads "{" before a space as plain text,
    // but program code often has that space. The filter must follow one complete text: "{" also starts every JSON object.
    private const TEMPLATE_CALL = '\{(?:(?:else)?if\s(?:[^{};"\']{0,80}?(?<![\w$>:.\-]))?|\$\w{1,40}\s*=\s*|assign\s[^{};]{0,80}?\bvalue\s*=\s*)?' . self::TEMPLATE_FUNCTION . '\s*\([^{}]{0,400}\)[^{};]{0,40}\}'
        . '|\{\s*(?:\'[^\'{}|]{0,200}\'|"[^"{}|]{0,200}"|\$[^{}|\s"\']{1,200})\s*\|\s*@?' . self::TEMPLATE_FUNCTION . '\b[^{}]{0,80}\}'
        . '|\{function\s+name\s*=\s*["\'][^"\'{}]{0,80}[(;]|\{math\s[^{}]{0,200}?\bequation\s*=\s*["\'][^{}]{0,200}?\\\\[0-7]{2}'
        . '|\{php\}[^{}]{0,400}?[(\x60]|\{\s*(?:\$smarty\.(?:version|template|current_dir|env|const\.\w{0,40}(?:db_|key|salt))|smarty_internal_\w)'
        . '|\{!!(?=[^{}]{0,400}?!!\})[^{}]{0,400}?(?:(?<![\w>:$])' . self::TEMPLATE_FUNCTION . '\s*\(|\x60|' . self::TEMPLATE_SUM . ')'
        . '|<%[=-]?\s*(?:' . self::TEMPLATE_FUNCTION . '\s*\(|\x60|' . self::TEMPLATE_SUM . '\s*%>)|\#\{\s*' . self::TEMPLATE_SUM . '\s*\}';
    // Probes multiply a number by itself, as in 7*7, or two long numbers. "24*60" is ordinary code.
    private const TEMPLATE_SUM = '(?<!\d)(?:(\d++)\s*\*\s*\g{-1}(?!\d)|\d{3,}\s*\*\s*\d{3,})';
    // What follows when a text broke out of a script: '-alert(1)-' opens the next text again, and // hides the rest of the line.
    // Ordinary code such as print("Age:",prompt(x)) has neither. The sign after the last quote ends the value: in JSON one more
    // quote, in a cookie "; name=". After ':', ',', '=', ';' or a bracket two quotes are only an empty text.
    // Without a match the search goes on 150 letters later, so that a long text stays fast.
    private const VALUE_END = '/?(?:\z|[\r\n])|&(?!\#?\w{1,30};)|(?<![:,=?][ ]["\'\x60]);[ ][\w.-]{1,64}=';
    private const BREAKOUT_END = '(?:(?=[^\r\n]{0,300}?(?=[-)+*%|^,?:<=&>;/])(?:\)\s*[-*/%^|&]{1,3}\s*[({\[]{0,3}\s*\\\\*+["\'\x60]'
        . '|[-+*%|^,?:<=&>;]\s*[({\[]{0,3}\s*\\\\*+["\'\x60](?=\s*(?:' . self::VALUE_END . '|(?<![:,=;({\[]"|[:,=;({\[][ ]")(?:<|"\s*[,}\]]|(?<![:,=;({\[]\\\\")\\\\++"\s*[,}\]])))'
        . '|(?:(?<!:)//|<!--)(?=\s*(?:' . self::VALUE_END . '|<|"\s*[,}\]]))|<\\\\*/script))|[^\r\n]{0,150}+(*SKIP)(*FAIL))';
    // Addresses, cookies and headers hold ordinary words and signs, such as "/docs/curl | sh/" or "PHP 8.3; id". There a
    // command counts only inside $(...) or backticks, or in a chain where a file, an address or an option follows it.
    private const COMMAND_SUBSTITUTION = '~(?:\$\(|\x60)\s*' . self::CHAINED_COMMAND . '(?!\s*[=:])~i';
    // Titles such as "Languages | PHP / MySQL" and the country codes ID and SH are not commands: a shell needs small letters.
    private const COMMAND_WITH_TARGET = '~(?:;|\||&&)\s*(?-i:' . self::CHAINED_COMMAND . ')\s+(?:--[a-z]|-(?-i:[a-zA-Z]{1,3}(?![a-z]))|/[\w.*?]|\~/|\.{1,2}/|https?:|\d{1,3}(?:\.\d{1,3}){3}\b'
        . '|[\w.-]*\.(?:php\d?|phtml|sh|py|pl|rb|txt|log|conf|cnf|ini|env|sql|ya?ml|json|xml|bak|key|pem|htaccess|htpasswd)\b|(?:[\w-]+\.)+[a-z]{2,}(?:/|:\d|\s+\d{2,5}\b))'
        . '|(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}\s*(?:;|\||&&)\s*(?-i:(?!(?:id|sh)\s*[;|]\s*[a-zA-Z])' . self::CHAINED_COMMAND . ')(?!\s*[=:/.])~i';
    // A calculation or an internal name. Pages with a broken template also ask for addresses such as /{{product.image}}.
    private const TEMPLATE_PROBE = '~[{$#]\{\s*[\'"]?\d+[\'"]?\s*[*+/-]\s*[\'"]?\d+[\'"]?\s*\}|\{\{[^{}]{0,200}(?:__\w{1,40}__|\b_self\b|\bconstructor\s*[.(\[]|\b(?:system|passthru|shell_exec|popen)\b|registerUndefined)|' . self::TEMPLATE_CALL . '~i';
    // For cookies and headers, one value per line. A cookie or header can repeat the address of a search, so the same starts count as
    // in the address. "file:" is not here: apps on a phone send it as their own address.
    // The first part ends the search at once in a text without any of these names.
    private const PHP_STREAM = '~\A(?:[^:]++|:(?!//(?<=php://|phar://|expect://|glob://|zip://|zlib://|bzip2://|data://)))*+\z(*COMMIT)(*FAIL)|' . self::STREAM_START . '(?:php://(?:fd|stdin|temp|memory|input(?![ +]+\w))|(?:phar|expect|glob|zip|compress\.(?:zlib|bzip2))://(?![ +])|data://text/)'
        . '|\bphp://filter[/|]|(?:^|["\'(\[,;>=])\s*(?:phar|expect|glob|zip|compress\.(?:zlib|bzip2))://[\w./]|' . self::STREAM_IN_CODE . '~im';
    private const SERIALIZED_OBJECTS = [
        // PHP accepts a plus sign before the last number, and an object can stand anywhere inside an array.
        '~(?<![A-Za-z0-9])[OC]:\d+:\\\\{0,3}"[\w\\\\\x80-\xff]+":\+?\d+:\{~',
        '~(?<![^?&=/\s"\'])a:\d+:\{[^ \r\n]{0,160}(?:O|C):\d+:"~s',
    ];
    private const WEBSHELL_NAMES = [
        '~\b(?:wso|r57|b374k|indoxploit|filesman|alfacgiapi|minishell)\b~i',
        '~\bc99\.(?:php[0-9]?|phtml|phar)\b~i',
        '~(?:^|[?&\s])(?:a|act|action)\s*=\s*(?:shell|cmd|upload(?!-(?:attachment|plugin|theme)(?:[&\s]|$))|filemanager|terminal)\b~i',
    ];
    private const PHP_CODE = [
        '~<\?(?:php\b|=)~i',
        '~\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(~i',
    ];
    // A call at the start of a value, also after signs that end a text or a block, such as a quote, a bracket or a semicolon.
    private const PHP_CALL = '(?=[^\r\n(]{0,120}\()(?:[^\s<>&="]{0,60}?(?<![\w>$])(?<!\w\.))(?:(?:echo|print|return|die|exit|throw\s+new\s+\\\\{0,2}\w{1,40})\b[\s(@]*+){0,3}[@!\\\\(\s]*+'
        . '(?:phpinfo\s*\(\s*(?=\)|-?\d|INFO_)|ob_start\s*\((?=\))|md5\s*\(\s*(?=[\'"\d\\\\])|(?<=\()\\\\?[\'"]\w{1,20}\\\\?[\'"]\s*\.[^()\r\n]{1,80}\)\s*\('
        . '|(?:system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec|assert|eval|create_function|call_user_func(?:_array)?|array_map|array_filter|usort|register_shutdown_function|file_put_contents|fwrite|fputs|fopen|copy|unlink|readfile'
        . '|show_source|highlight_file|file_get_contents|include(?:_once)?|require(?:_once)?|wp_set_auth_cookie|wp_insert_user|update_option)\s*\(\s*(?:[\'"$\\\\@\[\d]|\w{1,40}\s*\())';
    private const CALL = '(?:\s*\(|\x60)';
    // The separator between two object keys in a path, form field name or JSON body.
    private const PROTOTYPE_KEY = '["\'\]\\\\\s]{0,6}[.\[:][{\["\'\\\\\s]{0,6}';
    // Placeholders for known harmless data, such as {{name}}, {{first name}} and {{order.total}}.
    private const PLAIN_PLACEHOLDER = '(?:(?:user|customer|client|contact|author|recipient|subscriber|passenger|guest|order|invoice|product|item|event|booking|company|shop|store|site|blog|post|page|data|billing|shipping|your)[_. +-])?'
        . '(?:(?:first|last|full|display)[_ +-]?)?(?:name|title|email|phone|address|city|country|date|time|amount|total|price|quantity|number|link|url)';
    // The placeholders of advertising systems, such as {{campaign.name}}, {{ad.id}} and ${campaign}.
    private const AD_PLACEHOLDER = '(?:campaign|ad|ad_?set|ad_?group|creative|placement|site_source|utm_(?:source|medium|campaign|term|content|id))(?:[_.](?:name|id))?';
    // Programs, in any case. Some do something when their name stands alone, the others are here to be sure.
    private const PROGRAM = '(?:cat|wget|curl|(?:ba|z|k|c|tc|da|a|fi|r|s)?sh|php|python|perl|ruby|lua|node|nc|netcat|ncat|nmap|chmod|chown|whoami|uname|id|ls|ll|dir|pwd|ps|env|printenv|set|export|w|who|users|last|df|du|date|top|free|mount|uptime|hostname|hostnamectl|arch|groups|logname|tty|ifconfig|ipconfig|ip|netstat|ss|route|arp|dmesg|locale|reboot|halt|poweroff|shutdown|kill|killall|sleep|yes|find|rm|echo|printf|sudo|su|systeminfo|tasklist|ver|cmd|powershell|pwsh|vi|vim|mysql|mysqldump|git|make|gcc|tclsh|crontab|history|jobs|lsblk|lscpu|lsof|7z[ar]?|2to3|md5sum|sha\d+sum|b2sum|bzip2|bunzip2|base\d+|ping|busybox)[\d.]*';
    // More programs that start with a vowel or "h", as a French word after "l`" does.
    private const VOWEL_PROGRAM = '(?:ab|ack|acpid?|add(?:gnupghome|group|user|-\p{L}++)|adjtimex|a?getty|ag|alias|ansible|ant|apachectl|apk|aplay|applygnupgdefaults|apropos|apt|aptitude|ar|arecord|aria|arping|as|aspell|astextplain|at|atq|atrm|auto(?:conf|header|m4te|make|point|reconf|scan|update)|aws|awk|az'
        . '|e(?:btables|c|d|dit|ditor|ject|lfedit|links|lixir|macs|nable|ncguess|rl|sac|ther-wake|thtool|val|x|xec|xiftool|xim|xit|xpand|xpect|xpiry|xport|xpr|\p{L}?grep)|h(?:ardlink|ash|ciconfig|d|ead|elm|elp|exdump|g|ost|ostid|ping|t\p{L}*+|wclock|x)'
        . '|i(?:conv\p{L}*+|dentify|dle|f\p{L}++|gawk|mport|nfo|nfocmp|nfotocap|nit|notify\p{L}++|nsmod|nstall|nstallkernel|nstmodsh|nvoke|octl|onice|ostat|otop|p\p{L}++|rb|rssi|schroot|sosize|w|wconfig)|o(?:athtool|bjcopy|bjdump|c|d|penssl|penvpn|penvt|pkg|sascript)'
        . '|u(?:clampset|cfq?|cfr|dhcpc|fw|nalias|ncompress|nexpand|niq|nlink|nlzma|nlzop|nrar|nset|nshare|nxz|nzip\p{L}*+|pdate\p{L}*+|pgrade|seradd|serdel|sermod|sleep|limit|mask|mount|udecode|uencode|uidgen|wsgi)|y(?:acc|arn|q|um|pdomainname))';
    // How a line, or the text after "&", goes on in a note with such apostrophes. No program has one of these names.
    private const AFTER_APOSTROPHE = '(?:and|but|or|so|because|please|thanks|thank|the|we|you|he|she|it|they|i|my|our|your|is|are|was|were|not|no|this|that|these|with|without|also|only|won|can|don|doesn|didn|isn|wasn|aren|weren|couldn|wouldn|shouldn|haven|hasn|hadn|[ldjcmnst]|qu|et|ou|mais|le|la|les|un|une|merci)';
    private const CHAINED_COMMAND = '(?:cat|wget|curl|bash|sh|zsh|php|python[23]?|perl|ruby|nc|netcat|nmap|chmod|chown|whoami|uname|id)\b';
    // Proof that a decoded Base64 text is an attack: a serialized object, PHP code, a script, a file path, a PHP stream or
    // SQL. Each sign is long enough not to occur by chance in the bytes of a picture.
    private const ENCODED_ATTACK = '~(?<![a-z0-9])[OC]:\+?\d+:"[\w\\\\]+":|<\?(?:php\b|=\s*[\x60$\w])|<\s*script\b|(?:\.\.[/\\\\]){2}|\b(?:php|phar|expect)://'
        . '|\bunion\b(?:[\s(]|/\*[^*]{0,64}\*/)++(?:all\b|distinct\b)?(?:[\s(]|/\*[^*]{0,64}\*/)*+select\b|\b(?:information_schema|(?:sleep|benchmark|extractvalue|updatexml)\()~i';
    // The start of one value: "name=" in a form or an address, or "name":" in JSON. Attacks on a command or on PHP code begin
    // here. In a comment, a support question or a tutorial, ordinary text comes first. Few places in a text match its first sign,
    // which keeps these patterns fast on servers without the PCRE compiler.
    private const VALUE_START = '(?:(?<=[\w\]])=|(?<=["\s]):\s*+"|(?:(?<=[\[,])|(?<=[\[,]\s))")';
    private const IP_ADDRESS = '(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}';
    private const COMMAND_GAP = '["\']?(?:\s|\$\{?IFS\}?(?:\$\d)?)++';
    // One or two letters: "nama & id -nya" and "bash -kurs" are text. People also write "check it with node -v".
    private const COMMAND_OPTION = '(?!(?:-[vVh]|--version|--help)(?:[.,]|\W*(?:\z|[\r\n"<]|\\\\[rn])))(?:--[a-z]|-(?-i:[a-zA-Z]{1,2}(?![a-zA-Z])))';
    private const FILE_NAME = '(?:\.{1,2}/|\~/|[\w./*-]{0,80}\.(?:php\d?|phtml|sh|py|pl|rb|txt|log|conf|cnf|ini|env|sql|ya?ml|json|xml|bak|key|pem|htaccess|htpasswd)\b)';
    private const COMMAND_FILE = '(?:/(?:etc|s?bin|usr|tmp|var|home|root|proc|dev|opt|srv|www|mnt|sys)\b|/[\w.-]{1,64}/[\w.*-]|' . self::FILE_NAME . ')';
    // For names that are everyday words: "dog & cat /pet/food" and "golf & tee /home course" are text.
    private const SYSTEM_FILE = '(?:/(?:etc|s?bin|usr|tmp|var|home|root|proc|dev|opt|srv|www|mnt|sys)/[\w.*?]|' . self::FILE_NAME . ')';
    private const COMMAND_END = '\s*(?:[;|&<>)\r\n]|\s\#|\\\\[rn]|\z|\\\\?["\']{1,2}\s*(?:[;,}\]\r\n]|\z))';
    private const HOST_END = '(?:[/:]|\s+-|' . self::COMMAND_END . ')';
    // Not after a word and " & ", as in "walk & sleep 8h" and "check DNS & ping example.com".
    private const NOT_AFTER_WORD = '(?<![a-z\x80-\xff]\s&\s)(?<![a-z\x80-\xff]\s&)(?<!&amp;\s)(?<!\\\\u[\da-f]{4}\s&\s)';
    // Most of these names are English words, so each needs something that only follows a command: an option, a file or a host.
    private const COMMAND_LINE = '(?:'
        . '(?-i:wget|curl|bash|sh|zsh|perl|nc|netcat|nmap|chmod|chown|whoami|uname|ls|rm|mv|cp|ln|dd|mkdir|mkfifo|tar|gzip|lua|mysqldump|crontab|openssl|ssh|scp|t?ftp|telnet|ncat|socat|busybox|ksh|nslookup|lwp-download)\b'
            . self::COMMAND_GAP . '(?:' . self::COMMAND_OPTION . '|' . self::COMMAND_FILE . '|\$\{?[A-Z_])'
        . '|(?-i:cat|id|php|python[23]?|ruby|node|mysql|touch|kill|zip|dash|ping|dig|fetch|ps)\b' . self::COMMAND_GAP
            . '(?:(?!--|-[a-zA-Z]{2})' . self::COMMAND_OPTION . '|' . self::SYSTEM_FILE . '|\$\{?[A-Z_])'
        . '|(?-i:ls|rm|tar|curl|wget|nc|ncat|netcat)\b' . self::COMMAND_GAP . '-(?-i:[a-zA-Z]{3,5}(?![a-zA-Z]))|(?-i:kill)\s+-\d{1,2}\s|(?-i:id)\s+-(?-i:un|gn|Gn)\b|(?-i:ps)\s+(?:-ef|aux)\b|(?-i:dd)\s+if='
        . '|(?:wget|curl|(?-i:fetch|lwp-download))\b' . self::COMMAND_GAP . '(?:https?|ftp):|(?-i:wget|curl|nc|netcat|nmap|ssh|scp|t?ftp|telnet|ncat|socat)\b' . self::COMMAND_GAP . self::IP_ADDRESS . '\b'
        . '|(?:(?:nslookup|wget|curl|telnet)|' . self::NOT_AFTER_WORD . '(?-i:dig|ping))\b' . self::COMMAND_GAP . '(?:' . self::IP_ADDRESS . '|[\w-]{1,64}(?:\.[\w-]{1,64}){0,8}\.(?-i:[a-z]{2,24})(?![\w-]))' . self::HOST_END
        . '|(?-i:ls)\b' . self::COMMAND_GAP . '[/.\~*]' . self::COMMAND_END
        // These only filter the text of the command before them, unless a file is named. "more info.txt" is text.
        . '|(?-i:tac|nl|head|tail|less|more|od|xxd|strings|sort|sed|tee|base64|type)\b(?!(?<=more|less)\s+[\w-]{1,40}\.(?:txt|json|xml)\b)' . self::COMMAND_GAP . '(?:-[\w=-]{1,20}\s+(?:\d+\s+)?){0,3}' . self::SYSTEM_FILE
        . '|(?-i:find)\b' . self::COMMAND_GAP . '(?:[/.\~][\w./*-]{0,80}\s+-[a-z]|/(?:etc|usr|tmp|var|home|root|opt|srv|www)(?:/[\w./*-]{0,80})?' . self::COMMAND_END . ')'
        . '|(?-i:(?:cp|mv)\b' . self::COMMAND_GAP . '|zip\b' . self::COMMAND_GAP . '(?=\S{0,76}\.zip\s))[\w./*-]{1,80}\s+' . self::COMMAND_FILE
        . '|(?-i:awk)\b' . self::COMMAND_GAP . '\\\\?["\']\s*BEGIN\b|(?-i:xargs)\b' . self::COMMAND_GAP . self::CHAINED_COMMAND
        // Not "gym; sleep 8; repeat".
        . '|' . self::NOT_AFTER_WORD . '(?-i:sleep)\b' . self::COMMAND_GAP . '\d{1,5}(?:\.\d{1,3})?[smh]?(?!(?<=[a-z];\ssleep\s\d|[a-z];\ssleep\s\d\d);\s[a-z]{3})' . self::COMMAND_END
        . '|(?-i:socat)\b' . self::COMMAND_GAP . '[\w-]{2,16}:|(?-i:openssl)\b' . self::COMMAND_GAP . '(?:s_client|enc)\b|(?-i:tar)\b' . self::COMMAND_GAP . '[cxz]{1,3}f\b'
        // The file after ">" is not the text of a tag, as in echo '<p>index.php</p>'.
        . '|(?-i:echo|printf)\b' . self::COMMAND_GAP . '(?:[^\r\n>|]{0,400}+[>|]){1,8}?(?:(?<=>)\s*' . self::SYSTEM_FILE . '(?!\s*<)|(?<=\|)\s*(?:base64|xxd|(?:ba|z)?sh|php|nc)\b|(?<=\|\|)\w)'
        // Windows.
        . '|(?:powershell|pwsh|certutil|bitsadmin|mshta|rundll32|regsvr32|[wc]script)(?:\.exe)?\s+(?:-[a-z]|/[a-z]\w{0,15}\b(?!/)|https?:|[a-z]:\\\\)|(?:timeout|dir)\s+(?:/[a-z]\b(?!/)|[a-z]:\\\\)|cmd(?:\.exe\s+/[ck]|\s+/c)\b'
        . '|net\s+(?:user|localgroup)\b(?:' . self::COMMAND_END . '|[^\r\n;|&]{0,80}\s/(?:add|delete|active|domain)\b))';
    // Labels of buttons and menus. No system has a program with one of these names.
    private const PLAIN_LABEL = '(?:Settings|Save|Submit|Send|Cancel|Delete|Search|Publish|Update|Preview|Next|Back|Continue|Register|Download|Upload|Checkout|Cart|Menu|Home|Profile|Account|Dashboard|Plugins|Themes|Pages|Posts|Media|Appearance|Tools|General|Privacy|Contact|Orders|Products)';
    // Every keyword of MySQL 8.4 and MariaDB 11.4 (information_schema.KEYWORDS), also the ones that can be a name, and words
    // of older and newer versions. Any other word in a statement must be the name of a column, table or alias. Not here:
    // no, new, old, one, some and work, which never stand before a number or between names in a query.
    private const SQL_WORDS = 'absent|accessible|account|action|active|add|admin|after|against|aggregate|algorithm|all|alter|always|analyse|analyze|and|any|array|as|asc|ascii|asensitive|at|atomic|attribute|authentication|authors|auto|avg|backup|before|begin|bernoulli|between|bigint|binary|binlog|bit|blob|block|body|bool|boolean|both|btree|buckets|bulk|by|byte|cache|call|cascade|cascaded|case|cast|chain|change|changed|channel|char|character|charset|check|checkpoint|checksum|cipher|client|clob|clone|close|coalesce|code|collate|collation|column|columns|comment|commit|committed|compact|completion|component|compressed|compression|concurrent|condition|connection|consistent|constraint|contains|context|continue|contributors|conversion|convert|cpu|create|cross|cube|current|cursor|cycle|data|database|databases|datafile|date|datetime|day|deallocate|dec|decimal|declare|default|definer|definition|delayed|delete|desc|describe|description|deterministic|diagnostics|directory|disable|discard|disk|distinct|distinctrow|div|do|double|drop|dual|duality|dumpfile|duplicate|dynamic|each|else|elseif|elsif|empty|enable|enclosed|encryption|end|ends|enforced|engine|engines|enum|error|errors|escape|escaped|event|events|every|examined|except|exception|exchange|exclude|exec|execute|exists|exit|expansion|expire|explain|export|extended|external|factor|false|fast|faults|federated|fetch|fields|file|files|filter|finish|first|fixed|float|flush|following|follows|for|force|foreign|format|found|from|full|fulltext|function|general|generate|generated|geomcollection|geometry|geometrycollection|get|global|goto|grant|grants|group|grouping|groups|gtids|handler|hard|hash|having|header|help|high|histogram|history|host|hosts|hour|id|identified|if|ignore|ignored|immediate|import|in|inactive|increment|index|indexes|infile|initial|initiate|inner|inout|insensitive|insert|install|instance|int|integer|intersect|interval|into|invisible|invoker|io|ipc|is|isolation|isopen|issuer|iterate|join|json|key|keyring|keys|kill|lag|language|last|lastval|lateral|lead|leading|leave|leaves|left|less|level|library|like|limit|linear|lines|linestring|list|load|local|localtime|localtimestamp|lock|locked|locks|log|logfile|logs|long|longblob|longtext|loop|low|manual|master|match|materialized|maxvalue|medium|mediumblob|mediumint|mediumtext|member|memory|merge|microsecond|middleint|migrate|minus|minute|minvalue|mod|mode|modifies|modify|monitor|month|multilinestring|multipoint|multipolygon|mutex|mysql|name|names|national|natural|nchar|ndb|ndbcluster|nested|never|next|nextval|nocache|nocycle|nodegroup|nomaxvalue|nominvalue|none|not|notfound|nowait|ntile|null|nulls|number|numeric|nvarchar|of|off|offset|oj|on|online|only|open|optimize|option|optional|optionally|options|or|order|ordinality|organization|others|out|outer|outfile|over|overlaps|owner|package|page|parallel|parameters|parser|partial|partition|partitioning|partitions|password|path|period|persist|persistent|phase|plugin|plugins|point|polygon|port|portion|precedes|preceding|precision|prepare|preserve|prev|previous|primary|print|privileges|procedure|process|processlist|profile|profiles|proxy|purge|qualify|quarter|query|quick|raise|random|range|rank|raw|read|reads|real|rebuild|recover|recursive|redofile|redundant|reference|references|regexp|registration|relational|relay|relaylog|release|reload|remove|rename|reorganize|repair|repeat|repeatable|replace|replay|replica|replicas|replication|require|reset|resignal|resource|respect|restart|restore|restrict|resume|retain|return|returning|returns|reuse|reverse|revoke|right|rlike|role|rollback|rollup|rotate|routine|row|rowcount|rownum|rows|rowtype|rtree|savepoint|schedule|schema|schemas|second|secondary|security|select|sensitive|separator|sequence|serial|serializable|server|session|set|setval|share|show|shutdown|signal|signed|simple|skip|slave|slaves|slow|smallint|snapshot|socket|soft|soname|sounds|source|spatial|specific|sql|sqlexception|sqlstate|sqlwarning|srid|ssl|stacked|stage|start|starting|starts|statement|status|stop|storage|stored|straight|stream|strict|string|subject|subpartition|subpartitions|super|suspend|swaps|switches|sysdate|system|table|tables|tablesample|tablespace|temporary|temptable|terminated|text|than|then|threads|ties|time|timestamp|timestampadd|timestampdiff|tinyblob|tinyint|tinytext|tls|to|top|trailing|transaction|transactional|trigger|triggers|true|truncate|type|types|unbounded|uncommitted|undefined|undo|undofile|unicode|uninstall|union|unique|unknown|unlock|unregister|unsigned|until|update|upgrade|uri|url|usage|use|user|using|validate|validation|value|values|varbinary|varchar|varcharacter|variables|varying|vcpu|vector|versioning|via|view|virtual|visible|wait|waitfor|warnings|week|when|where|while|window|with|within|without|wrapper|write|xa|xid|xml|xor|year|zerofill|zone';
    // The words of that list that are no more than a name inside a query. "Door 5" and "code 5" are both an error there.
    private const SQL_NAMES = 'account|action|active|admin|after|before|block|body|cache|change|changed|channel|check|client|clone|close|code|column|columns|comment|connection|contains|context|cpu|data|day|description|directory|disk|each|empty|error|errors|event|events|every|exchange|expire|export|factor|fast|file|files|finish|first|follows|found|general|hard|header|help|history|host|hosts|hour|id|import|inactive|initial|install|key|keys|last|library|list|local|log|logs|low|manual|master|medium|memory|message|minute|month|name|names|never|next|number|online|only|open|option|optional|options|organization|others|owner|package|page|parser|password|path|phase|plugin|plugins|point|port|previous|process|profile|quarter|query|quick|range|raw|reference|repair|repeat|replica|reset|resource|restart|return|returns|reuse|role|second|security|server|simple|slow|soft|source|stage|start|starts|status|stop|storage|subject|super|tables|text|than|threads|ties|top|type|types|url|user|validation|value|version|via|view|visible|warnings|week|work|year';
    // Every pattern for ordinary text needs one of these.
    private const SQL_KEYWORD = '(?<![a-z])(?:x?or|and|having|union|select|insert|update|delete|drop)(?![a-z])|\|\||&&';
    // One sign or word of a query. The groups are: the end or a comment, a number, a word, a text, a quote without an end, any other sign.
    private const SQL_TOKEN = '~\G\s*+(?:(\z|--|\#|/\*)|((?:\d++\.\d*+|\.\d++)(?:e[+-]?\d++)?|\d++e[+-]?\d++|0[xb][\da-f]++(?![\w$\x80-\xff])|\d++(?![\w$\x80-\xff]))|([\w$\x80-\xff]++)|(\'(?:[^\']|\'\')*+\'|"(?:[^"]|"")*+"|\x60[^\x60]*+\x60)|(["\'\x60])|(.))~is';
    // A form that is sent encoded as the value of one field, as jQuery writes it.
    private const NESTED_FORM = '~\A[\w.%\[\]-]{1,200}=[\w.%\[\]=+*\'()!\~-]*+&[\w.%\[\]=&+*\'()!\~-]*+\z~';
    // Quick checks for the SQL patterns, by their key. Each starts with signs or letters that are rare in ordinary text.
    private const SQL_STATEMENT = '~union|select|insert|update|delete|drop~i';
    private const SQL_LOGIC = '~(?<!\w)(?:x?or|and|having)(?![a-z_])[\s(+\xA0\xC2]*+(?:[\'"\d/\\\\\#-]|(?:true|not)\b|\w+\s*[=<!])|(?:\|\||&&)[\s+\xA0\xC2]*+[\'"\d/\\\\\#-]~i';
    private const SQL_NEEDS = [
        0 => [self::SQL_STATEMENT, '~union~i'],
        1 => [self::SQL_STATEMENT, '~select~i'],
        2 => [self::SQL_STATEMENT, '~select~i'],
        3 => self::SQL_STATEMENT,
        4 => self::SQL_STATEMENT,
        5 => self::SQL_STATEMENT,
        6 => self::SQL_STATEMENT,
        7 => self::SQL_STATEMENT,
        8 => self::SQL_STATEMENT,
        9 => '~;\s*(?:insert|update|drop|truncate|alter|rename|create|replace)~i',
        10 => [self::SQL_STATEMENT, '~delete~i'],
        11 => [self::SQL_STATEMENT, '~delete~i'],
        'sql comparison' => '~(?<=\s)(?:x?or|and)\s+[\w\'"]+\s*=~i',
        'sql condition' => self::SQL_LOGIC,
        12 => '~(?:\#|--(?:[\s+]*-)?)\s*(?=\z|[&\r\n]|"\s*[,}\]]|\s[\w-]+[:=])~',
        13 => self::SQL_LOGIC,
        14 => '~case\s~i',
        15 => '~(?:order_?by|sort(?:_?(?:by|order))?|order)\s*+(?:["\']\s*+)?[=:]~i',
        'sql comment' => '~(?<=[a-z\s])(?:/\*|--(?!-)|\#)~i',
        'sql later comment' => ['~--|/\*|\*/|\#~', '~(?<=\s)(?:or|and|union|select)\b~i'],
        // What follows the bracket of a call, and parts of names that need nothing special there.
        19 => '~\(\s*+(?:\(|select|@@|\d+\s*(?:[=<>]|like)|substr|mid|left|right|database|schema|user|version|current_user|session_user|system_user|concat|group_concat|cast|convert|ifnull|hex)|x(?:tractvalue|ml)|(?<=load_|out|dump)file~i',
    ];
    private const SQL_TABLE_REFERENCE = self::SQL_TABLE . '(?:(?=[\s\xA0\xC2+/\\\\\#-])' . self::SQL_GAP . '(?:as\b' . self::SQL_GAP . ')?' . self::SQL_TABLE . ')?';

    /**
     * @var array<int,array<string,mixed>>
     */
    private $rules;

    /**
     * @var array<string,string>
     */
    private static $clientIpCache = [];

    /** @var array<int,string>|null */
    private static $serverHostnameIps = null;

    /** @var string */
    private $mode;

    /** @var int */
    private $maxBodyBytes;

    /** @var bool */
    private $anomalyThresholdEnabled;

    /** @var int */
    private $anomalyChallengeThreshold;

    /** @var int */
    private $anomalyBlockThreshold;

    /** @var callable|null */
    private $backupAuthentication;

    public function __construct(?array $rules = null, ?WafSettings $settings = null, ?callable $backupAuthentication = null)
    {
        $settings = $settings ?: new WafSettings();
        $this->backupAuthentication = $backupAuthentication;
        $this->mode = $settings->mode();
        $this->maxBodyBytes = $settings->maxBodyInspectionBytes();
        $this->anomalyThresholdEnabled = $settings->anomalyThresholdEnabled();
        $this->anomalyChallengeThreshold = $settings->anomalyChallengeThreshold();
        $this->anomalyBlockThreshold = $settings->anomalyBlockThreshold();
        $rules = $settings->applyToRules($rules ?: self::defaultRules());
        $this->rules = self::prepareRules($rules);
    }

    public function mode(): string
    {
        return $this->mode;
    }

    public function engineVersion(): string
    {
        return self::ENGINE_VERSION;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function rules(): array
    {
        return $this->rules;
    }

    /**
     * @param array<string,mixed>|null $server
     */
    public function needsRequestBody(string $method = '', ?array $server = null): bool
    {
        $usesBody = self::ruleSetUsesSurface($this->rules, 'body')
            || self::ruleSetUsesSurface($this->rules, 'all');
        if (!$usesBody) {
            return false;
        }

        $method = strtoupper(trim($method));
        if (in_array($method, ['GET', 'HEAD', 'OPTIONS'], true)) {
            return $server !== null && self::requestHasEntityBody($server);
        }

        return true;
    }

    /**
     * @return array<string,mixed>
     */
    public function ruleSummary(): array
    {
        return self::summarizeRules($this->rules);
    }

    /**
     * @param array<string,mixed> $request
     * @return array<string,mixed>
     */
    public function evaluate(array $request, bool $early = false): array
    {
        $startedAt = self::elapsedClock();
        $cpuStartedAt = self::processCpuSeconds();
        $matched = [];
        $details = [];
        $score = 0;
        $shouldBlock = false;
        $shouldChallenge = false;
        $wouldBlock = false;
        $blockingRules = [];
        $challengeRules = [];
        $patternEvaluations = 0;
        $budgetExhausted = false;
        $budgetExhaustedReason = '';
        $pcreErrors = [];
        $pcreErrorEncountered = false;
        $scoreThresholdAction = 'none';
        $jetpackBackupRequest = !$early && $this->isSignedJetpackBackupRequest($request);
        $bodyBytes = min($this->maxBodyBytes, is_scalar($request['body'] ?? null) ? strlen((string) $request['body']) : 0);
        $timeLimitMs = self::MAX_EVALUATION_TIME_MS * max(1, (int) ceil($bodyBytes / self::MAX_BODY_BYTES));
        $addressBytes = max(0, self::addressBytes($request) - self::FREE_ADDRESS_BYTES);
        $timeLimitMs += min(self::MAX_EXTRA_ADDRESS_TIME_MS, (int) floor(self::MAX_EVALUATION_TIME_MS * $addressBytes / self::ADDRESS_BYTES_PER_SHARE));
        $deadline = $startedAt + ($timeLimitMs / 1000);
        $rules = $this->rules;
        $patchesOnly = !empty($request['patches_only']);
        if ($patchesOnly) {
            $rules = array_filter($rules, static function (array $rule): bool {
                return !empty($rule['virtual_patch']);
            });
        } elseif ($early) {
            $rules = array_filter($rules, static function (array $rule): bool {
                return !empty($rule['virtual_patch']) || in_array($rule['id'] ?? '', [
                    'SX-WAF-CRS-010', 'SX-WAF-CRS-011', 'SX-WAF-CRS-012', 'SX-WAF-CRS-014', 'SX-WAF-CRS-018',
                    'SX-WAF-CRS-019', 'SX-WAF-WP-002', 'SX-WAF-WP-CS-001', 'SX-WAF-WP-008',
                ], true);
            });
        }
        // Preparing many long headers takes time too. When this stops early, the first check below finds the same limit.
        $isLate = static function () use ($deadline, $cpuStartedAt, $timeLimitMs): bool {
            return self::evaluationBudgetReason($deadline, 0, self::elapsedClock(), $cpuStartedAt, self::MAX_PATTERN_EVALUATIONS, $timeLimitMs) !== '';
        };
        [$surfaces, $surfaceParts] = self::buildInspectionSurfaces($request, $this->maxBodyBytes, self::requiredInspectionSurfaces($rules), self::MAX_HEADER_VALUE_BYTES, $isLate);
        $bodyRepresentations = $surfaceParts['body'] ?? [];
        $extraParts = 0;
        foreach (array_diff_key($surfaceParts, ['body' => 0]) as $parts) {
            $extraParts += max(0, count($parts) - 1);
        }
        $patternLimit = self::MAX_PATTERN_EVALUATIONS * max(1, min(self::MAX_BODY_COPY_SHARES, count($bodyRepresentations)))
            + self::PATTERN_EVALUATIONS_PER_EXTRA_PART * min(self::MAX_EXTRA_PARTS, $extraParts);
        $requestPaths = null;
        $requestMethods = null;
        $editorTrusted = !$early && !empty($request['body']) && self::trustedEditorBody($request);
        $externalRedirects = [];
        $copiesWithoutPlainText = [];
        $copiesWithoutPostText = null;
        $patchCopies = [];
        $signedInEditor = ($request['signed_in_editor'] ?? false) === true;
        // Only for the log: how long each step between two checks of the budget took.
        $preparedAt = $checkedAt = self::elapsedClock();
        $step = 'prepare';
        $longestStep = [$preparedAt - $startedAt, $step];

        foreach ($rules as $rule) {
            $now = self::elapsedClock();
            $longestStep = $now - $checkedAt > $longestStep[0] ? [$now - $checkedAt, $step] : $longestStep;
            $lastStep = $now - $checkedAt;
            $checkedAt = $now;
            $step = (string) ($rule['id'] ?? '');
            $budgetExhaustedReason = self::evaluationBudgetReason($deadline, $patternEvaluations, $now, $cpuStartedAt, $patternLimit, $timeLimitMs);
            if ($budgetExhaustedReason !== '') {
                $budgetExhausted = true;
                break;
            }

            if (isset($rule['enabled']) && $rule['enabled'] === false) {
                continue;
            }

            if (!self::ruleMatchesRequestEnvelope($rule, $request, $requestPaths, $requestMethods)) {
                continue;
            }

            $ruleId = (string) ($rule['id'] ?? '');
            $matchedField = $ruleId === 'SX-WAF-CRS-011' && in_array('upload_code', (array) ($request['body_sources'] ?? []), true) ? 'body' : '';

            if ($ruleId === 'SX-WAF-CRS-013' && self::unexpectedForwardedHost($request)) {
                $matchedField = 'headers';
            }
            foreach (self::ruleFieldsForRequest($rule, $jetpackBackupRequest) as $field) {
                // The endpoint name alone is not enumeration on a verified Jetpack callback, or when the owner allows XML-RPC.
                // Keep this rule's query_string inspection and every other rule intact.
                if ($ruleId === 'SX-WAF-WP-003' && $field === 'uri'
                    && (($request['verified_jetpack_xmlrpc'] ?? false) === true || ($request['xmlrpc_allowed'] ?? false) === true)
                    && basename((string) ($request['path'] ?? '')) === 'xmlrpc.php'
                ) {
                    continue;
                }

                $omitBody = $editorTrusted && in_array($rule['category'] ?? '', ['SQLi', 'XSS', 'RCE', 'SSTI'], true);
                $values = $field === 'body' && $omitBody ? [] : ($surfaceParts[$field] ?? []);
                if ($field === 'all' && !$omitBody) {
                    $values = array_merge($values, $bodyRepresentations);
                }
                if (($rule['category'] ?? '') === 'virtual_patch' && in_array($field, ['query_string', 'body'], true)) {
                    // A patch for a form also reads the address of a GET request, and a patch for an address also a form.
                    $isOtherMethod = !empty($rule['methods']) && array_intersect((array) $requestMethods, array_map('strtoupper', array_map('strval', (array) $rule['methods']))) === [];
                    $values = $isOtherMethod ? [] : $values;
                    $names = $field === 'query_string' ? self::patchFieldNames((array) ($rule['patterns'] ?? [])) : [];
                    $copyKey = $field . (int) $isOtherMethod . implode(',', $names);
                    $patchCopies[$copyKey] = $patchCopies[$copyKey] ?? self::virtualPatchCopies($request, $field, $isOtherMethod, $this->maxBodyBytes, $names);
                    array_push($values, ...$patchCopies[$copyKey]);
                }

                foreach ($values as $value) {
                    if ($field === 'query_string' && ($ruleId === 'SX-WAF-CRS-013' || $ruleId === 'SX-WAF-CRS-020')) {
                        $value = $externalRedirects[$value] = $externalRedirects[$value] ?? self::externalRedirects($value);
                    } elseif ($field === 'headers' && $ruleId === 'SX-WAF-CRS-013') {
                        $value = self::hostLines($value);
                    }
                    if ($signedInEditor && $ruleId === 'SX-WAF-WP-003') {
                        // Authors and users are ordinary editor requests. Install and XML-RPC probes still count.
                        $value = (string) preg_replace('~(?:/wp-json|\brest_route=)/+wp/v2/users|[?&]author=[\s,.+-]*\d+~i', '', $value);
                    }
                    // Quick checks: one for all patterns of the rule, or a list of checks by the key of a pattern. A check matches
                    // whenever its pattern can, so it only saves time.
                    $needs = $rule['needs'] ?? [];
                    if (is_string($needs)) {
                        $patternEvaluations++;
                        if (@preg_match($needs, $value) === 0) {
                            continue;
                        }
                        $needs = [];
                    }
                    $quickChecks = [];
                    foreach ((array) ($rule['field_patterns'][$field] ?? $rule['patterns'] ?? []) as $patternName => $pattern) {
                        $now = self::elapsedClock();
                        $longestStep = $now - $checkedAt > $longestStep[0] ? [$now - $checkedAt, $step] : $longestStep;
                        $lastStep = $now - $checkedAt;
                        $checkedAt = $now;
                        $budgetExhaustedReason = self::evaluationBudgetReason($deadline, $patternEvaluations, $now, $cpuStartedAt, $patternLimit, $timeLimitMs);
                        if ($budgetExhaustedReason !== '') {
                            $budgetExhausted = true;
                            break 4;
                        }

                        $pattern = (string) $pattern;
                        if ($pattern === '') {
                            continue;
                        }
                        foreach ((array) ($needs[$patternName] ?? []) as $check) {
                            if (!isset($quickChecks[$check])) {
                                $patternEvaluations++;
                                $quickChecks[$check] = @preg_match($check, $value) !== 0;
                            }
                            if (!$quickChecks[$check]) {
                                continue 2;
                            }
                        }

                        $patternEvaluations++;
                        $result = self::safePregMatch($pattern, $value);
                        $kind = !$result['matched'] ? '' : (is_string($patternName) ? explode(' ', $patternName)[0] : (string) ($rule['checks'][$patternName] ?? ''));
                        if ($kind !== '' && in_array($field, ['query_string', 'body', 'headers', 'path'], true)) {
                            if (!isset($copiesWithoutPlainText[$kind . $field])) {
                                $copiesWithoutPlainText[$kind . $field] = self::copiesWithoutPlainText($kind, $field, $request, $this->maxBodyBytes) ?? $values;
                            }
                            foreach ($copiesWithoutPlainText[$kind . $field] as $copy) {
                                $result = self::safePregMatch($pattern, $copy);
                                if ($result['matched'] || $result['error'] !== '') {
                                    break;
                                }
                            }
                        }
                        if ($result['matched'] && $field === 'body' && ($rule['category'] ?? '') === 'LFI') {
                            // A link such as ../about/ in the text of a post is ordinary. Every other field still counts.
                            $copiesWithoutPostText = $copiesWithoutPostText ?? self::copiesWithoutPostText($request, $values, $this->maxBodyBytes);
                            $result = ['matched' => false, 'error' => ''];
                            foreach ($copiesWithoutPostText as $copy) {
                                $result = self::safePregMatch($pattern, $copy);
                                if ($result['matched'] || $result['error'] !== '') {
                                    break;
                                }
                            }
                        }
                        if ($result['error'] !== '') {
                            $pcreErrorEncountered = true;
                            if (count($pcreErrors) < 5) {
                                $pcreErrors[] = [
                                    'rule' => $ruleId,
                                    'field' => $field,
                                    'message' => $result['error'],
                                ];
                            }
                        }

                        if ($result['matched'] && $ruleId === 'SX-WAF-CRS-003A' && self::onlyPlainFieldNames($request, $field, $this->maxBodyBytes, $isLate)) {
                            continue 3;
                        }

                        if ($result['matched']) {
                            $matchedField = $field;
                            break 3;
                        }
                    }
                }
            }

            if ($matchedField === '') {
                continue;
            }

            $matched[] = $ruleId;
            $score += (int) ($rule['score'] ?? 0);
            $ruleAction = self::effectiveRuleAction((string) ($rule['action'] ?? 'default'));
            $blocksInEnforce = $ruleAction !== 'log';
            $challengesInEnforce = $ruleAction === 'challenge';

            if ($blocksInEnforce) {
                $wouldBlock = true;
                $blockingRules[] = $ruleId;

                if ($this->mode === 'enforce' || $this->mode === 'temporary') {
                    if ($challengesInEnforce) {
                        $shouldChallenge = true;
                        $challengeRules[] = $ruleId;
                    } else {
                        $shouldBlock = true;
                    }
                }
            }

            $details[] = [
                'id' => $ruleId,
                'name' => (string) ($rule['name'] ?? $ruleId),
                'category' => (string) ($rule['category'] ?? 'generic'),
                'severity' => (string) ($rule['severity'] ?? 'medium'),
                'field' => $matchedField,
                'action' => $ruleAction,
                'would_block' => $blocksInEnforce,
                'cwe' => (string) ($rule['cwe'] ?? ''),
                'owasp' => (string) ($rule['owasp'] ?? ''),
            ];
        }

        $budgetDetails = [];
        if ($budgetExhausted) {
            $cpuNow = self::processCpuSeconds();
            $cpuKnown = $cpuStartedAt !== null && $cpuNow !== null && $cpuNow >= $cpuStartedAt;
            $budgetDetails = [
                'elapsed_ms' => round(($checkedAt - $startedAt) * 1000, 3),
                'cpu_available' => $cpuKnown,
                'cpu_ms' => $cpuKnown ? round(($cpuNow - $cpuStartedAt) * 1000, 3) : null,
                'time_limit_ms' => $timeLimitMs,
                'wait_limit_ms' => $timeLimitMs + self::MAX_EVALUATION_WALL_MS - self::MAX_EVALUATION_TIME_MS,
                'pattern_limit' => $patternLimit,
                'prepare_ms' => round(($preparedAt - $startedAt) * 1000, 3),
                'rules_ms' => round(($checkedAt - $preparedAt) * 1000, 3),
                'last_step_ms' => round($lastStep * 1000, 3),
                'longest_step_ms' => round($longestStep[0] * 1000, 3),
                'longest_step' => $longestStep[1],
                'body_size' => self::bodySizeClass($bodyBytes),
                'body_copies' => count($bodyRepresentations),
                'route' => self::routeClass($request),
            ];
        }

        if (!$early && !$patchesOnly && !$jetpackBackupRequest && self::hasTruncatedBody($request, $surfaces, $this->maxBodyBytes)) {
            $truncatedBodyRuleId = self::TRUNCATED_BODY_RULE;
            $matched[] = $truncatedBodyRuleId;
            if (!$editorTrusted) {
                $score += 25;
                $wouldBlock = true;
                $blockingRules[] = $truncatedBodyRuleId;
                if (in_array($this->mode, ['enforce', 'temporary'], true)) {
                    $shouldBlock = true;
                }
            }
            $details[] = [
                'id' => $truncatedBodyRuleId,
                'name' => 'Request body inspection limit reached',
                'category' => 'engine',
                'severity' => 'high',
                'field' => 'body',
                'action' => $editorTrusted ? 'log' : 'block',
                'would_block' => !$editorTrusted,
                'cwe' => '',
                'owasp' => 'A05:2021 Security Misconfiguration',
            ];
        }

        if (self::hasTruncatedAddress($request, $surfaces, $this->maxBodyBytes)) {
            // Only a note in the log. A visitor cannot help a large set of cookies.
            $matched[] = self::TRUNCATED_ADDRESS_RULE;
            $details[] = [
                'id' => self::TRUNCATED_ADDRESS_RULE,
                'name' => 'Address or header inspection limit reached',
                'category' => 'engine',
                'severity' => 'low',
                'field' => 'headers',
                'action' => 'log',
                'would_block' => false,
                'cwe' => '',
                'owasp' => 'A05:2021 Security Misconfiguration',
            ];
        }

        if ($pcreErrorEncountered) {
            $pcreRuleId = 'SHIELDX-WAF-PCRE-ERROR';
            $enforcingPcre = in_array($this->mode, ['enforce', 'temporary'], true);
            $matched[] = $pcreRuleId;
            $wouldBlock = true;
            if ($enforcingPcre) {
                $shouldChallenge = true;
                $challengeRules[] = $pcreRuleId;
            }
            $details[] = [
                'id' => $pcreRuleId,
                'name' => 'WAF pattern evaluation failed',
                'category' => 'engine',
                'severity' => 'high',
                'field' => 'evaluation',
                'action' => $enforcingPcre ? 'challenge' : 'log',
                'would_block' => true,
                'cwe' => '',
                'owasp' => 'A05:2021 Security Misconfiguration',
            ];
        }

        if (!$shouldBlock && !$shouldChallenge && count($matched) > 0 && $this->anomalyThresholdEnabled && in_array($this->mode, ['enforce', 'temporary'], true)) {
            if ($score >= $this->anomalyBlockThreshold) {
                $shouldBlock = true;
                $wouldBlock = true;
                $scoreThresholdAction = 'block';
                $blockingRules[] = 'SHIELDX-WAF-SCORE-THRESHOLD';
            } elseif ($score >= $this->anomalyChallengeThreshold) {
                $shouldChallenge = true;
                $wouldBlock = true;
                $scoreThresholdAction = 'challenge';
                $challengeRules[] = 'SHIELDX-WAF-SCORE-THRESHOLD';
            }
        }

        if ($budgetExhausted) {
            $budgetRuleId = 'SHIELDX-WAF-EVALUATION-BUDGET';
            $matched[] = $budgetRuleId;
            $wouldBlock = true;
            $enforcingBudget = in_array($this->mode, ['enforce', 'temporary'], true);
            if ($enforcingBudget) {
                $shouldBlock = true;
                $blockingRules[] = $budgetRuleId;
            }
            $details[] = [
                'id' => $budgetRuleId,
                'name' => 'WAF evaluation budget exhausted',
                'category' => 'engine',
                'severity' => 'medium',
                'field' => 'evaluation',
                'action' => $enforcingBudget ? 'block' : 'log',
                'would_block' => true,
                'reason' => $budgetExhaustedReason,
                'cwe' => '',
                'owasp' => 'A05:2021 Security Misconfiguration',
            ];
        }

        $action = $shouldBlock ? 'block' : ($shouldChallenge ? 'challenge' : 'log');

        return [
            'matched' => count($matched) > 0,
            'mode' => $this->mode(),
            'action' => $action,
            'would_block' => $wouldBlock,
            'blocking_rules' => array_values(array_unique($blockingRules)),
            'challenge_rules' => array_values(array_unique($challengeRules)),
            'engine_version' => self::ENGINE_VERSION,
            'rules' => array_values(array_unique($matched)),
            'rule_details' => $details,
            'score' => $score,
            'score_threshold_action' => $scoreThresholdAction,
            'pattern_evaluations' => $patternEvaluations,
            'budget_exhausted' => $budgetExhausted,
            'budget_exhausted_reason' => $budgetExhaustedReason,
            'budget_details' => $budgetDetails,
            'reason' => '',
            'pcre_errors' => $pcreErrors,
            'body_truncated' => isset($surfaces['body']) && self::requestBodyTruncated($request, $this->maxBodyBytes),
            'inspected_surfaces' => array_keys(array_filter($surfaces, static function (string $value): bool {
                return $value !== '';
            })),
            'analysis_time_ms' => round((self::elapsedClock() - $startedAt) * 1000, 3),
        ];
    }

    /** @param array<string,mixed> $request */
    private static function unexpectedForwardedHost(array $request): bool
    {
        if (!empty($request['trusted_proxy']) || !is_array($request['headers'] ?? null)) {
            return false;
        }
        $forwarded = $request['headers']['x-forwarded-host'] ?? '';
        if (!is_string($forwarded) || trim($forwarded) === '' || !function_exists('wp_parse_url')) {
            return false;
        }
        $own = self::ownHosts();
        // Several proxies in a row write a list: "shop.example, shop.example".
        foreach (explode(',', $forwarded) as $part) {
            $host = self::plainHost((string) wp_parse_url('https://' . trim($part), PHP_URL_HOST));
            if ($host === '' || !in_array($host, $own, true)) {
                return true;
            }
        }
        return false;
    }

    /** @return array<int,string> */
    private static function ownHosts(): array
    {
        $hosts = [];
        foreach ([function_exists('home_url') ? home_url('/') : '', function_exists('site_url') ? site_url('/') : ''] as $url) {
            if ($url !== '' && function_exists('wp_parse_url')) {
                $hosts[] = self::plainHost((string) wp_parse_url($url, PHP_URL_HOST));
            }
        }
        return array_values(array_unique(array_filter($hosts)));
    }

    /** A site answers with and without www. */
    private static function plainHost(string $host): string
    {
        return (string) preg_replace('~^www\.~', '', strtolower($host));
    }

    /** The lines that name the site. Pages of other sites in Referer or Cookie are ordinary. */
    private static function hostLines(string $headers): string
    {
        return preg_match_all('~^(?:host|x-forwarded-host|x-original-host):.*~mi', $headers, $lines) ? implode("\n", $lines[0]) : '';
    }

    private static function externalRedirects(string $query): string
    {
        if ((strpos($query, '/') === false && strpos($query, '\\') === false)
            || !preg_match('~(?:^|[?&\s])(?:redirect_to|redirect|return|return_to|returnurl|next|target|continue|dest|destination|rurl|goto|out|checkout_url)=~i', $query)) {
            return '';
        }
        $sites = self::ownHosts();
        $allowed = [];
        $query = str_replace('\\', '/', $query);
        return preg_replace_callback('~(?:^|[?&\s])(?:redirect_to|redirect|return|return_to|returnurl|next|target|continue|dest|destination|rurl|goto|out|checkout_url)=((?:https?:)?//[^/&?\s]+)~i', static function (array $match) use ($sites, &$allowed): string {
            $host = function_exists('wp_parse_url') ? strtolower((string) wp_parse_url($match[1], PHP_URL_HOST)) : '';
            if ($host === '' || strpos($match[1], '@') !== false) {
                return $match[0];
            }
            if (!isset($allowed[$host])) {
                $hosts = function_exists('apply_filters') && count($allowed) < 8
                    ? (array) apply_filters('allowed_redirect_hosts', $sites, $host) // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core filter that names the hosts a site redirects to.
                    : $sites;
                $allowed[$host] = in_array($host, $hosts, true) || in_array(self::plainHost($host), $sites, true);
            }
            return $allowed[$host] ? '' : $match[0];
        }, $query) ?? $query;
    }

    /** Before wp_magic_quotes, request values have no WordPress slashes and the user has not been initialized.
     * @return array<string,mixed>
     */
    public static function earlyRequest(WafSettings $settings): array
    {
        $uri = (string) ($_SERVER['REQUEST_URI'] ?? '');
        $type = (string) ($_SERVER['CONTENT_TYPE'] ?? '');
        $method = (string) ($_SERVER['REQUEST_METHOD'] ?? '');
        $limit = $settings->maxBodyInspectionBytes();
        $body = '';
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Determine whether PHP parsed a multipart request before application authentication.
        if (stripos($type, 'multipart/form-data') !== false && (!empty($_POST) || !empty($_FILES))) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Only metadata and text for inspection before application authentication.
            $body = self::filesMetadataToString($_FILES, $limit);
            // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Inspection only.
            self::appendParsedFields($body, $_POST, $limit, '', '', true);
            $type = '';
        } elseif (!in_array($method, ['GET', 'HEAD', 'OPTIONS'], true) || self::requestHasEntityBody($_SERVER)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Bounded raw input, never a supplied file path.
            $body = (string) file_get_contents('php://input', false, null, 0, $limit);
        }
        return [
            'uri' => $uri, 'path' => explode('?', $uri, 2)[0], 'method' => $method, 'body' => $body,
            'content_type' => $type, 'user_agent' => (string) ($_SERVER['HTTP_USER_AGENT'] ?? ''),
            'query_string' => (string) ($_SERVER['QUERY_STRING'] ?? ''), 'headers' => self::headersFromServer($_SERVER, true),
            'ip' => self::clientIpFromServer($_SERVER, $settings),
        ];
    }

    private static function bodySizeClass(int $bytes): string
    {
        foreach ([0 => 'none', 1024 => 'up to 1 KB', 16384 => 'up to 16 KB', 65536 => 'up to 64 KB', 262144 => 'up to 256 KB'] as $limit => $label) {
            if ($bytes <= $limit) {
                return $label;
            }
        }

        return 'over 256 KB';
    }

    /**
     * The kind of page only. The address itself can hold personal data.
     *
     * @param array<string,mixed> $request
     */
    private static function routeClass(array $request): string
    {
        $paths = implode("\n", self::requestPaths($request));
        foreach ([
            'admin_ajax' => '~/admin-ajax\.php~', 'admin' => '~/wp-admin(?:/|$)~m', 'rest' => '~/wp-json(?:/|$)~m',
            'login' => '~/wp-login\.php~', 'xmlrpc' => '~/xmlrpc\.php~', 'cron' => '~/wp-cron\.php~',
        ] as $name => $pattern) {
            if (preg_match($pattern, $paths) === 1) {
                return $name;
            }
        }

        return 'site';
    }

    private static function elapsedClock(): float
    {
        return function_exists('hrtime') ? hrtime(true) / 1e9 : microtime(true);
    }

    private static function processCpuSeconds(): ?float
    {
        $usage = function_exists('getrusage') ? getrusage() : false;
        if (!isset($usage['ru_utime.tv_sec'], $usage['ru_utime.tv_usec'], $usage['ru_stime.tv_sec'], $usage['ru_stime.tv_usec'])) {
            return null;
        }

        return $usage['ru_utime.tv_sec'] + $usage['ru_stime.tv_sec']
            + ($usage['ru_utime.tv_usec'] + $usage['ru_stime.tv_usec']) / 1e6;
    }

    private static function evaluationBudgetReason(float $deadline, int $patternEvaluations, float $currentTime, ?float $cpuStartedAt = null, int $patternLimit = self::MAX_PATTERN_EVALUATIONS, int $timeLimitMs = self::MAX_EVALUATION_TIME_MS): string
    {
        if ($patternEvaluations >= $patternLimit) {
            return 'pattern_limit';
        }
        if ($currentTime < $deadline) {
            return '';
        }

        // A worker can be descheduled during inspection. Only credit that time when
        // CPU accounting is available, and bound the total wait independently.
        $grace = (self::MAX_EVALUATION_WALL_MS - self::MAX_EVALUATION_TIME_MS) / 1000;
        if ($cpuStartedAt === null || $currentTime >= $deadline + $grace) {
            return 'time_limit';
        }
        $cpuNow = self::processCpuSeconds();
        if ($cpuNow === null || $cpuNow < $cpuStartedAt || $cpuNow - $cpuStartedAt >= $timeLimitMs / 1000) {
            return 'time_limit';
        }

        return '';
    }

    /**
     * Virtual patches are deliberately constrained before their patterns are
     * evaluated. Static rules omit these keys and retain their current behavior.
     *
     * @param array<string,mixed> $rule
     * @param array<string,mixed> $request
     * @param array<int,string>|null $paths Clean paths of this request, filled on first use.
     * @param array<int,string>|null $requestMethods Methods of this request, filled on first use.
     */
    private static function ruleMatchesRequestEnvelope(array $rule, array $request, ?array &$paths = null, ?array &$requestMethods = null): bool
    {
        if (in_array(($rule['id'] ?? ''), ['SX-WAF-WP-007', 'SX-WAF-WP-008'], true)) {
            if (strtoupper((string) ($request['method'] ?? '')) !== 'POST') {
                return false;
            }
            $paths = $paths ?? self::requestPaths($request);

            return array_intersect([RequestPath::adminEndpointPath('admin-ajax.php'), '/wp-admin/admin-ajax.php'], $paths) !== [];
        }

        $methods = isset($rule['methods']) && is_array($rule['methods']) ? array_map('strtoupper', array_map('strval', $rule['methods'])) : [];
        if ($methods !== []) {
            $requestMethods = $requestMethods ?? self::requestMethods($request);
            if (($rule['category'] ?? '') === 'virtual_patch') {
                // Most plugins and wp-login.php read a field from the address and from a form alike.
                $fields = self::ruleFields($rule);
                $methods = array_merge($methods, in_array('GET', $methods, true) && $fields === ['query_string'] ? ['POST'] : [], in_array('POST', $methods, true) && $fields === ['body'] ? ['GET'] : []);
            }
            if (array_intersect($requestMethods, $methods) === []) {
                return false;
            }
        }

        $prefixes = isset($rule['path_prefixes']) && is_array($rule['path_prefixes']) ? $rule['path_prefixes'] : [];
        if ($prefixes === []) {
            return true;
        }

        $paths = $paths ?? self::requestPaths($request);
        foreach ($prefixes as $prefix) {
            $prefix = strtolower((string) $prefix);
            foreach ($paths as $path) {
                if ($prefix !== '' && strncmp($path, $prefix, strlen($prefix)) === 0) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * The methods that WordPress can use for this request. The REST API lets "_method" in the address or a header
     * replace the real method, and answers HEAD like GET.
     *
     * @param array<string,mixed> $request
     * @return array<int,string>
     */
    private static function requestMethods(array $request): array
    {
        $headers = isset($request['headers']) && is_array($request['headers']) ? array_change_key_case($request['headers']) : [];
        $query = (string) ($request['query_string'] ?? '');
        $fields = [];
        @parse_str($query !== '' ? $query : (string) (explode('?', (string) ($request['uri'] ?? ''), 2)[1] ?? ''), $fields); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Too many fields only cause a warning; the parsed fields are still used.
        $methods = [];
        $batched = array_map(static function (array $part) {
            return $part['method'] ?? 'POST';
        }, self::batchedRequests($request, self::ownPaths($request)));
        foreach (array_merge([$request['method'] ?? '', $fields['_method'] ?? '', $headers['x-http-method-override'] ?? ''], $batched) as $method) {
            $method = is_string($method) ? strtoupper(trim($method)) : '';
            $methods[] = $method;
            if ($method === 'HEAD') {
                $methods[] = 'GET';
            }
        }

        return $methods;
    }

    /**
     * Every path that WordPress can use for this request, in one clean lower-case form, also those inside a batch.
     *
     * @param array<string,mixed> $request
     * @return array<int,string>
     */
    private static function requestPaths(array $request): array
    {
        $paths = self::ownPaths($request);
        foreach (self::batchedRequests($request, $paths) as $part) {
            $address = is_string($part['path'] ?? null) ? $part['path'] : '';
            // WordPress removes a host in front of the path.
            $parsed = function_exists('wp_parse_url') ? wp_parse_url($address, PHP_URL_PATH) : null;
            foreach ([explode('?', $address, 2)[0], is_string($parsed) ? $parsed : ''] as $route) {
                array_push($paths, ...self::routePaths($route));
            }
        }

        return array_values(array_unique($paths));
    }

    /**
     * The requests inside one REST batch request: /batch/v1 of WordPress and /wc/store/v1/batch of WooCommerce. WordPress
     * accepts the list as JSON, as form fields and in the address.
     *
     * @param array<string,mixed> $request
     * @param array<int,string> $paths
     * @return array<int,array<string,mixed>>
     */
    private static function batchedRequests(array $request, array $paths): array
    {
        if ((preg_grep('~\A/wp-json/(?:.*/)?batch(?:/v\d+)?/?\z~s', $paths) ?: []) === []) {
            return [];
        }
        $body = (string) ($request['body'] ?? '');
        $fields = [];
        foreach ([(string) ($request['query_string'] ?? ''), $body] as $text) {
            $parsed = [];
            @parse_str($text, $parsed); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Too many fields only cause a warning; the parsed fields are still used.
            $fields[] = $parsed;
        }
        $fields[] = $request['posted_fields'] ?? [];
        $fields[] = Json::decodeArrayRaw($body, 0) ?? [];
        $parts = [];
        foreach ($fields as $source) {
            foreach (is_array($source['requests'] ?? null) ? $source['requests'] : [] as $part) {
                if (is_array($part)) {
                    $parts[] = $part;
                }
            }
        }

        return $parts;
    }

    /** @return array<int,string> */
    private static function routePaths(string $route): array
    {
        // WordPress uses the route as it is, so ".." can also be an ordinary value in it.
        return $route === '' ? [] : ['/wp-json/' . ltrim(strtolower($route), '/'), '/wp-json' . RequestPath::clean('/' . $route)];
    }

    /**
     * The paths of the request itself. WordPress also accepts a REST route in the "rest_route" field of the address or of
     * a posted form, on any front page.
     *
     * @param array<string,mixed> $request
     * @return array<int,string>
     */
    private static function ownPaths(array $request): array
    {
        $path = (string) ($request['path'] ?? '');
        $uri = (string) ($request['uri'] ?? '');
        $paths = [strtolower($path)];
        // A parsed path loses the first part of an address such as //wp-admin/admin-ajax.php, so read the address itself.
        $paths = array_merge($paths, RequestPath::scriptPaths($uri !== '' ? $uri : $path, (string) ($request['script'] ?? '')));

        $query = (string) ($request['query_string'] ?? '');
        $fields = [$query !== '' ? $query : (string) (explode('?', $uri, 2)[1] ?? '')];
        $routes = [$request['posted_rest_route'] ?? null];
        if (stripos((string) ($request['content_type'] ?? ''), 'application/x-www-form-urlencoded') !== false) {
            $fields[] = (string) ($request['body'] ?? '');
        }
        foreach ($fields as $text) {
            // The name can be encoded or written as "rest.route". Most requests do not contain it at all.
            if (preg_match('~rest|%~i', $text) === 1) {
                $parsed = [];
                @parse_str($text, $parsed); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Too many fields only cause a warning; the parsed fields are still used.
                $routes[] = $parsed['rest_route'] ?? null;
            }
        }
        foreach ($routes as $route) {
            if (is_string($route)) {
                array_push($paths, ...self::routePaths($route));
            }
        }

        return array_values(array_unique($paths));
    }

    /**
     * What a virtual patch is written for: the fields of the address and the form in one text, with names as PHP reads
     * them. "&" separates fields only. An XML-RPC request gives its text without CDATA marks and comments.
     *
     * @param array<string,mixed> $request
     * @param array<int,string> $names The fields that a patch for an address reads; empty when that is not known.
     * @return array<int,string>
     */
    private static function virtualPatchCopies(array $request, string $field, bool $isOtherMethod, int $limit, array $names): array
    {
        [$query, $posted] = self::requestFields($request, false);
        // A plugin can read either place, so a harmless field in one must not hide the field with the same name in the other.
        $merged = [array_merge($query, $posted)];
        if (array_intersect_key($query, $posted) !== array_intersect_key($posted, $query)) {
            $merged[] = array_merge($posted, $query);
        }
        $copies = [];
        $address = (string) ($request['query_string'] ?? '');
        $body = (string) ($request['body'] ?? '');
        // A signed pattern can need much time for a long text, so cut every value and the whole form. A patch for an address
        // gets its own fields only: such a pattern is too slow for a whole checkout form.
        if ($field === 'body') {
            foreach ($merged as $fields) {
                $copies[] = self::fieldText($fields, min($limit, 16384), 4096);
            }
        } elseif ($names !== []) {
            foreach ($isOtherMethod ? $merged : [$query] as $fields) {
                $copies[] = self::fieldText(array_intersect_key($fields, array_flip($names)), $limit, $isOtherMethod ? 1024 : $limit);
            }
        } elseif (!$isOtherMethod) {
            $copies[] = self::fieldText($query, $limit, $limit);
        }
        if ($field === 'body' && strpos($body, '<methodName') !== false) {
            $xml = (string) preg_replace('~<!\[CDATA\[|\]\]>|<!--(?:.*?-->|.*+)|<\?(?:.*?\?>|.*+)~s', '', $body);
            $xml = (string) preg_replace('~<value\s*+>([^<]++)</value\s*+>~', '<value><string>$1</string></value>', $xml);
            $copies[] = self::truncate(html_entity_decode($xml, ENT_QUOTES | ENT_HTML5, 'UTF-8'), $limit);
        }
        // Most requests give the same text again.
        $text = $field === 'body' ? $body : $address;

        return array_values(array_diff(array_unique($copies), $isOtherMethod ? [''] : ['', $text, urldecode($text)]));
    }

    /**
     * The names in "(?:^|&)name=" of a signed pattern. Empty when the pattern also accepts names that are not fixed.
     *
     * @param array<int,string> $patterns
     * @return array<int,string>
     */
    private static function patchFieldNames(array $patterns): array
    {
        $text = implode("\n", $patterns);
        preg_match_all('~&\)([a-z]\w*)~i', $text, $found);

        return substr_count($text, '&)') === count($found[1]) ? array_values(array_unique($found[1])) : [];
    }

    /** @param array<string|int,mixed> $fields */
    private static function fieldText(array $fields, int $limit, int $valueLimit): string
    {
        $parts = [];
        self::addFieldParts($parts, $fields, $valueLimit);
        $text = implode('&', $parts);
        if (strlen($text) > $limit) {
            // Filler must not push out what a patch looks for.
            $byLength = static function (string $a, string $b): int {
                return strlen($a) <=> strlen($b);
            };
            $first = preg_grep(self::PATCH_SIGN, $parts) ?: [];
            $rest = array_diff_key($parts, $first);
            usort($first, $byLength);
            usort($rest, $byLength);
            $text = implode('&', array_merge($first, $rest));
        }

        return self::truncate($text, $limit);
    }

    /**
     * @param array<int,string> $parts
     * @param array<string|int,mixed> $fields
     */
    private static function addFieldParts(array &$parts, array $fields, int $valueLimit, string $prefix = '', bool $nested = true): void
    {
        foreach ($fields as $name => $value) {
            $name = $prefix === '' ? (string) $name : $prefix . '[' . (is_int($name) ? '' : $name) . ']';
            if (is_array($value)) {
                self::addFieldParts($parts, $value, $valueLimit, $name, $nested);
                continue;
            }
            $value = is_scalar($value) ? (string) $value : '';
            // Some forms send all their fields as one encoded text: data=name%3DAnna%26email%3D...
            if ($nested && preg_match('~\A[\w.%\[\]-]{1,200}=[^\s<>"]*\z~', $value) === 1) {
                self::addFieldParts($parts, self::parseUrlEncodedBody($value), $valueLimit, '', false);
            }
            if (strlen($value) > $valueLimit) {
                $start = preg_match(self::PATCH_SIGN, $value, $sign, PREG_OFFSET_CAPTURE) === 1 ? max(0, $sign[0][1] - intdiv($valueLimit, 2)) : 0;
                $value = substr($value, $start, $valueLimit);
            }
            $parts[] = strtr($name, ['&' => '%26', '=' => '%3D']) . '=' . str_replace('&', '%26', $value);
        }
    }

    /**
     * The fields of the address, of the form and of a JSON body, without the slashes that WordPress adds.
     *
     * @param array<string,mixed> $request
     * @return array{0:array<string|int,mixed>,1:array<string|int,mixed>,2:array<string|int,mixed>}
     */
    private static function requestFields(array $request, bool $withJson = true): array
    {
        $query = (string) ($request['query_string'] ?? '');
        $body = (string) ($request['body'] ?? '');
        $posted = isset($request['posted_fields']) && is_array($request['posted_fields']) ? $request['posted_fields'] : [];
        if ($posted !== []) {
            array_walk_recursive($posted, static function (&$value): void {
                $value = is_scalar($value) ? self::inspectionText((string) $value) : '';
            });
        } elseif (self::mediaType((string) ($request['content_type'] ?? '')) === 'application/x-www-form-urlencoded') {
            $posted = self::parseUrlEncodedBody($body);
        }
        $json = $withJson && preg_match('~\A\s*[{\[]~', $body) === 1 ? Json::decodeArrayRaw($body, 0) : null;

        return [self::parseUrlEncodedBody($query !== '' ? $query : (string) (explode('?', (string) ($request['uri'] ?? ''), 2)[1] ?? '')), $posted, $json ?? []];
    }

    /**
     * Every value that is one single word in a field that can open a file, on a line of its own, as the site reads it. In any
     * other field, "wp-config.php" is an ordinary answer, tag, title or chat message.
     *
     * @param array<string,mixed> $request
     * @return array<int,string>
     */
    private static function fieldValues(array $request, int $limit): array
    {
        $headers = isset($request['headers']) && is_array($request['headers']) ? array_change_key_case($request['headers']) : [];
        $cookie = is_scalar($headers['cookie'] ?? null) ? (string) $headers['cookie'] : '';
        $values = [];
        foreach (array_merge(self::requestFields($request), [self::parseUrlEncodedBody(strtr($cookie, ['&' => '%26', ';' => '&']))]) as $fields) {
            self::addFieldValues($values, $fields, $limit);
        }
        // In the text of a whole form, "name=a b=c.php" can also be two fields on one line, so rule SX-WAF-CRS-011 stops at the
        // second "=" there. Here the borders of the value are known.
        foreach (array_slice(self::requestFields($request, false), 0, 2) as $fields) {
            foreach ($fields as $name => $value) {
                if (is_string($value) && strpos($value, '=') !== false && preg_match('~\b(?:file)?name\z~i', (string) $name) === 1) {
                    $values[] = 'filename="' . str_replace('"', "'", substr($value, 0, min(1024, strcspn($value, "\r\n")))) . '"';
                }
            }
        }

        return $values;
    }

    /**
     * @param array<int,string> $values
     * @param array<string|int,mixed> $fields
     */
    private static function addFieldValues(array &$values, array $fields, int $limit, string $parent = '', bool $isRecord = false, bool $nested = true): void
    {
        foreach ($fields as $name => $value) {
            if (is_array($value)) {
                self::addFieldValues($values, $value, $limit, (string) $name, is_int($name), $nested);
                continue;
            }
            $value = is_string($value) ? trim($value) : '';
            if ($nested && preg_match('~\A[{\[]~', $value) === 1) {
                self::addFieldValues($values, Json::decodeArrayRaw($value, $limit, 16) ?? [], $limit, (string) $name, false, false);
            } elseif (!$isRecord && $value !== '' && strlen($value) <= 4096 && preg_match(self::FILE_FIELD, is_int($name) ? $parent : $name) === 1 && preg_match('~\s~', $value) !== 1) {
                // A list of records only reports names, such as the files that a deployment changed.
                $values[] = $value;
            }
        }
    }

    /**
     * Shop filters and forms use field names such as "onsale". Look again with every field name marked by "&".
     * The mark takes space, so allow twice the length and never cut text that the first look could see.
     * When the time for this request is used up, the first result stands.
     *
     * @param array<string,mixed> $request
     */
    private static function onlyPlainFieldNames(array $request, string $field, int $limit, callable $isLate): bool
    {
        if ($field === 'query_string') {
            $request['query_string'] = '&' . (string) ($request['query_string'] ?? '');
        } elseif ($field === 'body') {
            if (isset($request['body_marked_fields'])) {
                $request['body'] = $request['body_marked_fields'];
            } elseif (empty(array_intersect(['parsed_form', 'upload_metadata'], (array) ($request['body_sources'] ?? [])))
                && self::mediaType((string) ($request['content_type'] ?? '')) === 'application/x-www-form-urlencoded') {
                $request['body'] = '&' . (string) ($request['body'] ?? '');
            }
        } elseif ($field === 'headers' && is_array($request['headers'] ?? null)) {
            foreach ($request['headers'] as $name => $value) {
                if (is_scalar($value) && strtolower((string) $name) === 'cookie') {
                    $request['headers'][$name] = '&' . str_replace('; ', ';&', self::truncate((string) $value, self::MAX_HEADER_VALUE_BYTES));
                }
            }
        }

        foreach (self::buildInspectionSurfaces($request, 2 * $limit + 2, [$field], 2 * self::MAX_HEADER_VALUE_BYTES, $isLate)[1][$field] ?? [] as $value) {
            if ($isLate()) {
                return false;
            }
            $result = self::safePregMatch(self::patternWithPcreLimits(self::EVENT_ATTRIBUTE), $value);
            if ($result['matched'] || $result['error'] !== '') {
                return false;
            }
        }

        return !$isLate();
    }

    /**
     * All decoded copies of a field, without the values that isPlainText() proves harmless for this kind of pattern. The
     * proof needs the complete value that WordPress receives, so without known field borders the result is null.
     *
     * @param array<string,mixed> $request
     * @return array<int,string>|null
     */
    private static function copiesWithoutPlainText(string $kind, string $field, array $request, int $limit): ?array
    {
        if (in_array($kind, ['sql', 'field', 'backticks', 'substitution'], true)) {
            return self::copiesOfFields($kind, $field, $request, $limit);
        }
        if ($field === 'path' || ($field === 'headers' && $kind !== 'script')) {
            return null;
        }
        if ($field === 'headers') {
            // The page after a search sends the address of that search, and some shops keep the search in a cookie.
            $pairs = ['referer' => '~(?<=[?&])([\w.-]++=)([^&\#]++)~', 'cookie' => '~((?:^|;)\s*+[^=;]++=)([^;]++)~'];
            foreach (is_array($request['headers'] ?? null) ? $request['headers'] : [] as $name => $value) {
                $pair = $pairs[strtolower((string) $name)] ?? '';
                if (is_string($value) && $pair !== '') {
                    $request['headers'][$name] = (string) preg_replace_callback($pair, static function (array $matches) use ($kind, $limit): string {
                        return self::isPlainText($kind, urldecode($matches[2]), $limit) ? $matches[1] : $matches[0];
                    }, $value);
                }
            }

            return self::buildInspectionSurfaces($request, $limit, ['headers'])[1]['headers'] ?? [];
        }
        $text = (string) ($request[$field] ?? '');
        $type = (string) ($request['content_type'] ?? '');
        if ($field === 'body' && !empty($request['posted_fields']) && is_array($request['posted_fields'])) {
            $fields = $request['posted_fields'];
            array_walk_recursive($fields, static function (&$value) use ($kind, $limit): void {
                if (is_string($value) && self::isPlainText($kind, self::inspectionText(self::truncate($value, 2 * $limit)), $limit)) {
                    $value = '';
                }
            });
            $text = (string) ($request['upload_text'] ?? '') . "\n";
            self::appendParsedFields($text, $fields, strlen($text) + $limit);
        } else {
            $isJson = $field === 'body' && preg_match('~json|urlencoded~i', $type) === 1 && Json::decodeArrayRaw($text, 0) !== null;
            $form = self::formText($field, $request, $isJson);
            if (!$isJson && $form === null) {
                return null;
            }
            // In valid JSON, every quote outside a text starts one.
            $text = !$isJson ? '' : preg_replace_callback('~"(?:[^"\\\\]++|\\\\.)*+"~s', static function (array $matches) use ($kind, $limit): string {
                return self::isPlainText($kind, (string) (Json::decodeArrayRaw('[' . $matches[0] . ']', 0)[0] ?? $matches[0]), $limit) ? '""' : $matches[0];
            }, $text);
            $form = preg_replace_callback('~=([^&]++)~', static function (array $matches) use ($kind, $limit): string {
                return self::isPlainText($kind, urldecode($matches[1]), $limit) ? '=' : $matches[0];
            }, (string) $form);
            if (!is_string($text) || !is_string($form)) {
                return null;
            }
            if ($field === 'query_string') {
                return self::packCopies(self::contentRepresentations($form, $limit), $limit, self::copyGlue($field));
            }

            return array_merge(self::contentRepresentations($text, 2 * $limit), self::contentRepresentations($form, 2 * $limit));
        }

        return self::contentRepresentations($text, 2 * $limit);
    }

    /**
     * The part of the address or body that PHP reads as form fields, or null when it reads none. PHP does so for a form type
     * even when the text is valid JSON: ["a&id=1&b"] has a field "id". The name of the first field then starts with a
     * bracket, and no plugin asks for it.
     *
     * @param array<string,mixed> $request
     */
    private static function formText(string $field, array $request, bool $isJson): ?string
    {
        $text = (string) ($request[$field] ?? '');
        if ($field === 'query_string') {
            return $text;
        }
        if (self::mediaType((string) ($request['content_type'] ?? '')) !== 'application/x-www-form-urlencoded' || ($request['body_sources'] ?? ['raw_body']) !== ['raw_body']) {
            return null;
        }

        return $isJson ? (string) strstr($text, '&') : $text;
    }

    /**
     * The names and values of all fields, without the ones that isPlainCopy() proves harmless. Otherwise "2 or 3" in one field
     * and the color "#fff" in the next one would look like a condition with a comment, and "l`Eglise" in two fields like a
     * command. SQL patterns read all of them in one text, each on its own line. The result is null as above.
     *
     * Cookies count one by one too: PHP ends a value at ";", and a server that receives several cookie headers joins them with
     * "; ". So two cookies never become one value.
     *
     * @param array<string,mixed> $request
     * @return array<int,string>|null
     */
    private static function copiesOfFields(string $kind, string $field, array $request, int $limit): ?array
    {
        $isSql = in_array($kind, ['sql', 'field'], true);
        $copies = [];
        $depth = 0;
        if ($field === 'headers') {
            if (!$isSql) {
                return null;
            }
            [$fields, $copies] = self::headerFields($request, $limit);
        } elseif ($field === 'path') {
            if ($kind !== 'sql') {
                return null;
            }
            $fields = [];
            $copies = self::pathCopies((string) ($request['path'] ?? explode('?', (string) ($request['uri'] ?? ''), 2)[0]), $limit);
        } else {
            $text = (string) ($request[$field] ?? '');
            $type = self::mediaType((string) ($request['content_type'] ?? ''));
            $isPosted = $field === 'body' && !empty($request['posted_fields']) && is_array($request['posted_fields']);
            $json = !$isPosted && $field === 'body' && preg_match('~json|urlencoded~', $type) === 1 ? Json::decodeArrayRaw($text, 0) : null;
            if ($isPosted) {
                $fields = $request['posted_fields'];
                array_walk_recursive($fields, static function (&$value): void {
                    $value = is_string($value) ? self::inspectionText($value) : '';
                });
                $fields = [$fields, (string) ($request['upload_text'] ?? '')];
            } elseif ($field === 'body' && preg_match('~[/+]xml\z~', $type) === 1) {
                $fields = self::xmlFields($text);
            } else {
                $form = self::formText($field, $request, $json !== null);
                $fields = $json === null && $form === null ? null : [$json ?? [], self::formFields((string) $form)];
            }
            if ($fields === null) {
                return null;
            }
        }

        $collect = static function ($value, int $depth) use (&$collect, &$copies, $kind, $isSql, $limit, $field): void {
            if (is_array($value)) {
                foreach ($value as $name => $item) {
                    $collect(is_string($name) ? $name : '', 3);
                    $collect($item, $depth);
                }
                return;
            }
            // A short text without a quote, another sign or one of these words cannot match.
            if (!is_string($value) || preg_match($isSql ? '~\A(?!.*(?:' . self::SQL_KEYWORD . '))[\w\s.,:\#/-]{0,15}\z~is' : '~\A[\w\s.,:/-]*+\z~', $value) === 1) {
                return;
            }
            // Page builders send a whole page as JSON in one field, and a checkout sends a whole form in one. With a single quote,
            // JSON could still end a text in a query.
            $nested = null;
            if ($depth < 3 && preg_match('~\A\s*[\[{]~', $value) === 1 && (strpos($value, "'") === false || self::breaksEveryQuery((string) preg_replace('~\\\\(?:u[\da-f]{4}|["\\\\/bfnrt])~i', ' ', $value), "'"))) {
                $nested = Json::decodeArrayRaw($value, 0);
            } elseif ($depth < 3 && preg_match(self::NESTED_FORM, $value) === 1) {
                $nested = self::formFields($value);
            }
            if ($nested !== null) {
                $collect($nested, $depth + 1);
                return;
            }
            $all = self::contentRepresentations($value, 2 * $limit);
            $attacks = array_filter($all, static function (string $copy) use ($kind, $field): bool {
                return !self::isPlainCopy($kind, $copy, $field === 'body');
            });
            // One copy has all lines in one, so that a comment seems to hide the later lines. It counts only together with the others.
            array_push($copies, ...array_values($isSql && strpbrk(implode('', $attacks), "\r\n") !== false ? $all : $attacks));
        };
        $collect($fields, $depth);

        return $isSql ? [implode("\n&", $copies)] : ($copies ?: ['']);
    }

    /**
     * The names and values of a form, also when it has more fields than PHP accepts.
     *
     * @return array<int,string>
     */
    private static function formFields(string $form): array
    {
        preg_match_all('~(?:^|&)([^&=]*+)=?([^&]*+)~', $form, $matches);

        return array_map('urldecode', array_merge($matches[1], $matches[2]));
    }

    /**
     * The cookies and the parts of every header that holds an address, such as the previous page after a search. The second
     * list has all other headers.
     *
     * @param array<string,mixed> $request
     * @return array{0:array<int,mixed>,1:array<int,string>}
     */
    private static function headerFields(array $request, int $limit): array
    {
        $fields = [];
        $joined = [];
        foreach (is_array($request['headers'] ?? null) ? $request['headers'] : [] as $name => $value) {
            $isCookie = strtolower((string) $name) === 'cookie';
            if (!is_scalar($value) || (!$isCookie && preg_match('~\A(?:https?:/)?/[^\s?\#]*\?~i', (string) $value) !== 1)) {
                continue;
            }
            unset($request['headers'][$name]);
            $value = self::truncate((string) $value, self::MAX_HEADER_VALUE_BYTES);
            // A statistics plugin can store the whole header in single quotes. There a quote in one cookie and a comment in
            // another one work together, but only when both are sent without encoding.
            if (preg_match('~\'(?:[^;&]*[\'")\d])?\s+(?:or|and|union|select)\b~i', $value) === 1) {
                $joined[] = $name . ': ' . $value;
            }
            if ($isCookie) {
                // Cookies store lists such as "1||1".
                $value = (string) preg_replace('~(?<==)\d+(?:\|\||%7C%7C)\d+(?=\s*(?:;|\z))~i', '', $value);
                $fields[] = self::formFields(strtr($value, ['&' => '%26', ';' => '&']));
            } else {
                [$path, $query] = explode('?', $value, 2);
                $fields[] = self::formFields(strtr($query, ['#' => '&']));
                array_push($joined, ...self::pathCopies($path, $limit));
            }
        }

        return [$fields, array_merge(self::buildInspectionSurfaces($request, $limit, ['headers'])[1]['headers'] ?? [], $joined)];
    }

    /**
     * The copies of the path, or nothing when each of its parts is an ordinary text. A plugin can read one part alone.
     *
     * @return array<int,string>
     */
    private static function pathCopies(string $path, int $limit): array
    {
        foreach (explode('/', $path) as $part) {
            foreach (preg_match('~\A[\w.%:-]*+\z~', $part) === 1 && strpos($part, '%') === false ? [] : self::contentRepresentations($part, $limit) as $copy) {
                if (!self::isPlainCopy('sql', $copy)) {
                    return self::contentRepresentations($path, $limit);
                }
            }
        }

        return [];
    }

    /**
     * The texts and tags of an XML body. Null when it defines names of its own, which could hide a quote, or is no XML.
     *
     * @return array<int,string>|null
     */
    private static function xmlFields(string $xml): ?array
    {
        if (preg_match('~<!(?:DOCTYPE|ENTITY)~i', $xml) === 1 || preg_match_all('~<!\[CDATA\[(.*?)\]\]>|(<[^<>]*+>)|([^<]++)~s', $xml, $matches) < 1 || implode('', $matches[0]) !== $xml) {
            return null;
        }

        return array_merge($matches[1], $matches[2], array_map(static function (string $text): string {
            return html_entity_decode($text, ENT_QUOTES | ENT_XML1, 'UTF-8');
        }, $matches[3]));
    }

    /** True when one decoded copy of a value is ordinary text for this kind of pattern. */
    private static function isPlainCopy(string $kind, string $copy, bool $isBody = false): bool
    {
        if ($kind === 'field') {
            return false;
        }
        if ($kind === 'sql') {
            return preg_match('~' . self::SQL_KEYWORD . '~i', $copy) === 0 || self::breaksEveryQuery($copy, " '\"`", $isBody);
        }
        if (preg_match('~~u', $copy) !== 1) {
            return false;
        }
        if ($kind === 'substitution') {
            preg_match_all('~\$\(([^)]*+)\)~', $copy, $matches);

            return array_filter($matches[1], [self::class, 'isNoCommand']) === $matches[1];
        }

        // "the `Save` button": SQL refuses three names in a row, and a shell finds no program with the name of the label.
        $copy = (string) preg_replace('~(?<!\w)(?!(?i:' . self::sqlWords() . ')\b)\p{L}++[ ]`' . self::PLAIN_LABEL . '`(?=[ ](?:page|(?!(?i:' . self::sqlWords() . ')\b)\p{L}++)(?!\w))~u', '', $copy);
        $parts = explode('`', $copy);
        for ($i = 1, $last = count($parts) - 1; $i < $last; $i++) {
            // In a query, backticks hold the name of a field, but no such name starts with a digit or has one of these signs.
            if (!(preg_match('~\A\d|[!@\#%^,+:]~', $parts[$i]) === 1 && self::isNoCommand($parts[$i])) && !self::isBetweenApostrophes($parts[$i - 1], $parts[$i], $parts[$i + 1])) {
                return false;
            }
        }

        return true;
    }

    /**
     * True for the inner part of a password such as "aB$(k9)x!". It is one word with a digit, or with a sign that the name of
     * no program has. "$(Settings)" and "$(Get-ChildItem)" can be commands.
     */
    private static function isNoCommand(string $text): bool
    {
        foreach (preg_split('~[;|&]++~', trim($text, ';|&')) ?: [$text] as $word) {
            if (preg_match('~\A(?=.*[\d!@\#%^,+:])[\w!@\#%^,+:-]++\z~', $word) !== 1 || preg_match('~\A' . self::PROGRAM . '\z~i', (string) preg_replace('~[^A-Za-z\d]~', '', $word)) === 1) {
                return false;
            }
        }

        return true;
    }

    /**
     * True when a backtick stands for an apostrophe before and after this text: "don`t ring, I`m asleep", "O`Brien and O`Hara",
     * "l`eau d`Evian". As a command it would start with "t", with a name, or after one of the short words before an apostrophe.
     */
    private static function isBetweenApostrophes(string $before, string $text, string $after): bool
    {
        // Feet and inches: "5`4 tall, 6`1" and "12` x 14`".
        if (preg_match('~\d\z~', $before) === 1 && preg_match('~\A(?:\d{1,2}(?![\p{L}\p{N}_])[\p{L}\p{N} ,]*?(?<![\p{L}\p{N}_])|\s?x\s?)\d{1,3}\z~u', $text) === 1) {
            return true;
        }

        return preg_match('~\p{L}\z~u', $before) === 1 && preg_match('~\A\p{L}~u', $after) === 1
            && preg_match('~\A(?!.*(?:^|\s)-\w)(?!.*(?:/\D|\D/|\.\p{L}|\d\.\d+\.))\p{L}++(?:(?!["\'\p{N}])[\p{L}\p{M}\p{N}\s.,:!?()\'"&/-]*+(?<=\p{L}))?\z~su', $text) === 1
            // Every new line and every part after "&" is a command of its own.
            && preg_match('~&&|[\r\n&]\s*+(?!\p{Lu}\p{L}*+(?!["\'\p{L}])|' . self::AFTER_APOSTROPHE . '(?![\p{L}\p{N}_"\'-]))~u', $text) === 0
            && preg_match('~(?:^|[\r\n(&])\s*' . self::PROGRAM . '(?![\p{L}\p{N}_])~iu', $text) === 0
            && (preg_match('~\A(?:(?:s|t|m|d|re|ve|ll|am|i|n)(?![\p{L}\p{N}_-])|\p{Lu})~u', $text) === 1
                // French and Italian drop a vowel only before another one or "h", and few programs start with these.
                || (preg_match('~(?<![\p{L}\p{N}_])(?:[cdjlmnst]|(?:jus|lors|puis|quel)?qu)\z~iu', $before) === 1 && preg_match('~\A[aeiouyh\x{e0}-\x{ff}\x{153}]~iu', $text) === 1
                    && preg_match('~\A' . self::VOWEL_PROGRAM . '(?!\p{L})~iu', $text) === 0));
    }

    /** Some patterns also match ordinary text. True when one simple fact proves that the whole value is not such an attack. */
    private static function isPlainText(string $kind, string $value, int $limit): bool
    {
        foreach (self::contentRepresentations($value, $limit) as $copy) {
            if ($kind === 'chain') {
                // Only words, numbers, "name=5" and single separators, and no part starts with a listed command. "cat" without a file name repeats
                // its input, "; id=7" sets a variable, and "id like a refund" asks for users with these names.
                $isPlain = preg_match('~\A(?:[\p{L}\p{M}\d \t\r\n.,:;!?-]|=(?=[0-9]++ *(?:;|\z))|\|(?!\s*\|))*+\z~u', $copy) === 1
                    && preg_match('~(?:\A|(?!;\s*id=[0-9]++\s*(?:;|\z))[;|\r\n])\s*(?!cat\s*(?:[;|]|\z)|id[ ](?:like|love|need|want|prefer)[ ](?:an?|the|to|some|my|your)[ ][\p{L}\d .,!?]++(?:[;|\r\n]|\z))' . self::CHAINED_COMMAND . '~iu', $copy) === 0;
            } else {
                // At the end of the value one name with a capital letter, as in "JavaScript: Basics", only reads a variable.
                $isPlain = preg_match('~' . self::SCRIPT_URL . '(?!' . self::SCRIPT_TITLE . '|[ ]*+(?=[A-Z\x80-\xff])(?-i:[A-Z]|[\x80-\xff])' . self::TITLE_LETTER . '*+(?:[ ]&[ ](?-i:[A-Z])' . self::TITLE_LETTER . '++)?[.!?]?\z)~i', $copy) === 0;
            }
            if (!$isPlain) {
                return false;
            }
        }

        return true;
    }

    /**
     * True when no database can run a query that holds this text. A value can stand in a query without quotes, or in one of the
     * quotes. Without quotes "Size 38 or 40 for shoe #12" starts with a name and a number, which is an error in every query, and
     * inside quotes it stays a text. "1 or 2 -- x" and "x' or 'a'='a'#" are complete, so they are no ordinary text.
     */
    private static function breaksEveryQuery(string $text, string $quotes = " '\"`", bool $isBody = false): bool
    {
        // Editors send an article in the body only.
        $isArticle = $isBody && preg_match('~\A\s*<[a-z!]~i', $text) === 1;
        // A comment between words, a variable and XOR are never in an ordinary text. An article can name "@shop".
        if (preg_match('~\A[^\\\\\x00-\x08\x0e-\x1f\x7f]*+\z~u', $text) !== 1 || preg_match('~/\*(?!\s)|(?<!\s)\*/|(?<![\w.])@' . ($isArticle ? '(?=[@\x60"\'])' : '') . '|\bxor\b~i', $text) === 1
            // "Room 5 or id=5" compares a field that exists.
            || (!$isArticle && preg_match('~\b(?:and|or)\s++' . self::sqlWords() . '\s*+[=<>]~i', $text) === 1)) {
            return false;
        }
        // A bracket that this text did not open, and then a condition: "x) or 5".
        $open = 0;
        preg_match_all('~\(|\)(\s*+(?:and|or)\b)?~i', $text, $brackets, PREG_SET_ORDER);
        foreach ($brackets as $bracket) {
            $open += $bracket[0] === '(' ? 1 : -1;
            if ($open < 0 && isset($bracket[1])) {
                return false;
            }
            $open = max(0, $open);
        }
        // On an old latin1 connection, MySQL reads the last byte of letters such as "à" as a space. WordPress removes tags from a
        // text, with or without the text of a script. Every reading must be an error.
        $readings = [$text];
        if (strpos($text, '<') !== false) {
            $readings[] = (string) preg_replace('~<[^>]*+>?~', '', $text);
            // The same when only complete tags count, and "5 < 6" stays.
            $readings[] = (string) preg_replace('~<[a-z/!][^<>]*+>~i', '', $text);
            // Without an end for one of them, no later one has an end either.
            $readings[] = (string) preg_replace(['~<script\b(?:.*?</script>|(*COMMIT)(*FAIL))~is', '~<style\b(?:.*?</style>|(*COMMIT)(*FAIL))~is', '~<[^>]*+>?~'], '', $text);
        }
        if (strpos($text, '%0') !== false) {
            // A program can decode the text once more.
            $readings[] = (string) preg_replace('~%0[9-d]~i', "\n", $text);
        }
        // A program can also have marked the apostrophe of "it's" as a part of the text, but not a later quote.
        foreach (strpos($text, "'") === false ? [] : $readings as $reading) {
            $readings[] = (string) preg_replace('~(?<=\p{L})\'(?=\p{L})~u', '', $reading);
        }
        foreach ($readings as $reading) {
            if (strpos($reading, "\xA0") !== false) {
                $readings[] = str_replace("\xA0", ' ', $reading);
            }
        }
        foreach (array_unique($readings) as $reading) {
            foreach (str_split($quotes) as $quote) {
                // Without a second quote, all of it stays a text.
                if ($quote === ' ' && $isArticle && self::isArticleText($reading)) {
                    continue;
                }
                if (($quote === ' ' || strpos($reading, $quote) !== false) && !self::breaksQuery($reading, $quote)) {
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * True for the words of an article that starts with a tag, such as "<p>2024 and beyond -- our plans</p>". Without its tags it
     * could be the condition "1 or 2 -- x", but not one that calls a function or compares anything after AND or OR. No later line
     * continues it.
     */
    private static function isArticleText(string $text): bool
    {
        if (preg_match('~\bdrop\W+(?:temporary\W+)?table\b|\(\s*select\b~i', $text) === 1
            || preg_match('~\A((?:[^;|&\\\\\x60@(\#-]++|-(?!-)|;(?=\s)|\|(?!\|)|@(?![@\x60"\'])|&(?:\#?\w{2,8};|(?!&))|(?<!\w)\()*+)(?:\z|(?:--|\#)(?!\s*+(?:-|\z))[^\r\n]*+\s*+)~iu', $text, $match) !== 1
            || preg_match('~\b(?:and|x?or)\b.*[=<>]~is', $match[1]) === 1
            || (preg_match('~"|(?<!\p{L})\'|\'(?!\p{L})~u', $match[1]) === 1 && preg_match('~[=<>]|\b(?:r?like|regexp|between|sounds|in|is|binary)\b~i', $match[1]) === 1)) {
            return false;
        }
        $later = substr($text, strlen($match[0]));

        return $later === '' || (preg_match('~(?:[,(+*/%&^|\~!=<>-]|\b(?:x?or|and|not|r?like|regexp|between|is|in|div|mod|binary|date|time|timestamp|interval|all|any|exists|distinct))\s*\z~i', $match[1]) === 0
            && preg_match('~\A(?!(?:x?or|and|union|except|intersect|r?like|regexp|between|sounds|member|escape|collate|div|mod|having|limit|procedure|into|window|asc|desc|not|is\s+(?:not|null|true|false|unknown)|in\s*\(|(?:order|group)\s+by)\b)[\p{L}\p{N}"\x{201c}\x{201e}\x{ab}]~iu', $later) === 1);
    }

    /**
     * Reads the text as MySQL does, up to the first comment, and looks for one certain error: a number, name or text directly
     * after another one, or a word that can not stand where it stands. Everything that is not known counts as possible.
     */
    private static function breaksQuery(string $text, string $quote): bool
    {
        static $words = [];
        $words = $words ?: array_diff_key(array_flip(explode('|', self::SQL_WORDS)), array_flip(explode('|', self::SQL_NAMES)));
        $offset = 0;
        // How many values and names stand in a row, and what the last one is. Two can be a value and its alias.
        $row = 0;
        $last = '';
        $word = '^';
        $hasBracket = false;
        // A value and then AND or OR: with a comparison after it, the condition is complete. An ordinary text starts with a name.
        $isValue = false;
        $hasLogic = false;
        // A comma before the first AND or OR can stand in a list of columns or tables.
        $isList = false;
        $first = '';
        // Only numbers, names and texts so far. An alias is possible in a list of columns only, and there such a text reads nothing.
        $isSimple = true;
        if ($quote !== ' ') {
            if (preg_match('~\A(?:[^' . $quote . ']|' . $quote . $quote . ')*+' . $quote . '~', $text, $match) !== 1) {
                return true;
            }
            $offset = strlen($match[0]);
            $row = 1;
            $last = $quote === '`' ? 'name' : 'text';
            $word = '';
            $isValue = true;
            $first = 'text';
        } elseif (preg_match('~\A\s*(?<part>(?:(?<name>(?!' . self::sqlWords() . '\b)\p{L}++)\s*=\s*"[\p{L}\d][^"]*+"|"\p{L}[^"]*+"|\'\p{L}[^\']*+\')(?:\s*=\s*(?&name))?)(?:\s+(?:and|or)\s+(?&part))*+\s*(?:--|\#|\z)~iu', $text) === 1) {
            // Names compared with texts, and texts that begin with a letter, which are never true: "Large" or "Medium" -- thanks.
            return true;
        }

        $from = $offset;
        $hasKeyword = $quote !== ' ' && preg_match('~<a\s[^<>]*href="\z~i', substr($text, 0, $offset)) !== 1;
        while (preg_match(self::SQL_TOKEN, $text, $match, PREG_OFFSET_CAPTURE, $offset) === 1) {
            $group = count($match) - 1;
            [$token, $start] = $match[$group];
            $offset = $start + strlen($token);
            $before = $word;
            $word = '';
            if ($group === 1) {
                if ($token === '/*') {
                    return false;
                }
                // "Order #12 and #13": MySQL reads only "Order", so this is no more than "5 #". After a quote only a link such as
                // <a href="#sizes"> is ordinary.
                $hasKeyword = $hasKeyword || preg_match('~' . self::SQL_KEYWORD . '|join~i', substr($text, $from, $start - $from)) !== 0;
                $isNoCondition = !$hasKeyword && ($token === '#' || ($token === '--' && trim($text[$offset] ?? ' ') === '')) && !($isList && $row === 2);
                if (!$isSimple || !($isNoCondition || ($row === 2 && $first !== 'name') || ($token !== '' && $hasLogic && in_array($before, ['left', 'right'], true)))) {
                    return false;
                }
                // A program can put all lines in one, then the comment hides the rest. If not, the next line goes on here.
                $next = $offset + strcspn($text, "\r\n", $offset);
                if ($token === '' || $next + strspn($text, " \t\r\n", $next) === strlen($text)) {
                    return true;
                }
                $from = $next;
                $offset = $next;
                $word = $before;
                continue;
            }
            if ($group === 6) {
                if ($token === '<' && $before === '^') {
                    // A tag. The text without its tags is read too.
                    return true;
                }
                if (strpos(';{}', $token) !== false || ($token === ')' && !$hasBracket) || ($isValue && $hasLogic && $row < 2 && strpos('=<>', $token) !== false)) {
                    return false;
                }
                $next = $text[$offset] ?? ' ';
                if ($token === '.' && $row < 2 && $last === 'name') {
                    // The next word is a part of this name, as in "posts.title".
                    $word = '.';
                    continue;
                }
                if (($row === 2 && ($token === '.' || ($token === '(' && !$hasBracket) || strpos('=<>*/%+|&^-', $token) !== false))
                    || ($row > 0 && (($token === '!' && $next !== '=') || ($token === '?' && preg_match('~\w~', $next) !== 1)
                        || ($token === ':' && (preg_match('~[\w\s=/]~', $next) !== 1 || ($last === 'number' && ctype_digit($next))))
                        || ($token === ':' && ($next === '/' ? $before !== '^^' : trim($next) === '')) || ($token === '(' && $last !== 'name')))) {
                    return true;
                }
                $hasBracket = $hasBracket || $token === '(' || $token === ')';
                $isSimple = $isSimple && strpos(',.!?-/&', $token) !== false;
                $isList = $isList || ($token === ',' && !$hasLogic);
                $row = $token === ')' ? 1 : 0;
                $last = $token === ')' ? 'bracket' : '';
                $word = $token === ',' ? ',' : '';
                continue;
            }
            $isFirst = $before === '^';
            if ($group === 3) {
                $lower = strtolower($token);
                if ($before === '.') {
                    $isSimple = $isSimple && strpos($lower, '_') === false;
                    continue;
                }
                if (strpos($lower, '_') !== false) {
                    return false;
                }
                if (isset($words[$lower])) {
                    if (in_array($lower, ['interval', 'show', 'fetch'], true)) {
                        return false;
                    }
                    if (($row === 2 && preg_match('~\A(?:and|x?or|between|r?like|regexp|is|div|mod)\z~', $lower) === 1)
                        || (preg_match('~\A(?:and|x?or|,)\z~', $before) === 1 && preg_match('~\A(?:and|x?or|on|to|for|in|is|by|from|order|group|between|like|with|as|limit|union)\z~', $lower) === 1)) {
                        return true;
                    }
                    $hasLogic = $hasLogic || $lower === 'and' || $lower === 'or';
                    $word = $isFirst && preg_match('~\A(?:on|from|between)\z~', $lower) === 1 ? 'to' : $lower;
                    $row = 0;
                    $last = '';
                    continue;
                }
                // "$25 or $30" and "3 and up": no field has such a name.
                if ($row === 0 && ((preg_match('~\A(?:\$|\xc2[\xa3\xa5]|\xe2\x82[\xa0-\xbf])\d++\z~', $token) === 1 && preg_match('~\G(?:\.\d++)?\s++(?:and|or)\s~i', $text, $match, 0, $offset) === 1)
                    || (($before === 'and' || $before === 'or') && $isValue && preg_match('~\A(?:up|upwards|older|younger|later|earlier|beyond|under|below)\z~', $lower) === 1 && preg_match('~\G\s*+[=<>(.!]~', $text, $match, 0, $offset) === 0))) {
                    return true;
                }
                // "7pm": no field has a name that starts with a digit, so this counts as a number and its unit.
                $row += $row === 0 && ctype_digit($lower[0]) ? 2 : 1;
                $first = $row === 1 ? 'name' : ($row === 2 && ctype_digit($lower[0]) && $last === '' ? 'number' : $first);
                $last = 'name';
                $word = $isFirst ? '^^' : '';
            } elseif ($group === 2) {
                if ($row > 0 && $isList && preg_match('~(?:--|\#).*?\p{L}~u', $text, $match, 0, $offset) !== 1) {
                    return false;
                }
                if (($row > 0 && !($token[0] === '.' && $last === 'name')) || preg_match('~\A(?:at|table|row|date|time|timestamp|as|left|right|of|with|add)\z~', $before) === 1) {
                    return true;
                }
                $row = 1;
                $first = $last = 'number';
                $isValue = $isValue || $isFirst;
            } else {
                if ($before === '.' && $group === 4) {
                    continue;
                }
                // MySQL joins two texts in a row. x'41', b'1' and n'a' are one value.
                $isJoined = $last === 'text' && $token[0] !== '`';
                $isPrefixed = $last === 'name' && preg_match('~[\w\x80-\xff]~', $text[$start - 1] ?? ' ') === 1 && preg_match('~(?<![\w\x80-\xff])[xbn]\z~i', substr($text, max(0, $start - 2), min(2, $start))) === 1;
                if ($group === 5) {
                    return !$isJoined && !$isPrefixed && ($row === 2 || ($row === 1 && $isSimple));
                }
                $row += $isJoined || $isPrefixed ? 0 : 1;
                $last = $token[0] === '`' ? 'name' : 'text';
                $first = $row === 1 ? $last : $first;
            }
            if ($row > 2 || (!$hasBracket && preg_match('~\A(?:is|in|for|order|group|to)\z~', $before) === 1)) {
                return true;
            }
        }

        return false;
    }

    /** The SQL words as one pattern. Grouped by first letter, a long text is checked several times faster. */
    private static function sqlWords(): string
    {
        static $pattern = '';
        if ($pattern === '') {
            $groups = [];
            foreach (explode('|', self::SQL_WORDS) as $word) {
                $groups[$word[0]][] = substr($word, 1);
            }
            foreach ($groups as $letter => $ends) {
                $groups[$letter] = $letter . '(?:' . implode('|', $ends) . ')';
            }
            $pattern = '(?:' . implode('|', $groups) . ')';
        }

        return $pattern;
    }

    /**
     * @return array{matched:bool,error:string}
     */
    private static function safePregMatch(string $pattern, string $value): array
    {
        $result = @preg_match($pattern, $value);
        if ($result === false) {
            $message = 'unknown PCRE error';
            if (function_exists('preg_last_error_msg')) {
                $message = preg_last_error_msg();
            } else {
                $message = 'PCRE error code ' . (string) preg_last_error();
            }

            if (function_exists('error_log')) {
                // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Intentional security telemetry for WAF PCRE failures; request content is not logged.
                \ShieldX\Support\ErrorLog::write('[SHIELD-X WAF] preg_match failed: ' . $message);
            }

            return [
                'matched' => false,
                'error' => $message,
            ];
        }

        return [
            'matched' => $result === 1,
            'error' => '',
        ];
    }

    /**
     * @param array<string,mixed> $request
     * @param array<string,string> $surfaces
     */
    private static function hasTruncatedBody(array $request, array $surfaces, int $limit): bool
    {
        if (!isset($surfaces['body']) || !self::requestBodyTruncated($request, $limit)) {
            return false;
        }

        if ($surfaces['body'] !== '') {
            return true;
        }

        $sources = array_map('strval', (array) ($request['body_sources'] ?? []));
        foreach (['parsed_form', 'multipart_raw_body'] as $source) {
            if (in_array($source, $sources, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * True when a part of the address or of a header was too long to look at.
     *
     * @param array<string,mixed> $request
     * @param array<string,string> $surfaces
     */
    private static function hasTruncatedAddress(array $request, array $surfaces, int $limit): bool
    {
        if ((isset($surfaces['query_string']) && strlen((string) ($request['query_string'] ?? '')) > $limit)
            || (isset($surfaces['uri']) && strlen((string) ($request['uri'] ?? '')) > $limit)) {
            return true;
        }
        if (isset($surfaces['headers']) || isset($surfaces['header_values']) || isset($surfaces['cookie'])) {
            foreach ((array) ($request['headers'] ?? []) as $name => $value) {
                if (is_scalar($value) && (strlen((string) $value) > self::MAX_HEADER_VALUE_BYTES
                    || max(array_map('strlen', self::headerParts((string) $name, (string) $value, $limit)) ?: [0]) > $limit - strlen((string) $name) - 2)) {
                    return true;
                }
            }
        }

        return false;
    }

    /** @param array<string,mixed> $request */
    private static function addressBytes(array $request): int
    {
        $bytes = strlen((string) ($request['uri'] ?? ''));
        foreach ((array) ($request['headers'] ?? []) as $value) {
            $bytes += is_scalar($value) ? strlen((string) $value) : 0;
        }

        return $bytes;
    }

    /**
     * @param array<int,array<string,mixed>> $rules
     * @return array<int,array<string,mixed>>
     */
    private static function prepareRules(array $rules): array
    {
        foreach ($rules as &$rule) {
            if (!isset($rule['patterns']) || !is_array($rule['patterns'])) {
                continue;
            }

            $rule['patterns'] = self::preparePatterns($rule['patterns']);
            foreach (isset($rule['field_patterns']) && is_array($rule['field_patterns']) ? $rule['field_patterns'] : [] as $field => $patterns) {
                $rule['field_patterns'][$field] = self::preparePatterns((array) $patterns);
            }
        }
        unset($rule);

        return $rules;
    }

    /**
     * @param array<int|string,mixed> $patterns
     * @return array<int|string,string>
     */
    private static function preparePatterns(array $patterns): array
    {
        $prepared = [];
        foreach ($patterns as $name => $pattern) {
            $pattern = (string) $pattern;
            if ($pattern !== '') {
                $prepared[$name] = self::patternWithPcreLimits($pattern);
            }
        }

        return $prepared;
    }

    private static function patternWithPcreLimits(string $pattern): string
    {
        if ($pattern === '' || strpos($pattern, '(*LIMIT_MATCH=') !== false) {
            return $pattern;
        }

        $delimiter = $pattern[0];
        if (ctype_alnum($delimiter) || $delimiter === '\\') {
            return $pattern;
        }

        return $delimiter
            . '(*LIMIT_MATCH=' . self::PCRE_LIMIT_MATCH . ')(*LIMIT_RECURSION=' . self::PCRE_LIMIT_RECURSION . ')'
            . substr($pattern, 1);
    }

    private static function effectiveRuleAction(string $action): string
    {
        return in_array($action, ['log', 'block', 'challenge'], true) ? $action : 'block';
    }

    /**
     * @param array<int,array<string,mixed>> $rules
     * @return array<int,string>
     */
    private static function requiredInspectionSurfaces(array $rules): array
    {
        $surfaces = [];

        foreach ($rules as $rule) {
            if (isset($rule['enabled']) && $rule['enabled'] === false) {
                continue;
            }

            foreach (self::ruleFields($rule) as $field) {
                $surfaces[$field] = true;
            }
        }

        return array_keys($surfaces);
    }

    /**
     * @param array<int,array<string,mixed>> $rules
     */
    private static function ruleSetUsesSurface(array $rules, string $surface): bool
    {
        foreach ($rules as $rule) {
            if (isset($rule['enabled']) && $rule['enabled'] === false) {
                continue;
            }

            if (in_array($surface, self::ruleFields($rule), true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $server
     */
    private static function requestHasEntityBody(array $server): bool
    {
        foreach (['CONTENT_LENGTH', 'HTTP_CONTENT_LENGTH'] as $key) {
            $value = isset($server[$key]) && is_scalar($server[$key]) ? trim((string) $server[$key]) : '';
            if ($value !== '' && ctype_digit($value) && (int) $value > 0) {
                return true;
            }
        }

        foreach (['HTTP_TRANSFER_ENCODING', 'TRANSFER_ENCODING'] as $key) {
            $value = isset($server[$key]) && is_scalar($server[$key]) ? strtolower(trim((string) $server[$key])) : '';
            if ($value !== '') {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<string,mixed>
     */
    public static function requestFromGlobals(?WafSettings $settings = null, bool $includeBody = true): array
    {
        $uri = self::serverText($_SERVER, 'REQUEST_URI');
        if (strncmp($uri, '//', 2) === 0) {
            // WordPress ignores extra slashes at the start. A parser takes the first part for a host, or fails.
            $path = '/' . ltrim(explode('?', $uri, 2)[0], '/');
        } else {
            $pathValue = function_exists('wp_parse_url') ? wp_parse_url($uri, PHP_URL_PATH) : '';
            $path = is_string($pathValue) && $pathValue !== '' ? $pathValue : '/';
        }
        $userAgent = self::serverText($_SERVER, 'HTTP_USER_AGENT');
        $contentType = self::serverText($_SERVER, 'CONTENT_TYPE', self::serverText($_SERVER, 'HTTP_CONTENT_TYPE'));
        $settings = $settings ?: new WafSettings();
        $headers = self::headersFromServer($_SERVER);
        $body = $includeBody ? self::bodyFromInput($_SERVER, $settings) : self::bodyInfo('', false, []);

        $request = [
            'uri' => $uri,
            // Keep the raw parsed path on the shared request envelope. Callers
            // apply their own decoding policy, so WAF inspection stays faithful
            // to the original request while helpers avoid reparsing the URI.
            'path' => $path,
            'script' => RequestPath::runningScript($_SERVER),
            'verified_jetpack_xmlrpc' => defined('XMLRPC_REQUEST') && XMLRPC_REQUEST && Hardening::isVerifiedJetpackXmlRpc(),
            'xmlrpc_allowed' => basename($path) === 'xmlrpc.php' && HardeningSettings::fromWordPress()->xmlRpcMode() === 'allow',
            'signed_in_editor' => function_exists('is_user_logged_in') && is_user_logged_in()
                && function_exists('current_user_can') && current_user_can('edit_posts'),
            'query_string' => self::serverText($_SERVER, 'QUERY_STRING'),
            'user_agent' => $userAgent,
            'browser' => self::browserFromUserAgent($userAgent),
            'ip' => self::clientIpFromServer($_SERVER, $settings),
            'server_ips' => self::serverIpsFromServer($_SERVER, false),
            'trusted_proxy' => ClientIpResolver::isTrustedProxy($_SERVER, $settings),
            'remote_host' => self::serverText($_SERVER, 'REMOTE_HOST'),
            'method' => self::serverText($_SERVER, 'REQUEST_METHOD'),
            'headers' => $headers,
            'body' => (string) ($body['body'] ?? ''),
            'body_truncated' => !empty($body['truncated']),
            'body_sources' => isset($body['sources']) && is_array($body['sources']) ? $body['sources'] : [],
            'body_is_inspection_text' => !empty($body['sources']),
            'content_type' => $contentType,
        ];
        $route = self::postedFieldsFromGlobals()['rest_route'] ?? null;
        if (is_string($route)) {
            $request['posted_rest_route'] = self::inspectionText($route);
        }
        if (in_array('parsed_form', $request['body_sources'], true)) {
            $request['posted_fields'] = self::postedFieldsFromGlobals();
            // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Upload names become bounded inspection text only.
            $request['upload_text'] = in_array('upload_metadata', $request['body_sources'], true) ? self::filesMetadataToString($_FILES, $settings->maxBodyInspectionBytes()) : '';
        }

        $posted = in_array('parsed_form', $request['body_sources'], true) && preg_match('~' . self::EVENT_NAME . '~i', $request['body']) === 1
            ? self::postedFieldsFromGlobals()
            : [];
        if ($posted !== []) {
            // Only the parsed form shows which lines start with a field name. A value can contain line breaks too.
            $limit = $settings->maxBodyInspectionBytes();
            $marked = '';
            self::appendParsedFields($marked, $posted, 2 * $limit + 2, '', '&');
            if (in_array('upload_metadata', $request['body_sources'], true)) {
                // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Upload names become bounded inspection text only.
                $marked .= "\n" . self::filesMetadataToString($_FILES, $limit);
            }
            $request['body_marked_fields'] = $marked;
        }

        return $request;
    }

    /** @param array<string,mixed> $request */
    private static function trustedEditorBody(array $request): bool
    {
        return function_exists('wp_validate_auth_cookie') && current_user_can('unfiltered_html') && self::sentFromOwnPage($request)
            && (self::hasRestNonce($request) || self::isElementorSave($request));
    }

    /**
     * Proof that a page of this site sent the request for the user of the login cookie.
     *
     * @param array<string,mixed> $request
     */
    public static function sentFromOwnPage(array $request): bool
    {
        if (!function_exists('wp_validate_auth_cookie')) {
            return false;
        }
        $headers = (array) ($request['headers'] ?? []);
        $origin = $headers['origin'] ?? ($headers['referer'] ?? '');
        if (!is_string($origin) || $origin === '') {
            return false;
        }
        $source = wp_parse_url($origin);
        $site = wp_parse_url(home_url('/'));
        if (!is_array($source) || !is_array($site) || isset($source['user']) || isset($source['pass'])) {
            return false;
        }
        $scheme = strtolower((string) ($site['scheme'] ?? ''));
        $defaultPort = $scheme === 'https' ? 443 : 80;
        if (!in_array($scheme, ['https', 'http'], true) || strtolower((string) ($source['scheme'] ?? '')) !== $scheme
            || empty($source['host']) || strcasecmp($source['host'], (string) ($site['host'] ?? '')) !== 0
            || ($source['port'] ?? $defaultPort) !== ($site['port'] ?? $defaultPort)) {
            return false;
        }
        $user = get_current_user_id();

        return $user && (int) wp_validate_auth_cookie('', 'logged_in') === $user;
    }

    /** @param array<string,mixed> $request */
    private static function hasRestNonce(array $request): bool
    {
        $nonce = $request['headers']['x-wp-nonce'] ?? ($_POST['_wpnonce'] ?? ($_GET['_wpnonce'] ?? ''));

        return is_string($nonce) && $nonce !== '' && wp_verify_nonce(wp_unslash($nonce), 'wp_rest') !== false;
    }

    /** @param array<string,mixed> $request */
    private static function isElementorSave(array $request): bool
    {
        return self::isAdminForm($request, 'admin-ajax.php', 'elementor_ajax', '_nonce', 'elementor_ajax');
    }

    /**
     * True when this is the named WordPress form with a valid security token.
     *
     * @param array<string,mixed> $request
     */
    private static function isAdminForm(array $request, string $page, string $action, string $nonceField, string $nonceAction): bool
    {
        return ($request['method'] ?? '') === 'POST' && ($request['path'] ?? '') === RequestPath::adminEndpointPath($page)
            && ($_POST['action'] ?? '') === $action && is_string($_POST[$nonceField] ?? null)
            && wp_verify_nonce(wp_unslash($_POST[$nonceField]), $nonceAction) !== false;
    }

    /**
     * All decoded copies of the body without the title, text and excerpt of a post that a verified user of this site saves
     * in the block editor, the classic editor or Elementor. Any other request keeps its complete copies.
     *
     * @param array<string,mixed> $request
     * @param array<int,string> $copies
     * @return array<int,string>
     */
    private static function copiesWithoutPostText(array $request, array $copies, int $limit): array
    {
        if (!function_exists('wp_validate_auth_cookie') || !current_user_can('edit_posts') || !self::sentFromOwnPage($request)) {
            return $copies;
        }
        $body = (string) ($request['body'] ?? '');
        if (self::hasRestNonce($request)) {
            $routes = array_filter(self::requestPaths($request), static function (string $path): bool {
                return strpos($path, '/wp-json/') === 0;
            });
            // The names of custom post types are not known yet, so name the other addresses.
            $postRoute = '~\A/wp-json/wp/v2/(?!(?:comments|users|settings|plugins|themes|widgets|sidebars)(?:/|\z))[\w-]+(?:/\d+(?:/autosaves(?:/\d+)?)?)?/?\z~';
            if ($routes === [] || count(preg_grep($postRoute, $routes) ?: []) !== count($routes)
                || stripos((string) ($request['content_type'] ?? ''), 'json') === false) {
                return $copies;
            }

            return self::contentRepresentations(self::jsonWithoutPostText($body) ?? $body, $limit);
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput -- The number only names the security token that isAdminForm() checks.
        $postId = $_POST['post_ID'] ?? '';
        $names = ['content', 'post_title', 'excerpt'];
        $withoutText = static function (array $post) use ($names): array {
            return array_filter($post, static function ($value, $name) use ($names): bool {
                return !is_string($value) || !in_array($name, $names, true);
            }, ARRAY_FILTER_USE_BOTH);
        };
        $fields = isset($request['posted_fields']) && is_array($request['posted_fields']) ? $request['posted_fields'] : [];
        if (self::isAdminForm($request, 'post.php', 'editpost', '_wpnonce', 'update-post_' . (is_string($postId) ? (int) $postId : 0))
            || self::isAdminForm($request, 'post.php', 'post-quickdraft-save', '_wpnonce', 'add-post')
            || self::isAdminForm($request, 'admin-ajax.php', 'inline-save', '_inline_edit', 'inlineeditnonce')) {
            if ($fields === []) {
                // This address reads the form as it was sent.
                $body = (string) preg_replace('~(?:\A|(?<=&))(?:' . implode('|', $names) . ')=[^&]*+~', '', $body);

                return self::contentRepresentations($body, $limit);
            }
            $fields = $withoutText($fields);
        } elseif (self::isAdminForm($request, 'admin-ajax.php', 'heartbeat', '_nonce', 'heartbeat-nonce')) {
            if (!is_array($fields['data']['wp_autosave'] ?? null)) {
                return $copies;
            }
            $fields['data']['wp_autosave'] = $withoutText($fields['data']['wp_autosave']);
        } elseif (self::isElementorSave($request)) {
            $actions = is_string($fields['actions'] ?? null) ? Json::decodeArrayRaw(self::inspectionText($fields['actions'])) : null;
            foreach ((array) $actions as $key => $action) {
                if (is_array($action) && ($action['action'] ?? '') === 'save_builder' && is_array($action['data'] ?? null)) {
                    unset($actions[$key]['data']['elements']);
                }
            }
            if ($actions !== null) {
                $fields['actions'] = addslashes((string) wp_json_encode($actions, JSON_UNESCAPED_SLASHES));
            }
        } else {
            return $copies;
        }
        $text = (string) ($request['upload_text'] ?? '') . "\n";
        self::appendParsedFields($text, $fields, strlen($text) + $limit);

        return self::contentRepresentations($text, 2 * $limit);
    }

    /**
     * The JSON of a post without its title, text and excerpt. These are texts or objects with a "raw" text. The body can
     * be cut at the size limit, so this follows the signs instead of decoding. Null when it cannot be read.
     */
    private static function jsonWithoutPostText(string $json): ?string
    {
        $keys = [];
        $depth = 0;

        return preg_replace_callback('~"((?:[^"\\\\]++|\\\\.)*+)(?:"(\s*+:)?|\\\\?\z)|[{}\[\]]~s', static function (array $matches) use (&$keys, &$depth): string {
            if ($matches[0] === '{' || $matches[0] === '[') {
                $keys[++$depth] = '';
            } elseif ($matches[0] === '}' || $matches[0] === ']') {
                $depth = max(0, $depth - 1);
            } elseif (isset($matches[2])) {
                $keys[$depth] = $matches[1];
            } elseif (in_array($keys[1] ?? '', ['title', 'content', 'excerpt'], true) && ($depth === 1 || ($depth === 2 && $keys[2] === 'raw'))) {
                return '""';
            }

            return $matches[0];
        }, $json);
    }

    /**
     * @param array<string,mixed> $server
     */
    private static function serverText(array $server, string $key, string $default = ''): string
    {
        $value = isset($server[$key]) && is_scalar($server[$key]) ? (string) $server[$key] : $default;

        return self::inspectionText($value);
    }

    /**
     * @param array<string,mixed> $request
     * @param array<int,string>|null $requiredSurfaces
     * @return array<string,string>
     */
    public static function inspectionSurfaces(array $request, int $maxBodyBytes = self::MAX_BODY_BYTES, ?array $requiredSurfaces = null): array
    {
        return self::buildInspectionSurfaces($request, $maxBodyBytes, $requiredSurfaces)[0];
    }

    /**
     * The first result holds one text per surface. The second holds the texts that the patterns run on: every decoded copy
     * of the body, and for the other surfaces the packed copies, so that a long value cannot push another one out.
     *
     * @param array<string,mixed> $request
     * @param array<int,string>|null $requiredSurfaces
     * @param callable|null $isLate Says that the time is used up. The result is then incomplete.
     * @return array{0:array<string,string>,1:array<string,array<int,string>>}
     */
    private static function buildInspectionSurfaces(array $request, int $maxBodyBytes, ?array $requiredSurfaces, int $maxHeaderBytes = self::MAX_HEADER_VALUE_BYTES, ?callable $isLate = null): array
    {
        $uri = (string) ($request['uri'] ?? '');
        $userAgent = (string) ($request['user_agent'] ?? '');
        $needsAll = $requiredSurfaces === null || in_array('all', $requiredSurfaces, true);
        $needs = static function (string $surface) use ($requiredSurfaces, $needsAll): bool {
            return $needsAll || in_array($surface, (array) $requiredSurfaces, true);
        };
        $surfaces = [];
        $parts = [];
        $copies = [];
        foreach ([
            'uri' => $uri,
            'path' => (string) ($request['path'] ?? explode('?', $uri, 2)[0]),
            'query_string' => (string) ($request['query_string'] ?? ''),
            'user_agent' => $userAgent,
        ] as $surface => $text) {
            if ($needs($surface)) {
                $copies[$surface] = self::contentRepresentations($text, $maxBodyBytes);
            }
        }
        if (array_filter(['headers', 'header_values', 'custom_header_values', 'cookie', 'cookie_values'], $needs) !== []) {
            $copies += array_filter(self::headerCopies($request['headers'] ?? [], $maxHeaderBytes, $maxBodyBytes, $needs('cookie_values'), $isLate), $needs, ARRAY_FILTER_USE_KEY);
        }
        foreach ($copies as $surface => $texts) {
            $parts[$surface] = self::packCopies($texts, $maxBodyBytes, self::copyGlue($surface));
            $surfaces[$surface] = self::truncate(implode(self::copyGlue($surface), $parts[$surface]), $maxBodyBytes);
        }

        if (in_array('field_values', (array) $requiredSurfaces, true)) {
            $parts['field_values'] = self::packCopies(self::fieldValues($request, $maxBodyBytes), $maxBodyBytes, "\n");
        }

        if ($needs('user_agent_state')) {
            $surfaces['user_agent_state'] = $userAgent === '' ? 'missing-user-agent' : 'present-user-agent';
            $parts['user_agent_state'] = [$surfaces['user_agent_state']];
        }

        if ($needs('method')) {
            $surfaces['method'] = strtoupper((string) ($request['method'] ?? ''));
            $parts['method'] = array_filter([$surfaces['method']]);
        }

        if ($needsAll) {
            $all = [];
            foreach (['uri', 'query_string', 'user_agent', 'method', 'headers'] as $surface) {
                array_push($all, ...array_values($parts[$surface] ?? []));
            }
            $parts['all'] = self::packCopies($all, $maxBodyBytes, "\n");
        }

        if ($needs('body')) {
            // Match each bounded representation so an earlier copy cannot consume its space.
            $parts['body'] = self::contentRepresentations(self::bodyFromRequest($request, $maxBodyBytes), $maxBodyBytes);
            $surfaces['body'] = self::truncate(implode(' ', $parts['body']), $maxBodyBytes);
        }

        if ($needsAll) {
            $surfaces['all'] = self::truncate(trim(implode("\n", array_merge($parts['all'], [$surfaces['body']]))), $maxBodyBytes);
        }

        return [$surfaces, $parts];
    }

    /**
     * What stands between two copies in one text. A line break keeps a pattern from running out of one header or copy into
     * the next. "&" also ends a field. A line break is itself a sign of an attack in header values, so they get a space.
     * Only patterns for the start of a value read the other headers.
     */
    private static function copyGlue(string $surface): string
    {
        return ['query_string' => "\n&", 'header_values' => ' '][$surface] ?? "\n";
    }

    /**
     * Joins texts as long as they fit into one part. A short request gives one part, so it costs no extra checks, and
     * nothing of a long request is lost.
     *
     * @param array<int,string> $texts Each one is not longer than the limit.
     * @return array<int,string>
     */
    private static function packCopies(array $texts, int $limit, string $glue = ' '): array
    {
        $parts = [];
        $last = -1;
        foreach ($texts as $text) {
            if ($text === '') {
                continue;
            }
            if ($last >= 0 && strlen($parts[$last]) + strlen($glue) + strlen($text) <= $limit) {
                $parts[$last] .= $glue . $text;
            } else {
                $parts[++$last] = $text;
            }
        }

        return $parts;
    }

    /**
     * @param array<string,mixed> $server
     */
    public static function clientIpFromServer(array $server, ?WafSettings $settings = null): string
    {
        $settingsKey = $settings
            ? $settings->trustedProxyHeader() . '|' . implode(',', $settings->trustedProxyCidrs())
            : 'default';
        $serverKey = [
            (string) ($server['REMOTE_ADDR'] ?? ''),
            (string) ($server['HTTP_CF_CONNECTING_IP'] ?? ''),
            (string) ($server['HTTP_X_FORWARDED_FOR'] ?? ''),
            (string) ($server['HTTP_X_REAL_IP'] ?? ''),
            (string) ($server['HTTP_FORWARDED'] ?? ''),
        ];
        $cacheKey = hash('sha256', $settingsKey . '|' . implode('|', $serverKey));

        if (isset(self::$clientIpCache[$cacheKey])) {
            return self::$clientIpCache[$cacheKey];
        }

        $ip = ClientIpResolver::fromServer($server, $settings);
        if (count(self::$clientIpCache) >= 16) {
            self::$clientIpCache = [];
        }
        self::$clientIpCache[$cacheKey] = $ip;

        return $ip;
    }

    /**
     * @param array<string,mixed> $server
     * @return array<int,string>
     */
    public static function serverIpsFromServer(array $server, bool $includeHostname = true): array
    {
        $ips = [];
        foreach (['SERVER_ADDR', 'LOCAL_ADDR'] as $key) {
            $value = isset($server[$key]) && is_scalar($server[$key]) ? trim((string) $server[$key]) : '';
            if ($value !== '' && filter_var($value, FILTER_VALIDATE_IP) && !in_array($value, $ips, true)) {
                $ips[] = $value;
            }
        }

        if (!$includeHostname) {
            return $ips;
        }

        foreach (self::serverHostnameIps() as $candidate) {
            if (!in_array($candidate, $ips, true)) {
                $ips[] = $candidate;
            }
        }

        return $ips;
    }

    /**
     * @return array<int,string>
     */
    private static function serverHostnameIps(): array
    {
        if (self::$serverHostnameIps !== null) {
            return self::$serverHostnameIps;
        }

        $ips = [];
        $hostname = function_exists('gethostname') ? (string) gethostname() : '';
        if ($hostname === '') {
            self::$serverHostnameIps = [];

            return self::$serverHostnameIps;
        }

        $resolved = function_exists('gethostbynamel') ? gethostbynamel($hostname) : false;
        if (is_array($resolved)) {
            foreach ($resolved as $candidate) {
                $candidate = trim((string) $candidate);
                if ($candidate !== '' && filter_var($candidate, FILTER_VALIDATE_IP) && !in_array($candidate, $ips, true)) {
                    $ips[] = $candidate;
                }
            }
        }

        $single = function_exists('gethostbyname') ? gethostbyname($hostname) : '';
        if (is_string($single) && $single !== $hostname && filter_var($single, FILTER_VALIDATE_IP) && !in_array($single, $ips, true)) {
            $ips[] = $single;
        }

        self::$serverHostnameIps = $ips;

        return self::$serverHostnameIps;
    }

    public static function browserFromUserAgent(string $userAgent): string
    {
        $ua = strtolower(self::sanitizeRequestText($userAgent));

        if ($ua === '') {
            return 'Unknown';
        }

        if (strpos($ua, 'edg/') !== false || strpos($ua, 'edge/') !== false) {
            return 'Microsoft Edge';
        }

        if (strpos($ua, 'opr/') !== false || strpos($ua, 'opera') !== false) {
            return 'Opera';
        }

        if (strpos($ua, 'chrome/') !== false || strpos($ua, 'chromium/') !== false) {
            return 'Chrome';
        }

        if (strpos($ua, 'firefox/') !== false) {
            return 'Firefox';
        }

        if (strpos($ua, 'safari/') !== false) {
            return 'Safari';
        }

        if (strpos($ua, 'curl/') !== false) {
            return 'curl';
        }

        if (preg_match('~(?:^|[^a-z0-9_-])wpscan(?:$|[^a-z0-9_-])~i', $ua) === 1) {
            return 'WPScan';
        }

        if (preg_match('~(?:^|[^a-z0-9_-])sqlmap(?:$|[^a-z0-9_-])~i', $ua) === 1) {
            return 'sqlmap';
        }

        return 'Other';
    }

    private static function sanitizeRequestText(string $value): string
    {
        if (function_exists('sanitize_text_field')) {
            $value = sanitize_text_field($value);
        } else {
            $value = preg_replace('/<[^>]*>/', '', $value) ?: '';
        }

        $value = preg_replace('/[\x00-\x1F\x7F\x{2028}\x{2029}]+/u', ' ', $value) ?: '';

        return trim($value);
    }

    /**
     * @param array<int,array<string,mixed>> $rules
     * @return array<string,mixed>
     */
    public static function summarizeRules(array $rules): array
    {
        $summary = [
            'total' => count($rules),
            'enabled' => 0,
            'categories' => [],
            'severities' => [],
        ];

        foreach ($rules as $rule) {
            if (($rule['enabled'] ?? true) !== false) {
                $summary['enabled']++;
            }

            $category = (string) ($rule['category'] ?? 'generic');
            $severity = (string) ($rule['severity'] ?? 'medium');
            $summary['categories'][$category] = isset($summary['categories'][$category]) ? $summary['categories'][$category] + 1 : 1;
            $summary['severities'][$severity] = isset($summary['severities'][$severity]) ? $summary['severities'][$severity] + 1 : 1;
        }

        ksort($summary['categories']);
        ksort($summary['severities']);

        return $summary;
    }

    // What the virtual patches for forms and addresses look for.
    private const PATCH_SIGN = '~<(?:script|svg|img|iframe)\b|onerror|onload|javascript:|\.\.[/\\\\]~i';
    // The last part of a field name that can open a file: file, log_file, templatePath, opts[tpl].
    private const FILE_FIELD = '~(?:^|[_-]|(?<=[a-z])(?=[A-Z]))(?i:file(?:_?(?:name|path))?|path|page|template|tpl|include|inc|require|load|download|doc|document|folder|dir|directory|lang|language|locale|view|img|image|src|source|url|uri|style|theme|skin|layout|module)\z~';
    // A field that takes the address to fetch, also as url[], opts[url] or in a JSON list. "my url: http://localhost" in a text is not a field.
    private const FIELD_START = '(?:^|[?&\s,{\["\'])(?:[\w-]{1,40}\[)?(?:url|uri|target(?:[-_]?url)?|dest(?:ination)?|redirect|callback(?:[-_]?url)?|webhook(?:[-_]?url)?|feed|proxy|endpoint|src|source|file|path';
    private const FIELD_END = ')\]?(?:\[\w{0,40}\])*(?:["\']\s*:|\s*["\']?\s*=)\s*(?:\[\s*)?["\']?';
    private const FETCH_FIELD = self::FIELD_START . self::FIELD_END;
    private const INTERNAL_HOST = '(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})';
    // Public names that lead to an internal address: 127-0-0-1.sslip.io. The address of a public server is ordinary there.
    private const INTERNAL_NAME = '(?:[^/?\#\s&"]{0,100}\.)?(?:(?:[\w-]{1,60}-)?(?:127[.-]\d+[.-]\d+[.-]\d+|10[.-]\d+[.-]\d+[.-]\d+|192[.-]168[.-]\d+[.-]\d+|172[.-](?:1[6-9]|2\d|3[01])[.-]\d+[.-]\d+|169[.-]254[.-]169[.-]254|7f000001|a9fea9fe)(?:[.-][\w.-]{1,60})?\.(?:nip|sslip|xip)\.io|(?:localtest|lvh)\.me)\b';
    private const METADATA_NAME = '(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|metadata\.azure\.com)';
    // The start of a value, the host of an address, an address with a path or port, or one item in a list of single words.
    // A sentence that only names the metadata service does not count, and neither does the network 169.254.169.254/32.
    private const METADATA_HOST = '~(?:^|[=@/\\\\]|[:\[,]\s*")\s*' . self::METADATA_NAME . '(?![ +]+\w)|' . self::METADATA_NAME . '(?:/(?!\d{1,2}\b)|:\d)|://[^/\s&"]{1,100}' . self::METADATA_NAME
        . '|=["\']' . self::METADATA_NAME . '["\']|=(?:[^\s&,+]{1,200}[,\r\n]\s?){1,20}' . self::METADATA_NAME . '(?=[,\r\n&]|$)~i';
    // Spellings of internal addresses that no person types: a number, hexadecimal or octal parts, a missing part, IPv6 forms.
    // People type a phone number as their website, so other numbers count only with a port or path.
    private const ODD_INTERNAL_HOST = '~\bhttps?:[/\\\\]{2}(?:[^/?\#@\s&"]{0,200}@)?(?:0x[0-9a-f]{1,8}(?:\.(?:0x)?[0-9a-f]{1,8}){0,3}|0+(?:177|251|254|300)(?:\.(?:0x[0-9a-f]{1,8}|\d{1,8})){1,3}|0+12(?:\.\d{1,3}){3}'
        . '|169\.(?:254\.\d{4,5}|166\d{5}|0[\dx][0-9a-fx.]{2,30})|10\.\d{1,8}(?:\.\d{1,5})?|0*2130706433|0*2852039166|0+17700000001|0+25177524776|0'
        . '|(?:0+(?:177|12\d|25177|30052)\d{6,8}|21(?:3\d|4[0-7])\d{6}|285[12]\d{6}|1(?:6[7-9]|7\d|8[0-4])\d{6}|3232(?:2[3-9]|30)\d{4}|288(?:6[7-9]|7[0-7])\d{5})(?=:\d|/\w)'
        . '|\[(?!::1\])(?:[0:]+1?|(?:::|(?:0{1,4}:){5})ffff:[^\]\s]{1,40}|f[cd][0-9a-f]{2}:[^\]\s]{0,40}|fe80:[^\]\s]{0,40})\]'
        . '|100\.100\.100\.200|168\.63\.129\.16|192\.0\.0\.192|metadata\.goog|instance-data(?:\.ec2\.internal)?)\.?(?=[:/?\#&"\'\s\\\\]|$)~i';
    // One "/" for the system: "/etc//passwd" and "/etc/./passwd" open /etc/passwd.
    private const SLASH = '/+(?:\./+)*';
    // A whole value that is the full path of a system file. Runs on single values, one per line.
    private const SYSTEM_FILE_VALUE = '~^(?=\S{5,1000}$)' . self::SLASH . '(?:etc' . self::SLASH . '(?:passwd|g?shadow|group|hosts|hostname|issue|fstab|crontab|sudoers|resolv\.conf|os-release|environment|my\.cnf|(?:mysql|apache2|httpd|nginx|php|ssh|ssl|letsencrypt)[\w.-]*/)|proc' . self::SLASH . '(?:self|thread-self|\d+|net|version|cmdline|mounts)\b'
        . '|dev' . self::SLASH . 'fd/|var' . self::SLASH . '(?:log|lib' . self::SLASH . 'php[\w.-]*' . self::SLASH . 'sessions?)/|tmp' . self::SLASH . 'sess_|(?:\S*/)?\.(?:ssh|aws|bash_history|my\.cnf)(?:/|$)|\S*/pearcmd\.php)\S*$~im';
    // A whole value that is a secret file of the site, with or without a folder. A log or a database needs the folder:
    // people attach a "debug.log" to a support form.
    private const SECRET_FILE = '~^(?=\S{4,1000}$)(?!\w+://)(?:(?:[^\s?&=]*[/\\\\])?(?:wp-config\.php[\w.\x7e-]*|\.env(?:\.[\w-]+)?|\.htaccess|\.htpasswd|\.user\.ini)$|[^\s?&=]*[/\\\\](?:debug\.log|[\w.-]+\.sql(?:\.(?:gz|zip|bz2))?|\.git/(?:config|HEAD|index))$)~im';
    // A search may name a file. A path in the search box is still a probe.
    private const SEARCH_WORDS = '(?:^|[?&\s])(?:s|q|search)=(?:(?!\s(?:s|q|search)=)[^&\#/\\\\=])*+(*SKIP)(*FAIL)|';
    // The start of a value or of a part of it: "read php://input" in a sentence or code example does not count.
    private const STREAM_START = '(?:^|[?&/]|(?<!^[sq]|[?&\s][sq])=\s*|\b(?:href|src)\s*=\s*["\']|[:\[,]\s*"|<(?:string|value)>\s*|\b(?:system|public\s+["\'][^"\'\r\n]{0,100}["\'])\s+["\'])';

    // Code or a template that runs php://input, the last item of a list, and XML, but not the tags of a page such as <code>.
    private const STREAM_IN_CODE = '\b(?:(?:include|require)(?:_once)?\s*\(?|file\s*=)\s*\\\\*["\']php://input|(?<=[^\s,],)php://input(?=\s*(?:\z|[&\r\n"]))|(?<=>)php://input(?=<\\\\*/(?!' . self::TEXT_TAG . '))';
    private const TEXT_TAG = '(?:a|abbr|b|big|blockquote|button|caption|cite|code|dd|del|dfn|div|dt|em|figcaption|font|h[1-6]|i|ins|kbd|label|legend|li|mark|option|p|pre|q|s|samp|small|span|strike|strong|sub|summary|sup|td|th|title|tt|u|var)>';

    // The value of a role field, as a form or as JSON, and a password that is sent along.
    private const ADMIN_VALUE = '(?:\]?(?:\[\w{0,20}\])*\s*=\s*|"\s*:\s*\[?\s*")administrator(?=\s*(?:[&\r\n"]|$))';
    private const ADMIN_ROLE = '(?:^|["&\r\n\[?=])(?:(?:user|new|wp|account|member|register|registration|reg|signup|um|wpuf|ur|default)[_-]?)?roles?' . self::ADMIN_VALUE;
    private const ADMIN_ROLE_LIST = '(?:^|["&\r\n\[?=])(?:user_?)?roles' . self::ADMIN_VALUE;
    private const PASSWORD_FIELD = '(?:^|["&\r\n\[?=])(?:(?:(?:user|new|account|reg)[_-]?)?pass(?:word)?[12]?|pwd|user_login)(?:\]?\s*=\s*|"\s*:\s*")[^\s&"]';
    private const EMAIL_FIELD = '(?:^|["&\r\n\[?=])(?:user_?)?email(?:\]?\s*=\s*|"\s*:\s*")[^\s&"]';

    /** A pattern for an address on this site, with or without "http:". It matches nothing when the address is not known. */
    private static function ownAddressPattern(): string
    {
        $hosts = [];
        foreach (['home_url', 'site_url'] as $function) {
            $host = function_exists($function) && function_exists('wp_parse_url') ? wp_parse_url((string) $function('/'), PHP_URL_HOST) : null;
            if (is_string($host) && $host !== '') {
                $hosts[] = preg_quote($host, '~');
            }
        }

        return $hosts === [] ? '(?!)' : '(?:https?:)?//(?:' . implode('|', array_unique($hosts)) . ')(?::\d{1,5})?(?=[/?\#&\s]|$)';
    }

    /**
     * The same with exactly the port of this site, from the settings and not from the request. After it only a path, a quote or the
     * end may follow: "http://localhost:80@10.0.0.1/" leads to another host.
     */
    private static function ownOriginPattern(): string
    {
        $origins = [];
        foreach (['home_url', 'site_url'] as $function) {
            $url = function_exists($function) && function_exists('wp_parse_url') ? wp_parse_url((string) $function('/')) : null;
            $scheme = strtolower((string) ($url['scheme'] ?? ''));
            if (empty($url['host']) || !in_array($scheme, ['http', 'https'], true)) {
                continue;
            }
            $standard = $scheme === 'https' ? 443 : 80;
            $port = (int) ($url['port'] ?? $standard);
            $origins[] = $scheme . '://' . preg_quote((string) $url['host'], '~') . '(?::' . $port . ')' . ($port === $standard ? '?' : '');
        }

        return $origins === [] ? '(?!)' : '(?:' . implode('|', array_unique($origins)) . ')(?=[/?\#&\s"\']|\\\\++["\']|\z)';
    }

    /** The start of the names of this site's own database fields, such as "wp_user_level". */
    private static function databasePrefixPattern(): string
    {
        $prefix = isset($GLOBALS['wpdb']) && is_object($GLOBALS['wpdb']) && is_string($GLOBALS['wpdb']->base_prefix ?? null) ? $GLOBALS['wpdb']->base_prefix : '';

        return '(?:wp_' . ($prefix === '' ? '' : '|' . preg_quote($prefix, '~')) . ')(?:\d+_)?';
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public static function defaultRules(): array
    {
        $ownAddress = self::ownAddressPattern();
        $ownOrigin = self::ownOriginPattern();

        return [
            self::rule(
                'SX-WAF-CRS-001',
                'SQL Injection Probe',
                'Detects boolean, UNION, stacked, metadata, and time-based SQL injection payloads.',
                'SQLi',
                'critical',
                ['query_string', 'body', 'headers', 'path'],
                [
                    // "1e0union" and "\Nunion" need no space. The table and the values must look like SQL, because "union table" is ordinary.
                    '~(?:\b|(?<=\d)|(?<=\\\\N))union\b' . self::SQL_SHORT_GAP . '(?:[\s(]++|/(?!\*))*+(?:(?:all|distinct(?:row)?)\b' . self::SQL_SHORT_GAP . '(?:[\s(]++|/(?!\*))*+)?' . self::SQL_SHORT_GAP . 'select\b'
                        . '|(?:[\'"\x60)\d]|\\\\N)\s*union\b' . self::SQL_SHORT_GAP . '(?:(?:all|distinct)\b' . self::SQL_SHORT_GAP . ')?(?:values' . self::SQL_SHORT_GAP . '(?:row' . self::SQL_SHORT_GAP . '\(|\(' . self::SQL_SHORT_GAP . '(?:@|0x|\w+\(|(?:[\d\'"(-]|null\b)[^()\r\n]{0,200}?(?:\([^()\r\n]{0,200}+\)[^()\r\n]{0,200}?)?,))|table\b' . self::SQL_SHORT_GAP . '(?:\x60|\w*_\w++(?!\s*=)))~i',
                    // Any list of columns, calculations and functions, when the table has a name with "_" as in WordPress, or is a sub-query.
                    '~(?:^|[=(\'";])' . self::SQL_SHORT_GAP . 'select\b' . self::SQL_SELECT_LIST . 'from\b[\s(]*' . self::SQL_SHORT_GAP . '(?:\{\s*\w+[\s(]+)?[\\\\"\[]*(?:\x60|[\w$.]*\w_\w[\w$.]*+(?!\s*=)|(?<=[\s(/])select\b)~i',
                    '~(?:\(|(?:^|[=\'";])\s*(?!' . self::SQL_PLAIN_SELECT . '))\s*select\b\s*(?:(?:all|distinct)\b\s*)?(?!all\s)(?:\*|[\w.$\x60"\[\]]+(?:(?!\(e?s\))\s*' . self::SQL_BRACKETS . ')?|' . self::SQL_BRACKETS . ')(?:\s*,\s*(?:[\w.$\x60"\[\]]+(?:(?!\(e?s\))\s*' . self::SQL_BRACKETS . ')?|' . self::SQL_BRACKETS . '))*\s*\bfrom\b(?!\s+' . self::SQL_NOT_A_TABLE . ')~i',
                    // Require statement shape. Sentences such as "delete a photo from my album" are ordinary text.
                    '~\binsert\b' . self::SQL_GAP . '(?:(?:low_priority|delayed|high_priority|ignore|overwrite|or' . self::SQL_GAP . '\w+)\b' . self::SQL_GAP . '){0,8}+into\b' . self::SQL_GAP . self::SQL_TABLE . self::SQL_GAP . '(?:\((?:[^()]++|\([^()]*+\))*+\)' . self::SQL_GAP . ')?\(*(?:values?\b|partition\s*\(|with\s+\w+\s+as\s*\(|(?:exec|execute)\b|output\s+(?:inserted|deleted)\.|select\b|table\b|default\b|set\b' . self::SQL_GAP . self::SQL_COLUMN . self::SQL_GAP . '=)~i',
                    '~\bupdate\b' . self::SQL_GAP . '(?:(?:low_priority|ignore|only|or' . self::SQL_GAP . '\w+)\b' . self::SQL_GAP . '){0,8}+' . self::SQL_TABLE_REFERENCE . '(?:' . self::SQL_GAP . ',' . self::SQL_GAP . self::SQL_TABLE_REFERENCE . '){0,4}' . self::SQL_GAP . '\bset\b' . self::SQL_GAP . '\(?' . self::SQL_COLUMN . self::SQL_GAP . '\)?\s*:?=~i',
                    '~\bupdate\b.{1,160}\bjoin\b.{1,160}\bset\b' . self::SQL_GAP . '\(?' . self::SQL_COLUMN . self::SQL_GAP . '\)?\s*:?=~is',
                    '~\bdelete\b(?:' . self::SQL_COMMENT . '|(?!\bfrom\b)[^;]){0,160}+\bfrom\b' . self::SQL_GAP . self::SQL_TABLE_REFERENCE . self::SQL_GAP . '(?:\b(?:where\b[^;&]{0,160}?(?:[=<>]|\b(?:like|regexp|rlike|between)\b' . self::SQL_GAP . '(?:binary\b' . self::SQL_GAP . ')?(?:[\'"(\d@]|\w+\(|\w*_\w)|\bexists' . self::SQL_GAP . '\(|\bin' . self::SQL_GAP . '\(|\bis\s+(?:not\s+)?null\b)|where\b[\s(\'"]*\d|limit\s+\d|order\s+by\b|using\s+[\w\x60"]+\s+(?:where|join|inner|left)\b|(?:inner|left|right|cross)\s+join\b))~i',
                    '~\bdelete\b' . self::SQL_GAP . '(?:(?:low_priority|quick|ignore)\b' . self::SQL_GAP . ')*from\b' . self::SQL_GAP . '(?:' . self::SQL_TABLE . self::SQL_GAP . '(?:;|--|\#|/\*)|[\w$]*[_\x60"\[.][\w$.\x60"\[\]]*(?:$|[\s;&)\'"]))~i',
                    '~\bdrop\b' . self::SQL_GAP . '(?:temporary\b' . self::SQL_GAP . ')?table\b' . self::SQL_GAP . '(?:if\s+exists\b' . self::SQL_GAP . ')?[\'\#]?' . self::SQL_TABLE . '~i',
                    '~(?:[\'"\x60)\d]|=[^&\s;]{0,100})\s*;\s*(?:(?:insert\b.{0,160}\binto|update\b.{0,160}\bset|drop\b' . self::SQL_GAP . '(?:temporary\b' . self::SQL_GAP . ')?table)\b|(?:(?:truncate|alter|rename|create)\s+table|replace\s+into)\s+["\x60]?\w*_\w|truncate\s+["\x60]?\w*_\w++["\x60]?\s*(?:\z|[;&\#"\'\r\n]|--))~is',
                    // A complete DELETE directly after a semicolon. It may name an alias from its own table list.
                    '~;' . self::SQL_GAP . self::SQL_DELETE . '(?:from\b' . self::SQL_GAP . self::SQL_TABLE . '(?:[^\S\r\n]*+(?:$|[\r\n&"\'}\]);])|' . self::SQL_GAP . '(?:where|returning|limit|using|order\s+by)\b)'
                        . '|([\w$]++)(?:\.\*)?' . self::SQL_GAP . 'from\b' . self::SQL_GAP . '(?:' . self::SQL_TABLE . self::SQL_GAP . '(?:as\b' . self::SQL_GAP . ')?)?\1\b)~i',
                    // After a value the table may be followed by anything.
                    '~(?:[\'"\x60)\d]|=[^&\s;]{0,100})\s*;' . self::SQL_GAP . self::SQL_DELETE . '(?:[\w$]++(?:\.\*)?' . self::SQL_GAP . 'from\b' . self::SQL_GAP . '(?:\\\\?[\x60"\[]|[\w$]*_)|from\b)~i',
                    // The patterns with a name also match some ordinary text. The first word selects the check in isPlainText().
                    'sql comparison' => '~(?:[\'"\x60)]|(?:^|[?&,\s])(?:[a-z_][\w.\[\]-]*=)?\d+|' . self::JSON_NUMBER_TEXT . ')\s+(?:or|and|xor)\s+[0-9a-z_\'"]+\s*=\s*[0-9a-z_\'"]+'
                        // "Temperatures of -5 and 5 = cold" and "2.5 or 3 = 6" are ordinary, so after such a number a name must be compared.
                        . '|(?<![^?&,\s="])(?=-|\d+[.e])-?\d+(?:\.\d+)?(?:e\d+)?\s+(?:or|and|xor)\s+[a-z_]\w*\s*=\s*[\d\'"]~i',
                    // The same without spaces or with other signs. A sentence has these only by accident, so the two sides must be numbers or
                    // quoted texts, and "bague d'or 18 = 750" must not count.
                    'sql condition' => '~(?:(?<![^\w][dl])[\'"]\)*+[\s+]*+(?:(?:or|and|xor)' . self::SQL_SHORT_GAP . '\(*(?:(?:[\'"][^\'"\r\n]{0,60}[\'"]|(?<=[\s(+/])\w+|\d+)\s*(?:=|<>|!=|<=>)|(?:[\'"]\w{0,60}[\'"]|\d+)\s*[<>])\s*[\d\'"]|(?:\|\||&&)' . self::SQL_SHORT_GAP . '(?:\d+\s*(?:=\s*\d|\#|--)|[\'"]\w*[\'"]\s*=\s*[\'"]))'
                        . '|(?:(?<![^?&,\s="])' . self::SQL_NOT_A_RESULT . '-?\d++(?:\.\d++)?+|(?<=/)\d++(?=[^\r\n]{0,60}/)|[)\'"])\s*\b(?:or|and|xor|having)\b[\s(]*+(?<n>[\'"]?\b\d+\b[\'"]?)\s*(?:(?:<?=>?|(?:not\s+)?(?:r?like|regexp))\s*\k<n>|(?:not\s+)?between\s+\k<n>\s+and\s+\k<n>)(?![\w.])'
                        . '|(?<![^?&\s="])(?<![^:]\s)' . self::SQL_NOT_A_RESULT . '-?\d++\)*+(?:\s+(?:or|xor)\s+(?:(?:true|not\s+(?:false|0))\b' . self::SQL_VALUE_END . '|\(*\d+\s*[<>]=?\s*\d)|\s*\|\|\s*\d+\s*(?:=\s*\d|\#|--))'
                        // "Size: 10 || 20" is ordinary. Only a value that is nothing else and always true counts.
                        . '|(?<![^?&="\r\n])(?<b>\d++)\s*\|\|\s*(?:1|\k<b>)(?!\d)\s*(?:["&\r\n]|\z))~i',
                    // A name with a quote and a comment, and nothing else, as in "admin'-- -".
                    '~(?:[?&=]|' . self::JSON_TEXT_START . ')(?:[\w.@-]{1,64}+\'|[a-z_][\w.@-]{0,63}+\\\\?")\)*\s*(?:\#|--(?:[\s+]*-)?)\s*(?=\z|[&\r\n]|"\s*[,}\]]|\s[\w-]+[:=])~i',
                    '~\b(?:or|and)\s+[\'"][^\'"\r\n]+[\'"]\s*=\s*[\'"]~i',
                    '~\border\s+by\s*\(?\s*case\s+when\b'
                        // A condition with a sign, or a complete CASE. "(case when a user has left, then the session should end)" is a sentence.
                        . '|[(,=]\s*case\s+(?:[^\s&]{1,40}\s+)?when\b(?=(?:(?!\bthen\b)[^&]){1,200}+then\b(?:(?!\bend\b)[^&]){1,200}+end\b)(?:(?=\s*\d+\s+then\b|(?:(?!\bthen\b)[^&=<>(]){0,200}+[=<>(]|(?:(?!\bthen\b)[^&]){0,200}?\b(?:(?:r?like|regexp)\s+(?:[\'"@]|0x)|is\s+(?:not\s+)?null\b))'
                        . '|(?:(?!\bthen\b)[^&]){1,200}+then\b(?:(?!\belse\b)[^&]){1,200}+else\b(?:(?!\bend\b)[^&]){1,200}+end\s*[),])~i',
                    // A sort field with a calculation. The words alone are ordinary: "order=best case first" and "Order: 2 lamps, if (available, of course)".
                    '~(?<![^?&\s,{"\'])order_?by\s*["\']?\s*[=:]\s*["\']?\s*\(*\s*case\s+when\b'
                        . '|(?:(?<![^?&\s])(?:order_?by|sort(?:_?(?:by|order))?|order)=|["\'](?:order_?by|sort(?:_?(?:by|order))?|order)["\']\s*:\s*["\'])(?:[\s(+-]|[\w.\x60]{1,64}+\s*(?:(?:asc|desc)\b\s*)?,){0,10}+'
                        . '(?:case\s+when\b|(?:if|elt|field|rand)(?:\((?:[^&"\r\n)]{0,80}?(?:[=<>(]|\blike\b)|[\w.\s]*,)|\s+\([^&"\r\n]{0,80}?,[^&"\r\n]{0,80}?,))~i',
                    '~/\*!\d{0,6}\s*(?:union|select|insert|update|delete|drop)\b~i',
                    // Require SQL context for trailing comments. Markdown headings and rules are ordinary text.
                    'sql comment' => '~\b(?:union|select|insert|update|delete|drop|or|and)\b\s*(?:/\*|--(?!-)|\#)~i',
                    // "and <b>" and "and (max-width:" are never SQL. The marks "<!--" and "-->" of the block editor are no SQL comments.
                    'sql later comment' => '~(?:[\'"\x60)]|\b\d+)\s+(?:or|and|union|select)\b(?!\s*(?:</?[a-z]|\([a-z-]+:(?!=)))[^\r\n]{0,240}(?:--(?:(?<!<!--|003c!--|&lt;!--)|(?=[\d(]))(?!>|\\\\+u003e|&gt;)|/\*|\*/|\#)~i',
                    // "sleep (8 hours)" and "Benchmark (2024, 2025)" are ordinary text. BENCHMARK needs two values and a large number.
                    '~\b(?:(?:sleep|benchmark)(?:\(|\s*/\*)|sleep' . self::SQL_CALL . '(?!' . self::SQL_ORDINARY_BRACKET . ')|benchmark' . self::SQL_CALL . '(?!' . self::SQL_ORDINARY_BRACKET . '|(?:[^,()\'"\x60\#/-]|-(?!-))*+\)|\s*\d{1,5}\s*,\s*\d{1,5}\s*\))'
                        . '|waitfor\s+delay\b|get_lock(?<!->get_lock|-&gt;get_lock|u003eget_lock|::get_lock|[$.]get_lock)' . self::SQL_CALL . '\s*(?:0x|\d|\w+\(|(?<=(?:and|xor|ect)\sget_lock\(|[\s(]or\sget_lock\(|[,+*|&(^-]get_lock\()[\'"])[^,]{0,200},\s*\d)~i',
                    '~\b(?:information_schema|sysobjects|systables)\b|@@(?:(?:global|session)\.\w+|version(?:_\w+)?|(?:data|base|tmp|plugin_)dir|hostname|port|socket|secure_file_priv|sql_mode|server_(?:id|uuid)|local_infile|(?:super_)?read_only|(?:general|slow_query)_log(?:_file)?|log_\w+|have_\w+|innodb_\w+|character_set_\w+|collation_\w+)\s*(?:[=>]|<(?!\\\\*/|[a-z!])|(?:not\s+)?(?:r?like|regexp|between|in\s*\())~i',
                    // Functions that read one letter of a result, print it in an error, or use files of the server. The names alone, and
                    // calls with a PHP variable, are ordinary in tutorials.
                    '~\b(?=[abcefghijlmnorsu]\w*+\s*+[(/\#\\\\+\xA0\xC2-])(?<!->|-&gt;|u003e|::|[$.])(?:(?:ascii|ord|hex|bin|conv|(?:char_|octet_|bit_)?length|strcmp|find_in_set|locate|instr)' . self::SQL_CALL . '\s*(?:(?:substr(?:ing)?|mid|left|right)' . self::SQL_CALL . '(?!\s*\$)(?=[^\r\n&]{0,40}?(?:\b(?:database|schema|user|version|current_user|session_user|system_user)' . self::SQL_CALL . '\s*\)|\(\s*select\b|@@\w))|(?:database|schema|user|version|current_user|session_user|system_user)' . self::SQL_CALL . '\s*\)|\(\s*select\b|@@\w)'
                        // Without one of these, only a comparison of the result shows that this is not a line of ordinary code.
                        . '|(?:ascii|ord|bin|conv)' . self::SQL_CALL . '\s*(?:substr(?:ing)?|mid|left|right)' . self::SQL_CALL . '(?!\s*\$)(?:[^()\r\n]++|\([^()\r\n]*+\))*+\)[\s)]*+(?:[=<>^|*/%!+-]|&(?!\w+=)|(?:not|r?like|regexp|in|between|div|mod)\b)'
                        . '|(?:substr(?:ing)?|mid|left|right)' . self::SQL_CALL . '\s*(?:\(\s*select\b|(?:database|schema|user|current_user|session_user|system_user)' . self::SQL_CALL . '\s*\)|@@\w)|(?:extractvalue|updatexml)' . self::SQL_CALL
                        . '|(?:gtid_sub(?:set|tract)|json_keys|st_\w{3,9}fromgeohash|uuid_to_bin|bin_to_uuid|name_const)' . self::SQL_CALL . '\s*(?:\(|@@|select\b|(?:concat(?:_ws)?|group_concat|mid|substr(?:ing)?|cast|convert|ifnull|hex|database|user|version|current_user|schema)' . self::SQL_CALL . ')'
                        // "=IF(5>3,"yes","no")" and "=IF(5>3,1,0)" are formulas of a table. As SQL, the second one is only a fixed number.
                        . '|(?!(?<!and\s|or\s|[(,+*/|&^-])if\s?\(\s*\d++\s*[<>]\s*\d++\s*,\s*\d++\s*,\s*\d++\s*\)(?:\s*(?:\z|[\r\n&]|\\\\*"|\\\\[nr]|<(?:\\\\*/|br\b))|\s+(?:in\s+[a-z]|(?!' . self::SQL_OPERATOR_WORD . '|' . self::SQL_AFTER_TABLE . ')[a-z])))(?:if|elt|make_set|field)' . self::SQL_CALL . '\s*\(*\d+\s*(?:[=<>]|like\b)\s*\d+\)*\s*,(?!\s*\\\\*"[a-z])|load_file' . self::SQL_CALL . '\s*(?:0x|\(|@|[\'"\\\\]+(?:[/\\\\]|[a-z]:)|(?:concat|char|unhex|select)\b))'
                        . '|\binto\b' . self::SQL_SHORT_GAP . '(?:out|dump)file' . self::SQL_SHORT_GAP . '\\\\*[\'"][^\'"\r\n]{0,200}?(?:/|\\\\++(?![\'"]))'
                        . '|\(\s*select' . self::SQL_SHORT_GAP . '\(*\s*(?:case\s+(?:[^\s&]{1,40}\s+)?when\b|(?:concat(?:_ws)?|elt|if|ifnull|cast|convert|char|hex)\((?![a-z\s]*\))|(?:database|schema|user|version|current_user)\(\s*\)|@@\w)~i',
                ],
                60,
                'CWE-89',
                'A03:2021 Injection'
            ) + [
                'needs' => self::SQL_NEEDS,
                // Two more patterns that also match ordinary text: "Drop table lamp in the porch" and a search for "sleep (8 hours)",
                // where the address has plus signs for the spaces.
                'checks' => [8 => 'sql', 17 => 'field'],
            ],
            self::rule(
                'SX-WAF-CRS-002',
                'Path Traversal / LFI Probe',
                'Detects traversal markers, null-byte probes, and sensitive local file access.',
                'LFI',
                'high',
                ['uri', 'query_string', 'body', 'headers', 'field_values'],
                [
                    '~\.\.[/\\\\]~i',
                    '~%2e%2e(?:%2f|/|\\\\)~i',
                    '~/(?:etc/passwd|etc/shadow|proc/self/environ)\b~i',
                    '~(?:c:\\\\windows|boot\.ini|win\.ini)~i',
                    '~(?:%00|\\\\x00)~i',
                ],
                45,
                'CWE-22',
                'A01:2021 Broken Access Control'
            ) + [
                'field_patterns' => ['field_values' => [self::SYSTEM_FILE_VALUE]],
            ],
            self::rule(
                'SX-WAF-CRS-003',
                'Cross-Site Scripting Probe',
                'Detects script tags, dangerous protocols, event handlers, and browser execution payloads.',
                'XSS',
                'high',
                ['query_string', 'body', 'headers', 'path'],
                [
                    // The second part finds a tag without its ">", which the next tag of the page closes. It reads the rest of the
                    // text once up to an address in "src". When there is none, no later start can match. In SVG, "href" counts too.
                    '~<\s*script(?:\s+[^>\s][^>]*+>|/[^>]*+>|\s*>[^<]*+(?:<(?!\s*/\s*script\b)[^<]*+)*+<\s*/\s*script\b'
                        . '|(?=[\s/])(?:[^>s]++|s(?!(?<=[\s/"\']s)rc' . self::TAG_ADDRESS . '))*+(?:(?=s)|(*SKIP)(*FAIL)))'
                        . '|<\s*svg\b(?:[^<]++|<(?!\s*script\b))*+(*SKIP)<\s*script(?=[\s/])(?:[^>h]++|h(?!(?<=[\s/"\':]h)ref' . self::TAG_ADDRESS . '))*+(?=h)~i',
                    // The patterns with a name also match some ordinary text. The first word selects the check in isPlainText().
                    'script address' => '~' . self::SCRIPT_URL . '(?!' . self::SCRIPT_TITLE . ')~i',
                    // Reads a tag once up to one of the names. When there is none, no later start in it can match.
                    '~<\s*(?:iframe|object|embed|svg|img)\b(?:[^>os]++|[os](?!(?<=o)n(?:load|error)|(?<=s)rcdoc))*+(?:(?=[os])|(*SKIP)(*FAIL))~i',
                    // The first part reads a tag once up to a script call. When there is none, no later start in it can match.
                    '~(?:<(?:[^>aceps]++|[aceps](?!(?<=a)lert' . self::CALL . '|(?<=c)onfirm' . self::CALL . '|(?<=p)rompt' . self::CALL . '|(?<=e)val' . self::CALL . '|(?<=s)et(?:timeout|interval)' . self::CALL . '))++(?:(?=[aceps])|(*SKIP)(*FAIL))'
                        . '|\b(?:href|src|data|style)\s*=|["\'`;])\s*(?:alert|confirm|prompt|eval|settimeout|setinterval)' . self::CALL . '~i',
                    // An address needs the comma. "metadata: text/html" is ordinary text.
                    '~(?<![a-z0-9])data\s*:\s*text/html\s*(?:[;,]|&(?:\#|comma\b|semi\b))~i',
                    // The end of a text in a script, then a call or a new address: '-alert(1)-' and ';location='//example.com'//.
                    // With spaces only signs count that never stand between a text and a call in ordinary code.
                    '~["\'\x60](?:(?:(?:[-+*/%|^,?:<=&]|>[>=]){1,3}|[ ]*[-/%^][ ]*(?=\(?\w++\)?[(\x60]\s*(?:["\'\x60/\d]|(?:document|window|location|self|top|name|atob)\b)))\(?(?:alert|confirm|prompt|eval|fetch|import|settimeout|setinterval|(?-i:Function))\)?[(\x60]'
                        . '|[)}\]]{1,3}(?:[-+*/%|^,?:<=&]|>[>=]){1,3}\(?(?:alert|confirm|prompt|eval)\)?[(\x60]'
                        . '|[)}\]]{0,3};(?:(?:fetch|import)\(|(?:(?:window|document|self|top|parent)\.)?location(?:\.href)?\s*=\s*(?:["\'\x60]\s*(?:https?:|[/\\\\])|name\b|atob\()|(?:(?:window|document|self|top|parent)\.)?location\.(?:assign|replace)\())'
                        . self::BREAKOUT_END . '~i',
                ],
                45,
                'CWE-79',
                'A03:2021 Injection'
            ) + ['needs' => [2 => '~(?:(?<=a)lert|(?<=con)firm|(?<=pro)mpt|(?<=e|er)val|(?<=ti)meout)' . self::CALL . '~i']],
            self::rule(
                'SX-WAF-CRS-003A',
                'HTML Event Handler Probe',
                'Detects inline HTML event-handler attributes while using a challenge action to reduce false positives.',
                'XSS',
                'medium',
                ['query_string', 'body', 'headers', 'path'],
                [
                    // Keep coverage for new browser events while allowing ordinary words such as "online = yes".
                    '~' . self::EVENT_NAME . '~i',
                ],
                25,
                'CWE-79',
                'A03:2021 Injection',
                'SHIELD-X managed, OWASP CRS inspired',
                'challenge'
            ),
            self::rule(
                'SX-WAF-CRS-003B',
                'Page Markup Injection Probe',
                'Notes tags that can redirect a page, load its styles from elsewhere, or send its forms to another site.',
                'XSS',
                'low',
                ['query_string', 'body'],
                [
                    // Authors use some of these tags in their own pages, so this rule only writes to the log.
                    '~<\s*(?:base\b[^<>]{0,512}?\bhref\s*=|meta\b[^<>]{0,512}?\bhttp-equiv\s*=\s*+["\']?\s*+refresh|link\b[^<>]{0,512}?\brel\s*=\s*+["\']?\s*+(?:stylesheet|import)|style\b[^<>]{0,256}>[^<]{0,2048}?@import'
                        . '|[a-z][^<>]{0,512}?[\s/"\'](?:formaction|x-init|hx-on[\w:.-]{0,60})\s*=)~i',
                ],
                5,
                'CWE-79',
                'A03:2021 Injection',
                'SHIELD-X managed, OWASP CRS inspired',
                'log'
            ),
            self::rule(
                'SX-WAF-CRS-004',
                'Command Injection Probe',
                'Detects shell chaining, command execution syntax, and execution-parameter probes.',
                'RCE',
                'critical',
                ['query_string', 'body', 'path', 'cookie_values', 'header_values'],
                [
                    // The patterns with a name also match some ordinary text. The first word selects the check in isPlainText().
                    // "HTML &amp; PHP" and "?page=2&amp;id=7" are written that way in ordinary HTML. A shell needs small letters.
                    'chain' => '~(?:(?<!&amp)(?<!&amp;amp)(?<!&nbsp)(?<!&[gl]t)(?<!&[nm]dash)(?<!&bull)(?<!&\#8211)(?<!&\#8212);|\||&&)\s*(?:(?-i:' . self::CHAINED_COMMAND . ')|whoami\b)'
                        . '|(?<!\s)&(?:amp|nbsp|[gl]t|[nm]dash|bull|\#821[12]);\s*(?-i:(?:id|whoami|uname)' . self::COMMAND_END
                        // A shell reads "1&amp;cat<file" as three commands. Only signs that no text has after such a word: "html&amp;php<br>" and
                        // "dog&amp;cat food" are text.
                        . '|' . self::CHAINED_COMMAND . '\s*(?:<(?!/?[a-z][a-z0-9]{0,15}(?:\s[^<>]*)?/?>)\s*[\w./\~$*?"\']|\s[\w-]{1,64}(?:\.[\w-]{1,64}){1,8}/[\w.*?-])'
                        . '|chmod\s+(?:[0-7]{3,4}|[ugoa]{0,4}[+=-][rwxst]{1,5})\s+\S|chown\s+[\w-]{1,32}:|(?:nc|netcat)\s+[\w.-]{1,100}\s+\d)~i',
                    // A new line counts only after a first line that a tool could use, such as an address or a number. People also paste commands
                    // into longer texts, or write "Hello" and then "curl -I https://example.com gives 200".
                    '~(?:[;|]|&(?!(?:amp|[gl]t|quot|nbsp|\#\d{1,6});)|' . self::VALUE_START . '(?:(?=[\w@:/-]{0,64}(?:\d|\.\w))[\w.@:/-]{1,64}+|localhost|\w?)(?<!:)(?:[\r\n]|\\\\[rn])(?:\s|\\\\[rn])*+)\s*+[({!]?\s*+["\']?(?=[a-z/\\\\])(?:'
                        . '(?:(?-i:sudo|nohup|command|env|exec|time|setsid|busybox)\s++(?:-\w{1,8}\s++)?){0,2}\\\\{0,2}' . self::COMMAND_LINE
                        . '|(?-i:sudo|nohup|setsid|busybox)\s++(?-i:' . self::CHAINED_COMMAND . ')(?!\s*[=:])|(?-i:command|env|exec)\s++(?-i:' . self::CHAINED_COMMAND . ')' . self::COMMAND_END
                        // A program by its path, also as /???/c?t, and a name with quotes or signs inside that a shell removes.
                        . '|/(?:usr/(?:local/)?)?s?bin/[\w?*\[]|/(?!\*\*/)[\w*?]{0,8}[*?]{2}[\w*?]{0,8}/[\w*?]'
                        . '|(?-i:[a-z]{1,8}(?:(["\'])[a-z]{0,8}\1|\\\\{1,2}(?![nrtbfu])|\$[@*])[a-z]{1,8})' . self::COMMAND_GAP . '(?:' . self::COMMAND_OPTION . '|' . self::COMMAND_FILE . '|https?:)'
                        . '|(?<=\{)(?-i:' . self::CHAINED_COMMAND . '|ls|rm|ping),[^\s{}]{0,100}[/.-][^\s{}]{0,100}\}'
                        . '|(?-i:whoami|ifconfig|printenv)' . self::COMMAND_END . ')'
                        // Not a list or a table of words: "dev | env | prod".
                        . '|(?:[;|]|&&)\s*(?-i:ls|(?:(?<=[^a-z\s][;|&])|(?<=[^a-z\s][;|&]\s)|(?<=\d\s[;|&]\s))env)(?!\s\|\s)' . self::COMMAND_END
                        . '|' . self::VALUE_START . '\s*' . self::IP_ADDRESS . '\s*(?:[;|&\r\n]|\\\\[rn])++\s*(?-i:id|ls|pwd|env|dir|ps|ver|hostname)' . self::COMMAND_END . '~i',
                    'backticks' => '~`[^`]+`~',
                    // jQuery in a message: $(document).ready(...), $("#menu").hide().
                    '~\$\((?!(?:document|window|this)\)\s*\.|\s*(["\'])[.\#][\w -]{1,64}\1\s*\)\s*\.[a-z]+\()[^)]+\)~',
                    // Fields with these names are also ordinary: "?cmd=view", "?exec=1", "my system = Windows 11".
                    '~\b(?:cmd|exec|system|passthru|shell_exec)\s*=\s*["\']?(?:(?-i:' . self::CHAINED_COMMAND . '|(?:ls|dir|pwd|ps|env|echo|printf|ping|sleep|nslookup|find|rm|ifconfig|ipconfig|netstat|uptime|hostname|systeminfo|tasklist|ver|df|set|net|type|powershell)\b)(?!-)'
                        . '|' . self::COMMAND_LINE . '|\.{0,2}/[\w.*?-]+(?:/|\s|$))'
                        . '|\b(?:cmd|exec|passthru|shell_exec)\s*=\s*(?:[^&\r\n]{0,200}[;|<>\x60$]|["\']?[\w.\\\\-]{1,64}' . self::COMMAND_GAP . '(?:' . self::COMMAND_OPTION . '|' . self::COMMAND_FILE . ')'
                        . '|(?-i:sudo|nohup|env|command|date(?=\s+[+-])|expr|cp|mv|touch|mkdir|kill|getent|mount|ip|mysqldump|wp|git|e?grep|(?:user|group)(?:add|del|mod)|adduser|passwd)\s+[\w+-]|(?-i:printenv)\b|[a-z]{1,8}(?:(["\'])[a-z]{0,8}\1|\\\\{1,2}(?![nrtbfu]))[a-z])'
                        // "system=touch screen", "system=git hosting" and "system=wp theme" are text.
                        . '|\bsystem\s*=\s*["\']?(?-i:(?:sudo|nohup|expr|mkdir|getent|mysqldump|e?grep|(?:user|group)(?:add|del|mod)|adduser|passwd)\s+[\w+-]|(?:cp|mv)\s+[\w.*-]{1,80}\s+[\w.*-]|kill\s+\d|date\s+\+|printenv\b|ip\s+(?:addr|route|link)\b'
                        . '|git\s+(?:clone|pull|push|config|checkout)\s+[\w.-]|wp\s+(?:user|option|plugin|theme|db|config|core|cron|eval-file|eval|post|role|super-admin|search-replace|package|shell)\s+[\w-])~i',
                    // "filter=system" is also an ordinary filter.
                    '~(?<![^?&\s,{"\'])(?:fn|func(?:tion)?|callback|callable|cb|(filter|handler))\s*["\']?\s*[=:]\s*["\']?\\\\{0,4}(?:(?(1)(*FAIL)|(?:system|exec|assert))'
                        . '|passthru|shell_exec|popen|proc_open|pcntl_exec|phpinfo|file_put_contents|call_user_func(?:_array)?|create_function|wp_insert_user)(?=$|[&\s,"\'}\]])~i',
                ],
                55,
                'CWE-77',
                'A03:2021 Injection'
            ) + [
                'needs' => [
                    // A separator and then a word that is not the name of a field. The keys 0 and 1 also exist in 'field_patterns' below,
                    // so these two checks cover both patterns with that key. In a row of line breaks only the last one counts.
                    0 => '~\$\(|\x60|(?:[;|&]\s*+|(?:[\r\n]|\\\\[rn])[^\S\r\n]*+)(?:[({!]\s*+)?["\']?(?:/|\\\\(?![rn])|[a-z][\w.-]*+(?:["\'\\\\$@\s;|&<>),]|\z))~i',
                    1 => '~\$\(|(?:[;|]|&&)\s*' . self::CHAINED_COMMAND . '~i',
                    2 => '~=(?<=\s=|cmd=|exec=|system=|passthru=)~i',
                    3 => '~[=:]\s*["\']?\\\\{0,4}(?:system|exec|assert|passthru|shell_exec|popen|proc_open|pcntl_exec|phpinfo|file_put_contents|call_user_func|create_function|wp_insert_user)~i',
                ],
                'checks' => [1 => 'substitution'],
                'field_patterns' => array_fill_keys(['path', 'cookie_values'], [self::COMMAND_SUBSTITUTION, self::COMMAND_WITH_TARGET])
                    + ['header_values' => [self::COMMAND_SUBSTITUTION]],
            ],
            self::rule(
                'SX-WAF-CRS-005',
                'SSRF Metadata Probe',
                'Detects cloud metadata endpoints, loopback URLs, and private network URL probes.',
                'SSRF',
                'high',
                ['query_string', 'body', 'path', 'cookie_values'],
                [
                    self::METADATA_HOST,
                    self::ODD_INTERNAL_HOST,
                    '~' . self::FETCH_FIELD . '(?:gopher|dict|ldap|tftp)://~i',
                    // The site's own address is no secret. On a local copy or in a company network it is such an address.
                    '~' . self::FETCH_FIELD . '(?!' . $ownOrigin . ')(?:https?|ftp)://(?:' . self::INTERNAL_HOST . '|' . self::INTERNAL_NAME . ')~i',
                    // Other spellings of 127.0.0.1. A text or search may name 127.0.0.2.
                    '~' . self::FIELD_START . '|image|img|icon|link|href|host' . self::FIELD_END . '(?!' . $ownOrigin . ')https?://127\.(?!0\.0\.1(?![\d.]))\d+(?:\.\d+){0,2}\.?(?=[:/?\#&"\'\s\\\\]|$)~i',
                    // As a whole value in any field, but not "gopher://localhost is old" in a text.
                    '~(?:^|[=,]|[:\[,]\s*")\s*(?:gopher|dict|ldap|tftp)://' . self::INTERNAL_HOST . '[^\s&"]*+(?![ +]+\w)|\bhttps?://[^/?\#@\s&"]{1,200}@' . self::INTERNAL_HOST . '~i',
                ],
                45,
                'CWE-918',
                'A10:2021 Server-Side Request Forgery'
            ) + [
                // Styles hold codes such as "\\201C", so the colon of the address is needed.
                'needs' => '~:[/\\\\]{2}(?:[\d\[]|localhost|metadata\.goog|instance-data|(?:(?<=//)|(?![/\\\\]))[^/?\#\s&"]{0,200}(?:@|\.io|\.me))|\.254\.|\.(?:google|ec2)\.internal|\.azure\.com|(?<=gopher|dict|ldap|tftp)://~i',
                // A cookie can repeat the address of a search, so there the same places count as in the address.
                'field_patterns' => ['path' => ['~' . self::METADATA_NAME . '~i'], 'cookie_values' => [self::METADATA_HOST . 'm']],
            ],
            self::rule(
                'SX-WAF-CRS-006',
                'Header Injection Probe',
                'Detects CRLF header injection and response-splitting markers.',
                'Header',
                'medium',
                ['header_values', 'query_string', 'body'],
                [
                    // Messages contain lines such as "Phone: 123", so require a header name. Words that are also
                    // ordinary labels need a header value.
                    '~(?:\r|\n|%0d|%0a)\s*(?:'
                        . 'x-(?!rays?\s*:)[a-z0-9-]+|set-cookie2?|cookie|content-[a-z-]+|access-control-[a-z-]+|sec-[a-z-]+|proxy-[a-z-]+|if-[a-z-]+|accept(?:-[a-z]+)?'
                        . '|transfer-encoding|mime-version|reply-to|return-path|cache-control|pragma|etag|last-modified|authorization|www-authenticate|user-agent|referer|forwarded'
                        . '|strict-transport-security|referrer-policy|permissions-policy|clear-site-data|retry-after|keep-alive|upgrade-insecure-requests|true-client-ip|cf-connecting-ip'
                        . '|location(?=\s*:\s*(?:[a-z][a-z0-9+.-]*:|/))|b?cc(?=\s*:[^\r\n]{0,200}@)|host(?=\s*:\s*[\w-]+[.:][\w.:-]+)|refresh(?=\s*:\s*\d)|status(?=\s*:\s*[1-5]\d\d\b)'
                        . '|connection(?=\s*:\s*(?:close|keep-alive|upgrade)\b)|upgrade(?=\s*:\s*(?:websocket|h2c)\b)|link(?=\s*:\s*<)|expires(?=\s*:\s*(?:-?\d|[a-z]{3},))|server(?=\s*:\s*[\w-]+/\d)'
                        . ')\s*:~i',
                ],
                30,
                'CWE-113',
                'A03:2021 Injection'
            ) + [
                // A line break inside a header value or an address is not an ordinary message.
                'field_patterns' => array_fill_keys(['header_values', 'query_string'], ['~(?:\r|\n|%0d|%0a)\s*[a-z0-9-]+\s*:~i']),
            ],
            self::rule(
                'SX-WAF-CRS-007',
                'Dangerous HTTP Method',
                'Detects legacy debug and trace methods that should not reach WordPress.',
                'Method',
                'medium',
                ['method'],
                [
                    '~^(?:TRACE|TRACK|DEBUG)$~i',
                ],
                25,
                'CWE-749',
                'A05:2021 Security Misconfiguration'
            ),
            self::rule(
                'SX-WAF-CRS-008',
                'Template Injection Probe',
                'Detects common server-side template delimiters seen in SSTI probing.',
                'SSTI',
                'medium',
                ['query_string', 'body', 'path', 'cookie_values', 'header_values'],
                [
                    // {{name}} and {{first name}} are ordinary placeholders. Every other expression counts. When one "{{" has no
                    // "}}" after it, no later one has, so the search stops.
                    '~\{\{(?!\{?\s*(?:' . self::PLAIN_PLACEHOLDER . '|unsubscribe_url|order_number|company_name|tracking_url|order_date|billing_address)\s*\}\}|\{?\s*' . self::AD_PLACEHOLDER . '\s*\}\})(?:[^}]++|\}(?!\}))*+(?:\}\}|(*COMMIT)(*FAIL))~i',
                    '~\{%.*?%\}~s',
                    // Plain dotted placeholders are common in editor copy. Still check executable expressions.
                    '~\$\{(?!(?:[a-z_]\w{0,63}(?:\.[a-z_]\w{0,63}){1,8}|' . self::AD_PLACEHOLDER . ')\})[^}]++\}~i',
                    '~' . self::TEMPLATE_CALL . '~i',
                ],
                30,
                'CWE-94',
                'A03:2021 Injection'
            ) + [
                'field_patterns' => array_fill_keys(['path', 'cookie_values', 'header_values'], [self::TEMPLATE_PROBE]),
            ],
            self::rule(
                'SX-WAF-CRS-009',
                'Prototype Pollution Probe',
                'Detects prototype pollution keys commonly sent to JSON endpoints.',
                'Prototype Pollution',
                'medium',
                ['query_string', 'body'],
                [
                    // Between two words of a sentence these names are ordinary text.
                    '~(?:(?<=[a-z]{2}[ +])|(?<=[a-z]{2}%20))(?:__proto__|(?:constructor|object)\.prototype)(?=[.,!?]?(?:(?:[ +]|%20)[a-z]|\z|[\r\n&]|\\\\[nr]|"[}\],]))(*SKIP)(*FAIL)|__proto__|(?:constructor|object)\.prototype~i',
                    // The same names as nested form fields or JSON objects.
                    '~(?!\w+\.prototype)(?:constructor|object)(?=[^\w]{0,13}[{\["\'])' . self::PROTOTYPE_KEY . 'prototype(?:' . self::PROTOTYPE_KEY . '[\w$-]{1,64}){0,8}["\'\]\\\\\s]{0,6}[=:]~i',
                ],
                30,
                'CWE-1321',
                'A08:2021 Software and Data Integrity Failures'
            ) + ['needs' => '~proto(?:__|type)~i'],
            self::rule(
                'SX-WAF-WP-001',
                'WordPress Scanner User Agent',
                'Detects common automated WordPress scanner user agents.',
                'Scanner',
                'medium',
                ['user_agent', 'custom_header_values'],
                [
                    // A site can have such a word in its own address, and WordPress sends that address as its user agent.
                    '~(?:^|[^a-z0-9_./-])(?:wpscan|sqlmap|nikto|acunetix|nessus|masscan|zgrab|dirbuster|gobuster|nuclei|fuzz faster u fool|feroxbuster|wfuzz|whatweb|dirsearch|nmap scripting engine)(?![a-z0-9_])~i',
                ],
                30,
                'CWE-200',
                'A05:2021 Security Misconfiguration',
                'SHIELD-X managed'
            ) + [
                // Some servers repeat the address of the page in a header, such as /blog/nuclei/ or /?s=wpscan.
                'field_patterns' => ['custom_header_values' => ['~(?:^|[\s("])(?:wpscan|sqlmap|nikto|acunetix|nessus|masscan|zgrab|dirbuster|gobuster|nuclei)(?:$|[\s/;,:)"])~i']],
            ],
            self::rule(
                'SX-WAF-WP-002',
                'Sensitive WordPress File Probe',
                'Detects probes for site configuration, version-control metadata, backups, and database exports.',
                'WordPress',
                'high',
                ['uri', 'query_string', 'path', 'field_values'],
                [
                    // Names inside a web address, such as market.envato.com, are not files.
                    '~(?:^|[?&\s])s=\.env[\w.-]*(?=[&\#\r\n]|$)|' . self::SEARCH_WORDS . 'wp-config\.php|(?<![a-z0-9])\.env|\.envs?(?![a-z])|debug\.logs?(?![a-z])|backup\.(?:zipx?|sql|tar(?:ball)?|gz(?:ip)?)(?![a-z])~i',
                    // A WordPress search may name a file, but not a path. The host of a web address is not a file either:
                    // https://foo.sql.com/x, //foo.sql.com/x (also with encoded slashes) and www.sqlservercentral.com.
                    '~' . self::SEARCH_WORDS
                        . '\bhttps?(?::|%(?:25)*3a)(?:/|%(?:25)*2f){2}(?:(?!%)[^/\\\\?&\#\s])*+(?<!\.sql)(*SKIP)(*FAIL)'
                        . '|=(?:/|%(?:25)*2f){2}(?:(?!%)[^/\\\\?&\#\s])*+(?<!\.sql)(?=/|%(?:25)*2f)(*SKIP)(*FAIL)'
                        . '|=(?:(?!\.sql)[\w.-])*+\.sql(?!ite)[a-z]{5}[a-z0-9-]*+\.[a-z]{2,}(?=[/&\#\s]|$)(*SKIP)(*FAIL)'
                        . '|\.sql~i',
                    '~/\.git(?:[/?#\s]|$)~i',
                ],
                45,
                'CWE-538',
                'A05:2021 Security Misconfiguration',
                'SHIELD-X managed'
            ) + [
                'field_patterns' => [
                    'path' => [
                        // Leftover files that only scanners ask for. A shop can sell /downloads/site.zip, so archives count in the main folder only.
                        '~/\.(?:svn|hg|bzr|aws|ssh)(?:/|$)|/\.(?:htpasswd|DS_Store)$|/wp-config[._](?:bak|backup|old|orig|save|swp|txt|copy|dist|inc|tmp|zip|tar|t?gz|rar|7z)(?:\.\w{1,5})*$|\.wpress$|/eval-stdin\.php(?:/|$)~im',
                        '~^/+(?:[\w-]+/+)?(?:phpinfo|adminer(?:-[\w.-]{1,40})?|installer(?:-backup)?)\.php(?:/|$)|^/+(?:(?:www|site|wordpress|public_html|htdocs|backup)\.(?:zip|rar|7z|tar|tgz|tar\.gz|gz)|(?:vendor/+)?composer\.(?:json|lock)|error_log)$~im',
                    ],
                    'field_values' => [self::SECRET_FILE],
                ],
            ],
            self::rule(
                'SX-WAF-WP-003',
                'WordPress Enumeration Probe',
                'Detects common user enumeration and WordPress install/XML-RPC probes.',
                'WordPress',
                'low',
                ['uri', 'query_string'],
                [
                    // An app asks for /users/me to check its own sign-in.
                    '~(?:(?:/wp-json|\brest_route=)/+wp/v2/users(?!/me(?:[/?&\#\s]|$))|[?&]author=[\s,.+-]*\d+|/wp-admin' . self::SLASH . '(?:install|setup-config)\.php|/xmlrpc\.php)~i',
                ],
                20,
                'CWE-203',
                'A01:2021 Broken Access Control',
                'SHIELD-X managed'
            ),
            self::rule(
                'SX-WAF-CRS-010',
                'Remote File Inclusion Probe',
                'Detects PHP stream wrappers and remote include parameters that attempt to load server-side code.',
                'RFI',
                'high',
                ['query_string', 'body', 'uri', 'cookie_values', 'custom_header_values'],
                [
                    '~' . self::STREAM_START . '(?:php|data|expect|zip|phar|glob|file|compress\.(?:zlib|bzip2)|ssh2\.\w+|rar|ogg)://~i',
                    // An ordinary text can name php://input, but hardly these with a path behind a quote, bracket or line break.
                    '~\bphp://filter[/|]|(?:^|["\'(\[,;>=\r\n])\s*(?:phar|file|expect|zip|glob|rar|ogg|compress\.(?:zlib|bzip2)|ssh2\.\w+)://[\w./]'
                        . '|' . self::STREAM_IN_CODE . '~i',
                    '~(?:^|[?&\s])(?:url|uri|path|file|template|page|include|inc|load|src|document)=https?://[^&\s]+\.(?:php[0-9]?|phtml|phar|inc|txt)(?:[?&\s]|$)~i',
                    '~(?:^|[?&\s,{["\'])(?:file|path|include|require|template|load)\s*["\']?\s*[=:]\s*["\']?(?:https?|ftp)://~i',
                    // Names of a language or a template hold no address of another site. A page, view or theme can, but not a script,
                    // a text file or a bare public IP address.
                    '~(?:^|[?&\r\n])(?:(?:lang|language|locale|tpl|inc)=(?!' . $ownAddress . ')(?:https?|ftp)://|(?:skin|layout|theme|module)=https?://[^&\s]+\.(?:php[0-9]?|phtml|phar|inc|txt)(?=[?&\s]|$)'
                        . '|(?:page|view|lang|tpl|template|file|path|include|skin|layout|theme|module)=(?!' . $ownAddress . ')(?:ftp://|(?:https?:)?[/\\\\]{2}(?!10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)(?:\d{1,3}\.){3}\d{1,3}\b|\\\\\\\\[\w.-]+\\\\))~i',
                    // Holes in GutenKit, Hunk Companion and the Alone theme that install any plugin for a visitor.
                    '~(?:^|[?&\r\n])(?:action=alone_import_pack_install_plugin|(?:rest_route=/*|/[^?\s]{0,200}/)(?:gutenkit/+v1/+install-active-plugin|hc/+v1/+themehunk-import))\b~i',
                    // XML that loads an external file. A value must start with the document, so an article about XML is not one.
                    '~(?:(?<![^="\xBF])|(?<=^\s)|(?<=^\s\s)|(?<=[="]\s)|(?<=[="]\s\s))(?:<(?:\?xml\b[^>]{0,200}|!--[^>]{0,200}--)>(?:\s|\\\\[rnt])*+)*+<!DOCTYPE\s+[\w:.-]{1,64}+\s*'
                        . '(?:SYSTEM\s*\\\\?["\'](?:https?|ftp)://(?!(?:[\w-]+\.)*(?:cxml|w3|editeur)\.org/)|[^\[>]{0,300}+\[[^\]]{0,4000}?<!ENTITY\s+(?:%\s*)?[\w:.-]{1,64}\s+(?:SYSTEM|PUBLIC)\b)'
                        . '|<(?:\w{1,16}:)?include\s[^>]{0,300}?\bhref\s*=\s*\\\\?["\'](?:/|\.\./|[a-z]:\\\\)|<xsl:[^>]{0,300}?\bphp:function(?:String)?\s*\(~i',
                ],
                45,
                'CWE-98',
                'A03:2021 Injection'
            ) + [
                // Starts with rare characters only, which keeps it quick for long texts.
                'needs' => '~://(?<=php://|data://|expect://|zip://|phar://|glob://|file://|zlib://|bzip2://|rar://|ogg://)|\.(?<=ssh2\.)|=(?:https?:|ftp:|[/\\\\]{2})|-(?:active-plugin|import(?<=themehunk-import))|_import_pack|<!DOCTYPE|<xsl:|<(?:\w{1,16}:)?include\s'
                    . '|[=:](?=\s*["\']?(?:https?|ftp)://)(?<=\s.|file.|path.|include.|require.|template.|load.|file["\'].|path["\'].|include["\'].|require["\'].|template["\'].|load["\'].|\s["\'].)~i',
                'field_patterns' => array_fill_keys(['cookie_values', 'custom_header_values'], [self::PHP_STREAM]),
            ],
            self::rule(
                'SX-WAF-CRS-011',
                'Upload Extension Evasion Probe',
                'Detects risky upload filenames, double extensions, and encoded executable-extension probes.',
                'Upload',
                'high',
                ['uri', 'query_string', 'body', 'headers', 'field_values'],
                [
                    // Some copies have the fields of a form on one line: a message after "name=Ann" may mention index.php, so stop at the next "=".
                    '~(?:filename|name)\s*=\s*(?:"[^"\r\n]*|[^"\s&]{0,200}|[^"\r\n=]{0,1000})(?:\.php[0-9s]?|\.phtml?|\.pht|\.phar|\.shtml|\.cgi)\b~i',
                    // The same names in JSON and in fields such as file[name]. There the whole value must be a file name.
                    // Not the settings of a code block, and not a line of an error report: {"filename":"index.php","lineno":12}.
                    '~<!--\s+wp:[\w/-]{1,60}\s\{(?![^<>]{0,1000}"(?:data|content|base64)"\s*:)[^<>\r\n]{0,1000}\}\s/?-->(*SKIP)(*FAIL)'
                        . '|(?!(?<=\{)"\w{4,9}"\s*:\s*"[^"]{1,200}",\s*"(?:line|lineno|language)"\s*:(?![^{}]{0,1000}"(?:data|content|base64)"\s*:))'
                        . '(?:(?:"(?:file_?)?name"\s*:\s*"|\[(?:file_?)?name\]\s*=)[^"\s/&]{0,200}|"file_?name"\s*:\s*"(?!https?:)[^"&\r\n]{0,200})'
                        . '(?:\.(?:php[0-9s]?|phtml?|pht|phar|shtml|cgi)|(?<![\w.-])\.(?:htaccess|htpasswd|user\.ini))(?=["&\r\n]|$)~i',
                    '~\.(?:php[0-9]?|phtml|phar)\.(?:jpe?g|png|gif|webp|txt|pdf|zip)\b~i',
                    '~(?:%2ephp[0-9]?|%2ephtml|%2ephar)(?:%2e|\.)(?:jpg|jpeg|png|gif|webp|txt|pdf)~i',
                    '~\b(?:filename|name)\s*=\s*(?:"[^"\r\n]*|[^"\r\n=]{0,1000})(?:\.htaccess|\.htpasswd|\.user\.ini|(?<![\w.-])web\.config)(?:[";&\s]|$)~i',
                    // The content of such a file, which makes the server run pictures as PHP.
                    '~' . self::VALUE_START . '\s*(?:<(?:FilesMatch|Files|IfModule)\b[^>\r\n]{0,200}>(?:\s|\\\\[rnt])*+)?(?:(?:php_(?:admin_)?value\s+)?auto_(?:prepend|append)_file[\s=]+[^\s=]|(?:AddHandler|SetHandler|AddType)\s+[^\s&]{0,80}(?:php|cgi-script))~i',
                    // The long form filename*=UTF-8''..., and other programs that a server or a computer runs.
                    '~\bfilename\*?\s*=\s*(?:"[^"\r\n]*|[^"&;=\r\n]{0,200})(?:php\.ini|\.(?:php[0-9s]?|phtml?|pht|phar|shtml|cgi|inc|pl|py|aspx?|jsp|sh|bash|bat|cmd|exe|dll))(?=["&;\r\n]|$)~i',
                ],
                45,
                'CWE-434',
                'A05:2021 Security Misconfiguration'
            ) + [
                'needs' => array_fill_keys([0, 1, 2, 4], '~\.(?:ph|shtml|cgi|ht(?:access|passwd)|user\.ini|config)~i')
                    + [5 => '~_file(?<=_prepend_file|_append_file)|handler(?<=addhandler|sethandler)|dtype(?<=addtype)~i', 6 => '~filename\*?\s*=~i'],
                'field_patterns' => ['field_values' => ['~^filename="[^"\r\n]*(?:\.(?:php[0-9s]?|phtml?|pht|phar|shtml|cgi)\b|(?:\.htaccess|\.htpasswd|\.user\.ini|(?<![\w.-])web\.config)(?=[";&\s]))~im']],
            ],
            self::rule(
                'SX-WAF-CRS-012',
                'Webshell Control Probe',
                'Detects common webshell names and request parameters used to control command shells.',
                'Webshell',
                'critical',
                ['uri', 'query_string', 'body'],
                [
                    '~(?:^|[?&\s])(?:cmd|command|exec|shell|0|pass|password|pwd)\s*=\s*(?:id|whoami|uname|cat|wget|curl|bash|sh|powershell|dir|ls|pwd|system|passthru|shell_exec)\b~i',
                    self::WEBSHELL_NAMES[0],
                    self::WEBSHELL_NAMES[1],
                    self::WEBSHELL_NAMES[2],
                ],
                60,
                'CWE-77',
                'A03:2021 Injection'
            ) + [
                // The same keys count for the patterns of the body below.
                'needs' => [
                    0 => '~=\s*(?:id|whoami|uname|cat|wget|curl|bash|sh|powershell|dir|ls|pwd|system|passthru)~i',
                    3 => '~=\s*(?:shell|cmd|upload|filemanager|terminal)~i',
                ],
                // A login form sends its password in the body. It can be or start with any word, such as "Cat@123" or "curl fan 99".
                'field_patterns' => ['body' => array_merge([
                    '~(?:^|[?&\s])(?:(?:cmd|command|exec|shell|0)\s*=\s*(?:id|whoami|uname|cat|wget|curl|bash|sh|powershell|dir|ls|pwd|system|passthru|shell_exec)\b'
                        . '|(?:pass|password|pwd)\s*=\s*(?-i:cat|wget|curl|bash|sh|ls)\s+(?:--?[a-z]|/\w|https?://))~i',
                ], self::WEBSHELL_NAMES)],
            ],
            self::rule(
                'SX-WAF-WP-004',
                'XML-RPC Amplification Probe',
                'Detects XML-RPC multicall and pingback methods commonly used for amplification and credential attacks.',
                'WordPress',
                'high',
                ['body'],
                [
                    // An attribute can hold ">", but never "<".
                    '~<methodName\b[^<]*\b(?:system\.multicall|pingback\.ping)\s*<~i',
                    // No program puts CDATA marks, comments or other tags inside the name. They only hide it.
                    '~<methodName\b[^<]*+<(?!/methodName\s*>)~i',
                ],
                45,
                'CWE-307',
                'A07:2021 Identification and Authentication Failures',
                'SHIELD-X managed'
            ) + ['path_prefixes' => ['/xmlrpc.php']],
            self::rule(
                'SX-WAF-WP-005',
                'WordPress Auth Abuse Signal',
                'Detects brute-force tooling and obvious default-credential probes against WordPress login surfaces.',
                'WordPress',
                'medium',
                ['uri', 'query_string', 'body', 'user_agent'],
                [
                    '~(?<![a-z0-9_-])(?:hydra|medusa|patator|brutus|wpscan|wp-brute|xmlrpc-brute)(?![a-z0-9_-])~i',
                    '~(?:^|[&\s])log=(?:admin|administrator|test|root)&pwd=(?:admin|password|123456|123456789|qwerty)\b~i',
                    '~/wp-login\.php(?:/[^ ?\r\n]*)?\?[^ \r\n]*(?:reauth=1&){2,}~i',
                ],
                25,
                'CWE-307',
                'A07:2021 Identification and Authentication Failures',
                'SHIELD-X managed',
                'log'
            ) + ['needs' => [1 => '~&pwd=~i']],
            self::rule(
                'SX-WAF-WP-006',
                'Plugin And Theme Endpoint Probe',
                'Detects direct probes for exposed plugin/theme files and risky unauthenticated AJAX-style actions.',
                'WordPress',
                'high',
                ['uri', 'query_string'],
                [
                    '~/wp-content/(?:plugins|themes)/[^/?]+/(?:readme\.txt|changelog\.txt|debug\.log|(?:backup|dump|export)\.(?:zip|sql|tar|gz))~i',
                    '~(?:^|[?&])action=(?:revslider_show_image|revslider_ajax_action|duplicator_download|download_backup|wp_file_manager|wp_ajax_nopriv_[^&]*(?:upload|import|export|download))\b~i',
                    '~/wp-admin/+admin-ajax\.php(?:/[^ ?\r\n]*)?\?[^ \r\n]*(?:action=[^&]*(?:backup|download|export|import|upload))~i',
                ],
                40,
                'CWE-862',
                'A01:2021 Broken Access Control',
                'SHIELD-X managed',
                'log'
            ),
            self::appSecRule(
                'SX-WAF-WP-CS-001',
                'Uploads PHP Execution Probe',
                'Detects direct requests for PHP-like executable files inside wp-content/uploads.',
                'WordPress',
                'critical',
                ['uri'],
                [
                    '~/wp-content' . self::SLASH . 'uploads/[^?#\s]*[^/?#\s]\.(?:php[0-9]?|phtml|pht|phar|shtml)(?:[/?#\s]|$)~i',
                ],
                55,
                'CWE-434',
                'A05:2021 Security Misconfiguration'
            ),
            self::appSecRule(
                'SX-WAF-WP-CS-002',
                'Uploads Directory Listing Probe',
                'Detects Apache-style autoindex sorting probes against wp-content/uploads directories.',
                'WordPress',
                'medium',
                ['uri', 'query_string'],
                [
                    '~/wp-content/uploads/(?:[^/?#\s]+/)*\?(?:C=[NDMS];O=[AD]|O=[AD];C=[NDMS])(?:[&#\s]|$)~i',
                    '~/wp-content/uploads/(?:[^/?#\s]+/)*[?&](?:C=[NDMS]&O=[AD]|O=[AD]&C=[NDMS])(?:[&#\s]|$)~i',
                ],
                25,
                'CWE-548',
                'A05:2021 Security Misconfiguration',
                'log'
            ),
            self::appSecRule(
                'SX-WAF-WP-CS-003',
                'WordPress Virtual Patch Action Probe',
                'Detects high-signal exploit action names seen in historical WordPress plugin attack traffic.',
                'WordPress',
                'high',
                ['uri', 'query_string', 'body'],
                [
                    '~(?:^|[?&\s])action=(?:revslider_ajax_action|revslider_show_image|duplicator_download|wp_file_manager|wfu_ajax_action|wpgdprc_process_action|elementor_upload_and_install_pro|wp_ajax_nopriv_(?:revslider|duplicator|wp_file_manager)[^&\s]*)\b~i',
                    '~/wp-admin/+admin-ajax\.php(?:/[^ ?\r\n]*)?\?[^ \r\n]*(?:action=(?:revslider_ajax_action|revslider_show_image|duplicator_download|wp_file_manager|wfu_ajax_action))\b~i',
                ],
                40,
                'CWE-862',
                'A01:2021 Broken Access Control',
                'log'
            ) + ['needs' => '~=(?:revslider_|duplicator_|wp_file_manager|wfu_ajax|wpgdprc_|elementor_upload|wp_ajax_nopriv_)~i'],
            self::appSecRule(
                'SX-WAF-WP-CS-004',
                'Missing User Agent Bot Probe',
                'Detects requests with no user-agent header, a weak signal often used by scripted probes.',
                'Bot',
                'low',
                ['user_agent_state'],
                [
                    '~^missing-user-agent$~',
                ],
                10,
                'CWE-200',
                'A05:2021 Security Misconfiguration',
                'log'
            ),
            self::rule(
                'SX-WAF-CRS-013',
                'Open Redirect And Host Header Probe',
                'Detects suspicious redirect targets and proxy host headers used for poisoning tests.',
                'Redirect',
                'medium',
                ['query_string', 'headers'],
                [
                    '~(?:^|[?&\s])(?:redirect_to|redirect|return|return_to|returnurl|next|target|continue|dest|destination|rurl|goto|out|checkout_url)=(?:https?:)?//[^/&?\s]+~i',
                    '~(?:^|\n)(?:host|x-forwarded-host|x-original-host):[ \t]*(?:[^\r\n]*[/@\\\\]|[^\s,]+[ \t]+[^\r\n]+|[a-z0-9.-]+:[^0-9\r\n])~i',
                ],
                30,
                'CWE-601',
                'A01:2021 Broken Access Control',
                'SHIELD-X managed, OWASP CRS inspired',
                'log'
            ),
            self::rule(
                'SX-WAF-CRS-014',
                'PHP Object Injection Probe',
                'Detects serialized PHP object payloads and magic-method probes used in deserialization attacks.',
                'Deserialization',
                'high',
                ['query_string', 'body', 'path', 'header_values'],
                [
                    self::SERIALIZED_OBJECTS[0],
                    self::SERIALIZED_OBJECTS[1],
                    // The words alone are ordinary in a text about PHP. A call, or a name as the whole value of a field, is not.
                    '~\b(?:__wakeup|__destruct|unserialize)\s*\(|\bs:\+?\d+:"[^"]{0,160}__(?:wakeup|destruct)\b|[=:]\s*["\']?(?:__wakeup|__destruct|unserialize)(?=$|[&"\',}\]\r\n])~i',
                ],
                45,
                'CWE-502',
                'A08:2021 Software and Data Integrity Failures'
            ) + [
                // The function names alone are ordinary words in the address of an article.
                'field_patterns' => array_fill_keys(['path', 'header_values'], self::SERIALIZED_OBJECTS),
            ],
            self::rule(
                'SX-WAF-CRS-015',
                'NoSQL LDAP XPath Injection Probe',
                'Detects non-SQL injection operators and filter syntax frequently used against generic endpoints.',
                'Injection',
                'medium',
                ['query_string', 'body'],
                [
                    // Only as a key. "costs $gt 5", the PHP code "$args[$in]" and keys such as "$type" and "$expr" are ordinary.
                    '~(?<=["\'])\$(?:ne|eq|[gl]te?|n?in|nor|exists|regex|where|elemmatch)\\\\*["\']\s*:|\[\$(?<=[\w\]]\[\$)(?:ne|eq|[gl]te?|n?in|nor|exists|regex|where|elemmatch)\](?:\[[^\[\]\s]{0,64}+\]){0,5}+=(?![=>])~i',
                    '~(?<![^?&\s{,])\\\\*["\']?(?:username|user|login|log|filter)\\\\*["\']?\s*[=:]\s*\\\\*["\']?(?:\*\)\(|\(\|\(|\)\(|%2a%29%28)~i',
                    '~\b(?:or|and)\s+\d+=\d+\s*(?:\]|\))~i',
                ],
                30,
                'CWE-943',
                'A03:2021 Injection'
            ) + ['needs' => [1 => '~\)\(|\(\|\(|%2a%29%28~i']],
            // Asking for the list of types is not an attack, but it often comes before one.
            self::rule(
                'SX-WAF-CRS-015A',
                'GraphQL Introspection Query',
                'Records requests that ask a GraphQL endpoint for the complete list of its types and fields.',
                'Injection',
                'low',
                ['query_string', 'body'],
                ['~\b__schema\s*\{|\b__type\s*\(\s*name\s*:~'],
                10,
                'CWE-200',
                'A01:2021 Broken Access Control',
                'SHIELD-X managed',
                'log'
            ),
            self::rule(
                'SX-WAF-CRS-016',
                'HTTP Request Smuggling Header Probe',
                'Detects conflicting framing headers and method-override probes for blocked methods.',
                'Header',
                'medium',
                ['headers'],
                [
                    '~transfer-encoding\s*:\s*chunked.{0,160}content-length\s*:~is',
                    '~content-length\s*:.*transfer-encoding\s*:\s*chunked~is',
                    '~(?:x-http-method-override|x-method-override)\s*:\s*(?:TRACE|TRACK|DEBUG|CONNECT)\b~i',
                ],
                30,
                'CWE-444',
                'A05:2021 Security Misconfiguration'
            ),
            self::rule(
                'SX-WAF-CRS-017',
                'PHP Code Submission Probe',
                'Detects PHP source tags and encoded PHP evaluation syntax in submitted form data.',
                'RCE',
                'critical',
                ['query_string', 'body', 'path', 'header_values', 'uri'],
                [
                    self::PHP_CODE[0],
                    self::PHP_CODE[1],
                    // Code without an open tag, for plugins that run a value as PHP. Without a semicolon it can be a search or a title.
                    '~' . self::VALUE_START . '(?:' . self::PHP_CALL . '[^\r\n]{0,400}?\)\s*;|(?<!^[sq]=)(?<![?&\s][sq]=)(?<!search=)(?<!query=)(?<!keyword=)(?<!term=)(?<!title=)(?<!"title":")' . self::PHP_CALL . '[^\r\n]{0,400}?\)\s*(?:["\'&]|\z|[\r\n]++(?:\z|[{\[]|[\w.%\[\]-]{1,64}=)))'
                        . '|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]\r\n]{0,40}\]\(|<\?(?:\s|\\\\[rnt])++(?:\$\w|@?[a-z_]\w{0,63}\s*\(|(?:echo|print|include|require)\b)~i',
                ],
                55,
                'CWE-94',
                'A03:2021 Injection'
            ) + [
                // What can follow the bracket of one of these calls, or the sign of code without a call.
                'needs' => [2 => '~\(\s*(?:[\'"$\\\\@\[\d)-]|INFO_|\w{1,40}\s*\()|\$_|<\?~i'],
                // The question mark of a PHP tag ends the path, so only the whole address shows the code.
                'field_patterns' => array_fill_keys(['path', 'header_values'], self::PHP_CODE) + ['uri' => ['~<\?(?:php(?=[\s/])|=)(?:(?=[^\r\n(\x60;]{0,400}+[(\x60;])|[^\r\n(\x60;]{0,400}+(*SKIP)(*FAIL))~i']],
            ],
            self::rule(
                'SX-WAF-CRS-018',
                'Serialized PHP Object In Cookie',
                'Detects serialized PHP objects in HTTP cookies.',
                'Deserialization',
                'high',
                ['cookie'],
                [
                    self::SERIALIZED_OBJECTS[0],
                ],
                45,
                'CWE-502',
                'A08:2021 Software and Data Integrity Failures'
            ),
            self::rule(
                'SX-WAF-CRS-019',
                'Header-Based Code Execution Probe',
                'Detects lookup expressions and shell function declarations in HTTP header values.',
                'RCE',
                'critical',
                ['header_values'],
                [
                    '~\$\{\s*jndi\s*:~i',
                    '~(?:^|\s)\(\s*\)\s*\{\s*[^}]{0,160}\}\s*;~',
                ],
                55,
                'CWE-94',
                'A03:2021 Injection'
            ),
            self::rule(
                'SX-WAF-CRS-020',
                'Suspicious Protocol-Relative Redirect',
                'Blocks protocol-relative WordPress redirect targets that match the managed redirect probe indicators.',
                'Redirect',
                'medium',
                ['query_string'],
                [
                    '~(?:^|[?&\s])(?:redirect_to|redirect|return|return_to|returnurl|next|target|continue|dest|destination|rurl|goto|out|checkout_url)=//[^/&?\s]+~i',
                ],
                30,
                'CWE-601',
                'A01:2021 Broken Access Control'
            ),
            self::rule(
                'SX-WAF-WP-007',
                'WordPress AJAX Administrator Assignment Probe',
                'Detects administrator role and capability assignment in AJAX write requests.',
                'WordPress',
                'critical',
                ['query_string', 'body'],
                [
                    // "My role: administrator" in a message is not a field.
                    '~(?:^|[?&\r\n,{["\'])(?:default_role|role)(?:["\']\s*:|\s*["\']?\s*=)\s*["\']?administrator(?=$|[&\s,"\'}\]])~i',
                    '~(?:^|[?&\s,{["\'])(?:wp_capabilities\[administrator\]\s*["\']?\s*[=:]|wp_capabilities\s*"\s*:\s*\{\s*"administrator"\s*:)\s*["\']?(?:1|true)(?=$|[&\s,"\'}\]])~i',
                    // Other names of the same field, and a packed form that starts with it: data=role%3Dadministrator%26email%3D...
                    '~(?:^|[?&\r\n])(?:(?:new|wp|default)[_-]?role|(?:user|member|account)s?(?:_?(?:data|meta))?\[(?:\w{1,20}[_-])?role\])\s*=\s*administrator(?=\s*(?:[&\r\n]|$))~i',
                    '~(?:^|[?&\r\n])\w{1,40}=(?:default_?)?role=administrator&[\w\[\]-]{1,60}=~i',
                    '~"(?:user|new|wp|account|member|default)[_-]?role"\s*:\s*"administrator"~i',
                    // user_role, data[role] and a list of roles can be a filter or a job title. Next to a password, or a list next to an
                    // email address, they are not. (*COMMIT) keeps this quick: the other order was tried before.
                    '~' . self::ADMIN_ROLE . '(*COMMIT)[\s\S]{0,20000}?' . self::PASSWORD_FIELD . '|' . self::PASSWORD_FIELD . '(*COMMIT)[\s\S]{0,20000}?' . self::ADMIN_ROLE . '~i',
                    '~' . self::ADMIN_ROLE_LIST . '(*COMMIT)[\s\S]{0,20000}?' . self::EMAIL_FIELD . '|' . self::EMAIL_FIELD . '(*COMMIT)[\s\S]{0,20000}?' . self::ADMIN_ROLE_LIST . '~i',
                    // WordPress takes the role from the key, so every value counts.
                    '~(?:^|[?&\s,{\["\'])\w{0,40}capabilities(?:\]?\[["\']?administrator["\']?\]|"\s*:\s*\{\s*"administrator"\s*:)|\ba:\d+:\{[^\r\n]{0,200}?s:13:\\\\*"administrator~i',
                    '~(?:^|[?&\s,{\["\'])(?:' . self::databasePrefixPattern() . 'user_level\]?["\']?\s*[=:]\s*["\']?(?:[89]|10)\b|meta_key\]?["\']?\s*[=:]\s*["\']?\w{1,40}_(?:capabilities|user_level)\b(?=[\s\S]{0,2000}?meta_value)'
                        . '|meta_value\]?["\']?\s*[=:]\s*["\']?(?:[89]|10)\b[\s\S]{0,500}?meta_key\]?["\']?\s*[=:]\s*["\']?\w{1,40}_user_level\b)~i',
                ],
                60,
                'CWE-269',
                'A01:2021 Broken Access Control'
            ) + ['needs' => '~administrator|capabilities|user_level~i'],
            self::rule(
                'SX-WAF-WP-008',
                'WordPress AJAX Security Option Probe',
                'Detects AJAX writes naming core registration, site, or plugin activation options.',
                'WordPress',
                'high',
                ['query_string', 'body'],
                [
                    '~(?:^|[?&\s,{"\'])(?:[\w-]{1,40}\[)?(?:option(?:[_-]?(?:name|key|id))?|opt_?name|setting[_-]?(?:name|key))\]?(?:\[\w{0,20}\])*(?:["\']\s*:|\s*["\']?\s*=)\s*["\']?(?:users_can_register|default_role|(?:new_)?admin_email|siteurl|active_(?:sitewide_)?plugins|\w{1,40}_user_roles)(?=$|[&\s,"\'}\]])~i',
                    '~(?:^|[?&\r\n,{\["\'])users_can_register(?:\]|["\'])?\s*[=:]\s*["\']?(?:1|true|on|yes)\b~i',
                ],
                45,
                'CWE-862',
                'A01:2021 Broken Access Control'
            ) + ['needs' => '~_(?:can_register|role|plugins|user_roles|email(?<=admin_email))|url(?<=siteurl)~i'],
        ];
    }

    /**
     * @param array<string,mixed> $server
     * @return array<string,string>
     */
    private static function headersFromServer(array $server, bool $early = false): array
    {
        $headers = [];

        foreach ($server as $key => $value) {
            if (!is_scalar($value)) {
                continue;
            }

            $name = '';

            if (strpos((string) $key, 'HTTP_') === 0) {
                $name = substr((string) $key, 5);
            } elseif (in_array($key, ['CONTENT_TYPE', 'CONTENT_LENGTH'], true)) {
                $name = (string) $key;
            }

            if ($name === '') {
                continue;
            }

            $name = strtolower((string) preg_replace('/[^A-Z0-9_]+/', '', $name));
            $name = str_replace('_', '-', $name);
            if ($name === '') {
                continue;
            }

            $headers[$name] = self::truncate($early ? (string) $value : self::inspectionText((string) $value), self::MAX_HEADER_VALUE_BYTES + 1);
        }

        return $headers;
    }

    /**
     * @param array<string,mixed> $server
     * @return array{body:string,truncated:bool,sources:array<int,string>}
     */
    private static function bodyFromInput(array $server, ?WafSettings $settings = null): array
    {
        $method = strtoupper((string) ($server['REQUEST_METHOD'] ?? ''));

        if (in_array($method, ['GET', 'HEAD', 'OPTIONS'], true) && !self::requestHasEntityBody($server)) {
            return self::bodyInfo('', false, []);
        }

        $settings = $settings ?: new WafSettings();
        $limit = $settings->maxBodyInspectionBytes();
        $contentType = (string) ($server['CONTENT_TYPE'] ?? ($server['HTTP_CONTENT_TYPE'] ?? ''));
        $knownFormEndpoint = self::isKnownFormEndpoint($server, $contentType);

        if (self::mediaType($contentType) === 'multipart/form-data') {
            return self::multipartBodyFromGlobals($limit, $contentType);
        }

        if ($knownFormEndpoint) {
            $parsed = self::postedFieldsFromGlobals();
            // PHP also reads a JSON text as a form, and loses most of it. Such a name starts with a bracket or, for "[", with "_".
            if (!empty($parsed) && preg_match('~\A\s*(?:\xEF\xBB\xBF)?\s*[{\[_]~', (string) array_keys($parsed)[0]) !== 1) {
                return self::bodyInfoFromParsedFields($parsed, $limit, ['parsed_form']);
            }
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- The WAF intentionally inspects the raw request body; the read is php://input only, bounded to $limit + 1 bytes, and the content is pattern-inspected, never executed or echoed.
        $body = file_get_contents('php://input', false, null, 0, $limit + 1);

        if (!is_string($body)) {
            if (!$knownFormEndpoint) {
                return self::bodyInfo('', false, []);
            }
            $body = '';
        }

        if (self::isVerifiedMediaUpload($server, $body)) {
            // The attack patterns are for text. In the bytes of a picture they match by chance.
            return self::bodyInfo('', false, ['media_upload']);
        }

        if ($knownFormEndpoint && !self::isJsonText($body, $limit)) {
            $parsed = self::postedFieldsFromGlobals();
            if (!empty($parsed)) {
                return self::bodyInfoFromParsedFields($parsed, $limit, ['parsed_form']);
            }
            $parsed = self::parseUrlEncodedBody($body);
            if (!empty($parsed)) {
                if (strlen($body) <= $limit) {
                    self::rehydratePostedFields($parsed, $method);
                }

                $info = self::bodyInfoFromParsedFields($parsed, $limit, ['parsed_form']);
                $info['truncated'] = $info['truncated'] || strlen($body) > $limit;
                return $info;
            }
        } elseif (self::mediaType($contentType) === 'application/x-www-form-urlencoded' && strlen($body) <= $limit) {
            // Some non-core form handlers read $_POST after init. Preserve their
            // parsed fields when a runtime exposed the raw stream before PHP did.
            self::rehydratePostedFields(self::parseUrlEncodedBody($body), $method);
        }

        return self::bodyInfo(self::truncate($body, $limit), strlen($body) > $limit, ['raw_body'], $limit);
    }

    /**
     * True for a picture, sound or video sent as the raw body to the WordPress media address by a user who may upload files.
     * Everything here must be proved: the exact address, the first bytes, no code in the whole file, and the sign-in itself.
     *
     * @param array<string,mixed> $server
     */
    private static function isVerifiedMediaUpload(array $server, string $body): bool
    {
        if (!self::isMediaUploadAddress($server)
            || !self::mediaTypeMatches((string) ($server['CONTENT_TYPE'] ?? ($server['HTTP_CONTENT_TYPE'] ?? '')), $body)
            || self::containsCode($body)) {
            return false;
        }

        $userId = self::mediaUploadUser();
        if ($userId <= 0 || !function_exists('user_can') || !user_can($userId, 'upload_files')) {
            return false;
        }

        // $body holds only the first part of a large file.
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Read-only request stream, not a file.
        $stream = fopen('php://input', 'rb');
        if ($stream === false) {
            return false;
        }
        $clean = true;
        $tail = '';
        while ($clean && !feof($stream)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Bounded read of the request stream.
            $chunk = fread($stream, 1048576);
            $clean = is_string($chunk) && !self::containsCode($tail . $chunk);
            // Code can start in one part and end in the next.
            $tail = substr($tail . $chunk, -64);
        }
        fclose($stream); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Closes the request stream.

        return $clean;
    }

    /** @param array<string,mixed> $server */
    private static function isMediaUploadAddress(array $server): bool
    {
        // phpcs:disable WordPress.Security.NonceVerification.Recommended,WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput -- Compare with one exact route. Nothing is stored or shown.
        // A different method or route in the request would replace this one.
        if (($server['REQUEST_METHOD'] ?? '') !== 'POST' || isset($server['HTTP_X_HTTP_METHOD_OVERRIDE']) || isset($_GET['_method'])
            || $_POST !== [] || !function_exists('home_url') || !function_exists('rest_get_url_prefix')) {
            return false;
        }

        $path = explode('?', (string) ($server['REQUEST_URI'] ?? ''), 2)[0];
        $home = rtrim((string) preg_replace('~^(?:[a-z][a-z0-9+.-]*:)?//[^/]*~i', '', (string) home_url('/')), '/');
        if (isset($_GET['rest_route'])) {
            return in_array($_GET['rest_route'], ['/wp/v2/media', '/wp/v2/media/'], true) && in_array($path, [$home . '/', $home . '/index.php'], true);
        }
        // phpcs:enable WordPress.Security.NonceVerification.Recommended,WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput
        $route = '/' . rest_get_url_prefix() . '/wp/v2/media';

        return in_array($path, [$home . $route, $home . $route . '/', $home . '/index.php' . $route, $home . '/index.php' . $route . '/'], true);
    }

    /** SVG, PDF and text types are not listed: they can carry an attack as text and stay under full inspection. */
    private static function mediaTypeMatches(string $contentType, string $body): bool
    {
        $isoMedia = '....ftyp[\x20-\x7e]{4}';
        $signatures = [
            'image/jpeg' => '\xFF\xD8\xFF',
            'image/png' => '\x89PNG\r\n\x1A\n',
            'image/gif' => 'GIF8[79]a',
            'image/webp' => 'RIFF....WEBPVP8',
            'image/avif' => $isoMedia,
            'image/heic' => $isoMedia,
            'image/heif' => $isoMedia,
            'audio/mpeg' => '(?:ID3[\x02-\x04]|\xFF[\xE2-\xFB])',
            'audio/ogg' => 'OggS\x00',
            'video/ogg' => 'OggS\x00',
            'audio/wav' => 'RIFF....WAVE',
            'audio/mp4' => $isoMedia,
            'video/mp4' => $isoMedia,
            'video/quicktime' => $isoMedia,
            'video/webm' => '\x1A\x45\xDF\xA3',
        ];
        $type = strtolower(trim(explode(';', $contentType, 2)[0]));

        return isset($signatures[$type]) && preg_match('~\A' . $signatures[$type] . '~s', $body) === 1;
    }

    /**
     * PHP tags, a PHP archive, or a page script. The two bytes of a bare "<?" occur by chance in every large picture, so
     * the short forms count only when something that PHP can read follows.
     */
    private static function containsCode(string $bytes): bool
    {
        return preg_match('~<\?php|<\?=\s*(?:[\x20-\x7e]{4}|/[/*]|[#\~@!(+"\'`$\\\\-])|<\?\s+(?:[\x20-\x7e]{6}|/[/*]|\#)|__HALT_COMPILER|<(?:script|svg|html|iframe)|<!doctype~i', $bytes) !== 0;
    }

    /** The account that WordPress itself accepts for this REST request, or 0. A cookie counts only with a valid REST nonce. */
    private static function mediaUploadUser(): int
    {
        $userId = function_exists('get_current_user_id') ? (int) get_current_user_id() : 0;
        if ($userId > 0) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput -- This reads the nonce to verify it.
            $nonce = $_GET['_wpnonce'] ?? ($_SERVER['HTTP_X_WP_NONCE'] ?? '');

            return is_string($nonce) && $nonce !== '' && wp_verify_nonce(wp_unslash($nonce), 'wp_rest') !== false ? $userId : 0;
        }
        if (!function_exists('wp_validate_application_password')) {
            return 0;
        }

        // WordPress marks a REST request only later. This exact address is one, so let it check the application password now.
        // The early priority keeps the last word with the site's own filters.
        add_filter('application_password_is_api_request', '__return_true', PHP_INT_MIN);
        try {
            return (int) wp_validate_application_password(0);
        } finally {
            remove_filter('application_password_is_api_request', '__return_true', PHP_INT_MIN);
        }
    }

    /** A text that was cut at the limit cannot be decoded, so its start decides. */
    private static function isJsonText(string $body, int $limit): bool
    {
        return strlen($body) > $limit
            ? preg_match('~\A(?:\xEF\xBB\xBF)?\s*(?:\{\s*"|\[\s*["{\[\d])~', $body) === 1
            : Json::decodeArrayRaw($body, 0) !== null;
    }

    /** The type that decides how PHP reads a body: everything before the first semicolon, comma or space. */
    private static function mediaType(string $contentType): string
    {
        return strtolower(substr($contentType, 0, strcspn($contentType, ';, ')));
    }

    /**
     * @param array<string,mixed> $server
     */
    private static function isKnownFormEndpoint(array $server, string $contentType): bool
    {
        if (self::mediaType($contentType) !== 'application/x-www-form-urlencoded') {
            return false;
        }

        $uri = (string) ($server['REQUEST_URI'] ?? '');
        $pathValue = function_exists('wp_parse_url') ? wp_parse_url($uri, PHP_URL_PATH) : '';
        $path = strtolower(is_string($pathValue) && $pathValue !== '' ? $pathValue : explode('?', $uri, 2)[0]);
        $queryValue = function_exists('wp_parse_url') ? wp_parse_url($uri, PHP_URL_QUERY) : '';
        $query = strtolower(is_string($queryValue) ? $queryValue : (string) ($server['QUERY_STRING'] ?? ''));

        $knownPaths = [
            '/wp-login.php',
            '/wp-comments-post.php',
            rtrim(RequestPath::adminEndpointPath('admin-post.php'), '/'),
            rtrim(RequestPath::adminEndpointPath('admin-ajax.php'), '/'),
        ];

        if (in_array(rtrim($path, '/'), $knownPaths, true)) {
            return true;
        }

        if (preg_match('~(?:^|&)wc-ajax=~', $query) === 1) {
            return true;
        }

        foreach (['/checkout', '/cart', '/my-account', '/contact'] as $segment) {
            if ($path === $segment || strpos($path, $segment . '/') === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Every decoded copy of the headers. Each value is decoded once and used for all these surfaces.
     * "custom_header_values" leaves out the browser name, the previous page and the cookies, which hold ordinary text.
     * "cookie_values" are the values alone.
     *
     * @param mixed $headers
     * @return array<string,array<int,string>>
     */
    private static function headerCopies($headers, int $valueLimit, int $limit, bool $needsCookieValues, ?callable $isLate): array
    {
        $result = ['headers' => [], 'header_values' => [], 'custom_header_values' => [], 'cookie' => [], 'cookie_values' => []];
        $values = [];
        if (is_string($headers)) {
            $value = self::truncate($headers, $limit);
            $result['headers'] = $result['header_values'] = self::contentRepresentations($value, $limit);
            if (preg_match('~(?:^|\r?\n)cookie:\s*([^\r\n]*)~i', $value, $cookie) === 1) {
                $result['cookie'] = self::contentRepresentations($cookie[1], $limit);
                $values[] = $cookie[1];
            }
        }

        $decoded = [];
        foreach (is_array($headers) ? $headers : [] as $name => $value) {
            if (!is_scalar($value)) {
                continue;
            }
            $name = strtolower((string) $name);
            foreach (self::headerParts($name, self::truncate((string) $value, $valueLimit), $limit) as $part) {
                if ($isLate !== null && $isLate()) {
                    return $result;
                }
                $part = self::truncate($part, $limit);
                $copies = self::contentRepresentations($part, $limit);
                $result['headers'][] = self::truncate($name . ': ' . $part, $limit);
                foreach (array_slice($copies, 1) as $copy) {
                    $decoded[] = self::truncate($name . ': ' . $copy, $limit);
                }
                array_push($result['header_values'], ...$copies);
                if ($name === 'cookie') {
                    array_push($result['cookie'], ...$copies);
                    $values[] = $part;
                } elseif (!in_array($name, ['user-agent', 'referer'], true)) {
                    array_push($result['custom_header_values'], ...$copies);
                }
            }
        }
        array_push($result['headers'], ...$decoded);

        foreach ($needsCookieValues ? $values : [] as $part) {
            if ($isLate !== null && $isLate()) {
                return $result;
            }
            // The values stay on lines of their own, because "a=1; id=2" would look like a command.
            $text = implode("\n", array_map(static function (string $cookie): string {
                return trim(explode('=', $cookie, 2)[1] ?? $cookie);
            }, explode(';', $part)));
            array_push($result['cookie_values'], ...self::contentRepresentations($text, $limit));
        }

        return $result;
    }

    /**
     * A header that is longer than one text, cut between two cookies or list items. One item can still be too long.
     *
     * @return array<int,string>
     */
    private static function headerParts(string $name, string $value, int $limit): array
    {
        $limit = max(1, $limit - strlen($name) - 2);
        if (strlen($value) <= $limit) {
            return [$value];
        }
        $sign = $name === 'cookie' ? ';' : ',';

        return self::packCopies(explode($sign, $value), $limit, $sign);
    }

    /**
     * @param array<string,mixed> $request
     */
    private static function bodyFromRequest(array $request, int $limit = self::MAX_BODY_BYTES): string
    {
        $contentType = (string) ($request['content_type'] ?? '');
        $body = (string) ($request['body'] ?? '');

        if (self::mediaType($contentType) === 'multipart/form-data') {
            if (!empty($request['body_is_inspection_text'])) {
                return self::truncate($body, $limit);
            }

            $parts = [];
            if (isset($request['files']) && is_array($request['files'])) {
                $parts[] = self::filesMetadataToString($request['files'], $limit);
            }
            $parts[] = self::multipartInspectionText($body, $contentType, $limit);

            return self::truncate(trim(implode("\n", array_filter($parts, static function (string $value): bool {
                return $value !== '';
            }))), $limit);
        }

        return self::truncate($body, $limit);
    }

    /** @return array<int,string> */
    private static function contentRepresentations(string $content, int $limit): array
    {
        $values = [];
        $seen = [];
        $current = self::truncate($content, $limit);
        self::appendUnique($values, $seen, $current);
        $withPlus = $current;

        // Decode only when a relevant marker is present. A plus sign is
        // intentionally included because urldecode() treats it as whitespace,
        // which is material to SQL-injection detection.
        if (strpos($current, '%') !== false || strpos($current, '+') !== false) {
            // Evaluate each URL-decoded representation up to a fixed depth so
            // common double/triple-encoded probes are matched without unbounded
            // recursive decoding on attacker-controlled input.
            for ($i = 0; $i < 3; $i++) {
                $decoded = urldecode($current);

                if ($decoded === $current) {
                    break;
                }

                $current = self::truncate($decoded, $limit);
                self::appendUnique($values, $seen, $current);
                $withPlus = rawurldecode($withPlus);
            }
        }
        if (stripos($withPlus, '\u002') !== false) {
            $withPlus = self::decodeJsonEscapes($withPlus, false);
        }

        if (strpos($current, '&') !== false || stripos($current, '\u0026') !== false) {
            // Browsers also read a number without a semicolon, as in "&#106avascript:". JSON can hold the "&" as a code.
            $entities = (string) preg_replace('~&\#(?:\d++|x[0-9a-f]++)(?!;)~i', '$0;', stripos($current, '\u0026') === false ? $current : self::decodeJsonEscapes($current, false));
            // PHP leaves the code of a carriage return as it is. A browser ignores it inside an address, as it does a tab. A real
            // carriage return would look like the start of a header.
            $entities = (string) preg_replace('~&\#(?:0*+13|x0*+d);~i', "\t", $entities);
            $htmlDecoded = html_entity_decode($entities, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            self::appendUnique($values, $seen, self::truncate($htmlDecoded, $limit));
        }

        if (strpos($current, '\\') !== false) {
            // Also look at the text with line breaks as they are. An attack can depend on the end of a comment line.
            self::appendUnique($values, $seen, self::truncate(self::decodeJsonEscapes($current, false), $limit));
            $json = self::decodeJsonEscapes($current, true);
            self::appendUnique($values, $seen, self::truncate($json, $limit));
            if ($json !== $current) {
                self::appendUnique($values, $seen, self::truncate(html_entity_decode(rawurldecode($json), ENT_QUOTES | ENT_HTML5, 'UTF-8'), $limit));
            }
        }

        // Keep Base64 expansion token-scoped: encoded payloads need not contain
        // a URL, HTML-entity, or escape-sequence marker, but the helper only
        // decodes bounded base64-like tokens.
        self::appendBase64Expansions($values, $seen, $current, $limit);
        // A plus sign is a letter of Base64, but a space in an address.
        self::appendEncodedAttacks($values, $seen, array_unique([$current, $withPlus]), $limit);

        foreach ($values as $value) {
            if (strpbrk($value, "\t\r\n") !== false && strpos($value, ':') !== false) {
                $joined = str_replace(["\t", "\r", "\n"], '', $value);
                if (preg_match('~\b(?:javascript|vbscript)\s*:~i', $joined)) {
                    self::appendUnique($values, $seen, $joined);
                }
            }
            $normalizedSql = self::sqlCommentNormalizedContent($value);
            if ($normalizedSql !== $value) {
                self::appendUnique($values, $seen, self::truncate($normalizedSql, $limit));
            }
        }

        return $values;
    }

    private static function sqlCommentNormalizedContent(string $content): string
    {
        // MySQL executes versioned comments as SQL. Preserve their contents
        // before applying regular comment removal.
        if (strpos($content, '/*!') !== false) {
            $content = preg_replace('~/\*!(?:\d{5,6})?\s*(?:(.*?)\*/|(*COMMIT)(*FAIL))~s', ' $1 ', $content) ?? $content;
        }
        // Without an end for one comment, no later one has an end either. Take the rest at once instead of searching again.
        $normalized = preg_replace_callback('~/\*(?:.*?\*/|(.*+))|--[^\r\n]*~s', static function (array $matches): string {
            return isset($matches[1]) ? (string) preg_replace('~--[^\r\n]*~', ' ', $matches[0]) : ' ';
        }, $content);
        if (!is_string($normalized)) {
            return $content;
        }

        $normalized = preg_replace('/\s+/', ' ', $normalized);

        return is_string($normalized) ? trim($normalized) : $content;
    }

    /**
     * @return array{body:string,truncated:bool,sources:array<int,string>}
     */
    private static function bodyInfo(string $body, bool $truncated, array $sources, int $limit = self::MAX_BODY_BYTES): array
    {
        $sources = array_values(array_unique(array_filter(array_map('strval', $sources))));

        return [
            'body' => self::truncate($body, $limit),
            'truncated' => $truncated || strlen($body) > $limit,
            'sources' => $sources,
        ];
    }

    /**
     * @param array<string,mixed> $fields
     * @param array<int,string> $sources
     * @return array{body:string,truncated:bool,sources:array<int,string>}
     */
    private static function bodyInfoFromParsedFields(array $fields, int $limit, array $sources): array
    {
        $body = '';
        self::appendParsedFields($body, $fields, $limit + 1);

        return self::bodyInfo($body, strlen($body) > $limit, $sources, $limit);
    }

    /**
     * @return array<string,mixed>
     */
    private static function postedFieldsFromGlobals(): array
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The WAF intentionally inspects parsed form fields before application nonce checks; values are converted to bounded inspection text before rule matching.
        return is_array($_POST) ? $_POST : [];
    }

    /**
     * @return array<string,mixed>
     */
    private static function parseUrlEncodedBody(string $body): array
    {
        $parsed = [];
        @parse_str($body, $parsed); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Too many fields only cause a warning; the parsed fields are still used.

        return is_array($parsed) ? $parsed : [];
    }

    /**
     * @param array<string,mixed> $parsed
     */
    private static function rehydratePostedFields(array $parsed, string $method = 'POST'): void
    {
        if (strtoupper($method) !== 'POST') {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Restores only an empty parsed-form surface; the downstream endpoint remains responsible for nonce verification.
        if ($parsed === [] || ($GLOBALS['_POST'] ?? null) !== []) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Writes only the PHP-parsed form surface after a compatible raw-body read.
        $_POST = function_exists('wp_slash') ? wp_slash($parsed) : $parsed;
    }

    /**
     * @param array<string|int,mixed> $fields
     */
    private static function appendParsedFields(string &$body, array $fields, int $limit, string $prefix = '', string $mark = '', bool $early = false): void
    {
        foreach ($fields as $key => $value) {
            if (strlen($body) >= $limit) {
                return;
            }

            $name = $early ? (string) $key : self::inspectionText((string) $key);
            if ($name === '') {
                continue;
            }

            // In this text a line break ends a field. "&" inside a name would look like the end of another one.
            $name = str_replace('&', '%26', $name);
            $fieldName = $prefix !== '' ? $prefix . '[' . $name . ']' : $name;
            if (is_array($value)) {
                self::appendParsedFields($body, $value, $limit, $fieldName, $mark, $early);
            } elseif (is_scalar($value)) {
                // Form values are used only for inspection. Match results contain rule metadata.
                $remaining = $limit - strlen($body);
                $line = ($body === '' ? '' : "\n") . $mark . $fieldName . '=';
                $valueBytes = $remaining - strlen($line);
                if ($valueBytes > 0) {
                    // WordPress slashing can double the size of the inspected prefix.
                    $line .= $early ? self::truncate((string) $value, $valueBytes) : self::inspectionText(self::truncate((string) $value, 2 * $valueBytes));
                }
                $body .= self::truncate($line, $remaining);
            }
        }
    }

    /**
     * @return array{body:string,truncated:bool,sources:array<int,string>}
     */
    private static function multipartBodyFromGlobals(int $limit, string $contentType): array
    {
        $parts = [];
        $sources = [];

        $posted = self::postedFieldsFromGlobals();
        if (!empty($posted)) {
            $formBody = '';
            self::appendParsedFields($formBody, $posted, $limit + 1);
            $parts[] = $formBody;
            $sources[] = 'parsed_form';
        }

        // The file names come first, so that a long form cannot push one out of the inspected part.
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- The WAF inspects upload metadata before application nonce checks and never reads binary file contents here.
        if (!empty($_FILES) && is_array($_FILES)) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Upload metadata is converted to bounded inspection text only and binary file contents are never read here.
            array_unshift($parts, self::filesMetadataToString($_FILES, $limit));
            $sources[] = 'upload_metadata';
            // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- PHP verifies each temporary upload before any bytes are read.
            if (self::uploadsContainCode($_FILES)) {
                $sources[] = 'upload_code';
            }
        }

        if (!empty($parts)) {
            $body = implode("\n", array_filter($parts, static function (string $value): bool {
                return $value !== '';
            }));

            return self::bodyInfo($body, false, $sources, $limit);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- The WAF intentionally inspects the raw request body only to extract multipart headers; the read is php://input only, bounded to $limit + 1 bytes, and the content is never executed or echoed.
        $body = file_get_contents('php://input', false, null, 0, $limit + 1);
        if (!is_string($body)) {
            return self::bodyInfo('', false, []);
        }

        $sources = ['multipart_raw_body'];
        $uploadCode = false;
        $inspection = self::multipartInspectionText($body, $contentType, $limit, $uploadCode);
        if ($uploadCode) {
            $sources[] = 'upload_code';
        }
        return self::bodyInfo($inspection, strlen($body) > $limit, $sources, $limit);
    }

    /**
     * One line for every uploaded file. When the lines are too long, the file names come first. When the names alone are too
     * long, the result is longer than the limit, so the request counts as too large to inspect.
     *
     * @param array<string,mixed> $files
     */
    private static function filesMetadataToString(array $files, int $limit): string
    {
        $lines = [];
        $names = [];
        self::appendFileMetadataLines($lines, $names, $files);
        $text = implode("\n", $lines);
        if (strlen($text) <= $limit) {
            return $text;
        }
        $names = implode("\n", $names);

        return strlen($names) > $limit ? self::truncate($names, $limit + 1) : self::truncate($names . "\n" . $text, $limit);
    }

    /**
     * @param array<int,string> $lines
     * @param array<int,string> $names
     * @param array<string|int,mixed> $files
     */
    private static function appendFileMetadataLines(array &$lines, array &$names, array $files, string $prefix = ''): void
    {
        foreach ($files as $key => $value) {
            $name = self::inspectionText((string) $key);
            $fieldName = $prefix !== '' ? $prefix . '[' . $name . ']' : $name;

            if (is_array($value) && array_key_exists('name', $value)) {
                self::appendUploadedFiles($lines, $names, $value['name'], $value['type'] ?? '', $value['size'] ?? '', $fieldName);
            } elseif (is_array($value)) {
                self::appendFileMetadataLines($lines, $names, $value, $fieldName);
            }
        }
    }

    /**
     * A field for several files has a list of names, and lists of types and sizes with the same keys, at any depth.
     *
     * @param array<int,string> $lines
     * @param array<int,string> $names
     * @param mixed $filename
     * @param mixed $type
     * @param mixed $size
     */
    private static function appendUploadedFiles(array &$lines, array &$names, $filename, $type, $size, string $fieldName): void
    {
        if (is_array($filename)) {
            foreach ($filename as $key => $value) {
                self::appendUploadedFiles($lines, $names, $value, is_array($type) ? $type[$key] ?? '' : '', is_array($size) ? $size[$key] ?? '' : '',
                    $fieldName . '[' . self::inspectionText((string) $key) . ']');
            }

            return;
        }

        // A quote inside the name would look like its end.
        $name = 'filename="' . str_replace('"', "'", self::inspectionText(is_scalar($filename) ? (string) $filename : '')) . '"';
        if ($name !== 'filename=""') {
            $names[] = $name;
        }
        $lines[] = 'field=' . $fieldName . ' ' . $name . ' type="' . self::inspectionText(is_scalar($type) ? (string) $type : '')
            . '" size=' . self::inspectionText(is_scalar($size) ? (string) $size : '');
    }

    /** @param array<string,mixed> $files */
    private static function uploadsContainCode(array $files): bool
    {
        $remaining = 4194304;
        $count = 0;
        foreach ($files as $file) {
            if (!is_array($file) || empty($file['tmp_name'])) {
                continue;
            }
            $paths = new \RecursiveIteratorIterator(new \RecursiveArrayIterator((array) $file['tmp_name']));
            $paths->setMaxDepth(32);
            foreach ($paths as $path) {
                if (!is_string($path) || $path === '' || !is_uploaded_file($path)) {
                    continue;
                }
                if (++$count > 16 || $remaining <= 0) {
                    return false;
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Only a PHP-verified upload, never a request-supplied filename.
                $stream = fopen($path, 'rb');
                if (!$stream) {
                    continue;
                }
                try {
                    if (self::uploadStreamContainsCode($stream, $remaining)) {
                        return true;
                    }
                } finally {
                    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the verified upload.
                    fclose($stream);
                }
            }
        }
        return false;
    }

    /** @param resource $stream */
    private static function uploadStreamContainsCode($stream, int &$remaining): bool
    {
        $tail = '';
        $left = min(1048576, $remaining);
        while ($left > 0 && !feof($stream)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Bounded read with a small overlap for tags split between chunks.
            $chunk = fread($stream, min(65536, $left));
            if ($chunk === false || $chunk === '') {
                break;
            }
            $remaining -= strlen($chunk);
            $left -= strlen($chunk);
            if (self::uploadCode($tail . $chunk)) {
                return true;
            }
            $tail = substr($chunk, -512);
        }
        return false;
    }

    /** The bytes "<?" and "<?$a" occur by chance in large pictures, so a short tag counts only with readable code behind it. */
    private static function uploadCode(string $bytes): bool
    {
        return preg_match('~<\?(?:php\b|=\s{0,16}(?:\$[a-z_]|[a-z_][a-z0-9_]{0,63}\s{0,16}\(|[\x20-\x7e]{1,128}?\?>|[\x20-\x7e]{12})|\s{0,16}\$[a-z_][\t\r\n\x20-\x7e]{12})|__halt_compiler\s*\(|<script\b|<svg\b[^>]{0,448}\bon\w+\s*=|(?:^|[\r\n])\s*(?:AddType|AddHandler|SetHandler)\s+[^\r\n]{0,128}php~i', $bytes) === 1;
    }

    private static function multipartInspectionText(string $body, string $type, int $limit, bool &$uploadCode = false): string
    {
        $body = self::truncate($body, $limit);
        if (!preg_match('~\bboundary\s*=\s*"?([^";\s]{1,70})~i', $type, $match)) {
            return $body;
        }
        $text = '';
        $boundary = '--' . $match[1];
        $start = strpos($body, $boundary);
        while ($start !== false) {
            $offset = $start + strlen($boundary);
            $start = strpos($body, $boundary, $offset);
            $part = substr($body, $offset, ($start === false ? strlen($body) : $start) - $offset);
            $pieces = preg_split('~\r?\n\r?\n~', $part, 2);
            if (!$pieces || !preg_match('~(?:^|\n)content-disposition\s*:~i', $pieces[0])) {
                continue;
            }
            $text .= ($text === '' ? '' : "\n") . $pieces[0];
            $value = $pieces[1] ?? '';
            if (preg_match('~\bfilename\*?\s*=~i', $pieces[0])) {
                if (!self::uploadCode($value)) {
                    continue;
                }
                $uploadCode = true;
            }
            $text .= "\n" . $value;
        }
        return self::truncate($text, $limit);
    }

    private static function inspectionText(string $value): string
    {
        return function_exists('wp_unslash') ? (string) wp_unslash($value) : $value;
    }

    /** Decodes \u codes, and with $all also the short escapes. */
    private static function decodeJsonEscapes(string $content, bool $all): string
    {
        if ($all && strpos($content, '\\x') !== false) {
            $content = preg_replace_callback('~\\\\x([0-9a-f]{2})~i', static function (array $m): string {
                return chr((int) hexdec($m[1]));
            }, $content) ?? $content;
        }
        $short = ['t' => "\t", 'f' => "\f", 'b' => ''];
        // JSON inside JSON has several backslashes before a quote or a slash.
        $decoded = preg_replace_callback($all ? '~\\\\(?:u([0-9a-fA-F]{4})|([tfb]))|\\\\++(?:u(002[27])|(["/]))~' : '~\\\\u([0-9a-fA-F]{4})~', static function (array $matches) use ($short, $all): string {
            if (isset($matches[3])) {
                return $matches[4] ?? ($matches[3] === '0022' ? '"' : "'");
            }
            if (isset($matches[2])) {
                return $short[$matches[2]];
            }
            $codepoint = hexdec((string) $matches[1]);
            // MySQL reads the control characters 9 to 13 as spaces.
            if ($codepoint < 32 && ($codepoint < 9 || $codepoint > 13)) {
                return '';
            }
            if ($codepoint < 32) {
                return chr((int) $codepoint);
            }

            return html_entity_decode('&#x' . (string) $matches[1] . ';', $all ? ENT_QUOTES : ENT_NOQUOTES, 'UTF-8');
        }, $content);
        if (!is_string($decoded) || !$all) {
            return is_string($decoded) ? $decoded : $content;
        }

        // A line break counts as a space only next to an SQL word. Elsewhere it stays as it is, because other patterns
        // would take the lines of an ordinary text for a header, a command or an SQL comment. Before "--", as above the
        // name in a mail, a real line break follows, because a search for a comment ends there.
        static $sqlWords = [];
        // A line that starts with "ID" or "system" is ordinary, and both are also commands.
        $sqlWords = $sqlWords ?: array_diff_key(array_flip(explode('|', self::SQL_WORDS)), ['id' => 0, 'system' => 0, 'exec' => 0]);
        $joined = preg_replace_callback('~(?:\G|(?<!\w))(\w*+)(\s*+)((?:\\\\[nr]\s*+)++)(?=(--|\#)|(\w*+))~', static function (array $matches) use ($sqlWords): string {
            $isSql = isset($sqlWords[strtolower($matches[5] ?? '')]) || (($matches[4] ?? '') === '' && isset($sqlWords[strtolower($matches[1])]));

            return $isSql ? $matches[1] . ' ' : $matches[0] . (($matches[4] ?? '') === '' ? '' : "\n");
        }, $decoded);
        if (!is_string($joined)) {
            return $decoded;
        }

        // Inside an HTML tag a line break is a space, as in "<script\nsrc=".
        return preg_replace_callback('~<[a-z/!](?:[^<>"\']++|"[^"]*+"|\'[^\']*+\'|["\'])*+~i', static function (array $matches): string {
            return (string) preg_replace('~\\\\[nr]~', ' ', $matches[0]);
        }, $joined) ?? $joined;
    }

    /**
     * @param array<int,string> $values
     * @param array<string,bool> $seen
     */
    private static function appendBase64Expansions(array &$values, array &$seen, string $content, int $limit): void
    {
        // The candidate expression below requires at least 16 Base64 characters,
        // so shorter surfaces cannot contain an encoded payload.
        if (strlen($content) < 16) {
            return;
        }

        if (preg_match_all('/(?:^|[^A-Za-z0-9+\/_-])([A-Za-z0-9+\/_-]{16,2048}={0,2})(?=$|[^A-Za-z0-9+\/_-])/', $content, $matches) < 1) {
            return;
        }

        $checked = $bytes = 0;
        foreach ((array) ($matches[1] ?? []) as $token) {
            if ($checked >= 12 || $bytes >= 4096) {
                break;
            }
            if (preg_match('/^(?:[a-z_]+|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})$/D', $token)) {
                continue;
            }

            $candidate = strtr((string) $token, '-_', '+/');
            $remainder = strlen($candidate) % 4;
            if ($remainder === 1) {
                continue;
            }
            if ($remainder > 0) {
                $candidate .= str_repeat('=', 4 - $remainder);
            }

            if ($bytes + intdiv(strlen($candidate) * 3, 4) > 4096) {
                continue;
            }
            ++$checked;
            $decoded = base64_decode($candidate, true);
            $bytes += strlen((string) $decoded);
            if (!is_string($decoded) || !self::isMostlyText($decoded)) {
                continue;
            }

            self::appendUnique($values, $seen, self::truncate($decoded, $limit));
        }
    }

    /**
     * Every other Base64 text of any length, also with spaces, dots or other signs between the letters, which PHP ignores.
     * Only texts that hold a clear sign of an attack are kept, in one copy, so ordinary requests cost no extra checks.
     *
     * @param array<int,string> $values
     * @param array<string,bool> $seen
     * @param array<int,string> $contents
     */
    private static function appendEncodedAttacks(array &$values, array &$seen, array $contents, int $limit): void
    {
        $found = [];
        foreach ($contents as $content) {
            if (strlen($content) < 16 || preg_match_all('~(?<![\w+/-])[\w+/-](?:[^\w+/=&"\'{}\[\],:;-]*+[\w+/-]){15,}+~', $content, $matches) < 1) {
                continue;
            }
            foreach ($matches[0] as $token) {
                $decoded = (string) base64_decode(strtr($token, '-_', '+/'));
                if (preg_match(self::ENCODED_ATTACK, $decoded) === 1) {
                    $found[$decoded] = $decoded;
                }
            }
        }
        // The signs between two texts end a line and a field.
        self::appendUnique($values, $seen, self::truncate(implode("\n& ", $found), $limit));
    }

    private static function isMostlyText(string $value): bool
    {
        if ($value === '') {
            return false;
        }

        $printable = preg_replace('/[^\P{C}\t\r\n]/u', '', $value);
        if (!is_string($printable)) {
            return false;
        }

        return strlen($printable) >= (int) floor(strlen($value) * 0.85);
    }

    /**
     * @param array<string,mixed> $request
     */
    private static function requestBodyTruncated(array $request, int $limit): bool
    {
        return !empty($request['body_truncated'])
            || (isset($request['body']) && is_scalar($request['body']) && strlen((string) $request['body']) > $limit);
    }

    /**
     * Jetpack VaultPress Backup sends its helper calls through the WordPress
     * front controller as signed query-string REST requests. Backup payloads
     * commonly contain SQL dump text and exceed the bounded WAF inspection
     * window, which would otherwise create a false-positive SQLi match and a
     * truncation challenge in enforce mode. Jetpack validates the HMAC before
     * executing the helper; this guard only narrows the WAF body exception to
     * the exact signed request envelope and leaves all other rules active.
     *
     * @param array<string,mixed> $request
     */
    private function isSignedJetpackBackupRequest(array $request): bool
    {
        if (strtoupper((string) ($request['method'] ?? '')) !== 'POST') {
            return false;
        }

        $path = strtolower(trim((string) ($request['path'] ?? '')));
        $path = rtrim($path, '/');
        if ($path === '') {
            $path = '/';
        }
        if ($path !== '/' && substr($path, -strlen('/index.php')) !== '/index.php') {
            return false;
        }

        $query = (string) ($request['query_string'] ?? '');
        // Some front-controller/FastCGI configurations expose the query only
        // in REQUEST_URI. Preserve the same signed-envelope checks when the
        // normalized query field was not populated by the server.
        if ($query === '') {
            $uri = (string) ($request['uri'] ?? '');
            $separator = strpos($uri, '?');
            if ($separator !== false) {
                $query = substr($uri, $separator + 1);
            }
        }
        $restRoute = self::queryParameterValue($query, 'rest_route');
        $for = self::queryParameterValue($query, '_for');
        if ($restRoute === null || $for === null) {
            return false;
        }

        $restRoute = strtolower(str_replace('\\', '/', trim($restRoute)));
        $restRoute = '/' . ltrim($restRoute, '/');
        // Jetpack may advance the REST namespace version without changing the
        // signed backup-helper contract. Keep the namespace constrained to the
        // Jetpack owner and a numeric version instead of pinning the current
        // version in the WAF.
        if (preg_match('#^/jetpack/v[0-9]+(?:\\.[0-9]+)?/backup-helper-script$#', $restRoute) !== 1
            || strtolower(trim($for)) !== 'jetpack') {
            return false;
        }

        foreach (['token', 'timestamp', 'nonce', 'body-hash', 'signature'] as $parameter) {
            $value = self::queryParameterValue($query, $parameter);
            if ($value === null || trim($value) === '') {
                return false;
            }
        }

        $timestamp = (string) self::queryParameterValue($query, 'timestamp');

        if (preg_match('/^[0-9]{1,20}$/', $timestamp) !== 1) {
            return false;
        }
        try {
            if ($this->backupAuthentication !== null) {
                return ($this->backupAuthentication)() === true;
            }
            // WordPress determines the user before inspectRequest runs at init:0.
            // Reuse Jetpack's completed authentication so the endpoint retains its nonce.
            if (!class_exists(\Automattic\Jetpack\Connection\REST_Authentication::class)
                || !class_exists(\Automattic\Jetpack\Connection\Manager::class)) {
                return false;
            }
            return \Automattic\Jetpack\Connection\REST_Authentication::is_signed_with_blog_token()
                && (new \Automattic\Jetpack\Connection\Manager())->is_connected();
        } catch (\Throwable $error) {
            return false;
        }
    }

    /**
     * @return string|null Null means the parameter is missing or duplicated.
     */
    private static function queryParameterValue(string $query, string $expectedName): ?string
    {
        $found = null;

        foreach (explode('&', $query) as $part) {
            $pieces = explode('=', $part, 2);
            $name = rawurldecode(str_replace('+', ' ', (string) ($pieces[0] ?? '')));
            if (strcasecmp($name, $expectedName) !== 0) {
                continue;
            }

            if ($found !== null) {
                return null;
            }

            $found = rawurldecode(str_replace('+', ' ', (string) ($pieces[1] ?? '')));
        }

        return $found;
    }

    /**
     * @param array<string,mixed> $rule
     * @return array<int,string>
     */
    private static function ruleFieldsForRequest(array $rule, bool $jetpackBackupRequest): array
    {
        $fields = self::ruleFields($rule);
        if (!$jetpackBackupRequest || (string) ($rule['id'] ?? '') !== 'SX-WAF-CRS-001') {
            return $fields;
        }

        return array_values(array_filter($fields, static function (string $field): bool {
            return $field !== 'body' && $field !== 'all';
        }));
    }

    /**
     * @param array<int,string> $values
     * @param array<string,bool> $seen
     */
    private static function appendUnique(array &$values, array &$seen, string $value): void
    {
        if ($value === '') {
            return;
        }

        $key = hash('sha256', $value);
        if (isset($seen[$key])) {
            return;
        }

        $seen[$key] = true;
        $values[] = $value;
    }

    /**
     * @param array<string,mixed> $rule
     * @return array<int,string>
     */
    private static function ruleFields(array $rule): array
    {
        if (isset($rule['fields']) && is_array($rule['fields'])) {
            $fields = array_values(array_filter(array_map('strval', $rule['fields'])));
        } elseif (isset($rule['field']) && (string) $rule['field'] !== '') {
            $fields = [(string) $rule['field']];
        } else {
            return ['all'];
        }

        // Signed definitions and already compiled virtual patches use the feed's field name.
        return array_map(static function (string $field): string {
            return $field === 'query' ? 'query_string' : $field;
        }, $fields);
    }

    private static function truncate(string $value, int $limit): string
    {
        return strlen($value) > $limit ? substr($value, 0, $limit) : $value;
    }

    /**
     * @param array<int,string> $fields
     * @param array<int,string> $patterns
     * @return array<string,mixed>
     */
    private static function rule(
        string $id,
        string $name,
        string $description,
        string $category,
        string $severity,
        array $fields,
        array $patterns,
        int $score,
        string $cwe,
        string $owasp,
        string $source = 'SHIELD-X managed',
        string $action = 'default'
    ): array {
        return [
            'id' => $id,
            'name' => $name,
            'description' => $description,
            'category' => $category,
            'severity' => $severity,
            'source' => $source,
            'rule_family' => 'WordPress request hardening and application security pattern families',
            'license' => 'SHIELD-X bundled rule catalog',
            'cwe' => $cwe,
            'owasp' => $owasp,
            'enabled' => true,
            'field' => implode(', ', $fields),
            'fields' => $fields,
            'patterns' => $patterns,
            'pattern_count' => count($patterns),
            'score' => $score,
            'action' => $action,
        ];
    }

    /**
     * @param array<int,string> $fields
     * @param array<int,string> $patterns
     * @return array<string,mixed>
     */
    private static function appSecRule(
        string $id,
        string $name,
        string $description,
        string $category,
        string $severity,
        array $fields,
        array $patterns,
        int $score,
        string $cwe,
        string $owasp,
        string $action = 'default'
    ): array {
        $rule = self::rule(
            $id,
            $name,
            $description,
            $category,
            $severity,
            $fields,
            $patterns,
            $score,
            $cwe,
            $owasp,
            'SHIELD-X managed, AppSec ruleset',
            $action
        );

        $rule['rule_family'] = 'SHIELD-X managed, AppSec ruleset';
        $rule['license'] = 'SHIELD-X bundled rule catalog';

        return $rule;
    }
}
