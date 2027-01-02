<?php

declare(strict_types=1);

namespace ShieldX\Security;

defined('ABSPATH') || exit;

use ShieldX\Support\WordPressPaths;

/** Server rules for requests that WordPress does not own: missing paths, hidden files, leaked files and backup folders. */
final class WebRootRules
{
    /** Folders of backup plugins inside wp-content that an administrator can close. */
    public const BACKUP_FOLDERS = ['updraft', 'ai1wm-backups', 'backupwordpress'];

    /** These names stay with WordPress, because a plugin may start to serve them later: certificates, payments, sign-in and federation. */
    private const ALWAYS_ALLOWED = [
        'acme-challenge', 'pki-validation', 'cpanel-dcv', 'apple-developer-merchantid-domain-association',
        'openid-configuration', 'oauth-authorization-server', 'oauth-protected-resource',
        'webfinger', 'nodeinfo', 'x-nodeinfo2', 'host-meta', 'host-meta.json',
    ];
    /** Known names that are only kept when the site answers them. */
    private const KNOWN_PATHS = [
        'api-catalog', 'agent-skills/index.json', 'mcp/server-card.json', 'mcp.json', 'agent-card.json', 'ai-plugin.json',
        'security.txt', 'assetlinks.json', 'apple-app-site-association', 'change-password', 'traffic-advice', 'jwks.json',
        'mta-sts.txt', 'gpc.json', 'nostr.json', 'atproto-did', 'matrix/client', 'matrix/server',
        'did.json', 'webauthn', 'passkey-endpoints', 'trust.txt', 'tdmrep.json', 'discord', 'microsoft-identity-association.json', 'ucp',
    ];
    private const PATH_PATTERN = '~^[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$~D';
    private const MAX_PATHS = 60;
    private const DETECTED_TRANSIENT = 'shieldx_well_known_detected';
    /** Shared hosting limits how many PHP requests may run at once. */
    private const PARALLEL_REQUESTS = 4;

    /**
     * Address of the folder that holds the root .htaccess, without a slash at the end. That is the home address when
     * WordPress has its own folder below it.
     */
    public static function rootUrl(): string
    {
        $home = WordPressPaths::corePrefix() !== '' ? (string) get_option('home') : '';

        return rtrim($home !== '' ? $home : (string) site_url('/'), '/');
    }

    /** One path per line, without the leading /.well-known/. */
    public static function normalizePaths(string $value): string
    {
        $paths = [];
        foreach (preg_split('/[\s,]+/', $value) ?: [] as $path) {
            $path = trim((string) preg_replace('~^/?(?:\.well-known/)?~', '', $path), '/');
            if ($path !== '' && strlen($path) <= 120 && preg_match(self::PATH_PATTERN, $path) === 1) {
                $paths[$path] = true;
            }
        }
        $paths = array_slice(array_map('strval', array_keys($paths)), 0, self::MAX_PATHS);
        sort($paths, SORT_STRING);

        return implode("\n", $paths);
    }

    public static function normalizeBackupFolders(string $value): string
    {
        return implode(',', array_intersect(self::BACKUP_FOLDERS, explode(',', $value)));
    }

    public static function rootBody(string $allowedPaths, bool $multisite): string
    {
        $parts = [<<<'HTACCESS'
<IfModule mod_rewrite.c>
  RewriteEngine On
  RewriteBase /
  RewriteCond %{REQUEST_METHOD} ^(TRACE|TRACK|CONNECT|DEBUG)$ [NC]
  RewriteRule ^ - [F,L]
  RewriteRule (^|/)\.(?!well-known(/|$)) - [F,L]
  RewriteCond %{REQUEST_URI} !/wp-content/uploads/ [NC]
  RewriteRule \.(swp|sqlite|pem|key)$ - [F,L,NC]
</IfModule>
<FilesMatch "^(error_log|php\.ini|phpinfo\.php|installer(-backup)?\.php|.*\.php(~|\.(bak|old|orig|save|swp)))$">
  <IfModule mod_authz_core.c>
    Require all denied
  </IfModule>
  <IfModule !mod_authz_core.c>
    Order allow,deny
    Deny from all
  </IfModule>
</FilesMatch>
HTACCESS
        ];
        if (!$multisite) {
            // The sites of a network serve files through rewritten addresses, so a "missing" file may be a real one.
            $names = array_merge(self::ALWAYS_ALLOWED, $allowedPaths === '' ? [] : explode("\n", $allowedPaths));
            $parts[] = "<IfModule mod_rewrite.c>\n  RewriteEngine On\n  RewriteBase /\n"
                . '  RewriteCond %{REQUEST_URI} !/\.well-known/(' . str_replace('.', '\.', implode('|', $names)) . ")(/|$)\n"
                . <<<'HTACCESS'
  RewriteCond %{REQUEST_FILENAME} !-f
  RewriteCond %{REQUEST_FILENAME} !-d
  RewriteRule ^\.well-known/ - [R=404,L]
  RewriteCond %{REQUEST_FILENAME} !-f
  RewriteRule \.(jpe?g|png|gif|webp|avif|svg|woff2?|ttf|otf|eot|mp4|webm|mp3|map)$ - [R=404,L,NC]
</IfModule>
HTACCESS;
        }

        return implode("\n", $parts);
    }

    /** Uploads are sent by the web server itself, so headers set by PHP never reach them. */
    public static function uploadsBody(): string
    {
        return <<<'HTACCESS'
<FilesMatch "\.(?i:php[0-9]?|phtml|pht|phps|phar)(?:\.|$)">
  <IfModule mod_authz_core.c>
    Require all denied
  </IfModule>
  <IfModule !mod_authz_core.c>
    Order allow,deny
    Deny from all
  </IfModule>
</FilesMatch>
<IfModule mod_headers.c>
  Header set X-Content-Type-Options "nosniff"
  <FilesMatch "\.(?i:svgz?|html?|xhtml)$">
    Header set Content-Security-Policy "script-src 'none'; sandbox"
  </FilesMatch>
</IfModule>
HTACCESS;
    }

    public static function denyAllBody(): string
    {
        return <<<'HTACCESS'
<IfModule mod_authz_core.c>
  Require all denied
</IfModule>
<IfModule !mod_authz_core.c>
  Order allow,deny
  Deny from all
</IfModule>
HTACCESS;
    }

    /**
     * Find the .well-known paths this site answers. A path is left out only when the site itself said it does not
     * exist. No answer, a timeout or any other status keeps the path open.
     *
     * @param callable|null $requester Receives a list of addresses and returns [address => [status, body, headers]].
     */
    public static function detectPaths(?callable $requester = null): string
    {
        $cached = $requester === null ? get_transient(self::DETECTED_TRANSIENT) : false;
        if (is_string($cached)) {
            return self::normalizePaths($cached);
        }
        $found = [];
        foreach (array_keys((array) get_option('rewrite_rules', [])) as $rule) {
            if (preg_match('~^\^?/?\\\\?\.well-known/([A-Za-z0-9_-][A-Za-z0-9._/\\\\-]*)~', (string) $rule, $match) === 1) {
                $found[] = rtrim(str_replace('\\', '', $match[1]), './');
            }
        }

        $requester = $requester ?? [self::class, 'request'];
        $base = self::rootUrl();
        $home = $requester([$base . '/']);
        [, $body, $headers] = $home[$base . '/'] ?? [0, '', ''];
        if (preg_match_all('~/\.well-known/([A-Za-z0-9_-][A-Za-z0-9._/-]*)~', $headers . "\n" . $body, $matches) > 0) {
            foreach ($matches[1] as $path) {
                $found[] = rtrim($path, './');
            }
        }

        $deadline = microtime(true) + 20;
        foreach (array_chunk(array_values(array_diff(self::KNOWN_PATHS, $found)), self::PARALLEL_REQUESTS) as $paths) {
            $answers = [];
            if (microtime(true) < $deadline) {
                $answers = $requester(array_map(static function (string $path) use ($base): string {
                    return $base . '/.well-known/' . $path;
                }, $paths));
            }
            foreach ($paths as $path) {
                if (!in_array($answers[$base . '/.well-known/' . $path][0] ?? 0, [404, 410], true)) {
                    $found[] = $path;
                }
            }
        }
        $result = self::normalizePaths(implode("\n", $found));
        // The browser test and the save that follows it must build the same rules.
        set_transient(self::DETECTED_TRANSIENT, $result, 600);

        return $result;
    }

    /**
     * Status of the addresses that must keep working after new root rules are written.
     *
     * @return array<string,int>
     */
    public static function essentialStatuses(?callable $requester = null): array
    {
        $urls = [
            'home' => (string) home_url('/'),
            'robots' => (string) home_url('/robots.txt'),
            'rest' => (string) rest_url('/'),
            'ajax' => (string) admin_url('admin-ajax.php'),
        ];
        $answers = ($requester ?? [self::class, 'request'])(array_values($urls));

        return array_map(static function (string $url) use ($answers): int {
            return (int) ($answers[$url][0] ?? 0);
        }, $urls);
    }

    /**
     * Name the addresses that worked before and are refused, missing or broken now.
     *
     * @param array<string,int> $before
     * @param array<string,int> $after
     * @return array<int,string>
     */
    public static function brokenAddresses(array $before, array $after): array
    {
        $broken = [];
        foreach ($before as $name => $old) {
            $new = $after[$name] ?? 0;
            if ($old > 0 && $old < 500 && $new !== $old && ($new >= 500 || in_array($new, [0, 403, 404], true))) {
                $broken[] = $name;
            }
        }

        return $broken;
    }

    /**
     * True when the web server answered a missing path without starting WordPress.
     *
     * @param array<int,mixed> $answer
     */
    public static function answeredByServer(array $answer): bool
    {
        [$status, $body, $headers] = $answer + [0, '', ''];

        return $status === 404 && preg_match('~wp-json|wp-content|wp-includes~i', $headers . $body) !== 1;
    }

    /**
     * Ask this site for several of its own addresses, a few at a time.
     *
     * @param array<int,string> $urls
     * @return array<string,array{0:int,1:string,2:string}>
     */
    public static function request(array $urls): array
    {
        $class = class_exists('\WpOrg\Requests\Requests') ? '\WpOrg\Requests\Requests' : '\Requests';
        $result = [];
        foreach ($urls as $url) {
            $result[$url] = [0, '', ''];
        }
        if (!class_exists($class)) {
            return $result;
        }
        $requests = [];
        foreach ($urls as $url) {
            // Ask for a compressed answer as browsers do, because page caches keep a separate file for it.
            [$target, $headers] = Hardening::loopbackTarget($url);
            $requests[$url] = ['url' => $target, 'type' => 'GET', 'headers' => $headers + ['Cache-Control' => 'no-cache', 'Accept-Encoding' => 'gzip']];
        }
        try {
            $responses = $class::request_multiple($requests, [
                'timeout' => 10,
                'connect_timeout' => 5,
                'follow_redirects' => false,
                'useragent' => 'SHIELD-X self check',
                'verify' => ABSPATH . WPINC . '/certificates/ca-bundle.crt',
            ]);
        } catch (\Throwable $error) {
            return $result;
        }
        foreach ($responses as $url => $response) {
            if (!is_object($response) || !isset($response->status_code)) {
                continue;
            }
            $headers = '';
            foreach ($response->headers as $name => $value) {
                $headers .= $name . ': ' . $value . "\n";
            }
            $result[$url] = [(int) $response->status_code, substr((string) $response->body, 0, 262144), $headers];
        }

        return $result;
    }
}
