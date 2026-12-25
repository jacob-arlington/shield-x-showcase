<?php

declare(strict_types=1);

namespace ShieldX\Tests;

/** A small Google Drive in memory for the HTTP transport of GoogleDriveClient. It never uses the network. */
final class FakeDrive
{
    /** @var array<string,array{name:string,parent:string,body:string|null}> */
    public $files = ['root-folder' => ['name' => 'root', 'parent' => '', 'body' => null]];
    /** @var array<int,string> Completed uploads, by file name. */
    public $uploaded = [];
    /** @var array<int,string> Downloaded files, by file name and range. */
    public $downloaded = [];
    /** @var array<int,string> Deleted file identifiers. */
    public $deleted = [];
    /** @var callable|null Returns a response or WP_Error to answer a request instead of Drive. */
    public $fail;
    /** @var array<string,array{name:string,parent:string,body?:string}> */
    private $sessions = [];
    /** @var int */
    private $next = 0;

    /** @return mixed */
    public function __invoke(string $method, string $url, array $args)
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $path = (string) parse_url($url, PHP_URL_PATH);
        $file = (string) ($this->files[basename($path)]['name'] ?? '');
        if ($this->fail !== null && ($answer = ($this->fail)($method, $path, $query, $args, $file)) !== null) {
            return $answer;
        }
        if (strpos($path, '/token') !== false) {
            return self::reply(200, ['access_token' => 'fixture', 'expires_in' => 3600]);
        }
        if ($path === '/upload/drive/v3/files' && $method === 'POST') {
            $body = json_decode((string) $args['body'], true);
            $session = 's' . ++$this->next;
            $this->sessions[$session] = ['name' => $body['name'], 'parent' => $body['parents'][0]];
            return self::reply(200, [], ['location' => 'https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=' . $session]);
        }
        if ($path === '/upload/drive/v3/files') {
            $session = $this->sessions[$query['upload_id'] ?? ''] ?? null;
            if ($session === null) {
                return self::missing();
            }
            $body = ($session['body'] ?? '') . (string) $args['body'];
            // A large file arrives in chunks. Drive answers 308 until the last one.
            if (preg_match('#^bytes (\d+)-(\d+)/(\d+)$#', (string) ($args['headers']['Content-Range'] ?? ''), $range) === 1 && (int) $range[2] + 1 < (int) $range[3]) {
                $this->sessions[$query['upload_id']]['body'] = $body;
                return self::reply(308, [], ['range' => 'bytes=0-' . (strlen($body) - 1)]);
            }
            return self::reply(200, $this->meta($this->put($session['name'], $session['parent'], $body)));
        }
        if ($path === '/drive/v3/files' && $method === 'GET') {
            preg_match("/'([^']+)' in parents/", $query['q'], $parent);
            $named = preg_match("/name = '([^']*)'/", $query['q'], $name) === 1;
            $folders = strpos($query['q'], 'mimeType = ') !== false;
            $found = [];
            foreach ($this->files as $id => $item) {
                if ($item['parent'] === ($parent[1] ?? '') && ($item['body'] === null) === $folders && (!$named || $item['name'] === $name[1])) {
                    $found[] = $this->meta($id);
                }
            }
            return self::reply(200, ['files' => $found]);
        }
        if ($path === '/drive/v3/files') {
            $body = json_decode((string) $args['body'], true);
            $id = 'folder-' . ++$this->next;
            $this->files[$id] = ['name' => $body['name'], 'parent' => $body['parents'][0] ?? '', 'body' => null];
            return self::reply(200, ['id' => $id, 'name' => $body['name']]);
        }
        $id = basename($path);
        if (!isset($this->files[$id])) {
            return self::missing();
        }
        if ($method === 'DELETE') {
            $this->deleted[] = $id;
            unset($this->files[$id]);
            return self::reply(204, []);
        }
        if (($query['alt'] ?? '') === 'media') {
            $body = (string) $this->files[$id]['body'];
            if (preg_match('/bytes=(\d+)-(\d+)/', (string) ($args['headers']['Range'] ?? ''), $range) === 1) {
                $part = substr($body, (int) $range[1], (int) $range[2] - (int) $range[1] + 1);
                $this->downloaded[] = $file . '@' . $range[1];
                return ['code' => 206, 'response' => ['code' => 206], 'body' => $part, 'headers' => ['content-length' => (string) strlen($part),
                    'content-range' => 'bytes ' . $range[1] . '-' . $range[2] . '/' . strlen($body)]];
            }
            $this->downloaded[] = $file;
            if (!empty($args['stream'])) {
                file_put_contents((string) $args['filename'], $body);
            }
            return ['code' => 200, 'response' => ['code' => 200], 'body' => empty($args['stream']) ? $body : '', 'headers' => ['content-length' => (string) strlen($body)]];
        }

        return self::reply(200, $this->meta($id));
    }

    public function put(string $name, string $parent, string $body): string
    {
        $id = 'file-' . ++$this->next;
        $this->files[$id] = ['name' => $name, 'parent' => $parent, 'body' => $body];
        $this->uploaded[] = $name;

        return $id;
    }

    /** @return array<int,string> Names of all stored files, without folders. */
    public function names(): array
    {
        $names = [];
        foreach ($this->files as $file) {
            if ($file['body'] !== null) {
                $names[] = $file['name'];
            }
        }
        sort($names);

        return $names;
    }

    /** @return array<string,mixed> */
    public static function outage(): array
    {
        return self::reply(503, ['error' => ['code' => 503, 'message' => 'Backend error']]);
    }

    /** @return array<string,mixed> */
    public static function expiredToken(): array
    {
        return self::reply(401, ['error' => ['code' => 401, 'message' => 'Invalid Credentials']]);
    }

    /** @return array<string,mixed> */
    private static function missing(): array
    {
        return self::reply(404, ['error' => ['code' => 404, 'message' => 'File not found', 'errors' => [['reason' => 'notFound']]]]);
    }

    /** @return array<string,mixed> */
    private function meta(string $id): array
    {
        $body = $this->files[$id]['body'];

        return ['id' => $id, 'name' => $this->files[$id]['name'], 'trashed' => false] + ($body === null ? []
            : ['size' => (string) strlen($body), 'md5Checksum' => md5($body), 'sha256Checksum' => hash('sha256', $body)]);
    }

    /** @return array<string,mixed> */
    private static function reply(int $code, array $body, array $headers = []): array
    {
        return ['code' => $code, 'response' => ['code' => $code], 'body' => (string) json_encode($body), 'headers' => $headers];
    }
}
