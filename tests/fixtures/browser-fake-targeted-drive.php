<?php

declare(strict_types=1);

/** Disposable-browser-only provider; never packaged or used by a production factory. */
final class BrowserFakeTargetedDrive
{
    private $root;

    public function __construct()
    {
        $root = getenv('SHIELDX_BROWSER_FAKE_DRIVE_DIR');
        if (!is_string($root) || preg_match('~^/tmp/shieldx-browser-fake-[a-f0-9]{16}$~D', $root) !== 1) {
            throw new RuntimeException('A disposable fake Drive directory is required.');
        }
        $this->root = $root;
        if (!is_dir($this->root) && !mkdir($this->root, 0700, true) && !is_dir($this->root)) { throw new RuntimeException('Fake Drive storage unavailable.'); }
    }

    public function ensureBackupFolderPath(array $segments): array
    {
        return ['ok' => true, 'id' => 'fixture-folder'];
    }

    public function startUploadSession(int $bytes, string $name, string $folder): array
    {
        return $this->locked(function (array &$state) use ($bytes, $name): array {
            if (is_file($this->root . '/pause-once')) {
                unlink($this->root . '/pause-once');
                return ['ok' => false];
            }
            $id = bin2hex(random_bytes(12));
            $state['sessions'][$id] = ['bytes' => $bytes, 'name' => $name, 'body' => ''];
            return ['ok' => true, 'session_url' => 'https://www.googleapis.com/upload/drive/v3/files?upload_id=' . $id];
        });
    }

    public function uploadSessionChunk(string $path, string $session, int $size, int $offset): array
    {
        return $this->locked(function (array &$state) use ($path, $session, $size, $offset): array {
            $id = $this->sessionId($session);
            $item = $state['sessions'][$id] ?? null;
            if (!is_array($item) || $item['bytes'] !== $size || strlen($item['body']) !== $offset) { return ['ok' => false]; }
            $handle = fopen($path, 'rb');
            if (!$handle || fseek($handle, $offset) !== 0) { throw new RuntimeException('Fake upload input unavailable.'); }
            $part = fread($handle, min(16384, $size - $offset));
            fclose($handle);
            if (!is_string($part) || $part === '') { throw new RuntimeException('Fake upload chunk unavailable.'); }
            $item['body'] .= $part;
            $state['sessions'][$id] = $item;
            if (strlen($item['body']) === $size) {
                $fileId = 'fake-' . $id;
                $state['files'][$fileId] = ['name' => $item['name'], 'body' => $item['body']];
                return ['ok' => true, 'status' => 'completed', 'id' => $fileId, 'size' => $size];
            }
            return ['ok' => true, 'status' => 'running', 'offset' => strlen($item['body'])];
        });
    }

    public function probeUploadSession(string $session, int $size): array
    {
        return $this->locked(function (array &$state) use ($session, $size): array {
            $id = $this->sessionId($session);
            $item = $state['sessions'][$id] ?? null;
            if (!is_array($item) || $item['bytes'] !== $size) { return ['ok' => false]; }
            $offset = strlen($item['body']);
            return $offset === $size
                ? ['ok' => true, 'status' => 'completed', 'id' => 'fake-' . $id, 'size' => $size]
                : ['ok' => true, 'status' => 'running', 'offset' => $offset];
        });
    }

    public function downloadFileRange(string $id, int $offset, int $size): array
    {
        return $this->locked(static function (array &$state) use ($id, $offset, $size): array {
            $file = $state['files'][$id] ?? null;
            if (!is_array($file) || strlen($file['body']) !== $size) { return ['ok' => false]; }
            $body = substr($file['body'], $offset, 1024);
            return ['ok' => true, 'body' => $body, 'next_offset' => $offset + strlen($body)];
        });
    }

    public function listExperimentalTargetedManifests(string $folder, string $id, string $pageToken = ''): array
    {
        return $this->locked(function (array &$state) use ($id): array {
            if (is_file($this->root . '/pause-list-once')) {
                unlink($this->root . '/pause-list-once');
                return ['ok' => false];
            }
            $files = [];
            foreach (($state['files'] ?? []) as $fileId => $file) {
                if ($id === '' || strpos($file['name'], 't-' . $id . '-') === 0) {
                    $files[] = ['id' => $fileId, 'name' => $file['name'], 'size' => strlen($file['body'])];
                }
            }
            return ['ok' => true, 'next_page_token' => '', 'files' => $files];
        });
    }

    private function sessionId(string $url): string
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $id = $query['upload_id'] ?? '';
        if (!is_string($id) || preg_match('/^[a-f0-9]{24}$/D', $id) !== 1) { throw new RuntimeException('Fake upload session invalid.'); }
        return $id;
    }

    private function locked(callable $callback): array
    {
        $handle = fopen($this->root . '/state.lock', 'c+b');
        if (!$handle || !flock($handle, LOCK_EX)) { throw new RuntimeException('Fake Drive lock unavailable.'); }
        try {
            $path = $this->root . '/state.json';
            $state = is_file($path) ? json_decode((string) file_get_contents($path), true) : [];
            if (!is_array($state)) { throw new RuntimeException('Fake Drive state invalid.'); }
            $result = $callback($state);
            if (file_put_contents($path, json_encode($state), LOCK_EX) === false) { throw new RuntimeException('Fake Drive state could not be saved.'); }
            return $result;
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }
}
