<?php

declare(strict_types=1);

/** Offline Drive protocol fixture for native update backup and restore checks. */
final class ShieldXNativeUpdateFakeDrive
{
    public $objects = [];
    public $verified = [];
    public $checksumFailure = false;
    public $checksumFailureName = 'setup-scope.receipt';
    public $corruptDownload = false;
    public $corruptDownloadName = '';
    public $duringVerification;
    public $interruptAfterChunk = false;
    public $interruptAfterFinalChunk = false;
    public $interrupted = false;
    public $probes = 0;
    public $chunks = [];
    private $sessions = [];
    private $next = 0;

    public function respond($preempt, array $request, string $url)
    {
        $parts = wp_parse_url($url);
        $host = $parts['host'] ?? '';
        $path = $parts['path'] ?? '';
        $query = [];
        parse_str((string) ($parts['query'] ?? ''), $query);
        $method = $request['method'];
        if ($host === 'oauth2.googleapis.com' && $path === '/token') {
            return $this->response(200, ['access_token' => 'synthetic-access', 'expires_in' => 600]);
        }
        if ($host !== 'www.googleapis.com') {
            return $preempt;
        }
        if ($method === 'GET' && $path === '/drive/v3/files' && isset($query['q'])) {
            return $this->response(200, ['files' => [['id' => 'fixture-folder-' . substr(hash('sha256', $query['q']), 0, 16)]]]);
        }
        if ($method === 'POST' && $path === '/upload/drive/v3/files' && ($query['uploadType'] ?? '') === 'resumable') {
            $id = 'fixture-object-' . ++$this->next;
            $body = json_decode((string) $request['body'], true);
            $this->sessions[$id] = ['id' => $id, 'name' => $body['name'], 'bytes' => ''];
            return $this->response(200, [], ['location' => 'https://www.googleapis.com/upload/drive/v3/files?upload_id=' . $id]);
        }
        if ($method === 'PUT' && $path === '/upload/drive/v3/files' && isset($query['upload_id'])) {
            $id = $query['upload_id'];
            $rangeHeader = (string) ($request['headers']['Content-Range'] ?? '');
            if (strpos($rangeHeader, 'bytes */') === 0) {
                $this->probes++;
                if (isset($this->objects[$id])) {
                    return $this->response(200, $this->metadata($id));
                }
                $received = strlen($this->sessions[$id]['bytes'] ?? '');
                return $this->response(308, [], $received > 0 ? ['range' => 'bytes=0-' . ($received - 1)] : []);
            }
            if (!isset($this->sessions[$id]) || preg_match('/^bytes (\d+)-(\d+)\/(\d+)$/D', (string) $request['headers']['Content-Range'], $range) !== 1
                || (int) $range[1] !== strlen($this->sessions[$id]['bytes'])) {
                return $this->response(400);
            }
            $this->sessions[$id]['bytes'] .= (string) $request['body'];
            $this->chunks[] = [$this->sessions[$id]['name'], (int) $range[1], strlen((string) $request['body'])];
            if ((int) $range[2] + 1 < (int) $range[3]) {
                if ($this->interruptAfterChunk && !$this->interrupted) {
                    $this->interrupted = true;
                    return new WP_Error('fixture_lost_ack', 'Offline fixture accepted the block before the connection stopped.');
                }
                return $this->response(308, [], ['range' => 'bytes=0-' . $range[2]]);
            }
            $this->objects[$id] = $this->sessions[$id];
            unset($this->sessions[$id]);
            if ($this->interruptAfterFinalChunk && !$this->interrupted) {
                $this->interrupted = true;
                return new WP_Error('fixture_lost_ack', 'Offline fixture accepted the final block before the connection stopped.');
            }
            return $this->response(200, $this->metadata($id));
        }
        if (strpos($path, '/drive/v3/files/') === 0 && isset($this->objects[basename($path)])) {
            $id = basename($path);
            if ($method === 'DELETE') {
                unset($this->objects[$id]);
                return $this->response(204);
            }
            if ($method === 'GET' && ($query['alt'] ?? '') === 'media'
                && preg_match('/^bytes=(\d+)-(\d+)$/D', (string) ($request['headers']['Range'] ?? ''), $range) === 1) {
                $bytes = $this->objects[$id]['bytes'];
                $data = substr($bytes, (int) $range[1], (int) $range[2] - (int) $range[1] + 1);
                if ($this->corruptDownload && ($this->corruptDownloadName === '' || $this->objects[$id]['name'] === $this->corruptDownloadName)) {
                    $data[0] = $data[0] === 'x' ? 'y' : 'x';
                }
                return ['response' => ['code' => 206], 'body' => $data,
                    'headers' => ['content-range' => 'bytes ' . $range[1] . '-' . $range[2] . '/' . strlen($bytes)]];
            }
            if ($method === 'GET' && strpos($url, '?alt=media') !== false && !empty($request['stream']) && !empty($request['filename'])) {
                file_put_contents($request['filename'], $this->objects[$id]['bytes']);
                return $this->response(200);
            }
            if ($method === 'GET') {
                $meta = $this->metadata($id);
                if ($this->duringVerification !== null) {
                    ($this->duringVerification)($meta['name']);
                }
                $this->verified[] = $meta['name'];
                if ($this->checksumFailure && $meta['name'] === $this->checksumFailureName) {
                    $meta['sha256Checksum'] = str_repeat('0', 64);
                }
                return $this->response(200, $meta);
            }
        }
        return $this->response(404);
    }

    private function metadata(string $id): array
    {
        $object = $this->objects[$id];
        return ['id' => $id, 'name' => $object['name'], 'size' => strlen($object['bytes']),
            'sha256Checksum' => hash('sha256', $object['bytes']), 'md5Checksum' => md5($object['bytes'])];
    }

    private function response(int $code, array $body = [], array $headers = []): array
    {
        return ['response' => ['code' => $code], 'body' => (string) wp_json_encode($body), 'headers' => $headers];
    }
}
