<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Support\BoundedHttp;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_tempnam,WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fread,WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.rename_rename -- Google Drive backup transfer streams private SHIELD-X backup files and writes same-directory temp files atomically.

final class GoogleDriveClient
{
    private const DEVICE_CODE_ENDPOINT = 'https://oauth2.googleapis.com/device/code';
    private const TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';
    private const REVOKE_ENDPOINT = 'https://oauth2.googleapis.com/revoke';
    private const DRIVE_ENDPOINT = 'https://www.googleapis.com/drive/v3';
    private const DRIVE_UPLOAD_ENDPOINT = 'https://www.googleapis.com/upload/drive/v3';
    private const FOLDER_MIME = 'application/vnd.google-apps.folder';
    private const CHUNK_BYTES = 5242880;
    private const MAX_CONTROL_BYTES = 2097152;
    private const MAX_OAUTH_BYTES = 65536;

    public static function uploadChunkBytes(): int
    {
        return self::CHUNK_BYTES;
    }

    /** @var GoogleDriveSettings */
    private $settings;

    /** @var callable|null */
    private $http;

    /** @var callable|null Receives the number of confirmed bytes of the file that is being uploaded. */
    private $onUploadProgress;

    /** @var int */
    private $timeoutLimit;

    /** @var int */
    private $maxAttempts;

    public function __construct(GoogleDriveSettings $settings, ?callable $http = null, int $timeoutLimit = 0, int $maxAttempts = 3)
    {
        $this->settings = $settings;
        $this->http = $http;
        $this->timeoutLimit = max(0, $timeoutLimit);
        $this->maxAttempts = max(1, min(5, $maxAttempts));
    }

    public function onUploadProgress(?callable $listener): void
    {
        $this->onUploadProgress = $listener;
    }

    /** The same connection with one short attempt per request, for optional checks. */
    public function quick(): self
    {
        $client = clone $this;
        $client->timeoutLimit = 5;
        $client->maxAttempts = 1;

        return $client;
    }

    /**
     * @return array<string,mixed>
     */
    public function startDeviceAuthorization(): array
    {
        if (!$this->settings->credentialsAvailable()) {
            return $this->error('Google Drive sign-in is missing the internal SHIELD-X OAuth app configuration.');
        }

        $response = $this->request('POST', self::DEVICE_CODE_ENDPOINT, [
            'headers' => ['Content-Type' => 'application/x-www-form-urlencoded'],
            'body' => http_build_query([
                'client_id' => $this->settings->clientId(),
                'scope' => GoogleDriveSettings::DRIVE_SCOPE,
            ], '', '&'),
        ]);

        $decoded = $this->decodeResponse($response);
        $url = $decoded['verification_url'] ?? $decoded['verification_uri'] ?? '';
        $expires = array_key_exists('expires_in', $decoded) ? $decoded['expires_in'] : 1800;
        $poll = array_key_exists('interval', $decoded) ? $decoded['interval'] : 5;
        $lifetime = is_int($expires) || is_string($expires) ? filter_var($expires, FILTER_VALIDATE_INT) : false;
        $interval = is_int($poll) || is_string($poll) ? filter_var($poll, FILTER_VALIDATE_INT) : false;
        if (!$this->isHttpOk($response['code'] ?? 0)
            || $interval < 1 || min(3600, $lifetime) <= $interval
            || !is_string($decoded['device_code'] ?? null) || trim($decoded['device_code']) === ''
            || !is_string($decoded['user_code'] ?? null) || !GoogleDriveSettings::validUserCode($decoded['user_code'])
            || !is_string($url) || !filter_var($url, FILTER_VALIDATE_URL) || strpos($url, 'https://') !== 0) {
            return $this->googleError($decoded, 'Google did not start device authorization.', $response);
        }

        return [
            'ok' => true,
            'device_code' => (string) ($decoded['device_code'] ?? ''),
            'user_code' => (string) ($decoded['user_code'] ?? ''),
            'verification_url' => $url,
            'expires_in' => $lifetime,
            'interval' => $interval,
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function completeDeviceAuthorization(string $deviceCode): array
    {
        if (!$this->settings->credentialsAvailable()) {
            return $this->error('Google Drive sign-in is missing the internal SHIELD-X OAuth app configuration.');
        }

        $response = $this->request('POST', self::TOKEN_ENDPOINT, [
            'headers' => ['Content-Type' => 'application/x-www-form-urlencoded'],
            'body' => http_build_query([
                'client_id' => $this->settings->clientId(),
                'client_secret' => $this->settings->clientSecret(),
                'device_code' => $deviceCode,
                'grant_type' => 'urn:ietf:params:oauth:grant-type:device_code',
            ], '', '&'),
        ]);

        $decoded = $this->decodeResponse($response);
        if (!$this->isHttpOk($response['code'] ?? 0)) {
            $error = is_string($decoded['error'] ?? null) ? $decoded['error'] : '';
            if (in_array($error, ['access_denied', 'expired_token'], true)) {
                return $this->error('Google authorization was denied or expired. Start sign-in again.', $error);
            }
            if (in_array($error, ['authorization_pending', 'slow_down'], true)) {
                return [
                    'ok' => false,
                    'status' => $error,
                    'message' => $error === 'slow_down'
                        ? 'Google asked SHIELD-X to wait before checking again.'
                        : 'Google authorization is still pending.',
                ];
            }

            return $this->googleError($decoded, 'Google authorization failed.', $response);
        }

        if (!is_string($decoded['refresh_token'] ?? null) || trim($decoded['refresh_token']) === '') {
            return $this->error('Google did not return a usable refresh token. Start sign-in again.', 'missing_refresh_token');
        }

        return [
            'ok' => true,
            'access_token' => is_string($decoded['access_token'] ?? null) ? $decoded['access_token'] : '',
            'refresh_token' => trim($decoded['refresh_token']),
            'expires_in' => (int) ($decoded['expires_in'] ?? 3600),
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function revokeRefreshToken(): array
    {
        $refreshToken = $this->settings->refreshToken();
        if ($refreshToken === '') {
            return [
                'ok' => true,
                'skipped' => true,
                'message' => 'No Google Drive refresh token was stored.',
            ];
        }

        $response = $this->request('POST', self::REVOKE_ENDPOINT, [
            'headers' => ['Content-Type' => 'application/x-www-form-urlencoded'],
            'body' => http_build_query(['token' => $refreshToken], '', '&'),
        ]);

        $decoded = $this->decodeResponse($response);
        if (!$this->isHttpOk($response['code'] ?? 0)) {
            return $this->googleError($decoded, 'Google Drive token revocation failed.', $response);
        }

        return [
            'ok' => true,
            'message' => 'Google Drive token revoked.',
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function about(): array
    {
        $token = $this->accessToken();
        if (empty($token['ok'])) {
            return $token;
        }

        $response = $this->authorizedRequest('GET', self::DRIVE_ENDPOINT . '/about?fields=user', (string) $token['access_token']);
        $decoded = $this->decodeResponse($response);
        if (!$this->isHttpOk($response['code'] ?? 0)
            || !is_string($decoded['user']['emailAddress'] ?? null)
            || !filter_var($decoded['user']['emailAddress'], FILTER_VALIDATE_EMAIL)) {
            return $this->googleError($decoded, 'Google Drive connection test failed.', $response);
        }

        $user = isset($decoded['user']) && is_array($decoded['user']) ? $decoded['user'] : [];

        return [
            'ok' => true,
            'email' => (string) ($user['emailAddress'] ?? ''),
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function ensureRootFolder(): array
    {
        $token = $this->accessToken();
        if (empty($token['ok'])) {
            return $token;
        }

        return $this->ensureFolderWithToken('SHIELD-X Backups', 'root', (string) $token['access_token']);
    }

    /**
     * @param array<int,string> $segments
     * @return array<string,mixed>
     */
    public function ensureBackupFolderPath(array $segments): array
    {
        $token = $this->accessToken();
        if (empty($token['ok'])) {
            return $token;
        }

        $rootId = $this->settings->rootFolderId();
        if ($rootId === '') {
            $root = $this->ensureFolderWithToken('SHIELD-X Backups', 'root', (string) $token['access_token']);
            if (empty($root['ok'])) {
                return $root;
            }
            $rootId = (string) ($root['id'] ?? '');
        } else {
            $root = $this->usableRootFolder($rootId, (string) $token['access_token']);
            if (empty($root['ok'])) {
                return $root;
            }
            $rootId = (string) $root['id'];
        }

        $parentId = $rootId;
        $created = false;
        foreach ($segments as $segment) {
            $folder = $this->ensureFolderWithToken($this->cleanDriveName($segment), $parentId, (string) $token['access_token']);
            if (empty($folder['ok'])) {
                return $folder;
            }
            $parentId = (string) ($folder['id'] ?? '');
            $created = !empty($folder['created']);
        }

        return [
            'ok' => true,
            'id' => $parentId,
            'created' => $created,
        ];
    }

    /**
     * Replace the saved root only when Drive confirms that it was deleted or moved to trash.
     *
     * @return array<string,mixed>
     */
    private function usableRootFolder(string $rootId, string $accessToken): array
    {
        $response = $this->authorizedRequest(
            'GET',
            self::DRIVE_ENDPOINT . '/files/' . rawurlencode($rootId) . '?fields=id,trashed',
            $accessToken
        );
        $decoded = $this->decodeResponse($response);
        $code = (int) ($response['code'] ?? 0);
        $trashed = $this->isHttpOk($code) && ($decoded['id'] ?? null) === $rootId && ($decoded['trashed'] ?? null) === true;
        if (!$trashed && !$this->confirmedMissing($code, $decoded)) {
            // An unclear answer keeps the saved folder. The next lookup reports any real connection error.
            return ['ok' => true, 'id' => $rootId];
        }

        $root = $this->ensureFolderWithToken('SHIELD-X Backups', 'root', $accessToken);
        if (empty($root['ok'])) {
            return $root;
        }
        if (!$this->settings->replaceRootFolder((string) $root['id'])) {
            return $this->error('The new Google Drive backup folder could not be saved. Check the current connection and retry.');
        }

        return $root;
    }

    /**
     * @return array<string,mixed>
     */
    public function ensureFolder(string $name, string $parentId): array
    {
        $token = $this->accessToken();
        if (empty($token['ok'])) {
            return $token;
        }

        return $this->ensureFolderWithToken($this->cleanDriveName($name), $parentId, (string) $token['access_token']);
    }

    /**
     * @return array<string,mixed>
     */
    public function uploadFileResumable(string $path, string $name, string $parentId, string $mimeType = 'application/octet-stream'): array
    {
        if (!is_file($path) || !is_readable($path)) {
            return $this->error('Local backup file is not readable.');
        }

        $token = $this->accessToken();
        if (empty($token['ok'])) {
            return $token;
        }

        $size = (int) filesize($path);
        $metadata = [
            'name' => $this->cleanDriveName($name),
            'parents' => [$parentId],
        ];
        $metadataJson = wp_json_encode($metadata, JSON_UNESCAPED_SLASHES);
        if (!is_string($metadataJson)) {
            return $this->error('Could not prepare Google Drive metadata.');
        }

        $session = $this->authorizedRequest(
            'POST',
            self::DRIVE_UPLOAD_ENDPOINT . '/files?uploadType=resumable&fields=id,name,size,md5Checksum',
            (string) $token['access_token'],
            [
                'headers' => [
                    'Content-Type' => 'application/json; charset=UTF-8',
                    'X-Upload-Content-Type' => $mimeType,
                    'X-Upload-Content-Length' => (string) $size,
                ],
                'body' => $metadataJson,
            ]
        );

        if (!in_array((int) ($session['code'] ?? 0), [200, 201], true)) {
            return $this->googleError($this->decodeResponse($session), 'Google Drive upload session failed.', $session);
        }

        $uploadUrl = $this->headerValue($session['headers'] ?? [], 'location');
        if (!$this->validUploadSessionUrl($uploadUrl)) {
            return $this->error('Google Drive did not return a secure upload URL.');
        }

        $handle = fopen($path, 'rb');
        if (!is_resource($handle)) {
            return $this->error('Could not open local backup file for upload.');
        }

        $offset = 0;
        $final = [];
        try {
            if ($size === 0) {
                $final = $this->requestWithRetries('PUT', $uploadUrl, [
                    'headers' => [
                        'Content-Length' => '0',
                        'Content-Range' => 'bytes */0',
                    ],
                    'body' => '',
                    'timeout' => 120,
                ]);
            } else {
                while ($offset < $size) {
                    $length = min(self::CHUNK_BYTES, $size - $offset);
                    if (fseek($handle, $offset) !== 0) {
                        return $this->error('Could not seek local backup file during upload.');
                    }

                    $chunk = fread($handle, $length);
                    if (!is_string($chunk) || strlen($chunk) !== $length) {
                        return $this->error('Could not read local backup file during upload.');
                    }

                    $end = $offset + strlen($chunk) - 1;
                    $response = $this->requestWithRetries('PUT', $uploadUrl, [
                        'headers' => [
                            'Content-Length' => (string) strlen($chunk),
                            'Content-Range' => 'bytes ' . $offset . '-' . $end . '/' . $size,
                        ],
                        'body' => $chunk,
                        'timeout' => 120,
                    ]);

                    $code = (int) ($response['code'] ?? 0);
                    if ($code === 308) {
                        $confirmedOffset = $this->uploadRangeOffset($response['headers'] ?? [], $offset);
                        if ($confirmedOffset <= $offset || $confirmedOffset > $end + 1) {
                            return $this->error('Google Drive upload did not confirm chunk progress.');
                        }

                        $offset = $confirmedOffset;
                        if ($this->onUploadProgress !== null) {
                            ($this->onUploadProgress)($offset);
                        }
                        continue;
                    }

                    if (in_array($code, [200, 201], true)) {
                        if ($end + 1 !== $size) {
                            return $this->error('Google Drive reported completion before all bytes were sent.');
                        }
                        $final = $response;
                        break;
                    }

                    return $this->googleError($this->decodeResponse($response), 'Google Drive upload failed.', $response);
                }
            }
        } finally {
            fclose($handle);
        }

        $decoded = $this->decodeResponse($final);
        if (!in_array((int) ($final['code'] ?? 0), [200, 201], true)
            || !$this->validUploadReceipt($decoded, $size)) {
            return $this->error('Google Drive upload could not be verified.');
        }

        return [
            'ok' => true,
            'id' => (string) ($decoded['id'] ?? ''),
            'name' => (string) ($decoded['name'] ?? $name),
            'size' => (int) ($decoded['size'] ?? $size),
            'md5Checksum' => (string) ($decoded['md5Checksum'] ?? ''),
        ];
    }

    /**
     * Start a Drive session without uploading file data. The returned URL is a
     * bearer secret: callers must encrypt it at rest and never expose it in UI.
     *
     * @return array<string,mixed>
     */
    public function startUploadSession(int $size, string $name, string $parentId, string $mimeType = 'application/octet-stream'): array
    {
        if ($size < 0 || $this->cleanId($parentId) === '') {
            return $this->error('Invalid Google Drive upload details.');
        }
        $token = $this->accessToken();
        if (empty($token['ok'])) {
            return $token;
        }
        $metadata = wp_json_encode(['name' => $this->cleanDriveName($name), 'parents' => [$this->cleanId($parentId)]], JSON_UNESCAPED_SLASHES);
        if (!is_string($metadata)) {
            return $this->error('Could not prepare Google Drive metadata.');
        }
        // One bounded request per worker invocation. An ambiguous session-start
        // response cannot have uploaded file bytes and may safely be retried.
        $response = $this->authorizedRequest('POST', self::DRIVE_UPLOAD_ENDPOINT . '/files?uploadType=resumable&fields=id,name,size,md5Checksum', (string) $token['access_token'], [
            'headers' => [
                'Content-Type' => 'application/json; charset=UTF-8',
                'X-Upload-Content-Type' => $mimeType,
                'X-Upload-Content-Length' => (string) $size,
            ],
            'body' => $metadata,
            'timeout' => 15,
        ], null, 1);
        $url = $this->headerValue($response['headers'] ?? [], 'location');
        if (!in_array((int) ($response['code'] ?? 0), [200, 201], true) || !$this->validUploadSessionUrl($url)) {
            return $this->error('Google Drive could not start a secure upload session.');
        }
        return ['ok' => true, 'session_url' => $url];
    }

    /** @return array<string,mixed> */
    public function probeUploadSession(string $url, int $size): array
    {
        if ($size < 0 || !$this->validUploadSessionUrl($url)) {
            return $this->error('Invalid Google Drive upload session.');
        }
        $response = $this->request('PUT', $url, [
            'headers' => ['Content-Length' => '0', 'Content-Range' => 'bytes */' . $size],
            'body' => '', 'timeout' => 15,
        ]);
        return $this->sessionResponse($response, $size, 0, $size, true);
    }

    /** @return array<string,mixed> */
    public function uploadSessionChunk(string $path, string $url, int $size, int $offset): array
    {
        if (!$this->validUploadSessionUrl($url) || $size < 0 || $offset < 0 || $offset > $size || !is_file($path) || !is_readable($path) || (int) filesize($path) !== $size) {
            return $this->error('Invalid Google Drive upload checkpoint or local file.');
        }
        if ($size > 0 && $offset === $size) {
            return $this->probeUploadSession($url, $size);
        }
        $handle = fopen($path, 'rb');
        if (!is_resource($handle)) {
            return $this->error('Could not open local backup file for upload.');
        }
        try {
            if (fseek($handle, $offset) !== 0) {
                return $this->error('Could not seek local backup file during upload.');
            }
            $length = min(self::CHUNK_BYTES, $size - $offset);
            $chunk = $length > 0 ? fread($handle, $length) : '';
            if (!is_string($chunk) || strlen($chunk) !== $length) {
                return $this->error('Could not read local backup file during upload.');
            }
        } finally {
            fclose($handle);
        }
        $headers = ['Content-Length' => (string) $length];
        if ($size > 0 && $length > 0) {
            $headers['Content-Range'] = 'bytes ' . $offset . '-' . ($offset + $length - 1) . '/' . $size;
        }
        $response = $this->request('PUT', $url, [
            'headers' => $headers,
            'body' => $chunk, 'timeout' => 15,
        ]);
        return $this->sessionResponse($response, $size, $offset, $offset + $length, false);
    }

    /** @param array<string,mixed> $response @return array<string,mixed> */
    private function sessionResponse(array $response, int $size, int $minimum, int $maximum, bool $probe): array
    {
        $code = (int) ($response['code'] ?? 0);
        if ($code === 308) {
            $offset = $this->uploadRangeOffset($response['headers'] ?? [], 0);
            if ($offset < $minimum || $offset > $maximum || (!$probe && $offset <= $minimum)) {
                return $this->error('Google Drive returned an invalid upload range.');
            }
            if ($offset === $size && $size > 0) {
                // All bytes arrived, but only a final receipt proves completion.
                return $this->error('Waiting for Google Drive to confirm the upload.', 'paused');
            }
            return ['ok' => true, 'status' => 'running', 'offset' => $offset];
        }
        if (in_array($code, [200, 201], true)) {
            $decoded = $this->decodeResponse($response);
            if ((!$probe && $maximum !== $size) || !$this->validUploadReceipt($decoded, $size)) {
                return $this->error('Google Drive upload could not be verified.');
            }
            return ['ok' => true, 'status' => 'completed', 'id' => (string) $decoded['id'], 'size' => $size, 'md5Checksum' => (string) ($decoded['md5Checksum'] ?? '')];
        }
        if (in_array($code, [404, 410], true)) {
            return ['ok' => false, 'status' => 'expired', 'message' => 'The Google Drive upload session expired.'];
        }
        // A failed request may have reached Drive. Probe before sending more.
        return ['ok' => false, 'status' => 'paused', 'message' => 'Google Drive upload was interrupted; it can be resumed.'];
    }

    private function validUploadReceipt(array $decoded, int $size): bool
    {
        $id = $decoded['id'] ?? null;
        return is_string($id) && $id !== '' && $this->cleanId($id) === $id
            && $this->fileSizeBytes($decoded['size'] ?? null) === $size
            && (!isset($decoded['md5Checksum']) || is_string($decoded['md5Checksum']))
            && (!isset($decoded['name']) || is_string($decoded['name']));
    }

    /** Drive encodes byte counts as decimal strings. Reject lossy casts and overflow. */
    private function fileSizeBytes($value): ?int
    {
        if ((!is_int($value) && !is_string($value)) || (string) (int) $value !== (string) $value || (int) $value < 0) {
            return null;
        }
        return (int) $value;
    }

    private function validUploadSessionUrl(string $url): bool
    {
        if (strpos($url, '\\') !== false || preg_match('/[\x00-\x20\x7f]/', $url)) {
            return false;
        }
        $parts = wp_parse_url($url);
        if (!is_array($parts) || strtolower((string) ($parts['scheme'] ?? '')) !== 'https' || isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment']) || (isset($parts['port']) && (int) $parts['port'] !== 443)) {
            return false;
        }
        $host = strtolower((string) ($parts['host'] ?? ''));
        return $host === 'www.googleapis.com' && strpos((string) ($parts['path'] ?? ''), '/upload/drive/') === 0;
    }

    /**
     * @param mixed $headers
     */
    private function uploadRangeOffset($headers, int $fallbackOffset): int
    {
        $range = $this->headerValue($headers, 'range');
        if ($range === '') {
            return $fallbackOffset;
        }
        $end = preg_match('/^bytes=0-([0-9]+)$/iD', $range, $matches) === 1
            ? $this->fileSizeBytes($matches[1]) : null;
        return $end === null || $end === PHP_INT_MAX ? -1 : $end + 1;
    }

    /**
     * @return array<string,mixed>
     */
    public function downloadFile(string $fileId, string $targetPath, int $expectedBytes, string $expectedDigest = ''): array
    {
        $fileId = $this->cleanId($fileId);
        if ($fileId === '') {
            return $this->error('Google Drive file identifier is missing.');
        }
        if ($expectedBytes < 0 || $expectedBytes > min(BackupZip::MAX_ARCHIVE_BYTES, PHP_INT_MAX - 1)) {
            return $this->error('Google Drive restore file exceeds the supported size or has no valid length.');
        }

        $token = $this->accessToken();
        if (empty($token['ok'])) {
            return $token;
        }

        $directory = dirname($targetPath);
        if (!is_dir($directory)) {
            if (function_exists('wp_mkdir_p')) {
                wp_mkdir_p($directory);
            } else {
                mkdir($directory, 0755, true);
            }
        }

        $temporary = \ShieldX\Storage\FileStorage::temporaryFile($directory, 'shieldx-drive-');
        if (!is_string($temporary) || $temporary === '') {
            return $this->error('Could not create a local restore temp file.');
        }

        try {
            $stream = $this->http === null;
            $args = $stream ? ['stream' => true, 'filename' => $temporary, 'timeout' => 120] : ['timeout' => 120];
            $response = $this->authorizedRequest(
                'GET',
                self::DRIVE_ENDPOINT . '/files/' . rawurlencode($fileId) . '?alt=media',
                (string) $token['access_token'],
                $args,
                $expectedBytes
            );
            if (($response['code'] ?? 0) !== 200) {
                return $this->googleError($this->decodeResponse($response), 'Google Drive download failed.', $response);
            }

            $length = $this->headerValue($response['headers'] ?? [], 'content-length');
            $body = (string) ($response['body'] ?? '');
            clearstatcache(true, $temporary);
            $actualBytes = $stream ? filesize($temporary) : strlen($body);
            if ($actualBytes !== $expectedBytes || ($length !== '' && (!ctype_digit($length) || (int) $length !== $expectedBytes))) {
                return $this->error('Google Drive download did not match the expected size.');
            }
            if (!$stream && file_put_contents($temporary, $body, LOCK_EX) !== $expectedBytes) {
                return $this->error('Could not write the restored Google Drive file locally.');
            }

            if ($expectedDigest !== '') {
                $digest = hash_file(strlen($expectedDigest) === 64 ? 'sha256' : 'md5', $temporary);
                if (!is_string($digest) || !hash_equals($expectedDigest, $digest)) {
                    return $this->error('Google Drive restore archive failed its catalog checksum.');
                }
            }

            chmod($temporary, 0600);
            if (!rename($temporary, $targetPath)) {
                return $this->error('Could not move the restored Google Drive file into place.');
            }
            chmod($targetPath, 0600);

            return ['ok' => true, 'path' => $targetPath];
        } finally {
            $this->removeTemporary($temporary);
        }
    }

    /**
     * List the files in one backup folder, so a stopped upload can reuse a copy that it did not record.
     *
     * @return array<string,mixed>
     */
    public function folderFiles(string $folderId, string $name = ''): array
    {
        $folderId = $this->cleanId($folderId);
        if ($folderId === '') {
            return $this->error('Google Drive parent folder is missing.');
        }
        $token = $this->accessToken();
        if (empty($token['ok'])) {
            return $token;
        }
        $query = ($name === '' ? '' : 'name = ' . $this->driveQueryLiteral($this->cleanDriveName($name)) . ' and ')
            . 'mimeType != ' . $this->driveQueryLiteral(self::FOLDER_MIME) . ' and trashed = false and ' . $this->driveQueryLiteral($folderId) . ' in parents';
        $files = [];
        $seen = [];
        $page = '';
        do {
            $params = ['q' => $query, 'pageSize' => 1000, 'fields' => 'nextPageToken,incompleteSearch,files(id,name,size,md5Checksum,sha256Checksum)'];
            if ($page !== '') {
                $params['pageToken'] = $page;
                $seen[$page] = true;
            }
            $response = $this->authorizedRequest('GET', self::DRIVE_ENDPOINT . '/files?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986),
                (string) $token['access_token'], [], self::MAX_CONTROL_BYTES);
            $decoded = $this->decodeResponse($response);
            $page = $decoded['nextPageToken'] ?? '';
            if (!$this->isHttpOk($response['code'] ?? 0) || !is_array($decoded['files'] ?? null) || !empty($decoded['incompleteSearch'])
                || !is_string($page) || isset($seen[$page])) {
                return $this->googleError($decoded, 'Google Drive could not list the files in the backup folder.', $response);
            }
            foreach ($decoded['files'] as $file) {
                $size = is_array($file) ? $this->fileSizeBytes($file['size'] ?? null) : null;
                if ($size !== null && is_string($file['id'] ?? null) && $file['id'] !== '' && $this->cleanId($file['id']) === $file['id']
                    && is_string($file['name'] ?? null)) {
                    $files[] = ['id' => $file['id'], 'name' => $file['name'], 'size' => $size,
                        'md5Checksum' => is_string($file['md5Checksum'] ?? null) ? $file['md5Checksum'] : '',
                        'sha256Checksum' => is_string($file['sha256Checksum'] ?? null) ? $file['sha256Checksum'] : ''];
                }
            }
        } while ($page !== '');

        return ['ok' => true, 'files' => $files];
    }

    /** The name that an upload gives to a file. */
    public function storedName(string $name): string
    {
        return $this->cleanDriveName($name);
    }

    /**
     * Fetch a bounded, verifiable byte range for resumable restore downloads.
     *
     * @return array<string,mixed>
     */
    public function downloadFileRange(string $fileId, int $offset, int $total, int $length = 1048576): array
    {
        $fileId = $this->cleanId($fileId);
        if ($fileId === '' || PHP_INT_SIZE < 8 || $offset < 0 || $total < 1 || $offset >= $total || $length < 1) {
            return $this->error('The Google Drive download range is invalid.');
        }
        $token = $this->accessToken();
        if (empty($token['ok'])) {
            return $token;
        }
        $end = min($total - 1, $offset + $length - 1);
        $response = $this->authorizedRequest(
            'GET',
            self::DRIVE_ENDPOINT . '/files/' . rawurlencode($fileId) . '?alt=media',
            (string) $token['access_token'],
            ['headers' => ['Range' => 'bytes=' . $offset . '-' . $end], 'timeout' => $length > 1048576 ? 60 : 12],
            $end - $offset + 1
        );
        $range = $this->headerValue($response['headers'] ?? [], 'content-range');
        $body = (string) ($response['body'] ?? '');
        if ((int) ($response['code'] ?? 0) !== 206
            || $range !== 'bytes ' . $offset . '-' . $end . '/' . $total
            || strlen($body) !== $end - $offset + 1) {
            return $this->error('Google Drive did not return the requested download range.');
        }
        return ['ok' => true, 'body' => $body, 'next_offset' => $end + 1];
    }

    /**
     * @return array<string,mixed>
     */
    public function listExperimentalTargetedManifests(string $folderId, string $restoreId, string $pageToken = ''): array
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE') || constant('SHIELDX_EXPERIMENTAL_TARGETED_DRIVE') !== true) {
            return $this->error('Experimental targeted Drive storage is disabled.');
        }
        if (preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $folderId) !== 1
            || ($restoreId !== '' && preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $restoreId) !== 1)
            || strlen($pageToken) > 2048 || preg_match('/[\x00-\x1f\x7f]/', $pageToken)) {
            return $this->error('Invalid targeted Drive listing details.');
        }
        $token = $this->accessToken();
        if (empty($token['ok'])) {
            return $token;
        }
        $query = $this->driveQueryLiteral($folderId) . ' in parents and trashed = false and name contains '
            . $this->driveQueryLiteral($restoreId === '' ? 't-' : 't-' . $restoreId . '-');
        $params = ['q' => $query, 'pageSize' => 100, 'fields' => 'nextPageToken,incompleteSearch,files(id,name,size,trashed)'];
        if ($pageToken !== '') {
            $params['pageToken'] = $pageToken;
        }
        $url = self::DRIVE_ENDPOINT . '/files?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
        $response = $this->authorizedRequest('GET', $url, (string) $token['access_token'], ['timeout' => 12], null, 1);
        $decoded = $this->decodeResponse($response);
        if (!$this->isHttpOk($response['code'] ?? 0) || !array_key_exists('files', $decoded)
            || !is_array($decoded['files']) || !empty($decoded['incompleteSearch']) || count($decoded['files']) > 100
            || ($pageToken !== '' && ($decoded['nextPageToken'] ?? '') === $pageToken)
            || (isset($decoded['nextPageToken']) && (!is_string($decoded['nextPageToken']) || strlen($decoded['nextPageToken']) > 2048
                || preg_match('/[\x00-\x1f\x7f]/', $decoded['nextPageToken'])))) {
            return $this->error('The targeted Drive listing is incomplete or unavailable.');
        }
        $files = [];
        foreach ($decoded['files'] as $file) {
            $size = is_array($file) ? $this->fileSizeBytes($file['size'] ?? null) : null;
            if (!is_array($file) || !is_string($file['id'] ?? null) || preg_match('/^[A-Za-z0-9_-]{1,200}$/D', $file['id']) !== 1
                || !is_string($file['name'] ?? null) || strlen($file['name']) > 160
                || $size === null || $size < 1 || $size > 4194304 || !empty($file['trashed'])) {
                return $this->error('The targeted Drive listing contains invalid metadata.');
            }
            $files[] = ['id' => $file['id'], 'name' => $file['name'], 'size' => $size];
        }
        return ['ok' => true, 'files' => $files, 'next_page_token' => (string) ($decoded['nextPageToken'] ?? '')];
    }

    /**
     * @return array<string,mixed>
     */
    public function fileAvailable(string $fileId): array
    {
        $fileId = $this->cleanId($fileId);
        if ($fileId === '') {
            return $this->error('Google Drive file identifier is missing.');
        }

        $token = $this->accessToken();
        if (empty($token['ok'])) {
            return $token;
        }

        $response = $this->authorizedRequest(
            'GET',
            self::DRIVE_ENDPOINT . '/files/' . rawurlencode($fileId) . '?fields=id,name,size,md5Checksum,sha256Checksum,trashed',
            (string) $token['access_token']
        );
        $decoded = $this->decodeResponse($response);
        if (!$this->isHttpOk($response['code'] ?? 0)) {
            $failure = $this->googleError($decoded, 'Google Drive file is not available.', $response);
            $code = (int) ($response['code'] ?? 0);
            if ($this->confirmedMissing($code, $decoded)) {
                $failure['status'] = 'missing';
            }
            return $failure;
        }

        if (($decoded['id'] ?? null) !== $fileId || !is_bool($decoded['trashed'] ?? false)) {
            return $this->error('Google Drive did not confirm the requested file.');
        }
        if (!empty($decoded['trashed'])) {
            return $this->error('Google Drive file is in trash.', 'missing');
        }
        $size = $this->fileSizeBytes($decoded['size'] ?? null);
        if ($size === null || !is_string($decoded['name'] ?? '') || !is_string($decoded['md5Checksum'] ?? '')
            || !is_string($decoded['sha256Checksum'] ?? '')) {
            return $this->error('Google Drive returned invalid file metadata.');
        }

        return [
            'ok' => true,
            'id' => $fileId,
            'name' => (string) ($decoded['name'] ?? ''),
            'size' => $size,
            'md5Checksum' => (string) ($decoded['md5Checksum'] ?? ''),
            'sha256Checksum' => (string) ($decoded['sha256Checksum'] ?? ''),
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function deleteFile(string $fileId): array
    {
        $fileId = $this->cleanId($fileId);
        if ($fileId === '') {
            return $this->error('Google Drive file identifier is missing.');
        }

        $token = $this->accessToken();
        if (empty($token['ok'])) {
            return $token;
        }

        $response = $this->authorizedRequest('DELETE', self::DRIVE_ENDPOINT . '/files/' . rawurlencode($fileId), (string) $token['access_token']);
        $code = (int) ($response['code'] ?? 0);
        if ($code === 204 || $this->confirmedMissing($code, $this->decodeResponse($response))) {
            return [
                'ok' => true,
                'deleted' => $code === 204,
            ];
        }

        return $this->googleError($this->decodeResponse($response), 'Google Drive file cleanup failed.', $response);
    }

    /** @param array<string,mixed> $decoded */
    private function confirmedMissing(int $code, array $decoded): bool
    {
        return in_array($code, [404, 410], true) && ($decoded['error']['code'] ?? null) === $code
            && in_array($decoded['error']['errors'][0]['reason'] ?? '', ['notFound', 'gone'], true);
    }

    /**
     * @return array<string,mixed>
     */
    private function accessToken(): array
    {
        $refreshToken = $this->settings->refreshToken();
        if ($refreshToken === '') {
            return $this->error('Google Drive is not connected.');
        }

        $cachedToken = $this->settings->cachedAccessToken();
        if ($cachedToken !== '') {
            return [
                'ok' => true,
                'access_token' => $cachedToken,
            ];
        }

        $response = $this->request('POST', self::TOKEN_ENDPOINT, [
            'headers' => ['Content-Type' => 'application/x-www-form-urlencoded'],
            'body' => http_build_query([
                'client_id' => $this->settings->clientId(),
                'client_secret' => $this->settings->clientSecret(),
                'refresh_token' => $refreshToken,
                'grant_type' => 'refresh_token',
            ], '', '&'),
        ]);

        $decoded = $this->decodeResponse($response);
        $lifetime = array_key_exists('expires_in', $decoded) ? $decoded['expires_in'] : 3600;
        $seconds = is_int($lifetime) || is_string($lifetime) ? filter_var($lifetime, FILTER_VALIDATE_INT) : false;
        if (!$this->isHttpOk($response['code'] ?? 0) || $seconds === false || $seconds <= 0
            || !is_string($decoded['access_token'] ?? null) || trim($decoded['access_token']) === '') {
            return $this->googleError($decoded, 'Google Drive token refresh failed.', $response);
        }

        $accessToken = trim($decoded['access_token']);
        $this->settings->cacheAccessToken($accessToken, $seconds);

        return [
            'ok' => true,
            'access_token' => $accessToken,
        ];
    }

    /**
     * @param array<string,mixed> $extra
     * @return array<string,mixed>
     */
    private function authorizedRequest(string $method, string $url, string $accessToken, array $extra = [], ?int $maximumBytes = null, int $attempts = 3): array
    {
        $headers = isset($extra['headers']) && is_array($extra['headers']) ? $extra['headers'] : [];
        // A previous folder lookup in this operation may have renewed the token.
        $cached = $this->settings->cachedAccessToken();
        if ($cached !== '') {
            $accessToken = $cached;
        }
        $headers['Authorization'] = 'Bearer ' . $accessToken;
        $extra['headers'] = $headers;

        $response = $this->requestWithRetries($method, $url, $extra, $attempts, $maximumBytes);
        if ((int) ($response['code'] ?? 0) === 401) {
            if ($this->settings->cachedAccessToken() === $accessToken) {
                $this->settings->clearAccessTokenCache();
            }
            if ($method === 'GET') {
                $token = $this->accessToken();
                if (!empty($token['ok'])) {
                    $extra['headers']['Authorization'] = 'Bearer ' . $token['access_token'];
                    $response = $this->requestWithRetries($method, $url, $extra, $attempts, $maximumBytes);
                    if ((int) ($response['code'] ?? 0) === 401 && $this->settings->cachedAccessToken() === $token['access_token']) {
                        $this->settings->clearAccessTokenCache();
                    }
                }
            }
        }
        return $response;
    }

    /**
     * @return array<string,mixed>
     */
    private function ensureFolderWithToken(string $name, string $parentId, string $accessToken, bool $lookupOnly = false): array
    {
        $parentId = $this->cleanId($parentId);
        if ($parentId === '') {
            return $this->error('Google Drive parent folder is missing.');
        }

        $query = sprintf(
            'name = %s and mimeType = %s and trashed = false and %s in parents',
            $this->driveQueryLiteral($name),
            $this->driveQueryLiteral(self::FOLDER_MIME),
            $this->driveQueryLiteral($parentId)
        );
        $url = self::DRIVE_ENDPOINT . '/files?fields=files(id,name),nextPageToken,incompleteSearch&q=' . rawurlencode($query);
        $response = $this->authorizedRequest('GET', $url, $accessToken);
        $decoded = $this->decodeResponse($response);
        if (!$this->isHttpOk($response['code'] ?? 0) || !is_array($decoded['files'] ?? null)) {
            return $this->googleError($decoded, 'Google Drive folder lookup failed.', $response);
        }

        $files = $decoded['files'];
        $ids = [];
        foreach ($files as $file) {
            $id = $file['id'] ?? null;
            if (!is_string($id) || $id === '' || $this->cleanId($id) !== $id
                || (array_key_exists('name', $file) && $file['name'] !== $name)) {
                return $this->error('Google Drive returned mismatched folder metadata.');
            }
            $ids[$id] = $id;
        }
        $known = $parentId === 'root' ? $this->settings->rootFolderId() : '';
        if ($known !== '' && isset($ids[$known])) {
            return ['ok' => true, 'id' => $known, 'created' => false];
        }
        if ((array_key_exists('nextPageToken', $decoded) && $decoded['nextPageToken'] !== '') || !empty($decoded['incompleteSearch']) || count($ids) > 1) {
            return $this->error('Google Drive could not identify a unique folder. Check for duplicate folders and retry.');
        }
        if ($ids) {
            return ['ok' => true, 'id' => reset($ids), 'created' => false];
        }

        if ($lookupOnly) {
            return $this->error('Google Drive folder could not be confirmed. Retry the lookup later.');
        }

        $metadata = wp_json_encode([
            'name' => $name,
            'mimeType' => self::FOLDER_MIME,
            'parents' => [$parentId],
        ], JSON_UNESCAPED_SLASHES);
        if (!is_string($metadata)) {
            return $this->error('Could not prepare Google Drive folder metadata.');
        }

        $create = $this->authorizedRequest('POST', self::DRIVE_ENDPOINT . '/files?fields=id,name', $accessToken, [
            'headers' => ['Content-Type' => 'application/json; charset=UTF-8'],
            'body' => $metadata,
        ], null, 1);
        // A lost response may follow a committed creation. Never replay the POST.
        $created = $this->decodeResponse($create);
        $status = (int) ($create['code'] ?? 0);
        if (!$status || $status >= 500 || $status === 429 || ($this->isHttpOk($status) && empty($created['id']))) {
            return $this->ensureFolderWithToken($name, $parentId, $accessToken, true);
        }
        if ((array_key_exists('name', $created) && $created['name'] !== $name) || !$this->isHttpOk($create['code'] ?? 0) || empty($created['id']) || !is_string($created['id']) || $this->cleanId($created['id']) !== $created['id']) {
            return $this->googleError($created, 'Google Drive folder creation failed.', $create);
        }

        return [
            'ok' => true,
            'id' => (string) ($created['id'] ?? ''),
            'created' => true,
        ];
    }

    /**
     * @param array<string,mixed> $args
     * @return array{code:int,body:string,headers:array<string,mixed>,error:string}
     */
    private function request(string $method, string $url, array $args = [], ?int $maximumBytes = null): array
    {
        $method = strtoupper($method);
        if ($method === 'PUT' && !$this->validUploadSessionUrl($url)) {
            return ['code' => 400, 'body' => '', 'headers' => [], 'error' => 'Invalid Google Drive upload session.'];
        }
        $args = array_merge([
            'timeout' => 45,
            'redirection' => 0,
            'reject_unsafe_urls' => true,
            'headers' => [],
            'body' => null,
        ], $args);

        if ($this->timeoutLimit > 0) {
            $args['timeout'] = min((int) $args['timeout'], $this->timeoutLimit);
        }

        if ($this->http === null && !function_exists('wp_remote_request')) {
            return ['code' => 0, 'body' => '', 'headers' => [], 'error' => 'WordPress HTTP API is not available.'];
        }
        if ($maximumBytes === null) {
            $oauth = in_array($url, [self::TOKEN_ENDPOINT, self::DEVICE_CODE_ENDPOINT, self::REVOKE_ENDPOINT], true);
            $maximumBytes = $oauth ? self::MAX_OAUTH_BYTES : self::MAX_CONTROL_BYTES;
        }

        $args['method'] = $method;
        try {
            $response = BoundedHttp::request($url, $args, $maximumBytes, function (string $requestUrl, array $requestArgs) use ($method) {
                return $this->http === null
                    ? wp_remote_request($requestUrl, $requestArgs)
                    : call_user_func($this->http, $method, $requestUrl, $requestArgs);
            });
        } catch (\Throwable $error) {
            return ['code' => 0, 'body' => '', 'headers' => [], 'error' => $error->getMessage()];
        }

        if ($this->http !== null) {
            return $this->normalizeHttpResponse(is_array($response) ? $response : []);
        }

        if (function_exists('is_wp_error') && is_wp_error($response)) {
            return [
                'code' => 0,
                'body' => '',
                'headers' => [],
                'error' => $this->connectionError($response, $url),
            ];
        }

        return [
            'code' => function_exists('wp_remote_retrieve_response_code') ? (int) wp_remote_retrieve_response_code($response) : 0,
            'body' => function_exists('wp_remote_retrieve_body') ? (string) wp_remote_retrieve_body($response) : '',
            'headers' => function_exists('wp_remote_retrieve_headers') ? $this->normalizeHeaders(wp_remote_retrieve_headers($response)) : [],
            'error' => '',
        ];
    }

    /**
     * @param array<string,mixed> $args
     * @return array{code:int,body:string,headers:array<string,mixed>,error:string}
     */
    private function requestWithRetries(string $method, string $url, array $args = [], int $attempts = 3, ?int $maximumBytes = null): array
    {
        $attempts = max(1, min($this->maxAttempts, 5, $attempts));
        $response = [
            'code' => 0,
            'body' => '',
            'headers' => [],
            'error' => '',
        ];

        for ($attempt = 1; $attempt <= $attempts; $attempt++) {
            $response = $this->request($method, $url, $args, $maximumBytes);
            $code = (int) ($response['code'] ?? 0);
            if ($response['error'] === BoundedHttp::LIMIT_ERROR || ($code !== 0 && $code !== 429 && $code < 500)) {
                return $response;
            }

            // Leave a delayed retry to the caller instead of sleeping inside a WordPress request.
            $retry = $this->headerValue($response['headers'], 'retry-after');
            if ($retry !== '' && (ctype_digit($retry) ? (int) $retry > 0 : strtotime($retry) > time())) {
                return $response;
            }
            if ($attempt < $attempts) {
                usleep(100000 * $attempt);
            }
        }

        return $response;
    }

    /**
     * @param array<string,mixed> $response
     * @return array{code:int,body:string,headers:array<string,mixed>,error:string}
     */
    private function normalizeHttpResponse(array $response): array
    {
        return [
            'code' => (int) ($response['code'] ?? $response['status'] ?? 0),
            'body' => is_scalar($response['body'] ?? '') ? (string) ($response['body'] ?? '') : '',
            'headers' => $this->normalizeHeaders($response['headers'] ?? []),
            'error' => is_scalar($response['error'] ?? '') ? (string) ($response['error'] ?? '') : '',
        ];
    }

    /**
     * WordPress may return headers as a Requests CaseInsensitiveDictionary object.
     *
     * @param mixed $headers
     * @return array<string,string>
     */
    private function normalizeHeaders($headers): array
    {
        if (is_object($headers)) {
            if (method_exists($headers, 'getAll')) {
                $headers = $headers->getAll();
            } elseif (method_exists($headers, 'get_all')) {
                $headers = $headers->get_all();
            } elseif (method_exists($headers, 'toArray')) {
                $headers = $headers->toArray();
            } elseif ($headers instanceof \Traversable) {
                $headers = iterator_to_array($headers);
            } else {
                $headers = (array) $headers;
            }
        }

        if (!is_array($headers)) {
            return [];
        }

        $normalized = [];
        foreach ($headers as $key => $value) {
            $name = strtolower(trim((string) $key));
            if ($name === '') {
                continue;
            }

            if (is_array($value)) {
                $parts = [];
                foreach ($value as $part) {
                    if (is_scalar($part)) {
                        $parts[] = trim((string) $part);
                    }
                }
                $value = implode(', ', array_filter($parts, static function (string $part): bool {
                    return $part !== '';
                }));
            }

            if (!is_scalar($value)) {
                continue;
            }

            $normalized[$name] = trim((string) $value);
        }

        return $normalized;
    }

    /**
     * @param array<string,mixed> $response
     * @return array<string,mixed>
     */
    private function decodeResponse(array $response): array
    {
        $body = (string) ($response['body'] ?? '');
        if ($body === '') {
            return [];
        }

        $decoded = \ShieldX\Support\Json::decodeArray($body);

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param array<string,mixed> $headers
     */
    private function headerValue(array $headers, string $name): string
    {
        foreach ($headers as $key => $value) {
            if (strtolower((string) $key) !== strtolower($name)) {
                continue;
            }

            if (is_array($value)) {
                $value = reset($value);
            }

            return is_scalar($value) ? trim((string) $value) : '';
        }

        return '';
    }

    /**
     * @param mixed $code
     */
    private function isHttpOk($code): bool
    {
        $code = (int) $code;

        return $code >= 200 && $code < 300;
    }

    /**
     * @return array{ok:false,message:string,status:string}
     */
    private function error(string $message, string $status = 'error'): array
    {
        return [
            'ok' => false,
            'status' => $status,
            'message' => $message,
        ];
    }

    /**
     * @param array<string,mixed> $decoded
     * @return array{ok:false,message:string,status:string}
     */
    /** @param object $error */
    private function connectionError($error, string $url): string
    {
        if (function_exists('_wp_http_get_object') && _wp_http_get_object()->block_request($url)) {
            /* translators: 1: WordPress setting name, 2: WordPress setting name, 3: list of host names. */
            return sprintf(__('%1$s in wp-config.php blocks this request. Add these hosts to %2$s: %3$s', 'xerotact-shield-x-security'),
                'WP_HTTP_BLOCK_EXTERNAL', 'WP_ACCESSIBLE_HOSTS', 'oauth2.googleapis.com, www.googleapis.com');
        }

        if (function_exists('wp_http_validate_url') && !wp_http_validate_url($url)) {
            // WordPress looks up the host first, and reports a failed lookup as an invalid address.
            /* translators: %s: host name. */
            return sprintf(__('the server could not find a public address for %s. Check its DNS settings.', 'xerotact-shield-x-security'), (string) wp_parse_url($url, PHP_URL_HOST));
        }

        return method_exists($error, 'get_error_message') ? (string) $error->get_error_message() : 'HTTP request failed.';
    }

    /** @param array<string,mixed> $decoded @param array<string,mixed> $response @return array<string,mixed> */
    private function googleError(array $decoded, string $fallback, array $response = []): array
    {
        $message = '';
        if ((int) ($response['code'] ?? 0) === 0 && is_string($response['error'] ?? null)
            && !in_array($response['error'], ['', BoundedHttp::LIMIT_ERROR], true)) {
            // Google never answered, so its account and settings are not the cause. An upload address holds a session key.
            $reason = (string) preg_replace('~https?://\S+~i', 'Google', sanitize_text_field($response['error']));

            /* translators: 1: action that failed, 2: connection error from WordPress. */
            return $this->error(sprintf(__('%1$s This site could not connect to Google: %2$s', 'xerotact-shield-x-security'), $fallback, substr($reason, 0, 500)));
        }
        if (isset($decoded['error_description']) && is_scalar($decoded['error_description'])) {
            $message = (string) $decoded['error_description'];
        } elseif (isset($decoded['error']['message']) && is_scalar($decoded['error']['message'])) {
            $message = (string) $decoded['error']['message'];
        } elseif (isset($decoded['error']) && is_scalar($decoded['error'])) {
            $message = (string) $decoded['error'];
        }

        if ($this->isWrongDeviceClientError($message)) {
            return $this->error('This Google OAuth client cannot use device authorization. In Google Cloud, create an OAuth client with application type "TVs and Limited Input devices", then save that client ID and client secret in SHIELD-X. Do not use Web application or Desktop app credentials.');
        }

        if ($this->isDeviceCodeAlreadyExchangedError($message)) {
            return $this->error('This Google authorization code was already used. Start Google authentication again to get a fresh code.', 'code_already_exchanged');
        }

        return $this->error($message !== '' ? $message : $fallback);
    }

    private function isWrongDeviceClientError(string $message): bool
    {
        $message = strtolower($message);

        return strpos($message, 'only clients of type') !== false
            && (strpos($message, 'limited input') !== false || strpos($message, 'limited-input') !== false);
    }

    private function isDeviceCodeAlreadyExchangedError(string $message): bool
    {
        $message = strtolower($message);

        return strpos($message, 'device code') !== false
            && strpos($message, 'already exchanged') !== false;
    }

    private function cleanDriveName(string $name): string
    {
        $name = trim(preg_replace('/[\x00-\x1F\x7F\/\\\\]+/', '-', $name) ?: '');
        $name = trim($name, " .\t\n\r\0\x0B");

        $name = $name !== '' ? $name : 'backup';
        if (strlen($name) <= 160) {
            return $name;
        }
        // Retain a stable suffix so names sharing the first 160 bytes stay distinct.
        $prefix = substr($name, 0, 143);
        while ($prefix !== '' && preg_match('//u', $prefix) !== 1) {
            $prefix = substr($prefix, 0, -1);
        }
        return $prefix . '-' . substr(hash('sha256', $name), 0, 16);
    }

    private function cleanId(string $id): string
    {
        $id = trim($id);

        return preg_match('/^[A-Za-z0-9_\-]+$/', $id) === 1 ? $id : '';
    }

    private function driveQueryLiteral(string $value): string
    {
        return "'" . str_replace(["\\", "'"], ["\\\\", "\\'"], $value) . "'";
    }

    private function removeTemporary(string $path): void
    {
        if (is_file($path)) {
            unlink($path);
        }
    }
}
