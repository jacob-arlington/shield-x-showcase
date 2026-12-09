<?php

declare(strict_types=1);

namespace ShieldXAI;

use ShieldX\Core\AddonRegistry;
use ShieldX\Storage\FileStorage;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_file_get_contents,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.file_system_operations_is_writable,WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.WP.AlternativeFunctions.file_system_operations_rmdir,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- This private extension store uses atomic local JSON records and explicit deletion on uninstall.
final class AiReviewRepository
{
    private const MAX_RECORDS = 100;
    private const RETENTION_SECONDS = 2592000;

    /** @var string */
    private $baseDir;

    /** @var FileStorage */
    private $storage;

    public function __construct(string $baseDir, ?FileStorage $storage = null)
    {
        $this->storage = $storage ?? new FileStorage($baseDir);
        $this->baseDir = rtrim($baseDir, '/\\');
    }

    public static function fromWordPress(): self
    {
        $storage = FileStorage::fromWordPress();
        $path = AddonRegistry::fromWordPress()->privateStoragePath(AiPlugin::ID, $storage);
        if ($path === '') {
            $path = rtrim($storage->baseDir(), '/\\') . '/addons/' . AiPlugin::ID;
        }

        return new self($path, $storage);
    }

    public function ensure(): bool
    {
        if (!is_dir($this->baseDir) && !mkdir($this->baseDir, 0750, true) && !is_dir($this->baseDir)) {
            return false;
        }
        $index = $this->baseDir . '/index.php';
        if (!is_file($index)) {
            @file_put_contents($index, "<?php // Silence is golden.\n", LOCK_EX);
        }
        $access = $this->baseDir . '/.htaccess';
        if (!is_file($access)) {
            @file_put_contents($access, "Deny from all\n", LOCK_EX);
        }

        return is_writable($this->baseDir);
    }

    /**
     * @param array<string,mixed> $review
     */
    public function save(array $review): bool
    {
        if (!$this->ensure()) {
            return false;
        }
        $records = $this->prune($this->records());
        $records[] = $review;
        usort($records, static function (array $left, array $right): int {
            return strcmp((string) ($right['created_at'] ?? ''), (string) ($left['created_at'] ?? ''));
        });
        $records = array_slice($records, 0, self::MAX_RECORDS);
        $json = wp_json_encode($records, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        $file = $this->recordsFile(true);
        return $file !== '' && is_string($json) && file_put_contents($file, $json . "\n", LOCK_EX) !== false;
    }

    /** @return array<string,mixed>|null */
    public function latestForThreat(string $threatId): ?array
    {
        foreach ($this->prune($this->records()) as $record) {
            if ((string) ($record['threat_id'] ?? '') === $threatId) {
                return $record;
            }
        }

        return null;
    }

    /**
     * Return a deliberately narrow local activity history. This is for
     * showing where SHIELD-X requested an advisory review, not for exposing
     * the saved AI response, file hash, or any file content.
     *
     * @return array<int,array<string,mixed>>
     */
    public function history(int $limit = 20): array
    {
        $limit = max(1, min(self::MAX_RECORDS, $limit));
        $history = [];
        foreach (array_slice($this->prune($this->records()), 0, $limit) as $record) {
            $usage = isset($record['usage']) && is_array($record['usage']) ? $record['usage'] : [];
            $result = isset($record['result']) && is_array($record['result']) ? $record['result'] : [];
            $history[] = [
                'threat_id' => $this->text($record['threat_id'] ?? '', 128),
                'relative_path' => ltrim($this->text($record['relative_path'] ?? '', 500), '/\\'),
                'task' => $this->text($record['task'] ?? '', 100),
                'model' => $this->text($record['model'] ?? '', 255),
                'provider' => $this->text($record['provider'] ?? '', 100),
                'created_at' => $this->text($record['created_at'] ?? '', 40),
                'verdict' => $this->text($result['verdict'] ?? '', 64),
                'confidence' => max(0, min(100, (int) ($result['confidence'] ?? 0))),
                'usage' => [
                    'prompt_tokens' => max(0, (int) ($usage['prompt_tokens'] ?? 0)),
                    'completion_tokens' => max(0, (int) ($usage['completion_tokens'] ?? 0)),
                    'total_tokens' => max(0, (int) ($usage['total_tokens'] ?? 0)),
                ],
            ];
        }

        return $history;
    }

    public function remove(): void
    {
        $files = [$this->recordsFile(), $this->baseDir . '/index.php', $this->baseDir . '/.htaccess'];
        foreach ($files as $file) {
            if (is_file($file)) {
                @unlink($file);
            }
        }
        if (is_dir($this->baseDir)) {
            @rmdir($this->baseDir);
        }
    }

    /** @return array<int,array<string,mixed>> */
    private function records(): array
    {
        $file = $this->recordsFile();
        if (!is_file($file)) {
            return [];
        }
        $json = file_get_contents($file);
        $decoded = is_string($json) ? json_decode($json, true) : [];
        if (!is_array($decoded)) {
            return [];
        }

        return array_values(array_filter($decoded, 'is_array'));
    }

    /**
     * @param array<int,array<string,mixed>> $records
     * @return array<int,array<string,mixed>>
     */
    private function prune(array $records): array
    {
        $cutoff = time() - self::RETENTION_SECONDS;
        $valid = array_values(array_filter($records, static function (array $record) use ($cutoff): bool {
            $created = isset($record['created_at']) ? strtotime((string) $record['created_at']) : false;

            return $created !== false && $created >= $cutoff;
        }));

        return array_slice($valid, 0, self::MAX_RECORDS);
    }

    private function recordsFile(bool $forWrite = false): string
    {
        return $this->storage->sensitiveFile($this->baseDir . '/reviews.json', $forWrite);
    }

    /** @param mixed $value */
    private function text($value, int $limit): string
    {
        if (!is_scalar($value)) {
            return '';
        }
        $value = trim((string) $value);

        return function_exists('mb_substr') ? (string) mb_substr($value, 0, $limit) : substr($value, 0, $limit);
    }
}
// phpcs:enable
