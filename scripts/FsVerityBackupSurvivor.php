<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Optional host adapter for an already fs-verity-protected file and a trusted system utility. */
final class FsVerityBackupSurvivor implements BackupSurvivorImmutability
{
    public function measure(string $path): string
    {
        $tool = '/usr/bin/fsverity';
        $stat = !is_link($tool) && is_file($tool) ? @stat($tool) : false;
        $parent = @stat(dirname($tool));
        if (PHP_OS_FAMILY !== 'Linux' || !function_exists('proc_open') || !is_array($stat) || !is_array($parent)
            || (int) $stat['uid'] !== 0 || (int) $parent['uid'] !== 0 || ((int) $stat['mode'] & 0022) !== 0
            || ((int) $parent['mode'] & 0022) !== 0 || !is_executable($tool) || $path === '' || $path[0] !== '/'
            || strpos($path, "\n") !== false || is_link($path) || !is_file($path)) {
            throw new \RuntimeException('A trusted fs-verity survivor measurement is unavailable.');
        }
        $pipes = [];
        $process = @proc_open([$tool, 'measure', '--', $path], [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes,
            null, ['PATH' => '/usr/bin:/bin', 'LC_ALL' => 'C']);
        if (!is_resource($process)) { throw new \RuntimeException('A trusted fs-verity survivor measurement is unavailable.'); }
        fclose($pipes[0]);
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);
        $stdout = '';
        $stderr = '';
        $exit = null;
        try {
            $deadline = microtime(true) + 2.0;
            do {
                $stdout .= (string) stream_get_contents($pipes[1], 2049);
                $stderr .= (string) stream_get_contents($pipes[2], 2049);
                if (strlen($stdout) > 2048 || strlen($stderr) > 2048) { throw new \RuntimeException('The fs-verity measurement response is invalid.'); }
                $status = proc_get_status($process);
                if (!$status['running']) { $exit = $status['exitcode']; break; }
                usleep(10000);
            } while (microtime(true) < $deadline);
            if ($exit === null) { proc_terminate($process, 9); throw new \RuntimeException('The fs-verity measurement timed out.'); }
            $stdout .= (string) stream_get_contents($pipes[1], 2049);
            if ($exit !== 0 || !preg_match('/^sha256:([a-f0-9]{64}) ' . preg_quote($path, '/') . '\n$/D', $stdout, $matches)) {
                throw new \RuntimeException('The surviving backup is not protected by supported fs-verity.');
            }
            return 'sha256:' . $matches[1];
        } finally {
            fclose($pipes[1]);
            fclose($pipes[2]);
            proc_close($process);
        }
    }
}
