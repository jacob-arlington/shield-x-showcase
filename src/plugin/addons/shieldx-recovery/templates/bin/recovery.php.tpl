<?php
/**
 * SHIELD-X Recovery standalone CLI controller.
 *
 * Usage:
 *   php recovery.php status [--job=<id>]
 *   php recovery.php candidates
 *   php recovery.php restore --candidate=<id> --confirm=<token> [--detached]
 *   php recovery.php restore --job=<id> --confirm=<token> [--detached]
 *   php recovery.php resume --job=<id> --confirm=<token>
 *   php recovery.php rollback --job=<id> --confirm=<token>
 *   php recovery.php finalize --job=<id> --confirm=<token>
 */

declare(strict_types=1);

use ShieldXRecoveryRuntime\IsolatedRestoreEngine;

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "SHIELD-X Recovery runner is CLI-only.\n");
    exit(1);
}

$vault = dirname(__DIR__);
$enginePath = __DIR__ . '/isolated-restore-engine.php';
if (!is_file($enginePath)) {
    fwrite(STDERR, "The isolated restore engine is not installed.\n");
    exit(2);
}
require_once $enginePath;

function shieldx_recovery_arg_value(array $arguments, string $name): string
{
    $prefix = '--' . $name . '=';
    foreach ($arguments as $argument) {
        $argument = (string) $argument;
        if (strpos($argument, $prefix) === 0) {
            return trim(substr($argument, strlen($prefix)));
        }
    }

    return '';
}

function shieldx_recovery_has_flag(array $arguments, string $name): bool
{
    return in_array('--' . $name, array_map('strval', $arguments), true);
}

function shieldx_recovery_read_json(string $path): array
{
    if (!is_file($path) || !is_readable($path) || (int) filesize($path) > 16777216) {
        return [];
    }
    $raw = file_get_contents($path);
    $decoded = is_string($raw) ? json_decode($raw, true) : null;

    return is_array($decoded) ? $decoded : [];
}

function shieldx_recovery_token_matches(string $vault, string $token): bool
{
    $secret = trim((string) @file_get_contents($vault . '/secret.key'));
    $state = shieldx_recovery_read_json($vault . '/state.json');
    $expected = (string) ($state['confirm_token_hash'] ?? '');

    return $secret !== ''
        && $expected !== ''
        && $token !== ''
        && hash_equals($expected, hash_hmac('sha256', trim($token), $secret));
}

function shieldx_recovery_active_job(string $vault): string
{
    $value = trim((string) @file_get_contents($vault . '/jobs/.active'));

    return preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $value) === 1 ? $value : '';
}

function shieldx_recovery_candidate_job(string $vault, string $candidateId): string
{
    if (preg_match('/^rc-[a-z0-9-]{1,80}$/', $candidateId) !== 1) {
        return '';
    }
    $state = shieldx_recovery_read_json($vault . '/state.json');
    $jobs = isset($state['restore_jobs']) && is_array($state['restore_jobs']) ? $state['restore_jobs'] : [];
    $job = isset($jobs[$candidateId]) && is_array($jobs[$candidateId]) ? $jobs[$candidateId] : [];
    $jobId = trim((string) ($job['isolated_job_id'] ?? ''));

    return preg_match('/^job-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/', $jobId) === 1 ? $jobId : '';
}

function shieldx_recovery_output(array $value): void
{
    $json = json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    echo (is_string($json) ? $json : '{"ok":false,"message":"Output encoding failed."}') . PHP_EOL;
}

try {
    $engine = IsolatedRestoreEngine::fromVault($vault);
} catch (Throwable $error) {
    fwrite(STDERR, "Recovery vault verification failed.\n");
    exit(2);
}

$command = isset($argv[1]) ? trim((string) $argv[1]) : 'status';
$jobId = shieldx_recovery_arg_value($argv, 'job');
$candidateId = shieldx_recovery_arg_value($argv, 'candidate');
if ($jobId === '' && $candidateId !== '') {
    $jobId = shieldx_recovery_candidate_job($vault, $candidateId);
}
if ($jobId === '') {
    $jobId = shieldx_recovery_active_job($vault);
}

if ($command === 'candidates') {
    $state = shieldx_recovery_read_json($vault . '/state.json');
    shieldx_recovery_output([
        'ok' => true,
        'candidates' => (array) ($state['candidates'] ?? []),
    ]);
    exit(0);
}

if ($command === 'status') {
    if ($jobId === '') {
        shieldx_recovery_output([
            'ok' => true,
            'status' => 'idle',
            'message' => 'No isolated restore is active.',
        ]);
        exit(0);
    }
    $status = $engine->status($jobId);
    shieldx_recovery_output($status);
    exit(!empty($status['ok']) ? 0 : 3);
}

$token = shieldx_recovery_arg_value($argv, 'confirm');
if ($jobId === '' || !shieldx_recovery_token_matches($vault, $token)) {
    fwrite(STDERR, "Recovery confirmation failed or no isolated restore job was selected.\n");
    exit(3);
}

if ($command === 'resume') {
    $result = $engine->resume($jobId);
    shieldx_recovery_output($result);
    exit(!empty($result['ok']) ? 0 : 4);
}

if ($command === 'rollback') {
    $result = $engine->rollback($jobId);
    while (in_array((string) ($result['status'] ?? ''), ['running', 'rolling_back'], true)) {
        $result = $engine->step($jobId);
    }
    shieldx_recovery_output($result);
    exit((string) ($result['status'] ?? '') === 'rolled_back' ? 0 : 4);
}

if ($command === 'finalize') {
    $result = $engine->finalize($jobId);
    shieldx_recovery_output($result);
    exit(!empty($result['ok']) ? 0 : 4);
}

if ($command === 'restore') {
    $result = $engine->status($jobId);
    if ((string) ($result['status'] ?? '') === 'failed') {
        $result = $engine->resume($jobId);
    }
    if (shieldx_recovery_has_flag($argv, 'detached')) {
        shieldx_recovery_output($result);
        exit(!empty($result['ok']) ? 0 : 4);
    }
    while (in_array((string) ($result['status'] ?? ''), ['running', 'rolling_back'], true)) {
        if ((string) ($result['phase'] ?? '') === 'health') {
            $result = $engine->runHealthCheck($jobId);
            break;
        }
        $result = $engine->step($jobId);
    }
    if ((string) ($result['status'] ?? '') === 'awaiting_finalize') {
        $result = $engine->finalize($jobId);
    }
    shieldx_recovery_output($result);
    exit((string) ($result['status'] ?? '') === 'completed' ? 0 : 4);
}

fwrite(STDERR, "Unknown command. Use status, restore, resume, rollback, or finalize.\n");
exit(1);
