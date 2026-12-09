<?php
/**
 * SHIELD-X isolated restore browser gateway.
 *
 * This endpoint deliberately does not load WordPress. It delegates all state
 * and restore work to the private sibling Recovery vault.
 */

declare(strict_types=1);

use ShieldXRecoveryRuntime\IsolatedRestoreEngine;

if (PHP_SAPI === 'cli') {
    http_response_code(404);
    exit;
}

header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");

$requestMethod = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? ''));
if ($requestMethod !== 'POST' && $requestMethod !== 'GET') {
    http_response_code(405);
    header('Allow: GET, POST');
    echo 'GET or POST required.';
    exit;
}

ignore_user_abort(true);
if (function_exists('set_time_limit')) {
    @set_time_limit(0);
}

/**
 * Give this isolated PHP request enough headroom to decode a complete database
 * backup without changing any server, account, or WordPress configuration.
 */
function shieldx_restore_gateway_raise_memory_limit(): void
{
    $current = trim((string) ini_get('memory_limit'));
    if ($current === '' || $current === '-1') {
        return;
    }

    $unit = strtolower(substr($current, -1));
    $value = (float) $current;
    if ($unit === 'g') {
        $bytes = (int) ($value * 1024 * 1024 * 1024);
    } elseif ($unit === 'm') {
        $bytes = (int) ($value * 1024 * 1024);
    } elseif ($unit === 'k') {
        $bytes = (int) ($value * 1024);
    } else {
        $bytes = (int) $value;
    }

    if ($bytes > 0 && $bytes < 1073741824) {
        @ini_set('memory_limit', '1024M');
    }
}

shieldx_restore_gateway_raise_memory_limit();

$vault = '__SHIELDX_RECOVERY_VAULT__';
if (strpos($vault, '__SHIELDX_' . 'RECOVERY_VAULT__') === 0) {
    $root = dirname(__DIR__);
    $vault = dirname($root) . '/shieldx-recovery';
}

function shieldx_restore_gateway_text(string $key): string
{
    global $requestMethod;

    $source = $requestMethod === 'GET' ? $_GET : $_POST;
    $value = $source[$key] ?? '';

    return is_scalar($value) ? trim((string) $value) : '';
}

function shieldx_restore_gateway_json(array $payload, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    $json = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    echo is_string($json) ? $json : '{"ok":false,"message":"Response encoding failed."}';
    exit;
}

function shieldx_restore_gateway_runtime_error(string $message, int $status = 503): void
{
    $format = isset($_POST['format']) && is_scalar($_POST['format']) ? strtolower(trim((string) $_POST['format'])) : '';
    if ($format === 'json') {
        shieldx_restore_gateway_json(['ok' => false, 'message' => $message], $status);
    }

    http_response_code($status);
    echo $message;
    exit;
}

$enginePath = $vault . '/bin/isolated-restore-engine.php';
if (!is_file($enginePath) || !is_readable($enginePath)) {
    shieldx_restore_gateway_runtime_error('SHIELD-X Recovery runtime is unavailable. Return to WordPress and repair the Recovery runtime before retrying.');
}

try {
    require_once $enginePath;
    $engine = IsolatedRestoreEngine::fromVault($vault);
} catch (Throwable $error) {
    shieldx_restore_gateway_runtime_error('SHIELD-X Recovery vault verification failed. Return to WordPress and repair the Recovery runtime before retrying.');
}

function shieldx_restore_gateway_cookie_name(): string
{
    return 'shieldx_restore_session';
}

function shieldx_restore_gateway_cookie(string $value): void
{
    setcookie(shieldx_restore_gateway_cookie_name(), $value, [
        'expires' => time() + 3600,
        'path' => (string) (parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?: '/'),
        'secure' => __SHIELDX_RECOVERY_COOKIE_SECURE__,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
}

function shieldx_restore_gateway_state(IsolatedRestoreEngine $engine, string $jobId, string $session, array $state): array
{
    if (!empty($state['health_required'])) {
        $state['health_token'] = $engine->healthToken($jobId, $session);
    }

    return $state;
}

$action = shieldx_restore_gateway_text('restore_action');
$jobId = shieldx_restore_gateway_text('job_id');
$format = shieldx_restore_gateway_text('format');
$session = isset($_COOKIE[shieldx_restore_gateway_cookie_name()]) && is_scalar($_COOKIE[shieldx_restore_gateway_cookie_name()])
    ? trim((string) $_COOKIE[shieldx_restore_gateway_cookie_name()])
    : '';
$csrf = shieldx_restore_gateway_text('csrf');

if ($requestMethod === 'GET' && $action !== 'open') {
    http_response_code(405);
    header('Allow: POST');
    echo 'POST required.';
    exit;
}

if ($action === 'open') {
    $browserCredential = $requestMethod === 'POST' ? shieldx_restore_gateway_text('browser_token') : '';
    if ($browserCredential === '' && $requestMethod === 'GET') {
        $browserCredential = $session;
    }
    $exchange = $session !== '' && $engine->browserSessionValid($jobId, $session, '', false)
        ? $engine->refreshBrowserSession($jobId, $session)
        : $engine->exchangeBrowserToken($jobId, $browserCredential);
    if (empty($exchange['ok'])) {
        http_response_code(403);
        echo 'The isolated restore browser credential is invalid or expired.';
        exit;
    }
    $exchangedSession = (string) ($exchange['session'] ?? '');
    if ($exchangedSession !== '') {
        $session = $exchangedSession;
    }
    $csrf = (string) ($exchange['csrf'] ?? '');
    shieldx_restore_gateway_cookie($session);
    $state = isset($exchange['state']) && is_array($exchange['state']) ? $exchange['state'] : $engine->status($jobId);
} else {
    if (!$engine->browserSessionValid($jobId, $session, $csrf)) {
        shieldx_restore_gateway_json(['ok' => false, 'message' => 'The isolated restore browser session is invalid or expired.'], 403);
    }

    try {
        if ($action === 'step') {
            $state = $engine->step($jobId);
        } elseif ($action === 'resume') {
            $state = $engine->resume($jobId);
        } elseif ($action === 'rollback') {
            $state = $engine->rollback($jobId);
        } elseif ($action === 'repair-missing-unchanged') {
            $state = $engine->repairMissingUnchanged($jobId);
        } elseif ($action === 'finalize') {
            $state = $engine->finalize($jobId);
        } elseif ($action === 'health-confirm') {
            $state = $engine->confirmHealth($jobId, shieldx_restore_gateway_text('health_token'));
        } elseif ($action === 'health-failed') {
            $state = $engine->failHealthCheck($jobId);
        } else {
            $state = $engine->status($jobId);
        }
    } catch (Throwable $error) {
        shieldx_restore_gateway_runtime_error('The isolated restore request was interrupted and can be retried from its last checkpoint.');
    }

    $state = shieldx_restore_gateway_state($engine, $jobId, $session, $state);
    if ($format === 'json') {
        shieldx_restore_gateway_json($state, empty($state['ok']) && (string) ($state['status'] ?? '') !== 'failed' ? 400 : 200);
    }
}

$state = shieldx_restore_gateway_state($engine, $jobId, $session, $state);
$scriptJsonFlags = JSON_UNESCAPED_SLASHES
    | JSON_UNESCAPED_UNICODE
    | JSON_HEX_TAG
    | JSON_HEX_AMP
    | JSON_HEX_APOS
    | JSON_HEX_QUOT;
$stateJson = json_encode($state, $scriptJsonFlags);
$jobJson = json_encode($jobId, $scriptJsonFlags);
$csrfJson = json_encode($csrf, $scriptJsonFlags);
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>SHIELD-X Isolated Restore</title>
    <style>
        :root { color-scheme: light; font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
        * { box-sizing: border-box; }
        body { margin: 0; background: #f3f6fb; color: #101b38; }
        main { width: min(880px, calc(100% - 32px)); margin: 48px auto; background: #fff; border: 1px solid #dbe4f3; border-radius: 8px; padding: 28px; box-shadow: 0 16px 40px rgba(20, 42, 82, .08); }
        h1 { margin: 0 0 8px; font-size: 28px; letter-spacing: 0; }
        p { color: #52627f; line-height: 1.55; }
        .bar { height: 12px; overflow: hidden; border-radius: 6px; background: #e8eef8; margin: 24px 0; }
        .bar span { display: block; height: 100%; width: 0; background: #2f6ff5; transition: width .2s ease; }
        .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
        .database-grid { margin-top: 12px; }
        .metric { border: 1px solid #dbe4f3; border-radius: 6px; padding: 16px; min-height: 88px; }
        .metric small { display: block; color: #61708c; margin-bottom: 8px; }
        .metric strong { font-size: 20px; }
        .notice { margin-top: 20px; padding: 14px 16px; border: 1px solid #dbe4f3; border-radius: 6px; background: #f8faff; }
        .notice.warning { color: #7a4b00; border-color: #f6cf7a; background: #fff9eb; }
        .notice.error { color: #9f1717; border-color: #fac7c7; background: #fff5f5; }
        .actions { display: flex; justify-content: flex-end; gap: 10px; margin-top: 24px; }
        .confirm-panel { margin-top: 18px; padding: 16px; border: 1px solid #fac7c7; border-radius: 6px; background: #fff5f5; }
        .confirm-panel p { margin: 0; color: #7a1b15; }
        .confirm-panel .actions { margin-top: 14px; }
        button, .action-link { display: inline-flex; min-height: 44px; padding: 0 18px; align-items: center; justify-content: center; border: 1px solid #111a2f; border-radius: 6px; background: #fff; color: #111a2f; cursor: pointer; font: inherit; text-decoration: none; box-sizing: border-box; }
        button.primary, .action-link.primary { background: #080f21; color: #fff; }
        button.danger { border-color: #b42318; color: #b42318; }
        button[hidden], .action-link[hidden] { display: none; }
        @media (max-width: 640px) { main { margin: 16px auto; padding: 20px; } .grid { grid-template-columns: 1fr; } .actions { flex-wrap: wrap; } }
    </style>
</head>
<body>
<main>
    <h1>SHIELD-X isolated restore</h1>
    <p id="summary">The private Recovery vault is managing this restore independently from WordPress.</p>
    <div id="restore-progress" class="bar" role="progressbar" aria-label="Restore phase progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"><span id="progress-bar"></span></div>
    <div class="grid">
        <div class="metric"><small>Phase</small><strong id="phase">Preparing</strong></div>
        <div class="metric"><small id="work-label">Files</small><strong id="files">0 / 0</strong></div>
        <div class="metric"><small>Batches</small><strong id="batches">0</strong></div>
    </div>
    <div id="database-metrics" class="grid database-grid" hidden>
        <div class="metric"><small>Database tables</small><strong id="database-tables">0 / 0</strong></div>
        <div class="metric"><small>Elapsed</small><strong id="database-elapsed">0s</strong></div>
        <div class="metric"><small>Throughput</small><strong id="database-throughput">Measuring</strong></div>
        <div class="metric"><small>Page size</small><strong id="database-page-size">250 rows</strong></div>
        <div class="metric"><small>Estimated remaining</small><strong id="database-eta">Estimating</strong></div>
    </div>
    <div id="notice" class="notice" role="status">Preparing the first isolated restore checkpoint.</div>
    <div class="actions">
        <button id="retry" type="button" hidden>Retry now</button>
        <button id="resume" type="button" hidden>Resume</button>
        <button id="rollback" class="danger" type="button" hidden>Roll back</button>
        <button id="repair-missing" type="button" hidden>Repair missing files</button>
        <button id="finalize" class="primary" type="button" hidden>Finalize restore</button>
        <a id="visit-homepage" class="action-link" href="#" hidden>Visit homepage</a>
        <a id="back-dashboard" class="action-link primary" href="#" hidden>Back to dashboard</a>
    </div>
    <section id="rollback-confirm" class="confirm-panel" role="dialog" aria-modal="true" aria-labelledby="rollback-confirm-title" hidden>
        <p id="rollback-confirm-title"><strong>Roll back every file and database change made by this restore?</strong></p>
        <div class="actions">
            <button id="rollback-cancel" type="button">Cancel</button>
            <button id="rollback-accept" class="danger" type="button">Confirm rollback</button>
        </div>
    </section>
    <section id="finalize-confirm" class="confirm-panel" role="dialog" aria-modal="true" aria-labelledby="finalize-confirm-title" hidden>
        <p id="finalize-confirm-title"><strong>Finalize this restore and remove its rescue data?</strong></p>
        <div class="actions">
            <button id="finalize-cancel" type="button">Cancel</button>
            <button id="finalize-accept" class="primary" type="button">Confirm finalize</button>
        </div>
    </section>
</main>
<script>
(() => {
    const endpoint = window.location.pathname;
    const jobId = <?php echo is_string($jobJson) ? $jobJson : '""'; ?>;
    const csrf = <?php echo is_string($csrfJson) ? $csrfJson : '""'; ?>;
    let state = <?php echo is_string($stateJson) ? $stateJson : '{}'; ?>;
    let running = false;
    let retryAttempt = 0;
    let retryTimer = 0;
    let retryPending = false;
    let retryAction = 'step';
    let rollbackRequested = false;

    const interruptedRequest = (message, cause) => {
        const error = new Error(message);
        error.shieldxRetryable = true;
        if (cause) error.cause = cause;
        return error;
    };

    const retryableStatus = status => {
        const code = Number(status || 0);
        return [408, 425, 429].includes(code) || code >= 500;
    };
    const isRetryable = error => Boolean(error && error.shieldxRetryable);

    const post = async (action, extra = {}) => {
        const body = new URLSearchParams({ restore_action: action, job_id: jobId, csrf, format: 'json', ...extra });
        let response;
        try {
            response = await fetch(endpoint, {
                method: 'POST',
                credentials: 'same-origin',
                cache: 'no-store',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8', 'Cache-Control': 'no-store' },
                body: body.toString()
            });
        } catch (error) {
            throw interruptedRequest('The recovery connection was interrupted.', error);
        }

        let payload;
        try {
            payload = await response.json();
        } catch (error) {
            if (response.ok || retryableStatus(response.status)) {
                throw interruptedRequest('The recovery response was interrupted.', error);
            }
            throw new Error('SHIELD-X could not read the recovery response.');
        }
        if (!response.ok && !payload.status) throw new Error(payload.message || 'Recovery request failed.');
        return payload;
    };

    const label = value => String(value || '').replaceAll('_', ' ').replace(/\b\w/g, c => c.toUpperCase());
    const trustedActionUrl = (value, fallback) => {
        try {
            const siteBase = new URL(String(state.site_url || window.location.origin + '/'), window.location.origin + '/');
            if (siteBase.origin !== window.location.origin) return '';
            if (!siteBase.pathname.endsWith('/')) siteBase.pathname += '/';
            const target = new URL(String(value || fallback || ''), siteBase);
            return target.origin === window.location.origin ? target.href : '';
        } catch (error) {
            return '';
        }
    };
    const render = () => {
        const phase = String(state.phase || '');
        const fileTotal = Number(state.files_total || 0);
        const fileDone = phase === 'publish_files' || phase === 'swap_database' || phase === 'health' || state.status === 'awaiting_finalize' || state.status === 'completed'
            ? Number(state.files_publish_processed || state.files_published || 0)
            : Number(state.files_processed || 0);
        let workLabel = 'Files';
        let workDone = fileDone;
        let workTotal = fileTotal;
        if (phase === 'rescue_database') {
            workLabel = 'Database tables';
            workDone = Number(state.database_rescue_tables_processed || 0);
            workTotal = Number(state.database_tables_total || 0);
        } else if (phase === 'stage_database') {
            workLabel = 'Database rows';
            workDone = Number(state.database_rows_processed || 0);
            workTotal = Number(state.database_rows_total || 0);
        }
        const percent = workTotal > 0 ? Math.min(100, Math.floor((workDone / workTotal) * 100)) : 0;
        const displayedPercent = state.status === 'completed' || state.status === 'rolled_back' ? 100 : percent;
        document.querySelector('#progress-bar').style.width = displayedPercent + '%';
        document.querySelector('#restore-progress').setAttribute('aria-valuenow', String(displayedPercent));
        document.querySelector('#phase').textContent = label(phase || state.status);
        document.querySelector('#work-label').textContent = workLabel;
        document.querySelector('#files').textContent = workDone + ' / ' + workTotal;
        document.querySelector('#batches').textContent = String(state.batches || 0);
        const databaseMetrics = document.querySelector('#database-metrics');
        const databaseActive = phase === 'stage_database';
        databaseMetrics.hidden = !databaseActive;
        if (databaseActive) {
            const elapsed = Math.max(0, Number(state.database_elapsed_ms || 0));
            const elapsedSeconds = Math.floor(elapsed / 1000);
            const remaining = Math.max(0, Number(state.database_estimated_remaining_seconds || 0));
            const duration = seconds => {
                const value = Math.max(0, Math.floor(Number(seconds || 0)));
                return Math.floor(value / 60) > 0
                    ? Math.floor(value / 60) + 'm ' + (value % 60) + 's'
                    : value + 's';
            };
            const throughput = Math.max(0, Number(state.database_rows_per_second || 0));
            document.querySelector('#database-tables').textContent = String(state.database_tables_processed || 0) + ' / ' + String(state.database_tables_total || 0);
            document.querySelector('#database-elapsed').textContent = duration(elapsedSeconds);
            document.querySelector('#database-throughput').textContent = throughput > 0 ? Math.round(throughput) + ' rows/s' : 'Measuring';
            document.querySelector('#database-page-size').textContent = String(state.database_adaptive_batch_size || 250) + ' rows';
            document.querySelector('#database-eta').textContent = remaining > 0 ? duration(remaining) : 'Estimating';
        }
        const notice = document.querySelector('#notice');
        notice.classList.toggle('warning', retryPending || Boolean(state.targeted_quarantine_warning));
        notice.classList.toggle('error', state.status === 'failed' && !retryPending);
        notice.textContent = state.last_error || state.targeted_quarantine_warning || state.last_notice || (
            state.status === 'awaiting_finalize' ? 'The restored WordPress site passed its health check. Finalize when ready.' :
            state.status === 'completed' ? 'The restore is complete and rescue data has been finalized.' :
            state.status === 'rolled_back' ? 'The live site was rolled back to its pre-restore state.' :
            state.phase === 'health' ? 'Checking that restored WordPress can boot before finalization.' :
            'The isolated restore is checkpointed and can safely continue.'
        );
        const rollback = document.querySelector('#rollback');
        const activeRestore = ['running', 'failed', 'awaiting_finalize'].includes(String(state.status || ''));
        const rollbackPending = retryPending && retryAction === 'rollback';
        document.querySelector('#retry').hidden = !retryPending;
        document.querySelector('#resume').hidden = !state.can_resume;
        rollback.hidden = rollbackPending || !(state.can_rollback || activeRestore);
        rollback.textContent = state.rescue_available
            ? 'Roll back and exit maintenance'
            : (state.status === 'failed' ? 'End failed restore and exit maintenance' : 'Stop restore and exit maintenance');
        document.querySelector('#repair-missing').hidden = !state.can_repair_missing_unchanged;
        document.querySelector('#repair-missing').textContent = 'Repair ' + String(state.missing_unchanged_files || '') + ' missing file' + (Number(state.missing_unchanged_files || 0) === 1 ? '' : 's');
        document.querySelector('#finalize').hidden = !state.can_finalize;
        const completed = state.status === 'completed';
        const homepage = trustedActionUrl(state.home_url, './');
        const dashboard = trustedActionUrl(state.dashboard_url, 'wp-admin/admin.php?page=shield-x-backup#shieldx-restore-points');
        const homepageAction = document.querySelector('#visit-homepage');
        const dashboardAction = document.querySelector('#back-dashboard');
        homepageAction.href = homepage || '#';
        dashboardAction.href = dashboard || '#';
        homepageAction.hidden = !completed || homepage === '';
        dashboardAction.hidden = !completed || dashboard === '';
    };

    const confirmHealth = async () => {
        const token = String(state.health_token || '');
        const url = String(state.health_url || window.location.origin + '/');
        if (!token) throw new Error('The restore health credential is unavailable.');
        let response;
        try {
            response = await fetch(url, {
                method: 'POST',
                credentials: 'same-origin',
                cache: 'no-store',
                redirect: 'follow',
                headers: { 'X-ShieldX-Restore-Health': token, 'Cache-Control': 'no-store' }
            });
        } catch (error) {
            throw interruptedRequest('The restore health connection was interrupted.', error);
        }
        const returned = response.headers.get('X-ShieldX-Restore-Health') || '';
        if (returned !== token) throw new Error('Restored WordPress did not return the expected health response.');
        state = await post('health-confirm', { health_token: token });
    };

    const clearRetry = () => {
        if (retryTimer) window.clearTimeout(retryTimer);
        retryTimer = 0;
        retryAttempt = 0;
        retryPending = false;
        retryAction = 'step';
    };

    const scheduleRetry = (action = 'step') => {
        retryAttempt += 1;
        retryPending = true;
        retryAction = action;
        const delay = Math.min(30000, 1000 * (2 ** Math.min(retryAttempt - 1, 5)));
        const seconds = Math.max(1, Math.ceil(delay / 1000));
        state.last_error = '';
        const activity = action === 'rollback' ? 'rollback request' : 'recovery connection';
        state.last_notice = navigator.onLine === false
            ? 'Network connection lost. The ' + activity + ' will retry automatically when the connection returns.'
            : 'The ' + activity + ' was interrupted. Retrying automatically in ' + seconds + ' second' + (seconds === 1 ? '' : 's') + ' from the last checkpoint.';
        render();
        retryTimer = window.setTimeout(() => {
            retryTimer = 0;
            retryPending = false;
            state.last_notice = action === 'rollback'
                ? 'Retrying rollback from its last checkpoint.'
                : 'Reconnecting to the isolated restore from its last checkpoint.';
            render();
            retryCurrentAction();
        }, delay);
    };

    const retryCurrentAction = () => {
        if (retryAction === 'rollback') {
            requestRollback();
            return;
        }
        advance();
    };

    const retryNow = () => {
        if (!retryPending) return;
        const action = retryAction;
        if (retryTimer) window.clearTimeout(retryTimer);
        retryTimer = 0;
        retryPending = false;
        state.last_error = '';
        state.last_notice = action === 'rollback'
            ? 'Retrying rollback from its last checkpoint.'
            : 'Reconnecting to the isolated restore from its last checkpoint.';
        render();
        window.setTimeout(retryCurrentAction, 0);
    };

    const advance = async () => {
        if (running || rollbackRequested || !['running', 'rolling_back'].includes(String(state.status || ''))) return;
        running = true;
        try {
            state = await post('step');
            clearRetry();
            render();
            if (state.phase === 'health' && state.status === 'running') {
                await confirmHealth();
                clearRetry();
                render();
            }
        } catch (error) {
            if (isRetryable(error)) {
                scheduleRetry('step');
                return;
            }
            try {
                if (state.phase === 'health') state = await post('health-failed');
            } catch (healthError) {
                void healthError;
            }
            state.status = 'failed';
            state.last_error = error instanceof Error ? error.message : 'The browser recovery request failed.';
            render();
        } finally {
            running = false;
        }
        if (!rollbackRequested && ['running', 'rolling_back'].includes(String(state.status || ''))) window.setTimeout(advance, 250);
    };

    const requestRollback = async () => {
        rollbackRequested = true;
        if (running) {
            window.setTimeout(requestRollback, 100);
            return;
        }
        if (!['running', 'failed', 'awaiting_finalize', 'rolled_back'].includes(String(state.status || ''))) {
            rollbackRequested = false;
            return;
        }

        running = true;
        try {
            state = await post('rollback');
            clearRetry();
            rollbackRequested = false;
            render();
        } catch (error) {
            if (isRetryable(error)) {
                scheduleRetry('rollback');
                return;
            }
            rollbackRequested = false;
            state.status = 'failed';
            state.last_error = error instanceof Error ? error.message : 'The rollback request failed.';
            render();
        } finally {
            running = false;
        }
        if (state.status === 'rolling_back') window.setTimeout(advance, 0);
    };

    document.querySelector('#retry').addEventListener('click', retryNow);
    window.addEventListener('online', retryNow);
    document.querySelector('#resume').addEventListener('click', async () => { state = await post('resume'); render(); advance(); });
    document.querySelector('#repair-missing').addEventListener('click', async () => {
        state = await post('repair-missing-unchanged'); render();
    });
    document.querySelector('#rollback').addEventListener('click', () => {
        if (state.rescue_available) {
            document.querySelector('#rollback-confirm').hidden = false;
            document.querySelector('#rollback-accept').focus();
            return;
        }
        clearRetry();
        requestRollback();
    });
    document.querySelector('#finalize').addEventListener('click', async () => {
        document.querySelector('#finalize-confirm').hidden = false;
        document.querySelector('#finalize-accept').focus();
    });
    document.querySelector('#rollback-cancel').addEventListener('click', () => {
        document.querySelector('#rollback-confirm').hidden = true;
        document.querySelector('#rollback').focus();
    });
    document.querySelector('#rollback-accept').addEventListener('click', () => {
        document.querySelector('#rollback-confirm').hidden = true;
        clearRetry();
        requestRollback();
    });
    document.querySelector('#finalize-cancel').addEventListener('click', () => {
        document.querySelector('#finalize-confirm').hidden = true;
        document.querySelector('#finalize').focus();
    });
    document.querySelector('#finalize-accept').addEventListener('click', async () => {
        document.querySelector('#finalize-confirm').hidden = true;
        state = await post('finalize'); render();
    });

    render();
    if (state.phase === 'health' && state.status === 'running') {
        confirmHealth().then(() => { clearRetry(); render(); }).catch(async error => {
            if (isRetryable(error)) {
                scheduleRetry('step');
                return;
            }
            try { state = await post('health-failed'); } catch (healthError) { void healthError; }
            state.status = 'failed';
            state.last_error = error.message;
            render();
        });
    } else {
        advance();
    }
})();
</script>
</body>
</html>
