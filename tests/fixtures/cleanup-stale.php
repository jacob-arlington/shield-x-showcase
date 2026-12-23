<?php
namespace ShieldX\Maintenance;
if (!defined('SHIELDX_CLEANUP_TEST') || wp_get_environment_type()!=='local' || get_option('blogname')!=='Cleanup') {
    throw new \RuntimeException('Disposable Docker site only');
}
// Advance only the maintenance service clock for this PHP request.
function time() {
    return \time() + ($GLOBALS['sx_cleanup_clock_delta'] ?? 0);
}
$job = new DatabaseCleanup();
$s = $job->start(DatabaseCleanup::policy());
$id = $s['job_id'];
$index = array_column(DatabaseCleanup::summaries(), null, 'job_id');
if ($index[$id]['stale'] || isset($index[$id]['signature'])) {
    throw new \RuntimeException('Unexpected current session state');
}
$GLOBALS['sx_cleanup_clock_delta'] = 930;
$index = array_column(DatabaseCleanup::summaries(), null, 'job_id');
if (!$index[$id]['stale']) throw new \RuntimeException('Failed to mark stale job');
wp_set_current_user(0);
try {
    $job->run($id,'reset',['confirmation'=>$id]);
    throw new \RuntimeException('Reset allowed without permission');
} catch (\Throwable $error) {
    if ($error->getMessage()!=='permission') throw $error;
}
wp_set_current_user(1);
$reset = $job->run($id,'reset',['confirmation'=>$id]);
if ($reset['phase']!=='cancelled' || $reset['removed']!==0) {
    throw new \RuntimeException('Failed to reset idle session');
}
echo "PASS stale detection after 15 minutes, permission rejection and confirmed safe reset\n";
$GLOBALS['sx_cleanup_clock_delta'] = 0;
$s = $job->start(DatabaseCleanup::policy());
while ($s['phase'] === 'scan') $s = $job->run($s['job_id'],'step');
$GLOBALS['sx_cleanup_clock_delta'] = DAY_IN_SECONDS+1;
try {
    $job->run($s['job_id'],'preview',['groups'=>['wordpress']]);
    throw new \RuntimeException('Old preview was allowed');
} catch (\RuntimeException $error) {
    if ($error->getMessage()!=='stale') throw $error;
}
echo "PASS 24-hour scan freshness enforced before preview\n";
