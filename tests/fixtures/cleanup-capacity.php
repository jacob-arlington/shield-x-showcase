<?php
namespace ShieldX\Maintenance;
if (!defined('SHIELDX_CLEANUP_TEST') || wp_get_environment_type() !== 'local' || get_option('blogname') !== 'Cleanup') {
    throw new \RuntimeException('Isolated Docker site required');
}
// Request-local capacity fault. Never fill a host disk to exercise this branch.
function disk_free_space($path) {
    return empty($GLOBALS['sx_full_test_disk']) ? 1073741824 : 512;
}
$page = wp_insert_post(['post_title'=>'Space check','post_type'=>'page','post_status'=>'publish']);
for ($i=0; $i<3; $i++) {
    $revision = wp_insert_post(['post_parent'=>$page,'post_type'=>'revision','post_status'=>'inherit',
        'post_content'=>'revision '.$i,'post_date'=>'2021-01-01 00:00:00','post_date_gmt'=>'2021-01-01 00:00:00','post_name'=>$page.'-revision-v1']);
}
$service = new DatabaseCleanup();
$scan = $service->start(['keep'=>1]);
$id = $scan['job_id'];
while ($scan['phase']==='scan') {
    $scan=$service->run($id,'step');
}
$preview=$service->run($id,'preview',['pages'=>[$page]]);
if ($preview['capacity']['low'] || $preview['capacity']['free']!==1073741824) {
    throw new \RuntimeException('Incorrect space estimate');
}
$GLOBALS['sx_full_test_disk']=true;
try {
    $service->run($id,'confirm',$preview);
    throw new \RuntimeException('Capacity not checked at confirmation');
} catch (\Throwable $e) {
    if ($e->getMessage()!=='storage') throw $e;
}
$preview=$service->run($id,'preview',['pages'=>[$page]]);
if (!$preview['capacity']['low'] || !get_post($revision)) {
    throw new \RuntimeException('Preview missed low space');
}
echo "PASS low space at preview and capacity loss before confirmation\n";
unset($service);
$vault = new CleanupVault();
$s = $vault->start(['phase'=>'capacity']);
try {
    $vault->put($s['job_id'], 'packet-0', ['test']);
    throw new \RuntimeException('Unexpected archive success');
} catch (\Throwable $e) {
    if ($e->getMessage() !== 'storage') {
        throw $e;
    }
    echo "PASS injected low storage blocked archiving\n";
} finally {
    $vault->expire($s['job_id']);
}
