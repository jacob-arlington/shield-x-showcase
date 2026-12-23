<?php
use ShieldX\Maintenance\DatabaseCleanup;
use ShieldX\Maintenance\LogRotationSettings;
use ShieldX\Storage\FileStorage;

if (!defined('SHIELDX_CLEANUP_TEST') || wp_get_environment_type() !== 'local' || get_option('blogname') !== 'Cleanup') {
    throw new RuntimeException('Disposable Cleanup site required');
}
function overview_assert($ok, $message) {
    if (!$ok) throw new RuntimeException($message);
    echo "PASS $message\n";
}
function overview_steps($job, $s, $until) {
    for ($n=0;$s['phase']!==$until && $n<250;$n++) {
        $s=$job->run($s['job_id'],'step');
    }
    if ($s['phase']!==$until) throw new RuntimeException('Did not reach '.$until);
    return $s;
}
global $wpdb;
$parent=wp_insert_post(['post_type'=>'page','post_status'=>'publish','post_title'=>'Overview history fixture']);
$ids=[];
for ($n=0;$n<12;$n++) {
    $ids[]=wp_insert_post(['post_type'=>'revision','post_parent'=>$parent,'post_status'=>'inherit',
        'post_name'=>$parent.'-revision-v1','post_date'=>'2021-01-01 00:00:00','post_date_gmt'=>'2021-01-01 00:00:00','post_content'=>'History '.$n]);
}
$j=new DatabaseCleanup();
$s=overview_steps($j,$j->start([]),'ready');
$id=$s['job_id'];
overview_assert(!isset($j->response($s,true)['info']['overview']),'Database-only scan keeps its original scope');
$s=$j->run($id,'preview',['pages'=>[$parent]]);
$s=overview_steps($j,$j->run($id,'confirm',$s),'done');
overview_assert($s['removed']===2,'Two archived revisions available');
$folder=FileStorage::fromWordPress()->baseDir().'/jobs-v2/cleanup/'.hash('sha256',$id);
$file=$folder.'/packet-0';
$original=file_get_contents($file);
$base=WP_CONTENT_DIR.'/sx-overview-'.wp_rand();
$log=$base.'.log';
$temp=$base.'.tmp';
file_put_contents($log,'log contents');
file_put_contents($temp,'stale temporary file');
touch($temp,time()-7200);
$before=$wpdb->get_var("SELECT COUNT(*) FROM $wpdb->posts");
try {
    file_put_contents($file,substr($original,0,-8));
    $s=$j->start([],false,true);
    $scan=$s['job_id'];
    for ($n=0;$n<100 && ($s['area']??'')!=='logs';$n++) $s=$j->run($scan,'step');
    $s=$j->run($scan,'pause');
    overview_assert($s['paused'] && $s['area']==='logs','Pause at log discovery');
    $j->run($scan,'resume');
    unset($j);
    $j=new DatabaseCleanup();
    $s=overview_steps($j,$j->run($scan,'view'),'ready');
    $report=$j->response($j->run($scan,'view'),true);
    $result=$report['info']['overview'];
    overview_assert($result['temp']['candidate_files']>=1 && $result['temp']['candidate_bytes']>=20,'Stale temp file found');
    $stored=LogRotationSettings::fromWordPress()->lastFileScan();
    overview_assert($result['logs']['total_files']===$stored['total_files'] && $stored['total_bytes']>=12 &&
        strpos(wp_json_encode($stored['items']),basename($log))!==false,'Fresh log inventory matches Files & Logs');
    overview_assert($result['history']['failed']===1 && DatabaseCleanup::history()[$id]['health']==='archive','Damaged archive reported with remaining results available');
    overview_assert(strpos(wp_json_encode($result),'sx-overview-')===false && !isset($report['auditJobs']),'Overview stores aggregate results only');
    overview_assert(file_get_contents($log)==='log contents' && file_get_contents($temp)==='stale temporary file' &&
        $wpdb->get_var("SELECT COUNT(*) FROM $wpdb->posts")===$before && !get_post($ids[0]),'No file rotation, deletion or restoration during overview');
} finally {
    file_put_contents($file,$original);
    unlink($log);
    unlink($temp);
}
$s=overview_steps($j,$j->start([],false,true),'ready');
$h=$j->response($s,true)['info']['overview']['history'];
overview_assert(!$h['failed'] && $h['healthy']===$h['archives'] && $h['healthy']>0,'Verified all live archives after repair');
$s=overview_steps($j,$j->run($id,'restore',['only'=>'all']),'done');
overview_assert($s['restored']===2,'Manual recovery still works');
$s=$j->start([],false,true);
overview_assert($j->run($s['job_id'],'cancel')['phase']==='cancelled','Full scan can be cancelled');
$s=$j->start([],true,true);
overview_assert(!$s['allAreas'],'Scheduled reports remain database only');
$j->run($s['job_id'],'cancel');
