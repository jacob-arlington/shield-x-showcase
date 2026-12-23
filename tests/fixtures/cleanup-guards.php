<?php
use ShieldX\Maintenance\DatabaseCleanup;
use ShieldX\Maintenance\CleanupReports;
use ShieldX\Maintenance\CleanupVault;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Storage\FileStorage;
if (!defined('SHIELDX_CLEANUP_TEST') || wp_get_environment_type() !== 'local' || get_option('blogname') !== 'Cleanup') {
    throw new RuntimeException('Isolated Docker site required');
}
function guard_assert($pass,$message) {
    if (!$pass) throw new RuntimeException($message);
    echo "PASS $message\n";
}
function rejection($call,$reason) {
    try { $call(); } catch (Throwable $e) {
        guard_assert($e->getMessage()===$reason,$reason);
        return;
    }
    throw new RuntimeException('Expected rejection: '.$reason);
}
function guarded_step($job,$s,$phase) {
    for ($i=0;$i<200 && $s['phase']!==$phase;$i++) {
        $s=$job->run($s['job_id'],'step');
    }
    guard_assert($s['phase']===$phase,$phase);
    return $s;
}
global $wpdb;
$storage=FileStorage::fromWordPress();
$job=new DatabaseCleanup();
rejection(static function(){new DatabaseCleanup();},'busy');
$backup=DatabaseBackupManager::fromWordPress()->startProgressiveBackup([$wpdb->posts]);
guard_assert(empty($backup['ok']) && strpos($backup['message'],'busy')!==false,'Backup cannot overlap cleanup');
$parent=wp_insert_post(['post_title'=>'Protected page','post_status'=>'publish','post_type'=>'page']);
for ($i=0;$i<32;$i++) {
    $ids[]=wp_insert_post(['post_type'=>'revision','post_parent'=>$parent,'post_status'=>'inherit','post_title'=>'Old account '.$i,
        'post_date'=>'2022-01-01 00:00:00','post_date_gmt'=>'2022-01-01 00:00:00','post_name'=>$parent.'-revision-v1']);
}
$start=$job->start(['keep'=>1]);
$id=$start['job_id'];
rejection(static function()use($job){$job->start([]);},'busy');
$s=guarded_step($job,$start,'ready');
rejection(static function()use($job,$id){$job->run($id,'confirm',['confirmation'=>'invalid']);},'session');
wp_set_current_user(0);
rejection(static function()use($job,$id){$job->run($id,'preview',['groups'=>['wordpress']]);},'permission');
wp_set_current_user(1);
$s=$job->run($id,'preview',['pages'=>[$parent]]);
$s=$job->run($id,'confirm',['confirmation'=>$s['confirmation']]);
$s=guarded_step($job,$s,'verify');
$folder=$storage->baseDir().'/jobs-v2/cleanup/'.hash('sha256',$id);
$path=$folder.'/packet-0';
$blob=file_get_contents($path);
guard_assert(strpos($blob,'enc:v3:')===0 && strpos($blob,'Old account')===false,'No plaintext record');
file_put_contents($path,substr($blob,0,-12));
rejection(static function() use($job,$id){$job->run($id,'step');},'archive');
guard_assert(get_post($ids[0]) && get_post($ids[29]),'No mutation on corruption');
file_put_contents($path,$blob);
$s=guarded_step($job,$job->run($id,'resume'),'delete');
$filter=static function($sql)use($wpdb) {
    return strpos($sql,"DELETE FROM `{$wpdb->posts}`") === 0 ? 'SELECT * FROM missing_cleanup_test_table' : $sql;
};
$previous=$wpdb->suppress_errors();
add_filter('query',$filter);
rejection(static function() use($job,$id){$job->run($id,'step');},'delete');
remove_filter('query',$filter);
$wpdb->suppress_errors($previous);
guard_assert(get_post($ids[0]),'Rollback after database failure');
$s=$job->run($id,'resume');
$s=$job->run($id,'step');
guard_assert($s['removed']>0 && $s['removed']<=25,'Bounded deletion');
unset($job);
$job=new DatabaseCleanup();
$s=$job->run($id,'cancel');
guard_assert($s['phase']==='cancelled' && $s['expires']>time(),'Cancellation preserves recovery');
$collision=wp_insert_post(['import_id'=>$ids[0],'post_type'=>'page','post_title'=>'Newer record','post_status'=>'publish']);
guard_assert($collision===$ids[0],'Conflicting ID fixture');
$s=guarded_step($job,$job->run($id,'restore',['only'=>'all']),'done');
guard_assert(!empty($s['results']['conflict']) && get_post($collision)->post_title==='Newer record','Conflicts never overwritten');
unset($job);
$vault=new CleanupVault();
$s=$vault->read($id);
$s['expires']=time()-1;
$vault->save($s);
unset($vault);
$index=DatabaseCleanup::history();
$index[$id]['expires']=time()-1;
update_option(DatabaseCleanup::INDEX,$index,false);
$job=new DatabaseCleanup();
rejection(static function() use($job,$id){$job->run($id,'restore',['only'=>'all']);},'expired');
$job->purge();
guard_assert(!file_exists($path) && !isset(DatabaseCleanup::history()[$id]),'Archive expiration');
unset($job);
foreach (['weekly','monthly'] as $cadence) {
    CleanupReports::configure($cadence,false);
    $config=CleanupReports::settings();
    guard_assert($config['due']>time(),$cadence.' scheduled');
    $config['due']=1;
    update_option(CleanupReports::OPTION,$config,false);
    $before=$wpdb->get_var("SELECT COUNT(*) FROM $wpdb->posts");
    wp_set_current_user(0);
    CleanupReports::tick();
    wp_set_current_user(1);
    $index=DatabaseCleanup::history();
    $report=end($index);
    guard_assert($report['scheduled'] && $report['phase']==='ready' && $before===$wpdb->get_var("SELECT COUNT(*) FROM $wpdb->posts"),'Report only');
    $job=new DatabaseCleanup();
    rejection(static function() use($job,$report){$job->run($report['job_id'],'preview',['groups'=>['wordpress']]);},'permission');
    unset($job);
}
$config = CleanupReports::settings();
$config['due'] = 1;
update_option(CleanupReports::OPTION, $config, false);
$failScan = static function ($sql) {
    if (strpos($sql, 'SELECT r.ID,r.post_parent') !== false) {
        throw new RuntimeException('database');
    }
    return $sql;
};
wp_set_current_user(0);
add_filter('query', $failScan);
try {
    CleanupReports::tick();
} finally {
    remove_filter('query', $failScan);
}
$failedId = CleanupReports::settings()['job'];
guard_assert(!empty(DatabaseCleanup::history()[$failedId]['paused']), 'Report failure checkpointed');
CleanupReports::tick();
guard_assert(DatabaseCleanup::history()[$failedId]['phase'] === 'cancelled' && !CleanupReports::settings()['job'],
    'Maintenance releases failed report before clearing its reference');
// Older versions removed the reference and advanced the next report date.
$config = CleanupReports::settings();
$config['due'] = 1;
update_option(CleanupReports::OPTION, $config, false);
add_filter('query', $failScan);
try {
    CleanupReports::tick();
} finally {
    remove_filter('query', $failScan);
}
$lostId = CleanupReports::settings()['job'];
guard_assert(!empty(DatabaseCleanup::history()[$lostId]['paused']), 'Legacy paused report created');
$config['job'] = '';
$config['due'] = time() + 86400;
update_option(CleanupReports::OPTION, $config, false);
CleanupReports::tick();
guard_assert(DatabaseCleanup::history()[$lostId]['phase'] === 'cancelled'
    && CleanupReports::settings()['due'] === $config['due'], 'Orphan released without advancing the schedule');
$orphan = (new DatabaseCleanup())->start(DatabaseCleanup::policy(), true);
CleanupReports::tick();
guard_assert(DatabaseCleanup::history()[$orphan['job_id']]['phase'] === 'cancelled', 'Unreferenced active report released');
$config['due'] = 1;
update_option(CleanupReports::OPTION, $config, false);
$rejectReference = static function ($new, $old) { return !empty($new['job']) ? $old : $new; };
add_filter('pre_update_option_' . CleanupReports::OPTION, $rejectReference, 10, 2);
try {
    CleanupReports::tick();
} finally {
    remove_filter('pre_update_option_' . CleanupReports::OPTION, $rejectReference);
}
$afterRefusal = DatabaseCleanup::history();
$latest = end($afterRefusal);
guard_assert($latest['scheduled'] && $latest['phase'] === 'cancelled' && !$latest['paused']
    && CleanupReports::settings()['job'] === '', 'Failed report registration released its scan');
wp_set_current_user(1);
$job = new DatabaseCleanup();
$manual = $job->start([]);
guard_assert($manual['phase'] === 'scan', 'Manual scan available after failed report');
$job->run($manual['job_id'], 'cancel');
unset($job);
CleanupReports::configure('off',false);
echo "Complete\n";
