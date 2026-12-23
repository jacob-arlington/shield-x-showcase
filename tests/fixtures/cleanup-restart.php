<?php
use ShieldX\Maintenance\DatabaseCleanup;
use ShieldX\Maintenance\ScheduledBackupRunner;
use ShieldX\Maintenance\ScheduledBackupSettings;
use ShieldX\Maintenance\DatabaseBackupManager;
use ShieldX\Storage\FileStorage;

if (!defined('SHIELDX_CLEANUP_TEST') || !defined('SHIELDX_TEST_STAGE') || wp_get_environment_type() !== 'local' ||
    get_option('blogname') !== 'Cleanup' || home_url() !== 'http://localhost:18960') {
    throw new RuntimeException('Disposable restart fixture only');
}
function reliability_assert($ok,$title) {
    if (!$ok) throw new RuntimeException($title);
    echo "PASS $title\n";
}
function reliability_deny($fn,$reason) {
    try { $fn(); } catch (Throwable $e) {
        reliability_assert($e->getMessage()===$reason,'Rejected with '.$reason);
        return;
    }
    throw new RuntimeException("Expected $reason");
}
function reliability_drive($j,$s,$until) {
    for ($i=0;$i<100 && $s['phase']!==$until;$i++) {
        $s=$j->run($s['job_id'],'step');
    }
    reliability_assert($s['phase']===$until,$until);
    return $s;
}
global $wpdb;
$stage=SHIELDX_TEST_STAGE;
$state=get_option('sx_local_restart',[]);
$id=$state['id']??'';
$path=FileStorage::fromWordPress()->baseDir().'/jobs-v2/cleanup/'.hash('sha256',$id);
if ($stage==='contender') {
    wp_set_current_user($state['admin']);
    reliability_deny(static function(){new DatabaseCleanup();},'busy');
    $runner=new ScheduledBackupRunner(DatabaseBackupManager::fromWordPress(),new ScheduledBackupSettings());
    $attempt=$runner->run(true);
    reliability_assert($attempt['status']==='failed' && strpos($attempt['error'],'busy')!==false,'Scheduled backup deferred during exclusive write');
    return;
}
$j=new DatabaseCleanup();
if ($stage==='setup') {
    $admin=wp_insert_user(['user_login'=>'second'.wp_rand(),'user_pass'=>wp_generate_password(28),'role'=>'administrator']);
    $parent=wp_insert_post(['post_type'=>'page','post_title'=>'Editor restart test','post_status'=>'publish']);
    $ids=[];
    for ($n=0;$n<42;$n++) {
        $rid=wp_insert_post(['post_type'=>'revision','post_parent'=>$parent,'post_status'=>'inherit','post_content'=>'v'.$n,
            'post_date'=>'2021-01-01 00:00:00','post_date_gmt'=>'2021-01-01 00:00:00','post_name'=>$parent.'-revision-v1']);
        add_metadata('post',$rid,'history',['index'=>$n]);
        $ids[]=$rid;
    }
    $s=$j->start([]);
    $id=$s['job_id'];
    update_option('sx_local_restart',compact('id','ids','admin','parent'),false);
    reliability_deny(static function() use($id,$j){$j->run($id,'reset',['confirmation'=>$id]);},'busy');
    reliability_drive($j,$s,'ready');
    $s=$j->run($id,'preview',['pages'=>[$parent]]);
    $d=$j->run($id,'details',$s);
    reliability_assert(count($d['details'])===32 && $d['details'][0]['title']==='Editor restart test' && $d['details'][0]['date'] &&
        $s['capacity']['estimate']>1048576 && !$s['capacity']['low'],'Detailed preview and private capacity');
    wp_set_current_user($admin);
    reliability_deny(static function() use($id,$j,$s){$j->run($id,'confirm',$s);},'permission');
    wp_set_current_user(1);
    reliability_drive($j,$j->run($id,'confirm',$s),'delete');
} elseif ($stage==='delete' || $stage==='restore') {
    reliability_assert($j->run($id,'view')['phase']===$stage,'Ready for restart');
    add_filter('query',static function($sql)use($stage){
        static $committed=0;
        if ($committed===3) {
            file_put_contents(WP_CONTENT_DIR.'/committed-'.$stage,'3');
            sleep(120);
            exit(88);
        }
        if ($sql==='COMMIT') $committed++;
        return $sql;
    });
    $j->run($id,'step');
    throw new RuntimeException('Missed interruption');
} elseif ($stage==='recover') {
    $s=$j->run($id,'view');
    reliability_assert($s['removed']===3 && $s['reconciled']===3,'Recovered three committed deletions');
    $s=reliability_drive($j,$s,'done');
    reliability_assert($s['removed']===32 && $s['results']===['completed'=>32],'No replayed deletions');
    reliability_assert($j->run($id,'health')['health']==='healthy','Verified healthy archive');
    $packet=$path.'/packet-1';
    $bytes=file_get_contents($packet);
    unlink($packet);
    reliability_assert($j->run($id,'health')['health']==='missing','Missing packet detected');
    file_put_contents($packet,substr($bytes,0,-16));
    reliability_assert($j->run($id,'health')['health']==='archive','Corrupt packet detected');
    $j->run($id,'restore',['only'=>'all']);
    reliability_deny(static function()use($j,$id){$j->run($id,'step');},'archive');
    reliability_assert(!get_post($state['ids'][0]),'Damaged final packet blocked first restore');
    $j->run($id,'cancel');
    file_put_contents($packet,$bytes);
    $salt=static function($value){return $value.'-rotated';};
    add_filter('salt',$salt);
    reliability_assert($j->run($id,'health')['health']==='key','Salt rotation identified');
    remove_filter('salt',$salt);
    reliability_assert($j->run($id,'health')['health']==='healthy','Original key validates');
    reliability_drive($j,$j->run($id,'restore',['only'=>'all']),'restore');
} elseif ($stage==='finish') {
    $s=$j->run($id,'view');
    reliability_assert($s['restored']===3 && $s['reconciled']===6,'Recovered three committed restores');
    $s=reliability_drive($j,$s,'done');
    reliability_assert($s['restored']===32 && $s['results']===['completed'=>32],'Restore counted once');
    foreach ($state['ids'] as $n=>$rid) {
        if (get_post($rid)->post_content!=='v'.$n || get_post_meta($rid,'history',true)!==['index'=>$n]) {
            throw new RuntimeException('Incorrect history');
        }
    }
    echo "PASS Exact history after both container restarts\n";
    $s=$j->start([]);
    $id=$s['job_id'];
    $j->run($id,'pause');
    reliability_assert($j->run($id,'reset',['confirmation'=>$id])['phase']==='cancelled','Readable reset');
    $s=$j->start([]);
    $id=$s['job_id'];
    $folder=FileStorage::fromWordPress()->baseDir().'/jobs-v2/cleanup/'.hash('sha256',$id);
    file_put_contents($folder.'/state.json','broken');
    reliability_deny(static function()use($j,$id){$j->run($id,'reset');},'session');
    $q=$j->run($id,'reset',['confirmation'=>$id]);
    reliability_assert($q['phase']==='quarantined' && file_get_contents($folder.'/state.json')==='broken','Isolated unreadable job without erasing files');
    reliability_deny(static function()use($j,$id){$j->run($id,'step');},'session');
    $s=$j->start([]);
    $j->run($s['job_id'],'cancel');
    echo "PASS New job accepted\n";
} else {
    throw new RuntimeException('Unknown stage');
}
