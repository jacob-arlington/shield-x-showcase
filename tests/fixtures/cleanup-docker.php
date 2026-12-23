<?php
use ShieldX\Maintenance\DatabaseCleanup;
use ShieldX\Maintenance\CleanupVault;
use ShieldX\Maintenance\CleanupInventory;

if (wp_get_environment_type() !== 'local' || get_option('blogname') !== 'Cleanup' || !defined('SHIELDX_CLEANUP_TEST')) {
    throw new RuntimeException('Use the isolated cleanup Docker fixture.');
}
function cleanup_check($condition, $message) {
    if (!$condition) {
        throw new RuntimeException($message);
    }
    echo "PASS $message\n";
}
function cleanup_drive($job, $s, $until = []) {
    for ($n = 0; $n < 1000 && !in_array($s['phase'], array_merge(['done','ready','cancelled'], $until), true); $n++) {
        $s = $job->run($s['job_id'], 'step');
        if ($s['paused']) {
            throw new RuntimeException('paused');
        }
    }
    return $s;
}
function cleanup_fixture($type, $builder = false) {
    $parent = wp_insert_post(['post_title'=>'Cleanup layout ' . wp_generate_uuid4(), 'post_type'=>$type,'post_status'=>'publish',
        'post_content'=>$builder ? 'Elementor' : '<!-- wp:paragraph --><p>Test</p><!-- /wp:paragraph -->']);
    if ($builder) {
        update_post_meta($parent, '_elementor_edit_mode', 'builder');
        update_post_meta($parent, '_elementor_data', '[{"id":"123abc","elType":"section","elements":[]}]');
        update_post_meta($parent, '_elementor_page_settings', ['color'=>'blue']);
    }
    $ids = [];
    for ($n=0; $n<14; $n++) {
        $date = gmdate('Y-m-d H:i:s', time() - (90-$n)*86400);
        $id = wp_insert_post(['post_title'=>'Old ' . $n, 'post_type'=>'revision','post_parent'=>$parent,'post_status'=>'inherit',
            'post_name'=>$parent . '-revision-v1','post_date'=>$date,'post_date_gmt'=>$date,'post_content'=>"old $n"]);
        add_metadata('post', $id, $builder ? '_elementor_data' : 'history_test', ['version'=>$n,'value'=>"abc\né"]);
        $ids[] = $id;
    }
    $auto = wp_insert_post(['post_type'=>'revision','post_parent'=>$parent,'post_status'=>'inherit',
        'post_name'=>$parent . '-autosave-v1','post_date'=>$date,'post_date_gmt'=>$date,'post_content'=>'autosave']);
    return [$parent,$ids,$auto];
}
global $wpdb;
$job = new DatabaseCleanup();
[$parent, $ids, $auto] = cleanup_fixture('page', true);
[$post, $postIds] = cleanup_fixture('post');
[$template, $protected] = cleanup_fixture('elementor_library', true);
$comments = [];
foreach (['spam','trash','spam','spam'] as $n => $status) {
    $cid = wp_insert_comment(['comment_post_ID'=>$post, 'comment_content'=>'test ' . $n, 'comment_approved'=>$status]);
    if ($n !== 2) {
        add_comment_meta($cid, '_wp_trash_meta_time', time() - 45 * DAY_IN_SECONDS);
    }
    $comments[] = $cid;
}
wp_insert_comment(['comment_post_ID'=>$post,'comment_parent'=>$comments[3],'comment_content'=>'reply']);
$t = 'cleanup_test_' . wp_rand();
set_transient($t, 'expired', 1800);
update_option('_transient_timeout_' . $t, time()-1);
set_transient($t . '_live','keep',1800);
$s = $job->start([]);
$id = $s['job_id'];
$s = $job->run($id,'pause');
cleanup_check($s['paused'], 'Pause persisted');
$s = cleanup_drive($job, $job->run($id,'resume'));
$report = $job->response($s, true);
$pages = array_column($report['pages'],null,'id');
cleanup_check($pages[$parent]['eligible'] >= 4 && $pages[$template]['eligible'] === 0,'Elementor and template retention');
cleanup_check($s['stats']['trash']['count'] && $s['stats']['spam']['count'], 'Comment eligibility');
$before = static function () use ($wpdb,$ids,$comments,$parent) {
    return [
        $wpdb->get_results("SELECT * FROM $wpdb->posts WHERE ID IN ($ids[0],$parent)",ARRAY_A),
        $wpdb->get_results("SELECT * FROM $wpdb->postmeta WHERE post_id IN ($ids[0],$parent) ORDER BY meta_id",ARRAY_A),
        $wpdb->get_results("SELECT * FROM $wpdb->comments WHERE comment_ID=$comments[0]",ARRAY_A),
        $wpdb->get_results("SELECT * FROM $wpdb->commentmeta WHERE comment_id=$comments[0] ORDER BY meta_id",ARRAY_A),
    ];
};
$original = $before();
$s = $job->run($id,'preview',['pages'=>[$parent],'groups'=>['spam','trash','transients']]);
cleanup_check($original === $before(), 'Preview makes no content changes');
add_metadata('post',$ids[1],'changed','after preview');
$s = $job->run($id,'confirm',['confirmation'=>$s['confirmation']]);
$s = cleanup_drive($job,$s,['delete']);
cleanup_check($original === $before() && $s['verified'] > 0,'All archives verified before mutation');
$s = cleanup_drive($job,$s);
cleanup_check(!get_post($ids[0]) && !get_comment($comments[0]) && !get_comment($comments[1]),'Approved deletions');
cleanup_check(get_post($ids[1]) && get_post($auto) && get_post($postIds[0]) && get_post($protected[0]) &&
    get_comment($comments[2]) && get_comment($comments[3]) && get_post_meta($parent,'_elementor_data',true), 'Changed, excluded, reply, autosave and live content protected');
cleanup_check(get_option('_transient_' . $t) === false && get_transient($t . '_live') === 'keep','Expired pairs only');
$summary = $s['cleanupReport'];
cleanup_check(array_sum(array_column($summary['groups'],'bytes')) === $summary['bytes'] &&
    array_sum(array_column($summary['groups'],'removed')) === $s['removed'] &&
    $summary['groups']['elementor']['removed'] < $summary['groups']['elementor']['selected'] &&
    $summary['groups']['elementor']['bytes'] < $summary['groups']['elementor']['estimate'],
    'Per-category comparison counts only verified removals');
cleanup_check(DatabaseCleanup::history()[$id]['pendingRecovery'] === $s['removed'] - $summary['transients'],
    'Pending recovery omits skipped records and transients');
cleanup_check($summary['before'] > 0 && $summary['after'] > 0 && $summary['ended'] >= $s['scannedAt'] &&
    $summary['transients'] === $s['selection']['transients']['count'] &&
    $summary['selected'] > $s['removed'] && $summary['bytes'] > 0 &&
    $summary['bytes'] < array_sum(array_column($s['selection'],'bytes')), 'Measured allocation and removed bytes exclude skipped changes');
foreach ($s['outcomes'] as $key=>$outcome) {
    if ($outcome === 'completed') {
        break;
    }
}
$s = cleanup_drive($job,$job->run($id,'restore',['only'=>$key]));
cleanup_check($s['restored'] === 1, 'Individual restore');
cleanup_check(DatabaseCleanup::history()[$id]['pendingRecovery'] === $s['removed'] - $summary['transients'] - 1,
    'Individual recovery reduces outstanding records');
$s = cleanup_drive($job,$job->run($id,'restore',['only'=>'all']));
cleanup_check($before() === $original, 'Exact revision, comment and metadata restoration');
cleanup_check($summary === $s['cleanupReport'] && DatabaseCleanup::history()[$id]['cleanupReport'] === $summary, 'Cleanup measurements preserved through restoration');
set_transient($t . '_again', 'expired', 60);
update_option('_transient_timeout_' . $t . '_again', time()-1);
$s = cleanup_drive($job, $job->start([]));
$id = $s['job_id'];
$s = $job->run($id,'preview',['groups'=>['transients']]);
$s = cleanup_drive($job,$job->run($id,'confirm',['confirmation'=>$s['confirmation']]));
cleanup_check($s['removed'] > 0 && !$s['archived'] && $s['cleanupReport']['transients'] === $s['removed'] &&
    $s['cleanupReport']['bytes'] === $s['selection']['transients']['bytes'], 'Transient-only cleanup has accurate logical bytes and no recovery archive');
$s = cleanup_drive($job, $job->start([]));
$id = $s['job_id'];
$s = $job->run($id,'preview',['pages'=>[$post]]);
$old = $s['confirmation'];
$details = $job->run($id,'details',['confirmation'=>$old,'part'=>$s['detailNext']])['details'];
$first = $details[0];
$s = $job->run($id,'refine',['confirmation'=>$old,'only'=>'clear']);
$reject = static function ($action,$args,$reason) use ($job,$id) {
    try {
        $job->run($id,$action,$args);
    } catch (RuntimeException $ex) {
        cleanup_check($ex->getMessage()===$reason, 'Rejected ' . $action . ' with ' . $reason);
        return;
    }
    throw new RuntimeException('Unexpected acceptance of ' . $action);
};
$reject('confirm',['confirmation'=>$old],'session');
$reject('confirm',['confirmation'=>$s['confirmation']],'empty');
$reject('refine',['confirmation'=>$s['confirmation'],'only'=>'999999-0'],'session');
$reject('refine',['confirmation'=>$s['confirmation'],'only'=>'00-0'],'session');
$s = $job->run($id,'refine',['confirmation'=>$s['confirmation'],'only'=>$first['key']]);
cleanup_check($s['selection']===['wordpress'=>['count'=>1,'bytes'=>$first['bytes']]], 'Single-record preview totals use the verified packet');
$s = cleanup_drive($job, $job->run($id,'confirm',['confirmation'=>$s['confirmation']]));
cleanup_check($s['removed']===1 && $s['archived']===1 && !get_post($first['id']) && get_post($details[1]['id']), 'Only the checked record was removed');
$s = cleanup_drive($job, $job->run($id,'restore',['only'=>'all']));
cleanup_check($s['restored']===1 && get_post($first['id']), 'Individual selection restored by original ID');
$rejectStale = cleanup_drive($job, $job->start([]));
$id = $rejectStale['job_id'];
update_option(DatabaseCleanup::RULES,CleanupInventory::policy(['exclude'=>[$post]]),false);
try {
    $job->run($id,'preview',['pages'=>[$post]]);
    throw new RuntimeException('Outdated exclusions were accepted');
} catch (RuntimeException $ex) {
    cleanup_check($ex->getMessage()==='stale','Changed exclusions block stale previews');
} finally {
    update_option(DatabaseCleanup::RULES,CleanupInventory::policy([]),false);
}
echo "Complete\n";
