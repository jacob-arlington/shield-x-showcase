<?php
use ShieldX\Maintenance\DatabaseCleanup;
use ShieldX\Maintenance\CleanupInventory;

if (!defined('SHIELDX_CLEANUP_TEST') || wp_get_environment_type() !== 'local' || get_option('blogname') !== 'Cleanup') {
    throw new RuntimeException('Isolated Docker site required');
}
global $wpdb;
$policy = DatabaseCleanup::policy();
$story = wp_insert_post(['post_type'=>'post','post_status'=>'publish','post_title'=>'Classic article','post_content'=>'Current edition']);
$revision = static function ($age) use ($story) {
    $date = gmdate('Y-m-d H:i:s',time()-$age*86400);
    return wp_insert_post(['post_type'=>'revision','post_status'=>'inherit','post_parent'=>$story,'post_name'=>$story.'-revision-v1',
        'post_title'=>'Archived '.$age,'post_content'=>'Classic article','post_date'=>$date,'post_date_gmt'=>$date]);
};
$old=$revision(31);
$young=$revision(12);
$latest=$revision(2);
$inv=new CleanupInventory();
$inspect=static function ($id,$exclude=[]) use ($inv) {
    return $inv->page('revisions',$id,CleanupInventory::policy(['keep'=>1,'days'=>30,'exclude'=>$exclude]),time(),true)[0]['reason'];
};
if ($inspect($old)!=='' || $inspect($old,[$story])!=='excluded' || $inspect($young)!=='retained' || $inspect($latest)!=='retained') {
    throw new RuntimeException('Retention');
}
echo "PASS classic editor, per-page exclusions and both retention thresholds\n";
$key='sxretain_'.wp_rand();
set_transient($key, 'expired', 3600);
update_option('_transient_timeout_'.$key,time()-60);
set_site_transient($key,'site',3600);
update_option('_site_transient_timeout_'.$key,time()-60);
set_transient($key.'_permanent','permanent');
add_option('_transient_timeout_'.$key.'_missing',time()-60,'',false);
add_option('_transient_timeout_'.$key.'_ambiguous','12 old','',false);
add_option('_transient_'.$key.'_ambiguous','keep','',false);
$job=new DatabaseCleanup();
$s=$job->start($policy);
$id=$s['job_id'];
$until=static function($s,$phase)use($job,$id) {
    for ($i=0;$i<200 && $s['phase']!==$phase;$i++) $s=$job->run($id,'step');
    if ($s['phase']!==$phase) throw new RuntimeException($phase);
    return $s;
};
$s=$until($s,'ready');
$s=$job->run($id,'preview',['groups'=>['transients']]);
$s=$until($job->run($id,'confirm',['confirmation'=>$s['confirmation']]),'delete');
update_option('_transient_timeout_'.$key,time()+3600);
update_option('_transient_'.$key,'refreshed');
$s=$until($s,'done');
if (get_transient($key)!=='refreshed' || get_option('_site_transient_'.$key)!=='site' || get_transient($key.'_permanent')!=='permanent'
    || get_option('_transient_'.$key.'_ambiguous')!=='keep' || !get_option('_transient_timeout_'.$key.'_missing')
    || empty($s['results']['changed']) || $s['archived']!==0) {
    throw new RuntimeException('Transient guard');
}
echo "PASS refreshed expiration, site-wide cache, non-expiring values, malformed and unmatched pairs retained\n";
