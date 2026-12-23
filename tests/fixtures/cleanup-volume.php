<?php
use ShieldX\Maintenance\DatabaseCleanup;

if (!defined('SHIELDX_CLEANUP_TEST') || wp_get_environment_type() !== 'local' || get_option('blogname') !== 'Cleanup' || wp_using_ext_object_cache()) {
    throw new RuntimeException('Wrong site.');
}
global $wpdb;
function volume_check($ok, $label) {
    if (!$ok) {
        throw new RuntimeException($label);
    }
    echo "PASS $label\n";
}
function volume_drive($job, $s) {
    $start = microtime(true);
    $max = 0;
    for ($n=0; $n<12000 && !in_array($s['phase'],['ready','done'],true); ++$n) {
        $before = microtime(true);
        $prev = $s;
        $s = $job->run($s['job_id'], 'step');
        $max = max($max,microtime(true)-$before);
        if ($s['paused'] || $s['removed']-$prev['removed']>25 || $s['restored']-$prev['restored']>25) {
            throw new RuntimeException('Batch limit');
        }
        if (defined('SHIELDX_VOLUME_CHUNKS') && $n===99 && $s['archived'] && in_array($s['phase'],['delete','restore'],true)) {
            echo "Restart PHP for next chunk ".$s['phase']." ".$s['removed']." ".$s['restored']." ".memory_get_peak_usage(true)."\n";
            exit(75);
        }
        if ($n%200===0 || $s['phase']!==$prev['phase']) {
            echo json_encode([$n,$s['phase'],$s['checked'],$s['removed'],$s['restored'],round(microtime(true)-$start,2),round($max,3),memory_get_peak_usage(true)]).PHP_EOL;
        }
    }
    volume_check($n<12000,'Completed bounded batches');
    return $s;
}
function volume_digest($parents) {
    global $wpdb;
    $hash=hash_init('sha256');
    foreach ($parents as $parent) {
        hash_update($hash,serialize($wpdb->get_results("SELECT p.*,m.* FROM $wpdb->posts p LEFT JOIN $wpdb->postmeta m ON m.post_id=p.ID WHERE p.post_parent=$parent AND p.post_type='revision' ORDER BY p.ID,m.meta_id",ARRAY_A)));
    }
    return hash_final($hash);
}
$j = new DatabaseCleanup();
$pending = defined('SHIELDX_VOLUME_CHUNKS') ? get_option('sx_fixture_volume') : false;
if (!$pending) {
    $parents = [];
    for ($i=0;$i<100;$i++) {
        $parent = wp_insert_post(['post_title'=>'Volume '.$i,'post_type'=>'page','post_status'=>'publish']);
        $parents[] = $parent;
        $rows = [];
        for ($n=0;$n<110;$n++) {
            $rows[] = "('revision',$parent,'inherit','2020-01-01','2020-01-01','item$n','', '', '', '', '', '{$parent}-revision-v1-$n')";
        }
        if (110 !== $wpdb->query("INSERT INTO $wpdb->posts (post_type,post_parent,post_status,post_date,post_date_gmt,post_content,post_excerpt,post_title,to_ping,pinged,post_content_filtered,post_name) VALUES " . implode(',', $rows))) {
            throw new RuntimeException('Revisions');
        }
        $wpdb->query("INSERT INTO $wpdb->postmeta(post_id,meta_key,meta_value) SELECT ID,'volume_meta',CONCAT('row',ID) FROM $wpdb->posts WHERE post_parent=$parent AND post_type='revision'");
    }
    $before = volume_digest($parents);
    $s = volume_drive($j,$j->start([]));
    $id = $s['job_id'];
    $s = $j->run($id,'preview',['pages'=>$parents]);
    volume_check(array_sum(array_column($s['selection'],'count'))===10000,'10,000 eligible revisions');
    $s=$j->run($id,'confirm',$s);
    if (defined('SHIELDX_VOLUME_CHUNKS')) {
        update_option('sx_fixture_volume',compact('id','parents','before'),false);
    }
} else {
    ['id'=>$id,'parents'=>$parents,'before'=>$before]=$pending;
    $s=$j->run($id,'view');
}
if (!in_array($s['phase'],['checking','restore'],true)) {
    $s=volume_drive($j,$s);
    volume_check($s['removed']===10000 && (int)$wpdb->get_var("SELECT COUNT(*) FROM (SELECT post_parent FROM $wpdb->posts WHERE post_type='revision' AND post_parent IN (".implode(',',$parents).") GROUP BY post_parent HAVING COUNT(*)=10) retained")===100,'10 retained per page');
    $s=$j->run($id,'restore',['only'=>'all']);
}
$s=volume_drive($j,$s);
volume_check($s['restored']===10000 && $before===volume_digest($parents),'10,000 exact restored revisions and meta');
if (defined('SHIELDX_VOLUME_CHUNKS')) {
    delete_option('sx_fixture_volume');
}
$prefix = 'sxvolume' . wp_rand() . 'x';
for ($i=0;$i<200;$i++) {
    $rows=[];
    for ($n=1;$n<=500;$n++) {
        $key=$prefix.($i*500+$n);
        $rows[]="('_transient_{$key}','sample','off'),('_transient_timeout_{$key}','".(time()-600)."','off')";
    }
    if (1000!==$wpdb->query("INSERT INTO $wpdb->options (option_name,option_value,autoload) VALUES ".implode(',',$rows))) {
        throw new RuntimeException('Transients');
    }
}
$s = volume_drive($j,$j->start([]));
$id = $s['job_id'];
$s = $j->run($id,'preview',['groups'=>['transients']]);
volume_check($s['selection']['transients']['count']>=100000,'100,000 expired transient pairs');
$s = volume_drive($j,$j->run($id,'confirm',$s));
volume_check($s['removed']>=100000 && !$s['archived'] && !$wpdb->get_var("SELECT COUNT(*) FROM $wpdb->options WHERE option_name LIKE '%$prefix%'"),'100,000 pairs deleted without archive');
echo "Volume complete\n";
