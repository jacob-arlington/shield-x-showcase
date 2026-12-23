<?php
use ShieldX\Maintenance\DatabaseCleanup;

if (!defined('SHIELDX_CLEANUP_TEST') || wp_get_environment_type() !== 'local' || get_option('blogname') !== 'Cleanup') {
    throw new RuntimeException('Wrong site.');
}
global $wpdb;
$parent = wp_insert_post(['post_title'=>'Cleanup load fixture','post_type'=>'page','post_status'=>'publish']);
$prefix = 'sxload' . wp_rand() . 'x';
$now = time();
for ($page = 0; $page < 200; ++$page) {
    $rows = $posts = [];
    for ($i=1; $i<=500; $i++) {
        $n = $page * 500 + $i;
        $rows[] = "('_transient_{$prefix}{$n}','sample','off'),('_transient_timeout_{$prefix}{$n}','" . ($now - 60) . "','off')";
        if ($page < 20) {
            $posts[] = "('revision',$parent,'inherit','2020-01-01','2020-01-01','item$n','', '', '', '', '', '{$parent}-revision-v1-$n')";
        }
    }
    if (!$wpdb->query("INSERT INTO $wpdb->options (option_name, option_value,autoload) VALUES " . implode(',', $rows)) ||
        ($posts && !$wpdb->query("INSERT INTO $wpdb->posts (post_type,post_parent,post_status,post_date,post_date_gmt,post_content,post_excerpt,post_title,to_ping,pinged,post_content_filtered,post_name) VALUES " . implode(',', $posts)))) {
        throw new RuntimeException('Fixture creation failed.');
    }
}
$job = new DatabaseCleanup();
$s = $job->start([]);
$start = microtime(true);
for ($n=0; $n<300 && $s['phase']==='scan'; $n++) {
    $then = microtime(true);
    $s = $job->run($s['job_id'], 'step');
    echo json_encode([$s['phase'],$s['checked'],round(microtime(true)-$then,2), memory_get_peak_usage(true)]).PHP_EOL;
}
echo json_encode([$s['stats'],microtime(true)-$start]).PHP_EOL;
if ($s['stats']['transients']['count']<100000 || $s['stats']['wordpress']['count']<9990) {
    throw new RuntimeException('Load scan incomplete');
}
$wpdb->query("DELETE FROM $wpdb->options WHERE option_name LIKE '" . $wpdb->esc_like('_transient_' . $prefix) . "%' OR option_name LIKE '" . $wpdb->esc_like('_transient_timeout_' . $prefix) . "%'");
$wpdb->query($wpdb->prepare("DELETE FROM $wpdb->posts WHERE post_parent=%d AND post_type='revision'", $parent));
wp_delete_post($parent,true);
echo "Load complete\n";
