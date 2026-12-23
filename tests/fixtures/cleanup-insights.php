<?php
use ShieldX\Maintenance\CleanupInsights;
use ShieldX\Maintenance\CleanupInventory;

if (!defined('SHIELDX_CLEANUP_TEST') || wp_get_environment_type()!=='local' || get_option('blogname')!=='Cleanup' || is_multisite()) {
    throw new RuntimeException('Isolated Docker site required.');
}
global $wpdb;
$seed = 1000000000 + wp_rand(1000,1000000);
$meta = $terms = [];
for ($i=1;$i<=2107;$i++) {
    $meta[]="($seed,'orphan_fixture','fixture')";
    $terms[]="($seed,".($seed+$i).")";
}
if ($wpdb->query("INSERT INTO $wpdb->postmeta(post_id,meta_key,meta_value) VALUES ".implode(',',$meta))!==2107 ||
    $wpdb->query("INSERT INTO $wpdb->term_relationships(object_id,term_taxonomy_id) VALUES ".implode(',',$terms))!==2107) {
    throw new RuntimeException('Fixture inserts failed');
}
try {
    $s=['started'=>time()];
    for ($step=0;$step<5000;$step++) {
        $info=CleanupInsights::advance(new CleanupInventory(),$s);
        if ($info) break;
        $s=json_decode(wp_json_encode($s),true);
    }
    if (!$info || $step<10) throw new RuntimeException('Cursor failed');
    $expected=[
        'postmeta'=>"SELECT COUNT(*) FROM $wpdb->postmeta m LEFT JOIN $wpdb->posts p ON m.post_id=p.ID WHERE p.ID IS NULL",
        'commentmeta'=>"SELECT COUNT(*) FROM $wpdb->commentmeta m LEFT JOIN $wpdb->comments c ON m.comment_id=c.comment_ID WHERE c.comment_ID IS NULL",
        'usermeta'=>"SELECT COUNT(*) FROM $wpdb->usermeta m LEFT JOIN $wpdb->users u ON m.user_id=u.ID WHERE u.ID IS NULL",
        'objects'=>"SELECT COUNT(*) FROM $wpdb->term_relationships r LEFT JOIN $wpdb->posts p ON r.object_id=p.ID WHERE p.ID IS NULL",
        'taxonomies'=>"SELECT COUNT(*) FROM $wpdb->term_relationships r LEFT JOIN $wpdb->term_taxonomy t ON r.term_taxonomy_id=t.term_taxonomy_id WHERE t.term_taxonomy_id IS NULL",
    ];
    foreach ($expected as $key=>$sql) {
        if ($info['counts'][$key] !== (int)$wpdb->get_var($sql)) throw new RuntimeException($key.' totals differ');
    }
    echo "PASS orphan reports match independent counts across $step steps and 2,107 links on one object\n";
    $values=function_exists('wp_autoload_values_to_autoload')?wp_autoload_values_to_autoload():['yes'];
    $slots=implode(',',array_fill(0,count($values),'%s'));
    $size=$wpdb->get_var($wpdb->prepare("SELECT SUM(OCTET_LENGTH(option_value)) FROM $wpdb->options WHERE autoload IN ($slots)",$values));
    if ($info['autoload']['bytes'] !== (int)$size || count($info['largest'])!==20) throw new RuntimeException('Autoload mismatch');
    echo "PASS autoload bytes and top 20 options\n";
} finally {
    $wpdb->query("DELETE FROM $wpdb->postmeta WHERE post_id=$seed AND meta_key='orphan_fixture'");
    $wpdb->query("DELETE FROM $wpdb->term_relationships WHERE object_id=$seed AND term_taxonomy_id BETWEEN ".($seed+1)." AND ".($seed+2107));
}
