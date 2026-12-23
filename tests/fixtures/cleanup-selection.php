<?php
use ShieldX\Maintenance\DatabaseCleanup;

if (!defined('SHIELDX_CLEANUP_TEST') || wp_get_environment_type() !== 'local' ||
    get_option('blogname') !== 'Cleanup' || wp_using_ext_object_cache()) {
    throw new RuntimeException('Disposable cleanup fixture required');
}

function selection_assert($ok, $label) {
    if (!$ok) throw new RuntimeException($label);
    echo "PASS $label\n";
}

$prefix = 'sx_pick_' . wp_rand() . '_';
for ($i = 0; $i < 205; $i++) {
    add_option('_transient_' . $prefix . $i, 'payload', '', false);
    add_option('_transient_timeout_' . $prefix . $i, time()-120, '', false);
}
$job = new DatabaseCleanup();
$s = $job->start([]);
$id = $s['job_id'];
$step = static function ($s) use ($job, $id) {
    for ($i = 0; $i < 200 && !in_array($s['phase'], ['ready','done'], true); $i++) {
        $s = $job->run($id, 'step');
    }
    return $s;
};
$s = $step($s);
$s = $job->run($id, 'preview', ['groups'=>['transients']]);
$firstPart = $s['detailNext'];
$fetch = static function ($s, $part) use ($job, $id) {
    return $job->run($id, 'details', ['confirmation'=>$s['confirmation'], 'part'=>$part]);
};
$toggle = static function ($s, $key) use ($job, $id) {
    return $job->run($id, 'refine', ['confirmation'=>$s['confirmation'], 'only'=>$key]);
};
$a = $fetch($s, $firstPart);
$b = $fetch($s, $a['detailNext']);
$c = $fetch($s, $b['detailNext']);
$one = $a['details'][0];
$two = $c['details'][0];
$count = $s['selection']['transients']['count'];
$s = $toggle($s, $one['key']);
selection_assert($s['selection']['transients']['count'] === $count-1 && !$fetch($s, $firstPart)['details'][0]['selected'], 'Unchecked row stays excluded when reopening a batch');
$s = $toggle($s, $one['key']);
selection_assert($s['selection']['transients']['count'] === $count, 'Rechecking restores the original total');
$s = $toggle($s, 'clear');
selection_assert(!$fetch($s, $a['detailNext'])['details'][0]['selected'], 'Clear reaches other batches');
$s = $toggle($s, $one['key']);
$s = $toggle($s, $two['key']);
selection_assert($s['selection']['transients'] === ['count'=>2,'bytes'=>$one['bytes']+$two['bytes']], 'Two checked records across three batches');
$s = $step($job->run($id, 'confirm', $s));
global $wpdb;
$present = static function ($row) use ($wpdb) {
    return $wpdb->get_var($wpdb->prepare("SELECT option_id FROM $wpdb->options WHERE option_id=%d", $row['id']));
};
selection_assert($s['removed'] === 2 && !$s['archived'] && !$present($one) && !$present($two) && $present($b['details'][0]), 'Only the checked pairs removed, middle batch preserved');
for ($i = 0; $i < 205; $i++) {
    delete_option('_transient_' . $prefix . $i);
    delete_option('_transient_timeout_' . $prefix . $i);
}
