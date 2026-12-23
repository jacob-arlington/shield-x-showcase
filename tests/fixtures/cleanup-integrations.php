<?php
use ShieldX\Maintenance\DatabaseCleanup;
use Automattic\WooCommerce\Utilities\OrderUtil;

if (!defined('SHIELDX_CLEANUP_TEST') || wp_get_environment_type() !== 'local' || get_option('blogname') !== 'Cleanup') {
    throw new RuntimeException('Isolated Docker site required');
}
function integration_assert($pass, $label) {
    if (!$pass) {
        throw new RuntimeException($label);
    }
    echo "PASS $label\n";
}
global $wpdb;
$hpos = OrderUtil::custom_orders_table_usage_is_enabled();
echo 'WordPress ' . get_bloginfo('version') . ' Elementor ' . ELEMENTOR_VERSION . ' WC ' . WC_VERSION . ' HPOS ' . (int) $hpos . PHP_EOL;
$product = new WC_Product_Simple();
$product->set_name('Cleanup integration test');
$product->set_regular_price('11.99');
$product->set_status('publish');
$product->save();
$order = wc_create_order();
$order->add_product($product, 1);
$order->calculate_totals();
$note = $order->add_order_note('Test only');
$review = wp_insert_comment(['comment_post_ID'=>$product->get_id(),'comment_type'=>'review','comment_content'=>'Test only','comment_approved'=>'spam']);
add_comment_meta($review,'_wp_trash_meta_time',time()-90*DAY_IN_SECONDS);
$action = as_schedule_single_action(time()+86400,'woocommerce_scheduled_subscription_payment',[$order->get_id()],'cleanup-test');
if (!WC()->cart) {
    wc_load_cart();
}
WC()->cart->add_to_cart($product->get_id(),1);
WC()->cart->calculate_totals();
WC()->session->set('cart',WC()->cart->get_cart_for_session());
WC()->session->save_data();
$session = WC()->session->get_customer_id();
$cart = WC()->session->get_session($session);
integration_assert(!empty($cart['cart']), 'Active cart persisted');
$doc = Elementor\Plugin::$instance->documents->create('wp-page',['post_title'=>'Kitchen design','post_status'=>'publish']);
$parent = $doc->get_main_id();
for ($i = 0; $i < 12; $i++) {
    $saved = $doc->save(['elements'=>[['id'=>'dcffa12','elType'=>'widget','widgetType'=>'heading',
        'settings'=>['title'=>'Heading '.$i],'elements'=>[]]],'settings'=>['post_status'=>'publish']]);
    if (!$saved) throw new RuntimeException('Native Elementor save');
}
$wpdb->query($wpdb->prepare("UPDATE $wpdb->posts SET post_date_gmt='2022-01-01 00:00:00',post_date='2022-01-01 00:00:00'
    WHERE post_type='revision' AND post_parent=%d", $parent));
$fetch = static function () use ($wpdb,$parent) {
    return $wpdb->get_results($wpdb->prepare("SELECT p.ID,m.meta_id,m.meta_key,m.meta_value FROM $wpdb->posts p
        LEFT JOIN $wpdb->postmeta m ON m.post_id=p.ID WHERE p.post_parent=%d AND p.post_type='revision' ORDER BY p.ID,m.meta_id",$parent), ARRAY_A);
};
$before=$fetch();
$actual=get_post_meta($parent,'_elementor_data',true);
integration_assert(strpos($actual,'Heading 11')!==false && count($before)>10,'Native document edited and revision metadata found');
$job=new DatabaseCleanup();
$s=$job->start([]);
$id=$s['job_id'];
$run=static function ($s) use ($job,$id) {
    for ($i=0; $i<200 && !in_array($s['phase'],['ready','done'],true);$i++) {
        $s=$job->run($id,'step');
    }
    return $s;
};
$s=$run($s);
$view=$job->response($s,true);
$layouts=array_column($view['info']['layouts'],null,'id');
integration_assert(isset($layouts[$parent]) && $layouts[$parent]['bytes']===strlen($actual) &&
    strpos(wp_json_encode($layouts),'dcffa12')===false,'Current layout measured without disclosing JSON');
integration_assert($view['info']['sessions']['active']>0 && $view['info']['actions']['pending']>0,'Sessions and pending actions detected');
$preview=$job->run($id,'preview',['pages'=>[$parent],'groups'=>['spam','trash']]);
$s=$run($job->run($id,'confirm',['confirmation'=>$preview['confirmation']]));
integration_assert($s['removed']>0 && count($fetch())<count($before) && get_post_meta($parent,'_elementor_data',true)===$actual,'Live Elementor document unchanged');
integration_assert((int)$wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM $wpdb->posts WHERE post_parent=%d AND post_type='revision' AND post_name NOT LIKE %s",$parent,'%autosave%'))===10,'Newest ten revisions retained');
$s=$run($job->run($id,'restore',['only'=>'all']));
integration_assert($before===$fetch(),'Native Elementor history byte exact after restore');
integration_assert(wc_get_order($order->get_id())->get_total()===$order->get_total() && get_comment($review) && get_comment($note),'Order, note and review unchanged');
integration_assert(WC()->session->get_session($session)['cart']===$cart['cart'] && ActionScheduler::store()->get_status($action)==='pending','Cart and pending payment action unchanged');
as_unschedule_action('woocommerce_scheduled_subscription_payment',[$order->get_id()],'cleanup-test');
echo "Complete\n";
