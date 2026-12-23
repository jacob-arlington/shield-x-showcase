<?php

wp_set_current_user(1);

$request = new WP_REST_Request('GET', '/shield-x/v2/status');
$response = rest_do_request($request);

echo wp_json_encode($response->get_data());
