<?php

declare(strict_types=1);

use Automattic\Jetpack\Connection\Manager;
use ShieldX\Security\WafSettings;

require '/var/www/html/wp-load.php';

if (PHP_SAPI !== 'cli' || DB_NAME !== 'shieldx_cas_216' || getenv('SHIELDX_JETPACK_HTTP_FIXTURE') !== 'yes'
    || !defined('WP_HTTP_BLOCK_EXTERNAL') || !WP_HTTP_BLOCK_EXTERNAL || !defined('JETPACK__VERSION')
    || JETPACK__VERSION !== '16.4' || Jetpack_Options::get_option('blog_token') || Jetpack_Options::get_option('id')) {
    throw new RuntimeException('Use the isolated, unconnected Jetpack 16.4 test installation.');
}

$key = bin2hex(random_bytes(16));
$credential = $key . '.' . bin2hex(random_bytes(32));
$editor = get_user_by('login', 'fixture-editor');
if (!$editor || $editor->user_email !== 'editor@example.invalid' || Jetpack_Options::get_option('user_tokens')) {
    throw new RuntimeException('The isolated editor and an empty Jetpack user-token store are required.');
}
$userKey = bin2hex(random_bytes(16));
$userCredential = $userKey . '.' . bin2hex(random_bytes(32));
$saved = get_option(WafSettings::OPTION_NAME, false);
$option = 'shieldx_fixture_backup_' . bin2hex(random_bytes(8));
$value = bin2hex(random_bytes(8));
if (!add_option($option, $value, '', false)) {
    throw new RuntimeException('Could not create the isolated backup record.');
}
try {
    Jetpack_Options::update_option('id', 123456);
    Jetpack_Options::update_option('blog_token', $credential);
    Jetpack_Options::update_option('user_tokens', [$editor->ID => $userCredential . '.' . $editor->ID]);
    update_option(WafSettings::OPTION_NAME, ['mode' => 'enforce']);
    foreach (['blog', 'invalid', 'user-small', 'user-large'] as $scenario) {
        $userSigned = strpos($scenario, 'user-') === 0;
        // The invalid base64 value reaches Jetpack's real handler without installing a helper.
        $fields = ['_jetpack_is_multipart' => '1', 'helper' => str_repeat('!', $scenario === 'user-small' ? 8 : 131073)];
        $body = http_build_query($fields);
        $params = [
            'rest_route' => '/jetpack/v4/backup-helper-script', '_for' => 'jetpack',
            'token' => $userSigned ? $userKey . ':1:' . $editor->ID : $key . ':1:0',
            'nonce' => bin2hex(random_bytes(5)), 'timestamp' => time(),
            'body-hash' => (new Manager())->sha1_base64($body),
        ];
        $url = 'http://localhost/?' . http_build_query($params);
        $signature = (new Jetpack_Signature($userSigned ? $userCredential : $credential))->sign_request($params['token'], $params['timestamp'], $params['nonce'], $params['body-hash'], 'POST', $url, $body);
        if (!is_string($signature)) {
            throw new RuntimeException('Could not sign disposable HTTP request.');
        }
        $http = curl_init($url . '&signature=' . rawurlencode($scenario === 'invalid' ? 'invalid' : $signature));
        curl_setopt_array($http, [CURLOPT_POSTFIELDS => $fields, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 30]);
        $response = curl_exec($http);
        $status = curl_getinfo($http, CURLINFO_RESPONSE_CODE);
        curl_close($http);
        $json = json_decode((string) $response, true);
        $code = $json['code'] ?? '';
        if ($scenario === 'blog') {
            $ok = $code === 'invalid_args';
        } elseif ($scenario === 'user-small') {
            $ok = $status === 403 && $code === 'rest_forbidden';
        } else {
            $ok = $status === 413 && strpos((string) $response, 'SHIELD-X firewall inspection limit') !== false;
        }
        if (!$ok) {
            throw new RuntimeException(sprintf('Unexpected %s response: HTTP %d, REST code %s.', $scenario, $status, $code));
        }
        printf("PASS %s HTTP %d %s\n", $scenario, $status, $code ?: 'SHIELD-X body limit');
    }

    $params = ['rest_route' => '/jetpack/v4/options/backup', '_for' => 'jetpack', 'name' => $option,
        'token' => $key . ':1:0', 'nonce' => bin2hex(random_bytes(5)), 'timestamp' => time()];
    $url = 'http://localhost/?' . http_build_query($params);
    $signature = (new Jetpack_Signature($credential))->sign_request($params['token'], $params['timestamp'], $params['nonce'], '', 'GET', $url);
    if (!is_string($signature)) {
        throw new RuntimeException('Could not sign the read-only backup request.');
    }
    $http = curl_init($url . '&signature=' . rawurlencode($signature));
    curl_setopt_array($http, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 30]);
    $response = json_decode((string) curl_exec($http), true);
    $status = curl_getinfo($http, CURLINFO_RESPONSE_CODE);
    curl_close($http);
    $row = $response['options'][0] ?? [];
    if ($status !== 200 || ($row['option_name'] ?? null) !== $option || ($row['option_value'] ?? null) !== $value) {
        throw new RuntimeException('Jetpack did not return the expected disposable backup record.');
    }
    echo "PASS signed Jetpack backup returned the fixture record, HTTP 200.\n";
} finally {
    delete_option($option);
    Jetpack_Options::delete_option('blog_token');
    Jetpack_Options::delete_option('user_tokens');
    Jetpack_Options::delete_option('id');
    if ($saved === false) {
        delete_option(WafSettings::OPTION_NAME);
    } else {
        update_option(WafSettings::OPTION_NAME, $saved);
    }
}
