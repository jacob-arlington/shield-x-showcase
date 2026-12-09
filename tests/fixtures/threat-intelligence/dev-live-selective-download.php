<?php

use ShieldX\Security\VirtualPatchRepository;
use ShieldXThreatIntelligence\ThreatIntelligencePlugin;

if (!defined('WP_CLI') || !WP_CLI) {
    throw new RuntimeException('This fixture must run through WP-CLI.');
}
if (!class_exists(ThreatIntelligencePlugin::class)) {
    $bootstrap = WP_PLUGIN_DIR . '/xerotact-shield-x-security/addons/shieldx-threat-intelligence/addon.php';
    if (is_file($bootstrap)) {
        require_once $bootstrap;
    }
}
if (!class_exists(ThreatIntelligencePlugin::class)) {
    throw new RuntimeException('The Threat Intelligence add-on is not loaded.');
}

$repository = new VirtualPatchRepository();
$repository->purge();
delete_option('shieldx_threat_intelligence_progress');
delete_option('shieldx_threat_intelligence_lock');

$requests = [];
$plugin = new ThreatIntelligencePlugin();
$plugin->setHttpPostForTests(
    static function (string $url, array $args) use (&$requests) {
        $body = isset($args['body']) && is_array($args['body']) ? $args['body'] : [];
        $resource = (string) ($body['resource'] ?? '');
        $requests[] = $resource === 'repository'
            ? 'repository:' . (string) ($body['repository_id'] ?? '')
            : $resource;

        return wp_remote_post($url, $args);
    }
);

$result = $plugin->downloadAndApply();
$expectedRequests = [
    'catalog',
    'repository:plugin:contact-form-7',
    'repository:plugin:elementor',
    'repository:plugin:hostinger',
];
sort($requests);
sort($expectedRequests);
if (empty($result['ok'])) {
    throw new RuntimeException('The live selective update failed: ' . (string) ($result['message'] ?? 'unknown error'));
}
if ($requests !== $expectedRequests) {
    throw new RuntimeException('The live feed requests were not selective: ' . (string) wp_json_encode($requests));
}

$definitions = (new VirtualPatchRepository())->all();
$expectedDefinitions = [
    'SX-VP-3CE99B9DB02115F6',
    'SX-VP-656F6C0CEE31A12E',
    'SX-VP-FF2AFD2FF311A0BC',
];
sort($expectedDefinitions);
$installedDefinitions = array_keys($definitions);
sort($installedDefinitions);
if ($installedDefinitions !== $expectedDefinitions) {
    throw new RuntimeException('The live feed installed unexpected definitions: ' . (string) wp_json_encode($installedDefinitions));
}
foreach ($definitions as $definition) {
    if (!is_array($definition) || (string) ($definition['state'] ?? '') !== 'monitor') {
        throw new RuntimeException('A live definition was not installed in monitor mode.');
    }
}

$catalog = $repository->catalogState();
WP_CLI::log((string) wp_json_encode([
    'ok' => true,
    'endpoint' => ThreatIntelligencePlugin::DEFAULT_FEED_URL,
    'catalog_version' => (string) ($catalog['version'] ?? ''),
    'catalog_sequence' => (int) ($catalog['sequence'] ?? 0),
    'requests' => $requests,
    'installed_definitions' => $installedDefinitions,
    'states' => array_map(
        static function (array $definition): string {
            return (string) ($definition['state'] ?? '');
        },
        $definitions
    ),
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
