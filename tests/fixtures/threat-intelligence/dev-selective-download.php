<?php

use ShieldX\Licensing\LicenseSettings;
use ShieldX\Security\VirtualPatchRepository;
use ShieldXThreatIntelligence\ThreatIntelligencePlugin;

if (!defined('WP_CLI') || !WP_CLI) {
    throw new RuntimeException('This fixture must run through WP-CLI.');
}

$artifactRoot = '/tmp/shieldx-ti-published';
$catalogPath = $artifactRoot . '/catalog/current.json';
if (!is_file($catalogPath)) {
    throw new RuntimeException('The signed catalog fixture is unavailable.');
}
if (!class_exists(ThreatIntelligencePlugin::class)) {
    $addonBootstrap = WP_PLUGIN_DIR . '/xerotact-shield-x-security/addons/shieldx-threat-intelligence/addon.php';
    if (is_file($addonBootstrap)) {
        require_once $addonBootstrap;
    }
}
if (!class_exists(ThreatIntelligencePlugin::class)) {
    throw new RuntimeException('The Threat Intelligence add-on is not loaded.');
}

$licenseKey = 'shieldx-dev-selective-download-fixture';
$protectedKey = LicenseSettings::protectLicenseKey($licenseKey);
if ($protectedKey === '') {
    throw new RuntimeException('The test license could not be protected.');
}

$repository = new VirtualPatchRepository();
$repository->purge();
delete_option('shieldx_threat_intelligence_progress');
delete_option('shieldx_threat_intelligence_lock');

$requests = [];
$plugin = new ThreatIntelligencePlugin();
$plugin->setLicenseSettingsForTests(new LicenseSettings([
    'license_key' => $protectedKey,
    'status' => LicenseSettings::STATUS_ACTIVE,
]));
$plugin->setHttpPostForTests(
    static function (string $url, array $args) use (&$requests, $artifactRoot, $catalogPath): array {
        if ($url !== ThreatIntelligencePlugin::DEFAULT_FEED_URL) {
            throw new RuntimeException('The add-on requested an unexpected feed URL.');
        }

        $request = isset($args['body']) && is_array($args['body']) ? $args['body'] : [];
        $resource = (string) ($request['resource'] ?? '');
        if ($resource === 'catalog') {
            $requests[] = 'catalog';
            $path = $catalogPath;
        } elseif ($resource === 'repository') {
            $repositoryId = (string) ($request['repository_id'] ?? '');
            $requests[] = 'repository:' . $repositoryId;
            $parts = explode(':', $repositoryId, 2);
            if (count($parts) !== 2 || !in_array($parts[0], ['plugin', 'theme'], true)) {
                throw new RuntimeException('The add-on requested an invalid repository identifier.');
            }
            $slug = preg_replace('/[^a-z0-9._-]/', '', strtolower($parts[1])) ?: '';
            $path = $artifactRoot . '/repositories/' . $parts[0] . '/' . $slug . '/current.json';
        } else {
            throw new RuntimeException('The add-on requested an unsupported resource.');
        }

        $body = is_file($path) ? file_get_contents($path) : false;
        if (!is_string($body) || $body === '') {
            throw new RuntimeException('The requested signed artifact is unavailable.');
        }

        return ['response' => ['code' => 200], 'body' => $body];
    }
);

$result = $plugin->downloadAndApply();
$expectedRequests = [
    'catalog',
    'repository:plugin:elementor',
    'repository:plugin:hostinger',
];
if (empty($result['ok'])) {
    throw new RuntimeException('The selective update failed.');
}
if ($requests !== $expectedRequests) {
    throw new RuntimeException('Selective requests did not match the installed vulnerable components: ' . wp_json_encode($requests));
}

$definitions = (new VirtualPatchRepository())->all();
$expectedDefinitions = [
    'SX-VP-FF2AFD2FF311A0BC',
    'SX-VP-656F6C0CEE31A12E',
];
foreach ($expectedDefinitions as $definitionId) {
    if (!isset($definitions[$definitionId]) || (string) ($definitions[$definitionId]['state'] ?? '') !== 'monitor') {
        throw new RuntimeException('An expected monitor-mode definition was not installed.');
    }
}
if (count($definitions) !== count($expectedDefinitions)) {
    throw new RuntimeException('Definitions for absent or fixed components were installed unexpectedly.');
}

WP_CLI::log((string) wp_json_encode([
    'ok' => true,
    'requests' => $requests,
    'installed_definitions' => $expectedDefinitions,
    'states' => array_map(
        static function (array $definition): string {
            return (string) ($definition['state'] ?? '');
        },
        $definitions
    ),
], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
