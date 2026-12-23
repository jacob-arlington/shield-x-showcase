<?php

// This fixture must run only against the disposable browser test site.
if (get_option('blogname') !== 'SHIELD-X challenge test' || wp_get_environment_type() !== 'local') {
    throw new RuntimeException('The isolated human-challenge test site is required.');
}

$settings = \ShieldX\Security\HumanChallengeSettings::fromWordPress();
$settings->saveGeneratedStandaloneDefaults();
$settings->save(['login_fullscreen_enabled' => true, 'login_enabled' => true]);
if (!$settings->enabledForLoginFullscreen()) {
    throw new RuntimeException('Could not enable the isolated login challenge.');
}
echo "Isolated login challenge enabled.\n";
