<?php

declare(strict_types=1);

/**
 * Verify that the locally published threat feed exactly matches the approved
 * release manifest before update-server packaging copies any artifacts.
 */

// phpcs:disable WordPress.WP.AlternativeFunctions, WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Private CLI-only release verifier; no browser output or WordPress runtime is involved.

try {
    $root = dirname(__DIR__);
    $manifestPath = $argv[1] ?? ($root . '/scripts/threat-intelligence/release.json');
    $publishedRoot = $argv[2] ?? ($root . '/scripts/threat-intelligence/published');
    $manifest = shieldx_ti_release_read_json(shieldx_ti_release_existing_path($manifestPath, $root), 65536);
    $publishedRoot = shieldx_ti_release_existing_directory($publishedRoot, $root);

    if (($manifest['schema'] ?? '') !== 'shieldx.threat-intelligence-release.v1') {
        throw new RuntimeException('The threat-intelligence release manifest schema is invalid.');
    }
    $version = trim((string) ($manifest['version'] ?? ''));
    $sequence = (int) ($manifest['catalog_sequence'] ?? 0);
    if ($version === '' || $sequence < 1) {
        throw new RuntimeException('The threat-intelligence release version or sequence is invalid.');
    }

    $candidates = shieldx_ti_release_read_manifest_file($manifest, 'candidates', $root);
    $approvals = shieldx_ti_release_read_manifest_file($manifest, 'approvals', $root);
    $report = shieldx_ti_release_read_manifest_file($manifest, 'test_report', $root);
    $reportHash = shieldx_ti_release_report_hash($report);
    $expected = shieldx_ti_release_expected($candidates, $approvals, $report, $reportHash);

    $catalogPath = $publishedRoot . '/catalog/current.json';
    $catalog = shieldx_ti_release_read_json($catalogPath, 262144);
    if (($catalog['schema'] ?? '') !== 'shieldx.virtual-patch-catalog.v1'
        || (int) ($catalog['sequence'] ?? 0) !== $sequence
        || !hash_equals($version, (string) ($catalog['version'] ?? ''))
        || empty($catalog['signature'])
    ) {
        throw new RuntimeException('The published threat catalog does not match the release manifest.');
    }

    $published = shieldx_ti_release_published_sets($publishedRoot, $catalog, $version);
    shieldx_ti_release_assert_same_set($expected['repositories'], $published['repositories'], 'component repositories');
    shieldx_ti_release_assert_same_set($expected['definitions'], $published['definitions'], 'approved definitions');
    shieldx_ti_release_assert_same_set($expected['revocations'], $published['revocations'], 'approved revocations');

    if (!empty($manifest['require_legacy_bundle'])) {
        $legacy = shieldx_ti_release_read_json($publishedRoot . '/current.json', 1048576);
        if (($legacy['schema'] ?? '') !== 'shieldx.virtual-patch-bundle.v1'
            || (int) ($legacy['sequence'] ?? 0) !== $sequence
            || !hash_equals($version, (string) ($legacy['version'] ?? ''))
            || empty($legacy['signature'])
        ) {
            throw new RuntimeException('The published legacy threat bundle does not match the release manifest.');
        }
        $legacySets = shieldx_ti_release_bundle_sets($legacy);
        shieldx_ti_release_assert_same_set($expected['definitions'], $legacySets['definitions'], 'legacy approved definitions');
        shieldx_ti_release_assert_same_set($expected['revocations'], $legacySets['revocations'], 'legacy approved revocations');
    }

    fwrite(STDOUT, sprintf(
        "Threat feed current: version %s, catalog sequence %d, %d repositories, %d definitions, %d revocations.\n",
        $version,
        $sequence,
        count($expected['repositories']),
        count($expected['definitions']),
        count($expected['revocations'])
    ));
} catch (Throwable $error) {
    $message = preg_replace('/[\r\n\x00-\x1F\x7F]+/', ' ', $error->getMessage());
    fwrite(STDERR, 'Threat feed release verification failed: ' . trim((string) $message) . "\n");
    exit(1);
}

/** @return array<string,mixed> */
function shieldx_ti_release_read_manifest_file(array $manifest, string $key, string $root): array
{
    $relative = trim((string) ($manifest[$key] ?? ''));
    if ($relative === '' || preg_match('/^[a-z]:/i', $relative) === 1
        || in_array($relative[0], ['/', '\\'], true)
        || strpos(str_replace('\\', '/', $relative), '../') !== false
    ) {
        throw new RuntimeException('The threat-intelligence release manifest contains an unsafe path.');
    }

    return shieldx_ti_release_read_json(shieldx_ti_release_existing_path($root . '/' . $relative, $root), 4194304);
}

function shieldx_ti_release_existing_path(string $path, string $root): string
{
    $resolved = realpath($path);
    $root = (string) realpath($root);
    if ($resolved === false || !is_file($resolved) || !shieldx_ti_release_is_inside($resolved, $root)) {
        throw new RuntimeException('A required threat-intelligence release file is missing or outside the repository.');
    }

    return str_replace('\\', '/', $resolved);
}

function shieldx_ti_release_existing_directory(string $path, string $root): string
{
    $resolved = realpath($path);
    $root = (string) realpath($root);
    if ($resolved === false || !is_dir($resolved) || !shieldx_ti_release_is_inside($resolved, $root)) {
        throw new RuntimeException('The published threat-intelligence directory is missing or outside the repository.');
    }

    return str_replace('\\', '/', $resolved);
}

function shieldx_ti_release_is_inside(string $path, string $parent): bool
{
    $path = rtrim(strtolower(str_replace('\\', '/', $path)), '/');
    $parent = rtrim(strtolower(str_replace('\\', '/', $parent)), '/');

    return $path === $parent || strpos($path . '/', $parent . '/') === 0;
}

/** @return array<string,mixed> */
function shieldx_ti_release_read_json(string $path, int $maximumBytes): array
{
    if (!is_file($path)) {
        throw new RuntimeException('A required threat-intelligence artifact is missing: ' . basename($path));
    }
    $bytes = filesize($path);
    if (!is_int($bytes) || $bytes < 2 || $bytes > $maximumBytes) {
        throw new RuntimeException('A threat-intelligence artifact has an invalid size: ' . basename($path));
    }
    $raw = file_get_contents($path);
    $decoded = is_string($raw) ? json_decode($raw, true) : null;
    if (!is_array($decoded)) {
        throw new RuntimeException('A threat-intelligence artifact contains invalid JSON: ' . basename($path));
    }

    return $decoded;
}

function shieldx_ti_release_report_hash(array $report): string
{
    $reportedHash = (string) ($report['report_hash'] ?? '');
    $forHash = $report;
    unset($forHash['report_hash']);
    $actualHash = hash('sha256', shieldx_ti_release_canonical_json($forHash));
    if (empty($report['all_passed']) || preg_match('/^[a-f0-9]{64}$/', $reportedHash) !== 1
        || !hash_equals($actualHash, $reportedHash)
    ) {
        throw new RuntimeException('The approved threat fixture report is missing, failed, or changed.');
    }

    return $reportedHash;
}

/**
 * @return array{repositories:array<string,bool>,definitions:array<string,bool>,revocations:array<string,bool>}
 */
function shieldx_ti_release_expected(array $input, array $approvals, array $report, string $reportHash): array
{
    $tested = [];
    foreach ((array) ($report['definitions'] ?? []) as $result) {
        if (is_array($result) && !empty($result['passed'])) {
            $tested[(string) ($result['id'] ?? '') . '|' . (string) ($result['definition_hash'] ?? '')] = true;
        }
    }
    $approved = [];
    foreach ((array) ($approvals['approvals'] ?? []) as $approval) {
        if (is_array($approval) && !empty($approval['approved'])
            && trim((string) ($approval['approved_by'] ?? '')) !== ''
            && hash_equals($reportHash, (string) ($approval['test_report'] ?? ''))
        ) {
            $approved[(string) ($approval['id'] ?? '') . '|' . (string) ($approval['definition_hash'] ?? '')] = true;
        }
    }

    $repositories = [];
    $definitions = [];
    foreach ((array) ($input['candidates'] ?? []) as $definition) {
        if (!is_array($definition)) {
            continue;
        }
        $hash = shieldx_ti_release_definition_hash($definition);
        $key = (string) ($definition['id'] ?? '') . '|' . $hash;
        if (!hash_equals($hash, (string) ($definition['definition_hash'] ?? ''))
            || !isset($approved[$key], $tested[$key])
        ) {
            continue;
        }
        $repository = shieldx_ti_release_repository_id((array) ($definition['component'] ?? []));
        $repositories[$repository] = true;
        $definitions[$key] = true;
    }

    $revocations = [];
    foreach ((array) ($approvals['revocations'] ?? []) as $revocation) {
        if (!is_array($revocation) || empty($revocation['approved'])
            || trim((string) ($revocation['approved_by'] ?? '')) === ''
            || !hash_equals($reportHash, (string) ($revocation['test_report'] ?? ''))
        ) {
            continue;
        }
        $id = trim((string) ($revocation['id'] ?? ''));
        $revision = (int) ($revocation['revision'] ?? 0);
        $repository = trim((string) ($revocation['repository_id'] ?? ''));
        if ($id === '' || $revision < 1 || $repository === '') {
            throw new RuntimeException('An approved revocation is incomplete.');
        }
        $repositories[$repository] = true;
        $revocations[$id . '|' . $revision] = true;
    }
    if ($definitions === [] && $revocations === []) {
        throw new RuntimeException('The release manifest has no tested and approved threat changes.');
    }

    return compact('repositories', 'definitions', 'revocations');
}

/**
 * @return array{repositories:array<string,bool>,definitions:array<string,bool>,revocations:array<string,bool>}
 */
function shieldx_ti_release_published_sets(string $root, array $catalog, string $version): array
{
    $repositories = [];
    $definitions = [];
    $revocations = [];
    foreach ((array) ($catalog['repositories'] ?? []) as $entry) {
        if (!is_array($entry) || !hash_equals($version, (string) ($entry['version'] ?? ''))) {
            throw new RuntimeException('A catalog repository entry has an unexpected release version.');
        }
        $repositoryId = trim((string) ($entry['repository_id'] ?? ''));
        $component = (array) ($entry['component'] ?? []);
        if ($repositoryId === '' || $repositoryId !== shieldx_ti_release_repository_id($component)) {
            throw new RuntimeException('A catalog repository entry is invalid.');
        }
        $repositories[$repositoryId] = true;
        $path = $repositoryId === 'platform'
            ? $root . '/repositories/platform/current.json'
            : $root . '/repositories/' . $component['type'] . '/' . $component['slug'] . '/current.json';
        $bundle = shieldx_ti_release_read_json($path, 1048576);
        if (($bundle['schema'] ?? '') !== 'shieldx.virtual-patch-repository.v1'
            || !hash_equals($repositoryId, (string) ($bundle['repository_id'] ?? ''))
            || !hash_equals($version, (string) ($bundle['version'] ?? ''))
            || empty($bundle['signature'])
        ) {
            throw new RuntimeException('A published component repository does not match its catalog entry.');
        }
        $sets = shieldx_ti_release_bundle_sets($bundle);
        $definitions += $sets['definitions'];
        $revocations += $sets['revocations'];
    }

    return compact('repositories', 'definitions', 'revocations');
}

/** @return array{definitions:array<string,bool>,revocations:array<string,bool>} */
function shieldx_ti_release_bundle_sets(array $bundle): array
{
    $definitions = [];
    foreach ((array) ($bundle['definitions'] ?? []) as $definition) {
        if (!is_array($definition) || isset($definition['approved'], $definition['approved_by'], $definition['test_report'])) {
            throw new RuntimeException('A published definition contains private approval metadata.');
        }
        $hash = shieldx_ti_release_definition_hash($definition);
        if (!hash_equals($hash, (string) ($definition['definition_hash'] ?? ''))) {
            throw new RuntimeException('A published definition hash is invalid.');
        }
        $definitions[(string) ($definition['id'] ?? '') . '|' . $hash] = true;
    }
    $revocations = [];
    foreach ((array) ($bundle['revocations'] ?? []) as $revocation) {
        if (!is_array($revocation) || isset($revocation['approved'], $revocation['approved_by'], $revocation['test_report'])) {
            throw new RuntimeException('A published revocation contains private approval metadata.');
        }
        $revocations[(string) ($revocation['id'] ?? '') . '|' . (int) ($revocation['revision'] ?? 0)] = true;
    }

    return compact('definitions', 'revocations');
}

function shieldx_ti_release_repository_id(array $component): string
{
    $type = strtolower(trim((string) ($component['type'] ?? '')));
    $slug = strtolower(trim((string) ($component['slug'] ?? '')));
    if (in_array($type, ['wordpress', 'software', 'platform'], true)) {
        return 'platform';
    }
    if (!in_array($type, ['plugin', 'theme'], true)
        || preg_match('/^[a-z0-9][a-z0-9._-]{0,190}$/', $slug) !== 1
    ) {
        throw new RuntimeException('An approved definition has an invalid component repository.');
    }

    return $type . ':' . $slug;
}

function shieldx_ti_release_definition_hash(array $definition): string
{
    unset($definition['definition_hash']);

    return hash('sha256', shieldx_ti_release_canonical_json($definition));
}

/** @param mixed $value */
function shieldx_ti_release_canonical_json($value): string
{
    $encoded = json_encode(
        shieldx_ti_release_canonicalize($value),
        JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION
    );
    if (!is_string($encoded)) {
        throw new RuntimeException('Threat release canonical JSON encoding failed.');
    }

    return $encoded;
}

/** @param mixed $value
 * @return mixed
 */
function shieldx_ti_release_canonicalize($value)
{
    if (!is_array($value)) {
        return $value;
    }
    $keys = array_keys($value);
    $isList = $value === [] || $keys === range(0, count($value) - 1);
    if (!$isList) {
        ksort($value, SORT_STRING);
    }
    foreach ($value as $key => $item) {
        $value[$key] = shieldx_ti_release_canonicalize($item);
    }

    return $value;
}

/** @param array<string,bool> $expected
 * @param array<string,bool> $actual
 */
function shieldx_ti_release_assert_same_set(array $expected, array $actual, string $label): void
{
    ksort($expected, SORT_STRING);
    ksort($actual, SORT_STRING);
    if (array_keys($expected) !== array_keys($actual)) {
        $missing = array_values(array_diff(array_keys($expected), array_keys($actual)));
        $unexpected = array_values(array_diff(array_keys($actual), array_keys($expected)));
        throw new RuntimeException(sprintf(
            'Published %s are stale (missing: %s; unexpected: %s).',
            $label,
            $missing === [] ? 'none' : implode(', ', $missing),
            $unexpected === [] ? 'none' : implode(', ', $unexpected)
        ));
    }
}
