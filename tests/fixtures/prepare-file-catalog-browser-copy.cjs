'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const root = path.resolve(__dirname, '../..');
const directory = path.join(root, 'artifacts/reviewed-file-fixture-20261201');
const name = 'catalog-browser-' + crypto.randomBytes(8).toString('hex');
const copy = path.join(directory, name);
fs.cpSync(path.join(root, 'src/plugin'), copy, { recursive: true, errorOnExist: true, force: false });
function replace(relative, before, after) {
  const file = path.join(copy, relative);
  const source = fs.readFileSync(file, 'utf8');
  if (source.split(before).length !== 2) throw new Error('Unexpected fixture source: ' + relative);
  fs.writeFileSync(file, source.replace(before, after));
}
replace('includes/Admin/ReviewedFileEditAjax.php',
  '// A configured provider alone is not proof of its implementation or host privileges.\n        return false;',
  '// Test-only readiness override; never deploy this copy.\n        return true;');
replace('includes/Maintenance/TargetedFileSnapshot.php',
  'private function requirePublicationAuthorization(string $id, ?callable $metadataPolicy): void\n    {',
  'private function requirePublicationAuthorization(string $id, ?callable $metadataPolicy): void\n    {\n        if (defined(\'SHIELDX_REVIEWED_FIXTURE\') && SHIELDX_REVIEWED_FIXTURE === true && is_callable($metadataPolicy)) { return; }');
replace('includes/Maintenance/TargetedFileMetadataCapabilities.php',
  'public static function fromWordPress(): self\n    {',
  `public static function fromWordPress(): self
    {
        if (defined('SHIELDX_REVIEWED_FIXTURE') && SHIELDX_REVIEWED_FIXTURE === true) {
            return new self(new class implements FileMetadataCapabilityProvider {
                public function inspect(string $path, array $identity): array {
                    return ['identity' => $identity, 'privileged_inspection' => true, 'all_xattr_namespaces' => true,
                        'acl_inspected' => true, 'security_labels_inspected' => true, 'safe_to_replace' => true];
                }
            });
        }`);
const override = path.join(directory, name + '.override.yml');
fs.writeFileSync(override, 'services:\n  wordpress:\n    volumes:\n      - ./' + name + ':/var/www/html/site/wp-content/plugins/xerotact-shield-x-security:ro\n');
fs.writeFileSync(path.join(copy, 'TEST-ONLY-NO-DEPLOY.txt'), 'Test-only readiness and metadata overrides. Never deploy this copy.\n');
process.stdout.write(JSON.stringify({ name, override }) + '\n');
