const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const root = path.resolve(__dirname, '../..');
const artifacts = path.join(root, 'artifacts/targeted-backups-cas-test');
const suffix = crypto.randomBytes(8).toString('hex');
const name = 'browser-remote-' + suffix;
const destination = path.join(artifacts, name);
if (fs.existsSync(destination)) { throw new Error('Refusing to replace an existing staging copy.'); }
fs.cpSync(path.join(root, 'src/plugin'), destination, { recursive: true, errorOnExist: true, force: false });

const readiness = path.join(destination, 'includes/Maintenance/ExperimentalGuardedRateReadiness.php');
const originalGate = fs.readFileSync(readiness, 'utf8');
if ((originalGate.match(/return false;/g) || []).length !== 1) { throw new Error('Unexpected staging readiness source.'); }
fs.writeFileSync(readiness, originalGate.replace('return false;', 'return true; // Disposable browser fixture only.'));

const factory = path.join(destination, 'includes/Maintenance/ExperimentalTargetedDriveFactory.php');
const originalFactory = fs.readFileSync(factory, 'utf8');
const needle = '$client = new GoogleDriveClient(GoogleDriveSettings::fromWordPress(), null, 8, 1);';
if (originalFactory.split(needle).length !== 3) { throw new Error('Unexpected staging Drive factory source.'); }
const replacement = "require_once '/var/www/html/wp-content/shield-x-fixtures/browser-fake-targeted-drive.php';\n        $client = new \\BrowserFakeTargetedDrive();";
fs.writeFileSync(factory, originalFactory.replaceAll(needle, replacement));

const override = path.join(artifacts, name + '.override.yml');
fs.writeFileSync(override, 'services:\n  wordpress:\n    environment:\n      SHIELDX_BROWSER_FAKE_DRIVE_DIR: /tmp/shieldx-browser-fake-' + suffix + '\n    volumes:\n      - ./' + name + ':/var/www/html/wp-content/plugins/xerotact-shield-x-security:ro\n      - ../../tests/fixtures/browser-remote-flags.php:/var/www/html/wp-content/mu-plugins/shieldx-remote-fixture.php:ro\n');
process.stdout.write(JSON.stringify({ name, override, fakeDirectory: '/tmp/shieldx-browser-fake-' + suffix }) + '\n');
