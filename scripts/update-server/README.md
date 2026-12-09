# SHIELD-X private update server

`scripts/package-update-server.ps1` creates the upload-ready tree at:

`dist/upload-to-public_html/update-server/shield-x`

Upload the contents of that folder to `public_html/update-server/shield-x` as one release. Do not zip the update-server folder.

## Current contract

- Feed endpoint: `version.php`
- Feed method: `POST`
- Required fields: `key` and `instance`
- Primary license authority: `https://xerotact.com/index.php?wckm-api=validate_key`
- Encrypted-key compatibility: when validation returns `invalid_key`, retry with the same `activate_key` fallback used by SHIELD-X activation
- Accepted license result: explicit active validation or a successful, non-expired activation response bound to the submitted domain
- Core package name: `xerotact-shield-x-security.zip` (the exact same ZIP uploaded to WordPress.org SVN)
- Add-on package names: `shieldx-<addon>_<version>.zip`
- Core package signature: detached `xerotact-shield-x-security.zip.signature.json`, signed without changing the WordPress.org ZIP
- Add-on signatures: embedded `shieldx-signature.json` inside every add-on ZIP
- Trusted key: `src/plugin/addons/shieldx-updates/keys/package-signing-public.pem`
- Signing key: `$HOME/.shieldx-secrets/package-signing-private.pem`
- Deployment secret: `shieldx-update-secret.php`

The feed mirrors SHIELD-X's established license flow: it validates first and only calls `activate_key` after WC Key Manager returns `invalid_key`. For an already-active domain that call is idempotent and returns the existing activation. The response is accepted only when its instance matches the submitted domain, its checksum has the vendor format, and its expiry is current. The feed does not query or reinterpret WC Key Manager's encrypted database, accept alternate product names, gate on client versions, expose signature keyrings, or parse retired signature sidecars.
Licensed sites can receive the signed core package through WordPress' native updater when the WordPress.org update check is delayed. The private feed uses the same ZIP bytes as the SVN release; it only adds a detached signature record in the protected update-server folder.

## Required upload contents

- `version.php`
- `.htaccess`
- `web.config`
- `shieldx-update-secret.php`
- `xerotact-shield-x-security.zip`
- `xerotact-shield-x-security.zip.signature.json`
- `shield-x-app-icon-128.png`
- `shield-x-app-icon-256.png`
- one ZIP for every published add-on

Private PEM files must never be copied into `dist` or the live server.

## Generate

Run the release pipeline:

```powershell
.\scripts\submission-check.ps1
```

The pipeline creates one WordPress.org core ZIP, copies that exact file into the protected update-server folder, signs it with detached metadata, builds signed add-on ZIPs, validates archive roots and versions, and leaves the final folder ready for upload.

## Verify the live server

After uploading the entire generated folder:

```powershell
.\scripts\verify-update-server-live.ps1
```

The verifier reads `SHIELDX_LICENSE_KEY` from the repository `.env` without printing it. It requires the live server build, core and add-on products, hashes, sizes, and URLs to match the generated folder exactly.

## Failure rules

- Missing or rejected license data returns HTTP 403.
- A missing, invalid, expired, deactivated, or differently bound license response is rejected.
- Ambiguous validation or activation responses are rejected.
- Missing folder protection withholds download URLs.
- Unsupported ZIP names are ignored by the feed and rejected by artifact verification.
- The core ZIP must have the exact WordPress.org filename, a valid detached signature record, and an embedded version matching the feed metadata.
- Both core-plugin icon PNGs are required; the feed withholds a core update when either is missing, and release verification checks their dimensions and live URLs.
- Any stale or unexpected package causes artifact verification to fail.

Keep `C:\WordPress` completely outside this workflow. It is not a source, runtime, secret, package, or deployment path for SHIELD-X.
