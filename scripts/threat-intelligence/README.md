# SHIELD-X threat-intelligence pipeline

This private release pipeline discovers advisory data, creates bounded candidate
matchers, validates them, requires an explicit approval record, and signs the
published bundle. It is not shipped in the public WordPress.org package.

The signing private key belongs in `.shieldx-secrets/` and is never committed.
Generate it with the `generate-key` command, keep only the public key in core,
and rotate the key identifier and pinned public key together.

Candidate generation rejects advisories without evidence for a request method,
path, field, pattern, and public reference. Optional OpenRouter assistance uses
`OPENROUTER_API_KEY` from the process environment and cannot approve or sign a
definition. Run the `validate` command with malicious, benign, admin, login,
REST, AJAX, cron, checkout, and recovery fixtures. Approval JSON must bind the
definition ID and hash to the resulting immutable `report_hash` before
`build.ps1` will publish it.

`build-shards.ps1` is the production publishing path. It creates a small signed
catalog plus independently signed repositories under `published/`:

- `catalog/current.json`
- `repositories/platform/current.json` for WordPress and host-software patches
- `repositories/plugin/<slug>/current.json`
- `repositories/theme/<slug>/current.json`

The customer add-on downloads the catalog, compares its signed selectors with
the locally installed plugin and theme inventory, and requests only applicable
repositories. The aggregate `published/current.json` remains supported for
older add-on versions. Neither the catalog nor repository files are exposed as
a customer import workflow.
