# V3 backup catalog host requirements

The indexed database-backup cleanup is experimental and remains disabled. No
production host drain provider is included. The fake provider under
`tests/fixtures` is for isolated tests and is not evidence of a host drain.

Before catalog activation, a host administrator must provide an integration
implementing `BackupCatalogDrainProvider` and `BackupCatalogDrainLease`. It
must authenticate its host-side authority, drain every backup/reference writer
from the preceding deployment, and prevent that deployment generation from
publishing again. Its exclusion lease must remain valid for the entire
activation callback. A timer, an administrator checkbox, a PHP request lock,
or a database process list alone cannot establish these guarantees.

The host must supply `SHIELDX_V3_DEPLOYMENT_FINGERPRINT`, a lowercase 64-digit
SHA-256 identifier for the exact deployed writer generation. The provider must
ensure that identifier actually corresponds to the deployed code and that old
generations cannot resume; SHIELD-X cannot independently prove that from the
constant. `ExperimentalBackupCatalog::activationIdentity()` returns the scope
and deployment values that the host attestation must bind. Provision the host
attestation key privately, outside the served document root and independently
of the site salts.

The lease attestation contains exactly `format`, `scope`, `deployment`,
`barrier`, `nonce`, `issued_at`, `expires_at`, and `hmac`. The format is
`shieldx-catalog-drain-v1`; barrier and nonce are 64 lowercase hexadecimal
characters, timestamps are Unix seconds, and the lifetime is at most 120
seconds. The HMAC is SHA-256 over those first seven values in that order,
separated by NUL bytes, using the independent host key. The lease must detect
loss while held. The catalog's administrator nonce is a separate requirement;
it is not evidence that writers have drained.

V3 creation registers new restore-point and database-backup IDs under the
shared archive pin lock before publishing them. Earlier unindexed archives are
outside indexed cleanup and must be managed separately. Missing or rolled-back
catalog state fails closed against its authenticated database anchor. An
interrupted registration or an oversized legacy manifest may need manual
recovery; do not reset the catalog to bypass that failure.

The cooperative survivor provider assumes all SHIELD-X archive writers and
deleters honor the shared pin protocol. It verifies the signed backup manifest
and every data page, and rechecks archive identity and the root-manifest digest.
It does not protect against uncoordinated external in-place edits to already
verified pages when filesystem identity metadata does not change. A host may
instead use the repository's optional host adapter in
`scripts/FsVerityBackupSurvivor.php`. Load it after SHIELD-X and supply it as a
`BackupSurvivorImmutability` provider. It measures an already protected survivor.

Do not enable cleanup until the host drain is implemented and verified, every
archive consumer and import/retirement path participates in the same lock and
pin protocol, and emergency recovery is proven unable to race deletion even
when its independent vault is unavailable. Emergency recovery must remain
available; a missing safety proof blocks cleanup, not emergency recovery.

The deletion service also requires a `BackupCleanupExclusion` provider. Its
lease must exclude all recovery readers for the chosen archive, including
unpinned emergency jobs that span requests and jobs running while the Recovery
vault is unavailable. The provider must hold continuous exclusion throughout
the callback, and its lease must fail immediately if that protection is lost.
No implementation is bundled: an ordinary PHP lock around one HTTP request,
or a provider that only checks the archive pin registry, cannot provide this
guarantee. The unit-test provider is a fake and is not a host integration.
Once a provider is independently verified, the site owner must set
`SHIELDX_V3_CLEANUP_EXCLUSION_PROVIDER` to its class name; it must implement
`BackupCleanupExclusion` and be loadable before the cleanup factory runs. This
configuration alone does not enable cleanup or certify the provider.
