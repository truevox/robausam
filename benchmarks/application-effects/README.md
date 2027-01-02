# Native application authorization and signed monitor revocation — 2027-01-02

The native Rust effect planner now supports a separate bounded
authorize-application operation. It matches the exact logical resource and
filesystem.statvfs.read-v1 capability across the reviewed source declaration,
fresh operator grant and verified program evidence. The grant binds the
canonical source hash, receipt key, artifact hash and exact granted path
digest. The verified ledger digest and sorted unique revoked-source hashes
are included. Rust and the independent Python reference must return the same
single effect before the host invokes the read. The authorizer has no actual
path, filesystem descriptor or signing authority.

The existing 436 bootstrap authorization fixtures plus 20 application cases
passed: 456 total, 410 accepted, 46 denied, two byte-identical native builds.
Application fixtures include mismatched identity, excessive effect, malformed
schema, duplicate or unsorted revocation entries and revoked source.

New workspaces use schema v2, with a randomly generated workspace identity,
signed empty revocation ledger and verified native effect control. Existing
v1 experimental workspaces require fresh initialization, not silent migration.
Monitor revocations are cumulative, scoped to the canonical reviewed source
within that workspace, signed by its local Ed25519 issuer, and atomically
published as one envelope. Missing or tampered ledger fails closed.
The single optional final newline is normalized for both revocation and
monitor identity; it cannot be used to evade revocation. The signer is required
to add a revocation, but cannot run a revoked source through the normal CLI.
Cooperating processes hold a shared ledger lock through monitor execution and
an exclusive lock during revocation. Idempotent repeat revocation is supported.

## CLI

After initializing a fresh workspace with the existing toolchain arguments:

```sh
bin/robausam --workspace "$WORKSPACE" --signing-key "$SIGNER" monitor \
  examples/disk-pressure/root.robau --grant root=/
bin/robausam --workspace "$WORKSPACE" monitor \
  examples/disk-pressure/root.robau --grant root=/
bin/robausam --workspace "$WORKSPACE" --signing-key "$SIGNER" revoke-monitor \
  examples/disk-pressure/root.robau
# This now fails, even with a valid grant or the signer:
bin/robausam --workspace "$WORKSPACE" monitor \
  examples/disk-pressure/root.robau --grant root=/
```

## Measured evidence

The native application effect ran on a cold monitor, a warm exact-source
monitor and a second threshold. The original program was revoked, and
subsequent public-key-only and signer-present runs failed; the no-final-newline
variant failed too. Unsigned revocation, tampered ledger, missing ledger and
tampered native authorizer were denied. Injected readers confirmed zero reads
on the tested revoked/tampered paths. No new program artifact was created by
the denials. The 95% threshold program remained usable and reused the exact
binary with a fresh root=/tmp grant, then ran after the ephemeral signer was
deleted with a fresh root=/ grant. Both successful reads were bound to the
new ledger digest. The native effect authorization matched its reference
on each successful invocation. 42/42 targeted regression tests passed using
real APE and Z3. See results.json.

## Boundaries

This extends the native effect planner, not the trusted host's enforcement
authority. The host verifies signatures, reads the ledger, resolves the exact
directory by descriptors, and performs the effect. Signed revocations are
workspace-local, source-scoped, and not a global binary revocation list.
A different approved source is a separate program, requiring its own grant.
The ledger does not resist a privileged owner restoring an older signed
snapshot, replacing the entire workspace or running modified host software.
Cooperative locks are not a defense against malicious direct file mutation.
No automatic key rotation, remote attestation, general effect synthesis,
service installation or production changes. No persistent Robausam vectors.
