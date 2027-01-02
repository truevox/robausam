# Read-only filesystem pressure monitor — 2027-01-02

The reviewed source in examples/disk-pressure/root.robau declares a single
filesystem-statistics effect on logical resource root. It requests byte and
inode metrics, a floor-rounded basis-point utilization and threshold pressure,
including an unavailable result when used plus available is zero.

The operator independently supplies a runtime grant, e.g. root=/. The source
cannot specify an arbitrary path or command. The trusted Python host walks
directory descriptors using O_DIRECTORY and O_NOFOLLOW (including ancestors),
and performs exactly one fstatvfs call per successful sample. The Rust kernel
receives seven unsigned counters, no path, grant or directory descriptor.
Compilation/cache maintenance is a compiler effect, separate from the
application's read-only effect. The host validates the grant before opening
the workspace and verifies the signed program before sampling.

The reviewed Linux binding uses f_blocks/f_bfree/f_bavail times f_frsize,
and f_files/f_ffree/f_favail for inodes. Used is total minus free; available
is the unprivileged-available count. The denominator is used plus available,
not total (so reserved capacity is excluded). Both metrics report total,
used, available, floor-rounded basis points and a nullable pressure flag.
Invalid counters/overflow fail closed. The independent Python Fraction oracle
checks every native runtime result, not just fixtures.

The existing APE gate checks the exact reviewed resource-read DRS; the numeric
semantics and capability/resource mapping are explicit reviewed bindings, not
general ACE-derived semantics. Z3 proves the mathematical equivalence of the
integer-percent threshold and the rounded basis-point comparison for nonnegative
used/available with a positive denominator. This is not a whole-binary proof.
A fixed reviewed Rust template specializes the threshold; native planner
shadow-checks the sample/report graph. Two native compilations must be identical
and both pass the independent fixture corpus before local signing.

## Run

Initialize a workspace as documented in ../everyday-cli/README.md. Then:

```sh
bin/robausam --workspace "$WORKSPACE" --signing-key "$SIGNER" monitor \
  examples/disk-pressure/root.robau --grant root=/
# Subsequent exact-source runs need no private signer:
bin/robausam --workspace "$WORKSPACE" monitor \
  examples/disk-pressure/root.robau --grant root=/
```

Grant only a directory whose filesystem statistics the operator intends to
read. The grant is required anew on every run; signed program receipts do not
confer runtime filesystem permission. Grant paths are not baked into artifacts.
A threshold edit requires a newly signed program. Revert uses the prior exact
receipt. No service installation or monitoring schedule change.

## Measured CT223 / galfriday result

| Run | Threshold | Native compiler calls | Z3 checks | Byte pressure |
| --- | ---: | ---: | ---: | --- |
| Cold | 90% | 2 | 1 | true |
| Warm | 90% | 0 | 0 | true |
| Changed | 95% | 2 | 1 | false |
| Reverted | 90% | 0 | 0 | true |

Initial live sample: total bytes 172872433664, used 161035190272, available
11837243392, byte usage 9315 basis points. Inodes total 32141518, used
9021774, available 23119744, usage 2806 basis points. Values are a historical
sample and may change. All four reads passed the independent oracle;
two threshold-specific artifacts each passed 265 cases twice (530 distinct
threshold/counter pairs, 1060 actual fixture executions). Exact original
receipt and integration identity recovered on revert. Public-key-only
execution passed after deletion of the ephemeral signer.

Seven negative checks passed: missing grant, mismatched resource, relative
path, traversal, symlink, tampered binary, tampered receipt. The tampered
binary was rejected before the injected filesystem reader was called.
Targeted regression: 33/33 using real APE/Z3 (including four threshold
rounding proofs and ancestor symlink denial). Evidence: results.json.
No model calls.

## Boundaries

This is a specialized reviewed application dialect and native arithmetic
kernel, not general stateful compilation, autonomous source synthesis or
standalone export. The host owns the actual application capability check and
filesystem read; the native compiler effect planner still covers bootstrap
build effects, not this application vocabulary. The trusted host, local
issuer, local workspace and selected toolchain remain trust assumptions.
This separate monitor cache has no revocation ledger yet. No rollback-proof
trust, full hermeticity or independent security review. No production
deployment, changes to existing automations, or persistent Robausam vectors.
