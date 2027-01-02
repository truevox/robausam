# Successor-directed compiler graph generations (2027-01-02)

Native Rust now implements both proof-obligation generation and deterministic build coordination. The coordinator uses a bounded typed binary transport, with structural JSON validation in the trusted host and graph/name/hash/action decisions in Rust. The host reconstructs action fields from the original typed records and compares the full result with the independent recursive Python reference. The coordinator can request only the fixed builders, never arbitrary commands. Source declarations and host grants explicitly authorize the native builder for proof and coordinator. No third-party Rust crates.

The native coordinator's independent corpus contains 429 cases (408 accepted, 21 rejected), including 424 original coordinator fixtures, mixed builders, invalid cache dependencies, a cycle and a 256-node dependency chain. Both builds are byte-identical and pass all fixtures. An initial harness inheritance defect selected proof fixtures instead of coordinator fixtures; those results were discarded. The final harness fixes the fixture selection and requires the exact 429 count.

## Actual CT223 run

A separate recovery control plane is built once. Generation 1 uses it. Every later generation uses the exact signed control artifacts produced by its predecessor, reopened from the signed generation manifest, not the recovery copies. The host keeps explicit parent links and signs each handoff. Control implementation identity (verified executable bytes and intrinsic verification identity) enters the build key; generation-specific receipt identities are provenance, not recursively included in the build key. This prevents a new generation number alone from causing recompilation.

| Generation | Target compile calls | Target test batches | Measured build time |
| --- | ---: | ---: | ---: |
| 1, recovery-directed cold build | 8 | 8 | 5933.84 ms |
| 2, generation 1 directs fresh store | 8 | 8 | 5083.04 ms |
| 3, generation 2 directs warm build | 0 | 0 | 1299.54 ms |
| 4, alternate native proof implementation | 6 | 6 | 5057.01 ms |
| 5, revert | 0 | 0 | 1335.69 ms |

Each miss compiles twice and checks exact differential outputs. G1 and G2 target artifacts match byte-for-byte, and their build identities are equal. G4 changes the proof ELF hash and rebuilds proof/effects/coordinator, while planner retains its exact key. G5 recovers G2's exact signed receipts. Every generation passes an actual Z3 smoke check using its native proof component. No model calls. The full five-generation chain reopened after the private signing key was deleted. An incorrect parent manifest and tampered native control artifact were rejected; the latter before target store creation.

The recovery setup costs three separate builds (six compiler calls). Timings exclude recovery, manifest signing/reopening and Z3 smoke checks. Warm/revert target builds use no private key; signing the new generation manifests still requires the experimental signer. Generation manifests and component receipts use the same explicit operator-selected trust root. Retained local evidence: /tmp/robau-successive.Eh75vE/run. Results include public key, signature hex, exact manifest hashes and actual run metadata.

Reproduce: `python3 benchmarks/successive-generations/run.py --work /private/new-dir --out results.json --z3 /path/to/z3`.

## Boundary

This is successor-directed reproducible building of four generated components, not autonomous source regeneration or a fully self-hosting compiler. Two components remain Python bytecode, and the handwritten stage-zero host still executes and signs. The signed handoff authenticates the local issuer, not the correctness of arbitrary natural language or arbitrary machine code. Reopening requires the current pinned source/toolchain and an explicitly supplied parent; it is not rollback-proof and does not implement an update trust-root rotation protocol. Independent security review remains outstanding. No deployment or persistent vectors.
