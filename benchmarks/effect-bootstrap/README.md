# Typed effect planner and full compiler-graph successor — 2027-01-01

The fourth generated component, `effects`, converts a generated build plan into a typed effect plan. It has no filesystem, process, shell, network, environment, path, or signing-key authority. The trusted host supplies source-declared effects, host grants, verified receipt/artifact hashes, and a pinned sandbox-policy identity. Every requested action must be permitted by both source IR and host policy. Host grants cannot exceed source declarations.

## Capability vocabulary

- `cache.read`: a verified component plus signed-bootstrap-cache profile and exact receipt/artifact SHA-256 values.
- `compiler.invoke`: component, fixed `python-bytecode-v1` builder, source SHA-256, build key and safe artifact basename.
- `sandbox.execute`: component, fixed named test suite, fixed `network-none-v1` sandbox and sandbox-policy SHA-256.
- `artifact.publish`: component, fixed signed bootstrap receipt schema, build key and safe artifact basename.

No capability represents arbitrary command strings, executable names, filesystem paths, environment variables, URLs, network access or signing authority. The stage-0 host owns source-path resolution, CPython invocation, bubblewrap setup, writes, publication and signing. It independently compares the generated effect plan to a reference and validates each exact effect record before executing the existing fixed `BootstrapStore` actions. Compilation, two-build reproducibility, sandboxed tests and publication happen in that order. Each component receipt embeds the signed effect authorization. It binds both the generated component build key and the distinct bootstrap-receipt key, plus source hash, source-effect policy, host grants, sandbox policy and exact compile/test/publish order. Cache-read grants bind the exact receipt and artifact hashes. The aggregate receipt records every effect with component, source hash, artifact, plan hash, policy hash and executor.

## Differential verification

`benchmarks/effect-bootstrap/harness.py` compares a frontier-authored generated proposal with an independently implemented reference. 424 cases: six valid fixed cases, 18 adversarial mutations, and 400 seeded mixed reuse/build plans. 406 accepted, 18 rejected. Cases cover missing/excess grants, missing/stale evidence, source substitution, unknown components/actions, invalid builder/suite, path and command injection, extra fields, wrong build key, publication-before-test, duplicate publication, malformed values and deterministic ordering. Two independently compiled checked-hash Python bytecode artifacts are byte-identical and both pass 424/424 exact differential outputs in a network-disabled bubblewrap sandbox.

## Full compiler-graph successor

The generated build planner computes the component keys, including declared effects, host-grant policy, sandbox policy, toolchain and host-adapter identity. The generated coordinator plans the complete four-component DAG:

1. planner
2. proof-obligation generator
3. effect planner (depends on planner and proof)
4. build coordinator (depends on planner, proof and effects)

The generated effect planner authorizes exactly 12 build effects (compile, test, publish for each component). Each effect is bound to both the generated build key and the signed bootstrap receipt identity. The trusted stage-0 host executes them through fixed builders and test suites. Each successor artifact is independently re-executed and required to be byte-identical to its stage-1 artifact. The generated coordinator then plans four cache reads; the generated effect planner authorizes them with exact receipt and artifact hashes, and the host verifies all four signed receipts and artifact bytes using the public key. Total effect trace: 16 operations. The host adapter source hash is bound into planner keys and the aggregate receipt; stage 0 remains the trusted executor and signer.

## Actual CT223 result

All four stage-1 components cold-built and their signed receipts were verified with public-key-only access; all four successors were rebuilt under the generated plan. Separate regression tests also exercised public-key-only warm cache hits. Differential fixtures: planner 615, proof 258, effects 424, coordinator 424. Full repository regression with real APE and Z3: 38/38. Aggregate Ed25519 signature independently verified. All four stage-2 artifact SHA-256 values match their stage-1 counterparts. The local base store and signed successor bundle are retained at `/tmp/robausam-effects-final2.tKlCH4`; the ephemeral private key was deleted. `results.json` contains the signed aggregate receipt, public key and signature, not the private key. No production deployment or default switch.

## Exact claim boundary

This is a **full generated-compiler-graph, stage-0-executed successor build**. It is not yet a fully self-hosted compiler. Stage 0 still resolves source paths, invokes CPython, creates sandboxes, performs filesystem effects and signs receipts. The generated components are Python bootstrap proposals compiled to checked-hash bytecode. This does not prove arbitrary English-to-program fidelity, whole-binary semantics or freedom from common-mode errors. An independent security/trust-boundary review remains required before any production default change.

## Reproduce

From the repository root, create a private Ed25519 keypair and an empty base store. Keep the private key mode 0600 and delete it after the run:

```sh
python3 -m src.robausam.bootstrap self-build \
  --store "$STORE" --public-key "$PUBLIC_KEY" --private-key "$PRIVATE_KEY" \
  --output "$SUCCESSOR_BUNDLE"
```

The command bootstraps missing stage-1 receipts through stage 0, verifies all four, obtains generated planner/coordinator/effect plans, executes the fixed allowlisted operations, publishes signed component receipts and a signed aggregate receipt, then verifies the published bundle using the public key.
