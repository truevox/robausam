# Everyday Robausam CLI — 2027-01-02

The repository entry point is `bin/robausam` (or `python3 -m src.robausam.cli`). The user supplies an explicit local workspace, trust-root public key, private signer for new builds/selections, and pinned local APE/Quod/Z3/Rust tools. Init creates and verifies signed native build-key and proof-generator controls. Compile resolves ordered reviewed source blocks; run additionally checks input ABI, snapshots verified native shared-library bytes, and invokes them in network-disabled sandboxes. Output is structured JSON including per-block resolution, artifact/manifest/source/graph identities, solver and native compile counts, and outputs. No implicit pipeline conversions.

The everyday CLI uses real ACE validation, reviewed typed lowering, native proof obligations checked against the independent reference, Z3 contract refinement/compatibility, Quod proof gate, Rust native builds and independent runtime oracle. A miss may build and attest a new component; uncertain or corrupt discovery evidence fails closed. Exact signed source receipts avoid ACE, solver, Rust compilation and model calls on a hit; native planner and signature/integrity checks still run. New wording can select an existing compatible component only after proof and a new signed source selection. This is local trusted issuance, not remote attestation. The native coordinator/effect planner are used in compiler bootstrap experiments, not yet the application build executor. Python host still controls all effects.

## Reproduce

Run `python3 benchmarks/everyday-cli/run.py --help` for the required local tool paths. The runner generates an ephemeral keypair and an isolated workspace; after tests it deletes the private key. A reusable workspace can be initialized manually with `bin/robausam --workspace /private/workspace --signing-key /private/signer.pem init --public-key /private/public.pem --ape ... --lexicon ... --quod ... --rust ... --manifest ... --ape-image ... --ape-runtime ...`. Use a new workspace if pinned tooling changes. The private key must be external to the workspace and mode 0600 or more restrictive.

```sh
bin/robausam --workspace /private/workspace --signing-key /private/signer.pem run \
  examples/inventory/balance.robau examples/inventory/nonnegative.robau \
  --inputs '[[12,5],[3,9]]'
# Exact previously signed source: no private key needed.
bin/robausam --workspace /private/workspace run \
  examples/inventory/balance.robau examples/inventory/nonnegative.robau \
  --inputs '[[12,5],[3,9]]'
```

## Measured independent CLI processes on CT223

| Run | Rust compiles | Z3 checks | Program time (ms) |
| --- | ---: | ---: | ---: |
| Cold balance plus floor zero | 2 | 32 | 4788.54 |
| Warm | 0 | 0 | 121.06 |
| New sum | 1 | 24 | 4442.70 |
| Equivalent reversed sum | 0 | 8 | 578.60 |
| Change floor to ten | 1 | 24 | 2070.23 |
| Revert | 0 | 0 | 173.96 |

Times exclude workspace startup, tool fingerprinting and control validation. All six runs passed the stated output oracles (16 output values), including signed-integer boundary inputs. The changed floor rebuilt only that block; revert recovered exact prior manifests and graph integration key. The reversed sum reused the same binary. Compile-only works without invoking application components. Eight negative cases passed: underspecified source, mismatched pipeline ABI, out-of-range input, null batch, missing signer, modified source receipt, modified artifact and revoked selection. No new artifact entries on rejected operations. Final execution succeeded after private signer deletion. Zero model calls. Evidence is in results.json; private key absent; local evaluation workspace /tmp/robau-everyday-eval.r3zgbn/run/workspace.

## Scope

Only reviewed floor, signed i32 sum/difference to i64, and two Boolean decision families. Sequential single-output pipelines only, no general parsing, stateful I/O, arbitrary code, standalone executable export or automatic natural-language synthesis. The output artifacts are native Rust shared libraries executed by the CLI. Inputs are signed integers in the arithmetic example; negative inventory values in boundary tests are not a business policy. A local operator supplies and trusts the toolchain; hashes cover selected binaries, wrapper/image/runtime, manifest and native controls, not hermetic transitive dependency closure. No automatic key rotation, rollback protection, production deployment, or persistent vectors.
