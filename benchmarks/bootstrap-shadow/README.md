# Persistent bootstrap store and live shadow planning — 2027-01-01

The bootstrap CLI verifies exact source/proposal hashes, compiles the frontier-authored planner twice, requires byte-identical artifacts and 615/615 differential cases for each, then signs the local test receipt using an operator-provided Ed25519 key. An existing exact-key entry can be reused with the explicit public key only. The receipt binds source, proposal, manifest, reference and verification code, selected interpreter/tool identities, signer and artifact hashes. A byte snapshot is verified before execution in bubblewrap; the original cache file is not executed directly. It is not a hermetic dependency closure, remote attestation or a durable signing/revocation service.

## Commands

From the repo root, provide an existing private/public Ed25519 keypair or create an experimental pair in a private scratch directory. Do not commit the private key.

```sh
python3 -m src.robausam.bootstrap build --store "$STORE" --public-key "$PUB" --private-key "$PRIV"
python3 -m src.robausam.bootstrap verify --store "$STORE" --public-key "$PUB"
python3 -m src.robausam.bootstrap plan request.json --store "$STORE" --public-key "$PUB"
```

`build` on an exact cache hit does not require a private key. `plan` takes explicit blocks, toolchain, verification_policy and optional integration_tests JSON. Candidate results are compared to the handwritten planner on every live planning invocation; disagreement or missing/bad evidence blocks the operation, without an automatic fallback. The module command is the experimental CLI, not an installed `robau` entrypoint yet.

For actual Rust component builds, use the existing `benchmarks/component-reuse/run.py` command with both `--bootstrap-store "$STORE" --bootstrap-public-key "$PUB"`. The runner uses returned generated keys only after exact agreement and incorporates the generated planner's artifact and policy identity into its toolchain key. This deliberately separates new cache identities from historical reference-only runs.

## Measured experiment

CT223 private scratch `/tmp/robausam-shadow.980U0u` (store, public key, component cache retained; experimental private signing key deleted). Cold bootstrap miss, warm hit and public-key-only verification all succeeded. The standalone CLI plan passed. Actual Rust pipeline: initial floor0/floor5 cold build 3197.39ms, 2 APE/Quod/Rust calls, 1 C compile/link, 21 unit/12 integration cases; warm 191.17ms, zero build and test-batch calls; floor10/floor5 edit 711.17ms, 1 APE/Quod/Rust, 0 C compile, 1 link, 12 unit/15 integration cases; revert 191.07ms, zero build/test-batch calls. Actual outputs 5,42,10,5. All four generated plans matched the reference, and unaffected B and glue hashes remained unchanged. All four runs still execute their requested input and verify the oracle. No LLM or vectors. All 27 regression tests passed with real APE and Z3, including actual store build/reuse, artifact/receipt tamper rejection, wrong trust root and simulated planner disagreement rejection.

The measured planner is used in a real experimental compilation path; it is not yet the default planner and it does not generate its own code or control the entire compiler. The store trusts local filesystem permissions, the operator-provided public key, and selected local toolchain dependencies; no rollback resistance, concurrent writer protocol, complete dependency closure or universal graph proof. Retain handwritten planner as trusted reference and explicit recovery path. No production changes.
