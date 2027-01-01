# Generated build coordinator and self-successor build — 2027-01-01

The third generated component is a pure, declarative build-action planner. It does not open files, check signatures, invoke tools, write artifacts, or accept arbitrary commands. The trusted stage-0 host supplies cache status only after verifying signed component receipts. The generated plan can request only `reuse-verified`, `compile-python-bytecode`, `test-component`, and `publish-successor`. The host independently validates the exact action sequence, component keys, source hashes, safe artifact basename, builder and test-suite identifiers. The only compiler action currently enabled is fixed CPython checked-hash bytecode compilation. Test suites are selected from a fixed allowlist. No shell command, arbitrary path, executable, URL or environment variable comes from the generated plan.

The reference computes longest dependency depth recursively and sorts by (depth, name). The generated proposal uses Kahn's topological algorithm with sorted ready batches. They are intentionally different implementations with the same canonical output. The 424 fixtures include fixed graphs, malformed inputs, duplicate and unknown dependencies, cycles, stale dependency states, unknown builders/tests, invalid hashes, path attacks, `.`/`..` artifact names, unhashable values and 400 seeded DAGs. Both bytecode builds are checked against all fixtures and must be byte-identical.

## Reproduce

From the repository root, create a local Ed25519 keypair in a private scratch directory; keep the private key mode 0600 and never commit it. Build all three components into the same store so the receipts share a trust root:

```sh
python3 -m src.robausam.bootstrap build --component planner --store "$STORE" --public-key "$PUB" --private-key "$PRIV"
python3 -m src.robausam.bootstrap build --component proof --store "$STORE" --public-key "$PUB" --private-key "$PRIV"
python3 -m src.robausam.bootstrap build --component coordinator --store "$STORE" --public-key "$PUB" --private-key "$PRIV"
python3 -m src.robausam.bootstrap self-build --store "$STORE" --public-key "$PUB" --private-key "$PRIV" --output "$SUCCESSOR"
```

Each component build can be repeated with public key only to verify cache reuse. `self-build` requires all three verified receipts. The generated planner computes build identities for planner/proof/coordinator. The generated coordinator sees planner and proof as verified dependencies and coordinator itself as missing, then emits its own successor actions. The host verifies the exact plan, compiles the coordinator proposal twice with the fixed stage-0 Python bytecode builder, executes the generated successor in a network-disabled sandbox against all 424 independent fixtures, requires byte-identical output to the stage-1 coordinator, and only then publishes a signed receipt. The receipt is verified again after publication.

## Result

CT223: all three cold builds and public-key-only warm verifications passed (planner 615 cases, proof 258, coordinator 424). The generated coordinator planned exactly five actions: reuse planner, reuse proof, compile coordinator, test coordinator, publish coordinator. The host executed the allowlisted actions. Stage-2 successor SHA-256 equals stage-1 coordinator SHA-256 `43daef3a65bced5c0fc83533727d5761487e270770d804f0aaab165c83c9391a`; artifact 6,550 bytes. Ed25519 signature independently verified using public key only; successor was re-executed independently against 424/424 fixtures. 32/32 full repository tests passed with real APE and Z3. Retained local store/public key/signed successor at `/tmp/robausam-coordinator-final.Oj4077`; private key deleted. Results file contains public key and signature only.

## Exact claim boundary

This is a **self-directed, reproducible successor build**: a generated coordinator plans its own successor, and a constrained stage-0 host carries out the plan. It is not full self-hosting: stage 0 still compiles Python bytecode and owns all filesystem/process effects. The generated coordinator does not generate source code. The proof generator is verified as a required compiler dependency but does not formally prove the coordinator's graph semantics; those are supported by independent differential tests. No production default changed, no remote signing authority, no persistent vectors. Next: migrate the fixed host executor's action protocol into a typed, capability-limited effect system, then have a generated coordinator drive a successor build of the whole compiler graph.
