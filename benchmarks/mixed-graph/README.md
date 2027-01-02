# Mixed Rust/Python compiler graph, 2027-01-02

The generated coordinator now supports a fixed rust-native-v1 builder action, and the generated and reference effect planners require agreement between the action and its builder. The source declaration and host policy explicitly permit Rust compilation for the proof component. The stage-0 adapter, not generated plans, chooses the pinned compiler path and arguments. The native proof generator uses the existing bounded binary transport and independently checked Rust proposal. Python remains the bootstrap language for planner, effects and coordinator.

The experimental mixed graph runner creates a separate verified recovery control plane (planner, effects and coordinator), then uses those generated components in reference-shadow mode to plan the four target components. It scopes intrinsic identities to individual blocks and binds coupled dependency keys into graph-specific signed component receipts. A changed block no longer contaminates every component through a global key. Cache hits must verify signatures, exact identity, artifact bytes and effect authorization. The entire generated plan is authorized and preflighted before any target build, and the host executes only fixed store operations. No arbitrary commands/paths or signing authority from generated code.

## Measured CT223 run

`python3 benchmarks/mixed-graph/run.py --work /private/new-directory --out results.json --z3 /path/to/z3`

| Run | Rust compiler calls | Python compiler calls | Test batches | Elapsed |
| --- | ---: | ---: | ---: | ---: |
| cold | 2 | 6 | 8 | 5521.22 ms |
| warm | 0 | 0 | 0 | 829.31 ms |
| changed | 2 | 4 | 6 | 2971.35 ms |
| reverted | 0 | 0 | 0 | 697.35 ms |

Each cache miss compiles twice, compares both artifacts byte-for-byte, and runs the component differential corpus twice (planner 615, proof 258, effects 424, coordinator 424). Recovery control-plane setup is separate: three cold component builds, each compiled twice. Timings include planning, target build/cache verification and read-back, not the subsequent live Z3 smoke check or recovery setup.

The alternate native proposal changes the implementation of conjunction construction, preserving the source contract. It has a different native artifact hash. Proof and the two explicitly coupled downstream components rebuild; the unrelated planner retains its exact build and receipt identity. Reverting recovers all four original signed receipts, not merely equivalent artifact bytes. All four runs pass an actual Z3 compatibility smoke check using that run's signed native proof component. Warm/revert use no private key. No model calls. A missing native compiler grant is rejected by both generated and reference effect planners before creating the target store; tampered native cache bytes are rejected rather than silently recompiled. The ephemeral signing key is deleted. Results contain public metadata and hashes only; local stores are retained for inspection.

## Limitations

This is an experimental mixed-target build graph, not full self-hosting or an installed compiler. The recovery control plane is still used for live planning, stage zero still executes and signs, and the native source is a frontier-authored implementation bound to reviewed source, not automatic general English-to-Rust generation. The dependency graph is conservatively coupled: downstream components rebuild even when their own proposal and produced bytecode remain unchanged. The graph has per-component signed receipts but no new independently signed aggregate bundle format. Trusted local toolchain and filesystem assumptions remain; independent security review and host migration remain outstanding. No production switch.
