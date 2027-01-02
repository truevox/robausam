# Native Rust effect planner — 2027-01-02

The third generated compiler component migrated to Rust. Its bounded tree transport preserves string, array and map structures; unsupported scalar types are represented by a rejecting tag. Native code independently validates schemas, hashes, declaration/grant membership and subset, source and receipt binding, build/cache action sequences and exact output effect records. The host supplies canonical JSON digests as transport metadata and compares the full reconstructed output with the independent Python reference. No crates; no ambient filesystem/process/network/signing authority. Both Rust and Python now reject a supplied host-grant bootstrap receipt key that disagrees with its source declaration. The source and host policy now grant the fixed native builder to proof, effects and coordinator.

Native fixture results: 436/436, 408 accepted and 28 rejected; two independent compilations byte-identical, public-key-only cache hit. Five malformed input frames rejected, including duplicate object keys, invalid tag, truncated data, trailing data and oversized count. Artifact SHA256 a9bf333e46ac961b9e42c7a54eff01227f00d68efaa15477ee580a9afb2f4c09.

Actual five-generation run using native proof, effects and coordinator, Python build-key planner:

| Generation | Target compile calls | Elapsed ms |
| --- | ---: | ---: |
| G1 | 8 | 9515.81 |
| G2 | 8 | 8086.01 |
| G3 warm | 0 | 1602.03 |
| G4 proof change | 6 | 7073.01 |
| G5 revert | 0 | 1841.74 |

G2 fresh store built using G1 controls; all four artifacts reproduced byte-identically. Warm and revert recover exact signed receipts. All five live Z3 smoke checks passed. Wrong parent, tampered control and missing native grant rejected, the latter two before target writes. All five manifests reopen public-key-only after ephemeral key deletion. No model calls. Initial recovery and signing excluded from target timings. Local evidence /tmp/robau-native-effect-graph.pTmxhP/run. Reproduce with benchmarks/successive-generations/run.py --native-effects, explicit work/output paths and local Z3.

Still experimental: host owns execution/signing, computes JSON transport metadata, and retains reference shadow checks; no full autonomous compilation or proof of arbitrary source fidelity. No production switch, no vectors. Next migrate the build-key planner to Rust.
