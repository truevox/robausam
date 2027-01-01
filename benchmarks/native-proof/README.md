# First native Rust compiler component — 2027-01-01

Marvin approved Rust as Robausam's first executable target ("Go go go yes rust"). ACE remains the linguistic IR; choice of the compiler implementation language remains separate. Rust 1.85.1, previously extracted in a private local toolchain, is pinned for this experiment. No package installation or third-party Rust crate required.

`bootstrap/specs/proof-obligations-native.robau` extends the existing proof-obligation specification only with a bounded binary transport. The frontier-authored Rust proposal constructs all four complete mathematical records natively. The trusted Python host transports prepared typed predicates as big-endian length-prefixed UTF-8 and reconstructs records for exact shadow comparison before independent Z3. No Python proposal bytecode constructs these records. No raw-user-SMT interface or new authority. The signed store extends existing BootstrapStore, binds both source specs, proposal, adapter, selected toolchain binaries/sysroot, harness and policy hashes; two compilations must be byte-identical and pass the original 258 cases. The host verifies the receipt and bytes before executing a private snapshot in network-disabled bubblewrap.

Actual result: 258/258 differential cases in both native builds, identical ELF SHA-256 `3d3dbccd08119263bbeb0719495eac40ed6b36dfc3ae8e231a5a670cdbdff756`, public-key-only warm hit. Actual Z3 and registry run: 33 generated plans, 132 complete obligation records matching the reference, 26/26 expected contract decisions (9 compatible, 11 incompatible, 6 unsupported), four registry queries and six correct native consumer outputs. Elapsed 5865.27ms end-to-end on CT223; not a controlled performance comparison. Zero LLM calls or compilation in the registry run. 40/40 regression tests, including five malformed native frames rejected, tampered binary rejected before solver, and public-key-only reuse with zero additional compiler calls. Experimental key deleted. Evidence `results.json`; retained local store `/tmp/robausam-native-proof.sueJwz`.

Reproduce with explicit private Ed25519 keypair and local pinned Rust wrapper:

```sh
python3 -m src.robausam.native_proof build --store "$STORE" --public-key "$PUB" --private-key "$PRIV" --rust "$RUST_WRAPPER"
python3 -m src.robausam.native_proof verify --store "$STORE" --public-key "$PUB" --rust "$RUST_WRAPPER"
python3 benchmarks/contracts/run.py --z3 "$Z3" --cache "$LEGACY_COMPONENT_CACHE" --out result.json --bootstrap-store "$STORE" --bootstrap-public-key "$PUB" --native-proof-rust "$RUST_WRAPPER"
```

Limitations: frontier-authored source-bound proposal, not general automatic English-to-Rust code generation or a formal proof of string/graph semantics. Rust compiler invoked by trusted stage 0; host dependencies not fully hermetic. The generated full-graph effect vocabulary remains Python-only, so the native store deliberately rejects a graph effect authorization rather than treating a Python grant as a Rust grant. Native component is opt-in in the real solver path; next integrate a fixed Rust builder into typed effects and the full graph, then demonstrate selective native change/revert. No production switch, no persistent vectors.
