# Unified discovery and reviewed source builds — 2026-12-31 / 2027-01-01 UTC

One typed search facade across the legacy floor store, previous typed store and new source-build store. Federation preserves each store's existing signature/receipt rules and separate public key; no physical database migration or weakening of verification. The same source-build function can lower unary floor and binary Boolean/arithmetic source families to a typed contract, Quod and Rust. Historical prototypes remain reproducible. An exact reviewed English dialect is used, not arbitrary natural language or an LLM. No vector search.

## Source semantics and trust

The bridge binds exact accepted source grammar to a reviewed ACE template and expected complete APE DRS, rejecting all diagnostics and mismatches. Arithmetic operand order is checked explicitly. Boolean flags use a declared 0/1 encoding in ACE; types, role bindings, result encoding and effect restrictions are retained as explicit non-ACE metadata. The legacy floor dialect is interpreted as a pure numeric function in this reviewed dialect; do not infer such default effects from arbitrary English. English→ACE equivalence relies on human-reviewed templates, not a theorem about unrestricted English. APE parses controlled sentences, not the complete programming semantics. Z3 proves mutual refinement between the reviewed typed mapping and independently phrased Quod contract properties. Quod proves the implementation against those emitted properties; native runtime tests use a separate Python oracle. These are distinct gates. The actual artifact still relies on codegen/toolchain/ABI correctness and local attestation; no arbitrary external signing or whole-binary proof. Source evidence (exact source, ACE, raw XML, bindings, two refinement proof reports) is hash-bound into signed v2 manifests. Raw APE timing and solver evidence are included in the build attestation identity, so this is not a stable pre-build cache key; semantic discovery finds existing verified artifacts before compiling. Each request revalidates ACE and mathematical compatibility; not zero parser/solver calls yet. Exact translation cache remains a next step.

## Reproduce

Use the previous component cache and typed registry from their respective experiments, plus the pinned APE wrapper, lexicon, Quod 1.13.0/Z3 4.12.1 and Rust private wrapper/toolchain manifest. Run from repo root:

```sh
python3 benchmarks/unified/run.py --ape /path/to/ape-wrapper \
 --lexicon benchmarks/ace/lexicon.pl --quod /path/to/quod-release \
 --rust /path/to/rust-wrapper --manifest /path/to/toolchain-manifest \
 --legacy-cache /path/to/component-cache --typed-root /path/to/typed-root \
 --work /path/to/new-private-directory --out /path/to/results.json
```

Use absolute tool/lexicon paths where wrappers change directory. New local Ed25519 keys are ephemeral, deleted at completion; existing typed store is queried under its original public key. Old floor entries are re-attested only through the existing reviewed local importer; no native rebuild. New v2 artifacts are issued by the trusted restricted builder, not self-declared metadata. Local scratch cache remains mutable, and no rollback-proof revocation or immutable execution handoff is claimed. Native runtime and Quod are network-disabled in bubblewrap; APE/Rust/Z3 run trusted local tools. No production services changed.

## Actual results

11 requests: all seven previously compiled capabilities discovered from reviewed English and executed without rebuilding; two new capabilities (floor-15 and reversed subtraction Y-X) built through the same source pipeline, then each rediscovered without rebuilding. 9 reuses, 2 builds, 22/22 consumer checks, 56/56 new native unit checks (7 floor boundary cases, 49 arithmetic combinations). Zero LLM calls. Eight source/ACE mutations rejected: authorization broadened and narrowed, subtraction order reversed, addition instead of subtraction, hyphenated expression parsed as a name, wrong floor threshold, unapproved effect and changed integer width. Benchmark 15.64s including registration, parser/proof/search, two compilations and runtime. Complete evidence in results.json. This demonstrates controlled templates and federation, not generalized translation or independent model source-fidelity judgment. Separate stores still exist on disk. Next: stable exact translation/build key, independent LLM proposals with counterexamples and adjudication, wider type semantics, durable trust and immutable artifact execution.
