# Walking skeleton: exact English → ACE → Quod → Rust → executable reuse

Experimental, narrow, manually reviewed implementation. **Not a general natural-language compiler.** Owner-approved ACE direction remains unchanged; Quod and Rust are being qualified, not automatically selected for all programs.

## Reproduce

Linux x86-64; Python 3; bubblewrap with working unprivileged namespaces; pinned APE commit `5f4d5354a45fb772763bf1a9543f508f15b28982` built with SWI-Prolog 9.2.9; Quodlang v1.13.0 official release with its Z3; Rust 1.85.1. See `../ace/README.md` and `../backends/README.md` for pins. Provide executable wrappers for APE and rustc (with sysroot if using a private toolchain), Quod release directory, and an operator-maintained manifest of the toolchain dependencies. The wrappers must be trusted. No global installation was made on CT223; Debian Rust packages were extracted privately. No credentials or networked model calls are required.

```
python3 run.py floor-zero.robau --x -5 \
  --ape /path/to/ape-wrapper --quod /path/to/quod-release \
  --rust /path/to/rust-wrapper --toolchain-manifest /path/to/toolchain-manifest.txt \
  --cache /path/to/private-cache
```

Repeat with `--x 42` and the same source. Then repeat with `floor-ten.robau` and switch back. APE is invoked with the existing explicit lexicon; warnings and unexpected DRS are rejected. The supported source grammar is intentionally exact and only covers the signed-i64 floor operation with a threshold 0–999 (same return value and threshold). Two reviewed fixture thresholds (0 and 10) were actually tested. The source is retained verbatim; the explicitly typed source domain is carried into Quod's precondition. English-to-ACE is a reviewed deterministic template. ACE-to-Quod is a reviewed domain mapping guarded by an exact DRS pattern check (not a general AST translator). The compiler uses Quod's actual proof/codegen gate and compiles the generated source with rustc. The CLI harness is handwritten. Native runtime output is checked against a separate Python `max(n,x)` oracle; no independent model was involved. Runtime subprocesses and Quod run in network-disabled bubblewrap namespaces, with a clean environment and no home directory. APE/rustc run locally with trusted wrappers. No production configuration changes.

## Measured results (2026-12-31, CT223)

| Scenario | Result | Build calls (APE/Quod/rustc) | Elapsed |
|---|---|---|---|
| floor 0, first cold | -5 → 0; 2 proof obligations; 9/9 runtime checks | 1/1/1 | 9834.41 ms |
| floor 0, warm | 42 → 42 | 0/0/0 | 102.94 ms |
| floor 10, cold | -5 → 10; 2 proof obligations; 12/12 runtime checks | 1/1/1 | 2985.26 ms |
| floor 10, warm | 42 → 42 | 0/0/0 | 107.00 ms |
| revert to floor 0 | minimum i64 → 0 | 0/0/0 | 76.55 ms |
| floor 0, separate cold cache | -5 → 0, identical executable SHA256 | 1/1/1 | 1691.74 ms |

All six runs used zero LLM calls, including cold, because the restricted mapping is deterministic. Warm path performs integrity checks and one execution with oracle comparison, not fresh proof or recompilation. Same exact source+toolchain identity produced identical binary on the repeat; different source produced different key and binary. Tampering with a disposable copy of the executable caused rejection, and an unsupported source with mismatched return/threshold was rejected. Existing build-key unit suite 9/9 passes. The two executable variants are retained locally, not committed; their raw hashes and exact generated inputs/code, APE XML, proof logs and oracle outputs are in `evidence/`. `cold-zero.json` transcribes the first tool output; remaining JSON reports come directly from the runner. Timings include cache-key hashing, relevant subprocess startup, and execution; are not controlled speed benchmarks. Native executables about 391 KiB apiece.

## Trust limits

This is a single-function executable cache; the earlier DAG planner is not wired into it, and independently linked multi-block executables have not been demonstrated. Mathematical proof is of the Quod function against its explicit contract, not proof of English fidelity, codegen correctness, CLI correctness, or the entire executable. The reviewed template is narrow; unknown syntax fails closed. No assertion of semantic equivalence for paraphrases. The cache is private and locally trusted: hashes catch accidental corruption or artifact-only tampering, not an attacker who can replace both receipt and artifact. No signing, revocation, fully hermetic dependency fingerprinting, concurrency coordination, or hostile-cache protection yet. Toolchain manifest is operator-attested. It includes hashes of the pinned release and packages used, but not automatic exhaustive tracking of installed toolchain files, compiler/linker system libraries, sandbox executable, and runtime state. No production deployment. Next: independent LLM source→ACE fidelity trials; explicit typed contract schema with proof-backed mapping; receipt hardening; two separately linked blocks with selective recompilation, runtime capability confinement, and actual artifact-bound dependency receipts.
