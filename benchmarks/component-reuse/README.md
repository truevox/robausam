# Independent component reuse — 2026-12-31

Experimental extension of `../walking-skeleton`: two individually verified Quod→Rust blocks, compiled into separate Linux ELF shared libraries (`cdylib`), with a stable C ABI. A reviewed handwritten C caller is compiled separately into an object. No LLM, no vector cache, no production changes. The exact restricted English grammar and reviewed ACE-to-Quod mapping from the walking skeleton still apply. This demonstrates actual binary reuse, not a general natural-language compiler.

## Reproduce

Use the pinned tools and private wrappers described in `../walking-skeleton/README.md`; additionally require a C compiler, linker, and bubblewrap. Run from this directory with a fresh private cache:

```sh
python3 run.py floor-zero.robau floor-five.robau --x -5 \
  --ape /path/to/ape-wrapper --quod /path/to/quod-release \
  --rust /path/to/rust-wrapper --toolchain-manifest /path/to/manifest \
  --cache /path/to/private-cache
```

Repeat with the same two sources and `--x 42`, then replace the first file with `floor-ten.robau`, repeat, and revert. The stable boundary explicitly permits different floor thresholds: each function accepts and returns i64 and its result is at least the input and nonnegative. The caller depends only on the shared ABI and general guarantee, not an exact threshold. The exact behavior of each block is independently specified and proved in Quod. The shared guarantee follows from the restricted operation and nonnegative threshold, not a separately solver-checked interface proof. Do not use interface-only reuse where callers rely on a changed exact behavior.

## Actual results

| Run | A/B/glue | APE/Quod/rustc | C compile/link | New unit/integration cases | Output | Elapsed |
|---|---|---|---|---|---|---|
| Cold | miss/miss/miss | 2/2/2 | 1/1 | 21/12 | -5 → 5 | 1458.40 ms |
| Warm | hit/hit/hit | 0/0/0 | 0/0 | 0/0 | 42 → 42 | 110.79 ms |
| A 0→10 | miss/hit/hit | 1/1/1 | 0/1 | 12/15 | -5 → 10 | 3335.59 ms |
| Changed warm | hit/hit/hit | 0/0/0 | 0/0 | 0/0 | 42 → 42 | 129.82 ms |
| Revert | hit/hit/hit | 0/0/0 | 0/0 | 0/0 | -5 → 5 | 97.21 ms |

All calls above are build/verification calls; every run executes the actual program and checks its output, and the toolchain fingerprint includes a C compiler version query. Warm results skip parsing, proof and compilation, not all subprocesses. Timings are not controlled performance measurements. All unit and integration checks passed. The changed block's contract hash stayed the same, its artifact hash changed; B and glue object hashes remained identical. ELF readelf confirmed both shared libraries as NEEDED with $ORIGIN RUNPATH. The two linked launcher binaries were themselves byte-identical; their *artifact sets* and integration receipt keys differ because the first library differs. No assumption that executable hash alone identifies a program. Returning to the previous artifact set reused its complete cached integration receipt. A corrupted B library in a disposable copy was rejected before linking/execution. Existing DAG planner tests 9/9 passed.

## Design and limits

The actual DAG planner drives per-block build/unit keys and an interface-only glue build key. Integration keys also incorporate real hashes of both libraries and the caller object. Unit tests invoke the compiled shared libraries using ctypes in a network-disabled sandbox; integration tests invoke the linked executable in the sandbox with an independent max(a,b,x) oracle. Quod proof is of the restricted source contract, not proof of the native code, C glue, FFI, or source fidelity for general English. The cache trusts local receipts, trusted compiler wrappers and operator-maintained toolchain manifest. No signature, concurrency safety, revocation or complete hermetic runtime dependency tracking; hashes detect artifact-only corruption, not adversarial rewriting of both artifact and receipt. Quod and runtime use bubblewrap; Rust/C compilers and APE use trusted local wrappers. No dynamic replacement in a running process, Wasm, general LLM translation or arbitrary DAG execution demonstrated. Block labels are part of identities; cross-project name-independent reuse is future work.

Raw JSON run reports, proof logs, ABI adapters, APE outputs, receipts, and readelf output are retained in this directory. Local native artifacts reside at `/tmp/robausam-components-20261231`, not committed. Next: generalized typed block IR, independent fidelity checks, reusable library registry with signed artifact receipts and safe capability-restricted host, and then cross-project reuse.
