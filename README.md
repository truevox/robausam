# la Robausam.

A natural-language programming language with a formal Attempto Controlled English (ACE) intermediate representation, LLM compilation, and dual-model behavioral verification.

`la Robausam.` treats structured plain English as the source of truth. A `.robau` source file is translated into a validated ACE and computational intermediate representation, compiled into target-language code, and independently verified against the original `PURPOSE`.

Status: design and experimental parser/build-key prototypes; full compiler not yet implemented.

## Repository Layout

- `docs/robausam-design-spec-v0.3.md` — current ACE and incremental-build design.
- `docs/robausam-design-spec-v0.2.md` — historical Lojban design, superseded where v0.3 differs.
- `benchmarks/ace/` — reproducible ACE research.
- `src/robausam/build_keys.py` — experimental build planner.
- `.gitignore` — generated build, cache, and local environment exclusions.

## Target CLI

```bash
robausam compile [path]
robausam translate [path]
robausam verify [path]
robausam check [path]
robausam graph [block]
robausam diff [block]
```

## Project Identity

- Language: `la Robausam.`
- Compiler binary: `robausam`
- Source files: `*.robau`
- IR files: `*.ace` (proposed linguistic IR extension)
- Config: `robausam.toml`
- Lock file: `robausam.lock`

See the design spec for the full architecture and roadmap.
