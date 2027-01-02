# la Robausam.

A natural-language programming language with a formal Attempto Controlled English (ACE) intermediate representation, verified component compilation and reuse.

`la Robausam.` treats structured plain English as the source of truth. A `.robau` source file is translated into a validated ACE and computational intermediate representation, compiled into target-language code, and checked against all explicit source requirements.

Status: experimental working compiler for a restricted, reviewed pure scalar dialect. The native compiler graph has four verified Rust subsystems; the everyday CLI uses native planning/proof generation and a trusted Python host. General natural-language compilation and full self-hosting are not implemented.

## Repository Layout

- `docs/robausam-design-spec-v0.3.md` — current ACE and incremental-build design.
- `docs/robausam-design-spec-v0.2.md` — historical Lojban design, superseded where v0.3 differs.
- `benchmarks/ace/` — reproducible ACE research.
- `src/robausam/build_keys.py` — experimental build planner.
- `.gitignore` — generated build, cache, and local environment exclusions.

## Working CLI

Use `bin/robausam --help` to initialize an explicitly trusted local workspace and compile or run reviewed source files. Ordered input files form a type-checked sequential pipeline. Exact signed selections run without a private key. See [the everyday CLI guide and reproducible experiment](benchmarks/everyday-cli/README.md).

## Planned broader CLI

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
