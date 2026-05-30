# la Robausam.

A natural-language programming language with a formal Lojban intermediate representation, LLM compilation, and dual-model behavioral verification.

`la Robausam.` treats structured plain English as the source of truth. A `.robau` source file is translated into a validated Lojban intermediate representation, compiled into target-language code, and independently verified against the original `PURPOSE`.

Status: draft design, not yet implemented.

## Repository Layout

- `docs/robausam-design-spec-v0.2.md` — current full design specification.
- `src/` — future implementation source.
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
- IR files: `*.lojban`
- Config: `robausam.toml`
- Lock file: `robausam.lock`

See the design spec for the full architecture and roadmap.
