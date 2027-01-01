# la Robausam. — Design Specification

> Historical design: ACE replaced Lojban as the active IR on 2026-12-31. See [v0.3](robausam-design-spec-v0.3.md). Original text retained below.

**A natural-language programming language with a formal Lojban intermediate representation, LLM compilation, and dual-model behavioral verification.**

| | |
|---|---|
| **Status** | Draft v0.2 — design, not yet implemented |
| **Author** | Marv (`truevox`) |
| **Repo target** | `github.com/truevox/robausam` |
| **Supersedes** | "Gist" working name (all references updated) |

---

## Abstract

la Robausam. is a programming system in which **human intent expressed in structured plain English is the source of truth.** A `.robau` source file is translated by an LLM (optionally a locally fine-tuned model) into a formal, machine-validated **Lojban intermediate representation** (the IR), grounded in the official Lojban dictionary via semantic search. That IR is then compiled — by a separate LLM, test-driven — into working code in one or more target languages. A third, independent LLM verifies that the compiled behavior matches the original English `PURPOSE`. The compiled code is a build artifact; you never hand-edit it. You edit the English, recompile, and the implementation follows.

The system exists to make the *specification* a first-class, versioned, diffable, auditable artifact — not to replace talking to a coding assistant for one-off tasks.

---

## 0. Project Identity

### The System: `la Robausam.`

Derived from the lujvo **robausami**:

| Rafsi | Root (gismu) | Meaning |
|---|---|---|
| `ro` | — | all / every / each |
| `bau` | bangu | language |
| `sam` | skami | computer / computing |

**Literal meaning:** *"Universal-Language Computing"* — the All-Language Machine.

**Grammar note:** In Lojban, a proper name (cmevla) must end in a consonant. Dropping the final vowel of *robausami* yields **la Robausam.** (the period represents the required pause). Pronounced *lah-ro-bow-sahm* — the echo of "robot" is unintentional and perfect.

### The Ecosystem

| Component | Identifier | Role |
|---|---|---|
| **The Language** | `la Robausam.` | The overarching project, philosophy, and specification |
| **The Compiler** | `robausam` | The CLI binary / executable |
| **Source files** | `*.robau` | Human intent files (`ro` + `bau` — "in every language") |
| **IR files** | `*.lojban` | Lojban intermediate representation (generated, committed) |
| **Lock file** | `robausam.lock` | Semantic content-address cache |
| **Config** | `robausam.toml` | Provider/role/target configuration |

### The Lojbanic Paradox

Lojban was originally conceived to force humans into unambiguous speech so that computers could parse human thought directly. la Robausam. inverts this: instead of forcing the human to adapt to the computer, it uses modern LLM compilation to force the computer to adapt to the human — honoring the dream of direct semantic-to-code translation while freeing the developer from rigid syntax entirely.

---

## 1. Motivation & Scope

### 1.1 The problem la Robausam. solves

When you build software by talking to a coding assistant, the **specification evaporates**. It lives only in chat history. Clear the conversation and it's gone. You're left with code and no authoritative description of what it was supposed to do. Over time you also hit context-window rot, you can't meaningfully `git diff` a conversation, and you can't hand an auditor "I yelled at the LLM until it worked."

la Robausam. makes the spec durable, versioned, human-readable, and machine-verified.

### 1.2 When to use la Robausam.

Use it when the artifact must be **maintained over time by someone other than you-talking-to-an-LLM-right-now**:

- Systems with multiple interacting components.
- Anything a team (including future-you) must read and modify.
- Compliance contexts requiring an auditable spec-to-behavior trail (FERPA, FTC Safeguards, WISP-style obligations).
- Codebases that change incrementally and must not silently drift from intent.

### 1.3 When NOT to use la Robausam.

Do **not** use it for one-off scripts, quick automations, or throwaway glue. For "make this CSV do a thing," just talk to a coding assistant directly. The dividing line: *does this need to survive past this conversation?* If no, skip la Robausam.

### 1.4 What la Robausam. does and does not guarantee

la Robausam. provides **behavioral verification against a human-readable spec** — empirically confirmed by an independent model. It does **not** provide the mathematical guarantees of Rust (memory safety by construction) or Haskell (type-theoretic correctness). Those are complementary, not equivalent. When the chosen target language has such guarantees, la Robausam. gets them as a bonus verification layer: compiling to Rust means a successful borrow-check is a fourth, formal correctness gate on top of the LLM Verifier.

---

## 2. The `.robau` Language

A `.robau` file is structured Markdown-flavored plain English. The "syntax" is a thin set of section conventions; everything inside is prose.

### 2.1 Primitives

- **`PURPOSE`** — one per file. The top-level statement of what the program is for. This is the *only* thing the Verifier LLM reads when judging the compiled output. Write it as the acceptance test, in a sentence or two.
- **`BLOCK`** — a named semantic unit, defined entirely by behavior. What goes in, what comes out, what makes the result correct, what the edge cases are. No type declarations, no error-handling boilerplate. The Compiler fills in mechanics.
- **`GLUE`** — the connective tissue. How blocks compose, when they run, what triggers what. The `GLUE` section *is* your architecture, expressed in English. Blocks are referenced by name in square brackets: `[validate a CSV row]`.

### 2.2 Example source (`ingest.robau`)

```text
PURPOSE: A CLI tool that watches a folder for new CSV files, validates them,
         and loads the clean rows into a local SQLite database.

---

BLOCK: validate a CSV row
  A row is valid if:
  - The "date" column can be parsed as a recognizable date
  - The "amount" column is a number greater than zero
  - The "vendor" column is not empty
  Returns the row unchanged if valid, or a plain-English description of what's wrong.
  An empty row is valid (skip it silently).

BLOCK: load rows into the database
  Given a list of valid rows and a path to a SQLite file:
  Create the table if it doesn't already exist, with column names from the CSV headers.
  Insert each row. If a row with the same date + vendor + amount already exists, skip it.
  Return a count: how many inserted, how many skipped as duplicates.

---

GLUE: main watch loop
  Expect one command-line argument: the folder to watch.
  When a new .csv file appears in that folder:
    Read all its rows.
    Validate each with [validate a CSV row]; collect the valid ones,
    log the invalid ones with their row number and problem.
    Pass the valid rows to [load rows into the database].
    Print a summary: N inserted, M duplicates skipped, P invalid.
  Keep watching until the user presses Ctrl+C.
```

---

## 3. The Lojban Intermediate Representation

Between English and code sits a formal IR written in Lojban. The Translator LLM produces this IR assisted by the **official Lojban semantic search MCP** (`lojban/semantic-search-mcp`), which prevents vocabulary hallucination by grounding every gismu/lujvo in the canonical dictionary.

### 3.1 Why Lojban

- **Formally specified, parseable grammar.** Machine-readable Lojban grammars and parsers exist. Translator output is formally validated — anything that doesn't parse is rejected.
- **Deterministic lujvo construction.** Domain-specific compound terms are built from root words (gismu) by a fixed algorithm — same inputs, same compound, every time. Domain vocabulary is canonical and dictionary-traceable.
- **Explicit place structure.** Every predicate has fixed argument slots (x1, x2, x3…). Arguments are grammatically required, not implied — which makes the IR a natural semantic graph (§11).

### 3.2 Lojban semantic search MCP integration

Before or during translation, the Translator queries `lojban/semantic-search-mcp` for each key concept in the English BLOCK/GLUE. The MCP returns ranked gismu/lujvo with place structures. The Translator uses these as its vocabulary budget, dramatically reducing hallucinated Lojban and ensuring dictionary-canonical terms.

This MCP serves three roles in the system:

1. **Vocabulary lookup** — Translator calls it during IR construction ("what gismu means 'is a date'?" → `detri`).
2. **Glossary seeding** — project-level domain vocabulary is built by caching and reviewing semantic search results, not by guessing (§3.4).
3. **Fine-tune grounding** — synthetic training pairs for the Translator model include semantic search results as context, teaching the model to use MCP-resolved vocabulary.

### 3.3 What the IR looks like (illustrative)

```text
# BLOCK: drani-csvkartlidatni  [validate-CSV-row]
# hash: a4f3c2b1...

(PRED: drani / x1 is correct by standard x2)
  x1 → lo .csv datni                 [a CSV data-unit]
  x2 → lo nu [conditions]:
    (PRED: detri / x1 is a date)
      x1 → lo se tcita la .DATE.      [value labeled "date"]
    (PRED: namcu / x1 is a number) + (PRED: zmadu / x1 exceeds x2)
      x1 → lo se tcita la .AMOUNT.    [value labeled "amount"]
      x2 → li no                      [zero]
    (PRED: na'e kunti / x1 is non-empty)
      x1 → lo se tcita la .VENDOR.    [value labeled "vendor"]
```

The exact Lojban surface form is the Translator's concern; the parser is the gate.

### 3.4 Domain vocabulary & glossary

Technical concepts not covered by gismu are expressed as lujvo constructed from existing gismu by the deterministic lujvo-making algorithm, assisted by semantic search. The resulting terms are stored in the project glossary.

**Override hierarchy (v1+, not MVP):**
1. System gismu dictionary (authoritative, read-only).
2. Project-level glossary (auto-generated via semantic search + lujvo algorithm; committed to repo).
3. User-level glossary (manual overrides, per-user, takes precedence over project-level).

The user-level override is a key usability feature — domain experts can register their preferred Lojban terms without touching the project glossary — but it is **not part of MVP** (§14).

### 3.5 IR content-addressing

Each `BLOCK`'s validated IR is hashed. The hash is a **semantic fingerprint**: two `BLOCK`s with different English wording that produce the same IR hash are provably semantically equivalent. This is what makes refactoring English wording free of recompilation.

---

## 4. Block Granularity & Decomposition

**Guiding principle:** minimize inter-block dependencies. More total BLOCKs with fewer dependencies each is always better than fewer BLOCKs with more. There is no input-count ceiling — the goal is dependency minimization, not arity limitation.

### 4.1 Why this matters

A BLOCK's compiled artifact is invalidated when either (a) its own IR changes, or (b) any BLOCK it depends on changes — transitively. A BLOCK with **zero dependencies** will never recompile unless its own English changes. That's the ideal. Every dependency you add is a recompilation surface you've introduced unnecessarily.

This is the same logic that drives Bazel's granular targets or database normalization: put each fact in exactly one place, make units as atomic as possible, let the composition layer assemble them. More functions is fine. Smaller blast radius per change is the goal.

### 4.2 Decomposition heuristics

- **Prefer zero-dependency BLOCKs.** A BLOCK that takes a raw input and transforms it without calling other BLOCKs will never be invalidated by anyone else's changes. These are your cache bedrock.
- **Sequential relationships split cleanly.** If BLOCK A produces something that BLOCK B consumes, they should be separate BLOCKs wired in GLUE — not one BLOCK that does both. GLUE recompiles cheaply; BLOCKs do not.
- **Constants are not dependencies.** If a value is the same across all GLUE invocations (a config path, a fixed threshold), it lives inside the BLOCK as a constant, not as a declared input. It doesn't create a dependency.
- **GLUE is the composition layer.** Decomposition pushes complexity into GLUE, where it belongs. Wiring ten simple BLOCKs together in GLUE is cheap. Changing one of those BLOCKs recompiles only that BLOCK — not the nine others.

### 4.3 Linter signal

`robausam check` reports a BLOCK's **dependency depth** (how many BLOCKs it transitively depends on) and flags BLOCKs with high depth as candidates for decomposition. Advisory, not a build failure.

---

## 5. The Compilation Pipeline

```text
*.robau source
   │  [Translation step]
   │  Semantic search MCP (gismu lookup)
   │  Translator LLM or fine-tuned local model
   ▼
*.lojban IR  ──►  Lojban parser  ──► invalid? → reject + retry
   │  per-BLOCK hash check vs robausam.lock
   ├── cache HIT ─────────────────────────────────┐
   │  cache miss                                   │
   ▼                                               ▼
Compiler LLM (TDD) → tests pass? → no → retry    compiled artifact
   │                                               ↑
   ▼                                               │
[target static gate: type-check / borrow-check]   │
   │                                               │
   ▼                                               │
Verifier LLM (independent; reads PURPOSE only)    │
   │  reject? → back to Compiler with report      │
   ▼                                               │
compiled artifact ◄────────────────────────────────┘
   ▼
robausam.lock updated; source-control commit
(.robau + .lojban + compiled code + tests + verify report + lock)
```

### 5.1 Stage detail

1. **Translate (English → IR).** Queries the Lojban semantic search MCP for vocabulary, then produces Lojban IR. Run hot (high temp OK — output is parser-gated; creativity is an asset here). Preferred runner: locally fine-tuned model (see §5.3); fallback: any capable frontier/Ollama model.
2. **Validate IR.** Formal Lojban parse. Pass → hash each `BLOCK`. Fail → retry translation; after N retries, fail the build with a diagnostic identifying which BLOCK's English is too ambiguous to formalize.
3. **Hash / cache check.** Compare each BLOCK's IR hash against `robausam.lock`. Unchanged (and dependencies unchanged) → reuse the cached artifact. Skip compilation entirely. This is **Route B** determinism — the cache provides determinism, not temp=0 (see §6).
4. **Compile (IR → code, TDD).** Compiler LLM infers tests from the IR, writes code, runs tests, iterates until green. Temperature is tunable; cache hit makes this step free on unchanged BLOCKs.
5. **Static gate (optional, target-dependent).** If the target has a compiler/type-checker/borrow-checker, run it. Failure feeds back to the Compiler. Formal, not empirical — a free bonus verification layer.
6. **Verify (independent).** Verifier LLM reads only the `PURPOSE`, generates its own test scenarios independently, runs the compiled artifact, and judges match/no-match. Must be a **different model/provider** than the Compiler (§5.2). Rejection report feeds back to Compiler.
7. **Commit.** All layers committed together.

---

## 6. Roles & Provider Routing

la Robausam. has three LLM **roles**, each independently configured, each optionally using a different provider.

| Role | Job | Temp | Provider guidance |
|---|---|---|---|
| **Translator** | English → Lojban IR (+ MCP vocab lookup) | hot | **Preferred: locally fine-tuned model** (§6.3). Fallback: any capable model. Output is parser-gated so cheaper/local is fine. |
| **Compiler** | IR → code, TDD loop | tunable | Strongest available coding model (Claude Sonnet/Opus, or Codex CLI). Quality matters most here. |
| **Verifier** | behavior vs PURPOSE | cool | **Must differ from the Compiler** (§6.2). Natural slot for Gemini CLI or a second provider. |

### 6.1 Provider abstraction

Two integration mechanisms:

- **API / OpenAI-compatible endpoints via LiteLLM** — Anthropic, OpenAI, Google API keys; Ollama (NixVox Intel Arc iGPU via `OLLAMA_INTEL_GPU=1`; or RTX 6000 box running Gemma 3 27B); local llama-server on `:8080`. All normalized through LiteLLM.
- **Subscription CLIs shelled out** — Codex CLI, Gemini CLI, Antigravity (`agy`), GitHub Copilot. Invoked as subprocesses.

### 6.2 The independence rule

**The Verifier must not be the same model as the Compiler.** A model verifying its own output shares its own blind spots. Cross-provider verification is the entire value of the two-LLM loop. If only one provider is configured, `robausam` must warn loudly that verification is degraded.

### 6.3 Locally fine-tuned Translator model (preferred)

The Translator role is an ideal candidate for a **domain-specific fine-tune**:

- **Training data:** real Lojban corpora + synthetic (English BLOCK / GLUE → validated Lojban IR) pairs generated by frontier models and validated against the Lojban parser.
- **Synthetic data generation:** include Lojban semantic search MCP results as context in each training pair, teaching the model to use canonical vocabulary.
- **Inference:** the MCP is called at inference time to supply vocabulary context before the model produces IR, further grounding output.
- **Target hardware:** runs on NixVox Intel Arc iGPU (`OLLAMA_INTEL_GPU=1`) or RTX 6000 box (48GB). Smaller-than-frontier models work because the task is narrow and well-defined.
- **Benefit:** zero API cost for translation; faster iteration; no context-window competition with the Compiler or Verifier.

Fine-tuned model training is a **v0.5–v1 milestone**, not MVP.

---

## 7. Determinism & Caching

### 7.1 Canonical approach: Route B (any-temp + cache)

la Robausam. uses **Route B** as the canonical determinism strategy:

- Let the TDD Compiler loop run warm enough to escape local optima.
- Once tests pass, **freeze and cache** the artifact against the BLOCK's IR hash.
- Each unique IR hash generates its artifact exactly once. Subsequent builds serve from cache.
- **The cache provides determinism; the IR hash is the cache key that makes it sound.**

Route A (`temp=0`, greedy generation) is available as a config option for environments that want regeneration-reproducible builds without a cache server, but it sacrifices TDD loop quality and is not the default.

### 7.2 The lock file

`robausam.lock` maps per-BLOCK:

```text
block name → IR hash → { target → artifact hash }
           → dependencies: [block names referenced via GLUE]
```

Incremental compilation: a BLOCK recompiles only if its IR hash changed, or a dependency's IR hash changed.

### 7.3 Seed note

At `temp=0`, no RNG is used, so seed is irrelevant. Above `temp=0`, a fixed seed gives *reproducibility on identical hardware/model/batch* but not cross-environment determinism (floating-point non-determinism). Route B sidesteps this by caching results rather than relying on regeneration.

---

## 8. Target Languages

### 8.1 Direct generation beats transpilation

Generate each target directly from the IR, per BLOCK. The Compiler LLM produces idiomatic output for each target. Transpiling Python→Rust via `py2many` yields non-idiomatic, hard-to-audit code; generating Rust straight from the IR yields idiomatic Rust.

### 8.2 Transpilers as an optional escape hatch

`py2many`, **Haxe**, and **Nim** earn a place — as optional tooling, not architecture:

- **Bootstrap draft** — for targets where LLM quality is lower, use the transpiler to generate a draft that the Compiler then refines, reducing TDD iterations.
- **Cross-check oracle** — transpile the Python artifact to the target and diff behavior against the directly-generated one as an extra correctness signal.

### 8.3 Recommended defaults

- **Python** — pragmatic default. Best LLM code quality, readable, fast iteration.
- **TypeScript** — best for anything with an API surface. Type system is a free extra verification layer — non-type-checking output retries automatically.
- **Rust** — for safety-critical blocks (untrusted input at volume, systems code). Borrow-check becomes a formal gate. Lower LLM quality means longer compile loops — use per-block, not project-wide.
- **C#** — strong, viable for enterprise/Windows contexts with good LLM quality.
- **Avoid** C / C++ / ASM (forces LLM to manage memory mechanics that belong below the spec layer) and Haskell (worst LLM quality in current training corpora).

### 8.4 Per-block targeting

Target is configurable per project and per block. A web handler block compiles to TypeScript; a packet-processor block in the same project compiles to Rust. The Verifier never sees the target language — it reads only the `PURPOSE`.

---

## 9. Project Layout on Disk

```text
my-project/
├── robausam.toml              # project + provider/role/target config (§10)
├── robausam.lock              # block → IR hash → artifact hash + deps
├── src/
│   ├── ingest.robau           # English source (you edit this)
│   └── auth.robau
├── ir/
│   ├── ingest.lojban          # generated Lojban IR (committed, machine-validated)
│   └── auth.lojban
├── build/
│   ├── python/
│   │   ├── ingest.py
│   │   └── ingest_test.py
│   └── rust/
│       └── auth.rs
└── verify/
    └── ingest.report.md       # Verifier's last sign-off + scenarios
```

`src/` is the only directory a human edits.

---

## 10. CLI Surface

```bash
robausam compile [path]           # full pipeline; incremental via lock file
robausam compile --target rust    # override target(s) for this run
robausam translate [path]         # English → IR only (stops before compile)
robausam verify [path]            # re-run Verifier against existing artifacts
robausam check [path]             # validate IR + lock integrity; lint block arity
robausam graph [block]            # emit semantic predicate graph for visualization (§12)
robausam clean                    # drop build/ and reset cache
robausam providers                # list configured roles → providers; health ping
robausam diff [block]             # IR-level semantic diff: working tree vs HEAD
```

**I/O contract.** Input: `robausam.toml` + one or more `.robau` files. Output: validated Lojban IR, compiled code + tests per target, verification report, updated `robausam.lock`.

---

## 11. Configuration (`robausam.toml`)

```toml
[project]
name = "invoice-system"
targets = ["python", "typescript"]

[roles.translator]
provider = "ollama"
model = "robausam-translator-v1"         # fine-tuned local model (preferred)
endpoint = "http://localhost:11434"
temperature = 0.9
mcp_vocab = "lojban/semantic-search-mcp" # vocab grounding MCP

[roles.compiler]
provider = "claude"                       # via LiteLLM (ANTHROPIC_API_KEY)
model = "claude-sonnet-4-6"
temperature = 0.4

[roles.verifier]
provider = "gemini-cli"                   # shelled out; must differ from compiler
temperature = 0.1

[compile]
max_tdd_iterations = 8
max_translate_retries = 4
determinism = "cache"                     # canonical Route B

[targets.rust]
static_gate = "cargo check"
blocks = ["packet parser", "token bucket"]

[vocab]
project_glossary = "glossary/project.toml"
# user_glossary = "~/.config/robausam/glossary.toml"  # v1+, override layer
```

Secrets resolve from environment / sops-nix rather than living in this file.

---

## 12. Visualization — the Semantic Graph

Because the IR is predicate-argument structured, **the mind map falls out for free** — it is not a separate feature to build, just a rendering of the IR.

- Center node: the BLOCK name / root predicate.
- Branches: sub-predicates (conditions, operations).
- Edges: labeled with place structure (x1, x2, x3…), showing directionality.
- Each node clickable → shows the gismu/lujvo, its dictionary gloss, and full place structure definition (pulled from the semantic search MCP).
- GLUE renders as edges *between* blocks — the dependency graph, visually.

This is strictly richer than syntax highlighting: highlighting shows lexical structure (what tokens exist); this shows *semantic* structure (what things mean and how they relate). Logical gaps are visually obvious — a disconnected node or an unfilled argument slot. `robausam graph` emits this; a small SVG/web renderer consumes it.

---

## 13. Verification & Correctness Model

Stacked correctness layers; how many you get depends on the target:

1. **TDD loop** (always) — Compiler must produce code that passes tests it inferred from the IR.
2. **Static gate** (target-dependent) — type-checker / borrow-checker / compiler. Formal, not empirical.
3. **Independent Verifier** (always) — a different model confirms behavior matches `PURPOSE`.
4. **Transpiler cross-check** (optional, §8.2) — behavioral diff against a second-derived artifact.

What this buys you: spec and implementation cannot silently diverge; behavior is checked by a party that didn't write it. What it does **not** buy you: mathematical safety guarantees — unless you target a language that provides them (TypeScript types, Rust borrow-checker), in which case layer 2 supplies them.

---

## 14. Risks & Open Questions

- **Translator quality on a low-resource language.** LLMs have limited Lojban training data. Mitigation: parser gate + retry loop + fine-tuned local model + MCP vocabulary grounding. *Open: what volume of synthetic training pairs is needed before the fine-tuned model outperforms a prompted frontier model on this task?*
- **Semantic search MCP.** The `lojban/semantic-search-mcp` is offline-friendly (per its README) — no internet dependency, no availability risk. It runs locally and is safe to depend on for cold builds.
- **Fine-tuned model training data.** Synthetic pair generation requires frontier model calls. *Open: estimated cost and data volume to hit acceptable translator accuracy.*
- **Is the IR worth its complexity for capable models?** The disambiguation benefit shrinks as models improve. The caching, auditability, multilingual authorship, and meaningful diff benefits do not. If the IR proves too costly, a degraded v0 mode (direct English → code, keying the cache on a normalized-English hash) preserves most operational value as a fallback.
- **Block arity in practice.** The decomposition principle (§4) is a guideline; it's possible to over-decompose. *Open: does the linter's two-input ceiling match real-world block design patterns?*

---

## 15. Phased Roadmap

**v0 — walking skeleton (prove the loop).**
English → code directly (skip Lojban initially), single target (Python), TDD loop + independent Verifier, `robausam.lock` caching keyed on normalized-English hash. Validates the pipeline and the dual-model value before investing in IR. Reuses LiteLLM provider routing.

**v0.5 — insert the IR.**
Add Translator + Lojban semantic search MCP integration + Lojban parser gate. Switch cache key to IR hash. Add `robausam graph`. Begin synthetic data collection for fine-tuned Translator model.

**v1 — production-grade.**
Multi-target per-block targeting. TypeScript + Rust static gates. Transpiler cross-check. `robausam diff` semantic diffs. User-level glossary override. Fine-tuned local Translator model trained and deployed. PyPI packaging, test suite, cost telemetry.

**v1+ — ecosystem.**
Visualization web app. Block library / semantic registry. `robausam` language server protocol (LSP) for editor integration.

---

## Appendix A — Worked Example (end to end)

**Source** (`src/ingest.robau`): the CSV-watcher from §2.2.

**Translate** → `ir/ingest.lojban`: Translator queries semantic search MCP ("what gismu means 'is valid/correct'?" → `drani`; "is a date?" → `detri`; "exceeds?" → `zmadu`; etc.), then produces three validated, hashed IR blocks.

**Hash check** → first build, all misses; subsequent builds where only GLUE changed recompile only the GLUE block, reusing both BLOCK artifacts from cache.

**Compile (Python, Route B)** → Compiler infers tests (valid row passes; future-dated row fails; empty row skipped; zero amount rejected), writes `build/python/ingest.py` + `ingest_test.py`, iterates to green.

**Verify** → a different model reads only the `PURPOSE` ("watches a folder… loads clean rows into SQLite"), drops a sample CSV in a temp folder, runs the artifact, confirms rows landed in SQLite and bad rows were logged but not inserted. Sign-off written to `verify/ingest.report.md`.

**Commit** → `src/` + `ir/` + `build/` + `verify/` + `robausam.lock` — one coherent changeset whose diff a non-programmer can read.
