# ACE intent fidelity research

Status at experiment time: candidate IR. Marvin subsequently approved ACE on 2026-12-31; see [v0.3](../../docs/robausam-design-spec-v0.3.md). Owner principle: formalize expressed intent, never rewrite or complete it. Neither embeddings nor vector similarity participate in this benchmark.

## Reproduce

Build [Attempto/APE](https://github.com/Attempto/APE) at `5f4d5354a45fb772763bf1a9543f508f15b28982` with SWI-Prolog 9.2.9 (`make install` in APE); follow upstream installation instructions including SWI library indexes. Then run:

```sh
python3 benchmarks/ace/run.py --command /absolute/path/to/ape.exe --out /tmp/ace-results.json
```

The recorded environment used an isolated extraction of Debian packages, not a system-wide installation. `corpus.json` contains 21 manually authored candidate/alteration pairs and three probes; `lexicon.pl` provides explicit domain vocabulary. The parser is run with guessing disabled. `parser-results.json` includes raw DRS, FOL, warnings, paraphrases, timing and input hashes. A fresh process is used per invocation. The runner strips numeric source-location suffixes and compares the resulting FOL text; this is a conservative serialization check, **not** a theorem prover or full canonicalizer. Mutants are constructed by the author, not independently sampled. No executable code generation was evaluated.

## Results, 2026-12-31

- 23/24 parsed (all 21 controlled candidates); 20/24 matched normalized FOL on round trip (18/21 candidates); all 21 candidate/alteration pairs distinguished. Median initial invocation 52.68 ms on CT223. No claims about general performance.
- Identity, file possession, conjunction: three cases have different serialization on round trip, including reordered predicates and variable allocation. This is not evidence of semantic inequivalence, and prohibits using raw text hashes as a semantic equivalence test.
- Ambiguous attachment parsed without a warning and chose an event modifier. That is a **fidelity failure** for ambiguous source, despite matching round-trip serialization.
- Temporal ordering rejected; do not drop ordering or assume a conjunction implies temporal sequence.
- Modal scope: unbound file inside `can` caused the earlier ownership example to lose its identity. Explicit outer variable binding preserved references in this test; the redundant copular formulation needs semantic review. `can` denotes possibility, not inherently authorization; permission and obligation require separately defined computational semantics.
- The exception candidate avoids adding skip behavior, but the natural-language exception can also imply a prohibition against rejecting empty rows; this remains a review case. The `ambiguous_scope` probe is exploratory, not a labeled ambiguity gold.
- Cardinality is represented explicitly in DRS; not a proof of runtime cardinality enforcement. APE uses reified lexical predicates; a valid parse is not a complete executable contract.
- Source/candidate fidelity is not independently adjudicated. The human-authored candidates are working hypotheses, not certified ground truth. The source's definite noun phrase may carry context not represented by an indefinite noun phrase. Do not count parser success as source fidelity.

## Next steps

Compare LLM translations of the identical frozen source cases, with blind human/independent-model assessment of additions, omissions, changed scope, and appropriate abstention. Keep ambiguity separate from unsupported constructs and unspecified implementation. Qualify ACE against the frozen cases; Lojban comparison retired by subsequent owner decision. Evaluate typed logical canonicalization (alpha-renaming, safe conjunction sorting, bound-variable scope) and adversarial mutations before using semantic hashes for executable reuse. Do not claim equivalence from a string hash. Retain exact source and link every normalized requirement to its source span. No vector IR.

`servo_probe.py` submits at most one synthetic batch through a configured OpenAI-compatible gateway. It is optional and does not start or reconfigure inference services. No credentials are printed or committed. Environment variables `ROBAUSAM_API_BASE`, `ROBAUSAM_API_KEY`, `ROBAUSAM_MODEL` are supported; the existing local Hermes configuration can also be used. Its eight source prompts are an initial probe and are not all identical to the 24-case parser corpus, so scores must be reported separately. Model output must be manually evaluated, not assumed correct on successful parsing.

### Live Servo attempt

The eight-case `servo-qwen4` request timed out at the 100-second client deadline without a returned completion. A subsequent gateway model-list request succeeded and confirmed the alias was listed; model-list availability does not prove inference availability. The failed attempt is recorded in `servo-batch-result.json`, with no fabricated fidelity score. No service settings were altered.

A separate one-case retry succeeded in 23.18 s: source and output `A program sorts a list.` The returned ACE parsed without warnings and matched the reference FOL serialization. This is a single easy case, not a model accuracy estimate. Raw evidence is in `servo-single-result.json`.
