# EG2 capability discovery benchmark — 2026-12-31

Marvin approved evaluating optional EmbeddingGemma 2 discovery after the structured registry experiment. Corpus and runner frozen before inference in commit 367ab93. This is a synthetic, manually authored pilot, not a production library or formal verification benchmark.

26 descriptions, 20 queries (19 with relevant candidates, one with none); deliberately confusable signatures, direction, duplicates, permission conditions, side effects and numeric guarantees. Compare token BM25, normalized EG2 cosine ranking, reciprocal rank fusion (constant 60), exact input/output and allowed-effect filter, and combinations. Structured-only ranks alphabetically by ID, not a learned ranking. All relevance labels are hand-authored; only the previous integer floor registry has a real compatibility gate. No arbitrary contract checker was added here.

## Model and privacy

Real direct CPU worker on home CT227 Praesepe-1, health-confirmed `google/embeddinggemma-2` revision `f9972ac22e696a105c482202646979e33e4b5a1e`, 768d. Existing worker source inspected: role-specific encode_query / encode_document, no embedding persistence in that handler. Avoided the normal persistent-cache gateway by authorized SSH to the direct loopback worker. No configuration or service changes. Two sequential requests: 26 document embeddings, 20 query embeddings. Captured vectors only in process memory, no vector files or printed vectors; only rankings, metrics, timings and model identity persisted. This does not assert absence of ordinary service logs. Synthetic descriptions only, no private user content. Reproduce with authorized direct-worker SSH host: `python3 benchmarks/retrieval/run.py --host <authorized-host> --out /path/to/results.json`. Requires existing SSH trust and worker; no new service or credentials.

## Results

| Method | Top-1 hit | Recall@3 | Recall@5 | MRR |
|---|---:|---:|---:|---:|
| BM25 | .5263 | .6447 | .8026 | .6445 |
| EG2 | .7368 | .9211 | .9342 | .8409 |
| Hybrid | .6316 | .8158 | .8158 | .7553 |
| Structured | .6316 | .8684 | 1 | .7719 |
| Structured + BM25 | .7368 | .8684 | 1 | .8333 |
| Structured + EG2 | .7368 | .9211 | 1 | .8439 |
| Structured + hybrid | .7368 | .9211 | 1 | .8526 |

Recall averages fraction of labeled relevant items retrieved (not top-k hit rate). 19 positive queries; no-match query excluded from retrieval metrics and reported separately. Structured metadata reduced candidate count to 2.58 on average; all relevant items survived. EG2 top-one hit did not improve over structured BM25 in this pilot. Even with the structural filter EG2 incorrectly ranked dedup above duplicate-preserving ascending sort, admin-or-owner above owner-only deletion authorization, and abs above floor-10 for minimum-seven. No-match case retained five structurally compatible but behaviorally wrong candidates. A semantic ranker must never authorize reuse. Full structured scan (no truncation) plus deterministic/proved contract implication is the intended acceptance path; unsupported or unknown must fail closed. Only the earlier narrow floor gate actually implements this. Corpus labels do not prove behavior.

Document batch 13.60 s, query batch 9.90 s (includes SSH and inference); local ranking 50.19 ms for all methods. Not a controlled throughput benchmark; no warm persistent vector index or GPU route tested. Given small candidate pools and equal top-one hit rates after filtering, keep lexical/structured as cheap default and optionally use EG2 to improve discovery order for vague or larger pools. Do not persist vectors without further decision; no production integration or model deployment. Evaluate larger realistic registry, held-out labels, latency and the number of costly proof attempts saved before automatic use. RRF not clearly better than EG2 alone, so no production fusion policy selected.
