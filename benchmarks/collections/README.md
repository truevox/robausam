# Reviewed typed records and bounded collection composition — 2027-01-02

The experimental CLI now supports `batch` for ordered composition of pure
collection transformations. Each source declares named record fields, signed
integer widths, a list bound (1..256) and no external action. Input may be an
empty list. The reviewed grammar supports:

- Map: add or subtract two declared i32 fields, producing a named i64 field.
- Filter: retain records whose declared i32/i64 field is strictly greater or
  less than a bounded integer literal; preserve order and duplicates.
- Fold: sum a declared i32/i64 field to a named i128 field, and count records
  in a named i64 field.

Schema matching is exact, including field order and collection bound; no
implicit conversions. Input records must have exactly the declared fields.
Duplicate JSON keys, booleans masquerading as integers, out-of-range values,
and undeclared effects are rejected. JSON output uses exact decimal integer
tokens; clients using IEEE-754 numbers must use a big-integer-aware parser
for values outside their safe integer range.

The reviewed source is lowered to typed bindings and checked against the
actual APE collection-return shape. APE does not independently establish
the map/filter/fold semantics; these are explicit reviewed bindings.
Z3 checks map arithmetic range, filter comparison equivalence, or the fold
accumulator/count inductive bound. These are mathematical local properties,
not proof of the whole binary. Rust is specialized from validated operation
identifiers, field indices, widths and constants. Field names are not injected
as arbitrary code. The native planner shadow-checks graph identities. Each
component compiles twice, compares bytes, and passes 57 independent fixtures
per binary before signing. All live results are also compared with a separate
source-level Python oracle. Runtime receives only structured values via bounded
transport in a network-disabled sandbox.

## Usage

Initialize a fresh trusted experimental workspace using the toolchain arguments
documented in ../everyday-cli/README.md. Then:

```sh
bin/robausam --workspace "$WORKSPACE" --signing-key "$SIGNER" batch \
  examples/collections/balance.robau examples/collections/positive.robau \
  examples/collections/summary.robau \
  --inputs '[{"received":12,"sold":5},{"received":3,"sold":9},{"received":18,"sold":4}]'
```

Expected outputs: {"total":21,"count":2}. An unchanged program can execute
without a private signer. The CLI code hash is part of the cache policy, so
previous experimental source selections may require fresh signing after this
revision; there is no silent re-signing.

## Measured CT223 evidence

| Run | Native compiler calls | Solver checks |
| --- | ---: | ---: |
| Initial map/filter/fold | 6 | 3 |
| Empty input | 0 | 0 |
| Order and duplicates | 0 | 0 |
| Change filter threshold | 2 | 1 |
| Revert | 0 | 0 |
| Addition map at i32 boundaries | 2 | 1 |
| Negative threshold filter | 2 | 1 |
| Fold 256 maximum i64 values | 0 | 0 |

Six signed artifacts, 342 distinct fixture cases and 684 native fixture
executions (two binaries per artifact). All eight CLI runs passed their
assertions, including exact 128-bit total 2361183241434822606592 and empty
summary zero/count zero. Changing only the filter reuses both other signed
component receipts, while downstream graph identity changes; revert recovers
the original integration identity. Eleven invalid/tampered requests denied
with no new artifact entries. Public-key-only execution passed after the
experimental signer was deleted. 46/46 targeted tests with real APE/Z3.
No LLM calls. See results.json.

## Boundaries

Bounded reviewed record/list dialect, not general nested data types or
higher-order functions. Exact source reuse, not general semantic reuse for
collection expressions. Separate signed collection cache, no collection
revocation ledger yet. Trusted host handles serialization, sandboxing and
signing; independent review and autonomous source synthesis remain outstanding.
No production deployment or persistent vectors.
