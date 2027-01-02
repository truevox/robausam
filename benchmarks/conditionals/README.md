# Reviewed two-branch conditionals — 2027-01-02

The controlled dialect now accepts explicit unary signed i64 threshold comparisons (less/greater than 0..999) with integer or Boolean return branches, and binary signed i32 comparisons with i64 branches consisting of X, Y, X +/- Y or Y +/- X. Both branches, return type and no-external-action declaration are mandatory. No nesting, arbitrary expressions, implicit conversions or unsupported literals. Parsing a source into the reviewed grammar is not a guarantee that the subsequent proof gate accepts it.

ACE representation shares the same input referents across both branches. The expected DRS is constructed from reviewed structures; actual APE must agree exactly and emit no diagnostics. Boolean outputs are explicitly encoded as 1/0 in ACE and bound to Boolean computational values. Quod contracts express extrema, distance and classification through result properties; other branches use implications and algebraic relations. Bidirectional Z3 refinement is mandatory. The initial branchwise distance contract was rejected by Quod as restating the implementation; the gate was retained and the contract strengthened. An independent runtime oracle parses the reviewed source by separate fixed separators and tests boundary values.

## Actual CLI results

| Run | Native compiles | Z3 checks | Program ms |
| --- | ---: | ---: | ---: |
| Distance / cap / classify | 3 | 48 | 4107.73 |
| Warm | 0 | 0 | 153.01 |
| Minimum | 1 | 24 | 4533.44 |
| Equivalent reversed distance | 0 | 8 | 450.17 |
| Change threshold to 20 | 1 | 24 | 1453.06 |
| Revert | 0 | 0 | 152.65 |

Five signed native Rust components passed 122 runtime oracle cases. All six CLI runs passed output assertions; reversing the distance comparison and operands reused the exact original artifact after compatibility proof. Threshold change rebuilt only the classifier; revert recovered original integration identity and source selections. Four invalid sources rejected before artifact creation (missing branch, mixed branch types, missing effect declaration, unsupported negative literal). Four mutated ACE comparisons rejected by live parser/DRS regression. Targeted regression 28/28 with real APE/Z3. Public-key-only execution still passed after deleting the ephemeral signer. No model calls. Timings exclude workspace initialization and fingerprinting.

## Reproduce

Initialize a local workspace using the tool paths documented in ../everyday-cli/README.md, then:

```sh
bin/robausam --workspace "$WORKSPACE" --signing-key "$SIGNER" run \
  examples/conditionals/distance.robau examples/conditionals/cap.robau \
  examples/conditionals/reorder.robau --inputs '[[7,3],[3,7],[0,20],[2147483647,-2147483648]]'
```

Expected outputs: [true,true,false,false]. Repeat without signer for an exact hit. See results.json for actual measurements, signed manifest identities and oracle counts. The retained experimental workspace has no private signing key. This does not implement general conditionals, autonomous synthesis, stateful effects, or standalone executable export. No production change or persistent vectors.
