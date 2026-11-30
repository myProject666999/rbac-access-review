# Design decisions

This document records two deliberate tradeoffs called out in the
requirements. The code currently implements the recommended option in each
case; the rejected alternative and the exact failure mode it would introduce
are documented so the choice can be revisited.

## 1. Aggregation: per-query recomputation vs cached effective rules

### Options

- **A. Cache each global role's effective rule set and invalidate it when the
  policy changes.**
- **B. Recompute the effective rule set on every query** (implemented).

### Decision: B — recompute per query

An aggregate role's effective rules are its own rules unioned with the
effective rules of every global role matching its label selector, resolved
transitively. The engine performs this depth-first resolution inside each
`Check` / `WhoCan` call (`Engine.effectiveGlobalRules`), with two guards:

- a per-query `visited` map memoizes roles already fully resolved, so diamond
  aggregation does not repeat work;
- an `onPath` set skips edges back into the current DFS path, so cycles
  (including self loops) terminate rather than recurse forever.

The cost is bounded by the number of global roles per query and needs no
invalidation machinery. The benefit the requirements demand — *"aggregation is
computed at query time; adding a role with matching labels changes the result
immediately"* — holds by construction, including for in-process mutations of
the loaded `Document` (covered by `TestAggregationUpdatesAreImmediate`).

### Where the caching alternative goes wrong

Option A would store, per aggregate role, the flattened list of rules produced
by its selector at the time the cache entry was built. Correctness then depends
entirely on the invalidation hooks recognizing every input that can change an
aggregate's result. The specific failing input is:

> **Adding or modifying a *labeled* role (its labels or its rules), rather than
> modifying the aggregate role itself.**

A naive implementation keys invalidation on the aggregate role: when a new
global role carrying labels that match an existing selector is inserted, the
aggregate role is untouched, its cache entry is never invalidated, and queries
continue to return the stale rule set until the process is reloaded. Getting
this right requires reverse indexes from labels and selector conditions back to
every affected cached entry, plus invalidation on role deletion, label edits,
rule edits and selector edits — and the same stale-data window reopens for any
new mutation path a caller adds later. Per-query recomputation removes the
whole class of bugs.

Option A remains worth revisiting only if profiling on much larger role sets
shows resolution dominating query latency; a correct cache would then need to
be derived from an immutable policy snapshot (swap the snapshot on every
mutation) rather than incrementally invalidated.

## 2. Same-named objects in one document: error vs last-write-wins

### Options

- **A. Reject the document with a positioned error** (implemented, pending
  confirmation).
- **B. Keep the last object with the same name, silently overriding earlier
  ones.**

### Decision: A — error, with last-write-wins documented as the fallback

Duplicate identities make every downstream identifier ambiguous. For example,
two global roles named `ops` may carry different rules, and a binding to
`ops` gives no way to express which definition it meant; the same ambiguity
applies to two bindings with the same name in the binding-name attribution
returned by `WhoCan`. The loader therefore reports a `duplicateObject` error
carrying the JSON pointer and position of the second occurrence, plus the
pointer of the first, and refuses to build a queryable document (CLI exit 2).
Duplicate JSON keys inside an object are handled the same way for the same
reason.

This is the preferred behavior and is what the tests pin
(`TestDuplicateSameNameObjectIsError`, `TestDuplicateJSONKeyIsError`). If
operators later require tolerance of hand-edited files that already contain
duplicates, option B can be enabled by turning the duplicate finding into a
warning and letting the later definition overwrite the earlier one; that switch
should only be made explicitly, because it makes authorization results depend
on object ordering inside the file and hides authoring mistakes that the error
currently surfaces. **The final choice is left open pending confirmation, as
requested.**
