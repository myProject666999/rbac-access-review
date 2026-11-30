# rbac-access-review

`rbac-review` is a Go 1.27 command-line tool that loads an `rbac/v1`
authorization document plus a caller-supplied directory and answers two
questions:

- **check** — can one subject perform a given request?
- **who-can** — which subjects can perform a given request?

Output is always a single line of JSON on stdout. Exit codes:

| code | meaning |
| ---- | ------- |
| 0 | `check` allowed the request, or `who-can` returned at least one subject |
| 1 | `check` denied the request, or `who-can` returned no subjects |
| 2 | the policy/directory document or the invocation is invalid |

Warnings (dangling role references, unbound roles, aggregation cycles,
unknown fields, unknown catalog resources) never affect query results; they
are returned in the `diagnostics` array, sorted by source position.

## Document model

The policy document is one JSON object with `apiVersion: "rbac/v1"` and up to
four arrays:

```json
{
  "apiVersion": "rbac/v1",
  "globalRoles":       [ /* cluster-wide role definitions */ ],
  "namespacedRoles":   [ /* role definitions carrying a namespace */ ],
  "globalBindings":    [ /* grant a role everywhere */ ],
  "namespacedBindings": [ /* grant a role inside one namespace */ ]
}
```

A rule uses exactly one of two forms. Mixing them in one rule is a load error
whose diagnostic points at the offending rule:

```json
{ "verbs": ["get", "delete"],
  "resources": ["pods"],
  "resourceNames": ["web-0"] }

{ "verbs": ["get"],
  "nonResourcePaths": ["/healthz/*"] }
```

`resourceNames` is optional and may only appear in the resource form.

### Matching rules

- **Verbs**: a rule verb equals the request verb, or `*` matches any verb.
- **Resources** (case sensitive):
  - `*` matches every resource, including subresources;
  - `pods` matches only the bare resource `pods`;
  - `pods/*` matches every subresource of pods but never `pods` itself;
  - `pods/log` matches exactly that subresource.
- **Resource names**: an exact string match; names never contain globs. A rule
  carrying `resourceNames` only matches requests that carry a name, so a
  nameless request such as `list` never matches such a rule.
- **Non-resource paths**:
  - `*` matches every path;
  - `/healthz/*` matches `/healthz/` itself and everything beneath it, but not
    `/healthz` or `/healthzx`;
  - any other pattern matches only itself.
- **Subjects and names are case sensitive**; a user named `alice` and a group
  named `alice` are distinct identities and never cross-match.

### Scope rules

- A **global binding** grants its role's permissions across every namespace,
  plus global resources and non-resource paths.
- A **namespaced binding** only grants namespaced resources inside its own
  namespace — even when it references a global role. Global-resource and
  non-resource rules reached through it produce no permission. A request whose
  namespace is empty spans all namespaces and therefore never matches a
  namespaced binding.
- A binding referencing a role that does not exist grants the empty set and
  produces a `danglingRoleRef` warning.

### Subjects and implicit groups

Subjects are users, groups or service accounts. A service account subject must
be namespaced; a service account without a namespace is a load error.

A service account `ns/name` implicitly belongs to two groups:

- `sa:all`
- `sa:ns:ns` (its own namespace only)

User-to-group membership is supplied by the directory file, not the policy.

### Aggregate roles

Only global roles may aggregate. An aggregate role declares label match
conditions; its effective rules are its own rules unioned with the effective
rules of every global role whose labels satisfy the selector. Matching is
transitive, so chains of aggregate roles resolve fully, and cycles (including
self loops) are allowed: evaluation is a depth-first walk that skips edges back
into the current path, so it always terminates. Cycles are additionally
reported as `aggregationCycle` warnings listing the roles on the cycle.

Aggregation is evaluated per query (see
[docs/design-decisions.md](docs/design-decisions.md)), so adding or changing a
labeled role changes results immediately.

### Versioning and unknown fields

- Unknown fields inside an `rbac/v1` document are ignored and returned as
  `unknownField` warnings.
- A document whose `apiVersion` has a different major version (e.g. `rbac/v2`)
  is refused at load time.
- A duplicate object name (two global roles with the same name, etc.) or a
  duplicate JSON key is a load error rather than a silent last-write-wins
  override; see the design doc for the rationale and the open alternative.

## Directory file

```json
{
  "groups":    { "ops": ["carol", "dave"], "devs": ["erin"] },
  "users":     ["frank"],
  "resources": { "pods": true, "nodes": false }
}
```

- `groups` maps group names to member user names (used by group expansion).
- `users` lists users without group memberships.
- `resources` maps each base resource to `true` when it is namespaced, `false`
  when it is global. Rules referencing a resource absent from the catalog
  produce an `unknownResource` warning.

## Usage

```
rbac-review check   --policy p.json --directory d.json \
    --subject user:alice --verb delete \
    --resource pods --name web-0 --namespace shop

rbac-review check   --policy p.json --directory d.json \
    --subject group:ops --verb get --path /healthz/ready

rbac-review who-can --policy p.json --directory d.json \
    --verb get --resource nodes [--expand]
```

Subject syntax: `user:NAME`, `group:NAME`,
`serviceaccount:NAMESPACE/NAME` (the prefix `sa:` is also accepted).

### WhoCan output and expansion

Without `--expand`, the binding subjects are returned as written. With
`--expand`, group subjects are replaced by their member users from the
directory; the same user reached through several routes appears once, with the
granting binding names merged and de-duplicated. Results are sorted by subject
kind (user, group, service account) then name.

`Check` and `WhoCan` share one matching path, and a fixed-seed randomized test
(`TestCheckWhoCanConsistencyFixedSeed`) verifies on generated data that every
expanded user passes `Check`, and every directory user that passes `Check`
appears in the expanded result.

## Layout

- `rbac/` — loader, directory parser, matching engine, diagnostics, tests
- `cmd/rbac-review/` — CLI entry point and end-to-end test
- `docs/design-decisions.md` — documented tradeoffs
