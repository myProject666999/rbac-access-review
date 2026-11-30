package rbac

import (
	"sort"
	"strings"
)

// Engine answers Check and WhoCan queries against one loaded document and
// directory. Aggregation is recomputed per query: no derived rule set is cached
// across calls, so adding or changing a labeled role takes effect immediately.
type Engine struct {
	doc *Document
	dir *Directory
}

// NewEngine constructs an Engine. The directory may be nil for policies that
// never need group expansion or resource-scope information; such an Engine can
// still answer questions limited to directly bound users and service accounts.
func NewEngine(doc *Document, dir *Directory) *Engine {
	return &Engine{doc: doc, dir: dir}
}

// effectiveGlobalRules computes the rules of a global role, including rules
// contributed transitively through aggregate selectors.
//
// onPath is the set of roles on the current DFS path: an edge back into that
// set is skipped, which keeps evaluation terminating even when the aggregation
// graph contains cycles (including self loops). visited memoizes completed
// roles so diamond-shaped aggregation does not duplicate work.
func (e *Engine) effectiveGlobalRules(name string, onPath map[string]bool, visited map[string][]Rule) []Rule {
	if r, ok := visited[name]; ok {
		return r
	}
	if onPath[name] {
		return nil
	}
	role, ok := e.doc.GlobalRoles[name]
	if !ok {
		return nil // dangling reference: grants the empty set
	}
	onPath[name] = true
	var out []Rule
	out = append(out, role.Rules...)
	if role.Aggregate != nil {
		// Deterministic traversal order; the rule set itself is order-insensitive
		// for matching, stable order keeps diagnostics and tests readable.
		names := make([]string, 0, len(e.doc.GlobalRoles))
		for other := range e.doc.GlobalRoles {
			if other == name {
				continue
			}
			names = append(names, other)
		}
		sort.Strings(names)
		for _, other := range names {
			if roleMatchesSelector(e.doc.GlobalRoles[other], role.Aggregate) {
				out = append(out, e.effectiveGlobalRules(other, onPath, visited)...)
			}
		}
	}
	onPath[name] = false
	visited[name] = out
	return out
}

// bindingRules resolves the role referenced by a binding to its effective rules.
// A dangling role reference yields the empty set.
func (e *Engine) bindingRules(b *Binding) []Rule {
	switch b.RoleKind {
	case KindGlobalRole:
		return e.effectiveGlobalRules(b.RoleName, map[string]bool{}, map[string][]Rule{})
	case KindNamespacedRole:
		if r, ok := e.doc.NamespacedRoles[namespacedKey{b.Namespace, b.RoleName}]; ok {
			return r.Rules
		}
	}
	return nil
}

// inScope reports whether binding b may grant request req.
//
//   - A global binding grants across every namespace, plus global resources and
//     non-resource paths.
//   - A namespaced binding only grants namespaced resources inside its own
//     namespace (a request with an empty namespace spans all namespaces and so
//     never matches). Global-resource and non-resource rules reached through a
//     namespaced binding produce no permission at all.
func inScope(b *Binding, req Request, dir *Directory) bool {
	if b.Namespace == "" {
		return true
	}
	if !req.IsResource() {
		return false
	}
	if req.Namespace == "" {
		return false
	}
	if req.Namespace != b.Namespace {
		return false
	}
	if dir != nil {
		namespaced, known := dir.Resources[req.Resource]
		if known && !namespaced {
			return false // global resource reached through a namespaced binding
		}
	}
	return true
}

// MatchVerb reports whether a rule verb covers the request verb.
func MatchVerb(ruleVerb, reqVerb string) bool {
	return ruleVerb == "*" || ruleVerb == reqVerb
}

// MatchResource reports whether a rule resource pattern covers the request's
// resource and subresource:
//
//   - "*" matches every resource including subresources;
//   - "pods" matches only the bare resource "pods";
//   - "pods/*" matches every subresource of pods but never pods itself;
//   - "pods/log" matches exactly the pods/log subresource.
//
// Resource patterns are case sensitive, as are resource names.
func MatchResource(pattern, resource, subresource string) bool {
	if pattern == "*" {
		return true
	}
	patBase, patSub, hasSlash := strings.Cut(pattern, "/")
	if !hasSlash {
		return patBase == resource && subresource == ""
	}
	if patBase != resource {
		return false
	}
	if patSub == "*" {
		return subresource != ""
	}
	return patSub == subresource
}

// MatchNonResource reports whether a rule path covers the request path:
//
//   - "*" matches every path;
//   - "/healthz/*" matches "/healthz/" and everything beneath it, but not
//     "/healthz" or "/healthzx";
//   - any other pattern matches only itself, exactly.
func MatchNonResource(pattern, path string) bool {
	if pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "*") // keeps the trailing '/'
		return strings.HasPrefix(path, prefix)
	}
	return pattern == path
}

// matchRule reports whether rule r permits request req. Scope filtering (which
// binding may carry the rule) is handled by the caller.
func matchRule(r Rule, req Request) bool {
	verbOK := false
	for _, v := range r.Verbs {
		if MatchVerb(v, req.Verb) {
			verbOK = true
			break
		}
	}
	if !verbOK {
		return false
	}

	if !req.IsResource() {
		if len(r.NonResourceURLs) == 0 {
			return false
		}
		for _, p := range r.NonResourceURLs {
			if MatchNonResource(p, req.NonResourceURL) {
				return true
			}
		}
		return false
	}

	if len(r.Resources) == 0 {
		return false
	}
	// A rule carrying resource names only matches requests that carry a name
	// (e.g. get/update/delete); nameless requests such as list never match.
	if len(r.ResourceNames) > 0 {
		if req.Name == "" {
			return false
		}
		nameOK := false
		for _, n := range r.ResourceNames {
			if n == req.Name { // resource names are exact strings, never globs
				nameOK = true
				break
			}
		}
		if !nameOK {
			return false
		}
	}
	for _, p := range r.Resources {
		if MatchResource(p, req.Resource, req.Subresource) {
			return true
		}
	}
	return false
}

// principal identifies one concrete identity the queried subject can carry.
type principal struct {
	kind      string
	namespace string
	name      string
}

func (p principal) key() string { return p.kind + "\x00" + p.namespace + "\x00" + p.name }

// principalsOf expands a query subject into the identities to test: the subject
// itself plus every group it belongs to. Service account ns/name implicitly
// belongs to sa:all and sa:ns:ns; user groups come from the directory.
func (e *Engine) principalsOf(s Subject) []principal {
	out := []principal{{kind: s.Kind, namespace: s.Namespace, name: s.Name}}
	switch s.Kind {
	case KindServiceAccount:
		out = append(out,
			principal{kind: KindGroup, name: "sa:all"},
			principal{kind: KindGroup, name: "sa:ns:" + s.Namespace},
		)
	case KindUser:
		if e.dir != nil {
			for group := range e.dir.Groups {
				for _, member := range e.dir.Groups[group] {
					if member == s.Name {
						out = append(out, principal{kind: KindGroup, name: group})
						break
					}
				}
			}
		}
	}
	return out
}

func subjectMatches(s Subject, p principal) bool {
	return s.Kind == p.kind && s.Name == p.name && s.Namespace == p.namespace
}

// Check reports whether subject s may perform request req.
func (e *Engine) Check(s Subject, req Request) bool {
	principals := e.principalsOf(s)
	for _, b := range append(e.doc.GlobalBindings, e.doc.NamespacedBindings...) {
		if !inScope(b, req, e.dir) {
			continue
		}
		matched := false
		for _, bs := range b.Subjects {
			for _, p := range principals {
				if subjectMatches(bs, p) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			continue
		}
		for _, r := range e.bindingRules(b) {
			if matchRule(r, req) {
				return true
			}
		}
	}
	return false
}

// subjectOrder ranks subject kinds for deterministic output:
// users first, then groups, then service accounts.
func subjectOrder(kind string) int {
	switch kind {
	case KindUser:
		return 0
	case KindGroup:
		return 1
	case KindServiceAccount:
		return 2
	default:
		return 3
	}
}

// WhoCan returns the subjects that can perform request req.
//
// Without expansion the binding subjects are returned as written. With
// expansion, group subjects are replaced by their member users from the
// directory; duplicate users are merged and the binding names that granted
// each of them are unioned. Service account subjects are retained in both
// modes. Results are sorted by subject kind then name.
func (e *Engine) WhoCan(req Request, expand bool) []SubjectResult {
	if !expand {
		return e.whoCanRaw(req)
	}
	return e.whoCanExpanded(req)
}

func (e *Engine) permittingBindings(req Request) []*Binding {
	var out []*Binding
	for _, b := range append(e.doc.GlobalBindings, e.doc.NamespacedBindings...) {
		if !inScope(b, req, e.dir) {
			continue
		}
		rules := e.bindingRules(b)
		for _, r := range rules {
			if matchRule(r, req) {
				out = append(out, b)
				break
			}
		}
	}
	return out
}

func (e *Engine) whoCanRaw(req Request) []SubjectResult {
	seen := map[string]int{} // subject key -> index in results
	results := []SubjectResult{}
	for _, b := range e.permittingBindings(req) {
		for _, s := range b.Subjects {
			key := s.Kind + "\x00" + s.Namespace + "\x00" + s.Name
			if idx, ok := seen[key]; ok {
				results[idx].Bindings = mergeBinding(results[idx].Bindings, b.Name)
				continue
			}
			seen[key] = len(results)
			results = append(results, SubjectResult{
				Kind:      s.Kind,
				Name:      s.Name,
				Namespace: s.Namespace,
				Bindings:  []string{b.Name},
			})
		}
	}
	sortResults(results)
	return results
}

func (e *Engine) whoCanExpanded(req Request) []SubjectResult {
	seen := map[string]int{}
	results := []SubjectResult{}
	add := func(kind, namespace, name, binding string) {
		key := kind + "\x00" + namespace + "\x00" + name
		if idx, ok := seen[key]; ok {
			results[idx].Bindings = mergeBinding(results[idx].Bindings, binding)
			return
		}
		seen[key] = len(results)
		results = append(results, SubjectResult{
			Kind: kind, Name: name, Namespace: namespace, Bindings: []string{binding},
		})
	}
	for _, b := range e.permittingBindings(req) {
		for _, s := range b.Subjects {
			switch s.Kind {
			case KindGroup:
				var members []string
				if e.dir != nil {
					members = e.dir.Groups[s.Name]
				}
				for _, user := range members {
					add(KindUser, "", user, b.Name)
				}
			case KindUser:
				add(KindUser, "", s.Name, b.Name)
			case KindServiceAccount:
				add(KindServiceAccount, s.Namespace, s.Name, b.Name)
			}
		}
	}
	sortResults(results)
	return results
}

func mergeBinding(existing []string, name string) []string {
	for _, b := range existing {
		if b == name {
			return existing
		}
	}
	return append(existing, name)
}

func sortResults(results []SubjectResult) {
	sort.Slice(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if ao, bo := subjectOrder(a.Kind), subjectOrder(b.Kind); ao != bo {
			return ao < bo
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Namespace < b.Namespace
	})
	for i := range results {
		sort.Strings(results[i].Bindings)
	}
}

// DirectoryUsers returns every user known to the directory (the explicit users
// list plus all group members), sorted and de-duplicated.
func (d *Directory) DirectoryUsers() []string {
	seen := map[string]bool{}
	for _, u := range d.Users {
		seen[u] = true
	}
	for _, members := range d.Groups {
		for _, u := range members {
			seen[u] = true
		}
	}
	out := make([]string, 0, len(seen))
	for u := range seen {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}
