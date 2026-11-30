package rbac

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Issue kinds.
const (
	KindSyntaxError      = "syntaxError"
	KindDuplicateObject  = "duplicateObject"
	KindInvalidValue     = "invalidValue"
	KindMixedRule        = "mixedRule"
	KindUnknownField     = "unknownField"
	KindDanglingRoleRef  = "danglingRoleRef"
	KindUnboundRole      = "unboundRole"
	KindAggregationCycle = "aggregationCycle"
	KindUnknownResource  = "unknownResource"
)

const (
	severityError   = "error"
	severityWarning = "warning"
)

// rawTree is a generic JSON value: map[string]any, []any, string, json.Number,
// bool or nil. pos maps JSON pointers (RFC 6901) to source byte offsets.
type parsed struct {
	root any
	pos  map[string]int
}

// decodeGeneric parses data with a hand-driven tokenizer so that every value
// gets a JSON pointer and a source offset. Duplicate object keys are reported.
func decodeGeneric(data []byte) (*parsed, []Issue, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	pos := map[string]int{}
	var warns []Issue

	var walk func(ptr string) (any, error)
	walk = func(ptr string) (any, error) {
		start := dec.InputOffset()
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		pos[ptr] = int(start)
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				m := map[string]any{}
				seen := map[string]int{} // key -> offset of its first occurrence
				for dec.More() {
					keyStart := dec.InputOffset()
					kt, err := dec.Token()
					if err != nil {
						return nil, err
					}
					key := kt.(string)
					keyPtr := ptr + "/" + escapePtr(key)
					pos[keyPtr] = int(keyStart)
					if first, ok := seen[key]; ok {
						fl, fc := lineCol(data, first)
						cl, cc := lineCol(data, int(keyStart))
						warns = append(warns, Issue{
							Severity: severityError,
							Kind:     KindDuplicateObject,
							Pointer:  keyPtr, Line: cl, Column: cc,
							Message: fmt.Sprintf("duplicate JSON key %q (first occurrence at line %d, column %d)",
								key, fl, fc),
						})
					} else {
						seen[key] = int(keyStart)
					}
					val, err := walk(keyPtr)
					if err != nil {
						return nil, err
					}
					m[key] = val
				}
				if _, err := dec.Token(); err != nil { // consume '}'
					return nil, err
				}
				return m, nil
			case '[':
				arr := []any{}
				i := 0
				for dec.More() {
					val, err := walk(fmt.Sprintf("%s/%d", ptr, i))
					if err != nil {
						return nil, err
					}
					arr = append(arr, val)
					i++
				}
				if _, err := dec.Token(); err != nil { // consume ']'
					return nil, err
				}
				return arr, nil
			default:
				return nil, fmt.Errorf("unexpected delimiter %c", t)
			}
		default:
			return t, nil
		}
	}

	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil, fmt.Errorf("empty document")
	}
	root, err := walk("")
	if err != nil {
		return nil, warns, err
	}
	// Reject trailing content after the root value.
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, warns,
				fmt.Errorf("%s: trailing data after JSON document", loc(data, dec.InputOffset()))
		}
		return nil, warns, err
	}
	return &parsed{root: root, pos: pos}, warns, nil
}

func escapePtr(token string) string {
	return strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1")
}

// loc renders a byte offset as "line L, column C" (both 1-based).
func loc(data []byte, off int64) string {
	l, c := lineCol(data, int(off))
	return fmt.Sprintf("line %d, column %d", l, c)
}

func lineCol(data []byte, off int) (int, int) {
	if off > len(data) {
		off = len(data)
	}
	line, col := 1, 1
	for i := 0; i < off; i++ {
		if data[i] == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}

// sortIssues orders findings by source position, then pointer, then message so
// output is deterministic.
func sortIssues(issues []Issue) {
	sort.SliceStable(issues, func(a, b int) bool {
		x, y := issues[a], issues[b]
		if x.Line != y.Line {
			return x.Line < y.Line
		}
		if x.Column != y.Column {
			return x.Column < y.Column
		}
		if x.Pointer != y.Pointer {
			return x.Pointer < y.Pointer
		}
		return x.Message < y.Message
	})
}

// loader carries the working state of one document load.
type loader struct {
	data   []byte
	parsed *parsed
	issues []Issue // warnings and errors, each carrying line and column
}

func (l *loader) at(ptr string) (int, int) {
	off, ok := l.parsed.pos[ptr]
	if !ok {
		return 0, 0
	}
	return lineCol(l.data, off)
}

func (l *loader) errf(ptr, kind, format string, args ...any) {
	line, col := l.at(ptr)
	l.issues = append(l.issues, Issue{
		Severity: severityError, Kind: kind, Pointer: ptr,
		Line: line, Column: col, Message: fmt.Sprintf(format, args...),
	})
}

func (l *loader) warnf(ptr, kind, format string, args ...any) {
	line, col := l.at(ptr)
	l.issues = append(l.issues, Issue{
		Severity: severityWarning, Kind: kind, Pointer: ptr,
		Line: line, Column: col, Message: fmt.Sprintf(format, args...),
	})
}

// hasErrors reports whether any error-severity issue was recorded.
func (l *loader) hasErrors() bool {
	for _, is := range l.issues {
		if is.Severity == severityError {
			return true
		}
	}
	return false
}

// Generic-tree accessors. Each one records an error and returns ok=false when
// the actual JSON type does not match.

func (l *loader) asObject(v any, ptr string) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		l.errf(ptr, KindInvalidValue, "expected a JSON object at %s, got %s", ptr, jsonKind(v))
		return nil, false
	}
	return m, true
}

func (l *loader) asArray(v any, ptr string) ([]any, bool) {
	a, ok := v.([]any)
	if !ok {
		l.errf(ptr, KindInvalidValue, "expected a JSON array at %s, got %s", ptr, jsonKind(v))
		return nil, false
	}
	return a, true
}

func (l *loader) asString(v any, ptr string) (string, bool) {
	s, ok := v.(string)
	if !ok {
		l.errf(ptr, KindInvalidValue, "expected a string at %s, got %s", ptr, jsonKind(v))
		return "", false
	}
	return s, true
}

func (l *loader) asBool(v any, ptr string) (bool, bool) {
	b, ok := v.(bool)
	if !ok {
		l.errf(ptr, KindInvalidValue, "expected a boolean at %s, got %s", ptr, jsonKind(v))
		return false, false
	}
	return b, true
}

func (l *loader) stringArray(v any, ptr string) ([]string, bool) {
	arr, ok := l.asArray(v, ptr)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for i, item := range arr {
		s, ok := l.asString(item, fmt.Sprintf("%s/%d", ptr, i))
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func (l *loader) labelMap(v any, ptr string) (map[string]string, bool) {
	m, ok := l.asObject(v, ptr)
	if !ok {
		return nil, false
	}
	out := make(map[string]string, len(m))
	for k, raw := range m {
		s, ok := l.asString(raw, ptr+"/"+escapePtr(k))
		if !ok {
			return nil, false
		}
		out[k] = s
	}
	return out, true
}

func jsonKind(v any) string {
	switch v.(type) {
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case json.Number:
		return "number"
	case bool:
		return "boolean"
	case nil:
		return "null"
	default:
		return "unknown"
	}
}

// unknownFields emits a warning for every key of m not in allowed.
func (l *loader) unknownFields(m map[string]any, ptr string, allowed map[string]bool) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !allowed[k] {
			l.warnf(ptr+"/"+escapePtr(k), KindUnknownField,
				"unknown field %q (ignored; same major version)", k)
		}
	}
}

var (
	rootAllowed = map[string]bool{
		"apiVersion": true, "globalRoles": true, "namespacedRoles": true,
		"globalBindings": true, "namespacedBindings": true,
	}
	roleAllowed = map[string]bool{
		"name": true, "namespace": true, "labels": true,
		"aggregate": true, "rules": true,
	}
	selectorAllowed = map[string]bool{"matchLabels": true}
	ruleAllowed     = map[string]bool{
		"verbs": true, "resources": true, "resourceNames": true,
		"nonResourcePaths": true,
	}
	bindingAllowed = map[string]bool{
		"name": true, "namespace": true, "roleKind": true,
		"roleName": true, "subjects": true,
	}
	subjectAllowed = map[string]bool{
		"kind": true, "name": true, "namespace": true,
	}
)

// LoadPolicy parses and validates an rbac/v1 policy document. Error-severity
// findings make the document unloadable: a non-nil error is returned together
// with the full positioned issue list. Warning-severity findings are attached
// to the returned Document and never influence query results.
func LoadPolicy(data []byte) (*Document, []Issue, error) {
	par, dupWarns, perr := decodeGeneric(data)
	l := &loader{data: data}
	if perr != nil {
		// Syntax errors and duplicate keys discovered while tokenizing.
		l.issues = append(l.issues, dupWarns...)
		if se, ok := perr.(*json.SyntaxError); ok {
			line, col := lineCol(data, int(se.Offset))
			l.issues = append(l.issues, Issue{
				Severity: severityError, Kind: KindSyntaxError,
				Line: line, Column: col, Message: se.Error(),
			})
		} else {
			l.issues = append(l.issues, Issue{
				Severity: severityError, Kind: KindSyntaxError,
				Line: 1, Column: 1, Message: perr.Error(),
			})
		}
		sortIssues(l.issues)
		return nil, l.issues, perr
	}
	// Duplicate JSON keys are error-severity findings even though the document
	// otherwise tokenized cleanly; carry them into validation.
	l.issues = append(l.issues, dupWarns...)
	l.parsed = par

	root, ok := l.asObject(par.root, "")
	if !ok {
		sortIssues(l.issues)
		return nil, l.issues, fmt.Errorf("document root must be a JSON object")
	}
	l.unknownFields(root, "", rootAllowed)
	l.checkAPIVersion(root)

	doc := &Document{
		GlobalRoles:     map[string]*Role{},
		NamespacedRoles: map[namespacedKey]*Role{},
		source:          data,
		positions:       par.pos,
	}
	l.loadRoles(doc, root, "globalRoles", true)
	l.loadRoles(doc, root, "namespacedRoles", false)
	l.loadBindings(doc, root, "globalBindings", true)
	l.loadBindings(doc, root, "namespacedBindings", false)

	if l.hasErrors() {
		sortIssues(l.issues)
		return nil, l.issues, fmt.Errorf("policy document failed validation")
	}

	l.crossReference(doc)
	sortIssues(l.issues)
	doc.Diagnostics = l.issues
	return doc, l.issues, nil
}

func (l *loader) checkAPIVersion(root map[string]any) {
	raw, ok := root["apiVersion"]
	if !ok {
		l.errf("", KindInvalidValue, "missing required field apiVersion")
		return
	}
	ptr := "/apiVersion"
	ver, ok := l.asString(raw, ptr)
	if !ok {
		return
	}
	prefix, rest, found := strings.Cut(ver, "/")
	if !found || prefix != "rbac" {
		l.errf(ptr, KindInvalidValue,
			"apiVersion %q is not of the form rbac/v<major>", ver)
		return
	}
	major, err := strconv.Atoi(strings.TrimPrefix(rest, "v"))
	if err != nil || !strings.HasPrefix(rest, "v") {
		l.errf(ptr, KindInvalidValue,
			"apiVersion %q is not of the form rbac/v<major>", ver)
		return
	}
	if major != 1 {
		l.errf(ptr, KindInvalidValue,
			"apiVersion %q has major version %d; this loader only supports major version 1",
			ver, major)
	}
}

func (l *loader) loadRoles(doc *Document, root map[string]any, field string, global bool) {
	raw, ok := root[field]
	if !ok {
		return
	}
	ptr := "/" + field
	arr, ok := l.asArray(raw, ptr)
	if !ok {
		return
	}
	for i, item := range arr {
		rptr := fmt.Sprintf("%s/%d", ptr, i)
		m, ok := l.asObject(item, rptr)
		if !ok {
			continue
		}
		l.unknownFields(m, rptr, roleAllowed)
		role := &Role{Pointer: rptr, Labels: map[string]string{}}

		namePtr := rptr + "/name"
		name, ok := l.requiredString(m, "name", namePtr)
		if !ok {
			continue
		}
		role.Name = name

		if nsRaw, has := m["namespace"]; has {
			ns, ok := l.asString(nsRaw, rptr+"/namespace")
			if !ok {
				continue
			}
			if global && ns != "" {
				l.errf(rptr+"/namespace", KindInvalidValue,
					"global role %q must not declare a namespace", name)
			}
			if !global && ns == "" {
				l.errf(rptr+"/namespace", KindInvalidValue,
					"namespaced role %q requires a non-empty namespace", name)
			}
			role.Namespace = ns
		} else if !global {
			l.errf(rptr, KindInvalidValue,
				"namespaced role %q requires a namespace", name)
		}

		if labRaw, has := m["labels"]; has {
			labels, ok := l.labelMap(labRaw, rptr+"/labels")
			if !ok {
				continue
			}
			role.Labels = labels
		}
		if aggRaw, has := m["aggregate"]; has {
			aptr := rptr + "/aggregate"
			am, ok := l.asObject(aggRaw, aptr)
			if !ok {
				continue
			}
			l.unknownFields(am, aptr, selectorAllowed)
			sel := &Selector{MatchLabels: map[string]string{}}
			if mlRaw, has := am["matchLabels"]; has {
				ml, ok := l.labelMap(mlRaw, aptr+"/matchLabels")
				if !ok {
					continue
				}
				sel.MatchLabels = ml
			}
			if !global {
				l.errf(aptr, KindInvalidValue,
					"namespaced role %q cannot aggregate; only global roles support aggregation", name)
			}
			role.Aggregate = sel
		}
		if ruleRaw, has := m["rules"]; has {
			role.Rules = l.loadRules(ruleRaw, rptr+"/rules")
		}

		if global {
			if other, dup := doc.GlobalRoles[name]; dup {
				l.errf(rptr, KindDuplicateObject,
					"duplicate global role %q (already defined at %s)",
					name, other.Pointer)
			} else {
				doc.GlobalRoles[name] = role
			}
		} else {
			key := namespacedKey{role.Namespace, name}
			if other, dup := doc.NamespacedRoles[key]; dup {
				l.errf(rptr, KindDuplicateObject,
					"duplicate namespaced role %q in namespace %q (already defined at %s)",
					name, role.Namespace, other.Pointer)
			} else {
				doc.NamespacedRoles[key] = role
			}
		}
	}
}

func (l *loader) requiredString(m map[string]any, field, ptr string) (string, bool) {
	raw, has := m[field]
	if !has {
		l.errf(ptr, KindInvalidValue, "missing required field %s", field)
		return "", false
	}
	s, ok := l.asString(raw, ptr)
	if !ok {
		return "", false
	}
	if s == "" {
		l.errf(ptr, KindInvalidValue, "field %s must not be empty", field)
		return "", false
	}
	return s, true
}

func (l *loader) loadRules(raw any, ptr string) []Rule {
	arr, ok := l.asArray(raw, ptr)
	if !ok {
		return nil
	}
	rules := make([]Rule, 0, len(arr))
	for i, item := range arr {
		rptr := fmt.Sprintf("%s/%d", ptr, i)
		m, ok := l.asObject(item, rptr)
		if !ok {
			continue
		}
		l.unknownFields(m, rptr, ruleAllowed)
		r := Rule{Pointer: rptr}

		verbs, ok := l.nonEmptyStringArray(m, "verbs", rptr+"/verbs")
		if !ok {
			continue
		}
		r.Verbs = verbs

		_, hasResources := m["resources"]
		_, hasPaths := m["nonResourcePaths"]
		resources := []string(nil)
		if hasResources {
			resources, ok = l.stringArray(m["resources"], rptr+"/resources")
			if !ok {
				continue
			}
		}
		paths := []string(nil)
		if hasPaths {
			paths, ok = l.stringArray(m["nonResourcePaths"], rptr+"/nonResourcePaths")
			if !ok {
				continue
			}
		}
		if len(resources) > 0 && len(paths) > 0 {
			l.errf(rptr, KindMixedRule,
				"rule at %s mixes resource and non-resource forms; a rule must use exactly one form",
				rptr)
			continue
		}
		if len(resources) == 0 && len(paths) == 0 {
			l.errf(rptr, KindInvalidValue,
				"rule at %s needs either resources or nonResourcePaths", rptr)
			continue
		}
		if namesRaw, has := m["resourceNames"]; has {
			names, ok := l.stringArray(namesRaw, rptr+"/resourceNames")
			if !ok {
				continue
			}
			if len(names) > 0 && len(paths) > 0 {
				l.errf(rptr, KindMixedRule,
					"resourceNames cannot appear in a non-resource rule at %s", rptr)
				continue
			}
			r.ResourceNames = names
		}
		if len(paths) > 0 {
			for j, p := range paths {
				if p == "" {
					l.errf(fmt.Sprintf("%s/nonResourcePaths/%d", rptr, j),
						KindInvalidValue, "non-resource path must not be empty")
				}
			}
			r.NonResourceURLs = paths
		} else {
			for j, p := range resources {
				l.validateResourcePattern(p, fmt.Sprintf("%s/resources/%d", rptr, j))
			}
			r.Resources = resources
		}
		rules = append(rules, r)
	}
	return rules
}

func (l *loader) nonEmptyStringArray(m map[string]any, field, ptr string) ([]string, bool) {
	raw, has := m[field]
	if !has {
		l.errf(ptr, KindInvalidValue, "missing required field %s", field)
		return nil, false
	}
	arr, ok := l.stringArray(raw, ptr)
	if !ok {
		return nil, false
	}
	if len(arr) == 0 {
		l.errf(ptr, KindInvalidValue, "field %s must contain at least one entry", field)
		return nil, false
	}
	for i, s := range arr {
		if s == "" {
			l.errf(fmt.Sprintf("%s/%d", ptr, i), KindInvalidValue, "entries must not be empty")
			return nil, false
		}
	}
	return arr, true
}

func (l *loader) validateResourcePattern(p, ptr string) {
	if p == "" {
		l.errf(ptr, KindInvalidValue, "resource pattern must not be empty")
		return
	}
	if strings.Count(p, "/") > 1 {
		l.errf(ptr, KindInvalidValue,
			"resource pattern %q has too many segments; want resource, resource/subresource or *", p)
	}
	if strings.Contains(p, "/") {
		base, sub, _ := strings.Cut(p, "/")
		if base == "" || sub == "" {
			l.errf(ptr, KindInvalidValue, "resource pattern %q has an empty segment", p)
		}
	}
}

func (l *loader) loadBindings(doc *Document, root map[string]any, field string, global bool) {
	raw, ok := root[field]
	if !ok {
		return
	}
	ptr := "/" + field
	arr, ok := l.asArray(raw, ptr)
	if !ok {
		return
	}
	seenNames := map[string]int{}
	for i, item := range arr {
		bptr := fmt.Sprintf("%s/%d", ptr, i)
		m, ok := l.asObject(item, bptr)
		if !ok {
			continue
		}
		l.unknownFields(m, bptr, bindingAllowed)
		b := &Binding{Pointer: bptr}

		name, ok := l.requiredString(m, "name", bptr+"/name")
		if !ok {
			continue
		}
		b.Name = name
		if nsRaw, has := m["namespace"]; has {
			ns, ok := l.asString(nsRaw, bptr+"/namespace")
			if !ok {
				continue
			}
			if global && ns != "" {
				l.errf(bptr+"/namespace", KindInvalidValue,
					"global binding %q must not declare a namespace", name)
			}
			if !global && ns == "" {
				l.errf(bptr+"/namespace", KindInvalidValue,
					"namespaced binding %q requires a non-empty namespace", name)
			}
			b.Namespace = ns
		} else if !global {
			l.errf(bptr, KindInvalidValue,
				"namespaced binding %q requires a namespace", name)
		}

		roleKind, ok := l.requiredString(m, "roleKind", bptr+"/roleKind")
		if !ok {
			continue
		}
		if roleKind != KindGlobalRole && roleKind != KindNamespacedRole {
			l.errf(bptr+"/roleKind", KindInvalidValue,
				"roleKind %q must be %q or %q", roleKind, KindGlobalRole, KindNamespacedRole)
		}
		b.RoleKind = roleKind
		roleName, ok := l.requiredString(m, "roleName", bptr+"/roleName")
		if !ok {
			continue
		}
		b.RoleName = roleName
		if !global && roleKind == KindNamespacedRole {
			// A namespaced binding may only reference a role in its own namespace.
			if _, exists := doc.NamespacedRoles[namespacedKey{b.Namespace, roleName}]; !exists {
				if _, existsGlobal := doc.GlobalRoles[roleName]; existsGlobal {
					l.errf(bptr+"/roleKind", KindInvalidValue,
						"binding %q uses roleKind %q but %q is a global role",
						name, KindNamespacedRole, roleName)
				}
			}
		}

		subjRaw, ok := m["subjects"]
		if !ok {
			l.errf(bptr+"/subjects", KindInvalidValue,
				"binding %q requires a subjects array", name)
			continue
		}
		b.Subjects = l.loadSubjects(subjRaw, bptr+"/subjects")

		// Binding names only need to be unique within their own array.
		if first, dup := seenNames[name]; dup {
			l.errf(bptr, KindDuplicateObject,
				"duplicate binding name %q in %s (first at index %d)", name, field, first)
		} else {
			seenNames[name] = len(doc.GlobalBindings) + len(doc.NamespacedBindings)
		}

		if global {
			doc.GlobalBindings = append(doc.GlobalBindings, b)
		} else {
			doc.NamespacedBindings = append(doc.NamespacedBindings, b)
		}
	}
}

func (l *loader) loadSubjects(raw any, ptr string) []Subject {
	arr, ok := l.asArray(raw, ptr)
	if !ok {
		return nil
	}
	if len(arr) == 0 {
		l.errf(ptr, KindInvalidValue, "subjects must contain at least one entry")
		return nil
	}
	out := make([]Subject, 0, len(arr))
	for i, item := range arr {
		sptr := fmt.Sprintf("%s/%d", ptr, i)
		m, ok := l.asObject(item, sptr)
		if !ok {
			continue
		}
		l.unknownFields(m, sptr, subjectAllowed)
		s := Subject{Pointer: sptr}
		kind, ok := l.requiredString(m, "kind", sptr+"/kind")
		if !ok {
			continue
		}
		if kind != KindUser && kind != KindGroup && kind != KindServiceAccount {
			l.errf(sptr+"/kind", KindInvalidValue,
				"subject kind %q must be %q, %q or %q",
				kind, KindUser, KindGroup, KindServiceAccount)
			continue
		}
		s.Kind = kind
		name, ok := l.requiredString(m, "name", sptr+"/name")
		if !ok {
			continue
		}
		s.Name = name
		if nsRaw, has := m["namespace"]; has {
			ns, ok := l.asString(nsRaw, sptr+"/namespace")
			if !ok {
				continue
			}
			s.Namespace = ns
		}
		if kind == KindServiceAccount && s.Namespace == "" {
			l.errf(sptr, KindMixedRule,
				"service account subject %q requires a namespace; write it as namespace/name",
				name)
			continue
		}
		out = append(out, s)
	}
	return out
}

// crossReference builds the non-fatal diagnostics: dangling role references,
// roles never referenced by any binding, and aggregation cycles.
func (l *loader) crossReference(doc *Document) {
	referencedGlobal := map[string]bool{}
	referencedNamespaced := map[namespacedKey]bool{}

	checkRef := func(b *Binding) {
		switch b.RoleKind {
		case KindGlobalRole:
			if _, ok := doc.GlobalRoles[b.RoleName]; ok {
				referencedGlobal[b.RoleName] = true
				return
			}
		case KindNamespacedRole:
			key := namespacedKey{b.Namespace, b.RoleName}
			if _, ok := doc.NamespacedRoles[key]; ok {
				referencedNamespaced[key] = true
				return
			}
		}
		l.warnf(b.Pointer+"/roleName", KindDanglingRoleRef,
			"binding %q references %s %q that does not exist; it grants nothing",
			b.Name, b.RoleKind, b.RoleName)
	}
	for _, b := range doc.GlobalBindings {
		checkRef(b)
	}
	for _, b := range doc.NamespacedBindings {
		checkRef(b)
	}

	for name, r := range doc.GlobalRoles {
		if !referencedGlobal[name] {
			l.warnf(r.Pointer, KindUnboundRole,
				"global role %q is not referenced by any binding", name)
		}
	}
	for key, r := range doc.NamespacedRoles {
		if !referencedNamespaced[key] {
			l.warnf(r.Pointer, KindUnboundRole,
				"namespaced role %q in namespace %q is not referenced by any binding",
				key.Name, key.Namespace)
		}
	}

	l.aggregationCycles(doc)
}

// aggregationCycles finds strongly connected components of the aggregation
// graph (edges only exist between global roles). SCCs of size > 1 and self
// loops are reported, one warning per cycle, members listed sorted.
func (l *loader) aggregationCycles(doc *Document) {
	names := make([]string, 0, len(doc.GlobalRoles))
	for name := range doc.GlobalRoles {
		names = append(names, name)
	}
	sort.Strings(names)

	edges := map[string][]string{}
	for _, name := range names {
		r := doc.GlobalRoles[name]
		if r.Aggregate == nil {
			continue
		}
		var matched []string
		for _, other := range names {
			if other != name && roleMatchesSelector(doc.GlobalRoles[other], r.Aggregate) {
				matched = append(matched, other)
			}
		}
		edges[name] = matched
	}

	// Tarjan's algorithm, iterative to avoid recursion-depth assumptions.
	index := 0
	indices := map[string]int{}
	low := map[string]int{}
	onStack := map[string]bool{}
	var stack []string
	var sccs [][]string

	var strongConnect func(v string)
	strongConnect = func(v string) {
		type frame struct {
			node string
			next int
		}
		indices[v] = index
		low[v] = index
		index++
		stack = append(stack, v)
		onStack[v] = true
		work := []frame{{v, 0}}
		for len(work) > 0 {
			f := &work[len(work)-1]
			if f.next < len(edges[f.node]) {
				w := edges[f.node][f.next]
				f.next++
				if _, seen := indices[w]; !seen {
					indices[w] = index
					low[w] = index
					index++
					stack = append(stack, w)
					onStack[w] = true
					work = append(work, frame{w, 0})
				} else if onStack[w] {
					low[f.node] = min(low[f.node], indices[w])
				}
				continue
			}
			if low[f.node] == indices[f.node] {
				var comp []string
				for {
					w := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					onStack[w] = false
					comp = append(comp, w)
					if w == f.node {
						break
					}
				}
				sccs = append(sccs, comp)
			}
			node := f.node
			work = work[:len(work)-1]
			if len(work) > 0 {
				parent := &work[len(work)-1]
				low[parent.node] = min(low[parent.node], low[node])
			}
		}
	}
	for _, name := range names {
		if _, seen := indices[name]; !seen {
			strongConnect(name)
		}
	}

	for _, comp := range sccs {
		cyclic := len(comp) > 1
		if len(comp) == 1 {
			self := comp[0]
			for _, w := range edges[self] {
				if w == self {
					cyclic = true
				}
			}
		}
		if !cyclic {
			continue
		}
		sort.Strings(comp)
		anchor := doc.GlobalRoles[comp[0]]
		line, col := l.at(anchor.Pointer)
		l.issues = append(l.issues, Issue{
			Severity: severityWarning, Kind: KindAggregationCycle,
			Pointer: anchor.Pointer, Line: line, Column: col,
			Message: fmt.Sprintf("aggregation cycle among global roles: %s",
				strings.Join(comp, " -> ")+" -> "+comp[0]),
		})
	}
}

func roleMatchesSelector(r *Role, sel *Selector) bool {
	for k, v := range sel.MatchLabels {
		if r.Labels[k] != v {
			return false
		}
	}
	return true
}

// ResourceWarnings returns one warning per rule resource pattern whose base
// resource is absent from the directory catalog. It is separate from loading
// because the catalog is caller-supplied data.
func ResourceWarnings(doc *Document, dir *Directory) []Issue {
	if dir == nil {
		return nil
	}
	var out []Issue
	emit := func(r Rule) {
		for j, p := range r.Resources {
			base := p
			if b, _, ok := strings.Cut(p, "/"); ok {
				base = b
			}
			if base == "*" {
				continue
			}
			if _, known := dir.Resources[base]; known {
				continue
			}
			ptr := fmt.Sprintf("%s/resources/%d", r.Pointer, j)
			line, col := 1, 1
			if off, ok := doc.positions[ptr]; ok {
				line, col = lineCol(doc.source, off)
			}
			out = append(out, Issue{
				Severity: severityWarning, Kind: KindUnknownResource,
				Pointer: ptr, Line: line, Column: col,
				Message: fmt.Sprintf("rule references resource %q which is not in the resource catalog", base),
			})
		}
	}
	for _, r := range doc.GlobalRoles {
		for _, rule := range r.Rules {
			emit(rule)
		}
	}
	for _, r := range doc.NamespacedRoles {
		for _, rule := range r.Rules {
			emit(rule)
		}
	}
	sortIssues(out)
	return out
}
