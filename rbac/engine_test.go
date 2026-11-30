package rbac

import (
	"strings"
	"testing"
)

// mustLoad parses a policy and fails the test on any loader error.
func mustLoad(t *testing.T, policy string) *Document {
	t.Helper()
	doc, issues, err := LoadPolicy([]byte(policy))
	if err != nil {
		for _, is := range issues {
			t.Errorf("loader issue: %+v", is)
		}
		t.Fatalf("LoadPolicy failed: %v", err)
	}
	return doc
}

func testDirectory() *Directory {
	return &Directory{
		Groups: map[string][]string{
			"ops":  {"carol", "dave"},
			"devs": {"erin"},
		},
		Users:     []string{"frank"},
		Resources: map[string]bool{"pods": true, "nodes": false, "services": true},
	}
}

// Scenario 1: global role ops with a named-resource rule, granted inside one
// namespace through a namespaced binding.
const scenarioOnePolicy = `{
  "apiVersion": "rbac/v1",
  "globalRoles": [
    {"name": "ops", "rules": [
      {"verbs": ["get", "delete"], "resources": ["pods"], "resourceNames": ["web-0"]}
    ]}
  ],
  "namespacedBindings": [
    {"name": "alice-ops", "namespace": "shop",
     "roleKind": "globalRole", "roleName": "ops",
     "subjects": [{"kind": "user", "name": "alice"}]}
  ]
}`

func TestScenarioOneNamedRuleScoping(t *testing.T) {
	doc := mustLoad(t, scenarioOnePolicy)
	eng := NewEngine(doc, testDirectory())
	alice := Subject{Kind: KindUser, Name: "alice"}

	cases := []struct {
		name string
		req  Request
		want bool
	}{
		{"delete named pod in shop", Request{Verb: "delete", Resource: "pods", Name: "web-0", Namespace: "shop"}, true},
		{"get named pod in shop", Request{Verb: "get", Resource: "pods", Name: "web-0", Namespace: "shop"}, true},
		{"list pods without name", Request{Verb: "list", Resource: "pods", Namespace: "shop"}, false},
		{"subresource pods/log named", Request{Verb: "get", Resource: "pods", Subresource: "log", Name: "web-0", Namespace: "shop"}, false},
		{"other namespace", Request{Verb: "delete", Resource: "pods", Name: "web-0", Namespace: "other"}, false},
		{"empty namespace spans all", Request{Verb: "delete", Resource: "pods", Name: "web-0"}, false},
		{"wrong resource name", Request{Verb: "delete", Resource: "pods", Name: "web-1", Namespace: "shop"}, false},
		{"verb not in rule", Request{Verb: "create", Resource: "pods", Name: "web-0", Namespace: "shop"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := eng.Check(alice, tc.req); got != tc.want {
				t.Fatalf("Check = %v, want %v", got, tc.want)
			}
		})
	}
}

// Scenario 2: non-resource rule via a namespaced binding grants nothing; via a
// global binding it grants according to the /healthz/* prefix semantics.
const probePolicy = `{
  "apiVersion": "rbac/v1",
  "globalRoles": [
    {"name": "probe", "rules": [
      {"verbs": ["get"], "nonResourcePaths": ["/healthz/*"]}
    ]}
  ],
  "namespacedBindings": [
    {"name": "carol-probe-ns", "namespace": "shop",
     "roleKind": "globalRole", "roleName": "probe",
     "subjects": [{"kind": "group", "name": "ops"}]}
  ]
}`

const probeGlobalPolicy = `{
  "apiVersion": "rbac/v1",
  "globalRoles": [
    {"name": "probe", "rules": [
      {"verbs": ["get"], "nonResourcePaths": ["/healthz/*"]}
    ]}
  ],
  "globalBindings": [
    {"name": "carol-probe-global",
     "roleKind": "globalRole", "roleName": "probe",
     "subjects": [{"kind": "group", "name": "ops"}]}
  ]
}`

func TestScenarioTwoNonResourcePathScoping(t *testing.T) {
	carol := Subject{Kind: KindUser, Name: "carol"}
	ready := Request{Verb: "get", NonResourceURL: "/healthz/ready"}
	rootish := Request{Verb: "get", NonResourceURL: "/healthz/"}
	bare := Request{Verb: "get", NonResourceURL: "/healthz"}
	lookalike := Request{Verb: "get", NonResourceURL: "/healthzx"}

	nsEng := NewEngine(mustLoad(t, probePolicy), testDirectory())
	if nsEng.Check(carol, ready) {
		t.Fatal("namespaced binding must not grant non-resource paths")
	}

	gEng := NewEngine(mustLoad(t, probeGlobalPolicy), testDirectory())
	if !gEng.Check(carol, ready) {
		t.Fatal("global binding should grant /healthz/ready")
	}
	if !gEng.Check(carol, rootish) {
		t.Fatal("/healthz/* must match /healthz/ itself")
	}
	if gEng.Check(carol, bare) {
		t.Fatal("/healthz/* must not match /healthz")
	}
	if gEng.Check(carol, lookalike) {
		t.Fatal("/healthz/* must not match /healthzx")
	}
}

// Scenario 3: transitive aggregation with a cycle, must terminate and union
// all three rule sets.
const aggregatePolicy = `{
  "apiVersion": "rbac/v1",
  "globalRoles": [
    {"name": "A", "labels": {"y": "1"},
     "aggregate": {"matchLabels": {"x": "1"}},
     "rules": [{"verbs": ["get"], "resources": ["pods"], "resourceNames": ["ra"]}]},
    {"name": "B", "labels": {"x": "1"},
     "aggregate": {"matchLabels": {"y": "1"}},
     "rules": [{"verbs": ["get"], "resources": ["pods"], "resourceNames": ["rb"]}]},
    {"name": "C", "labels": {"y": "1"},
     "aggregate": {"matchLabels": {"x": "1"}},
     "rules": [{"verbs": ["get"], "resources": ["pods"], "resourceNames": ["rc"]}]},
    {"name": "bob-role", "rules": []}
  ],
  "globalBindings": [
    {"name": "bob-to-c", "roleKind": "globalRole", "roleName": "C",
     "subjects": [{"kind": "user", "name": "bob"}]}
  ]
}`

func TestScenarioThreeTransitiveAggregationWithCycle(t *testing.T) {
	doc := mustLoad(t, aggregatePolicy)
	eng := NewEngine(doc, testDirectory())
	bob := Subject{Kind: KindUser, Name: "bob"}
	for _, rn := range []string{"ra", "rb", "rc"} {
		req := Request{Verb: "get", Resource: "pods", Name: rn, Namespace: "shop"}
		done := make(chan bool, 1)
		go func() { done <- eng.Check(bob, req) }()
		var got bool
		select {
		case got = <-done:
		case <-timeoutChan():
			t.Fatalf("aggregation did not terminate for resource name %s", rn)
		}
		if !got {
			t.Fatalf("bob should pass for rule-backed request %s", rn)
		}
	}
	// A list (no name) is not covered because every rule pins a resource name.
	if eng.Check(bob, Request{Verb: "list", Resource: "pods", Namespace: "shop"}) {
		t.Fatal("nameless list must not match named rules")
	}
	// The A/B/C SCC must be reported as a cycle diagnostic.
	foundCycle := false
	for _, is := range doc.Diagnostics {
		if is.Kind == KindAggregationCycle && strings.Contains(is.Message, "A") {
			foundCycle = true
		}
	}
	if !foundCycle {
		t.Fatalf("expected an aggregationCycle diagnostic, got %+v", doc.Diagnostics)
	}
}

// Scenario 4: WhoCan default vs expanded output, and binding-name attribution.
const whoCanPolicy = `{
  "apiVersion": "rbac/v1",
  "globalRoles": [
    {"name": "node-reader", "rules": [{"verbs": ["get"], "resources": ["nodes"]}]}
  ],
  "globalBindings": [
    {"name": "ops-global", "roleKind": "globalRole", "roleName": "node-reader",
     "subjects": [{"kind": "group", "name": "ops"}]}
  ],
  "namespacedBindings": [
    {"name": "carol-ns", "namespace": "shop",
     "roleKind": "globalRole", "roleName": "node-reader",
     "subjects": [{"kind": "user", "name": "carol"}]}
  ]
}`

func TestScenarioFourWhoCanExpansion(t *testing.T) {
	doc := mustLoad(t, whoCanPolicy)
	eng := NewEngine(doc, testDirectory())
	req := Request{Verb: "get", Resource: "nodes"}

	raw := eng.WhoCan(req, false)
	if len(raw) != 1 || raw[0].Kind != KindGroup || raw[0].Name != "ops" {
		t.Fatalf("default WhoCan must return only group ops, got %+v", raw)
	}
	if len(raw[0].Bindings) != 1 || raw[0].Bindings[0] != "ops-global" {
		t.Fatalf("group ops should be attributed to ops-global only, got %+v", raw[0].Bindings)
	}

	expanded := eng.WhoCan(req, true)
	want := map[string][]string{
		"carol": {"ops-global"},
		"dave":  {"ops-global"},
	}
	if len(expanded) != 2 {
		t.Fatalf("expanded WhoCan expected carol and dave, got %+v", expanded)
	}
	for _, r := range expanded {
		if r.Kind != KindUser {
			t.Fatalf("expanded entries must be users, got %+v", r)
		}
		bindings, ok := want[r.Name]
		if !ok || len(r.Bindings) != len(bindings) || r.Bindings[0] != bindings[0] {
			t.Fatalf("binding attribution for %s wrong: got %+v", r.Name, r.Bindings)
		}
	}
	// Sorted by name: carol then dave.
	if expanded[0].Name != "carol" || expanded[1].Name != "dave" {
		t.Fatalf("expanded results not sorted: %+v", expanded)
	}
}

// Scenario 5: implicit service-account groups.
const saPolicy = `{
  "apiVersion": "rbac/v1",
  "globalRoles": [
    {"name": "pod-reader", "rules": [{"verbs": ["get"], "resources": ["pods"]}]}
  ],
  "globalBindings": [
    {"name": "sa-shop-read", "roleKind": "globalRole", "roleName": "pod-reader",
     "subjects": [{"kind": "group", "name": "sa:ns:shop"}]}
  ]
}`

func TestScenarioFiveServiceAccountGroups(t *testing.T) {
	eng := NewEngine(mustLoad(t, saPolicy), testDirectory())
	builderShop := Subject{Kind: KindServiceAccount, Namespace: "shop", Name: "builder"}
	builderShop2 := Subject{Kind: KindServiceAccount, Namespace: "shop2", Name: "builder"}
	req := Request{Verb: "get", Resource: "pods", Name: "x", Namespace: "anything"}
	if !eng.Check(builderShop, req) {
		t.Fatal("shop/builder must read pods in any namespace via sa:ns:shop")
	}
	if eng.Check(builderShop2, req) {
		t.Fatal("shop2/builder must not inherit shop's SA group")
	}
}

func TestVerbAndResourceWildcards(t *testing.T) {
	policy := `{
      "apiVersion": "rbac/v1",
      "globalRoles": [
        {"name": "wild", "rules": [
          {"verbs": ["*"], "resources": ["*"]}
        ]},
        {"name": "sub", "rules": [
          {"verbs": ["get"], "resources": ["pods/*"]}
        ]}
      ],
      "globalBindings": [
        {"name": "b1", "roleKind": "globalRole", "roleName": "wild",
         "subjects": [{"kind": "user", "name": "root"}]},
        {"name": "b2", "roleKind": "globalRole", "roleName": "sub",
         "subjects": [{"kind": "user", "name": "logger"}]}
      ]
    }`
	eng := NewEngine(mustLoad(t, policy), testDirectory())
	root := Subject{Kind: KindUser, Name: "root"}
	logger := Subject{Kind: KindUser, Name: "logger"}

	if !eng.Check(root, Request{Verb: "delete", Resource: "pods", Subresource: "log", Name: "x"}) {
		t.Fatal("verb+resource * must cover subresources")
	}
	if !eng.Check(logger, Request{Verb: "get", Resource: "pods", Subresource: "log", Name: "x"}) {
		t.Fatal("pods/* must cover pods/log")
	}
	if eng.Check(logger, Request{Verb: "get", Resource: "pods", Name: "x"}) {
		t.Fatal("pods/* must not cover bare pods")
	}
	if eng.Check(logger, Request{Verb: "get", Resource: "services", Name: "x"}) {
		t.Fatal("pods/* must not cover other resources")
	}
}

func TestStarNonResourceMatchesEverything(t *testing.T) {
	policy := `{
      "apiVersion": "rbac/v1",
      "globalRoles": [
        {"name": "allpaths", "rules": [{"verbs": ["get"], "nonResourcePaths": ["*"]}]}
      ],
      "globalBindings": [
        {"name": "b", "roleKind": "globalRole", "roleName": "allpaths",
         "subjects": [{"kind": "user", "name": "u"}]}
      ]
    }`
	eng := NewEngine(mustLoad(t, policy), testDirectory())
	u := Subject{Kind: KindUser, Name: "u"}
	for _, p := range []string{"/healthz", "/anything/deep", "/"} {
		if !eng.Check(u, Request{Verb: "get", NonResourceURL: p}) {
			t.Fatalf("standalone * must match path %q", p)
		}
	}
}

func TestDanglingRoleGrantsEmpty(t *testing.T) {
	policy := `{
      "apiVersion": "rbac/v1",
      "globalBindings": [
        {"name": "ghost", "roleKind": "globalRole", "roleName": "missing",
         "subjects": [{"kind": "user", "name": "u"}]}
      ]
    }`
	doc := mustLoad(t, policy)
	eng := NewEngine(doc, testDirectory())
	if eng.Check(Subject{Kind: KindUser, Name: "u"}, Request{Verb: "get", Resource: "pods"}) {
		t.Fatal("binding to a missing role must grant nothing")
	}
	var dangling, unbound bool
	for _, is := range doc.Diagnostics {
		if is.Kind == KindDanglingRoleRef {
			dangling = true
		}
		if is.Kind == KindUnboundRole {
			unbound = true
		}
	}
	if !dangling {
		t.Fatal("expected danglingRoleRef diagnostic")
	}
	if unbound {
		t.Fatal("there are no roles at all; no unbound-role warning expected")
	}
}

func TestUnboundRoleDiagnostic(t *testing.T) {
	policy := `{
      "apiVersion": "rbac/v1",
      "globalRoles": [
        {"name": "used", "rules": [{"verbs": ["get"], "resources": ["pods"]}]},
        {"name": "unused", "rules": [{"verbs": ["get"], "resources": ["pods"]}]}
      ],
      "globalBindings": [
        {"name": "b", "roleKind": "globalRole", "roleName": "used",
         "subjects": [{"kind": "user", "name": "u"}]}
      ]
    }`
	doc := mustLoad(t, policy)
	var unused string
	for _, is := range doc.Diagnostics {
		if is.Kind == KindUnboundRole {
			unused = is.Message
		}
	}
	if !strings.Contains(unused, "unused") {
		t.Fatalf("expected unbound-role warning for unused, got %+v", doc.Diagnostics)
	}
}

func TestCaseSensitiveSubjects(t *testing.T) {
	policy := `{
      "apiVersion": "rbac/v1",
      "globalRoles": [
        {"name": "r", "rules": [{"verbs": ["get"], "resources": ["pods"]}]}
      ],
      "globalBindings": [
        {"name": "b", "roleKind": "globalRole", "roleName": "r",
         "subjects": [{"kind": "user", "name": "alice"}, {"kind": "group", "name": "alice"}]}
      ]
    }`
	eng := NewEngine(mustLoad(t, policy), testDirectory())
	// User alice and group alice must not cross-match.
	if !eng.Check(Subject{Kind: KindUser, Name: "alice"}, Request{Verb: "get", Resource: "pods"}) {
		t.Fatal("user alice should match the user subject")
	}
	if !eng.Check(Subject{Kind: KindGroup, Name: "alice"}, Request{Verb: "get", Resource: "pods"}) {
		t.Fatal("group alice should match the group subject")
	}
	if eng.Check(Subject{Kind: KindUser, Name: "Alice"}, Request{Verb: "get", Resource: "pods"}) {
		t.Fatal("subject names are case sensitive")
	}
}

func TestAggregationUpdatesAreImmediate(t *testing.T) {
	// Newly added matching role changes query results without reloading any
	// cache because aggregation is recomputed per query.
	policyA := `{
      "apiVersion": "rbac/v1",
      "globalRoles": [
        {"name": "agg", "aggregate": {"matchLabels": {"team": "platform"}}, "rules": []}
      ],
      "globalBindings": [
        {"name": "b", "roleKind": "globalRole", "roleName": "agg",
         "subjects": [{"kind": "user", "name": "u"}]}
      ]
    }`
	doc := mustLoad(t, policyA)
	eng := NewEngine(doc, testDirectory())
	req := Request{Verb: "get", Resource: "nodes"}
	if eng.Check(Subject{Kind: KindUser, Name: "u"}, req) {
		t.Fatal("no matching role exists yet")
	}
	doc.GlobalRoles["node-reader"] = &Role{
		Name:   "node-reader",
		Labels: map[string]string{"team": "platform"},
		Rules:  []Rule{{Verbs: []string{"get"}, Resources: []string{"nodes"}}},
	}
	if !eng.Check(Subject{Kind: KindUser, Name: "u"}, req) {
		t.Fatal("newly added labeled role must take effect immediately")
	}
}

func TestGlobalResourceThroughNamespacedBindingGrantsNothing(t *testing.T) {
	// nodes is a global resource per the catalog.
	policy := `{
      "apiVersion": "rbac/v1",
      "globalRoles": [
        {"name": "nr", "rules": [{"verbs": ["get"], "resources": ["nodes"]}]}
      ],
      "namespacedBindings": [
        {"name": "nsb", "namespace": "shop",
         "roleKind": "globalRole", "roleName": "nr",
         "subjects": [{"kind": "user", "name": "u"}]}
      ],
      "globalBindings": [
        {"name": "gb", "roleKind": "globalRole", "roleName": "nr",
         "subjects": [{"kind": "user", "name": "v"}]}
      ]
    }`
	eng := NewEngine(mustLoad(t, policy), testDirectory())
	if eng.Check(Subject{Kind: KindUser, Name: "u"}, Request{Verb: "get", Resource: "nodes"}) {
		t.Fatal("global-resource rule via namespaced binding grants nothing")
	}
	if !eng.Check(Subject{Kind: KindUser, Name: "v"}, Request{Verb: "get", Resource: "nodes"}) {
		t.Fatal("same rule via global binding must work")
	}
}

func TestNamespacedRoleReference(t *testing.T) {
	policy := `{
      "apiVersion": "rbac/v1",
      "namespacedRoles": [
        {"name": "r", "namespace": "shop",
         "rules": [{"verbs": ["get"], "resources": ["pods"], "resourceNames": ["p1"]}]}
      ],
      "namespacedBindings": [
        {"name": "b", "namespace": "shop", "roleKind": "namespacedRole", "roleName": "r",
         "subjects": [{"kind": "user", "name": "u"}]}
      ]
    }`
	eng := NewEngine(mustLoad(t, policy), testDirectory())
	u := Subject{Kind: KindUser, Name: "u"}
	if !eng.Check(u, Request{Verb: "get", Resource: "pods", Name: "p1", Namespace: "shop"}) {
		t.Fatal("namespaced role should work inside its namespace")
	}
	if eng.Check(u, Request{Verb: "get", Resource: "pods", Name: "p1", Namespace: "other"}) {
		t.Fatal("namespaced binding must not leak to another namespace")
	}
}
