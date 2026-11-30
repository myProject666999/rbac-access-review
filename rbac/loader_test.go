package rbac

import (
	"strings"
	"testing"
)

func loadExpectError(t *testing.T, policy string) []Issue {
	t.Helper()
	_, issues, err := LoadPolicy([]byte(policy))
	if err == nil {
		t.Fatal("expected LoadPolicy to reject the document")
	}
	return issues
}

func TestMixedRuleRejectedWithPosition(t *testing.T) {
	policy := "{\n" +
		`  "apiVersion": "rbac/v1",` + "\n" +
		`  "globalRoles": [` + "\n" +
		`    {"name": "r", "rules": [` + "\n" +
		`      {"verbs": ["get"], "resources": ["pods"], "nonResourcePaths": ["/x"]}` + "\n" +
		"    ]}\n" +
		"  ]\n" +
		"}"
	issues := loadExpectError(t, policy)
	var mixed *Issue
	for i := range issues {
		if issues[i].Kind == KindMixedRule {
			mixed = &issues[i]
		}
	}
	if mixed == nil {
		t.Fatalf("expected mixedRule error, got %+v", issues)
	}
	if mixed.Line != 5 {
		t.Fatalf("error should point at line 5 (the rule object), got line %d", mixed.Line)
	}
	if !strings.Contains(mixed.Pointer, "/globalRoles/0/rules/0") {
		t.Fatalf("pointer should locate the rule precisely, got %q", mixed.Pointer)
	}
}

func TestResourceNamesOnNonResourceRuleRejected(t *testing.T) {
	policy := `{
      "apiVersion": "rbac/v1",
      "globalRoles": [
        {"name": "r", "rules": [
          {"verbs": ["get"], "nonResourcePaths": ["/x"], "resourceNames": ["n"]}
        ]}
      ]
    }`
	issues := loadExpectError(t, policy)
	found := false
	for _, is := range issues {
		if is.Kind == KindMixedRule {
			found = true
		}
	}
	if !found {
		t.Fatalf("resourceNames on a non-resource rule must be a mixedRule error, got %+v", issues)
	}
}

func TestAPIVersionValidation(t *testing.T) {
	base := func(ver string) string {
		return `{"apiVersion": "` + ver + `", "globalRoles": []}`
	}
	if _, _, err := LoadPolicy([]byte(base("rbac/v1"))); err != nil {
		t.Fatalf("rbac/v1 must load: %v", err)
	}
	issues := loadExpectError(t, base("rbac/v2"))
	if !containsKind(issues, KindInvalidValue) ||
		!strings.Contains(issues[0].Message, "major version 2") {
		t.Fatalf("higher major version must be rejected, got %+v", issues)
	}
	loadExpectError(t, base("rbac/1"))
	loadExpectError(t, base("other/v1"))
	loadExpectError(t, `{"globalRoles": []}`)
}

func containsKind(issues []Issue, kind string) bool {
	for _, is := range issues {
		if is.Kind == kind {
			return true
		}
	}
	return false
}

func TestUnknownFieldIsWarningNotError(t *testing.T) {
	policy := `{
      "apiVersion": "rbac/v1",
      "globalRoles": [
        {"name": "r", "color": "blue",
         "rules": [{"verbs": ["get"], "resources": ["pods"], "surprise": 1}]}
      ],
      "mystery": {}
    }`
	doc, issues, err := LoadPolicy([]byte(policy))
	if err != nil {
		t.Fatalf("unknown fields must not stop loading: %v %+v", err, issues)
	}
	var unknown []Issue
	for _, is := range issues {
		if is.Kind == KindUnknownField {
			unknown = append(unknown, is)
		}
	}
	if len(unknown) != 3 {
		t.Fatalf("expected 3 unknown-field warnings (root, role, rule), got %+v", unknown)
	}
	// The same role also legitimately produces an unbound-role warning.
	if len(doc.Diagnostics) != 4 {
		t.Fatalf("document should carry 4 warnings (3 unknown-field + 1 unbound), got %+v", doc.Diagnostics)
	}
}

func TestDuplicateSameNameObjectIsError(t *testing.T) {
	policy := `{
      "apiVersion": "rbac/v1",
      "globalRoles": [
        {"name": "r", "rules": []},
        {"name": "r", "rules": []}
      ]
    }`
	issues := loadExpectError(t, policy)
	if !containsKind(issues, KindDuplicateObject) {
		t.Fatalf("duplicate role name must be reported, got %+v", issues)
	}
}

func TestDuplicateJSONKeyIsError(t *testing.T) {
	policy := "{\n  \"apiVersion\": \"rbac/v1\",\n  \"apiVersion\": \"rbac/v1\"\n}"
	issues := loadExpectError(t, policy)
	if !containsKind(issues, KindDuplicateObject) {
		t.Fatalf("duplicate JSON key must be reported, got %+v", issues)
	}
}

func TestServiceAccountWithoutNamespaceRejected(t *testing.T) {
	policy := `{
      "apiVersion": "rbac/v1",
      "globalBindings": [
        {"name": "b", "roleKind": "globalRole", "roleName": "r",
         "subjects": [{"kind": "serviceAccount", "name": "builder"}]}
      ]
    }`
	issues := loadExpectError(t, policy)
	if !containsKind(issues, KindMixedRule) {
		t.Fatalf("SA without namespace must be a load error, got %+v", issues)
	}
}

func TestSyntaxErrorIsPositioned(t *testing.T) {
	policy := "{\n  \"apiVersion\": \"rbac/v1\",\n  oops\n}"
	issues := loadExpectError(t, policy)
	if len(issues) == 0 || issues[0].Kind != KindSyntaxError || issues[0].Line != 3 {
		t.Fatalf("syntax error should be positioned at line 3, got %+v", issues)
	}
}

func TestDiagnosticsSortedByPosition(t *testing.T) {
	policy := `{
      "apiVersion": "rbac/v1",
      "globalRoles": [
        {"name": "a", "rules": []},
        {"name": "b", "rules": []},
        {"name": "c", "rules": []}
      ],
      "globalBindings": [
        {"name": "b1", "roleKind": "globalRole", "roleName": "nope",
         "subjects": [{"kind": "user", "name": "u"}]}
      ]
    }`
	doc, _, err := LoadPolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	diags := doc.Diagnostics
	for i := 1; i < len(diags); i++ {
		if diags[i].Line < diags[i-1].Line ||
			(diags[i].Line == diags[i-1].Line && diags[i].Column < diags[i-1].Column) {
			t.Fatalf("diagnostics not position-sorted: %+v", diags)
		}
	}
}

func TestNamespacedRoleAggregationRejected(t *testing.T) {
	policy := `{
      "apiVersion": "rbac/v1",
      "namespacedRoles": [
        {"name": "r", "namespace": "shop",
         "aggregate": {"matchLabels": {"a": "b"}}, "rules": []}
      ]
    }`
	issues := loadExpectError(t, policy)
	if !containsKind(issues, KindInvalidValue) {
		t.Fatalf("namespaced aggregate must be rejected, got %+v", issues)
	}
}

func TestResourceWarningUsesCatalog(t *testing.T) {
	policy := `{
      "apiVersion": "rbac/v1",
      "globalRoles": [
        {"name": "r", "rules": [
          {"verbs": ["get"], "resources": ["secrets"]}
        ]}
      ]
    }`
	doc := mustLoad(t, policy)
	warnings := ResourceWarnings(doc, testDirectory())
	if len(warnings) != 1 || warnings[0].Kind != KindUnknownResource ||
		!strings.Contains(warnings[0].Message, "secrets") {
		t.Fatalf("expected one unknown-resource warning for secrets, got %+v", warnings)
	}
	if warnings[0].Line == 0 {
		t.Fatal("warning should carry a source position")
	}
}

func TestDirectoryLoader(t *testing.T) {
	good := `{
      "groups": {"ops": ["carol", "dave"]},
      "users": ["frank"],
      "resources": {"pods": true, "nodes": false},
      "extra": 1
    }`
	dir, issues, err := LoadDirectory([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if got := dir.Groups["ops"]; len(got) != 2 || got[0] != "carol" {
		t.Fatalf("group membership wrong: %+v", got)
	}
	if !containsKind(issues, KindUnknownField) {
		t.Fatalf("unknown directory field should warn, got %+v", issues)
	}
	users := dir.DirectoryUsers()
	want := map[string]bool{"carol": true, "dave": true, "frank": true}
	if len(users) != 3 {
		t.Fatalf("DirectoryUsers = %v", users)
	}
	for _, u := range users {
		if !want[u] {
			t.Fatalf("unexpected user %s", u)
		}
	}

	bad := []string{
		`{"groups": ["not", "an", "object"]}`,
		`{"groups": {"g": "notarray"}}`,
		`{"resources": {"pods": "yes"}}`,
		`{"users": "nope"}`,
	}
	for _, b := range bad {
		if _, _, err := LoadDirectory([]byte(b)); err == nil {
			t.Fatalf("directory should be rejected: %s", b)
		}
	}
}

func TestEmptyAndTrailingDocuments(t *testing.T) {
	if _, _, err := LoadPolicy(nil); err == nil {
		t.Fatal("empty policy must be rejected")
	}
	if _, _, err := LoadPolicy([]byte(`{"apiVersion":"rbac/v1"} {}`)); err == nil {
		t.Fatal("trailing JSON values must be rejected")
	}
}

func TestRoleAndBindingShapeErrors(t *testing.T) {
	cases := []string{
		`{"apiVersion":"rbac/v1","globalRoles":[{"rules":[]}]}`,
		`{"apiVersion":"rbac/v1","namespacedRoles":[{"name":"r","rules":[]}]}`,
		`{"apiVersion":"rbac/v1","globalBindings":[
		   {"roleKind":"globalRole","roleName":"r","subjects":[{"kind":"user","name":"u"}]}]}`,
		`{"apiVersion":"rbac/v1","globalBindings":[
		   {"name":"b","roleKind":"weird","roleName":"r","subjects":[{"kind":"user","name":"u"}]}]}`,
		`{"apiVersion":"rbac/v1","globalBindings":[
		   {"name":"b","roleKind":"globalRole","roleName":"r","subjects":[]}]}`,
		`{"apiVersion":"rbac/v1","globalRoles":[
		   {"name":"r","rules":[{"verbs":["get"]}]}]}`,
		`{"apiVersion":"rbac/v1","globalRoles":[
		   {"name":"r","rules":[{"verbs":[],"resources":["pods"]}]}]}`,
	}
	for i, c := range cases {
		if _, _, err := LoadPolicy([]byte(c)); err == nil {
			t.Fatalf("case %d should fail validation: %s", i, c)
		}
	}
}
