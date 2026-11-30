// Package rbac implements loading, validation and querying of the rbac/v1
// access-control document model.
//
// The document is made of four object kinds:
//
//   - global roles (cluster-wide role definitions),
//   - namespaced roles (role definitions scoped to one namespace),
//   - global bindings (bind a role to subjects everywhere),
//   - namespaced bindings (bind a role to subjects inside one namespace).
//
// Two queries are supported: Check (can one subject perform a request?) and
// WhoCan (which subjects can perform a request?).
package rbac

// Issue describes one loader finding. Severity "error" makes the document
// unloadable (CLI exit code 2); severity "warning" is a diagnostic that never
// affects query results.
type Issue struct {
	Severity string `json:"severity"`
	Kind     string `json:"kind"`
	// Line and Column are 1-based positions in the source file.
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Pointer string `json:"pointer"`
	Message string `json:"message"`
}

// Rule is one authorization rule. Exactly one of the two forms is legal:
//
//   - resource form: Verbs + Resources (+ optional ResourceNames),
//   - non-resource form: Verbs + NonResourceURLs.
type Rule struct {
	Verbs           []string
	Resources       []string
	ResourceNames   []string
	NonResourceURLs []string
	// Pointer is the JSON pointer of the rule object in the source document.
	Pointer string
}

// Selector declares the label match conditions of an aggregate role.
type Selector struct {
	MatchLabels map[string]string
}

// Role is a global or namespaced role.
type Role struct {
	Name      string
	Namespace string // empty for global roles
	Labels    map[string]string
	// Aggregate is non-nil for aggregate roles. Only global roles may aggregate.
	Aggregate *Selector
	Rules     []Rule
	Pointer   string
}

// Subject kinds.
const (
	KindUser           = "user"
	KindGroup          = "group"
	KindServiceAccount = "serviceAccount"
)

// Role reference kinds.
const (
	KindGlobalRole     = "globalRole"
	KindNamespacedRole = "namespacedRole"
)

// Subject is one entry of a binding's subjects list.
type Subject struct {
	Kind      string
	Name      string
	Namespace string // required for service accounts
	Pointer   string
}

// Binding binds a role to a set of subjects.
type Binding struct {
	Name      string
	Namespace string // empty for global bindings
	RoleKind  string
	RoleName  string
	Subjects  []Subject
	Pointer   string
}

// Document is the loaded policy.
type Document struct {
	GlobalRoles        map[string]*Role
	NamespacedRoles    map[namespacedKey]*Role
	GlobalBindings     []*Binding
	NamespacedBindings []*Binding
	// Diagnostics are warning-severity issues; they never change query answers.
	Diagnostics []Issue

	// source and positions retain JSON-pointer offsets so diagnostics computed
	// after loading (e.g. unknown-resource warnings against a directory loaded
	// separately) can still report exact file positions.
	source    []byte
	positions map[string]int
}

type namespacedKey struct {
	Namespace string
	Name      string
}

// Directory is caller-supplied reference data: group membership and the
// resource catalog.
type Directory struct {
	// Groups maps a group name to its member user names.
	Groups map[string][]string
	// Users lists users explicitly known to the directory (users that belong
	// to no group may still be listed here).
	Users []string
	// Resources maps a base resource name to true when it is namespaced.
	Resources map[string]bool
}

// Request is an authorization request. When NonResourceURL is non-empty it is
// a non-resource request and Resource/Subresource/Name/Namespace are unused.
type Request struct {
	Verb           string
	Resource       string // base resource, e.g. "pods"
	Subresource    string // e.g. "log"; empty when absent
	Name           string // optional resource name
	Namespace      string // optional namespace
	NonResourceURL string // optional non-resource path
}

// IsResource reports whether r is a resource request.
func (r Request) IsResource() bool { return r.NonResourceURL == "" }

// SubjectResult is one WhoCan entry.
type SubjectResult struct {
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	Namespace string   `json:"namespace,omitempty"`
	Bindings  []string `json:"bindings"`
}
