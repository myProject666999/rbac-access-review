// Command rbac-review loads an rbac/v1 policy plus a directory file and answers
// authorization questions.
//
// Usage:
//
//	rbac-review check   --policy p.json --directory d.json \
//	    --subject user:alice --verb get --resource pods --name web-0 --namespace shop
//	rbac-review who-can --policy p.json --directory d.json \
//	    --verb get --path /healthz/ready [--expand]
//
// Output is a single line of JSON on stdout. Exit codes:
//
//	0 - check allowed, or who-can found at least one subject;
//	1 - check denied, or who-can found nothing;
//	2 - the policy/directory document or the invocation is invalid.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"rbac-access-review/rbac"
)

func main() {
	if len(os.Args) < 2 {
		usageError("missing subcommand: expected check or who-can")
	}
	switch os.Args[1] {
	case "check":
		os.Exit(runCheck(os.Args[2:]))
	case "who-can":
		os.Exit(runWhoCan(os.Args[2:]))
	case "-h", "--help", "help":
		printUsage(os.Stdout)
		os.Exit(0)
	default:
		usageError(fmt.Sprintf("unknown subcommand %q: expected check or who-can", os.Args[1]))
	}
}

type commonFlags struct {
	policy    string
	directory string
	verb      string
	resource  string
	name      string
	namespace string
	path      string
}

func bindCommon(fs *flag.FlagSet) *commonFlags {
	c := &commonFlags{}
	fs.StringVar(&c.policy, "policy", "", "path to the rbac/v1 policy JSON file")
	fs.StringVar(&c.directory, "directory", "", "path to the directory JSON file")
	fs.StringVar(&c.verb, "verb", "", "request verb, e.g. get, list, delete")
	fs.StringVar(&c.resource, "resource", "", "request resource, optionally resource/subresource, e.g. pods/log")
	fs.StringVar(&c.name, "name", "", "resource name (optional; omit for cluster-scoped requests like list)")
	fs.StringVar(&c.namespace, "namespace", "", "request namespace (optional; empty means all namespaces)")
	fs.StringVar(&c.path, "path", "", "non-resource request path, e.g. /healthz/ready")
	return c
}

func printUsage(w *os.File) {
	fmt.Fprintln(w, "rbac-review check|who-can [flags]")
	fmt.Fprintln(w, "common flags: --policy --directory --verb --resource --name --namespace --path")
	fmt.Fprintln(w, "check adds: --subject user:NAME | group:NAME | serviceaccount:NAMESPACE/NAME")
	fmt.Fprintln(w, "who-can adds: --expand")
}

func usageError(msg string) {
	fmt.Fprintln(os.Stderr, "rbac-review: "+msg)
	printUsage(os.Stderr)
	os.Exit(2)
}

// loadInputs reads both input files and produces a ready Engine plus the
// combined positioned diagnostics.
func loadInputs(c *commonFlags) (*rbac.Engine, []rbac.Issue) {
	if c.policy == "" {
		usageError("--policy is required")
	}
	if c.directory == "" {
		usageError("--directory is required")
	}
	policyData, err := os.ReadFile(c.policy)
	if err != nil {
		usageError(fmt.Sprintf("cannot read policy file: %v", err))
	}
	doc, policyIssues, err := rbac.LoadPolicy(policyData)
	if err != nil {
		emitError("policy document is invalid", policyIssues)
	}
	dirData, err := os.ReadFile(c.directory)
	if err != nil {
		usageError(fmt.Sprintf("cannot read directory file: %v", err))
	}
	dir, dirIssues, err := rbac.LoadDirectory(dirData)
	if err != nil {
		emitError("directory document is invalid", dirIssues)
	}
	resourceIssues := rbac.ResourceWarnings(doc, dir)
	diags := append(append([]rbac.Issue{}, doc.Diagnostics...), dirIssues...)
	diags = append(diags, resourceIssues...)
	sortIssues(diags)
	return rbac.NewEngine(doc, dir), diags
}

func sortIssues(issues []rbac.Issue) {
	sort.SliceStable(issues, func(i, j int) bool {
		a, b := issues[i], issues[j]
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		if a.Pointer != b.Pointer {
			return a.Pointer < b.Pointer
		}
		return a.Message < b.Message
	})
}

func emitError(msg string, issues []rbac.Issue) {
	out := map[string]any{"error": msg, "diagnostics": issues}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(out)
	os.Exit(2)
}

// buildRequest validates the request flags and converts them to a Request.
func buildRequest(c *commonFlags) rbac.Request {
	if c.verb == "" {
		usageError("--verb is required")
	}
	req := rbac.Request{Verb: c.verb, Name: c.name, Namespace: c.namespace}
	if c.path != "" {
		if c.resource != "" || c.name != "" || c.namespace != "" {
			usageError("--path cannot be combined with --resource, --name or --namespace")
		}
		req.NonResourceURL = c.path
		return req
	}
	if c.resource == "" {
		usageError("either --resource or --path is required")
	}
	if strings.Count(c.resource, "/") > 1 {
		usageError(fmt.Sprintf("--resource %q has too many segments; want resource or resource/subresource", c.resource))
	}
	if base, sub, ok := strings.Cut(c.resource, "/"); ok {
		req.Resource, req.Subresource = base, sub
	} else {
		req.Resource = c.resource
	}
	return req
}

// parseSubject accepts user:NAME, group:NAME and serviceaccount:NAMESPACE/NAME.
func parseSubject(raw string) rbac.Subject {
	kind, rest, ok := strings.Cut(raw, ":")
	if !ok || rest == "" {
		usageError(fmt.Sprintf("--subject %q must be kind:name (kind is user, group or serviceaccount)", raw))
	}
	switch kind {
	case "user":
		return rbac.Subject{Kind: rbac.KindUser, Name: rest}
	case "group":
		return rbac.Subject{Kind: rbac.KindGroup, Name: rest}
	case "serviceaccount", "sa":
		ns, name, ok := strings.Cut(rest, "/")
		if !ok || ns == "" || name == "" || strings.Contains(name, "/") {
			usageError(fmt.Sprintf("service account subject %q must be written serviceaccount:NAMESPACE/NAME", raw))
		}
		return rbac.Subject{Kind: rbac.KindServiceAccount, Namespace: ns, Name: name}
	default:
		usageError(fmt.Sprintf("subject kind %q must be user, group or serviceaccount", kind))
	}
	return rbac.Subject{}
}

func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	c := bindCommon(fs)
	subject := fs.String("subject", "", "subject as user:NAME, group:NAME or serviceaccount:NAMESPACE/NAME")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *subject == "" {
		usageError("check requires --subject")
	}
	sub := parseSubject(*subject)
	engine, diags := loadInputs(c)
	req := buildRequest(c)
	allowed := engine.Check(sub, req)
	out := map[string]any{
		"command":     "check",
		"subject":     subjectJSON(sub),
		"request":     requestJSON(req),
		"allowed":     allowed,
		"diagnostics": diags,
	}
	printLine(out)
	if allowed {
		return 0
	}
	return 1
}

func runWhoCan(args []string) int {
	fs := flag.NewFlagSet("who-can", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	c := bindCommon(fs)
	expand := fs.Bool("expand", false, "expand group subjects into their member users from the directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	engine, diags := loadInputs(c)
	req := buildRequest(c)
	results := engine.WhoCan(req, *expand)
	out := map[string]any{
		"command":     "who-can",
		"request":     requestJSON(req),
		"expand":      *expand,
		"subjects":    results,
		"diagnostics": diags,
	}
	printLine(out)
	if len(results) > 0 {
		return 0
	}
	return 1
}

func printLine(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		fmt.Fprintln(os.Stderr, "rbac-review: failed to encode output:", err)
		os.Exit(2)
	}
}

func subjectJSON(s rbac.Subject) map[string]string {
	m := map[string]string{"kind": s.Kind, "name": s.Name}
	if s.Namespace != "" {
		m["namespace"] = s.Namespace
	}
	return m
}

func requestJSON(r rbac.Request) map[string]string {
	m := map[string]string{"verb": r.Verb}
	if r.IsResource() {
		res := r.Resource
		if r.Subresource != "" {
			res += "/" + r.Subresource
		}
		m["resource"] = res
		if r.Name != "" {
			m["name"] = r.Name
		}
		if r.Namespace != "" {
			m["namespace"] = r.Namespace
		}
	} else {
		m["path"] = r.NonResourceURL
	}
	return m
}
