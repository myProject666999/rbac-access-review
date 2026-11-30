package rbac

import (
	"fmt"
	"math/rand/v2"
	"sort"
	"testing"
)

// TestCheckWhoCanConsistencyFixedSeed exercises the key invariant from the
// specification on randomly generated data:
//
//  1. every concrete user returned by expanded WhoCan passes Check;
//  2. every directory user that passes Check appears in expanded WhoCan;
//  3. raw (unexpanded) WhoCan is exactly the set of binding subjects whose
//     identities satisfy Check against the same request.
//
// The RNG uses a fixed PCG seed so failures are reproducible.
func TestCheckWhoCanConsistencyFixedSeed(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261201, 424242))

	const iterations = 300
	for iter := 0; iter < iterations; iter++ {
		doc, dir := generateWorld(t, rng, iter)
		eng := NewEngine(doc, dir)
		users := dir.DirectoryUsers()

		for reqIdx := 0; reqIdx < 12; reqIdx++ {
			req := generateRequest(rng, dir)

			// Invariant (1) + (2): expanded WhoCan <-> Check over all users.
			expanded := eng.WhoCan(req, true)
			expandedUsers := map[string]bool{}
			for _, r := range expanded {
				if r.Kind != KindUser {
					continue // service accounts are checked separately below
				}
				expandedUsers[r.Name] = true
				sub := Subject{Kind: KindUser, Name: r.Name}
				if !eng.Check(sub, req) {
					t.Fatalf("iter %d: expanded WhoCan user %s fails Check for %+v",
						iter, r.Name, req)
				}
			}
			for _, u := range users {
				got := eng.Check(Subject{Kind: KindUser, Name: u}, req)
				if got != expandedUsers[u] {
					t.Fatalf("iter %d: Check(%s)=%v but expanded WhoCan presence=%v for %+v\nworld=%s",
						iter, u, got, expandedUsers[u], req, describeWorld(doc, dir))
				}
			}

			// Invariant (3): raw WhoCan contains exactly the subjects written
			// on bindings whose effective rules permit the request. The
			// expected set is computed independently by walking those
			// bindings, rather than trusting WhoCan's own filtering.
			raw := eng.WhoCan(req, false)
			expectedRaw := map[string]Subject{}
			for _, b := range eng.permittingBindings(req) {
				for _, s := range b.Subjects {
					expectedRaw[s.Kind+"|"+s.Namespace+"|"+s.Name] = s
				}
			}
			if len(raw) != len(expectedRaw) {
				t.Fatalf("iter %d: raw WhoCan has %d entries, expected %d for %+v",
					iter, len(raw), len(expectedRaw), req)
			}
			for _, r := range raw {
				key := r.Kind + "|" + r.Namespace + "|" + r.Name
				if _, ok := expectedRaw[key]; !ok {
					t.Fatalf("iter %d: raw WhoCan returned unexpected subject %s for %+v",
						iter, key, req)
				}
				var sub Subject
				if r.Kind == KindServiceAccount {
					sub = Subject{Kind: KindServiceAccount, Namespace: r.Namespace, Name: r.Name}
				} else {
					sub = Subject{Kind: r.Kind, Name: r.Name}
				}
				if !eng.Check(sub, req) {
					t.Fatalf("iter %d: raw WhoCan subject %+v fails Check for %+v", iter, sub, req)
				}
			}

			// Service accounts present in expanded output must also pass Check.
			for _, r := range expanded {
				if r.Kind == KindServiceAccount {
					sub := Subject{Kind: KindServiceAccount, Namespace: r.Namespace, Name: r.Name}
					if !eng.Check(sub, req) {
						t.Fatalf("iter %d: expanded SA %s/%s fails Check", iter, r.Namespace, r.Name)
					}
				}
			}
		}
	}
}

func generateWorld(t *testing.T, rng *rand.Rand, iter int) (*Document, *Directory) {
	t.Helper()
	namespaces := []string{"shop", "other"}
	resources := []string{"pods", "services", "nodes"}
	dir := &Directory{
		Groups:    map[string][]string{},
		Resources: map[string]bool{"pods": true, "services": true, "nodes": false},
	}
	users := []string{"alice", "bob", "carol", "dave", "erin", "frank"}
	dir.Users = append(dir.Users, users...)
	groups := []string{"ops", "devs"}
	for _, g := range groups {
		n := 1 + rng.IntN(3)
		shuffled := append([]string(nil), users...)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		dir.Groups[g] = shuffled[:n]
	}

	doc := &Document{
		GlobalRoles:     map[string]*Role{},
		NamespacedRoles: map[namespacedKey]*Role{},
	}

	// A few global roles, some aggregate, some with random labels/rules.
	roleCount := 3 + rng.IntN(4)
	allRoleNames := make([]string, 0, roleCount)
	for i := 0; i < roleCount; i++ {
		name := fmt.Sprintf("role-%d-%d", iter, i)
		allRoleNames = append(allRoleNames, name)
		r := &Role{Name: name, Labels: map[string]string{}}
		if rng.IntN(2) == 0 {
			r.Labels["team"] = []string{"platform", "data"}[rng.IntN(2)]
		}
		if rng.IntN(3) == 0 {
			r.Aggregate = &Selector{MatchLabels: map[string]string{
				"team": []string{"platform", "data"}[rng.IntN(2)],
			}}
		}
		r.Rules = generateRules(rng, resources)
		doc.GlobalRoles[name] = r
	}
	// Self loop every now and then to stress cycle handling.
	if rng.IntN(4) == 0 && roleCount > 0 {
		victim := doc.GlobalRoles[allRoleNames[0]]
		victim.Aggregate = &Selector{MatchLabels: map[string]string{}} // empty selector matches everyone incl. self
	}

	// A couple of namespaced roles.
	for nsIdx, ns := range namespaces {
		r := &Role{
			Name:      fmt.Sprintf("nsrole-%d-%d", iter, nsIdx),
			Namespace: ns,
			Rules:     generateRules(rng, resources),
		}
		doc.NamespacedRoles[namespacedKey{ns, r.Name}] = r
	}

	subjectPool := []Subject{
		{Kind: KindUser, Name: "alice"},
		{Kind: KindUser, Name: "bob"},
		{Kind: KindGroup, Name: "ops"},
		{Kind: KindGroup, Name: "devs"},
		{Kind: KindServiceAccount, Namespace: "shop", Name: "builder"},
		{Kind: KindServiceAccount, Namespace: "shop2", Name: "builder"},
	}

	for i := 0; i < 4+rng.IntN(4); i++ {
		b := &Binding{
			Name:     fmt.Sprintf("gb-%d-%d", iter, i),
			RoleKind: KindGlobalRole,
			RoleName: allRoleNames[rng.IntN(len(allRoleNames))],
		}
		if rng.IntN(6) == 0 {
			b.RoleName = "ghost-role" // dangling reference on purpose
		}
		b.Subjects = pickSubjects(rng, subjectPool)
		doc.GlobalBindings = append(doc.GlobalBindings, b)
	}
	for i, ns := range namespaces {
		for j := 0; j < 2+rng.IntN(2); j++ {
			b := &Binding{
				Name:      fmt.Sprintf("nb-%d-%d-%d", iter, i, j),
				Namespace: ns,
				RoleKind:  KindGlobalRole,
				RoleName:  allRoleNames[rng.IntN(len(allRoleNames))],
				Subjects:  pickSubjects(rng, subjectPool),
			}
			if rng.IntN(3) == 0 {
				b.RoleKind = KindNamespacedRole
				b.RoleName = fmt.Sprintf("nsrole-%d-%d", iter, i)
			}
			doc.NamespacedBindings = append(doc.NamespacedBindings, b)
		}
	}
	return doc, dir
}

// pickSubjects chooses 1-3 distinct subjects from the pool.
func pickSubjects(rng *rand.Rand, pool []Subject) []Subject {
	n := 1 + rng.IntN(3)
	idx := rng.Perm(len(pool))[:n]
	out := make([]Subject, 0, n)
	for _, i := range idx {
		out = append(out, pool[i])
	}
	return out
}

func generateRules(rng *rand.Rand, resources []string) []Rule {
	n := rng.IntN(3)
	rules := make([]Rule, 0, n)
	verbs := []string{"get", "list", "delete", "*"}
	for i := 0; i < n; i++ {
		r := Rule{Verbs: []string{verbs[rng.IntN(len(verbs))]}}
		if rng.IntN(4) == 0 {
			r.NonResourceURLs = []string{[]string{"/healthz/*", "/metrics", "*"}[rng.IntN(3)]}
		} else {
			switch rng.IntN(4) {
			case 0:
				r.Resources = []string{"*"}
			case 1:
				r.Resources = []string{resources[rng.IntN(len(resources))] + "/*"}
			default:
				r.Resources = []string{resources[rng.IntN(len(resources))]}
			}
			if rng.IntN(2) == 0 {
				r.ResourceNames = []string{[]string{"web-0", "web-1"}[rng.IntN(2)]}
			}
		}
		rules = append(rules, r)
	}
	return rules
}

func generateRequest(rng *rand.Rand, dir *Directory) Request {
	req := Request{Verb: []string{"get", "list", "delete", "create"}[rng.IntN(4)]}
	if rng.IntN(5) == 0 {
		req.NonResourceURL = []string{"/healthz", "/healthz/ready", "/healthzx", "/metrics"}[rng.IntN(4)]
		return req
	}
	bases := make([]string, 0, len(dir.Resources))
	for r := range dir.Resources {
		bases = append(bases, r)
	}
	sort.Strings(bases)
	base := bases[rng.IntN(len(bases))]
	if rng.IntN(3) == 0 {
		req.Resource = base
		req.Subresource = "log"
	} else {
		req.Resource = base
	}
	if dir.Resources[base] {
		switch rng.IntN(3) {
		case 0:
			req.Namespace = "shop"
		case 1:
			req.Namespace = "other"
		}
	}
	if rng.IntN(2) == 0 {
		req.Name = []string{"web-0", "web-1", "other"}[rng.IntN(3)]
	}
	return req
}

func describeWorld(doc *Document, dir *Directory) string {
	return fmt.Sprintf("groups=%v resources=%v globalBindings=%d namespacedBindings=%d",
		dir.Groups, dir.Resources, len(doc.GlobalBindings), len(doc.NamespacedBindings))
}
