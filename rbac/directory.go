package rbac

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
)

// LoadDirectory parses the caller-supplied directory file. Its shape is:
//
//	{
//	  "groups":    {"ops": ["carol", "dave"]},
//	  "users":     ["frank"],
//	  "resources": {"pods": true, "nodes": false}
//	}
//
// Group membership and the resource catalog (true = namespaced resource) are
// used by the query engine.
func LoadDirectory(data []byte) (*Directory, []Issue, error) {
	var tree map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&tree); err != nil {
		return nil, nil, fmt.Errorf("directory file is not valid JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, nil, fmt.Errorf("directory file has trailing data after the JSON object")
		}
		return nil, nil, err
	}

	dir := &Directory{Groups: map[string][]string{}, Resources: map[string]bool{}}
	var issues []Issue
	allowed := map[string]bool{"groups": true, "users": true, "resources": true}
	keys := make([]string, 0, len(tree))
	for k := range tree {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !allowed[k] {
			issues = append(issues, Issue{
				Severity: severityWarning, Kind: KindUnknownField,
				Pointer: "/" + k, Message: fmt.Sprintf("unknown directory field %q (ignored)", k),
			})
		}
	}

	if raw, ok := tree["groups"]; ok {
		gm, ok := raw.(map[string]any)
		if !ok {
			return nil, issues, fmt.Errorf("directory groups must be a JSON object of group name to user array")
		}
		gkeys := make([]string, 0, len(gm))
		for g := range gm {
			gkeys = append(gkeys, g)
		}
		sort.Strings(gkeys)
		for _, g := range gkeys {
			arr, ok := gm[g].([]any)
			if !ok {
				return nil, issues, fmt.Errorf("directory group %q must map to an array of user names", g)
			}
			members := make([]string, 0, len(arr))
			for _, item := range arr {
				u, ok := item.(string)
				if !ok {
					return nil, issues, fmt.Errorf("directory group %q contains a non-string member", g)
				}
				if u == "" {
					return nil, issues, fmt.Errorf("directory group %q contains an empty user name", g)
				}
				members = append(members, u)
			}
			dir.Groups[g] = members
		}
	}

	if raw, ok := tree["users"]; ok {
		arr, ok := raw.([]any)
		if !ok {
			return nil, issues, fmt.Errorf("directory users must be an array of user names")
		}
		for _, item := range arr {
			u, ok := item.(string)
			if !ok {
				return nil, issues, fmt.Errorf("directory users contains a non-string entry")
			}
			dir.Users = append(dir.Users, u)
		}
	}

	if raw, ok := tree["resources"]; ok {
		rm, ok := raw.(map[string]any)
		if !ok {
			return nil, issues, fmt.Errorf("directory resources must be a JSON object of resource name to boolean")
		}
		rkeys := make([]string, 0, len(rm))
		for r := range rm {
			rkeys = append(rkeys, r)
		}
		sort.Strings(rkeys)
		for _, r := range rkeys {
			namespaced, ok := rm[r].(bool)
			if !ok {
				return nil, issues, fmt.Errorf("resource %q must map to a boolean (true = namespaced)", r)
			}
			dir.Resources[r] = namespaced
		}
	}
	return dir, issues, nil
}
