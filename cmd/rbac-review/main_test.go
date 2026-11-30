package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestCLIEndToEnd compiles the command and drives both subcommands as
// external processes, asserting on the single-line JSON output and the
// documented exit-code convention.
func TestCLIEndToEnd(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "rbac-review")
	build := exec.Command("go", "build", "-o", binary, ".")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		t.Fatalf("building CLI: %v", err)
	}

	policyPath := filepath.Join(dir, "policy.json")
	dirPath := filepath.Join(dir, "directory.json")
	mustWrite(t, policyPath, `{
      "apiVersion": "rbac/v1",
      "globalRoles": [
        {"name": "r", "rules": [
          {"verbs": ["get", "delete"], "resources": ["pods"], "resourceNames": ["web-0"]}
        ]}
      ],
      "namespacedBindings": [
        {"name": "b", "namespace": "shop", "roleKind": "globalRole", "roleName": "r",
         "subjects": [{"kind": "user", "name": "alice"}]}
      ]
    }`)
	mustWrite(t, dirPath, `{"resources": {"pods": true, "nodes": false}}`)

	invoke := func(args ...string) (map[string]any, int) {
		cmd := exec.Command(binary, args...)
		out, err := cmd.Output()
		exit := 0
		if ee, ok := err.(*exec.ExitError); ok {
			exit = ee.ExitCode()
		} else if err != nil {
			t.Fatalf("running CLI: %v", err)
		}
		var parsed map[string]any
		if len(strings.TrimSpace(string(out))) > 0 {
			if err := json.Unmarshal(out, &parsed); err != nil {
				t.Fatalf("output is not single-line JSON: %s", out)
			}
		}
		if strings.Count(strings.TrimRight(string(out), "\n"), "\n") != 0 {
			t.Fatalf("output must be a single line, got: %s", out)
		}
		return parsed, exit
	}

	allowed, code := invoke("check", "--policy", policyPath, "--directory", dirPath,
		"--subject", "user:alice", "--verb", "delete",
		"--resource", "pods", "--name", "web-0", "--namespace", "shop")
	if code != 0 || allowed["allowed"] != true {
		t.Fatalf("allowed check: code=%d body=%v", code, allowed)
	}

	denied, code := invoke("check", "--policy", policyPath, "--directory", dirPath,
		"--subject", "user:alice", "--verb", "list",
		"--resource", "pods", "--namespace", "shop")
	if code != 1 || denied["allowed"] != false {
		t.Fatalf("denied check: code=%d body=%v", code, denied)
	}

	whocan, code := invoke("who-can", "--policy", policyPath, "--directory", dirPath,
		"--verb", "delete", "--resource", "pods",
		"--name", "web-0", "--namespace", "shop")
	if code != 0 {
		t.Fatalf("who-can should exit 0: %v", whocan)
	}
	subjects := whocan["subjects"].([]any)
	if len(subjects) != 1 {
		t.Fatalf("expected one subject, got %v", subjects)
	}

	empty, code := invoke("who-can", "--policy", policyPath, "--directory", dirPath,
		"--verb", "create", "--resource", "pods", "--namespace", "shop")
	if code != 1 {
		t.Fatalf("empty who-can should exit 1: %v", empty)
	}
	if subjects, ok := empty["subjects"].([]any); !ok || len(subjects) != 0 {
		t.Fatalf("empty result must serialize as [], got %v", empty["subjects"])
	}

	badPolicy := filepath.Join(dir, "bad.json")
	mustWrite(t, badPolicy, `{"apiVersion": "rbac/v9"}`)
	_, code = invoke("check", "--policy", badPolicy, "--directory", dirPath,
		"--subject", "user:alice", "--verb", "get", "--resource", "pods")
	if code != 2 {
		t.Fatalf("invalid document should exit 2, got %d", code)
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
