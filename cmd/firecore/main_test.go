package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mazdakn/firecore"
)

const samplePolicyJSON = `{
  "version": "v1",
  "name": "demo-tiered",
  "default_action": "drop",
  "sets": {
    "ip_sets": {
      "blocked": { "include": ["203.0.113.0/24"] }
    }
  },
  "tiers": [
    {
      "name": "security",
      "order": 100,
      "apply_default_on": "selected_only",
      "default_action": "drop",
      "policies": [
        {
          "name": "global-guard",
          "direction": "ingress",
          "selector": "env == 'prod'",
          "rules": [
            { "name": "log-tcp", "action": "log", "protos": ["tcp"] },
            { "name": "drop-blocked", "action": "drop", "src": { "ip_sets": ["blocked"] } },
            { "name": "pass-rest", "action": "pass" }
          ]
        }
      ]
    },
    {
      "name": "app",
      "order": 200,
      "apply_default_on": "selected_only",
      "default_action": "drop",
      "policies": [
        {
          "name": "allow-web",
          "direction": "ingress",
          "selector": "app == 'web'",
          "rules": [
            {
              "name": "https-from-fe",
              "action": "accept",
              "protos": ["tcp"],
              "src": { "selector": "role == 'frontend'" },
              "dst": { "ports": [443] }
            }
          ]
        }
      ]
    }
  ]
}`

const samplePacketsJSON = `[
  {
    "name": "good-web",
    "proto": "tcp",
    "src": "10.0.1.5:50000",
    "dst": "10.0.2.10:443",
    "direction": "ingress",
    "src_labels": { "role": "frontend" },
    "dst_labels": { "app": "web", "env": "prod" }
  },
  {
    "name": "blocked-src",
    "proto": "tcp",
    "src": "203.0.113.42:50000",
    "dst": "10.0.2.10:443",
    "direction": "ingress",
    "src_labels": { "role": "frontend" },
    "dst_labels": { "app": "web", "env": "prod" }
  }
]`

func writeTempFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp %s: %v", name, err)
	}
	return p
}

func TestCLIValidate(t *testing.T) {
	policyFile := writeTempFile(t, "policy.json", samplePolicyJSON)

	var out, errBuf bytes.Buffer
	code := run([]string{"validate", "-f", policyFile, "-format", "json"}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("validate exit=%d stderr=%s", code, errBuf.String())
	}
	var summary validateSummary
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatalf("unmarshal validate summary: %v", err)
	}
	if summary.Name != "demo-tiered" || summary.Tiers != 2 || summary.Policies != 2 || summary.Rules != 4 || summary.IPSets != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	// Text output
	out.Reset()
	code = run([]string{"validate", "-f", policyFile}, nil, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "valid: demo-tiered") {
		t.Fatalf("validate text failed: code=%d out=%q", code, out.String())
	}

	// Invalid policy fails
	badFile := writeTempFile(t, "bad.json", `{"version":"v99"}`)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"validate", "-f", badFile}, nil, &out, &errBuf); code == 0 {
		t.Fatal("expected non-zero exit for invalid policy")
	}
}

func TestCLIEvalBatchAndInline(t *testing.T) {
	policyFile := writeTempFile(t, "policy.json", samplePolicyJSON)
	pktFile := writeTempFile(t, "packets.json", samplePacketsJSON)

	// Batch JSON eval
	var out, errBuf bytes.Buffer
	code := run([]string{"eval", "-f", policyFile, "-p", pktFile, "-format", "json"}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("eval batch exit=%d stderr=%s", code, errBuf.String())
	}
	var results []evalOutput
	if err := json.Unmarshal(out.Bytes(), &results); err != nil {
		t.Fatalf("unmarshal eval batch: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("got %d results; want 2", len(results))
	}
	if results[0].Result.FinalAction != firecore.Accept || results[1].Result.FinalAction != firecore.Drop {
		t.Fatalf("unexpected batch verdicts: %v, %v", results[0].Result.FinalAction, results[1].Result.FinalAction)
	}

	// Inline packet eval via flags
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"eval", "-f", policyFile,
		"-proto", "tcp",
		"-src", "10.0.1.5:50000",
		"-dst", "10.0.2.10:443",
		"-direction", "ingress",
		"-src-label", "role=frontend",
		"-target-label", "app=web",
		"-target-label", "env=prod",
	}, nil, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "ACCEPT") {
		t.Fatalf("inline eval failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestCLITraceDetailedAndStdin(t *testing.T) {
	policyFile := writeTempFile(t, "policy.json", samplePolicyJSON)
	stdinPkt := `{"name":"stdin-miss","proto":"tcp","src":"10.0.1.5:50000","dst":"10.0.2.10:8080","direction":"ingress","src_labels":{"role":"frontend"},"dst_labels":{"app":"web","env":"prod"}}`

	var out, errBuf bytes.Buffer
	code := run([]string{"trace", "-f", policyFile, "-p", "-", "-detailed"}, strings.NewReader(stdinPkt), &out, &errBuf)
	if code != 0 {
		t.Fatalf("trace exit=%d stderr=%s", code, errBuf.String())
	}
	got := out.String()
	for _, want := range []string{"DROP", "[tier] security", "[rule:log] log-tcp", "[tier:pass] pass-rest", "[rule:miss] https-from-fe", "dst.ports=fail", "[tier:default] app -> DROP"} {
		if !strings.Contains(got, want) {
			t.Errorf("trace output missing %q:\n%s", want, got)
		}
	}

	// JSON trace with -match-all
	out.Reset()
	errBuf.Reset()
	code = run([]string{"trace", "-f", policyFile, "-p", "-", "-detailed", "-match-all", "-format", "json"}, strings.NewReader(stdinPkt), &out, &errBuf)
	if code != 0 {
		t.Fatalf("trace json exit=%d stderr=%s", code, errBuf.String())
	}
	var res evalOutput
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal trace json: %v", err)
	}
	if res.Result.FinalAction != firecore.Drop || len(res.Result.Trace) == 0 {
		t.Fatalf("unexpected trace json result: %+v", res.Result)
	}
}

func TestCLILintTextJSONSARIFAndK8sAutoDetect(t *testing.T) {
	// 1. List rules
	var out, errBuf bytes.Buffer
	code := run([]string{"lint", "-list-rules"}, nil, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "FC104") || !strings.Contains(out.String(), "FC203") {
		t.Fatalf("lint -list-rules failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 2. Lint policy with error (contradictory rule) fails with default -fail-on error
	badPolicy := writeTempFile(t, "bad_lint.json", `{
		"version": "v1",
		"name": "bad-lint",
		"default_action": "drop",
		"tiers": [{
			"name": "main",
			"apply_default_on": "always",
			"default_action": "drop",
			"policies": [{
				"name": "p",
				"rules": [{
					"name": "dead",
					"action": "accept",
					"protos": ["tcp"],
					"not_protos": ["tcp"]
				}]
			}]
		}]
	}`)
	out.Reset()
	errBuf.Reset()
	code = run([]string{"lint", "-f", badPolicy, "-format", "sarif"}, nil, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 on error diagnostic, got %d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"version": "2.1.0"`) || !strings.Contains(out.String(), `"ruleId": "FC007"`) {
		t.Fatalf("unexpected SARIF output:\n%s", out.String())
	}

	// 3. Auto-detect Kubernetes NetworkPolicy JSON from stdin with inventory
	k8sNP := `{
		"apiVersion": "networking.k8s.io/v1",
		"kind": "NetworkPolicy",
		"metadata": { "name": "expose-ssh", "namespace": "prod" },
		"spec": {
			"podSelector": { "matchLabels": { "app": "web" } },
			"policyTypes": ["Ingress"],
			"ingress": [{
				"from": [{ "ipBlock": { "cidr": "0.0.0.0/0" } }],
				"ports": [{ "protocol": "TCP", "port": 22 }]
			}]
		}
	}`
	invFile := writeTempFile(t, "inv.json", `{"workloads":[{"name":"web-1","namespace":"prod","labels":{"app":"web"}}]}`)
	out.Reset()
	errBuf.Reset()
	code = run([]string{"lint", "-f", "-", "-inventory", invFile, "-format", "json", "-fail-on", "warning"}, strings.NewReader(k8sNP), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 on warning with -fail-on warning, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"FC201"`) || !strings.Contains(out.String(), `"FC203"`) {
		t.Fatalf("expected FC201 and FC203 on K8s world-SSH policy:\n%s", out.String())
	}
}
