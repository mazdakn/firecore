package selector_test

import (
	"testing"

	"github.com/mazdakn/firecore/selector"
)

func TestParseAndMatch(t *testing.T) {
	labels := selector.Map{
		"app":                   "web",
		"env":                   "prod",
		"tier":                  "frontend",
		"app.kubernetes.io/part": "edge",
		"empty":                 "",
	}

	cases := []struct {
		expr string
		want bool
	}{
		{"all()", true},
		{"!all()", false},
		{"has(app)", true},
		{"has(missing)", false},
		{"has(empty)", true},
		{"app == 'web'", true},
		{`app == "web"`, true},
		{"app == 'api'", false},
		{"app != 'api'", true},
		{"app != 'web'", false},
		{"missing != 'api'", true},
		{"tier in {'frontend', 'api'}", true},
		{"tier in {'backend', 'db',}", false},
		{"tier in {}", false},
		{"tier not in {'backend', 'db'}", true},
		{"tier not in {'frontend', 'db'}", false},
		{"missing not in {'a', 'b'}", true},
		{"app.kubernetes.io/part == 'edge'", true},
		{"app == 'web' && env == 'prod'", true},
		{"app == 'web' && env == 'staging'", false},
		{"app == 'api' || env == 'prod'", true},
		// Precedence: && binds tighter than ||
		{"app == 'web' || env == 'dev' && tier == 'db'", true},
		{"(app == 'api' || env == 'prod') && !(tier == 'db')", true},
		{"!(app == 'web' && env == 'prod')", false},
		{`app == "w\x" || env == 'prod'`, false}, // invalid escape checked separately below
	}

	for _, tc := range cases[:len(cases)-1] {
		sel, err := selector.Parse(tc.expr)
		if err != nil {
			t.Errorf("Parse(%q) unexpected error: %v", tc.expr, err)
			continue
		}
		if got := sel.Match(labels); got != tc.want {
			t.Errorf("Parse(%q).Match() = %v; want %v", tc.expr, got, tc.want)
		}
	}

	// Nil labels handling
	selHas, _ := selector.Parse("has(app)")
	if selHas.Match(nil) {
		t.Error("has(app) should not match nil labels")
	}
	selNotEq, _ := selector.Parse("app != 'web'")
	if !selNotEq.Match(nil) {
		t.Error("app != 'web' should match nil labels")
	}
	selAll, _ := selector.Parse("all()")
	if !selAll.Match(nil) {
		t.Error("all() should match nil labels")
	}

	// Nil selector matches everything
	var nilSel *selector.Selector
	if !nilSel.Match(nil) {
		t.Error("nil selector should match everything")
	}
}

func TestParseErrors(t *testing.T) {
	bad := []string{
		"",
		"   ",
		"app = 'web'",
		"app == web",
		"app == 'unterminated",
		`app == "bad\x"`,
		"app & env == 'prod'",
		"app | env == 'prod'",
		"unknown(app)",
		"all(app)",
		"has()",
		"app in {'a' 'b'}",
		"app not {'a'}",
		"(app == 'web'",
		"app == 'web' )",
		"app == 'web' extra",
		"@bad == 'x'",
	}
	for _, expr := range bad {
		if _, err := selector.Parse(expr); err == nil {
			t.Errorf("Parse(%q) expected error, got nil", expr)
		}
	}
}

func TestBuilders(t *testing.T) {
	labels := selector.Map{"app": "api", "env": "prod", "zone": "us-east"}

	eqApp, err := selector.Eq("app", "api")
	if err != nil {
		t.Fatalf("Eq: %v", err)
	}
	inEnv, err := selector.In("env", "prod", "staging")
	if err != nil {
		t.Fatalf("In: %v", err)
	}
	notZone, err := selector.NotIn("zone", "cn", "eu")
	if err != nil {
		t.Fatalf("NotIn: %v", err)
	}
	hasZone, err := selector.Has("zone")
	if err != nil {
		t.Fatalf("Has: %v", err)
	}
	ml, err := selector.MatchLabels(map[string]string{"app": "api", "env": "prod"})
	if err != nil {
		t.Fatalf("MatchLabels: %v", err)
	}

	combined := selector.And(eqApp, inEnv, notZone, hasZone, ml)
	if !combined.Match(labels) {
		t.Fatalf("combined selector %q did not match", combined.String())
	}
	if selector.Not(combined).Match(labels) {
		t.Fatal("Not(combined) should not match")
	}
	if selector.None().Match(labels) {
		t.Fatal("None() should not match")
	}
	if !selector.Or(selector.None(), eqApp).Match(labels) {
		t.Fatal("Or(None, eqApp) should match")
	}
	if _, err := selector.Eq("", "v"); err == nil {
		t.Fatal("expected error for empty key")
	}
}

func TestSelectorMatchZeroAllocs(t *testing.T) {
	sel, err := selector.Parse("app == 'web' && env in {'prod', 'staging'} && has(tier)")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	labels := selector.Map{"app": "web", "env": "prod", "tier": "frontend"}

	allocs := testing.AllocsPerRun(200, func() {
		if !sel.Match(labels) {
			t.Fatal("expected match")
		}
	})
	if allocs != 0 {
		t.Fatalf("Selector.Match allocated %.1f times/op; want 0", allocs)
	}
}
