package scope

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// mustScope parses allowlist lines with the production parser and builds a Scope.
func mustScope(t *testing.T, enforce bool, allowLines []string, deny []db.AssetInterceptRule) *Scope {
	t.Helper()
	var allow []db.ParsedScope
	for _, line := range allowLines {
		p, err := db.ParseScopeLine(line)
		if err != nil {
			t.Fatalf("ParseScopeLine(%q): %v", line, err)
		}
		allow = append(allow, p)
	}
	return Build(enforce, allow, deny)
}

func TestEvaluate_NotEnforcing_AllowsEverything(t *testing.T) {
	s := mustScope(t, false, []string{"example.com"}, nil)
	for _, h := range []string{"example.com", "evil.test", "8.8.8.8", ""} {
		if got := s.Evaluate(h); !got.Allowed() {
			t.Errorf("not enforcing: Evaluate(%q) = Deny(%q), want Allow", h, got.Reason)
		}
	}
}

func TestEvaluate_DomainAllowlist(t *testing.T) {
	s := mustScope(t, true, []string{"example.com"}, nil)
	cases := map[string]bool{
		"example.com":         true,  // root
		"app.example.com":     true,  // subdomain
		"a.b.example.com":     true,  // deep subdomain
		"example.com.":        true,  // trailing dot normalized
		"EXAMPLE.COM":         true,  // case-insensitive
		"notexample.com":      false, // not a suffix on a label boundary
		"example.com.evil.co": false, // suffix trick
		"evil.test":           false, // unrelated
	}
	for host, want := range cases {
		if got := s.Evaluate(host).Allowed(); got != want {
			t.Errorf("Evaluate(%q).Allowed() = %v, want %v", host, got, want)
		}
	}
}

func TestEvaluate_CIDRAndIPAllowlist(t *testing.T) {
	s := mustScope(t, true, []string{"10.0.5.0/24", "192.168.1.10"}, nil)
	cases := map[string]bool{
		"10.0.5.1":     true,  // in CIDR
		"10.0.5.255":   true,  // in CIDR
		"10.0.6.1":     false, // outside CIDR
		"192.168.1.10": true,  // single IP (/32)
		"192.168.1.11": false, // adjacent IP
		"example.com":  false, // domain against an IP-only allowlist
	}
	for host, want := range cases {
		if got := s.Evaluate(host).Allowed(); got != want {
			t.Errorf("Evaluate(%q).Allowed() = %v, want %v", host, got, want)
		}
	}
}

func TestEvaluate_DenyWinsOverAllow(t *testing.T) {
	deny := []db.AssetInterceptRule{
		{Enabled: true, Kind: "exact_domain", Pattern: "secret.example.com"},
		{Enabled: true, Kind: "fuzzy_domain", Pattern: ".gov"},
	}
	s := mustScope(t, true, []string{"example.com"}, deny)

	if got := s.Evaluate("secret.example.com"); got.Allowed() {
		t.Error("deny rule should beat the in-scope allow for secret.example.com")
	}
	// A disabled deny rule must not block.
	s2 := mustScope(t, true, []string{"example.com"}, []db.AssetInterceptRule{
		{Enabled: false, Kind: "exact_domain", Pattern: "app.example.com"},
	})
	if got := s2.Evaluate("app.example.com"); !got.Allowed() {
		t.Errorf("disabled deny rule must not block: got Deny(%q)", got.Reason)
	}
}

func TestEvaluate_DefaultDeny(t *testing.T) {
	s := mustScope(t, true, []string{"example.com"}, nil)
	got := s.Evaluate("unknown.test")
	if got.Allowed() {
		t.Fatal("unknown host should be default-denied")
	}
	if got.Reason == "" {
		t.Error("deny result should carry a reason")
	}
}

func TestEvaluate_EmptyAllowlistBlocksAll(t *testing.T) {
	s := mustScope(t, true, nil, nil)
	for _, h := range []string{"example.com", "10.0.0.1", "anything.test"} {
		if s.Evaluate(h).Allowed() {
			t.Errorf("enforcing with empty allowlist must block %q", h)
		}
	}
}

func TestEnforcing(t *testing.T) {
	if (&Scope{}).Enforcing() {
		t.Error("zero-value scope must not enforce")
	}
	if !Build(true, nil, nil).Enforcing() {
		t.Error("enforce=true scope must report Enforcing")
	}
	var nilScope *Scope
	if nilScope.Enforcing() {
		t.Error("nil scope must not enforce")
	}
	if !nilScope.Evaluate("x").Allowed() {
		t.Error("nil scope must allow (fail-open when unconfigured)")
	}
}
