package traffic

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scope"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func flowTo(rawurl string) *mproxy.Flow {
	u, _ := url.Parse(rawurl)
	return &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: u, Proto: "HTTP/1.1", Header: http.Header{}}}
}

func scopeFor(t *testing.T, enforce bool, lines []string) *scope.Scope {
	t.Helper()
	var allow []db.ParsedScope
	for _, l := range lines {
		p, err := db.ParseScopeLine(l)
		if err != nil {
			t.Fatalf("ParseScopeLine(%q): %v", l, err)
		}
		allow = append(allow, p)
	}
	return scope.Build(enforce, allow, nil)
}

// No scope / non-enforcing scope: the hook must not touch f.Response.
func TestRequestHook_Permissive(t *testing.T) {
	s := &sink{t: &Traffic{}}
	f := flowTo("http://anything.test/x")
	s.Request(f) // no scope set
	if f.Response != nil {
		t.Fatal("permissive (no scope) must not set a response")
	}
	s.t.SetScope(scopeFor(t, false, []string{"example.com"}))
	f2 := flowTo("http://anything.test/x")
	s.Request(f2)
	if f2.Response != nil {
		t.Fatal("non-enforcing scope must not set a response")
	}
}

// In-scope request passes untouched (and does not need a DB, since it is not
// recorded here — the Response hook records it after a real round-trip).
func TestRequestHook_InScopePasses(t *testing.T) {
	s := &sink{t: &Traffic{}}
	s.t.SetScope(scopeFor(t, true, []string{"example.com"}))
	f := flowTo("https://app.example.com/login")
	s.Request(f)
	if f.Response != nil {
		t.Fatalf("in-scope request must pass, got status %d", f.Response.StatusCode)
	}
}

// Out-of-scope request is blocked with a synthetic 403 and recorded for audit.
func TestRequestHook_OutOfScopeBlockedAndRecorded(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer tr.Close()
	tr.SetScope(scopeFor(t, true, []string{"example.com"}))
	s := &sink{t: tr}

	f := flowTo("https://evil.test/steal")
	s.Request(f)
	if f.Response == nil {
		t.Fatal("out-of-scope request must be blocked")
	}
	if f.Response.StatusCode != http.StatusForbidden {
		t.Errorf("blocked status = %d, want 403", f.Response.StatusCode)
	}
	if got := f.Response.Header.Get("X-Artex-Scope"); got != "deny" {
		t.Errorf("X-Artex-Scope = %q, want deny", got)
	}
	// The blocked attempt should have been recorded (visible in the index).
	rows, err := tr.Search("evil.test", 0, 10)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	var found bool
	for _, e := range rows {
		if e.Host == "evil.test" && e.Status == http.StatusForbidden {
			found = true
		}
	}
	if !found {
		t.Error("blocked request was not recorded in the traffic index")
	}
}
