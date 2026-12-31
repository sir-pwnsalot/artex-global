package server

import "testing"

func TestParseEngagementScope(t *testing.T) {
	text := `
# lab targets
example.com
app.example.com
10.0.5.0/24
192.168.1.10

  # a comment with leading spaces
.com
1.0.0.0/8
acme corp
`
	allow, invalid := parseEngagementScope(text)

	if len(allow) != 4 {
		t.Fatalf("got %d valid entries, want 4: %+v", len(allow), allow)
	}
	kinds := map[string]int{}
	for _, p := range allow {
		kinds[p.Kind]++
	}
	if kinds["domain"] != 2 || kinds["ip"] != 1 || kinds["cidr"] != 1 {
		t.Errorf("kind distribution = %v, want 2 domain / 1 ip / 1 cidr", kinds)
	}

	// Bare TLD, over-broad CIDR, and a keyword must all be rejected, not stored.
	wantInvalid := map[string]bool{".com": true, "1.0.0.0/8": true, "acme corp": true}
	if len(invalid) != len(wantInvalid) {
		t.Fatalf("got invalid %v, want keys %v", invalid, wantInvalid)
	}
	for _, line := range invalid {
		if !wantInvalid[line] {
			t.Errorf("unexpected invalid line %q", line)
		}
	}
}

func TestParseEngagementScope_EmptyAndCommentsOnly(t *testing.T) {
	allow, invalid := parseEngagementScope("\n  \n# only comments\n")
	if len(allow) != 0 || len(invalid) != 0 {
		t.Errorf("blank/comment-only input must yield nothing: allow=%v invalid=%v", allow, invalid)
	}
}
