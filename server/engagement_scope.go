package server

import (
	"log"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scope"
)

// parseEngagementScope parses the operator's allowlist text (one entry per line;
// blank lines and lines starting with '#' are ignored) into scope entries. It
// also returns the raw lines it could not accept, so the API can reject a typo
// rather than silently narrow or widen the allowlist — a silently dropped scope
// line is a security bug, not a convenience.
//
// Only domain / ip / cidr entries constrain a network destination; icp and
// keyword entries (which the proxy evaluator ignores) are reported as invalid
// here instead of being stored as no-ops.
func parseEngagementScope(text string) (allow []db.ParsedScope, invalid []string) {
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := db.ParseAutoScopeLine(line)
		if err != nil {
			invalid = append(invalid, line)
			continue
		}
		switch p.Kind {
		case "domain", "ip", "cidr":
			allow = append(allow, p)
		default:
			invalid = append(invalid, line)
		}
	}
	return allow, invalid
}

// buildEngagementScope assembles the live Scope from stored settings plus the
// enabled asset-intercept deny rules.
func (m *Manager) buildEngagementScope() (*scope.Scope, error) {
	enforce := m.pg.GetBool(settingEngagementScopeEnforce, false)
	text, _, _ := m.pg.GetSetting(settingEngagementScope)
	allow, _ := parseEngagementScope(text)
	deny, err := m.pg.ListAssetInterceptRules()
	if err != nil {
		return nil, err
	}
	return scope.Build(enforce, allow, deny), nil
}

// ReloadScope rebuilds the engagement scope and pushes it to the recording
// proxy. It is a no-op when no proxy is configured. Call it at startup and after
// the scope settings or the asset-intercept deny rules change.
func (m *Manager) ReloadScope() {
	if m.traffic == nil {
		return
	}
	sc, err := m.buildEngagementScope()
	if err != nil {
		log.Printf("[scope] reload failed: %v", err)
		return
	}
	m.traffic.SetScope(sc)
	if sc.Enforcing() {
		log.Printf("[scope] enforcement ON (default-deny; empty allowlist blocks all)")
	} else {
		log.Printf("[scope] enforcement OFF (permissive; recording only)")
	}
}
