// Package scope is the single scope decision point for the engagement harness.
//
// One ARTEX instance == one engagement (pod-per-engagement), so the scope is
// instance-level: an operator-defined allowlist of destinations, layered over
// the existing asset-intercept deny rules. A destination host is evaluated as:
//
//  1. deny rules win — any enabled asset-intercept rule hit => Deny;
//  2. otherwise an in-scope allow match => Allow;
//  3. otherwise => Deny (default-deny).
//
// When enforcement is off the evaluator allows everything (today's behavior),
// so turning the harness on is an explicit operator action. When enforcement is
// on and the allowlist is empty, nothing is reachable — that is intended.
//
// The same evaluator backs the MITM proxy (the real choke point for HTTP in
// Phase 2a) and the advisory command-target gate, so "in scope" means one thing
// everywhere.
package scope

import (
	"fmt"
	"net"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Decision is the outcome of evaluating a destination.
type Decision int

const (
	// Allow permits the destination.
	Allow Decision = iota
	// Deny blocks the destination.
	Deny
)

// Result is a scope decision plus a human-readable reason (English; empty when
// allowed).
type Result struct {
	Decision Decision
	Reason   string
}

// Allowed reports whether the destination is permitted.
func (r Result) Allowed() bool { return r.Decision == Allow }

// Scope is an immutable snapshot of the instance engagement scope. Build a new
// one when the operator edits the configuration and swap it in atomically;
// never mutate a live Scope.
type Scope struct {
	enforce      bool
	allowDomains []string     // normalized registrable root domains
	allowNets    []*net.IPNet // parsed CIDRs (single IPs stored as /32 or /128)
	deny         []db.AssetInterceptRule
}

// Build constructs a Scope from the raw configuration: whether enforcement is
// on, the parsed allowlist (domain/ip/cidr entries; icp/keyword entries do not
// constrain a network destination and are ignored here), and the deny rules
// (only enabled ones are kept).
func Build(enforce bool, allow []db.ParsedScope, deny []db.AssetInterceptRule) *Scope {
	s := &Scope{enforce: enforce}
	for _, p := range allow {
		switch p.Kind {
		case "domain":
			if d := strings.ToLower(strings.TrimSpace(p.Domain)); d != "" {
				s.allowDomains = append(s.allowDomains, d)
			}
		case "ip", "cidr":
			if _, n, err := net.ParseCIDR(strings.TrimSpace(p.Net)); err == nil && n != nil {
				s.allowNets = append(s.allowNets, n)
			}
		}
	}
	for _, r := range deny {
		if r.Enabled {
			s.deny = append(s.deny, r)
		}
	}
	return s
}

// Enforcing reports whether this scope actively blocks (false => allow-all).
func (s *Scope) Enforcing() bool { return s != nil && s.enforce }

// Evaluate decides a single destination host. host is a hostname or IP literal
// with no port and no scheme (as seen by the proxy from the request URL).
func (s *Scope) Evaluate(host string) Result {
	if s == nil || !s.enforce {
		return Result{Decision: Allow}
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return Result{Decision: Deny, Reason: "empty destination host"}
	}

	var domains, ips []string
	ip := net.ParseIP(host)
	if ip != nil {
		ips = []string{host}
	} else {
		domains = []string{host}
	}

	// 1. Deny rules win. Reuse the existing asset-intercept matcher, but render
	//    an English reason so proxy output and audit stay in one language.
	if rule, hit, ok := db.MatchAssetInterceptRules(s.deny, domains, ips, nil); ok {
		return Result{Decision: Deny, Reason: denyReason(rule, hit)}
	}

	// 2. Allowlist.
	if ip != nil {
		for _, n := range s.allowNets {
			if n.Contains(ip) {
				return Result{Decision: Allow}
			}
		}
	} else {
		for _, d := range s.allowDomains {
			if host == d || strings.HasSuffix(host, "."+d) {
				return Result{Decision: Allow}
			}
		}
	}

	// 3. Default-deny.
	return Result{Decision: Deny, Reason: "not in engagement scope"}
}

func denyReason(rule db.AssetInterceptRule, hit string) string {
	r := fmt.Sprintf("blocked by deny rule [%s: %s]", rule.Kind, rule.Pattern)
	if hit != "" {
		r += " on " + hit
	}
	return r
}
