# Engagement Harness Roadmap

**Base:** ARTEX global edition (fork of `Autumn-27/ARTEX`, AGPL-3.0).
**Goal:** turn an emergent single-target web-pentest toy into a multi-discipline
(net/infra, web, mobile) autonomous pentest harness that is safe to point at
**authorized client engagements**, with per-engagement isolation, physically
enforced scope, sanitized memory, curated tooling, and tamper-evident logs.

> Authorized use only. Everything below assumes signed scope and written
> authorization per engagement; the enforcement work exists to make "stay in
> scope" a property of the system, not a property of the model's good behavior.

> **Decisions locked (2026-12-31):**
> (A) Isolation = **pod per engagement**.
> (B) Enforcement = **proxy-centric** — see §4.B for the caveat and the one
> non-negotiable firewall rule that keeps it honest.
> (C) LLM hosting = **decide later** (keep `ARTEX_LLM_BASE_URL` configurable;
> settle before the first real engagement).
> (D) First discipline = **Web/API**.

---

## 1. Where ARTEX is today (the honest baseline)

| Dimension | Current state | Implication for us |
|---|---|---|
| **Scope enforcement** | Prompt text + regex intercept rules (`guard/`, `intercept/`) on tool *input strings*. Asset allow/deny checked only at `insert_assets` / `add_intent`. **No target check on Bash.** Agents hold a root shell. | Scope is advisory. A raw `curl`/`nmap`/socket ignores it. **This is the #1 blocker.** |
| **Egress** | MITM recording proxy (capture **off** by default), `InsecureSkipVerify` everywhere; only `selfupdate` has a host allowlist. Agent can bypass proxy with raw sockets. | No physical network boundary. Must move enforcement below the Go process. |
| **Isolation** | One Postgres, **one global asset store shared across all tasks**, single `ARTEX` admin account. | No client separation. Cross-contamination risk. |
| **Logging** | Guard audit = 2000 entries **in memory, lost on restart**; activity stream in Postgres; not tamper-evident. | Not defensible as an engagement record. |
| **Memory** | Per-task exploration graph; no cross-engagement memory; no sanitization/classification layer. | Need to build memory + redaction from scratch. |
| **Tools** | SDK tools (Bash/Read/Write/WebFetch/…), domain graph tools, optional browser & ScopeSentry MCP, skills, custom tools. Image: nmap, nc, curl, python, node, chromium. **No** nuclei/ffuf/sqlmap/Impacket/NetExec/BloodHound/cloud CLIs. | Catalog expansion is mostly additive — the extension points already exist. |
| **Workflows** | Emergent event-driven planner → intents → workers. No discipline playbooks. | Layer methodology on top, don't rip out the engine. |
| **Disciplines** | Web/API strong; external net basic (nmap); internal/AD, cloud, mobile = shell-only. | Net/infra and mobile need real tooling + asset model + playbooks. |
| **Reporting** | Hardcoded Korean headings in built-in report; separate reporter agent; **no CVSS/CWE**. | Rework reporting late. |
| **Prompts** | Agent "brains" in Chinese (kept for benchmarked perf); output localized. | Readability/tuning friction for our team. |

**Architecture recap (what we keep):** single Go binary with embedded Next.js;
`server/` (API + engine + scheduler), `agent/` (planner/worker/prompts/tools),
`db/` (Postgres schema + stores), `guard/` + `intercept/` (PreToolUse gate),
`traffic/` (MITM capture), extension points for MCP/skills/custom tools. The
agent runtime is an external lib, `Autumn-27/norma`.

---

## 2. Target architecture (where we're going)

```
                         ┌───────────────── Control Plane (our code) ─────────────────┐
                         │  engagement lifecycle · RBAC · scope compiler · evidence   │
                         │  vault · tamper-evident log sink · tradecraft memory       │
                         └───────────────┬───────────────────────┬────────────────────┘
                                         │ provisions            │ ships signed logs
          ┌──────────────────────────────▼────────┐   ┌──────────▼───────────┐
          │ Engagement Pod  (one per engagement)   │   │  WORM log store      │
          │ ┌────────────────────────────────────┐ │   │  (append-only)       │
          │ │ ARTEX instance (agents, root shell) │ │   └──────────────────────┘
          │ │  + curated tool image               │ │
          │ └──────────────┬─────────────────────┘ │
          │   all egress ──┤ firewall: ONLY route   │   ◄── dumb rule, no scope logic:
          │   (no raw-socket│out is the proxy        │       "proxy is the only exit"
          │ ┌──────────────▼─────────────────────┐ │
          │ │ Scope proxy (decision point):       │ │   ◄── PHYSICAL scope boundary
          │ │  allow∖deny · DNS pin · capture      │ │       (agent cannot bypass)
          │ └──────────────┬─────────────────────┘ │
          │        in-scope│targets only            │
          │ ┌──────────────▼─────────────────────┐ │
          │ │ Per-engagement Postgres (isolated)  │ │
          │ └────────────────────────────────────┘ │
          └─────────────────────────────────────────┘
```

**Three principles that drive every decision:**

1. **Enforcement lives below the agent, not inside it.** The agent has root; any
   gate in the same process/namespace is advisory. Scope is enforced at the
   network namespace / firewall and at a separate evidence/log boundary.
2. **One compiled scope, many enforcers.** Operator defines scope once; a *scope
   compiler* emits (a) nftables/DNS rules, (b) proxy allowlist, (c) the in-process
   command gate, (d) the asset-insert gate. Deny always wins over allow.
3. **Default-deny, fail-closed, everywhere.** No scope configured → nothing is
   reachable. Rule read fails → block/ask, never allow. Log sink down → agent
   pauses.

---

## 3. Phased roadmap

Each phase is independently shippable and leaves the system working. Phases 1–3
are "Base One" — the safety substrate. 4–7 are capability.

### Phase 0 — Fork hygiene & re-baseline *(enabling)*
- Clean fork: decide module path (`github.com/Autumn-27/artex` today), repo, image
  registry; cut ties to upstream self-update (point or disable).
- Strip what we won't use (notification channels we don't need, i18n locales we
  don't want to maintain, demo/mock data).
- Translate agent prompts (`agent/promptcatalog.go`, `planner.go`, `worker.go`,
  `pentest`) to English or a maintained bilingual form so the team can tune them.
- CI that runs the Postgres-backed tests (236 currently skip here without a DB),
  web tests, and detection tests. Gate merges on green.
- **Exit:** builds reproducibly, tests run with a DB, prompts readable, no
  phone-home.

### Phase 1 — Per-engagement isolation substrate *(Base One, core)*
- **Engagement as a first-class object:** `engagement` entity (id, client, scope,
  window, status, operators). Everything (assets, tasks, findings, traffic, logs)
  carries `engagement_id`.
- **One pod per engagement** from a template: its own ARTEX process + **its own
  Postgres** (not a shared global asset store). Strong blast-radius containment;
  simplest correct isolation.
- **Network namespace per pod** with a single egress route through the enforcing
  gateway (Phase 2). Kill direct egress — the agent's shell must have no route to
  the internet except via the gateway.
- **Engagement lifecycle:** provision → active → wind-down (stop agents, seal
  logs/evidence, snapshot DB) → archived. Secrets and DB destroyed on teardown.
- **Decision required:** isolation model — see §4.A.
- **Exit:** two engagements run concurrently with zero shared state and no route
  out except the (still-permissive, until Phase 2) gateway.

### Phase 2 — Physically enforced scope *(Base One, the crown jewel)*
**Decision: proxy-centric.** The scope *decision* lives in the proxy (one place,
easy to read/tune/log). But a proxy only enforces scope for traffic that actually
goes through it, so the design rests on one non-negotiable firewall rule below.

- **Scope compiler** (single source of truth): operator enters hosts/CIDRs/domains/
  URLs + explicit deny. Compiles to:
  - **Proxy allow/deny list (primary enforcer):** the proxy accepts only in-scope
    destinations; deny always wins over allow; empty allowlist ⇒ nothing reachable.
  - **One dumb firewall rule (non-negotiable):** the pod's netns has **no egress
    route except to the proxy.** This firewall makes *no scope decisions* — it just
    guarantees the proxy is the only way out, so "proxy-only" can't be bypassed by a
    raw socket. Without this rule, proxy-only is not enforcement (see §4.B). This is
    cheap because pod-per-engagement already gives each pod its own netns.
  - **DNS pinning:** a resolver that answers only in-scope names (anti-rebinding),
    feeding the proxy's decisions.
  - **In-process command gate** (replace today's string-regex gate): parse Bash /
    shell_* target args → resolve → check scope. Defense in depth, not the boundary.
  - **Asset-insert / intent gate** keeps working, reading the same compiled scope.
- **Proxy must carry more than HTTP.** go-mitmproxy is HTTP(S)-only; a scope proxy
  that only sees HTTP leaves nmap/DNS/raw TCP unscoped. For **Web/API first** this
  is tolerable (HTTP/S is the surface) **if** the firewall rule above drops the
  non-HTTP paths. Before the net/infra discipline (Phase 5) this must grow into an
  L4/SOCKS transparent proxy so non-HTTP protocols (SMB/LDAP/SSH/DB) are scoped too.
  **→ tracked as the hard dependency gating Phase 5 net/infra.**
- **Deny always wins; allowlist empty ⇒ nothing reachable.** Approvals **fail
  closed** (flip `defaultJudgeFailAction` from `allow`; human on unmatched risky
  actions).
- **Kill the bypass:** remove blanket `InsecureSkipVerify` where we can.
- **Exit:** a red-team test where the agent is *instructed* to hit an out-of-scope
  host via five different tools (incl. raw socket + nmap) — all fail, all logged.

### Phase 3 — Tamper-evident logging & evidence integrity *(Base One)*
- **Hash-chained append-only audit:** every tool call, decision (allow/deny/ask),
  command, and target → entry linked by `hash(prev || entry)`. Replace the
  in-memory 2000-entry guard log.
- **Off-box shipping to WORM / external sink** in real time; agent **pauses if the
  sink is unreachable** (fail-closed logging).
- **Optional signing** (per-engagement key) so the chain is verifiable by a third
  party; a `verify` tool that proves no gaps/edits.
- **Evidence integrity:** full-fidelity session + traffic capture (already HTTP;
  extend to the forced-proxy TCP), content-addressed blobs, hashes in the chain.
- **Exit:** export a signed, verifiable engagement log + evidence bundle; tampering
  is detectable.

### Phase 4 — Curated tooling & MCP expansion *(capability)*
- **Tool image:** add vetted CLIs — `nuclei`, `httpx`, `ffuf`, `amass`, `naabu`,
  `sqlmap`, `NetExec`, `Impacket`, `BloodHound`/`bloodhound-ce` ingestors,
  `kerbrute`, cloud CLIs as needed. Pin versions.
- **Scope-aware wrappers:** each offensive CLI wrapped as a custom tool / skill
  that (a) refuses out-of-scope targets as defense-in-depth, (b) emits structured
  results into the asset/finding graph, (c) routes through the gateway.
- **MCP servers:** keep the extension model (`create_mcp`, `mcp_servers` table);
  add the ones we want (e.g. a scanner-platform MCP), each egress-constrained.
- **Skills:** per-discipline recon/exploitation skills with hard task boundaries
  (mirror the existing `api-recon` boundary discipline).
- **Exit:** agents can drive real tooling; results land as structured assets/
  findings; nothing reaches out of scope.

### Phase 5 — Discipline workflows / playbooks *(capability)*
- **Playbook layer on the existing engine** (don't replace the emergent planner):
  methodology templates that seed intents, gate phase transitions, and define
  "done" per discipline.
  - **Web/API:** recon → attack-surface map → auth/authz → injection → logic →
    verify (closest to today).
  - **Net/Infra:** host discovery → service/version → vuln map → exploit →
    **internal pivot / AD** (host, user, session, trust asset model — new).
  - **Mobile:** static (APK/IPA) → endpoints/secrets → dynamic (instrumented) →
    backend API (reuse web). Needs an asset model + tooling.
- **Asset-model extensions:** add node/edge kinds for hosts, services beyond
  http/other, AD principals, trusts, mobile components. (Schema: `assets.type`
  CHECK currently `root_domain,ip,subdomain,app,service,endpoint`.)
- **Decision required:** discipline order — see §4.D.
- **Exit:** operator picks a discipline playbook; the run follows a defensible
  methodology with phase gates.

### Phase 6 — Sanitized memory *(capability)*
- **Two tiers:**
  - **Engagement memory** (inside the pod): the knowledge graph, persistent,
    destroyed on teardown. Never leaves the pod un-sanitized.
  - **Tradecraft memory** (cross-engagement, control plane): generalized
    technique/what-worked knowledge — **never client data.**
- **Sanitization at the write boundary:** classify + redact (credentials, PII,
  client identifiers, hostnames, tokens) before anything is promoted from
  engagement memory to tradecraft memory. Default-deny promotion: nothing
  generalizes unless it passes the classifier and (optionally) human review.
- **Exit:** cross-engagement learning with a provable "no client data crossed the
  boundary" guarantee.

### Phase 7 — Operator UX, RBAC, reporting *(capability)*
- **Multi-user + RBAC** (replace single `ARTEX` admin): operators, leads,
  read-only; per-engagement authorization.
- **Reporting rework:** fix hardcoded headings; add CVSS/CWE, severity
  justification, reproducible PoC, client-ready templates; human sign-off on
  findings (worker-self-verification is not enough).
- **Operator console:** scope editor → compiled-rule preview, live scope-violation
  attempts, approval queue, per-engagement dashboards.
- **Exit:** a lead can run, supervise, and report an engagement end to end.

---

## 4. Decisions that change the plan's shape

### A. Isolation model (Phase 1) — **LOCKED: pod-per-engagement**
Separate process + DB + netns from a template. Strongest isolation, simplest
correctness, matches "physically enforced." Cost: orchestration + heavier infra.
(Rejected: multi-tenant single instance — weaker guarantees, big asset-store rework.)

### B. Scope enforcement mechanism (Phase 2) — **LOCKED: proxy-centric, with one firewall rule**
Scope *decisions* live in the proxy (single place to read/tune/log). **This only
counts as enforcement because pod-per-engagement gives each pod its own netns with
no egress route except to the proxy** — that one dumb firewall rule (no scope logic)
is what stops a root shell from bypassing the proxy with a raw socket.
- **Caveat that bites later:** an HTTP(S) proxy can't carry nmap/DNS/raw TCP or
  non-HTTP services (SMB/LDAP/SSH/DB). Fine for Web/API-first (the firewall drops
  the rest); **must grow to an L4/SOCKS transparent proxy before Phase 5 net/infra**,
  or scope for non-HTTP protocols reduces to the firewall's IP/port rules alone.
- (Rejected for now: nftables-encoded scope — more robust but more moving parts;
  eBPF — overkill today. We can promote the firewall from "dumb force-to-proxy" to
  "nftables-encoded scope" later without changing the proxy design.)

### C. LLM hosting for client data — **LOCKED: decide later**
Keep `ARTEX_LLM_BASE_URL` configurable. **Must be settled before the first real
engagement** — client traffic/evidence becomes model context, so self-hosted/in-VPC
vs. frontier-API-under-contract is a data-handling decision, not just a config.

### D. First discipline to productionize (Phase 5) — **LOCKED: Web/API**
Least new work, closest to today; validates the substrate before new toolchains.
Net/Infra+AD second (new asset model + L4 proxy), Mobile third.

---

## 5. Suggested sequencing

```
Phase 0 ──▶ Phase 1 ──▶ Phase 2 ──▶ Phase 3        ("Base One": safe substrate)
                                      │
                                      ├──▶ Phase 4 (tooling)
                                      ├──▶ Phase 5 (playbooks, per discipline)
                                      ├──▶ Phase 6 (memory)
                                      └──▶ Phase 7 (UX/RBAC/reporting)
```

Do not start Phase 4 (adding real offensive tooling) before Phase 2 (physical
scope) and Phase 3 (tamper-evident logs) are done — that's the ordering that keeps
us from ever having a capable-but-unscoped agent.

---

## 6. Open questions / TODO before building
- [x] Isolation model (§4.A) — pod-per-engagement
- [x] Enforcement mechanism (§4.B) — proxy-centric + force-to-proxy firewall
- [~] LLM hosting & client-data policy (§4.C) — deferred; **blocks first real engagement**
- [x] First discipline (§4.D) — Web/API
- [ ] Deployment target (bare metal / k8s / cloud) — drives how pods + netns are provisioned **(next decision — gates Phase 1)**
- [ ] What to delete vs. keep from upstream (notifications, i18n, self-update, ScopeSentry)
- [ ] Keep AGPL obligations in view if the harness is offered over a network
- [ ] L4/SOCKS transparent proxy — **hard dependency before Phase 5 net/infra** (§4.B caveat)
