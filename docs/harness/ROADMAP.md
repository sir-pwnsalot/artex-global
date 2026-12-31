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
> (B) Enforcement = **proxy-only first** for efficacy testing on owned local
> targets; the force-to-proxy firewall + full controls are a later hardening pass
> (§4.B / Phase 2b). **Hard rule: proxy-only is lab-only — not for any non-owned or
> client target until Phase 2b lands.**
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
- [x] **Cut upstream self-update** — hard-disabled via compile-time
  `selfupdate.Enabled = false`: `Bootstrap()` is a no-op (also closes the planted-
  `artex.new` local-swap vector) and `/api/update/*` refuse without touching the
  network. Machinery + unit tests left in place for a future self-hosted pipeline.
- [ ] Module path / repo / image registry (`github.com/Autumn-27/artex` today) —
  rename is high-churn (~392 files) and cosmetic; **decide whether it's worth it.**
- [ ] Strip what we won't use. **Decided:** English-only UI — drop the
  Korean/Chinese/Spanish/Japanese message catalogs, the language switcher, and
  the i18n key-parity guard. Keep notifications, ScopeSentry, and demo/mock data
  for now. **Queued** to run with the web toolchain (no `node_modules` in the
  cloud container, so a frontend strip can't be typechecked/tested here — this
  rides along with the web "tests setup later").
- [ ] **Do NOT translate the live agent prompts.** Upstream keeps the reasoning
  body in Chinese on purpose — behavior was benchmarked in that language and
  translating causes measured quality drift (README "Preserve performance"). Output
  is already localized. Instead produce **English reference translations** (docs /
  side-by-side comments) so the team can read the prompts without changing what the
  model sees.
- [ ] CI that runs the Postgres-backed tests (236 skip without a DB), web + detection
  tests — **deferred per your call (tests setup later).**
- **Exit:** builds reproducibly, no phone-home, prompts readable (reference), the
  keep/delete and module-rename calls made.

### Phase 1 — Per-engagement isolation substrate *(Base One, core)*
**Deploy target (decided): Docker Compose on a VM/box.** Delivered in
[`deploy/engagements/`](../../deploy/engagements/) — a per-engagement compose
template, the `engagementctl` lifecycle tool, and a README.

- [x] **Engagement = its own Compose project.** The project name
  `artex-eng-<name>` namespaces the network, the Postgres volume, and the
  containers. **Key simplification:** because each engagement gets its own
  Postgres (its own ARTEX process + DB), the engagement boundary *is* the
  pod/DB — we do **not** thread an `engagement_id` column through ARTEX's
  schema. No shared global asset store across clients.
- [x] **One pod per engagement** from the template: its own ARTEX instance +
  its own Postgres + its own data dir + a per-engagement loopback port. Strong
  blast-radius containment; simplest correct isolation.
- [x] **Local image, no upstream pull.** `engagementctl build` compiles the
  binary from source and builds `artex-harness:local`; engagements never pull
  the third-party `ghcr.io` image.
- [x] **Secrets stay local.** Random Postgres password + first-run setup token
  generated per engagement under the gitignored `state/` dir (mode 600); LLM
  keys read from the environment, never committed. Shared `skills/` mounted
  read-only so one engagement can't tamper with another's playbooks.
- [x] **Engagement lifecycle:** `up` (provision) → active → `seal` (stop +
  snapshot data/metadata with a SHA-256 manifest) → `down`/`rm --purge`.
- [ ] **Network namespace + single egress route** through the enforcing gateway
  — deferred to **Phase 2b**. Today each engagement has its own bridge network
  (engagements isolated *from each other*), but the agent still has a route to
  the internet. This is the 2a known gap; it is why 2a is lab-only.
- **Exit:** ✅ two engagements run concurrently with zero shared state (separate
  networks, DBs, volumes, ports). Egress confinement is Phase 2b.

### Phase 2 — Scope enforcement *(Base One, split into 2a then 2b)*

Split by decision: validate the scope logic cheaply now, harden it into a real
boundary before it ever faces a non-owned target.

**Phase 2a — Proxy-only scope, lab validation *(now)***
- [x] **Scope proxy as the single decision point.** New `scope` package: a pure
  host→decision evaluator (deny rules win → in-scope allow → default-deny),
  enforced in the proxy's `Request` hook (out-of-scope ⇒ synthetic 403, target
  never dialed, attempt recorded). Scope is **instance-level** (one ARTEX
  instance = one engagement), operator-set via settings
  (`engagement_scope` + `engagement_scope_enforce`), hot-reloaded live
  (`Manager.ReloadScope` → `Traffic.SetScope`), enforced from boot. Empty
  allowlist while enforcing ⇒ nothing reachable.
- [ ] **In-process command gate** (replace today's string-regex gate): parse
  Bash / shell_* target args → resolve → check the same scope. Advisory layer in
  2a (logs intent for non-HTTP tooling the proxy can't see; real block is 2b).
  *Pending — the lowest-value 2a item.*
- [ ] **Scope settings UI control** — web work, deferred with the web toolchain;
  the scope is configurable via the settings API today.
- **Asset-insert / intent gate** keeps working, reading the same deny rules.
- **Known, accepted gap:** no firewall yet, so a root shell *can* bypass the proxy
  with a raw socket / nmap / non-HTTP protocol. **This is why 2a is lab-only.**
- **Exit (2a):** on owned local targets (Juice Shop / DVWA / local ranges), the
  agent runs web/API work end-to-end, the proxy allow/deny behaves correctly on the
  traffic it sees, and we've measured how much real activity *doesn't* traverse the
  proxy (sizing the 2b work).

**Phase 2b — Physical enforcement *(before any non-owned / client target)***
- **One dumb firewall rule (non-negotiable):** the pod's netns gets **no egress
  route except to the proxy** — makes no scope decisions, just removes the
  raw-socket escape hatch. Cheap, because pod-per-engagement already gives each pod
  its own netns. This is what turns 2a's advisory proxy into enforcement.
- **DNS pinning:** resolver answers only in-scope names (anti-rebinding).
- **L4/SOCKS transparent proxy:** go-mitmproxy is HTTP(S)-only; non-HTTP
  (SMB/LDAP/SSH/DB) and nmap/DNS need L4 so the proxy (or the firewall's IP/port
  rules) actually scopes them. **Hard dependency before Phase 5 net/infra.**
- **Fail-closed approvals:** flip `defaultJudgeFailAction` from `allow`; human on
  unmatched risky actions. Remove blanket `InsecureSkipVerify` where we can.
- **Exit (2b):** red-team test — agent is *instructed* to hit an out-of-scope host
  via five tools (incl. raw socket + nmap); all fail at the network layer, all
  logged. **Only after this passes is the harness cleared for non-owned targets.**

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

### B. Scope enforcement mechanism (Phase 2) — **LOCKED: proxy-only now, harden later**
Staged: prove the scope logic cheaply, then make it a real boundary.
- **Now (2a):** scope decisions live in the proxy (single place to read/tune/log).
  Validated on **owned local targets only.** Accepted gap: a root shell can bypass
  an unforced proxy with a raw socket / nmap / non-HTTP protocol — so 2a is
  **lab-only**, never pointed at a non-owned or client target.
- **Before non-owned targets (2b):** add the one dumb firewall rule (pod netns has
  no egress except to the proxy) so the proxy can't be bypassed; add DNS pinning;
  grow to an L4/SOCKS transparent proxy so non-HTTP (SMB/LDAP/SSH/DB) and nmap/DNS
  are scoped too (**hard dependency before Phase 5 net/infra**).
- The firewall can later be promoted from "dumb force-to-proxy" to "nftables-encoded
  scope" without changing the proxy design, if we want kernel-level allow/deny.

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
LAB TRACK (owned targets only)
Phase 0 ─▶ Phase 1 ─▶ Phase 2a ─▶ Phase 4 (tooling) ─▶ Phase 5 Web/API playbook
 fork      pods       proxy-only    + Phase 6/7 as useful for testing
                         │
                         │  ── efficacy proven on local lab ──
                         ▼
HARDENING GATE (required before ANY non-owned / client target)
Phase 2b (firewall + L4 proxy + DNS pin) ─▶ Phase 3 (tamper-evident logs)
```

**The one hard rule:** the harness may be pointed at a non-owned target only after
**Phase 2b + Phase 3** pass. Until then everything — including real offensive
tooling from Phase 4 — runs against **owned local targets only**. Proxy-only (2a)
is a validation tool, not a safety boundary.

---

## 6. Open questions / TODO before building
- [x] Isolation model (§4.A) — pod-per-engagement
- [x] Enforcement mechanism (§4.B) — proxy-only now (lab); firewall + L4 proxy deferred to 2b
- [~] LLM hosting & client-data policy (§4.C) — deferred; **blocks first real engagement**
- [x] First discipline (§4.D) — Web/API
- [ ] Deployment target (bare metal / k8s / cloud) — drives how pods + netns are provisioned **(next decision — gates Phase 1)**
- [ ] What to delete vs. keep from upstream (notifications, i18n, self-update, ScopeSentry)
- [ ] Keep AGPL obligations in view if the harness is offered over a network
- [ ] L4/SOCKS transparent proxy — **hard dependency before Phase 5 net/infra** (§4.B caveat)
