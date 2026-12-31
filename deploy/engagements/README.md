# Per-engagement isolation (Phase 1)

This directory is the **pod-per-engagement** substrate for the harness on the
"Docker Compose on a VM/box" deploy target. Each authorized engagement runs as
its own Docker Compose **project** — its own network, its own PostgreSQL and
data volume, its own ARTEX instance, its own data directory and evidence. No
engagement can see another's containers, network, database, or files.

See the overall plan in [`../../docs/harness/ROADMAP.md`](../../docs/harness/ROADMAP.md).

## Files

| File | Purpose |
|------|---------|
| `docker-compose.engagement.yml` | The per-engagement stack template (parameterized). |
| `engagementctl` | Lifecycle tool — build, up, down, ls, status, logs, seal, rm. |
| `state/` | Per-engagement secrets, data, and sealed evidence. **Gitignored.** |

## Isolation model

* **Project = boundary.** The Compose project name `artex-eng-<name>` namespaces
  the network (`artex-eng-<name>-net`), the Postgres volume
  (`artex-eng-<name>_pgdata`), and the containers. Two engagements share no
  network path and no database.
* **One Postgres per engagement.** No shared global asset store across clients —
  memory and findings for one engagement live only in that engagement's DB.
* **Loopback-only, per-engagement port.** The UI/API is published on
  `127.0.0.1:<port>` only (one port per engagement, allocated from 8800–8899).
  The in-process MITM proxy (8788) is **not** published to the host.
* **Read-only shared skills.** The `skills/` playbook tree is mounted read-only,
  so one engagement cannot tamper with playbooks another will run.
* **Secrets stay local.** A random Postgres password and a random first-run
  setup token are generated per engagement and written only under
  `state/<name>/` (mode 600). LLM API keys are read from the controller's
  environment (or an optional `state/llm.env`) at `up` time and are never
  committed.

## ⚠️ Scope enforcement is NOT complete yet (Phase 2a)

This substrate isolates engagements **from each other**. It does **not** yet
confine where an engagement's agent can reach on the network. We are currently
**proxy-only**: egress is *recorded* by ARTEX's MITM proxy, but not *forced*
through it — an agent could still open a raw socket to the internet.

**Therefore, until Phase 2b (force-all-egress firewall) and Phase 3 land, point
these engagements only at targets you own (the local lab).** This is the
roadmap's bright line.

## Usage

Build the local image once (no third-party registry pull):

```bash
cd deploy/engagements
./engagementctl build
```

Provide LLM credentials (either export them, or put them in `state/llm.env`):

```bash
export ANTHROPIC_API_KEY=sk-ant-...
```

Provision and start an engagement:

```bash
./engagementctl up acme-q1 --client "Acme Corp" --scope "10.0.5.0/24 lab only"
./engagementctl logs acme-q1 artex | grep -i setup   # grab the first-run setup token
```

Then open `http://127.0.0.1:<port>` (the `up` command prints the port) and
complete `/setup`.

Day-to-day:

```bash
./engagementctl ls                 # all engagements + running state
./engagementctl status acme-q1     # containers for one engagement
./engagementctl down acme-q1       # stop (keeps data + db volume)
```

Wind-down / evidence capture:

```bash
./engagementctl seal acme-q1       # stop, then snapshot data+metadata with a SHA-256 manifest
./engagementctl rm  acme-q1 --purge   # delete everything for the engagement (asks to confirm)
```

> `seal` is the Phase 1 precursor to tamper-evident logging: a gzipped snapshot
> of the engagement's data directory plus a SHA-256 manifest. Full hash-chained,
> append-only, externally anchored logging is Phase 7.
