<div align="center">

# 🛡️ AI Attack Chain Orchestrator

### An AI-assisted penetration-testing pipeline

Point it at an **authorized** target. It runs real security tools (OWASP ZAP, nmap, nuclei, …),
de-duplicates and correlates the findings, grounds them in **real CVEs** (looked up live,
*never invented*), and uses an LLM to propose a step-by-step **attack chain** — where every
result is a **HYPOTHESIS for a human to validate**, not an auto-exploit.

<br/>

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)
![OWASP ZAP](https://img.shields.io/badge/OWASP%20ZAP-00549E?style=for-the-badge&logo=owasp&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)

![Status](https://img.shields.io/badge/status-working%20end--to--end-success?style=flat-square)
![Tests](https://img.shields.io/badge/tests-150%20passing-brightgreen?style=flat-square&logo=pytest&logoColor=white)
![Output](https://img.shields.io/badge/report-Markdown%20%7C%20JSON%20%7C%20SARIF%202.1.0-informational?style=flat-square)
![PRs](https://img.shields.io/badge/PRs-welcome-blueviolet?style=flat-square)
![Contract](https://img.shields.io/badge/contract-detection--only%20(HYPOTHESIS)-orange?style=flat-square)

<br/>

**Integrates** &nbsp;
`OWASP ZAP` · `Nmap / NSE` · `Nuclei` · `Nikto` · `sqlmap` · `XSStrike` · `Dalfox` ·
`testssl.sh` · `Katana` · `Masscan` · `WhatWeb` · `Schemathesis` · `wafw00f` ·
`GoTestWAF` · `semgrep / CodeQL` · `Metasploit`

[**✨ Features**](#-what-it-is) · [**⚙️ How it works**](#️-how-it-works) · [**🚀 Install**](#-install) · [**📡 Endpoints**](#-core-endpoints) · [**🧩 Coverage**](#-module-coverage) · [**🤝 Contributing**](#-contributing)

</div>

---

<details>
<summary><b>📑 Table of contents</b></summary>

- [✨ What it is](#-what-it-is)
- [⚙️ How it works](#️-how-it-works)
- [🚀 Install](#-install)
- [🧠 LLM configuration](#-llm-configuration)
- [🎯 Engagement profile](#-engagement-profile)
- [▶️ Configure a target & run](#️-configure-a-target--run)
- [🔒 Safety controls](#-safety-controls)
- [📡 Core endpoints](#-core-endpoints)
- [🧩 Module coverage](#-module-coverage)
- [🔄 Pipeline flow & running it](#-pipeline-flow--running-it)
- [🧯 Troubleshooting](#-troubleshooting)
- [🔐 Security](#-security)
- [🤝 Contributing](#-contributing)

</details>

## ✨ What it is

A FastAPI service that turns a noisy pile of scanner output into a
small, **evidence-backed**, validated picture of how a target could actually be attacked.

**Key features**

- 🧰 **Real scanners, one API** — OWASP ZAP (spider + active), nmap/NSE, nuclei, nikto, sqlmap
  (detection), XSStrike, **Dalfox** (XSS), testssl.sh, katana, masscan, whatweb, schemathesis,
  wafw00f + **GoTestWAF** (WAF-effectiveness scoring), a SAST tier (semgrep/CodeQL) for local
  source code, and **Metasploit** for service verification / (double-armed) auto-exploitation.
- 🤝 **Operator-trust model** — runs against **any target you point it at** by default; scope is
  *optional* confinement for bug-bounty discipline (§ Engagement Profile). You are responsible
  for only testing what you are authorized to.
- 🔬 **Detection-only / HYPOTHESIS contract** — the AI proposes; a human validates. No
  auto-weaponization (no SQLMap `--dump`, no Metasploit auto-exploit).
- ✅ **Evidence-backed validation** — a non-destructive validator re-checks each hypothesis and
  marks it VALIDATED / REJECTED with SHA-256-hashed evidence, so false positives get filtered.
- 🧷 **Correlation + real-CVE grounding** — relates recon + findings into attack-path hypotheses,
  citing **real** CVEs from live NVD/OSV lookups (hallucinated CVE IDs are stripped).
- 🧠 **AI attack-chain planner** — grounded in the MITRE capability matrix; emits ordered steps
  with success criteria, a NetworkX dependency graph, and a PoC write-up.
- 🤖 **8-agent orchestration** — Recon → VulnAnalysis → Correlation → ChainPlanner → Bypass →
  Exploit → PoC → Report, runnable in one call (`/orchestrate`). The Exploit agent verifies
  (check-only) unless weaponized exploitation is double-armed (see Safety controls).
- 📄 **Reports** — Markdown, JSON, and **SARIF 2.1.0** (for CI / security tooling).

**Architecture**

```mermaid
flowchart TB
    CLI["🧑‍💻 CLI / full_run.sh"] --> API
    HTTP["🌐 REST / Swagger UI"] --> API
    API["⚡ FastAPI&nbsp;·&nbsp;main.py<br/>(binds 127.0.0.1)"]
    API --> ZAP["🕷️ OWASP ZAP daemon<br/>spider + active scan"]
    API --> TOOLS["🐳 Docker-sandboxed tools<br/>nuclei · nikto · sqlmap · dalfox · metasploit …"]
    API --> LLM["🧠 OpenAI-compatible LLM<br/>(Groq / OpenAI / local Ollama)"]
    API --> RAG["📚 ChromaDB<br/>payload RAG (offline)"]
    API --> DB[("🗄️ PostgreSQL<br/>findings · chains · evidence · audit")]
    classDef api fill:#0ea5e9,stroke:#0369a1,color:#fff,stroke-width:2px;
    classDef store fill:#16a34a,stroke:#166534,color:#fff;
    classDef ext fill:#1f2937,stroke:#f59e0b,color:#fff;
    class API api;
    class DB,RAG store;
    class ZAP,TOOLS,LLM ext;
```

| Layer | Tech | Role |
|---|---|---|
| Backend | **FastAPI** (`main.py`, `uvicorn`) | orchestrates the pipeline over REST, binds to `127.0.0.1` |
| Scan engine | **OWASP ZAP** (daemon, port 8090) | spider + passive/active web scanning |
| Database | **PostgreSQL** (async, `asyncpg`) | findings, chains, evidence, audit trail |
| AI planner | any **OpenAI-compatible LLM** (Groq default, or local Ollama) | proposes the attack chain |
| Payload RAG | **ChromaDB** (offline embedding) | retrieves relevant attack payloads |

## ⚙️ How it works

```mermaid
flowchart LR
    T(["🎯 Target"]) --> R["🔍 Recon"]
    R --> S["🧪 Scan"]
    S --> V["✅ Validate"]
    V --> C["🔗 Correlate"]
    C --> P["🧠 Chain"]
    P --> RP["📄 Report"]
    class T t;
    class R,S,V,C,P stage;
    class RP rep;
    classDef t fill:#1f2937,stroke:#f59e0b,color:#fff,stroke-width:2px;
    classDef stage fill:#0ea5e9,stroke:#0369a1,color:#fff;
    classDef rep fill:#16a34a,stroke:#166534,color:#fff,stroke-width:2px;
```

1. **🔍 Recon** — fingerprint the target (whatweb), port/service scan (nmap), build a persisted
   attack-surface map.
2. **🧪 Scan** — ZAP spiders the target, then (for `active`/`full` scans) runs the active scan;
   other tools (sqlmap detection, etc.) add findings. Raw alerts are **deduplicated** and
   severity-filtered into `candidate_findings` (all HYPOTHESIS).
3. **✅ Validate** — a non-destructive validator re-checks each finding and marks it
   **VALIDATED / REJECTED** with hashed evidence (the false-positive killer).
4. **🔗 Correlate** — relate recon + findings into attack-path hypotheses, each citing **real**
   CVEs looked up live (NVD/OSV).
5. **🧠 Chain** — the LLM plans an ordered attack chain, preferring VALIDATED (evidence-backed)
   findings; output is capability-matrix-grounded, with a dependency graph and PoC.
6. **📄 Report** — one Markdown / JSON / SARIF report with findings, correlation, chains,
   evidence, and the audit trail.

> **Scan types** (choose per run): `passive` (recon + ZAP spider/passive only — non-intrusive),
> `active` (+ active scan + sqlmap), or `full` (everything, default). **Live progress** — ZAP
> reports `phase` (spider/active/analysing) + `percent`, and `full_run.sh` waits for the scan to
> **actually complete** before reporting, so you never get a premature report.

## 🚀 Install

<table>
<tr><th>Requirement</th><th>Notes</th></tr>
<tr><td><b>Linux or macOS</b></td><td>developed/tested on Ubuntu</td></tr>
<tr><td><b>Python 3.11+</b></td><td>tested on 3.14</td></tr>
<tr><td><b>PostgreSQL 13+</b></td><td>local, on <code>localhost:5432</code></td></tr>
<tr><td><b>OWASP ZAP 2.16+</b></td><td>only for <i>active web</i> scans; passive recon works without it</td></tr>
<tr><td><b>Docker</b> <i>(optional)</i></td><td>for the sandboxed scanners and/or a local lab target</td></tr>
<tr><td><b>An LLM API key</b> <i>(optional)</i></td><td>Groq / OpenAI / OpenRouter / local Ollama — only for the AI chain planner</td></tr>
</table>

```bash
# 1) Get the code
git clone https://github.com/Krishna-hacker-venom/attack-chain-orchestrator.git
cd attack-chain-orchestrator

# 2) Create the PostgreSQL database + user (defaults match .env.example)
sudo -u postgres psql -c "CREATE USER chainuser WITH PASSWORD 'root';"
sudo -u postgres psql -c "CREATE DATABASE attackchain OWNER chainuser;"
#   (or edit DATABASE_URL in .env to point at your own DB)

# 3) One-time setup: creates .env, auto-generates SECRET_KEY, builds .venv, installs deps
./setup.sh

# 4) Add ONE LLM API key to .env (skip only if you don't need AI chain planning):
#      LLM_API_KEY=sk-...     (+ LLM_BASE_URL / LLM_MODEL for non-Groq / local)
#      GROQ_API_KEY=gsk_...   (Groq default)

# 5) (Optional) start OWASP ZAP for active web scans
~/ZAP_2.16.1/zap.sh -daemon -host 0.0.0.0 -port 8090 -config api.disablekey=true &

# 6) Start the tool (idempotent; binds to 127.0.0.1, prints the active profile)
./run.sh
```

Then browse the API at **http://127.0.0.1:8000/docs**, or run the whole pipeline from the
CLI: `./full_run.sh https://your-authorized-target`.

- **`./setup.sh`** is idempotent: it won't overwrite an existing `.env` or secret. `SECRET_KEY`
  is generated for you, so the only secret you add by hand is your LLM API key. Everything else
  in `.env` ships with working defaults.
- **`./run.sh`** checks Postgres is reachable, starts ZAP if it finds `~/ZAP_2.16.1/zap.sh`,
  (re)starts the API, and prints `GET /health`. Safe to re-run.
- **SAST tools are NOT installed by `setup.sh`** (semgrep's dependency pins conflict with the
  app). Install them isolated only if you want `/scan/sast` — see the SAST note further down.

## 🧠 LLM configuration

The chain planner uses any OpenAI-compatible API. Set these in `.env` (no code change needed):

```bash
LLM_API_KEY=sk-...                           # your key
LLM_BASE_URL=https://api.groq.com/openai/v1  # or OpenAI / OpenRouter / local, etc.
LLM_MODEL=openai/gpt-oss-20b                 # any model your endpoint serves
```

If `LLM_*` are unset, it falls back to `GROQ_API_KEY` and Groq defaults. Groq-only
request params (`reasoning_effort`, `reasoning_format`) are sent *only* when the
base URL is Groq's, so other providers work unchanged.

> **🔒 Data egress control.** Scan findings are sent to the configured LLM to plan the
> chain — hosted providers (Groq, OpenAI, …) are third-party, so that data leaves the
> machine. To keep findings local, set `ALLOW_EXTERNAL_LLM=false` and point
> `LLM_BASE_URL` at a self-hosted model (e.g. `http://127.0.0.1:11434/v1` for Ollama);
> the planner then refuses to start against any non-local endpoint. `GET /health`
> reports the active posture under `engagement.external_llm`.

## 🎯 Engagement profile

The tool uses an **operator-trust model**, like `nmap`/`ZAP`/Burp: by default it runs
against **any target you point it at** — no "out of scope" wall — because only you know
which targets you are authorized to test. **`ScopeGuard` is optional confinement**, not a
default roadblock: set `ENGAGEMENT_SCOPE` only when you want to *lock* a run to a
program's assets (recommended for bug bounty — it blocks typos and off-scope redirects).
For such an authorized engagement, set in `.env`:

```bash
ENGAGEMENT_SCOPE=app.example.com         # OPTIONAL: confine to these host(s)/CIDR(s); blank = any target
ENGAGEMENT_RPS=5                         # request-rate cap the program requires
ENGAGEMENT_HEADER=X-Program: your-user   # identification header required by the program
ENGAGEMENT_AUTH=Cookie: session=...      # authenticated-session header (optional)
```

These propagate to the scanners automatically **from one source of truth**
(`app/core/engagement.py`): `nuclei`/`httpx`/`katana` get `-rate-limit` + `-H`,
`schemathesis` gets `--rate-limit <rps>/s` + `-H`, `sqlmap` gets `--headers` + an
equivalent `--delay`, `xsstrike` gets an inter-request `-d` delay + `--headers`.
No request-generating tool ignores the cap; a regression test
(`test_engagement_rate_cap.py`) enforces that. `GET /health` echoes the active profile.

<details>
<summary><b>More: unrestricted mode, authenticated scanning, redirect scope-escape</b></summary>

<br/>

**Unrestricted mode is the DEFAULT.** With `ENGAGEMENT_SCOPE` blank/unset (the shipped
default), `ScopeGuard` runs **unrestricted** — every target is allowed and no request is
"out of scope. Access denied." So the tool works on any target out of the box, and a
pentester never has to pre-register a scope just to start. It is explicit, not silent:
`GET /health` reports `"scope": "*"` + `"scope_unrestricted": true`, and the API logs an
`[scope] ... UNRESTRICTED mode` line at startup. `SAFE_MODE`, the `ENGAGEMENT_RPS` cap,
and the detection-only (HYPOTHESIS) contract still apply independently. Set
`ENGAGEMENT_SCOPE` only to *confine* scanning to specific hosts (and `full_run.sh
<target>` auto-scopes that one run to the target you pass). Covered by
`test_scope_unrestricted.py`. Authorization remains **your** responsibility — only scan
what you are permitted to.

**Authenticated scanning.** Set `ENGAGEMENT_AUTH` to a `Cookie:`/`Authorization:`
header and every outbound scan request carries it, so the tools test as the
logged-in user. It is a secret — keep it in `.env`; `/health` reports only whether
one is set (`engagement.authenticated`), never the value.

**Scope-escape via redirects is blocked.** Scope is validated on the first URL, but
a target can 30x to an out-of-scope host. The python-httpx probes follow redirects
only while each hop stays in scope (`scope_redirect_hook`); an off-scope hop raises
`ScopeEscapeError` *before* the request is sent — so auth headers never leak to a
host you are not authorized to touch. Covered by `test_scope_redirect.py`.

</details>

## ▶️ Configure a target & run

Once installed, this is the day-to-day flow: set a target, then run.
**Set the target once with `./new-target.sh`** — it collects the engagement info
(name, scope, target URL, rate cap, identification/auth headers, scan mode) and writes
it into `.env`, the single source of truth that `engagement.py` propagates to every
scanner. Secrets (`LLM_API_KEY` / `SECRET_KEY` / DB) are never touched and the old
`.env` is backed up to `.env.bak`.

```bash
cd ~/attack-chain-orchestrator
./new-target.sh                      # interactive — current values shown as defaults
#   or prepare it ahead of time:
cp new-target.env.template my.env    # fill the values, then:
./new-target.sh --from my.env        # apply non-interactively
./new-target.sh --show               # print the active engagement profile
./run.sh                             # (re)start API on 127.0.0.1:8000, shows profile
./engage.sh https://your-authorized-target   # passive recon + WAF detect + surface + plan + report
```

`new-target.sh` only writes config — it never runs a scan, and it only ever touches the
whitelisted `ENGAGEMENT_*` / `SCAN_MODE` / `SAFE_MODE` / `SAST_ALLOWED_ROOTS` keys.
Leaving `ENGAGEMENT_SCOPE` blank = **unrestricted** (every target allowed). Choosing
`active` mode prompts before it sets `SAFE_MODE=false`. `run.sh` is idempotent (safe to
re-run). `engage.sh` prints the active-scan commands at the end for you to run deliberately.

**Or run the whole pipeline in one command** with `./full_run.sh <target> [scan-type] [wait]`
— recon → scan → validate → correlate → chain → report, with live ZAP progress and the
findings table printed at the end. See [§ Running it](#-pipeline-flow--running-it).

## 🔒 Safety controls

> All in `.env`. `GET /health` reflects the active posture.

- 🟢 **`SAFE_MODE=true`** (default): active/intrusive scanners (ZAP active, nuclei, nikto,
  sqlmap, xsstrike, dalfox, masscan, nmap, NSE, metasploit, IDOR, chain-execute, WAF
  boundary/adaptive probes) are blocked with **403**; passive recon + detection + planning
  + reporting stay available. Set `SAFE_MODE=false` only when your program permits automated
  active scanning.
- 🎚️ **`SCAN_MODE`** (overrides `SAFE_MODE`): `safe` (passive/detection only) · `waf`
  (passive + WAF-testing only) · `active` (full active engagement; Metasploit stays
  **check-only**) · `exploit` (active **+ weaponized Metasploit exploitation**).
- 🧨 **`MSF_AUTO_EXPLOIT=false`** (default): the second arming gate for Metasploit. A fired
  exploit happens **only** with `SCAN_MODE=exploit` **and** `MSF_AUTO_EXPLOIT=true`; a fired
  exploit can crash the target service, so set this only when your authorization explicitly
  covers active exploitation of the in-scope hosts. `GET /health` shows `exploit_armed`.
- 🔑 **`API_TOKEN`**: if set, every call needs header `X-API-Token: <value>` (health
  and docs are exempt). Leave empty for local-only use behind `127.0.0.1`.
- 🏠 The API binds to **`127.0.0.1`** via `run.sh` — it is not reachable from the network.

## 📡 Core endpoints

> All scanning endpoints are scope-guarded, rate-limited, and audited. Expand a group:

<details open>
<summary><b>🔎 Scanning</b></summary>

<br/>

| Endpoint | Method | Purpose |
|---|---|---|
| `/health` | GET | Health check |
| `/scan/zap/full?target=<url>&active=<bool>` | POST | Trigger ZAP scan. `active=true` (default) = spider + active scan; `active=false` = spider + passive scan only (the **passive** scan type — non-intrusive) |
| `/scan/zap/{scan_id}` | GET | Poll scan status: `status` (running/completed/failed) **plus live `phase` (spider / active_scan / analyzing) + `percent` + `urls_found`** so you can show real completion progress; returns findings + AI chain when done |
| `/scan/nmap` | POST | Nmap port/service scan |
| `/scan/nuclei?target=<url>` | POST | Nuclei templates (sandboxed Docker) |
| `/scan/nikto?target=<url>` | POST | Nikto web scan (sandboxed `ghcr.io/sullo/nikto`, JSON) |
| `/scan/sqlmap?target=<url>&tamper=<csv>` | POST | SQLMap detection-only, `--level=1 --risk=1` (sandboxed). Optional `tamper` enables **WAF-bypass mode** — whitelisted evasion scripts (e.g. `space2comment,randomcase,charencode`) + `--random-agent`; evasion only, exploitation stays off |
| `/scan/xsstrike?target=<url>&post_data=<body>` | POST | **XSStrike** — intelligent XSS scanner with **WAF-evading payload generation**. Detection use: stops at the first confirmed (efficiency-100) vector, reports it, persists confirmed hits as A03 findings. Needs `~/XSStrike` cloned (set `XSSTRIKE_PATH` to override) |
| `/scan/dalfox?target=<url>&method=&data=&cookies=&params=<csv>&blind_url=&waf_evasion=&min_confidence=low\|high` | POST | **Dalfox** — fast parameter-aware XSS scanner (sandboxed `hahwul/dalfox` v3). Mines params, classifies reflection context, fires a tuned reflected/stored/DOM payload matrix and **verifies execution in a real DOM**; `blind_url` registers an OOB callback for blind XSS. `V`/`R`/`A` findings persist as A03 HYPOTHESIS. Honours the engagement rate cap (`--rate-limit`) + headers |
| `/scan/testssl?target=<host>` | POST | testssl.sh TLS/SSL scan (sandboxed); findings map to OWASP A02 |
| `/scan/katana?target=<url>&depth=2` | POST | Katana crawler (sandboxed); discovers endpoints for recon |
| `/scan/whatweb?target=<url>` | POST | WhatWeb tech fingerprint (recon). Uses the `whatweb` CLI, or a built-in HTTP fingerprinter if whatweb is unavailable (`engine` field says which) |
| `/scan/masscan?target=<host>&ports=1-1000&rate=1000` | POST | Masscan fast port sweep (recon). Needs `CAP_NET_RAW`; returns a clear error if it can't open raw sockets |
| `/scan/schemathesis?schema_url=<url>&base_url=<url>` | POST | Schemathesis OpenAPI property testing; cleanly skips when the target serves only Swagger UI (no machine-readable schema). Findings map to OWASP API Top 10 2023 |
| `/scan/nmap/nse?target=<host>&scripts=safe&ports=80,443,3000` | POST | Nmap NSE — **whitelisted** safe/read-only scripts only (e.g. `http-security-headers`, `http-waf-detect`); intrusive/DoS/brute categories are rejected |
| `/scan/sast?path=<local dir>&engine=semgrep\|codeql\|both` | POST | **SAST** — static source-code analysis. Reads LOCAL code only (never a remote target), so it runs in any scan-mode. `path` is confined to `SAST_ALLOWED_ROOTS` (default: this project) — the filesystem analog of `ScopeGuard`. Findings are CWE/OWASP-classified into the same store. Tools are **external/isolated** (not app deps): see note below |

**SAST tool install (keep them OUT of the app venv).** `semgrep`'s `opentelemetry-*`
pins conflict with this app's, so a plain `pip install semgrep` into `.venv` breaks
`import main`. Install it isolated and expose it to the adapter:

```bash
python -m venv ~/.sast-venv && ~/.sast-venv/bin/pip install semgrep
export SEMGREP_BIN=~/.sast-venv/bin/semgrep
# CodeQL is a separate CLI: download from github.com/github/codeql-cli-binaries
# (or set CODEQL_BIN). It builds a DB then runs the language's security suite.
```

</details>

<details>
<summary><b>⚠️ Exploitation (Metasploit) — double-armed</b></summary>

<br/>

These run the official `metasploitframework/metasploit-framework` container (sandboxed,
network=host, memory-capped, auto-removed). Every target host is re-scope-checked before a
module runs, and the engagement rate cap is honoured (global `THREADS 1` + an inter-module
delay). **Firing a weaponized payload is double-armed:** it requires **both** `SCAN_MODE=exploit`
**and** `MSF_AUTO_EXPLOIT=true`. With anything less (e.g. `SCAN_MODE=active`), these stay
**check-only** — they verify exploitability and report a HYPOTHESIS, but never launch a payload.
`AutoCheck` stays on even when armed, so Metasploit refuses to fire at a target its own `check`
reports Safe. `/health` shows `scan_mode` + `exploit_armed`.

| Endpoint | Method | Purpose |
|---|---|---|
| `/scan/metasploit/check` | POST | Verify ONE module against a host via its `check` method — **no payload fired**, allowed in `SCAN_MODE=active`. Body: `{module, rhost, rport?, options?}`. A VULNERABLE verdict persists as a HYPOTHESIS |
| `/exploit/metasploit` | POST | Run ONE exploit module. **Fires only when double-armed**; otherwise safely downgrades to `check` and tells you how to arm. Body: `{module, rhost, rport?, options?, payload?, lhost?, lport?, cmd?}`. An opened session persists as a VALIDATED (evidence-backed) finding |
| `/exploit/auto` | POST | **In-chain auto-exploitation** — map discovered services to Metasploit modules and run them. Body: `{services:[{host,port,service}]}` **or** `{target}` (pulls the latest nmap `Finding` rows). Verify-only unless double-armed; `lhost`/`lport` for reverse payloads. Every host re-scope-checked up front |

Metasploit also runs **in-chain** two other ways: `ChainExecutor` routes planned `metasploit`/`exploit`
steps to the module named in the step (or inferred from the port) during `POST /chains/{id}/execute`,
and the `/orchestrate` multi-agent flow runs an **ExploitAgent** over the host's discovered services.
Both obey the same double-arming.

</details>

<details>
<summary><b>🧾 Findings &amp; correlation</b></summary>

<br/>

| Endpoint | Method | Purpose |
|---|---|---|
| `/candidate-findings?target=<url>` | GET | List candidate (HYPOTHESIS) findings; optional `target` filters to one target (host-matched — any URL form works) |
| `/candidate-findings/{id}/validate` | PATCH | Mark a finding VALIDATED/REJECTED; a VALIDATED finding is promoted into `validated_findings` (idempotent; REJECTED retracts it) |
| `/candidate-findings/manual` | POST | Log a manually-discovered finding |
| `/validated-findings?target=<url>` | GET | The analyst-confirmed subset of findings |
| `/correlate?target=<url>` | POST | **Correlation engine** — relate what recon observed into grounded, CVE-backed attack-path hypotheses: outdated components → the **real** CVEs that affected that exact tech+version (live NVD/OSV, generic token only — the target is never sent), and finding combinations → the attack they enable, citing the real finding IDs that imply it. The LLM only narrates; invented CVE ids are stripped. Each hypothesis persists as a `source_tool="correlation"` HYPOTHESIS and surfaces in its own `/report` section. Also runs inside `/orchestrate` |

> 💡 Tip: `./findings-table.sh <target>` prints findings as a readable table (`--md` / `--csv` too).

</details>

<details>
<summary><b>🗺️ Attack surface &amp; chains</b></summary>

<br/>

| Endpoint | Method | Purpose |
|---|---|---|
| `/attack-surfaces?target=<url>&ports=<csv>` | POST | Build the target's asset/surface map and persist a snapshot |
| `/attack-surfaces?target=<url>` | GET | List persisted surface snapshots (newest first) |
| `/chains/generate?target=<url>` | POST | Plan a chain from this target's stored findings (LLM, capability-matrix-grounded) and persist it |
| `/chains` | GET | List persisted chains (newest first) with step counts |
| `/chains/{chain_id}` | GET | Full chain: metadata, ordered steps, raw YAML |
| `/chains/{chain_id}/steps/{n}` | PATCH | Set a step's status; chain status rolls up automatically |
| `/chains/{chain_id}/execute` | POST | Auto-execute every step with a matching adapter (scope re-checked per step), capture evidence, verify against `success_criteria` |
| `/chains/{chain_id}/replan` | POST | Re-plan remaining steps after a failure, given which steps failed |
| `/chains/{chain_id}/graph` | GET | NetworkX dependency graph of the chain's steps, Cytoscape-ready (nodes/edges/topological order) |
| `/chains/{chain_id}/poc` | POST | Generate a Markdown PoC write-up from the chain's steps, stored in `poc_scripts`; response includes a structural `validation` verdict |
| `/chains/{chain_id}/poc/validate` | POST | Structurally validate the latest stored PoC (reproducibility checks — `validate_poc`), not an execution |
| `/chains/{chain_id}/hypothesis` | GET | The chain as the **hallucination-control envelope**: `ai_hypothesis` / `confidence` / `evidence_ids[]` / `validation_required` / `suggested_chain` |
| `/assets/chain?target=<url>` | POST | Build asset map then plan a chain from it |

</details>

<details>
<summary><b>🧱 Authorization testing, evidence, PoC &amp; bypass intelligence</b></summary>

<br/>

| Endpoint | Method | Purpose |
|---|---|---|
| `/authz/idor-test` | POST | Replay one request as owner vs attacker identity; flags IDOR/BOLA (access-control bug scanners miss). Confirmed hits auto-log as findings |
| `/evidence?chain_id=<id>` or `?target=<url>` | GET | List captured evidence (SHA-256 hashed) for a chain/target |
| `/poc/{poc_id}` | GET | Retrieve a generated PoC (`&format=json` for structured) |
| `/bypass/suggest?category=<sqli\|xss\|...>&detail=<text>` | POST | WAF/filter bypass technique suggestions (`suggest_bypass_technique`) |

</details>

<details>
<summary><b>🧱 Firewall / WAF bypass intelligence</b></summary>

<br/>

| Endpoint | Method | Purpose |
|---|---|---|
| `/firewall/detect?target=<url>` | POST | `detect_protection` — passive signals + one benign canary decide whether a WAF/CDN fronts the target and name it if its fingerprint is known |
| `/firewall/test-boundary?target=<url>&param=<name>` | POST | `test_protection_boundary` — send benign detection probes and report which are blocked vs. pass through (observational; no exploitation) |
| `/firewall/adaptive-boundary?target=<url>&param=<name>&categories=<csv>` | POST | **Semi-automated WAF-bypass test**: for each blocked probe, try a broad evasion set and report which slip past the WAF filter (inline/MySQL versioned comments, mixed/full-width case, tab/newline/nbsp whitespace, URL/double/triple-encode, logical-operator swap, overlong-UTF8 & IIS-unicode slash, null-byte, `${IFS}`/brace-expansion, alt XSS event-handlers). Non-destructive — `bypassed` means "not blocked by the WAF", **not** a confirmed vuln |
| `/firewall/parser-differential?target=<url>&param=<name>` | POST | **Rule-logic-gap detection** (WAF vs backend disagreement): HTTP Parameter Pollution, method-override headers, and the WAF's inspection **size cutoff**. ~9 GET probes; reports HYPOTHESES to validate. **No** request smuggling, **no** origin-bypass (deliberately excluded) |
| `/firewall/rate-limit-test?target=<url>&budget=30&burst=10` | POST | **Rate-limit robustness test** (OWASP API4:2023): trips the limit, then checks whether it is bypassable by presenting as a different client (spoofed `X-Forwarded-For` / `X-Real-IP` / `True-Client-IP` / `CF-Connecting-IP` / `Forwarded` + first/last-IP quirks, per-URL cache-buster). Reports `BYPASSABLE` only when a forged-client request succeeds while a clean **control** is still blocked. **Hard-capped** at `budget` (max 60); **aborts** if the source IP is already edge-banned |
| `/firewall/gotestwaf?target=<url>&http_client=<gohttp\|chrome>&block_status_codes=<csv>&block_regex=<re>&test_set=<name>` | POST | **WAF-effectiveness scoring** via containerised [Wallarm GoTestWAF](https://github.com/wallarm/gotestwaf). Fires a large OWASP + community attack matrix and grades, per category, how much the WAF **blocks vs. lets through**, plus a **false-positive** score. `http_client=chrome` drives a **real headless Chromium** (via chromedp) carrying a genuine browser TLS/JA3 fingerprint + JS — the way past a client-fingerprint gate (heavier/slower; runs in a Chrome-capable container applied only to that run). Detection-only |
| `/firewall/effectiveness?target=<url>&http_client=<gohttp\|chrome>` | POST | **WAF-effectiveness mode** — one graded assessment: **detect + fingerprint** the WAF, **score** it with GoTestWAF, then assemble a single **honest verdict** (letter grade, detection %, false-positive %, weakest categories, sample bypasses, recommendations) + a Markdown report. Flags a **perimeter/fingerprint gate** (blocks attacks *and* legit traffic) and **inconclusive** runs rather than a misleading score. Allowed under `SCAN_MODE=waf` |

</details>

<details>
<summary><b>🤖 Orchestration, RAG, engagement &amp; reporting</b></summary>

<br/>

| Endpoint | Method | Purpose |
|---|---|---|
| `/orchestrate?target=<url>` | POST | Run the full 8-agent roster (Recon → VulnAnalysis → **Correlation** → ChainPlanner → Bypass → **Exploit** → **PoC** → Report) against stored data; persists any new chain, its PoC, grounded correlation hypotheses, and Metasploit results. The **Exploit** agent is verify-only unless double-armed. Correlation + Exploit steps are non-fatal (degrade to SKIPPED) |
| `/rag/payloads/query?q=<text>&category=<cls>&n=5` | POST | Retrieve relevant attack payloads (ChromaDB, offline embedding) |
| `/rag/payloads?text=<payload>&category=<cls>` | POST | Add a payload to the repository |
| `/engagement` | GET | The active engagement profile (name, scope, target, rps, mode) |
| `/engagement/configure` | POST | **Set the target from inside the tool.** JSON body with any of `name`/`scope`/`target`/`rps`/`header`/`auth`/`scan_mode`/`safe_mode`/`sast_roots` — only the fields you send change. Persists to `.env` **and applies live (no restart)**. `auth` is write-only (never echoed back) |
| `/projects` | POST / GET | Create / list engagement projects |
| `/projects/{id}/scope` | POST / GET | Add / list DB-backed scope assets for a project |
| `/projects/{id}/authorize` | POST | Record an authorization attestation for a project |
| `/tool-executions` | GET | Audit log of tool runs (tool, target, status, duration, finding count) |
| `/report?target=<url>` | GET | Markdown (default), `&format=json`, or `&format=sarif` (SARIF 2.1.0) report: findings + **correlation (grounded, CVE-backed attack paths)** + chains + evidence + audit trail. Correlation hypotheses are kept out of raw-finding counts and shown separately; in SARIF they carry `properties.kind = "correlation"` |

</details>

> **Chain status roll-up:** a step is `PENDING → VALIDATED / REJECTED / FAILED`. When every
> step is `VALIDATED` the chain becomes `VALIDATED`; if any step is `FAILED` the chain becomes
> `FAILED`; otherwise it stays `HYPOTHESIS`.

## 🧩 Module coverage

| Area | Status |
|---|---|
| **Module 1 — Scope & Authorization Enforcer** | ✅ `ScopeGuard` + `RateLimiter` + `ScanWindowGuard` on every route; signed snapshots; DB-backed `projects` / `scope_assets` / `authorizations` |
| **Module 2 — Reconnaissance Engine** | ✅ Nmap, httpx, Subfinder, Katana, **WhatWeb**, **Masscan** (6/6 tools) → persisted `attack_surfaces` map |
| **Module 3 — Vulnerability Discovery** | ✅ ZAP, Nuclei, Nikto, testssl.sh, SQLMap (detection), **Schemathesis**, **Nmap NSE**, BOLA/IDOR validator; OWASP Web Top 10 2021 + API Top 10 2023 classifiers |
| **Module 4 — Attack Chain Planner** | ✅ LLM planner grounded in the MITRE capability matrix; NetworkX `build_attack_graph`; `replan_chain`; YAML output |
| **Module 5 — Exploit Executor & Validator** | ✅ `execute_step` / `capture_evidence` (SHA-256) / `validate_success` / `update_chain_status`; per-step scope re-check + timeout |
| **Module 6 — Firewall/WAF Bypass Intelligence** | ✅ **wafw00f** fingerprinting (150+ WAFs) + builtin detector; `test_protection_boundary`; **adaptive bypass test**; **GoTestWAF effectiveness scoring + WAF-effectiveness mode**; `suggest_bypass_technique`; SQLi WAF-bypass via sqlmap `--tamper`; XSS WAF-evasion via XSStrike |
| **Module 7 — PoC Generator** | ✅ `generate_poc` / `validate_poc` / `store_poc` (`poc_scripts`) |
| **Module 8 — Report Generator** | ✅ Markdown + JSON + SARIF 2.1.0 |
| **Multi-agent** | ✅ 8 agents: Recon, VulnAnalysis, Correlation, ChainPlanner, Bypass, **Exploit**, PoC, Report |
| **Capability matrix** | ✅ MITRE 3-tier, injected into planner prompts |
| **RAG payload repository** | ✅ ChromaDB, offline embedding |
| **Hallucination control** | ✅ `GET /chains/{id}/hypothesis` emits the `ai_hypothesis` / `confidence` / `evidence_ids[]` / `validation_required` / `suggested_chain` contract |
| **Database schema** | ✅ `attack_surfaces`, `validated_findings`, `evidence`, `poc_scripts`, `tool_executions`, `audit_logs`, … |

Most tools are wired in **detection mode** — the platform's default contract is that the AI
proposes a `HYPOTHESIS` for a human to validate. SQLMap runs detection-only (optionally with
WAF-bypass `--tamper`); **XSStrike**/**Dalfox** confirm XSS and report the vector.

> **⚠️ Weaponized exploitation is opt-in and double-armed.** **Metasploit** is integrated for
> service verification (`check`/auxiliary — always safe, HYPOTHESIS output) and, when the
> operator sets **both** `SCAN_MODE=exploit` **and** `MSF_AUTO_EXPLOIT=true`, for actual
> auto-exploitation in the chain. Even armed, `AutoCheck` keeps Metasploit from firing at a
> target its own check reports Safe, every host is re-scope-checked, and the engagement rate cap
> applies. Intended for **authorized engagements where exploitation is in scope** — a fired
> exploit can crash the target service. SQLMap `--dump`/`--os-shell` and Commix OS-command
> execution remain out of scope.

*Environment notes:* if the system `whatweb` binary is unavailable or incomplete, `/scan/whatweb`
transparently falls back to a built-in HTTP fingerprinter (`engine: "builtin"`). `masscan` needs
`CAP_NET_RAW` (`sudo setcap cap_net_raw,cap_net_admin+eip $(command -v masscan)`) to actually
sweep; without it the route returns a clear privilege error instead of failing.

## 🔄 Pipeline flow & running it

1. `POST /scan/zap/full` triggers a background task
2. ZAP spider crawls the target (timeout: 600s)
3. ZAP active scan tests found endpoints (timeout: 3600s)
4. Raw findings are deduplicated and filtered by severity (`finding_correlator.py`)
5. Deduplicated findings saved to Postgres as `CandidateFinding` rows
6. High/Medium findings sent to the LLM, which returns a suggested multi-step attack chain
7. Result (findings + chain) retrievable via `/scan/zap/{scan_id}`

**`full_run.sh <target> [scan-type] [wait]`**

```bash
./full_run.sh https://app.target.com              # full scan (default)
./full_run.sh https://app.target.com passive      # non-intrusive: recon + ZAP spider/passive only
./full_run.sh https://app.target.com active 1800  # active scan, wait up to 1800s for ZAP to finish
```

- **Scan type** (`passive` | `active` | `full`, default `full`): `passive` runs recon + the ZAP
  spider/passive scan only (no active scan, no sqlmap); `active`/`full` add the intrusive
  active scan + sqlmap detection.
- **Timing matters.** A real active scan takes **many minutes** — the script **waits for ZAP to
  actually complete** (default up to 1800s / 30 min) and prints **live progress**
  (`spider 60%` → `active scan 25%` → `analysing`). If ZAP doesn't finish within the wait, the
  run warns that the report is **PARTIAL** rather than silently reporting a half-finished scan.

## 🧯 Troubleshooting

- **A ZAP scan fails with a cryptic `400` / `URL_NOT_FOUND`, or newly scanned targets don't
  appear in results.** ZAP's embedded session database can grow very large and stop persisting
  messages over a long-running daemon. Reset it to a fresh session:
  ```bash
  ./reset-zap.sh    # stops ZAP, clears the oversized session, restarts it clean
  ```
- **Don't restart the API while a ZAP scan is running.** ZAP continues independently, and
  orphaned scans can pile up and slow future scans. Watch progress via `/scan/zap/{id}` and let
  a scan finish before restarting.
- **Schema changes.** Tables are auto-created on startup; adding fields to existing models
  currently requires recreating the affected tables (there are no automatic migrations yet).

## 🔐 Security

- Secrets live in `.env`, which is git-ignored — never commit real keys, and rotate any key
  that may have been exposed.
- Scan findings are sent to the configured LLM to plan the chain. Set `ALLOW_EXTERNAL_LLM=false`
  with a local model to keep them on-machine (see § LLM configuration).
- The API binds to `127.0.0.1` and supports an optional `API_TOKEN`. Only test systems you are
  authorized to test.

## 🤝 Contributing

Contributions are very welcome — new tool adapters, better CVE grounding, more OWASP checks,
report formats, tests, and docs. See **[CONTRIBUTING.md](CONTRIBUTING.md)** for local setup,
the test workflow, coding conventions, and a step-by-step guide to adding a scanner adapter.
Look for issues labelled **`good first issue`** and **`help wanted`** to start.

> This is an **authorized-testing** tool. Only point it at systems you own or have explicit
> written permission to test. Please preserve the detection-only / HYPOTHESIS contract and the
> safety controls in any contribution.

<div align="center"><sub>Built for authorized security testing. Use responsibly. 🛡️</sub></div>
