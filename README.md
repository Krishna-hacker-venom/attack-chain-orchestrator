# AI Attack Chain Orchestrator

An automated pentesting pipeline that scans a target with OWASP ZAP, correlates and deduplicates findings, and uses an LLM (Groq) to generate a suggested attack chain.

## Status: WORKING END-TO-END ✅
Verified: ZAP scan → dedup → DB save → Groq AI chain generation, all successful.

## Architecture
- **FastAPI** backend (`main.py`) — orchestrates the pipeline via REST endpoints
- **OWASP ZAP** (port 8090) — spider + active scan engine
- **PostgreSQL** — stores candidate findings
- **Groq API** (`openai/gpt-oss-20b`) — generates attack chain suggestions from findings
- **Target**: configurable per engagement (`ENGAGEMENT_SCOPE` / `ENGAGEMENT_TARGET`); OWASP Juice Shop on `localhost:3000` is the bundled authorized lab target

## Quick start (new user)
```bash
./setup.sh          # creates .env from the template + AUTO-GENERATES SECRET_KEY + installs deps
# then add ONE API key to .env:
#   LLM_API_KEY=sk-...        (or GROQ_API_KEY=gsk_...)
# and set your target/mode:   ENGAGEMENT_SCOPE=... , ENGAGEMENT_TARGET=... , SCAN_MODE=...
./run.sh            # starts the API (http://127.0.0.1:8000), dashboard at /ui/
```
`SECRET_KEY` is generated for you (and regenerated on first run if still blank), so the
only secret you supply is your LLM API key. Everything else in `.env` ships with working
defaults. The dashboard follows `ENGAGEMENT_TARGET`/`ENGAGEMENT_SCOPE` — it is not tied to
any one target.

## Prerequisites
```bash
# Start ZAP (manually installed, not via apt/docker)
cd ~/ZAP_2.16.1
nohup ./zap.sh -daemon -host 0.0.0.0 -port 8090 -config api.disablekey=true > ~/zap.log 2>&1 &

# Start target
docker start juice-shop

# Start API server
cd ~/attack-chain-orchestrator
source .venv/bin/activate
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

## Frontend (dashboard)
A React + Cytoscape.js dashboard is served by the API at **`/ui/`** (open
`http://localhost:8000/ui/`). It shows the findings dashboard (severity/OWASP
tiles + table), the chain list, and an interactive attack-graph per chain, plus a
link to the Markdown report. It is build-free (React + Cytoscape via CDN), so no
`npm`/build step is needed — just run the API.

## LLM Configuration (bring your own API)
The chain planner uses any OpenAI-compatible API. Set these in `.env` (no code change needed):
```bash
LLM_API_KEY=sk-...                         # your key
LLM_BASE_URL=https://api.groq.com/openai/v1  # or OpenAI / OpenRouter / local, etc.
LLM_MODEL=openai/gpt-oss-20b                 # any model your endpoint serves
```
If `LLM_*` are unset, it falls back to `GROQ_API_KEY` and Groq defaults. Groq-only
request params (`reasoning_effort`, `reasoning_format`) are sent *only* when the
base URL is Groq's, so other providers work unchanged.

**Data egress control.** Scan findings are sent to the configured LLM to plan the
chain — hosted providers (Groq, OpenAI, …) are third-party, so that data leaves the
machine. To keep findings local, set `ALLOW_EXTERNAL_LLM=false` and point
`LLM_BASE_URL` at a self-hosted model (e.g. `http://127.0.0.1:11434/v1` for Ollama);
the planner then refuses to start against any non-local endpoint. `GET /health`
reports the active posture under `engagement.external_llm`.

## Engagement Profile (authorized programs only)
`ScopeGuard` confines every tool to an explicit allow-list. For an authorized
engagement (e.g. a bug-bounty program you are enrolled in), set in `.env`:
```bash
ENGAGEMENT_SCOPE=app.example.com         # in-scope host(s)/CIDR(s), comma-separated
ENGAGEMENT_RPS=5                         # request-rate cap the program requires
ENGAGEMENT_HEADER=X-Program: your-user   # identification header required by the program
ENGAGEMENT_AUTH=Cookie: session=...      # authenticated-session header (optional)
```
These propagate to the scanners automatically **from one source of truth**
(`app/core/engagement.py`): `nuclei`/`httpx`/`katana` get `-rate-limit` + `-H`,
`schemathesis` gets `--rate-limit <rps>/s` + `-H`, `sqlmap` gets `--headers` + an
equivalent `--delay`, `xsstrike` gets an inter-request `-d` delay + `--headers`.
The python-httpx probes (whatweb builtin, WAF, IDOR tester) attach the same
headers, and the WAF evasion sweep is proactively **paced** to the same req/s cap
(an `engagement.Pacer`) so it never bursts past the program limit — on top of its
reactive 429/Retry-After backoff. No request-generating tool ignores the cap; a
regression test (`test_engagement_rate_cap.py`) enforces that. Wildcard subdomains
are **not** implied — list each in-scope host explicitly. `GET /health` echoes the
active profile. **You** run scans against your authorized scope; respect the
program's scope and rules at all times.

**Unrestricted mode (no scope set).** If `ENGAGEMENT_SCOPE` is left blank/unset,
`ScopeGuard` runs **unrestricted** — every target is allowed and no request is
"out of scope. Access denied." This is for programs where nothing is out of scope,
so you need not reconfigure a scope each time. It is explicit, not silent: `GET
/health` reports `"scope": "*"` + `"scope_unrestricted": true`, and the API logs an
`[scope] ... UNRESTRICTED mode` line at startup. `SAFE_MODE`, the `ENGAGEMENT_RPS`
cap, and the detection-only (HYPOTHESIS) contract still apply independently. Set
`ENGAGEMENT_SCOPE` to confine scanning to specific hosts. Covered by
`test_scope_unrestricted.py`. Authorization remains **your** responsibility —
only scan what you are permitted to.

**Authenticated scanning.** Set `ENGAGEMENT_AUTH` to a `Cookie:`/`Authorization:`
header and every outbound scan request carries it, so the tools test as the
logged-in user. It is a secret — keep it in `.env`; `/health` reports only whether
one is set (`engagement.authenticated`), never the value.

**Scope-escape via redirects is blocked.** Scope is validated on the first URL, but
a target can 30x to an out-of-scope host. The python-httpx probes follow redirects
only while each hop stays in scope (`scope_redirect_hook`); an off-scope hop raises
`ScopeEscapeError` *before* the request is sent — so auth headers never leak to a
host you are not authorized to touch. Covered by `test_scope_redirect.py`.

## Quick start — run against an authorized target

```bash
cd ~/attack-chain-orchestrator
cp .env.example .env            # first time only
nano .env                       # set ENGAGEMENT_SCOPE / RPS / HEADER, rotate GROQ_API_KEY
./run.sh                        # starts API on 127.0.0.1:8000 (not exposed), shows profile
./engage.sh https://your-authorized-target   # passive recon + WAF detect + surface + plan + report
```

`run.sh` is idempotent (safe to re-run). `engage.sh` prints the active-scan commands
at the end for you to run deliberately.

### Safety controls (in `.env`)
- **`SAFE_MODE=true`** (default): active/intrusive scanners (ZAP active, nuclei, nikto,
  sqlmap, xsstrike, masscan, nmap, NSE, IDOR, chain-execute, WAF boundary/adaptive
  probes) are blocked with **403**; passive recon + detection + planning + reporting
  stay available. Set `SAFE_MODE=false` only when your program permits automated
  active scanning. `GET /health` shows the current value.
- **`API_TOKEN`**: if set, every call needs header `X-API-Token: <value>` (health,
  dashboard and docs are exempt). Leave empty for local-only use behind `127.0.0.1`.
- The API binds to **`127.0.0.1`** via `run.sh` — it is not reachable from the network.

## Core Endpoints

### Scanning (all scope-guarded, rate-limited, audited)
| Endpoint | Method | Purpose |
|---|---|---|
| `/health` | GET | Health check |
| `/scan/zap/full?target=<url>` | POST | Trigger full ZAP scan (spider + active scan) |
| `/scan/zap/{scan_id}` | GET | Poll scan status; returns findings + AI chain when done |
| `/scan/nmap` | POST | Nmap port/service scan |
| `/scan/nuclei?target=<url>` | POST | Nuclei templates (sandboxed Docker) |
| `/scan/nikto?target=<url>` | POST | Nikto web scan (sandboxed `ghcr.io/sullo/nikto`, JSON) |
| `/scan/sqlmap?target=<url>&tamper=<csv>` | POST | SQLMap detection-only, `--level=1 --risk=1` (sandboxed). Optional `tamper` enables **WAF-bypass mode** — whitelisted evasion scripts (e.g. `space2comment,randomcase,charencode`) + `--random-agent`; evasion only, exploitation stays off |
| `/scan/xsstrike?target=<url>&post_data=<body>` | POST | **XSStrike** — intelligent XSS scanner with **WAF-evading payload generation**. Detection use: stops at the first confirmed (efficiency-100) vector, reports it, persists confirmed hits as A03 findings. Needs `~/XSStrike` cloned (set `XSSTRIKE_PATH` to override) |
| `/scan/testssl?target=<host>` | POST | testssl.sh TLS/SSL scan (sandboxed); findings map to OWASP A02 |
| `/scan/katana?target=<url>&depth=2` | POST | Katana crawler (sandboxed); discovers endpoints for recon |
| `/scan/whatweb?target=<url>` | POST | WhatWeb tech fingerprint (recon). Uses the `whatweb` CLI, or a built-in HTTP fingerprinter if whatweb is unavailable (`engine` field says which) |
| `/scan/masscan?target=<host>&ports=1-1000&rate=1000` | POST | Masscan fast port sweep (recon). Needs `CAP_NET_RAW`; returns a clear error if it can't open raw sockets |
| `/scan/schemathesis?schema_url=<url>&base_url=<url>` | POST | Schemathesis OpenAPI property testing; cleanly skips when the target serves only Swagger UI (no machine-readable schema). Findings map to OWASP API Top 10 2023 |
| `/scan/nmap/nse?target=<host>&scripts=safe&ports=80,443,3000` | POST | Nmap NSE — **whitelisted** safe/read-only scripts only (e.g. `http-security-headers`, `http-waf-detect`); intrusive/DoS/brute categories are rejected |
| `/scan/sast?path=<local dir>&engine=semgrep\|codeql\|both` | POST | **SAST** — static source-code analysis (the source-code tier the black-box scanners can't cover). Reads LOCAL code only (never a remote target), so it runs in any scan-mode. `path` is confined to `SAST_ALLOWED_ROOTS` (default: this project) — the filesystem analog of `ScopeGuard`. Findings are CWE/OWASP-classified into the same store as the other scanners. Tools are **external/isolated** (not app deps): see note below |

**SAST tool install (keep them OUT of the app venv).** `semgrep`'s `opentelemetry-*`
pins conflict with this app's, so a plain `pip install semgrep` into `.venv` breaks
`import main`. Install it isolated and expose it to the adapter:
```bash
python -m venv ~/.sast-venv && ~/.sast-venv/bin/pip install semgrep
export SEMGREP_BIN=~/.sast-venv/bin/semgrep
# CodeQL is a separate CLI: download from github.com/github/codeql-cli-binaries
# (or set CODEQL_BIN). It builds a DB then runs the language's security suite.
```

### Findings
| Endpoint | Method | Purpose |
|---|---|---|
| `/candidate-findings` | GET | List all candidate (HYPOTHESIS) findings in DB |
| `/candidate-findings/{id}/validate` | PATCH | Mark a finding VALIDATED/REJECTED; a VALIDATED finding is promoted into `validated_findings` (idempotent; REJECTED retracts it) |
| `/candidate-findings/manual` | POST | Log a manually-discovered finding |
| `/validated-findings?target=<url>` | GET | The analyst-confirmed subset of findings (spec `validated_findings` table) |
| `/correlate?target=<url>` | POST | **Correlation engine** — relate what recon observed into grounded, CVE-backed attack-path hypotheses: outdated components → the **real** CVEs that affected that exact tech+version (live NVD/OSV, generic token only — the target is never sent), and finding combinations → the attack they enable, citing the real finding IDs that imply it. The LLM only narrates; invented CVE ids are stripped. Each hypothesis persists as a `source_tool="correlation"` HYPOTHESIS and surfaces in its own section of `/report`. Also runs as a step inside `/orchestrate` |

### Attack surface (spec `attack_surfaces` table)
| Endpoint | Method | Purpose |
|---|---|---|
| `/attack-surfaces?target=<url>&ports=<csv>` | POST | Build the target's asset/surface map and persist a snapshot |
| `/attack-surfaces?target=<url>` | GET | List persisted surface snapshots (newest first) |

### Attack chains
| Endpoint | Method | Purpose |
|---|---|---|
| `/chains/generate?target=<url>` | POST | Plan a chain from this target's stored findings (LLM, capability-matrix-grounded) and persist it |
| `/chains` | GET | List persisted chains (newest first) with step counts |
| `/chains/{chain_id}` | GET | Full chain: metadata, ordered steps, raw YAML |
| `/chains/{chain_id}/steps/{n}` | PATCH | Set a step's status; chain status rolls up automatically |
| `/chains/{chain_id}/execute` | POST | Auto-execute every step with a matching adapter (scope re-checked per step), capture evidence, verify against `success_criteria` |
| `/chains/{chain_id}/replan` | POST | Re-plan remaining steps after a failure, given which steps failed |
| `/chains/{chain_id}/graph` | GET | NetworkX dependency graph of the chain's steps, Cytoscape-ready (nodes/edges/topological order) |
| `/chains/{chain_id}/poc` | POST | Generate a Markdown PoC write-up from the chain's steps, stored in `poc_scripts`; response includes a structural `validation` verdict |
| `/chains/{chain_id}/poc/validate` | POST | Structurally validate the latest stored PoC (reproducibility checks — `validate_poc`), not an execution |
| `/chains/{chain_id}/hypothesis` | GET | The chain as the spec's **hallucination-control envelope** (§5.4): `ai_hypothesis` / `confidence` / `evidence_ids[]` / `validation_required` / `suggested_chain` |
| `/assets/chain?target=<url>` | POST | Build asset map then plan a chain from it |

### Authorization testing
| Endpoint | Method | Purpose |
|---|---|---|
| `/authz/idor-test` | POST | Replay one request as owner vs attacker identity; flags IDOR/BOLA (access-control bug scanners miss). Confirmed hits auto-log as findings. |

### Evidence, PoC & bypass intelligence
| Endpoint | Method | Purpose |
|---|---|---|
| `/evidence?chain_id=<id>` or `?target=<url>` | GET | List captured evidence (SHA-256 hashed) for a chain/target |
| `/poc/{poc_id}` | GET | Retrieve a generated PoC (`&format=json` for structured) |
| `/bypass/suggest?category=<sqli\|xss\|...>&detail=<text>` | POST | WAF/filter bypass technique suggestions (`suggest_bypass_technique`) |

### Firewall / WAF Bypass Intelligence (spec Module 6)
| Endpoint | Method | Purpose |
|---|---|---|
| `/firewall/detect?target=<url>` | POST | `detect_protection` — passive signals + one benign canary decide whether a WAF/CDN fronts the target and name it if its fingerprint is known (the custom firewall parser) |
| `/firewall/test-boundary?target=<url>&param=<name>` | POST | `test_protection_boundary` — send benign detection probes and report which are blocked vs. pass through (observational; no exploitation) |
| `/firewall/adaptive-boundary?target=<url>&param=<name>&categories=<csv>` | POST | **Semi-automated WAF-bypass test**: for each blocked probe, try a broad evasion set and report which slip past the WAF filter. Encodings/mutations incl. inline + MySQL versioned comments, mixed/full-width case, tab/newline/nbsp whitespace, URL/double/triple-encode, logical-operator swap, overlong-UTF8 & IIS-unicode slash, null-byte, `${IFS}`/brace-expansion, and alt XSS event-handler vectors. Non-destructive — `bypassed` means "not blocked by the WAF", **not** a confirmed vuln |
| `/firewall/parser-differential?target=<url>&param=<name>` | POST | **Rule-logic-gap detection** (WAF vs backend disagreement): HTTP Parameter Pollution (probe first vs last), method-override headers (`X-HTTP-Method-Override` / `X-Original-URL`), and the WAF's inspection **size cutoff** (payload buried behind benign padding). ~9 GET probes; reports HYPOTHESES to validate. **No** request smuggling and **no** origin-bypass (deliberately excluded) |
| `/firewall/rate-limit-test?target=<url>&budget=30&burst=10` | POST | **Rate-limit robustness test** (OWASP API4:2023): trips the limit, then checks whether it is bypassable by presenting as a different client — spoofed `X-Forwarded-For` / `X-Real-IP` / `True-Client-IP` / `CF-Connecting-IP` / `Forwarded` (+ first/last-IP chain quirks) and a per-URL cache-buster. Reports `BYPASSABLE` only when a forged-client request succeeds while a clean **control** is still blocked (no time-window false positives). **Hard-capped** at `budget` requests (max 60); **aborts** if the source IP is already edge-banned. A detection finding for human validation — not an evasion engine, and it does not lift a WAF IP-ban |

### RAG payload repository
| Endpoint | Method | Purpose |
|---|---|---|
| `/rag/payloads/query?q=<text>&category=<cls>&n=5` | POST | Retrieve relevant attack payloads (ChromaDB, offline embedding) |
| `/rag/payloads?text=<payload>&category=<cls>` | POST | Add a payload to the repository |

### Multi-agent orchestration
| Endpoint | Method | Purpose |
|---|---|---|
| `/orchestrate?target=<url>` | POST | Run the full 7-agent roster (Recon → VulnAnalysis → **Correlation** → ChainPlanner → Bypass → **PoC** → Report) against stored data for a target; persists any new chain, its PoC, and grounded correlation hypotheses. The Correlation step is non-fatal — if the live CVE lookup is unreachable it degrades to SKIPPED rather than failing the engagement |

### Engagement / project management (spec Module 1)
| Endpoint | Method | Purpose |
|---|---|---|
| `/projects` | POST / GET | Create / list engagement projects |
| `/projects/{id}/scope` | POST / GET | Add / list DB-backed scope assets for a project |
| `/projects/{id}/authorize` | POST | Record an authorization attestation for a project |
| `/tool-executions` | GET | Audit log of tool runs (tool, target, status, duration, finding count) |

### Reporting
| Endpoint | Method | Purpose |
|---|---|---|
| `/report?target=<url>` | GET | Markdown (default), `&format=json`, or `&format=sarif` (SARIF 2.1.0 for CI/security tooling) report: findings + **correlation (grounded, CVE-backed attack paths)** + chains + evidence + audit trail for a target. Correlation hypotheses are kept out of the raw-finding counts (they reference findings already counted) and shown in their own section; in SARIF they carry `properties.kind = "correlation"` with the real CVE ids and related finding ids |

**Chain status roll-up:** a step is `PENDING → VALIDATED / REJECTED / FAILED`. When
every step is `VALIDATED` the chain becomes `VALIDATED`; if any step is `FAILED`
the chain becomes `FAILED`; otherwise it stays `HYPOTHESIS`.

**Full pipeline (sandboxed tools):** `/scan/nuclei|nikto|sqlmap` → OWASP-mapped
`candidate_findings` → `POST /chains/generate` → `attack_chains` + `chain_steps`
→ inspect with `GET /chains/{id}` → validate steps with `PATCH`.

## Spec coverage (vs. the original "AI Attack Chain Orchestrator — Full Documentation")

| Spec area | Status |
|---|---|
| **Module 1 — Scope & Authorization Enforcer** | ✅ `ScopeGuard` + `RateLimiter` + `ScanWindowGuard` on every route; signed snapshots; DB-backed `projects` / `scope_assets` / `authorizations` |
| **Module 2 — Reconnaissance Engine** | ✅ Nmap, httpx, Subfinder, Katana, **WhatWeb**, **Masscan** (6/6 tools) → persisted `attack_surfaces` map |
| **Module 3 — Vulnerability Discovery** | ✅ ZAP, Nuclei, Nikto, testssl.sh, SQLMap (detection), **Schemathesis**, **Nmap NSE**, BOLA/IDOR validator; OWASP Web Top 10 2021 + API Top 10 2023 classifiers |
| **Module 4 — Attack Chain Planner** | ✅ LLM planner grounded in the MITRE capability matrix; NetworkX `build_attack_graph`; `replan_chain`; YAML output |
| **Module 5 — Exploit Executor & Validator** | ✅ `execute_step` / `capture_evidence` (SHA-256) / `validate_success` / `update_chain_status`; per-step scope re-check + timeout |
| **Module 6 — Firewall/WAF Bypass Intelligence** | ✅ **wafw00f** fingerprinting (150+ WAFs) + builtin detector; `test_protection_boundary`; **adaptive bypass test** (evasion encodings); `suggest_bypass_technique`; SQLi WAF-bypass via sqlmap `--tamper`; XSS WAF-evasion via XSStrike |
| **Module 7 — PoC Generator** | ✅ `generate_poc` / `validate_poc` / `store_poc` (`poc_scripts`) |
| **Module 8 — Report Generator** | ✅ Markdown + JSON + SARIF 2.1.0 |
| **§5.1 Multi-agent** | ✅ 7 agents: Recon, VulnAnalysis, Correlation, ChainPlanner, Bypass, PoC, Report |
| **§5.2 Capability matrix** | ✅ MITRE 3-tier, injected into planner prompts |
| **§5.3 RAG payload repository** | ✅ ChromaDB, offline embedding |
| **§5.4 Hallucination control** | ✅ `GET /chains/{id}/hypothesis` emits the exact `ai_hypothesis` / `confidence` / `evidence_ids[]` / `validation_required` / `suggested_chain` contract |
| **§6 Database schema** | ✅ all spec tables incl. `attack_surfaces`, `validated_findings`, `evidence`, `poc_scripts`, `tool_executions`, `audit_logs` |

Exploitation-tier tools are wired in **detection mode only** — the platform's contract is that
the AI proposes a `HYPOTHESIS` for a human to validate, never auto-weaponizes. SQLMap runs
detection-only (optionally with WAF-bypass `--tamper`); **XSStrike** confirms reflected XSS and
reports the WAF-evading vector but stops there. Fully-automated exploitation (SQLMap `--dump`/
`--os-shell`, Metasploit auto-exploitation, Commix OS-command execution) remains **out of scope**.

*Environment notes:* `whatweb`'s packaged binary on this host is incomplete, so `/scan/whatweb`
transparently falls back to a built-in HTTP fingerprinter (`engine: "builtin"`). `masscan` needs
`CAP_NET_RAW` (`sudo setcap cap_net_raw,cap_net_admin+eip $(command -v masscan)`) to actually
sweep; without it the route returns a clear privilege error instead of failing.

## Pipeline Flow
1. `POST /scan/zap/full` triggers a background task
2. ZAP spider crawls the target (timeout: 600s)
3. ZAP active scan tests found endpoints (timeout: 3600s)
4. Raw findings are deduplicated and filtered by severity (`finding_correlator.py`)
5. Deduplicated findings saved to Postgres as `CandidateFinding` rows
6. High/Medium findings sent to Groq, which returns a suggested multi-step attack chain
7. Result (findings + chain) cached in-memory, retrievable via `/scan/zap/{scan_id}`

## Known Operational Gotchas
1. **Never restart uvicorn while a ZAP scan is in progress.** ZAP keeps running independently; orphaned scans pile up and slow down/stall future scans. If this happens, reset ZAP with:
   ```bash
   curl -s "http://localhost:8090/JSON/core/action/newSession/?name=&overwrite=true"
   ```
2. There is a single entrypoint: the root `main.py` (`uvicorn main:app`). The old stale `app/main.py` duplicate has been removed — do not recreate it.
3. All blocking calls inside async endpoints/background tasks must use `await asyncio.to_thread(...)`.
4. New SQLAlchemy model fields require manual `DROP TABLE` + recreate (no auto-migration).
5. Always `python3 -m py_compile <file>.py` after manual edits before restarting.
6. Server restart: `pkill -f uvicorn; sleep 2; uvicorn main:app --host 0.0.0.0 --port 8000 --reload`

## Manual Validation (Juice Shop)
As a real-world validation of the AI-suggested chain, the following was manually confirmed:
- **Finding #9** (CSP Header Not Set) — validated via curl, no CSP header on `/` and `/sitemap.xml`
- **Finding #15** (Directory Listing Enabled) — discovered via `robots.txt` → `/ftp` directory listing exposing sensitive files (a known Juice Shop CTF challenge area, not introduced by this tool)

Further manual exploitation (KDBX credential recovery, XSS, session hijacking, IDOR) was intentionally **not pursued further** — out of scope for this project; can be revisited in a future live-environment testing exercise.

## Security Note
Rotate the Groq API key in `.env` before sharing this project or its logs, since it was exposed in a terminal screenshot during development.
