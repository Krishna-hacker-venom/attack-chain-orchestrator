# AI Attack Chain Orchestrator

An automated pentesting pipeline that scans a target with OWASP ZAP, correlates and deduplicates findings, and uses an LLM (Groq) to generate a suggested attack chain.

## Status: WORKING END-TO-END ✅
Verified: ZAP scan → dedup → DB save → Groq AI chain generation, all successful.

## Architecture
- **FastAPI** backend (`main.py`) — orchestrates the pipeline via REST endpoints
- **OWASP ZAP** (port 8090) — spider + active scan engine
- **PostgreSQL** — stores candidate findings
- **Groq API** (`openai/gpt-oss-20b`) — generates attack chain suggestions from findings
- **Target**: OWASP Juice Shop (localhost:3000, Docker) — authorized educational target only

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

## Engagement Profile (authorized programs only)
`ScopeGuard` confines every tool to an explicit allow-list. For an authorized
engagement (e.g. a bug-bounty program you are enrolled in), set in `.env`:
```bash
ENGAGEMENT_SCOPE=app.example.com        # in-scope host(s)/CIDR(s), comma-separated
ENGAGEMENT_RPS=5                        # request-rate cap the program requires
ENGAGEMENT_HEADER=X-Program: your-user  # identification header required by the program
```
These propagate to the scanners automatically: `nuclei`/`httpx` get `-rate-limit`
+ `-H`, `sqlmap` gets `--headers` + an equivalent `--delay`. Wildcard subdomains
are **not** implied — list each in-scope host explicitly. `GET /health` echoes the
active profile. **You** run scans against your authorized scope; respect the
program's scope and rules at all times.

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
| `/scan/sqlmap?target=<url>` | POST | SQLMap detection-only, `--level=1 --risk=1` (sandboxed) |
| `/scan/testssl?target=<host>` | POST | testssl.sh TLS/SSL scan (sandboxed); findings map to OWASP A02 |

### Findings
| Endpoint | Method | Purpose |
|---|---|---|
| `/candidate-findings` | GET | List all findings in DB |
| `/candidate-findings/{id}/validate` | PATCH | Mark a finding VALIDATED/REJECTED |
| `/candidate-findings/manual` | POST | Log a manually-discovered finding |

| `/scan/katana?target=<url>&depth=2` | POST | Katana crawler (sandboxed); discovers endpoints for recon |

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
| `/chains/{chain_id}/poc` | POST | Generate a Markdown PoC write-up from the chain's steps, stored in `poc_scripts` |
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
| `/bypass/suggest?category=<sqli\|xss\|...>&detail=<text>` | POST | WAF/filter bypass technique suggestions |

### RAG payload repository
| Endpoint | Method | Purpose |
|---|---|---|
| `/rag/payloads/query?q=<text>&category=<cls>&n=5` | POST | Retrieve relevant attack payloads (ChromaDB, offline embedding) |
| `/rag/payloads?text=<payload>&category=<cls>` | POST | Add a payload to the repository |

### Multi-agent orchestration
| Endpoint | Method | Purpose |
|---|---|---|
| `/orchestrate?target=<url>` | POST | Run the full agent roster (Recon → VulnAnalysis → ChainPlanner → Bypass → Report) against stored data for a target and persist any new chain |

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
| `/report?target=<url>` | GET | Markdown (default), `&format=json`, or `&format=sarif` (SARIF 2.1.0 for CI/security tooling) report: findings + chains + evidence + audit trail for a target |

**Chain status roll-up:** a step is `PENDING → VALIDATED / REJECTED / FAILED`. When
every step is `VALIDATED` the chain becomes `VALIDATED`; if any step is `FAILED`
the chain becomes `FAILED`; otherwise it stays `HYPOTHESIS`.

**Full pipeline (sandboxed tools):** `/scan/nuclei|nikto|sqlmap` → OWASP-mapped
`candidate_findings` → `POST /chains/generate` → `attack_chains` + `chain_steps`
→ inspect with `GET /chains/{id}` → validate steps with `PATCH`.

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
2. Only one `main.py` should exist (root, not `app/main.py`) — `uvicorn main:app` loads the root file.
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
