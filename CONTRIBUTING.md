# Contributing to AI Attack Chain Orchestrator

First off — thank you for considering a contribution! 🙏 This project turns a noisy pile of
security-scanner output into a small, **evidence-backed**, validated picture of how a target
could actually be attacked. It's a great place to learn security tooling, async Python, and
LLM-grounding by building real features.

> **Responsible use.** This is an authorized-testing tool. Only ever point it at systems you
> own or have **explicit written permission** to test. Contributions must preserve the
> detection-only / **HYPOTHESIS** contract and the safety controls (scan modes, scope guard,
> rate caps, double-armed exploitation). PRs that weaponize behaviour by default will be declined.

---

## Ways to contribute

- 🧩 **New tool adapters** — wrap another scanner (see [Adding a tool adapter](#adding-a-tool-adapter)).
- 🧠 **Correlation / CVE grounding** — improve how findings map to real CVEs (NVD/OSV).
- ✅ **More OWASP Top 10 checks** and better validation logic.
- 📊 **Reports & output** — Markdown/SARIF/CSV formats, dashboards.
- 🧪 **Tests & docs** — the fastest way to get your first PR merged.
- 🐛 **Bug reports** — open an issue with repro steps.

Look for issues labelled **`good first issue`** and **`help wanted`** to get started.

---

## Local setup

```bash
# 1) Fork, then clone your fork
git clone https://github.com/<your-username>/attack-chain-orchestrator.git
cd attack-chain-orchestrator

# 2) Python env (3.11+, tested on 3.14)
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 3) Config
cp .env.example .env         # then fill in SECRET_KEY, DB URL, and (optional) an LLM key

# 4) PostgreSQL (local) — tables are auto-created on startup
#    createdb attackchain  (or use the DATABASE_URL in .env)

# 5) Run the API (binds to 127.0.0.1 only)
./run.sh                     # http://127.0.0.1:8000/docs
```

Optional, only for the features that use them:
- **OWASP ZAP 2.16+** — active web scanning (`ZAP_BASE_URL`, default `localhost:8090`).
- **Docker** — the sandboxed scanners (nuclei, nikto, sqlmap, dalfox, metasploit, …) run in containers.
- **An OpenAI-compatible LLM key** (Groq/OpenAI/OpenRouter/local Ollama) — only for the AI chain planner.

You can contribute to most pure logic (parsers, correlation, matching, reports) **without** any
of the above — the test suite is hermetic.

---

## Running the tests

```bash
pytest -q --ignore=test_pipeline.py --ignore=test_cve_lookup.py
```

- `test_pipeline.py` live-scans a local target **at collection time** — never run it in the full suite.
- `test_cve_lookup.py` hits the network (NVD/OSV) — skip it offline.
- Every PR should keep the hermetic suite green and **add a test** for new behaviour.

---

## Project layout

```
main.py                  FastAPI app: routes, auth middleware, pipeline wiring
app/core/                config, DB, engagement (rate caps/headers), scope guard,
                         docker sandbox, OWASP + capability matrices
app/models/              SQLAlchemy models (findings, chains, surface, audit, engagement)
app/services/            pipeline brains — validator, correlation, cve_lookup, fingerprint,
                         chain_planner, report_generator, finding_match, waf, …
app/tools/               one adapter per external scanner (*_adapter.py) + routers
*.sh                     operator scripts (run, full_run, new-target, reset-zap, findings-table)
test_*.py                hermetic tests (pure functions + stubbed I/O)
```

See the **README** for the full architecture and the request→report pipeline.

---

## Coding conventions

These keep the codebase testable and safe — please follow them:

1. **Pure, testable core.** Put parsing / scoring / matching logic in **module-level pure
   functions** (no network, no Docker) so they can be unit-tested from a saved sample. Adapters
   call those functions; they don't inline the logic.
2. **One source of truth for pacing.** Rate caps, identification/auth headers and inter-request
   delays come from `app/core/engagement.py` (e.g. `nuclei_flags()`, `dalfox_flags()`), **never**
   re-derived inside an adapter. Respect `ENGAGEMENT_RPS` everywhere.
3. **Fix at the source**, don't patch on top; **reuse**, don't duplicate.
4. **Safety by construction.** Honour `SCAN_MODE` / `SAFE_MODE` and the scope guard. Anything
   intrusive must be gated; anything weaponized must be double-armed (two independent flags).
5. **Lock the lesson with a test.** If you fix a bug, add a test that fails without your fix.

---

## Adding a tool adapter

The most common contribution. Copy the shape of an existing one
(e.g. `app/tools/dalfox_adapter.py` or `app/tools/nuclei_adapter.py`):

1. **`app/tools/<tool>_adapter.py`**
   - A module docstring stating what the tool does and the **detection-only** contract.
   - `IMAGE = "<org>/<tool>:<tag>"` if it runs in Docker.
   - **Pure** parser function(s) that turn the tool's raw output into our finding dicts
     (`name`, `risk`, `url`, `evidence`, …) — unit-testable without running the tool.
   - A class that runs the tool via `app.core.docker_sandbox.DockerSandbox`, takes a
     `ScopeGuard`, and pulls pacing/headers from `app.core.engagement`.
2. **Rate-cap flags** — add a `<tool>_flags()` helper in `app/core/engagement.py` and lock it
   in `test_engagement_rate_cap.py`.
3. **Expose it** — add an endpoint in `main.py` (or the relevant router in `app/tools/*_router.py`),
   gated by the correct scan mode (`_ACTIVE_EXACT`, etc.).
4. **Tests** — `test_<tool>.py` covering the pure parser against a saved sample, plus the flags.
5. **Docs** — add the tool to the README scanner list.

---

## Pull-request process

1. Create a branch off `master`: `git checkout -b feat/<short-name>`.
2. Keep PRs focused and small; one logical change each.
3. Run the hermetic suite and make sure it's green; add/adjust tests.
4. Write a clear PR description: what, why, and how you tested it.
5. Link any issue it closes (`Closes #123`).

A maintainer will review. Be patient and kind — reviews are a conversation. 💬

---

## Reporting bugs & requesting features

Open a GitHub issue using the templates in `.github/ISSUE_TEMPLATE/`. For bugs, include the
command you ran, the expected vs actual behaviour, and any relevant log output (redact targets
and secrets). For security-sensitive reports, please contact the maintainer privately rather
than opening a public issue.

Happy hacking — responsibly. 🛡️
