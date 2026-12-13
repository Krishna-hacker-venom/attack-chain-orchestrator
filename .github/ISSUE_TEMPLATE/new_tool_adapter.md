---
name: New tool adapter
about: Propose wrapping another security scanner
title: "[Adapter] <tool name>"
labels: enhancement, good first issue
---

**Tool**
Name, homepage, and (if containerized) the Docker image `org/tool:tag`.

**What it detects**
e.g. XSS, SQLi, misconfig, open ports, TLS issues…

**Output format**
JSON / XML / text — link the docs or paste a small sample of its output so the pure parser
can be written and tested from a saved sample.

**Rate limiting**
Which CLI flags cap request rate / concurrency? (These will live in
`app/core/engagement.py` as `<tool>_flags()`.)

**Checklist** (see CONTRIBUTING.md → "Adding a tool adapter")
- [ ] `app/tools/<tool>_adapter.py` with a pure parser
- [ ] `<tool>_flags()` in `app/core/engagement.py` + rate-cap test
- [ ] Endpoint / router wiring in `main.py`, gated by scan mode
- [ ] `test_<tool>.py`
- [ ] README scanner list updated
