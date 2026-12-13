<!-- Thanks for contributing! Keep PRs focused — one logical change each. -->

## What & why
Briefly: what does this change, and why?

Closes #<!-- issue number, if any -->

## How I tested it
- [ ] Ran the hermetic suite: `pytest -q --ignore=test_pipeline.py --ignore=test_cve_lookup.py`
- [ ] Added / updated tests for the new behaviour
- Notes:

## Safety checklist (security tool — please confirm)
- [ ] Preserves the detection-only / **HYPOTHESIS** contract (no weaponization by default)
- [ ] Honours `SCAN_MODE` / `SAFE_MODE` and the scope guard
- [ ] Rate caps / headers come from `app/core/engagement.py` (not re-derived inline)
- [ ] Anything intrusive is correctly gated; anything weaponized is double-armed

## Anything reviewers should know
Trade-offs, follow-ups, screenshots, etc.
