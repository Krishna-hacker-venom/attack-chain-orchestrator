"""
app/core/env_writer.py

One tiny, shared helper to upsert KEY=VALUE lines in a .env file, preserving every
other line (secrets, DB/LLM config, comments). Used by POST /engagement/configure
(and mirrors what new-target.sh does from the shell) so there is ONE implementation
of "write engagement settings to .env".
"""

import re
import pathlib


def upsert_env(path: str, pairs: dict) -> int:
    """Set each KEY=VALUE in `pairs` in the .env at `path`: replace the line if the
    key exists, else append it. Values are written verbatim (no quoting). Returns the
    number of keys written. Everything else in the file is left untouched."""
    p = pathlib.Path(path)
    text = p.read_text() if p.exists() else ""
    n = 0
    for k, v in pairs.items():
        pat = re.compile(r'(?m)^' + re.escape(str(k)) + r'=.*$')
        repl = f"{k}={v}"
        if pat.search(text):
            text = pat.sub(lambda m, r=repl: r, text)   # lambda avoids backref escaping
        else:
            text = (text.rstrip("\n") + "\n" + repl + "\n") if text else (repl + "\n")
        n += 1
    p.write_text(text)
    return n
