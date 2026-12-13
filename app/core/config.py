from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    # Sensible dev default so a fresh clone starts after `./setup.sh` + Postgres.
    database_url: str = "postgresql+asyncpg://chainuser:root@localhost:5432/attackchain"
    # Left blank on purpose: auto-generated & persisted on first run (see below), so a
    # new user never has to invent one — they only add an API key.
    secret_key: str = ""

    # Sirf naam likhein, key nahi
    groq_api_key: str = ""

    # LLM provider (OpenAI-compatible). .env mein set karo:
    #   LLM_API_KEY, LLM_BASE_URL, LLM_MODEL
    # Khaali chhodne par groq_api_key aur Groq defaults fallback ban jaate hain.
    llm_api_key: str = ""
    llm_base_url: str = "https://api.groq.com/openai/v1"
    llm_model: str = "openai/gpt-oss-20b"

    # Data-egress boundary for the LLM planner. Findings (open ports, discovered
    # endpoints, vuln hypotheses) are sent to the configured LLM to plan the chain.
    # The default provider (Groq) is THIRD-PARTY — that data leaves this machine.
    # Set ALLOW_EXTERNAL_LLM=false to forbid any non-local LLM_BASE_URL: the planner
    # then refuses to start unless LLM_BASE_URL points at localhost/a private host
    # (e.g. a self-hosted model), so findings never leave the box.
    allow_external_llm: bool = True

    # ZAP adapter ke liye
    zap_base_url: str = "http://localhost:8090"
    zap_api_key: str = ""

    # --- Engagement profile (authorized testing scope + program rules) ---
    # ScopeGuard inhi hosts/CIDRs tak execution limit karta hai. Default: KHAALI =
    # UNRESTRICTED (har target allowed) — programs jahan kuch bhi out-of-scope nahi
    # hota, wahaan scope configure karne ki zaroorat nahi. Confine karne ke liye .env
    # mein set karo, e.g.:
    #   ENGAGEMENT_SCOPE=app.aikido.dev
    #   ENGAGEMENT_RPS=5
    #   ENGAGEMENT_HEADER=X-Intigriti: your-username
    # Short human label for the current engagement/target (shown in /health; purely
    # descriptive). Set by ./new-target.sh. Optional.
    engagement_name: str = ""
    engagement_scope: str = ""
    # Primary target URL the engage flow and API default to. OPTIONAL —
    # if blank it is derived from the first ENGAGEMENT_SCOPE entry (bare host ->
    # https://host). Set it when the host needs a specific scheme/port/path, e.g.
    #   ENGAGEMENT_TARGET=http://localhost:3000   (local Juice Shop lab)
    #   ENGAGEMENT_TARGET=https://www.example.com
    # Its host must also be in ENGAGEMENT_SCOPE, or scans against it are 403'd.
    engagement_target: str = ""
    engagement_rps: int = 0            # 0 = no explicit cap (local lab); program ke liye e.g. 5
    engagement_header: str = ""        # "Name: value" — har outbound scan request par bheja jayega
    # Authenticated scanning: ek session/auth header line jo har outbound scan
    # request par attach hota hai, taaki scanners logged-in user ki tarah test karein.
    # Format "Name: value", e.g.:
    #   ENGAGEMENT_AUTH=Cookie: session=eyJ...; token=abc
    #   ENGAGEMENT_AUTH=Authorization: Bearer eyJ...
    # Khaali = unauthenticated scanning (default). Secret hai — .env mein hi rakho,
    # commit mat karo; /health sirf iski presence (true/false) dikhata hai, value nahi.
    engagement_auth: str = ""

    # --- SAST (source-code / static analysis) scope ---
    # SAST (semgrep/codeql) reads LOCAL source code, so it is confined to a
    # filesystem allow-list (the analog of ENGAGEMENT_SCOPE for hosts) — it cannot be
    # pointed at /etc, ~/.ssh, or escape via `..`/symlinks. Comma-separated absolute
    # dirs; empty => defaults to this project's root. e.g.:
    #   SAST_ALLOWED_ROOTS=/home/ubuntu/attack-chain-orchestrator,/home/ubuntu/some-repo
    sast_allowed_roots: str = ""

    # Correlation engine CVE grounding: live NVD/OSV lookups by GENERIC tech token only
    # (never the target). Set false in an offline environment — the correlation engine
    # then still forms hypotheses, just without real CVE references.
    cve_lookup_enabled: bool = True

    # --- Safety controls ---
    # SAFE_MODE on (default) => active/intrusive tools (ZAP active scan, nuclei,
    # nikto, sqlmap, xsstrike, masscan, nmap, NSE, IDOR, chain-execute, WAF
    # boundary/adaptive probes) are BLOCKED with 403. Sirf passive recon +
    # detection + reporting chalte hain. Active testing ke liye SAFE_MODE=false
    # karo — AUR pehle confirm karo ke program automated active scanning allow karta hai.
    safe_mode: bool = True
    # SCAN_MODE agar set ho to SAFE_MODE ko override karta hai. Values:
    #   "safe"   -> sirf passive recon + detection + reporting (active blocked)
    #   "waf"    -> passive + SIRF WAF-testing (detect / test-boundary /
    #               adaptive-boundary). Baaki active scanners (nuclei, sqlmap,
    #               xsstrike, zap, nikto, nmap, masscan, idor, execute) BLOCKED.
    #               Use this when your authorization is "WAF testing only".
    #   "active" -> sab active tools allowed (full engagement) — par exploit payloads
    #               ABHI bhi nahi chalte (Metasploit sirf `check`, koi session nahi).
    #   "exploit" -> active + WEAPONIZED auto-exploitation (Metasploit exploit modules
    #               actually fire). Sabse intrusive tier. Isko bhi `MSF_AUTO_EXPLOIT=true`
    #               chahiye — do-step arming, taaki galti se exploit na chale.
    # Khaali chhodo to SAFE_MODE se derive: true->safe, false->active.
    scan_mode: str = ""
    # --- Auto-exploitation arming (Metasploit) ---
    # Metasploit auto-exploitation is DOUBLE-GATED so weaponized payloads never fire by
    # accident: it requires BOTH scan_mode="exploit" AND this flag true. With exploit
    # mode but this flag false (the default), Metasploit steps run `check` only — they
    # verify whether a target is exploitable and report it as a HYPOTHESIS, but never
    # launch a payload or open a session. Flip this to true ONLY when your engagement
    # authorization explicitly covers active exploitation of the in-scope hosts: a fired
    # exploit can crash the target service. Scope confinement + the rate cap still apply.
    msf_auto_exploit: bool = False
    # Agar set ho, har request ko `X-API-Token: <value>` header chahiye (API ko
    # protect karta hai). Khaali = no auth (sirf local lab ke liye theek).
    api_token: str = ""

    class Config:
        env_file = ".env"
        extra = "ignore"   # .env mein extra fields (jo Settings mein declare nahi) ignore karo

settings = Settings()


def _ensure_secret_key() -> None:
    """Auto-generate a persistent SECRET_KEY on first run if none was supplied, so a
    fresh clone works after the user only adds an API key. It is written back to .env
    (which is gitignored) because SECRET_KEY HMAC-signs scope snapshots and must stay
    stable across restarts — a per-run key would invalidate previously signed scopes.
    If .env can't be written, the in-memory key still works for this process."""
    if settings.secret_key:
        return
    import secrets as _secrets, re as _re
    from pathlib import Path as _Path
    key = _secrets.token_urlsafe(48)
    settings.secret_key = key
    try:
        env_path = _Path(__file__).resolve().parents[2] / ".env"
        if env_path.exists():
            txt = env_path.read_text()
            if _re.search(r"(?m)^SECRET_KEY=", txt):
                txt = _re.sub(r"(?m)^SECRET_KEY=.*$", f"SECRET_KEY={key}", txt)
            else:
                txt = txt.rstrip("\n") + f"\nSECRET_KEY={key}\n"
            env_path.write_text(txt)
        else:
            env_path.write_text(f"SECRET_KEY={key}\n")
    except Exception:
        pass


_ensure_secret_key()