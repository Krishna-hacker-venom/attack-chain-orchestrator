"""
Metasploit adapter tests — hermetic (no Docker, no network, no msfconsole).

Locks the pure pipeline that turns planned/discovered services into verified or
(when armed) exploited results:
  * suggest_modules       — service/port -> conservative candidate modules
  * build_msf_command     — batched `-x` string with per-step markers + sanitisation
  * parse_check/exploit   — msfconsole output -> verdicts (real wording captured live)
  * parse_batch_output    — marker segmentation + per-step attribution
  * the DOUBLE-ARMING gate — a payload fires only when scan_mode==exploit AND
                             MSF_AUTO_EXPLOIT; verification mode never fires one
  * the scope invariant   — an out-of-scope host is dropped, never run
"""

import pytest

from app.core.scope_guard import ScopeGuard
from app.core.config import settings
from app.core import engagement as eng
from app.tools import metasploit_adapter as msf
from app.tools.metasploit_adapter import (
    MetasploitAdapter, suggest_modules, build_msf_command,
    parse_check, parse_exploit, parse_aux, parse_batch_output,
    VULNERABLE, SAFE, UNKNOWN, DETECTED, UNSUPPORTED,
    SESSION_OPENED, NO_SESSION, ABORTED,
)


# --------------------------- suggest_modules ------------------------------ #

def test_suggest_modules_by_service_name():
    mods = suggest_modules("smb", 445)
    names = [m["module"] for m in mods]
    assert "exploit/windows/smb/ms17_010_eternalblue" in names
    assert any(m["kind"] == "aux" for m in mods)


def test_suggest_modules_by_port_fallback():
    mods = suggest_modules(None, 22)          # unknown service name, known port
    assert mods and mods[0]["module"].startswith("auxiliary/scanner/ssh/")


def test_suggest_modules_leading_token_split():
    # "ssl/https" -> leading token isn't a key, but "http" variants resolve via port.
    assert suggest_modules("ftp-data", 21)     # leading token 'ftp' matches
    assert suggest_modules("unknownsvc", 9999) == []


# --------------------------- build_msf_command ---------------------------- #

def test_build_command_markers_and_options():
    built = build_msf_command(
        [{"module": "auxiliary/scanner/ftp/ftp_version", "rhost": "10.0.0.5",
          "rport": 21, "options": {"VERBOSE": "true"}, "action": "run"}],
        setg_lines=["setg THREADS 1"])
    cmd = built["command"]
    assert cmd.startswith("setg THREADS 1; ")      # global pacing first
    assert "setg MSFSTEP_0 go" in cmd              # per-step marker
    assert "use auxiliary/scanner/ftp/ftp_version" in cmd
    assert "set RHOSTS 10.0.0.5" in cmd and "set RPORT 21" in cmd
    assert "set VERBOSE true" in cmd and cmd.endswith("; exit")
    assert "; run" in cmd                          # aux -> run
    assert len(built["steps"]) == 1


def test_build_command_exploit_keeps_autocheck_and_backgrounds():
    built = build_msf_command(
        [{"module": "exploit/windows/smb/ms17_010_eternalblue", "rhost": "10.0.0.5",
          "action": "exploit", "payload": "windows/x64/meterpreter/reverse_tcp",
          "lhost": "10.0.0.1", "lport": 4444}],
        setg_lines=[])
    cmd = built["command"]
    assert "set AutoCheck true" in cmd and "set ForceExploit false" in cmd
    assert "set PAYLOAD windows/x64/meterpreter/reverse_tcp" in cmd
    assert "set LHOST 10.0.0.1" in cmd and "set LPORT 4444" in cmd
    assert "exploit -z" in cmd                      # backgrounded, non-interactive


def test_build_command_drops_unsafe_module_and_injection():
    # ';' in a value would break out of the msfconsole command stream -> must be rejected,
    # and a module name with illegal chars must be dropped entirely.
    built = build_msf_command(
        [{"module": "exploit/evil; sessions -K", "rhost": "10.0.0.5", "action": "check"},
         {"module": "auxiliary/scanner/ssh/ssh_version", "rhost": "10.0.0.5",
          "options": {"USER": "a; drop", "RPORT": "22"}, "action": "run"}],
        setg_lines=[])
    cmd = built["command"]
    assert "evil" not in cmd                         # unsafe module dropped
    assert "sessions -K" not in cmd
    assert "drop" not in cmd                          # unsafe option value dropped
    assert "set RPORT 22" in cmd                      # safe option kept
    assert len(built["steps"]) == 1                   # only the ssh module survived
    # markers are re-indexed to the kept steps, so the parser stays aligned.
    assert "setg MSFSTEP_0 go" in cmd and "MSFSTEP_1" not in cmd


# --------------------------- parse_check ---------------------------------- #

@pytest.mark.parametrize("text,expected", [
    ("[+] 10.0.0.5:445 - The target is vulnerable.", VULNERABLE),
    ("[+] 10.0.0.5 - The target appears to be vulnerable.", VULNERABLE),
    # real wording captured from a live msfconsole run against a patched/No-match host:
    ("[*] 127.0.0.1:8137 - The target is not exploitable. The target appears to be patched", SAFE),
    ("[*] 10.0.0.5 - Cannot reliably check exploitability.", UNKNOWN),
    ("[-] This module does not support check.", UNSUPPORTED),
    ("[*] 10.0.0.5 - The service is running, but could not be validated.", DETECTED),
])
def test_parse_check_verdicts(text, expected):
    assert parse_check(text)["verdict"] == expected


# --------------------------- parse_exploit -------------------------------- #

def test_parse_exploit_session_opened():
    out = parse_exploit("[*] Meterpreter session 3 opened (10.0.0.1:4444 -> 10.0.0.5:4917)")
    assert out["verdict"] == SESSION_OPENED and out["session"] == "3"


def test_parse_exploit_no_session_and_aborted():
    assert parse_exploit("[*] Exploit completed, but no session was created.")["verdict"] == NO_SESSION
    assert parse_exploit("[-] Exploit aborted due to failure: not-vulnerable: patched")["verdict"] == ABORTED
    # AutoCheck refusing to fire is reported honestly as "no session", not a crash.
    assert parse_exploit("[*] The target is not exploitable.")["verdict"] == NO_SESSION


def test_parse_aux_scanner_output():
    # smb_ms17_010 aux scanner announces a vuln without CheckCode wording.
    assert parse_aux("[+] 10.0.0.5:445 - Host is likely VULNERABLE to MS17-010! - Windows 7")["verdict"] == VULNERABLE
    # a plain service-identification hit is DETECTED (recon), not a vuln.
    assert parse_aux("[+] 10.0.0.5:80 Apache/2.4.1\n[*] Auxiliary module execution completed")["verdict"] == DETECTED
    # nothing notable -> UNKNOWN (never a false VULNERABLE).
    assert parse_aux("[*] Scanned 1 of 1 hosts (100% complete)")["verdict"] in (UNKNOWN, DETECTED)


# --------------------------- parse_batch_output --------------------------- #

def test_batch_segmentation_attributes_output_per_step():
    steps = [
        {"module": "auxiliary/scanner/http/http_version", "rhost": "10.0.0.5",
         "rport": 80, "action": "run", "kind": "aux"},
        {"module": "exploit/windows/smb/ms17_010_eternalblue", "rhost": "10.0.0.5",
         "action": "exploit", "kind": "exploit"},
    ]
    stdout = "\n".join([
        "[*] startup noise before any marker",
        "MSFSTEP_0 => go",
        "[+] 10.0.0.5:80 Apache/2.4.1",
        "[*] Auxiliary module execution completed",
        "MSFSTEP_1 => go",
        "[+] 10.0.0.5:445 - The target is vulnerable.",
        "[*] Meterpreter session 1 opened (x -> y)",
    ])
    results = parse_batch_output(stdout, steps)
    assert len(results) == 2
    assert results[0]["module"].endswith("http_version") and results[0]["action"] == "run"
    assert results[0]["verdict"] == DETECTED              # aux-parsed via its [+] hit
    assert results[1]["action"] == "exploit"
    assert results[1]["verdict"] == SESSION_OPENED          # exploit-parsed, not check-parsed
    assert results[1]["session"] == "1"


# --------------------------- arming gate ---------------------------------- #

def test_auto_exploit_arming_controls_whether_payloads_fire(monkeypatch):
    """arm=False -> exploit modules run `check` (verify), aux run `run`; nothing fires.
       arm=True  -> exploit modules run `exploit`. Captured without touching Docker."""
    captured = {}

    def fake_run_steps(self, steps, timeout=0):
        captured["steps"] = steps
        return {"ok": True, "results": [], "dropped": []}

    monkeypatch.setattr(MetasploitAdapter, "run_steps", fake_run_steps)
    adapter = MetasploitAdapter(ScopeGuard([]))     # unrestricted scope for the unit test
    services = [{"host": "10.0.0.5", "port": 445, "service": "smb"}]

    adapter.auto_exploit(services, arm=False)
    actions = {s["module"]: s["action"] for s in captured["steps"]}
    assert actions["exploit/windows/smb/ms17_010_eternalblue"] == "check"   # NOT fired
    assert actions["auxiliary/scanner/smb/smb_ms17_010"] == "run"

    adapter.auto_exploit(services, arm=True, lhost="10.0.0.1")
    actions = {s["module"]: s["action"] for s in captured["steps"]}
    assert actions["exploit/windows/smb/ms17_010_eternalblue"] == "exploit"  # fired
    assert actions["auxiliary/scanner/smb/smb_ms17_010"] == "run"


def test_api_double_arming_requires_both_flags(monkeypatch):
    """main._exploit_armed() must be true ONLY when scan_mode=='exploit' AND
    MSF_AUTO_EXPLOIT=true — the API's safety contract for firing a payload."""
    import main
    for scan_mode, auto, expected in [
        ("active", True, False), ("exploit", False, False),
        ("active", False, False), ("exploit", True, True),
    ]:
        monkeypatch.setattr(settings, "scan_mode", scan_mode)
        monkeypatch.setattr(settings, "msf_auto_exploit", auto)
        assert main._exploit_armed() is expected, (scan_mode, auto)


# --------------------------- scope invariant ------------------------------ #

def test_out_of_scope_host_is_dropped_never_run():
    adapter = MetasploitAdapter(ScopeGuard(["10.0.0.0/24"]))   # confined scope
    out = adapter.run_steps([{"module": "auxiliary/scanner/ssh/ssh_version",
                              "rhost": "8.8.8.8", "action": "run"}])
    assert out["ok"] is False
    assert out["dropped"] and out["dropped"][0]["rhost"] == "8.8.8.8"
    assert out["results"] == []        # nothing ran -> Docker was never invoked


def test_setg_propagates_user_agent_header(monkeypatch):
    monkeypatch.setattr(settings, "engagement_rps", 5)
    monkeypatch.setattr(settings, "engagement_header", "User-Agent: acme-scanner")
    lines = eng.metasploit_setg_lines()
    assert "setg THREADS 1" in lines
    assert "setg UserAgent acme-scanner" in lines
