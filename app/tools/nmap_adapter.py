import subprocess
import xml.etree.ElementTree as ET
from typing import List, Dict
from app.core.scope_guard import ScopeGuard

class NmapAdapter:
    def __init__(self, scope_guard: ScopeGuard):
        self.scope_guard = scope_guard
    
    def execute(self, target: str, ports: str = "22,80,443,8080") -> List[Dict]:
        self.scope_guard.validate_or_raise(target)
        cmd = ["nmap", "-sV", "-p", ports, "--open", "-oX", "-", target]
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=True)
        except subprocess.TimeoutExpired:
            return [{"error": "Scan timeout"}]
        except subprocess.CalledProcessError as e:
            return [{"error": f"Nmap failed: {e.stderr}"}]
        except FileNotFoundError:
            return [{"error": "Nmap not installed"}]
        
        return self._parse_xml(result.stdout, target)
    
    # Whitelisted NSE script categories/scripts. "safe" excludes intrusive/DoS
    # scripts; the named http-* scripts are read-only reconnaissance. We never
    # allow "exploit"/"dos"/"brute" categories from the API.
    _ALLOWED_NSE = {
        "safe", "default",
        "http-security-headers", "http-waf-detect", "http-waf-fingerprint",
        "http-methods", "http-enum", "http-headers", "ssl-enum-ciphers",
        "http-title", "http-server-header",
    }

    def execute_nse(self, target: str, scripts: str = "safe",
                    ports: str = "80,443,3000,8080") -> List[Dict]:
        """Run whitelisted NSE scripts against `target` and return script output
        as findings (spec Module 3: Nmap NSE; also feeds the firewall/WAF parser).
        `scripts` is a comma-separated list; anything not in _ALLOWED_NSE is dropped."""
        self.scope_guard.validate_or_raise(target)
        requested = [s.strip() for s in (scripts or "safe").split(",") if s.strip()]
        allowed = [s for s in requested if s in self._ALLOWED_NSE] or ["safe"]
        cmd = ["nmap", "-sV", "-p", ports, "--script", ",".join(allowed),
               "-oX", "-", target]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True,
                                    timeout=420, check=True)
        except subprocess.TimeoutExpired:
            return [{"error": "NSE scan timeout"}]
        except subprocess.CalledProcessError as e:
            return [{"error": f"Nmap NSE failed: {e.stderr}"}]
        except FileNotFoundError:
            return [{"error": "Nmap not installed"}]
        return self._parse_nse_xml(result.stdout, target)

    def _parse_nse_xml(self, xml_content: str, target: str) -> List[Dict]:
        findings: List[Dict] = []
        try:
            root = ET.fromstring(xml_content)
        except ET.ParseError as e:
            return [{"error": f"XML parse failed: {e}"}]
        for host in root.findall("host"):
            addr_elem = host.find("address")
            host_ip = addr_elem.get("addr") if addr_elem is not None else target
            # Host-level scripts (hostscript) + per-port scripts.
            for script in host.findall(".//hostscript/script"):
                findings.append(self._nse_finding(host_ip, None, script))
            for port in host.findall(".//port"):
                portid = port.get("portid")
                for script in port.findall("script"):
                    findings.append(self._nse_finding(host_ip, portid, script))
        return [f for f in findings if f]

    @staticmethod
    def _nse_finding(host_ip, portid, script) -> Dict:
        sid = script.get("id", "nse")
        output = (script.get("output") or "").strip()
        tags = ["recon", "nse"]
        low = f"{sid} {output}".lower()
        if "waf" in low:
            tags.append("waf")
        if "header" in sid or "security-headers" in sid:
            tags.append("misconfig")
        if "ssl" in sid or "tls" in low:
            tags.append("ssl")
        return {
            "tool": "nmap-nse", "host": host_ip, "port": int(portid) if portid else None,
            "name": sid, "message": output[:1000], "tags": tags,
        }

    def _parse_xml(self, xml_content: str, target: str) -> List[Dict]:
        findings = []
        try:
            root = ET.fromstring(xml_content)
            for host in root.findall("host"):
                addr_elem = host.find("address")
                host_ip = addr_elem.get("addr") if addr_elem is not None else target

                for port in host.findall(".//port"):
                    state = port.find("state")
                    if state is None or state.get("state") != "open":
                        continue

                    service = port.find("service")
                    findings.append({
                        "host": host_ip,
                        "port": int(port.get("portid")),
                        "protocol": port.get("protocol"),
                        "service": service.get("name") if service is not None else "unknown",
                    })
        except ET.ParseError as e:
            findings.append({"error": f"XML parse failed: {e}"})

        return findings