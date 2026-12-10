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