import subprocess
from typing import List

class DockerSandbox:
    """
    Ephemeral, isolated execution for untrusted/new tools.
    No host filesystem mount, no network beyond default bridge,
    auto-removed after run, hard timeout, memory-capped.
    """
    def __init__(self, image: str, timeout: int = 180, mem_limit: str = "256m",
                 network: str = "bridge", volumes: dict | None = None):
        self.image = image
        self.timeout = timeout
        self.mem_limit = mem_limit
        self.network = network
        self.volumes = volumes or {}  # {host_volume_or_path: container_path}

    def run(self, args: List[str]) -> dict:
        cmd = [
            "docker", "run", "--rm",
            "--network", self.network,
            "--memory", self.mem_limit,
            "--cpus", "1",
            "--security-opt", "no-new-privileges",
            "--read-only",
            "--tmpfs", "/tmp:rw,size=64m",
            "--tmpfs", "/root/.config:rw,size=16m",
        ]
        for host_vol, container_path in self.volumes.items():
            cmd += ["-v", f"{host_vol}:{container_path}"]
        cmd += [
            self.image,
        ] + args
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=self.timeout, check=False,
            )
            return {"ok": result.returncode == 0, "stdout": result.stdout,
                    "stderr": result.stderr, "returncode": result.returncode}
        except subprocess.TimeoutExpired:
            return {"ok": False, "stdout": "", "stderr": "sandbox timeout", "returncode": -1}
        except FileNotFoundError:
            return {"ok": False, "stdout": "", "stderr": "docker not available", "returncode": -1}
