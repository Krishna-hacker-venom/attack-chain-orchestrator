import subprocess
from typing import List

class DockerSandbox:
    """
    Ephemeral, isolated execution for untrusted/new tools.
    No host filesystem mount, no network beyond default bridge,
    auto-removed after run, hard timeout, memory-capped.
    """
    def __init__(self, image: str, timeout: int = 180, mem_limit: str = "256m",
                 network: str = "bridge", volumes: dict | None = None,
                 read_only: bool = True, no_new_privileges: bool = True,
                 shm_size: str | None = None, cap_add: List[str] | None = None,
                 cpus: str = "1"):
        self.image = image
        self.timeout = timeout
        self.mem_limit = mem_limit
        self.network = network
        self.volumes = volumes or {}  # {host_volume_or_path: container_path}
        # The defaults below keep the strict hardening every existing adapter relies on
        # (read-only root, no privilege escalation). A browser-based tool (GoTestWAF's
        # chrome client) can't run read-only — it launches headless Chromium, which
        # needs a writable FS, a larger /dev/shm and the capability to create its
        # sandbox namespaces. Those relaxations are opt-in per call, never the default.
        self.read_only = read_only
        self.no_new_privileges = no_new_privileges
        self.shm_size = shm_size
        self.cap_add = cap_add or []
        self.cpus = str(cpus)

    def build_cmd(self, args: List[str]) -> List[str]:
        """The full `docker run` argv. Pulled out of run() so the hardening contract —
        strict by default, relaxations only when explicitly requested — is unit-testable
        without actually invoking Docker."""
        cmd = [
            "docker", "run", "--rm",
            "--network", self.network,
            "--memory", self.mem_limit,
            "--cpus", self.cpus,
        ]
        if self.no_new_privileges:
            cmd += ["--security-opt", "no-new-privileges"]
        if self.read_only:
            cmd += ["--read-only",
                    "--tmpfs", "/tmp:rw,size=64m",
                    "--tmpfs", "/root/.config:rw,size=16m"]
        if self.shm_size:
            cmd += ["--shm-size", self.shm_size]
        for cap in self.cap_add:
            cmd += ["--cap-add", cap]
        for host_vol, container_path in self.volumes.items():
            cmd += ["-v", f"{host_vol}:{container_path}"]
        cmd += [self.image] + args
        return cmd

    def run(self, args: List[str]) -> dict:
        cmd = self.build_cmd(args)
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=self.timeout, check=False,
            )
            return {"ok": result.returncode == 0, "stdout": result.stdout,
                    "stderr": result.stderr, "returncode": result.returncode,
                    "timed_out": False}
        except subprocess.TimeoutExpired as e:
            # A hard timeout must NOT discard what the tool already streamed. Scanners
            # like nuclei emit findings to stdout incrementally; returning the partial
            # output (captured on the exception) turns a timeout into partial results
            # instead of nothing — so a rate-limited scan that can't finish the full
            # template set still yields the findings it got to.
            def _txt(v):
                if v is None:
                    return ""
                return v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else v
            return {"ok": False, "stdout": _txt(e.stdout),
                    "stderr": _txt(e.stderr) or "sandbox timeout",
                    "returncode": -1, "timed_out": True}
        except FileNotFoundError:
            return {"ok": False, "stdout": "", "stderr": "docker not available",
                    "returncode": -1, "timed_out": False}
