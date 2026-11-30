"""Concrete Linux SystemAdapter using `ss -tulnp`, `/proc/<pid>`, `os.kill`, and optional `pkexec`."""

from __future__ import annotations

import os
from pathlib import Path
import pwd
import subprocess
from typing import Optional

from ports_app.inspector import ProcessMeta


class LinuxSystemAdapter:
    """Reads Linux socket tables and process metadata from `/proc`."""

    def __init__(self, elevated: bool = False) -> None:
        self.elevated = elevated
        self._cached_elevated_output: Optional[str] = None

    def refresh_elevated_snapshot(self) -> bool:
        """Prompt once via Polkit (`pkexec ss -tulnp`) to reveal Unattributed Bindings."""
        try:
            proc = subprocess.run(
                ["pkexec", "ss", "-tulnp"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                self._cached_elevated_output = proc.stdout
                self.elevated = True
                return True
        except Exception:
            pass
        return False

    def clear_elevated_snapshot(self) -> None:
        self.elevated = False
        self._cached_elevated_output = None

    def read_socket_table(self) -> str:
        if self.elevated and self._cached_elevated_output:
            return self._cached_elevated_output
        proc = subprocess.run(
            ["ss", "-tulnp"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.stdout

    def read_process_meta(self, pid: int) -> Optional[ProcessMeta]:
        proc_dir = Path(f"/proc/{pid}")
        if not proc_dir.exists():
            return None

        cmdline = ""
        cwd = ""
        owner = ""

        try:
            raw_cmd = (proc_dir / "cmdline").read_bytes()
            parts = [p.decode("utf-8", errors="replace") for p in raw_cmd.split(b"\x00") if p]
            cmdline = " ".join(parts)
        except Exception:
            pass

        try:
            cwd = os.readlink(proc_dir / "cwd")
        except Exception:
            pass

        try:
            stat_info = proc_dir.stat()
            owner = pwd.getpwuid(stat_info.st_uid).pw_name
        except Exception:
            pass

        return ProcessMeta(cmdline=cmdline, cwd=cwd, owner=owner)

    def terminate_process(self, pid: int, sig: int) -> None:
        try:
            os.kill(pid, sig)
        except PermissionError:
            if self.elevated:
                proc = subprocess.run(
                    ["pkexec", "kill", f"-{sig}", str(pid)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                if proc.returncode == 0:
                    return
            raise
