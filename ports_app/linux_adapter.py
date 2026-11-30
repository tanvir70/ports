"""Concrete Linux SystemAdapter using `ss -tunap`, `/proc/<pid>`, `os.kill`, `systemctl`/`docker`, and `pkexec`."""

from __future__ import annotations

import json
import os
from pathlib import Path
import pwd
import subprocess
from typing import Dict, Optional

from ports_app.inspector import ProcessMeta, extract_managed_unit

_POLKIT_COLLECTOR_SCRIPT = r"""
import json, os, pwd, re, subprocess
from pathlib import Path

proc = subprocess.run(["ss", "-tunap"], capture_output=True, text=True, check=False)
socket_table = proc.stdout
pids = set(int(m) for m in re.findall(r"pid=(\d+)", socket_table))
processes = {}
for pid in pids:
    pdir = Path(f"/proc/{pid}")
    if not pdir.exists():
        continue
    cmdline, cwd, owner, cgroup = "", "", "", ""
    try:
        raw = (pdir / "cmdline").read_bytes()
        cmdline = " ".join(p.decode("utf-8", "replace") for p in raw.split(b"\x00") if p)
    except Exception:
        pass
    try:
        cwd = os.readlink(pdir / "cwd")
    except Exception:
        pass
    try:
        owner = pwd.getpwuid(pdir.stat().st_uid).pw_name
    except Exception:
        pass
    try:
        cgroup = (pdir / "cgroup").read_text(encoding="utf-8", errors="replace")
    except Exception:
        pass
    processes[str(pid)] = {
        "cmdline": cmdline,
        "cwd": cwd,
        "owner": owner,
        "cgroup": cgroup,
    }
print(json.dumps({"socket_table": socket_table, "processes": processes}))
"""


class LinuxSystemAdapter:
    """Reads Linux socket tables (`ss -tunap`) and process metadata from `/proc`."""

    def __init__(self, elevated: bool = False) -> None:
        self.elevated = elevated
        self._cached_elevated_output: Optional[str] = None
        self._elevated_processes: Dict[int, ProcessMeta] = {}

    def get_current_user(self) -> str:
        try:
            return pwd.getpwuid(os.getuid()).pw_name
        except Exception:
            return os.environ.get("USER", "")

    def load_elevated_snapshot_json(self, raw_json: str) -> bool:
        data = json.loads(raw_json)
        socket_table = str(data.get("socket_table", ""))
        if not socket_table.strip():
            return False
        self._cached_elevated_output = socket_table
        proc_map: Dict[int, ProcessMeta] = {}
        for pid_str, info in (data.get("processes") or {}).items():
            try:
                pid = int(pid_str)
            except ValueError:
                continue
            cgroup_text = str(info.get("cgroup", ""))
            proc_map[pid] = ProcessMeta(
                cmdline=str(info.get("cmdline", "")),
                cwd=str(info.get("cwd", "")),
                owner=str(info.get("owner", "")),
                managed_unit=extract_managed_unit(cgroup_text),
            )
        self._elevated_processes = proc_map
        self.elevated = True
        return True

    def refresh_elevated_snapshot(self) -> bool:
        """Collect both `ss -tunap` and privileged `/proc/<pid>` metadata via Polkit (`pkexec`)."""
        try:
            proc = subprocess.run(
                ["pkexec", "python3", "-c", _POLKIT_COLLECTOR_SCRIPT],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return self.load_elevated_snapshot_json(proc.stdout)
        except Exception:
            pass
        return False

    def clear_elevated_snapshot(self) -> None:
        self.elevated = False
        self._cached_elevated_output = None
        self._elevated_processes.clear()

    def read_socket_table(self) -> str:
        if self.elevated and self._cached_elevated_output:
            return self._cached_elevated_output
        proc = subprocess.run(
            ["ss", "-tunap"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.stdout

    def read_process_meta(self, pid: int) -> Optional[ProcessMeta]:
        if self.elevated and pid in self._elevated_processes:
            return self._elevated_processes[pid]

        proc_dir = Path(f"/proc/{pid}")
        if not proc_dir.exists():
            return None

        cmdline = ""
        cwd = ""
        owner = ""
        managed_unit = ""

        try:
            raw_cmd = (proc_dir / "cmdline").read_bytes()
            parts = [
                p.decode("utf-8", errors="replace")
                for p in raw_cmd.split(b"\x00")
                if p
            ]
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

        try:
            cgroup_raw = (proc_dir / "cgroup").read_text(
                encoding="utf-8", errors="replace"
            )
            managed_unit = extract_managed_unit(cgroup_raw)
        except Exception:
            pass

        return ProcessMeta(
            cmdline=cmdline,
            cwd=cwd,
            owner=owner,
            managed_unit=managed_unit,
        )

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

    def stop_managed_unit(self, unit: str) -> None:
        if unit.startswith("docker:"):
            cid = unit.split(":", 1)[1]
            proc = subprocess.run(
                ["docker", "stop", cid],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr.strip() or f"docker stop {cid} failed")
            return

        cmd = ["pkexec", "systemctl", "stop", unit]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or f"systemctl stop {unit} failed")
