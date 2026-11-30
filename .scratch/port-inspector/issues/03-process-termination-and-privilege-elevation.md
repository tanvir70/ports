# 03: Process Termination and Polkit Privilege Elevation

**What to build:** Support terminating (`SIGTERM`) or force-killing (`SIGKILL`) the **Owning Application** holding a **Port**, plus optional Polkit (`pkexec`) privilege elevation to inspect or terminate **Unattributed Bindings**.

**Blocked by:** 01: Core PortInspector and Default (PID, Name, Port) View

**Status:** ready-for-agent

- [ ] `kill_by_port` and `kill_pid` send `SIGTERM` (or `SIGKILL` when forced) through the `SystemAdapter` seam
- [ ] Returns structured outcomes for success, port not found, **Unattributed Binding** requiring elevation, and OS permission errors
- [ ] Optional `pkexec ss -tulnp` elevation in `LinuxSystemAdapter` reveals root-owned **Owning Applications** when requested by the user
