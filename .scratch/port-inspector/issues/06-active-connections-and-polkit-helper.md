# 06: Active Connections Mode (`ESTAB`), Peer Endpoints, and Live Polkit JSON Helper

**What to build:** Support switching **Connection Mode** between `Listening` (`LISTEN`/`UNCONN`), `Active` (`ESTAB`), and `All` sockets with **Peer Endpoint** parsing, fix owner-based attribution filtering (`My Processes` vs `System`) when elevated, and upgrade Polkit (`pkexec`) elevation to fetch both `ss -tunap` and privileged `/proc/<pid>/{cmdline,cwd,cgroup}` metadata.

**Blocked by:** 05: Service Hints, Multi-Interface Grouping, and Managed Unit (Systemd / Docker) Detection

**Status:** ready-for-agent

- [ ] Parses `Peer Address:Port` into `peer_endpoint` and classifies each **Port Binding** into `ConnectionMode.LISTENING` or `ConnectionMode.ACTIVE`
- [ ] `BindingFilter` filters by `connection_mode` (`LISTENING`, `ACTIVE`, `ALL`) and checks current user ownership for `My Processes` vs `System` even when root PIDs are visible
- [ ] `LinuxSystemAdapter` Polkit helper collects live `ss -tunap` and privileged `/proc/<pid>` metadata in a single JSON payload
