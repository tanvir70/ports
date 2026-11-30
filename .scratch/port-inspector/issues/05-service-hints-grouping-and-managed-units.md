# 05: Service Hints, Multi-Interface Grouping, and Managed Unit (Systemd / Docker) Detection

**What to build:** Enrich **Unattributed Bindings** with well-known **Service Hints** (`5432 → PostgreSQL`, `11434 → Ollama`, `27017 → MongoDB`, `/etc/services`), extract **Managed Units** (systemd services and Docker containers) from `/proc/<pid>/cgroup`, support stopping a **Managed Unit**, and provide optional multi-interface grouping (`group_bindings`) with interface count and aggregated addresses.

**Blocked by:** 02: Configurable Columns, Persistence, and Multi-Criteria Filtering

**Status:** ready-for-agent

- [ ] **Unattributed Bindings** include the resolved **Service Hint** in their **Name** (e.g. `System • Ollama (sudo required)`)
- [ ] Extracts systemd service units (e.g. `ollama.service`, `postgresql.service`) and Docker container IDs from `/proc/<pid>/cgroup` into `managed_unit`
- [ ] `group_bindings` collapses multi-interface bindings sharing `(PID, Name, Port)` into one entry carrying `interface_count` and `bound_addresses`
- [ ] `stop_managed_unit` stops a systemd service or Docker container through the `SystemAdapter` seam
