# 02: Configurable Columns, Persistence, and Multi-Criteria Filtering

**What to build:** User-configurable **View Configuration** (allowing the user to toggle which columns are visible, reset to the `PID, Name, Port` default, or show all columns, persisted to disk) and filtering by search text, **Protocol**, **Bind Scope**, and process attribution.

**Blocked by:** 01: Core PortInspector and Default (PID, Name, Port) View

**Status:** ready-for-agent

- [ ] Default **View Configuration** shows `["pid", "name", "port"]` and all open **Port Bindings**
- [ ] Users can toggle any subset of available columns (`pid`, `name`, `port`, `protocol`, `local_address`, `bind_scope`, `state`, `cmdline`, `cwd`, `owner`) and switch between "Default (PID, Name, Port)" and "Show All" presets
- [ ] **View Configuration** persists to JSON and reloads cleanly
- [ ] Filtering supports port number, **Name** / command substring, **Protocol** (`TCP` / `UDP`), **Bind Scope** (`Loopback`, `Wildcard`, `Interface`, `Multicast`), and attribution (`Attributed` vs `Unattributed`)
