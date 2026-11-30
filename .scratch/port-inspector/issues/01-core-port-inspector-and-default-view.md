# 01: Core PortInspector and Default (PID, Name, Port) View

**What to build:** End-to-end **PortInspector** module at the `SystemAdapter` seam that parses Linux `ss -tulnp` socket tables, enriches each **Port Binding** with `/proc/<pid>` metadata (`cmdline`, `cwd`, owner), classifies **Bind Scope**, deduplicates multi-FD rows, and formats the default `PID | Name | Port` table view in CLI mode.

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

- [ ] Lists all open TCP and UDP **Port Bindings** by default, sorted by **Port** and **Protocol**
- [ ] Accurately parses IPv4, IPv6 (`[::]:port`, `[::1]:port`), wildcard (`0.0.0.0:port`, `*:port`), and interface-qualified (`127.0.0.53%lo:53`) addresses
- [ ] Collapses duplicate file descriptors for the same `(Protocol, Local Address, Port, PID)` into a single **Port Binding**
- [ ] Labels **Unattributed Bindings** clearly when `ss` has no process entry due to unprivileged execution
- [ ] Projects `PID`, `Name`, and `Port` as the default visible columns
