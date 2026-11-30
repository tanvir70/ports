## Problem Statement

On an Ubuntu Linux desktop, developers and power users frequently need to know which ports are currently open and which application owns each port (for example, to diagnose port conflicts, verify running services, or stop a stuck process holding a port). Running raw terminal commands like `ss -tulnp` or `lsof -i` produces dense, hard-to-scan output, duplicates file descriptors, omits full command/directory context, and hides root-owned processes without clear explanation.

## Solution

Provide a native Ubuntu 26.04 LTS desktop application (with an accompanying CLI mode) that displays **all open TCP and UDP Port Bindings by default**, shows **`PID`**, **`Name`**, and **`Port`** as the clean default columns, and gives the user a configurable interface in the application to toggle any additional columns (`Protocol`, `Local Address`, `Bind Scope`, `State`, `Command Line`, `Working Directory`, `Owner`) and filter what they want to see, plus one-click process termination and optional privilege elevation.

## User Stories

1. As an Ubuntu user, I want to launch Ubuntu Port Inspector as a native desktop application, so that I can inspect open ports in a clean graphical window.
2. As an Ubuntu user, I want to see all open TCP and UDP **Port Bindings** by default when the application opens, so that nothing is hidden from me initially.
3. As an Ubuntu user, I want the default visible columns to be **PID**, **Name**, and **Port**, so that the default view is immediately scannable and uncluttered.
4. As an Ubuntu user, I want to configure which columns are visible in the table directly inside the application (toggling `Protocol`, `Local Address`, `Bind Scope`, `State`, `Command Line`, `Working Directory`, and `Owner`), so that I can tailor the table to what I want to see.
5. As an Ubuntu user, I want one-click presets for "Default (PID, Name, Port)" and "Show All Columns" in the **View Configuration** menu, so that I can switch between minimal and detailed views effortlessly.
6. As an Ubuntu user, I want my **View Configuration** (selected columns and auto-refresh setting) persisted across application restarts, so that the application remembers my preference.
7. As an Ubuntu user, I want to filter **Port Bindings** by search query (matching **Port**, **Name**, **PID**, command line, or working directory), so that I can immediately locate a specific port like `8080` or application like `python3`.
8. As an Ubuntu user, I want to filter **Port Bindings** by **Protocol** (`All`, `TCP`, `UDP`), **Bind Scope** (`All`, `Loopback`, `Wildcard`, `Interface`, `Multicast`), and attribution (`All`, `My Processes`, `System / Unattributed`), so that I can focus on the subset of ports I care about.
9. As an Ubuntu user, I want multiple file descriptors for the same `(Protocol, Local Address, Port, PID)` collapsed into a single **Port Binding** row, so that applications like browsers or multicast listeners do not clutter the view with duplicate rows.
10. As an Ubuntu user, I want to click any **Port Binding** row to inspect its complete metadata (full command line, working directory, local address, **Bind Scope**, **Protocol**, and **PID**) and copy values to the clipboard, so that I can inspect full details even when optional columns are hidden.
11. As an Ubuntu user, I want **Unattributed Bindings** (ports owned by `root` or system daemons whose `/proc` entries require elevation) clearly labeled as `System (sudo required)`, so that I understand why a port has no visible **PID**.
12. As an Ubuntu user, I want to terminate (`SIGTERM`) or force-kill (`SIGKILL`) the **Owning Application** of a selected **Port Binding** from the application UI, so that I can free up a blocked port immediately.
13. As an Ubuntu user, I want an optional "Elevate with Polkit (`pkexec`)" toggle or action, so that I can inspect **Unattributed Bindings** owned by system services when needed.
14. As an Ubuntu user, I want to run `./ports --cli` (and `--json` or `--columns`) from the terminal, so that I can also use the exact same **PortInspector** module in scripts and terminal sessions.

## Implementation Decisions

- **Deep Module (`PortInspector`)**: A single deep module encapsulates socket-table parsing (`ss -tulnp`), `/proc/<pid>` metadata enrichment (`cmdline`, `cwd`, owner), deduplication, **Bind Scope** classification, filtering, column projection, and process termination behind a small public interface.
- **Adapter Seam (`SystemAdapter`)**: All operating-system reads and signals pass through an injectable `SystemAdapter` protocol (`read_socket_table`, `read_process_meta`, `terminate_process`). The production `LinuxSystemAdapter` calls `ss -tulnp`, reads `/proc/<pid>`, and invokes `os.kill` (or `pkexec` when elevated), while tests inject a deterministic `FakeSystemAdapter`.
- **View Configuration Persistence (`ViewConfigStore`)**: Stores the user's visible column list (defaulting to `["pid", "name", "port"]`) and filter/refresh preferences as JSON in `~/.config/ubuntu-ports/settings.json` (or an injected config path at the test seam).
- **Native Desktop GUI (`GTK 4 + Libadwaita`)**: Built with `Adw.Application` and `Adw.ApplicationWindow`, featuring a header bar with search entry, **Protocol** & **Bind Scope** filter controls, a **Columns / View** popover menu with checkboxes for every column, auto-refresh switch, privilege elevation button, main sortable table, details panel, and process termination confirmation dialog.

## Testing Decisions

- **Good tests verify behavior at public interfaces, never implementation details.**
- **Agreed Test Seam**: All automated tests run against the public interface of `PortInspector` and `ViewConfigStore` by passing a `FakeSystemAdapter` and a temporary settings path. No internal helper functions or private regexes are tested directly.
- **Modules under test**:
  1. `PortInspector.list_bindings(filter_spec)` — verifies parsing of real Ubuntu `ss -tulnp` output (IPv4, IPv6, `%lo` interface suffixes, multiple FDs per PID, and unattributed root rows), `/proc` enrichment, **Bind Scope** classification, and multi-criteria filtering.
  2. `PortInspector.kill_by_port(port, protocol, force)` — verifies terminating an **Owning Application**, handling non-existent ports, and reporting permission errors on **Unattributed Bindings**.
  3. `ViewConfigStore` & column projection — verifies that default visible columns are `["pid", "name", "port"]`, that toggling columns or presets updates the projected output, and that settings persist across reloads.

## Out of Scope

- Remote host port scanning (e.g., `nmap` over the network to external machines).
- Packet capture or deep packet payload inspection.
- Firewall (`ufw` / `iptables`) rule editing.
