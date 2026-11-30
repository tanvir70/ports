## Problem Statement

On an Ubuntu Linux desktop, developers and power users frequently need to know which ports are currently open or actively connected and which application, systemd service, or Docker container owns each port. Running raw terminal commands like `ss -tulnp` or `lsof -i` produces dense, hard-to-scan output, duplicates file descriptors and multi-interface bindings, omits full command/directory/cgroup context, and hides root-owned services (`PostgreSQL`, `Ollama`, `MongoDB`, `DNS`, `CUPS`) without identifying what service is running on that port.

## Solution

Provide a native Ubuntu 26.04 LTS desktop application (with an accompanying CLI mode) built with GTK 4 (`Gtk.ColumnView`) and Libadwaita that displays **all open TCP and UDP Port Bindings by default**, shows **`PID`**, **`Name`**, and **`Port`** as the clean default columns, identifies well-known **Service Hints** even without `sudo`, groups multi-interface bindings when desired, detects **Managed Units** (systemd services and Docker containers), supports inspecting both **Listening** ports and **Active** (`ESTAB`) connections, and provides one-click browser/folder launch, process or service termination, keyboard shortcuts, and full Polkit (`pkexec`) JSON inspection.

## User Stories

1. As an Ubuntu user, I want to launch Ubuntu Port Inspector as a native desktop application, so that I can inspect open ports in a clean graphical window.
2. As an Ubuntu user, I want to see all open TCP and UDP **Port Bindings** by default when the application opens, so that nothing is hidden from me initially.
3. As an Ubuntu user, I want the default visible columns to be **PID**, **Name**, and **Port**, so that the default view is immediately scannable and uncluttered.
4. As an Ubuntu user, I want to configure which columns are visible in the table directly inside the application (toggling `Protocol`, `Local Address`, `Bind Scope`, `State`, `Peer Endpoint`, `Managed Unit`, `Command Line`, `Working Directory`, and `Owner`), so that I can tailor the table to what I want to see.
5. As an Ubuntu user, I want one-click presets for "Default (PID, Name, Port)" and "Show All Columns" in the **View Configuration** menu, so that I can switch between minimal and detailed views effortlessly.
6. As an Ubuntu user, I want my **View Configuration** (selected columns, multi-interface grouping toggle, auto-refresh setting, and filter selections) persisted across application restarts, so that the application remembers my preference.
7. As an Ubuntu user, I want to filter **Port Bindings** by search query (matching **Port**, **Name**, **PID**, **Managed Unit**, **Peer Endpoint**, command line, or working directory), so that I can immediately locate a specific port like `8080` or service like `ollama`.
8. As an Ubuntu user, I want to filter **Port Bindings** by **Connection Mode** (`Listening`, `Active`, `All`), **Protocol** (`All`, `TCP`, `UDP`), **Bind Scope** (`All`, `Loopback`, `Wildcard`, `Interface`, `Multicast`), and attribution (`All`, `My Processes`, `System`), so that I can focus on the subset of ports I care about.
9. As an Ubuntu user, I want multiple file descriptors for the same `(Protocol, Local Address, Port, Peer Endpoint, PID)` collapsed into a single **Port Binding**, and an optional **"Group Interfaces"** toggle that groups multi-interface bindings for the same `(PID, Name, Port)` with an interface count badge (e.g., `×10`) while listing all bound addresses in the details panel.
10. As an Ubuntu user, I want **Unattributed Bindings** to display a resolved **Service Hint** in their **Name** (e.g., `System • Ollama (sudo required)` on `11434`, `System • PostgreSQL (sudo required)` on `5432`, `System • MongoDB (sudo required)` on `27017`), so that I can recognize system services even before elevating privileges.
11. As an Ubuntu user, I want each **Port Binding** enriched with its **Managed Unit** from `/proc/<pid>/cgroup` (such as a systemd `.service` unit or a Docker container ID), and I want to be able to stop that systemd service or Docker container so it does not auto-respawn on `SIGTERM`.
12. As an Ubuntu user, I want to switch between **Listening** ports (`LISTEN` / `UNCONN`), **Active** connections (`ESTAB` with **Peer Endpoint**), and **All** sockets, so that I can inspect both servers and active traffic.
13. As an Ubuntu user, I want a minimalist single-window interface where the header bar consolidates search, mode switching (`Listening` | `Active` | `All`), refresh, Polkit unlock, and a single **View** popover (for columns, filters, and grouping), and where selecting any **Port Binding** row shows a slim 1-line inline action bar (with an inline expandable details drawer and inline process/service stop confirmation—no separate modal popup windows).
14. As an Ubuntu user, I want keyboard shortcuts (`Ctrl+F` search, `Ctrl+R` / `F5` refresh, `Ctrl+C` copy details, `Delete` stop process), so that I can operate the desktop application quickly from the keyboard.
15. As an Ubuntu user, I want an optional "Unlock System Ports (`pkexec`)" toggle that runs a privileged helper to read both `ss` and root `/proc/<pid>/{cmdline,cwd,cgroup}` metadata and refreshes cleanly when clicked, and accurately classifies `My Processes` vs `System` by process owner even when elevated.
16. As an Ubuntu user, I want to run `./ports --cli` (and `--json`, `--columns`, `--mode`, or `--group-interfaces`) from the terminal, so that I can use the same **PortInspector** module in scripts and terminal sessions.

## Implementation Decisions

- **Deep Module (`PortInspector`)**: Encapsulates socket-table parsing (`ss -tulnp` / `ss -tunap`), `/proc/<pid>` metadata & cgroup enrichment (`cmdline`, `cwd`, `owner`, `managed_unit`), **Service Hint** resolution (from `/etc/services` + developer port catalog), multi-interface grouping (`group_by_port_and_process`), **Bind Scope** & **Connection Mode** filtering, column projection, process termination, and **Managed Unit** (`systemctl` / `docker`) stop actions behind a small public interface.
- **Adapter Seam (`SystemAdapter`)**: Exposes `read_socket_table()`, `read_process_meta(pid)`, `terminate_process(pid, sig)`, and optional `stop_managed_unit(unit)` and `resolve_service_name(port, protocol)`.
- **Polkit JSON Helper (`LinuxSystemAdapter`)**: When elevated via Polkit (`pkexec`), runs a single self-contained Python snapshot command via `pkexec` that returns `ss -tunap` plus `/proc/<pid>/{cmdline,cwd,cgroup,uid}` for all socket PIDs, so root processes have full `cmdline`, `cwd`, `owner`, and `managed_unit` data and refreshes fetch live data.
- **Native GTK 4 `Gtk.ColumnView` Minimalist Single-Window UI**: Uses a single unified `Adw.HeaderBar` (containing compact mode buttons, inline `Gtk.SearchEntry`, refresh, Polkit unlock icon, and a single **View** `Gtk.MenuButton` popover for column checkboxes, filter selectors, `Group Interfaces`, and `Auto-Refresh`), a clean `Gtk.ColumnView` canvas (`PID`, `Name`, `Port` by default), and a slim 1-line inline bottom action bar with an inline `Gtk.Revealer` details drawer and inline stop confirmation strip (zero modal dialog windows).

## Testing Decisions

- **Good tests verify behavior at public interfaces, never implementation details.**
- **Agreed Test Seam**: All automated tests run against the public interface of `PortInspector` and `ViewConfigStore` using `FakeSystemAdapter`.
- **Modules under test**:
  1. `PortInspector.list_bindings(filter_spec)` — verifies IPv4/IPv6/`%lo` parsing, **Service Hint** enrichment on **Unattributed Bindings** (`5432 → PostgreSQL`, `11434 → Ollama`, `27017 → MongoDB`), **Managed Unit** detection from cgroup lines (systemd `.service` and Docker containers), **Connection Mode** filtering (`Listening` vs `Active` with `peer_endpoint`), and owner-aware `My Processes` vs `System` attribution filtering (even when elevated).
  2. `PortInspector.group_bindings(bindings)` — verifies collapsing multi-interface rows for the same `(PID, Name, Port)` while preserving all bound addresses and `interface_count`.
  3. `PortInspector.kill_by_port`, `PortInspector.kill_pid`, and `PortInspector.stop_unit` — verifies process signal delivery and systemd/Docker unit stopping through `SystemAdapter`.
  4. `ViewConfigStore` — verifies default `["pid", "name", "port"]` columns, column toggles, `group_interfaces` persistence, and filter persistence.

## Out of Scope

- Remote host port scanning (`nmap`).
- Deep packet payload inspection (`pcap`).
- Firewall (`ufw` / `iptables`) rule editing.
