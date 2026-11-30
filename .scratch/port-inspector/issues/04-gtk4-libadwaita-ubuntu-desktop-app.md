# 04: Native Ubuntu GTK4 + Libadwaita Desktop Application

**What to build:** Native Ubuntu 26.04 LTS desktop GUI application using GTK 4 and Libadwaita (`Adw.ApplicationWindow`) with a `.desktop` launcher, displaying all open **Port Bindings** by default with `PID`, `Name`, and `Port` columns, an interactive **Columns & View** configuration popover, filter bar, auto-refresh, detail inspector sheet, and one-click process kill.

**Blocked by:** 02: Configurable Columns, Persistence, and Multi-Criteria Filtering, 03: Process Termination and Polkit Privilege Elevation

**Status:** ready-for-agent

- [ ] Launches a native Libadwaita desktop window showing all open ports with `PID`, `Name`, and `Port` visible by default
- [ ] Header bar provides a **Columns** popover with checkboxes for every column plus "Default (PID, Name, Port)" and "Show All Columns" buttons
- [ ] Filter bar provides instant search, **Protocol** selector (`All`, `TCP`, `UDP`), **Bind Scope** selector (`All`, `Loopback`, `Wildcard`, `Interface`, `Multicast`), and ownership selector (`All`, `My Processes`, `System`)
- [ ] Selecting any row shows full process details (command line, working directory, copy actions) and a "Stop Application" (`SIGTERM` / `SIGKILL`) action
- [ ] Includes an executable `./ports` command and FreeDesktop `ubuntu-ports.desktop` launcher
