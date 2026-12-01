# Ubuntu Port Inspector

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A minimalist, single-window **Ubuntu 26.04 LTS desktop application** (built with **Python 3**, **GTK 4 `Gtk.ColumnView`**, and **Libadwaita**) and companion CLI that shows **which local ports are open or actively connected** and **which application, systemd service, or Docker container owns them**.

---

## Features

- **Minimalist Single-Window GTK 4 + Libadwaita UI**:
  - **Unified Header Bar**: Segmented mode pills (`Listening` | `Active` | `All`) with live count badge, inline search (`Ctrl+F`), manual refresh (`Ctrl+R` / `F5`), one-click Polkit (`pkexec`) unlock button, and a single **View & Filters** popover menu.
  - **Clean `PID | Name | Port` Default View**: Shows all open TCP and UDP ports by default with `PID`, `Name`, and `Port` as the default columns, and lets you toggle up to 12 columns (`Protocol`, `Local Address`, `Bind Scope`, `State`, `Peer Endpoint`, `Service / Container`, `Command Line`, `Working Directory`, `Owner`) with persisted preferences in `~/.config/ubuntu-ports/settings.json`.
  - **Single-Window Inline Actions & Stop Confirmation**: Selecting any row displays a slim 1-line bottom bar with an inline **`Details`** drawer (`Gtk.Revealer`), **Open in Browser**, **Open Folder**, **Copy**, and an **in-place `Stop` confirmation strip** (`[ Stop (SIGTERM) ] [ Force (SIGKILL) ] [ Stop <service> ] [ Cancel ]`) — zero modal pop-up windows.
- **Unprivileged Service Hint Identification**:
  - Even without `sudo`, system ports automatically display their well-known service name (e.g., `5432 → System • PostgreSQL (sudo required)`, `11434 → System • Ollama (sudo required)`, `27017 → System • MongoDB (sudo required)`, `53 → System • DNS (sudo required)`, `631 → System • CUPS (sudo required)`).
- **Multi-Interface Grouping (`×N`)**:
  - Collapses processes that bind the same port across multiple local interfaces (e.g., `python3 (×10)` on port `3702`) into a single row while listing all bound IP addresses in the inline details drawer.
- **Systemd Service & Docker Container Detection (`/proc/<pid>/cgroup`)**:
  - Identifies supervising `/system.slice/` systemd units (such as `ollama.service` or `postgresql.service`) and Docker containers (`docker:<id>`) and allows stopping the service/container so it does not immediately auto-respawn.

---

## Requirements

- Ubuntu / Linux with Python 3.10+, `iproute2` (`ss`), and PyGObject (`python3-gi`, `gir1.2-gtk-4.0`, `gir1.2-adw-1` — pre-installed on Ubuntu 26.04 LTS).

---

## Installation

### Option 1: Install `.deb` Package (Ubuntu)

Download the latest `.deb` from [GitHub Releases](https://github.com/tanvir70/ports/releases) and install it:

```bash
sudo apt install ./ubuntu-ports_*.deb
ubuntu-ports
```

### Option 2: Run from Source

```bash
git clone https://github.com/tanvir70/ports.git
cd ports
./ports
```

---

## Usage

### Launch the Desktop GUI

```bash
./ports
```

### Terminal / CLI Mode

```bash
# Default grouped table (PID, Name, Port)
./ports --cli

# Inspect active established connections with Peer Endpoint and Service / Container
./ports --mode active --columns pid,name,port,protocol,local_address,peer_endpoint,managed_unit

# Show all 12 columns without multi-interface grouping
./ports --no-group-interfaces --all-columns --cli

# Filter by port or application name
./ports 5432
./ports python3

# Stop an application holding a port
./ports --kill 8080
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

---

## License

This project is open source and available under the [MIT License](LICENSE).
