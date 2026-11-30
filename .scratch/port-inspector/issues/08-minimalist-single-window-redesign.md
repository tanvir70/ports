# 08: Minimalist Single-Window GTK4 + Libadwaita UI Redesign

**What to build:** Redesign `ports_app/gui.py` into a clean, minimalist single-window Libadwaita interface where all controls, inspection, and process-stop confirmations happen inline inside one window without secondary filter toolbars or modal popup dialogs.

**Blocked by:** 07: GTK 4 ColumnView Upgrade, Keyboard Shortcuts, and Browser/Folder Quick Actions

**Status:** ready-for-agent

- [ ] **Single Unified Header Bar**: Consolidates the compact mode switcher (`Listening` | `Active` | `All`), inline search input (`Ctrl+F`), refresh button (`Ctrl+R`), Polkit unlock icon toggle, and a single **View (`tune`)** popover (containing column checkboxes, `Default` / `All` presets, protocol/scope/owner filters, and `Group Interfaces` / `Auto-Refresh` toggles), eliminating the separate multi-dropdown filter toolbar
- [ ] **Minimalist Table Canvas**: Gives maximum vertical and horizontal space to the `Gtk.ColumnView` table (showing only `PID`, `Name`, and `Port` by default with subtle row spacing and clean monospace port badges)
- [ ] **Single-Window Inline Action & Detail Bar (No Modal Dialogs)**: Selecting a row displays a compact 1-line inline bottom bar (`Port 8080/TCP • python3 (PID 45847)` + inline `Details` reveal toggle + `Open` / `Folder` / `Copy` / `Stop` actions), and clicking `Stop` switches inline to `[ Confirm SIGTERM ] [ Force SIGKILL ] [ Cancel ]` inside the same bar with zero modal popup windows
