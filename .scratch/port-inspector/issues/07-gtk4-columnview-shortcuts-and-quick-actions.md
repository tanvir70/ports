# 07: GTK 4 ColumnView Upgrade, Keyboard Shortcuts, and Browser/Folder Quick Actions

**What to build:** Upgrade the Ubuntu desktop GUI from `Gtk.ListBox` to a native resizable `Gtk.ColumnView`, add a **"Group Interfaces"** switch and **Connection Mode** selector, add **"Open in Browser"**, **"Open Folder"**, and **"Stop Service/Container"** buttons in the detail card, and wire keyboard shortcuts (`Ctrl+F`, `Ctrl+R`/`F5`, `Ctrl+C`, `Delete`).

**Blocked by:** 06: Active Connections Mode (`ESTAB`), Peer Endpoints, and Live Polkit JSON Helper

**Status:** ready-for-agent

- [ ] Uses `Gtk.ColumnView` with resizable columns (`PID`, `Name`, `Port` by default) and clickable column sorting
- [ ] Header and filter bars include a **Group Interfaces** toggle and **Connection Mode** dropdown (`Listening Ports`, `Active Connections`, `All Sockets`)
- [ ] Detail card offers **Open in Browser** (`http://localhost:<port>`), **Open Folder** (`cwd`), and **Stop Service/Container** (`managed_unit`) when applicable
- [ ] Supports `Ctrl+F`, `Ctrl+R`/`F5`, `Ctrl+C`, and `Delete` keyboard shortcuts
