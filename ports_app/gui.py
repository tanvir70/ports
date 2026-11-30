"""Native Ubuntu 26.04 GTK 4 + Libadwaita desktop application for Ubuntu Port Inspector."""

from __future__ import annotations

from typing import Dict, List, Optional
import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, GLib, Gtk, Pango  # noqa: E402

from ports_app.inspector import (  # noqa: E402
    ALL_COLUMNS,
    BindScope,
    BindingFilter,
    PortBinding,
    PortInspector,
    Protocol,
    ViewConfig,
    ViewConfigStore,
    format_binding_field,
)
from ports_app.linux_adapter import LinuxSystemAdapter  # noqa: E402


_APP_CSS = """
.port-badge {
    font-family: monospace;
    font-weight: 700;
    padding: 2px 8px;
    border-radius: 6px;
    background: alpha(@accent_bg_color, 0.16);
    color: @accent_color;
}
.pid-cell {
    font-family: monospace;
}
.table-header {
    font-weight: 700;
    opacity: 0.78;
    padding: 8px 12px;
    border-bottom: 1px solid alpha(@borders, 0.6);
}
.table-row {
    padding: 8px 12px;
}
.detail-card {
    padding: 14px 18px;
    border-top: 1px solid alpha(@borders, 0.7);
    background: alpha(@card_bg_color, 0.9);
}
.mono-value {
    font-family: monospace;
}
"""

_COLUMN_WIDTH_CHARS: Dict[str, int] = {
    "pid": 9,
    "name": 20,
    "port": 9,
    "protocol": 9,
    "local_address": 18,
    "bind_scope": 13,
    "state": 10,
    "cmdline": 34,
    "cwd": 28,
    "owner": 12,
}


class PortInspectorWindow(Adw.ApplicationWindow):
    def __init__(
        self,
        app: Adw.Application,
        inspector: PortInspector,
        adapter: LinuxSystemAdapter,
        config_store: ViewConfigStore,
    ) -> None:
        super().__init__(application=app, title="Ubuntu Port Inspector")
        self.set_default_size(980, 680)

        self._inspector = inspector
        self._adapter = adapter
        self._config_store = config_store
        self._view_config: ViewConfig = self._config_store.load()

        self._bindings: List[PortBinding] = []
        self._selected_binding: Optional[PortBinding] = None
        self._column_check_buttons: Dict[str, Gtk.CheckButton] = {}
        self._updating_checks = False
        self._updating_filters = False
        self._sort_column: str = "port"
        self._sort_ascending: bool = True
        self._timer_id: Optional[int] = None

        self._install_css()
        self._build_ui()
        self.refresh_bindings()
        self._sync_timer()

    def _install_css(self) -> None:
        provider = Gtk.CssProvider()
        provider.load_from_data(_APP_CSS.encode("utf-8"))
        display = Gdk.Display.get_default()
        if display is not None:
            Gtk.StyleContext.add_provider_for_display(
                display,
                provider,
                Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
            )

    def _build_ui(self) -> None:
        self._toast_overlay = Adw.ToastOverlay()
        self.set_content(self._toast_overlay)

        root_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self._toast_overlay.set_child(root_box)

        # Header Bar
        header = Adw.HeaderBar()
        self._title_widget = Adw.WindowTitle(
            title="Ubuntu Port Inspector",
            subtitle="Loading open ports…",
        )
        header.set_title_widget(self._title_widget)

        # Left header actions: Refresh + Auto-refresh switch
        refresh_btn = Gtk.Button(icon_name="view-refresh-symbolic")
        refresh_btn.set_tooltip_text("Refresh open ports now")
        refresh_btn.connect("clicked", lambda *_: self.refresh_bindings())
        header.pack_start(refresh_btn)

        auto_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        auto_box.set_margin_start(6)
        auto_lbl = Gtk.Label(label="Auto")
        auto_lbl.add_css_class("dim-label")
        self._auto_switch = Gtk.Switch()
        self._auto_switch.set_active(self._view_config.auto_refresh)
        self._auto_switch.set_tooltip_text("Automatically refresh every 3 seconds")
        self._auto_switch.connect("notify::active", self._on_auto_refresh_toggled)
        auto_box.append(auto_lbl)
        auto_box.append(self._auto_switch)
        header.pack_start(auto_box)

        # Right header actions: Columns configuration popover + Elevate privileges button
        self._columns_menu_btn = Gtk.MenuButton(label="Columns")
        self._columns_menu_btn.set_icon_name("view-columns-symbolic")
        self._columns_menu_btn.set_tooltip_text(
            "Configure which columns are visible (default: PID, Name, Port)"
        )
        self._columns_menu_btn.set_popover(self._build_columns_popover())
        header.pack_end(self._columns_menu_btn)

        self._elevate_btn = Gtk.Button(label="Unlock System Ports")
        self._elevate_btn.set_tooltip_text(
            "Run ss with Polkit (pkexec) to reveal PID and Name for root/system ports"
        )
        self._elevate_btn.connect("clicked", self._on_elevate_clicked)
        header.pack_end(self._elevate_btn)

        root_box.append(header)

        # Filter & Search Bar
        filter_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        filter_bar.set_margin_top(10)
        filter_bar.set_margin_bottom(10)
        filter_bar.set_margin_start(14)
        filter_bar.set_margin_end(14)

        self._search_entry = Gtk.SearchEntry()
        self._search_entry.set_hexpand(True)
        self._search_entry.set_placeholder_text(
            "Filter by Port (e.g. 8080), Application Name (e.g. python3, node), PID, or Directory…"
        )
        self._search_entry.connect("search-changed", lambda *_: self.refresh_bindings())
        filter_bar.append(self._search_entry)

        self._protocol_dropdown = Gtk.DropDown.new_from_strings(
            ["All Protocols", "TCP Only", "UDP Only"]
        )
        self._scope_dropdown = Gtk.DropDown.new_from_strings(
            ["All Scopes", "Loopback", "Wildcard", "Interface", "Multicast"]
        )
        self._attribution_dropdown = Gtk.DropDown.new_from_strings(
            ["All Ports", "My Processes", "System (Unattributed)"]
        )
        self._restore_filter_dropdowns()

        self._protocol_dropdown.connect(
            "notify::selected", self._on_filter_dropdown_changed
        )
        filter_bar.append(self._protocol_dropdown)

        self._scope_dropdown.connect(
            "notify::selected", self._on_filter_dropdown_changed
        )
        filter_bar.append(self._scope_dropdown)

        self._attribution_dropdown.connect(
            "notify::selected", self._on_filter_dropdown_changed
        )
        filter_bar.append(self._attribution_dropdown)

        root_box.append(filter_bar)

        # Active columns header strip
        self._header_row_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        self._header_row_box.add_css_class("table-header")
        root_box.append(self._header_row_box)

        # Scrollable list of Port Bindings
        scroller = Gtk.ScrolledWindow()
        scroller.set_vexpand(True)
        scroller.set_hexpand(True)

        self._list_box = Gtk.ListBox()
        self._list_box.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self._list_box.connect("row-selected", self._on_row_selected)
        scroller.set_child(self._list_box)
        root_box.append(scroller)

        # Bottom detail inspector card for the selected Port Binding
        self._detail_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self._detail_box.add_css_class("detail-card")

        top_detail_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        self._detail_title = Gtk.Label(
            label="Select any open port row above to inspect full application details or stop the process."
        )
        self._detail_title.set_xalign(0.0)
        self._detail_title.set_hexpand(True)
        self._detail_title.set_ellipsize(Pango.EllipsizeMode.END)
        top_detail_row.append(self._detail_title)

        self._copy_btn = Gtk.Button(label="Copy Details")
        self._copy_btn.set_sensitive(False)
        self._copy_btn.connect("clicked", self._on_copy_clicked)
        top_detail_row.append(self._copy_btn)

        self._term_btn = Gtk.Button(label="Stop (SIGTERM)")
        self._term_btn.add_css_class("suggested-action")
        self._term_btn.set_sensitive(False)
        self._term_btn.connect("clicked", lambda *_: self._on_kill_clicked(force=False))
        top_detail_row.append(self._term_btn)

        self._kill_btn = Gtk.Button(label="Force Kill (SIGKILL)")
        self._kill_btn.add_css_class("destructive-action")
        self._kill_btn.set_sensitive(False)
        self._kill_btn.connect("clicked", lambda *_: self._on_kill_clicked(force=True))
        top_detail_row.append(self._kill_btn)

        self._detail_box.append(top_detail_row)

        self._detail_meta = Gtk.Label(label="")
        self._detail_meta.set_xalign(0.0)
        self._detail_meta.set_selectable(True)
        self._detail_meta.set_wrap(True)
        self._detail_meta.add_css_class("mono-value")
        self._detail_meta.add_css_class("dim-label")
        self._detail_box.append(self._detail_meta)

        root_box.append(self._detail_box)

    def _build_columns_popover(self) -> Gtk.Popover:
        popover = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.set_margin_top(10)
        box.set_margin_bottom(10)
        box.set_margin_start(12)
        box.set_margin_end(12)

        heading = Gtk.Label(label="Visible Columns")
        heading.set_xalign(0.0)
        heading.add_css_class("heading")
        box.append(heading)

        sub = Gtk.Label(label="Default: PID, Name, Port")
        sub.set_xalign(0.0)
        sub.add_css_class("dim-label")
        box.append(sub)

        for col_key, col_label in ALL_COLUMNS:
            chk = Gtk.CheckButton(label=col_label)
            chk.set_active(col_key in self._view_config.visible_columns)
            chk.connect("toggled", self._on_column_check_toggled, col_key)
            self._column_check_buttons[col_key] = chk
            box.append(chk)

        preset_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        preset_row.set_margin_top(6)

        default_btn = Gtk.Button(label="Default (PID, Name, Port)")
        default_btn.connect("clicked", self._on_preset_default_clicked)
        preset_row.append(default_btn)

        all_btn = Gtk.Button(label="Show All")
        all_btn.connect("clicked", self._on_preset_all_clicked)
        preset_row.append(all_btn)

        box.append(preset_row)
        popover.set_child(box)
        return popover

    def _sync_column_checkboxes(self) -> None:
        self._updating_checks = True
        try:
            for key, btn in self._column_check_buttons.items():
                btn.set_active(key in self._view_config.visible_columns)
        finally:
            self._updating_checks = False

    def _on_column_check_toggled(self, button: Gtk.CheckButton, col_key: str) -> None:
        if self._updating_checks:
            return
        self._view_config = self._view_config.with_column_toggled(
            col_key, button.get_active()
        )
        self._config_store.save(self._view_config)
        self._sync_column_checkboxes()
        self._rebuild_table()

    def _on_preset_default_clicked(self, *_: object) -> None:
        self._view_config = self._view_config.with_default_columns()
        self._config_store.save(self._view_config)
        self._sync_column_checkboxes()
        self._rebuild_table()

    def _on_preset_all_clicked(self, *_: object) -> None:
        self._view_config = self._view_config.with_all_columns()
        self._config_store.save(self._view_config)
        self._sync_column_checkboxes()
        self._rebuild_table()

    def _on_auto_refresh_toggled(self, switch: Gtk.Switch, *_: object) -> None:
        self._view_config = ViewConfig(
            visible_columns=self._view_config.visible_columns,
            auto_refresh=switch.get_active(),
            refresh_interval_sec=self._view_config.refresh_interval_sec,
            protocol_filter=self._view_config.protocol_filter,
            bind_scope_filter=self._view_config.bind_scope_filter,
            attribution_filter=self._view_config.attribution_filter,
        )
        self._config_store.save(self._view_config)
        self._sync_timer()

    def _restore_filter_dropdowns(self) -> None:
        self._updating_filters = True
        try:
            proto_map = {None: 0, Protocol.TCP: 1, Protocol.UDP: 2}
            self._protocol_dropdown.set_selected(
                proto_map.get(self._view_config.protocol_filter, 0)
            )
            scope_map = {
                None: 0,
                BindScope.LOOPBACK: 1,
                BindScope.WILDCARD: 2,
                BindScope.INTERFACE: 3,
                BindScope.MULTICAST: 4,
            }
            self._scope_dropdown.set_selected(
                scope_map.get(self._view_config.bind_scope_filter, 0)
            )
            attr_map = {"all": 0, "attributed": 1, "unattributed": 2}
            self._attribution_dropdown.set_selected(
                attr_map.get(self._view_config.attribution_filter, 0)
            )
        finally:
            self._updating_filters = False

    def _on_filter_dropdown_changed(self, *_: object) -> None:
        if self._updating_filters:
            return
        filt = self._current_filter()
        self._view_config = self._view_config.with_filters(
            protocol=filt.protocol,
            bind_scope=filt.bind_scope,
            attribution=filt.attribution,
        )
        self._config_store.save(self._view_config)
        self.refresh_bindings()

    def _sync_timer(self) -> None:
        if self._timer_id is not None:
            GLib.source_remove(self._timer_id)
            self._timer_id = None
        if self._view_config.auto_refresh:
            self._timer_id = GLib.timeout_add_seconds(
                self._view_config.refresh_interval_sec,
                self._on_timer_tick,
            )

    def _on_timer_tick(self) -> bool:
        self.refresh_bindings()
        return True

    def _current_filter(self) -> BindingFilter:
        query = self._search_entry.get_text()

        proto_idx = self._protocol_dropdown.get_selected()
        protocol: Optional[Protocol] = None
        if proto_idx == 1:
            protocol = Protocol.TCP
        elif proto_idx == 2:
            protocol = Protocol.UDP

        scope_idx = self._scope_dropdown.get_selected()
        bind_scope: Optional[BindScope] = None
        if scope_idx == 1:
            bind_scope = BindScope.LOOPBACK
        elif scope_idx == 2:
            bind_scope = BindScope.WILDCARD
        elif scope_idx == 3:
            bind_scope = BindScope.INTERFACE
        elif scope_idx == 4:
            bind_scope = BindScope.MULTICAST

        attr_idx = self._attribution_dropdown.get_selected()
        attribution = "all"
        if attr_idx == 1:
            attribution = "attributed"
        elif attr_idx == 2:
            attribution = "unattributed"

        return BindingFilter(
            query=query,
            protocol=protocol,
            bind_scope=bind_scope,
            attribution=attribution,
        )

    def _sort_bindings(self, bindings: List[PortBinding]) -> List[PortBinding]:
        def sort_key(b: PortBinding) -> object:
            if self._sort_column == "port":
                return (b.port, b.protocol.value, b.pid or 0)
            if self._sort_column == "pid":
                return (b.pid if b.pid is not None else -1, b.port)
            return (format_binding_field(b, self._sort_column).lower(), b.port)

        return sorted(bindings, key=sort_key, reverse=not self._sort_ascending)

    def _on_header_sort_clicked(self, _btn: Gtk.Button, col_key: str) -> None:
        if self._sort_column == col_key:
            self._sort_ascending = not self._sort_ascending
        else:
            self._sort_column = col_key
            self._sort_ascending = True
        self._bindings = self._sort_bindings(self._bindings)
        self._rebuild_table()

    def refresh_bindings(self) -> None:
        all_bindings = self._inspector.list_bindings()
        filtered = self._inspector.list_bindings(self._current_filter())
        self._bindings = self._sort_bindings(filtered)

        cols_summary = ", ".join(
            dict(ALL_COLUMNS)[k] for k in self._view_config.visible_columns
        )
        self._title_widget.set_subtitle(
            f"Showing {len(filtered)} of {len(all_bindings)} Port Bindings  •  Columns: {cols_summary}"
        )
        self._rebuild_table()

    def _rebuild_table(self) -> None:
        # Rebuild sortable column headers
        while (child := self._header_row_box.get_first_child()) is not None:
            self._header_row_box.remove(child)

        col_labels = dict(ALL_COLUMNS)
        visible_cols = self._view_config.visible_columns

        for col_key in visible_cols:
            base_label = col_labels.get(col_key, col_key)
            if col_key == self._sort_column:
                arrow = " ↑" if self._sort_ascending else " ↓"
                base_label = f"{base_label}{arrow}"

            hdr_btn = Gtk.Button(label=base_label)
            hdr_btn.add_css_class("flat")
            hdr_btn.connect("clicked", self._on_header_sort_clicked, col_key)
            if col_key in ("name", "cmdline", "cwd"):
                hdr_btn.set_hexpand(True)
            self._header_row_box.append(hdr_btn)

        # Preserve previous selection key if possible
        prev_key = None
        if self._selected_binding is not None:
            b = self._selected_binding
            prev_key = (b.protocol, b.local_address, b.port, b.pid)

        while (row := self._list_box.get_first_child()) is not None:
            self._list_box.remove(row)

        if not self._bindings:
            empty_row = Gtk.ListBoxRow()
            empty_row.set_selectable(False)
            empty_lbl = Gtk.Label(
                label="No open Port Bindings match the current filter."
            )
            empty_lbl.set_margin_top(28)
            empty_lbl.set_margin_bottom(28)
            empty_lbl.add_css_class("dim-label")
            empty_row.set_child(empty_lbl)
            self._list_box.append(empty_row)
            self._update_detail_panel(None)
            return

        row_to_select: Optional[Gtk.ListBoxRow] = None

        for binding in self._bindings:
            list_row = Gtk.ListBoxRow()
            setattr(list_row, "_binding", binding)

            row_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            row_box.add_css_class("table-row")

            for col_key in visible_cols:
                val = format_binding_field(binding, col_key)
                cell = Gtk.Label(label=val)
                cell.set_xalign(0.0)
                cell.set_ellipsize(Pango.EllipsizeMode.END)
                cell.set_width_chars(_COLUMN_WIDTH_CHARS.get(col_key, 14))

                if col_key == "port":
                    cell.add_css_class("port-badge")
                elif col_key == "pid":
                    cell.add_css_class("pid-cell")
                elif col_key == "name":
                    if binding.is_unattributed:
                        cell.add_css_class("dim-label")

                if col_key in ("name", "cmdline", "cwd"):
                    cell.set_hexpand(True)

                row_box.append(cell)

            list_row.set_child(row_box)
            self._list_box.append(list_row)

            if prev_key == (
                binding.protocol,
                binding.local_address,
                binding.port,
                binding.pid,
            ):
                row_to_select = list_row

        if row_to_select is not None:
            self._list_box.select_row(row_to_select)
        else:
            first_row = self._list_box.get_row_at_index(0)
            if first_row is not None:
                self._list_box.select_row(first_row)

    def _on_row_selected(
        self, _listbox: Gtk.ListBox, row: Optional[Gtk.ListBoxRow]
    ) -> None:
        if row is None or not hasattr(row, "_binding"):
            self._update_detail_panel(None)
            return
        binding: PortBinding = getattr(row, "_binding")
        self._update_detail_panel(binding)

    def _update_detail_panel(self, binding: Optional[PortBinding]) -> None:
        self._selected_binding = binding
        if binding is None:
            self._detail_title.set_label(
                "Select any open port row above to inspect full application details or stop the process."
            )
            self._detail_meta.set_label("")
            self._copy_btn.set_sensitive(False)
            self._term_btn.set_sensitive(False)
            self._kill_btn.set_sensitive(False)
            return

        pid_text = f"PID {binding.pid}" if binding.pid is not None else "Unattributed (root/system)"
        self._detail_title.set_label(
            f"Port {binding.port}/{binding.protocol.value}  •  {binding.name} ({pid_text})"
        )
        meta_lines = [
            f"Local Address: {format_binding_field(binding, 'local_address')} ({binding.bind_scope.value})   |   State: {binding.state}   |   Owner: {format_binding_field(binding, 'owner')}",
            f"Command Line:  {binding.cmdline or '—'}",
            f"Working Dir:   {binding.cwd or '—'}",
        ]
        self._detail_meta.set_label("\n".join(meta_lines))
        self._copy_btn.set_sensitive(True)
        can_kill = not binding.is_unattributed
        self._term_btn.set_sensitive(can_kill)
        self._kill_btn.set_sensitive(can_kill)

    def _show_toast(self, text: str) -> None:
        toast = Adw.Toast.new(text)
        toast.set_timeout(3)
        self._toast_overlay.add_toast(toast)

    def _on_copy_clicked(self, *_: object) -> None:
        if self._selected_binding is None:
            return
        b = self._selected_binding
        summary = (
            f"Port: {b.port}/{b.protocol.value}\n"
            f"Name: {b.name}\n"
            f"PID: {b.pid if b.pid is not None else 'system'}\n"
            f"Address: {format_binding_field(b, 'local_address')} ({b.bind_scope.value})\n"
            f"Command: {b.cmdline or '—'}\n"
            f"Directory: {b.cwd or '—'}"
        )
        display = Gdk.Display.get_default()
        if display is not None:
            clipboard = display.get_clipboard()
            clipboard.set(summary)
            self._show_toast(f"Copied Port {b.port} ({b.name}) details to clipboard")

    def _on_kill_clicked(self, force: bool) -> None:
        if self._selected_binding is None or self._selected_binding.pid is None:
            return
        b = self._selected_binding
        sig_name = "SIGKILL (Force Kill)" if force else "SIGTERM (Graceful Stop)"
        dialog = Adw.AlertDialog.new(
            f"Stop {b.name} (PID {b.pid})?",
            f"This will send {sig_name} to {b.name} (PID {b.pid}) holding port {b.port}/{b.protocol.value}.",
        )
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("confirm", "Force Kill" if force else "Stop Application")
        dialog.set_response_appearance(
            "confirm",
            Adw.ResponseAppearance.DESTRUCTIVE
            if force
            else Adw.ResponseAppearance.SUGGESTED,
        )
        dialog.set_default_response("confirm")
        dialog.set_close_response("cancel")
        dialog.connect("response", self._on_kill_dialog_response, b.pid, force)
        dialog.present(self)

    def _on_kill_dialog_response(
        self, _dialog: Adw.AlertDialog, response: str, pid: int, force: bool
    ) -> None:
        if response != "confirm":
            return
        outcome = self._inspector.kill_pid(pid, force=force)
        self._show_toast(outcome.message)
        self.refresh_bindings()

    def _on_elevate_clicked(self, *_: object) -> None:
        if self._adapter.elevated:
            self._adapter.clear_elevated_snapshot()
            self._elevate_btn.set_label("Unlock System Ports")
            self._show_toast("Returned to standard unprivileged view")
            self.refresh_bindings()
            return

        if self._adapter.refresh_elevated_snapshot():
            self._elevate_btn.set_label("Lock System Ports")
            self._show_toast("Elevated snapshot loaded via Polkit")
            self.refresh_bindings()
        else:
            self._show_toast("Polkit elevation cancelled or unavailable")


class PortInspectorApp(Adw.Application):
    def __init__(
        self,
        inspector: Optional[PortInspector] = None,
        adapter: Optional[LinuxSystemAdapter] = None,
        config_store: Optional[ViewConfigStore] = None,
    ) -> None:
        super().__init__(application_id="io.ubuntu.PortInspector")
        self._adapter = adapter or LinuxSystemAdapter()
        self._inspector = inspector or PortInspector(self._adapter)
        self._config_store = config_store or ViewConfigStore()

    def do_activate(self) -> None:
        win = self.props.active_window
        if not win:
            win = PortInspectorWindow(
                app=self,
                inspector=self._inspector,
                adapter=self._adapter,
                config_store=self._config_store,
            )
        win.present()


def run_gui() -> int:
    app = PortInspectorApp()
    return app.run([])
