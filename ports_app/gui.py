"""Native Ubuntu 26.04 GTK 4 (`Gtk.ColumnView`) + Libadwaita desktop application for Ubuntu Port Inspector."""

from __future__ import annotations

import subprocess
from typing import Dict, List, Optional
import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, GObject, Gtk, Pango  # noqa: E402

from ports_app.inspector import (  # noqa: E402
    ALL_COLUMNS,
    BindScope,
    BindingFilter,
    ConnectionMode,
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
.detail-card {
    padding: 14px 18px;
    border-top: 1px solid alpha(@borders, 0.7);
    background: alpha(@card_bg_color, 0.9);
}
.mono-value {
    font-family: monospace;
}
"""

_COLUMN_FIXED_WIDTHS: Dict[str, int] = {
    "pid": 95,
    "name": 240,
    "port": 100,
    "protocol": 95,
    "local_address": 175,
    "bind_scope": 120,
    "state": 105,
    "peer_endpoint": 175,
    "managed_unit": 190,
    "cmdline": 300,
    "cwd": 240,
    "owner": 110,
}


class BindingRowItem(GObject.Object):
    """GObject wrapper around a PortBinding for Gio.ListStore and Gtk.ColumnView."""

    def __init__(self, binding: PortBinding) -> None:
        super().__init__()
        self.binding = binding


def _compare_row_items(
    item_a: BindingRowItem, item_b: BindingRowItem, col_key: str
) -> int:
    a = item_a.binding
    b = item_b.binding
    if col_key == "port":
        ka = (a.port, a.protocol.value, a.pid or 0)
        kb = (b.port, b.protocol.value, b.pid or 0)
    elif col_key == "pid":
        ka = (a.pid if a.pid is not None else -1, a.port)
        kb = (b.pid if b.pid is not None else -1, b.port)
    else:
        ka = (format_binding_field(a, col_key).lower(), a.port)
        kb = (format_binding_field(b, col_key).lower(), b.port)
    if ka < kb:
        return -1
    if ka > kb:
        return 1
    return 0


class PortInspectorWindow(Adw.ApplicationWindow):
    def __init__(
        self,
        app: Adw.Application,
        inspector: PortInspector,
        adapter: LinuxSystemAdapter,
        config_store: ViewConfigStore,
    ) -> None:
        super().__init__(application=app, title="Ubuntu Port Inspector")
        self.set_default_size(1060, 700)

        self._inspector = inspector
        self._adapter = adapter
        self._config_store = config_store
        self._view_config: ViewConfig = self._config_store.load()

        self._bindings: List[PortBinding] = []
        self._selected_binding: Optional[PortBinding] = None
        self._column_check_buttons: Dict[str, Gtk.CheckButton] = {}
        self._updating_checks = False
        self._updating_filters = False
        self._timer_id: Optional[int] = None

        self._install_css()
        self._build_ui()
        self._install_shortcuts()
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

    def _install_shortcuts(self) -> None:
        shortcut_ctrl = Gtk.ShortcutController()
        shortcut_ctrl.set_scope(Gtk.ShortcutScope.MANAGED)
        shortcuts = [
            ("<Control>f", lambda *_: (self._search_entry.grab_focus(), True)[1]),
            ("<Control>r", lambda *_: (self._on_manual_refresh_clicked(), True)[1]),
            ("F5", lambda *_: (self._on_manual_refresh_clicked(), True)[1]),
        ]
        for trigger_str, callback in shortcuts:
            trigger = Gtk.ShortcutTrigger.parse_string(trigger_str)
            action = Gtk.CallbackAction.new(callback)
            shortcut_ctrl.add_shortcut(Gtk.Shortcut.new(trigger, action))
        self.add_controller(shortcut_ctrl)

        key_ctrl = Gtk.EventControllerKey()
        key_ctrl.connect("key-pressed", self._on_key_pressed)
        self.add_controller(key_ctrl)

    def _on_key_pressed(
        self,
        _controller: Gtk.EventControllerKey,
        keyval: int,
        _keycode: int,
        state: Gdk.ModifierType,
    ) -> bool:
        ctrl = bool(state & Gdk.ModifierType.CONTROL_MASK)
        if (
            ctrl
            and keyval in (Gdk.KEY_c, Gdk.KEY_C)
            and not self._search_entry.has_focus()
        ):
            self._on_copy_clicked()
            return True
        if keyval == Gdk.KEY_Delete and not self._search_entry.has_focus():
            self._on_kill_clicked(force=False)
            return True
        return False

    def _build_ui(self) -> None:
        self._toast_overlay = Adw.ToastOverlay()
        self.set_content(self._toast_overlay)

        root_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self._toast_overlay.set_child(root_box)

        # Header Bar
        header = Adw.HeaderBar()
        self._title_widget = Adw.WindowTitle(
            title="Ubuntu Port Inspector",
            subtitle="Loading Port Bindings…",
        )
        header.set_title_widget(self._title_widget)

        refresh_btn = Gtk.Button(icon_name="view-refresh-symbolic")
        refresh_btn.set_tooltip_text("Refresh open ports now (Ctrl+R / F5)")
        refresh_btn.connect("clicked", lambda *_: self._on_manual_refresh_clicked())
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

        group_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        group_box.set_margin_start(8)
        group_lbl = Gtk.Label(label="Group Interfaces")
        group_lbl.add_css_class("dim-label")
        self._group_switch = Gtk.Switch()
        self._group_switch.set_active(self._view_config.group_interfaces)
        self._group_switch.set_tooltip_text(
            "Group multi-interface bindings sharing (PID, Name, Port) into one row"
        )
        self._group_switch.connect("notify::active", self._on_group_switch_toggled)
        group_box.append(group_lbl)
        group_box.append(self._group_switch)
        header.pack_start(group_box)

        self._columns_menu_btn = Gtk.MenuButton(label="Columns & View")
        self._columns_menu_btn.set_icon_name("view-columns-symbolic")
        self._columns_menu_btn.set_tooltip_text(
            "Configure visible columns (default: PID, Name, Port) and interface grouping"
        )
        self._columns_menu_btn.set_popover(self._build_columns_popover())
        header.pack_end(self._columns_menu_btn)

        self._elevate_btn = Gtk.Button(label="Unlock System Ports")
        self._elevate_btn.set_tooltip_text(
            "Run privileged snapshot via Polkit (pkexec) to reveal PID, Name, and Directory for system ports"
        )
        self._elevate_btn.connect("clicked", self._on_elevate_clicked)
        header.pack_end(self._elevate_btn)

        root_box.append(header)

        # Filter & Search Bar
        filter_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        filter_bar.set_margin_top(10)
        filter_bar.set_margin_bottom(10)
        filter_bar.set_margin_start(14)
        filter_bar.set_margin_end(14)

        self._search_entry = Gtk.SearchEntry()
        self._search_entry.set_hexpand(True)
        self._search_entry.set_placeholder_text(
            "Filter by Port (5432, 11434), Application (python3, ollama), Service, PID, or Directory… (Ctrl+F)"
        )
        self._search_entry.connect("search-changed", lambda *_: self.refresh_bindings())
        filter_bar.append(self._search_entry)

        self._mode_dropdown = Gtk.DropDown.new_from_strings(
            ["Listening Ports", "Active Connections", "All Sockets"]
        )
        self._protocol_dropdown = Gtk.DropDown.new_from_strings(
            ["All Protocols", "TCP Only", "UDP Only"]
        )
        self._scope_dropdown = Gtk.DropDown.new_from_strings(
            ["All Scopes", "Loopback", "Wildcard", "Interface", "Multicast"]
        )
        self._attribution_dropdown = Gtk.DropDown.new_from_strings(
            ["All Ports", "My Processes", "System"]
        )
        self._restore_filter_dropdowns()

        for dd in (
            self._mode_dropdown,
            self._protocol_dropdown,
            self._scope_dropdown,
            self._attribution_dropdown,
        ):
            dd.connect("notify::selected", self._on_filter_dropdown_changed)
            filter_bar.append(dd)

        root_box.append(filter_bar)

        # Resizable GTK 4 ColumnView inside a ScrolledWindow
        scroller = Gtk.ScrolledWindow()
        scroller.set_vexpand(True)
        scroller.set_hexpand(True)

        self._store = Gio.ListStore.new(BindingRowItem)
        self._sort_model = Gtk.SortListModel.new(model=self._store, sorter=None)
        self._selection = Gtk.SingleSelection.new(self._sort_model)
        self._selection.set_autoselect(True)
        self._selection.connect("notify::selected-item", self._on_selection_changed)

        self._column_view = Gtk.ColumnView.new(self._selection)
        self._column_view.set_show_row_separators(True)
        self._column_view.set_show_column_separators(False)
        self._sort_model.set_sorter(self._column_view.get_sorter())

        scroller.set_child(self._column_view)
        root_box.append(scroller)

        # Bottom Detail Inspector Card
        self._detail_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self._detail_box.add_css_class("detail-card")

        top_detail_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._detail_title = Gtk.Label(
            label="Select any Port Binding row above to inspect full details, open in browser/folder, or stop."
        )
        self._detail_title.set_xalign(0.0)
        self._detail_title.set_hexpand(True)
        self._detail_title.set_ellipsize(Pango.EllipsizeMode.END)
        top_detail_row.append(self._detail_title)

        self._browser_btn = Gtk.Button(label="Open in Browser")
        self._browser_btn.set_tooltip_text("Open http://localhost:<port> in your web browser")
        self._browser_btn.set_sensitive(False)
        self._browser_btn.connect("clicked", self._on_open_browser_clicked)
        top_detail_row.append(self._browser_btn)

        self._folder_btn = Gtk.Button(label="Open Folder")
        self._folder_btn.set_tooltip_text("Open the process's working directory in Ubuntu Files")
        self._folder_btn.set_sensitive(False)
        self._folder_btn.connect("clicked", self._on_open_folder_clicked)
        top_detail_row.append(self._folder_btn)

        self._copy_btn = Gtk.Button(label="Copy Details")
        self._copy_btn.set_tooltip_text("Copy Port Binding details to clipboard (Ctrl+C)")
        self._copy_btn.set_sensitive(False)
        self._copy_btn.connect("clicked", self._on_copy_clicked)
        top_detail_row.append(self._copy_btn)

        self._unit_btn = Gtk.Button(label="Stop Service")
        self._unit_btn.set_tooltip_text("Stop the supervising systemd service or Docker container")
        self._unit_btn.set_visible(False)
        self._unit_btn.connect("clicked", self._on_stop_unit_clicked)
        top_detail_row.append(self._unit_btn)

        self._term_btn = Gtk.Button(label="Stop (SIGTERM)")
        self._term_btn.add_css_class("suggested-action")
        self._term_btn.set_tooltip_text("Gracefully terminate the process (Delete)")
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

        self._rebuild_columns()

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

        sep = Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL)
        sep.set_margin_top(4)
        sep.set_margin_bottom(4)
        box.append(sep)

        self._group_chk = Gtk.CheckButton(
            label="Group Multi-Interface Ports (e.g. ×10)"
        )
        self._group_chk.set_active(self._view_config.group_interfaces)
        self._group_chk.connect("toggled", self._on_group_interfaces_toggled)
        box.append(self._group_chk)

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
            self._group_chk.set_active(self._view_config.group_interfaces)
            self._group_switch.set_active(self._view_config.group_interfaces)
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
        self._rebuild_columns()
        self.refresh_bindings()

    def _on_group_interfaces_toggled(self, button: Gtk.CheckButton) -> None:
        if self._updating_checks:
            return
        self._view_config = self._view_config.with_group_interfaces(button.get_active())
        self._config_store.save(self._view_config)
        self._sync_column_checkboxes()
        self.refresh_bindings()

    def _on_group_switch_toggled(self, switch: Gtk.Switch, *_: object) -> None:
        if self._updating_checks:
            return
        self._view_config = self._view_config.with_group_interfaces(switch.get_active())
        self._config_store.save(self._view_config)
        self._sync_column_checkboxes()
        self.refresh_bindings()

    def _on_preset_default_clicked(self, *_: object) -> None:
        self._view_config = self._view_config.with_default_columns()
        self._config_store.save(self._view_config)
        self._sync_column_checkboxes()
        self._rebuild_columns()
        self.refresh_bindings()

    def _on_preset_all_clicked(self, *_: object) -> None:
        self._view_config = self._view_config.with_all_columns()
        self._config_store.save(self._view_config)
        self._sync_column_checkboxes()
        self._rebuild_columns()
        self.refresh_bindings()

    def _on_auto_refresh_toggled(self, switch: Gtk.Switch, *_: object) -> None:
        self._view_config = self._view_config.with_auto_refresh(switch.get_active())
        self._config_store.save(self._view_config)
        self._sync_timer()

    def _restore_filter_dropdowns(self) -> None:
        self._updating_filters = True
        try:
            mode_map = {
                ConnectionMode.LISTENING: 0,
                ConnectionMode.ACTIVE: 1,
                ConnectionMode.ALL: 2,
            }
            self._mode_dropdown.set_selected(
                mode_map.get(self._view_config.connection_mode, 0)
            )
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
            connection_mode=filt.connection_mode,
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

    def _on_manual_refresh_clicked(self) -> None:
        if self._adapter.elevated:
            self._adapter.refresh_elevated_snapshot()
        self.refresh_bindings()

    def _current_filter(self) -> BindingFilter:
        query = self._search_entry.get_text()

        mode_idx = self._mode_dropdown.get_selected()
        connection_mode = ConnectionMode.LISTENING
        if mode_idx == 1:
            connection_mode = ConnectionMode.ACTIVE
        elif mode_idx == 2:
            connection_mode = ConnectionMode.ALL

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
            connection_mode=connection_mode,
        )

    def _rebuild_columns(self) -> None:
        existing = self._column_view.get_columns()
        while existing.get_n_items() > 0:
            col = existing.get_item(0)
            if col is not None:
                self._column_view.remove_column(col)

        col_labels = dict(ALL_COLUMNS)
        default_sort_col: Optional[Gtk.ColumnViewColumn] = None

        for col_key in self._view_config.visible_columns:
            factory = Gtk.SignalListItemFactory()
            factory.connect("setup", self._on_cell_setup, col_key)
            factory.connect("bind", self._on_cell_bind, col_key)

            column = Gtk.ColumnViewColumn.new(
                col_labels.get(col_key, col_key), factory
            )
            column.set_resizable(True)
            column.set_fixed_width(_COLUMN_FIXED_WIDTHS.get(col_key, 130))
            if col_key in ("name", "cmdline", "cwd"):
                column.set_expand(True)

            sorter = Gtk.CustomSorter.new(_compare_row_items, col_key)
            column.set_sorter(sorter)
            self._column_view.append_column(column)

            if col_key == "port":
                default_sort_col = column

        if default_sort_col is not None:
            self._column_view.sort_by_column(
                default_sort_col, Gtk.SortType.ASCENDING
            )

    def _on_cell_setup(
        self,
        _factory: Gtk.SignalListItemFactory,
        list_item: Gtk.ListItem,
        col_key: str,
    ) -> None:
        lbl = Gtk.Label()
        lbl.set_xalign(0.0)
        lbl.set_margin_top(4)
        lbl.set_margin_bottom(4)
        lbl.set_margin_start(6)
        lbl.set_margin_end(6)
        lbl.set_ellipsize(Pango.EllipsizeMode.END)
        if col_key == "port":
            lbl.add_css_class("port-badge")
        elif col_key == "pid":
            lbl.add_css_class("pid-cell")
        list_item.set_child(lbl)

    def _on_cell_bind(
        self,
        _factory: Gtk.SignalListItemFactory,
        list_item: Gtk.ListItem,
        col_key: str,
    ) -> None:
        row_item: Optional[BindingRowItem] = list_item.get_item()
        lbl: Optional[Gtk.Label] = list_item.get_child()
        if row_item is None or lbl is None:
            return
        binding = row_item.binding
        lbl.set_label(format_binding_field(binding, col_key))
        if col_key == "name":
            if binding.is_unattributed:
                lbl.add_css_class("dim-label")
            else:
                lbl.remove_css_class("dim-label")

    def refresh_bindings(self) -> None:
        current_filt = self._current_filter()
        all_for_mode = self._inspector.list_bindings(
            BindingFilter(connection_mode=current_filt.connection_mode)
        )
        filtered = self._inspector.list_bindings(current_filt)
        if self._view_config.group_interfaces:
            displayed = self._inspector.group_bindings(filtered)
            total_for_mode = len(self._inspector.group_bindings(all_for_mode))
        else:
            displayed = filtered
            total_for_mode = len(all_for_mode)

        self._bindings = displayed

        prev_key = None
        if self._selected_binding is not None:
            b = self._selected_binding
            prev_key = (b.protocol, b.port, b.pid)

        items = [BindingRowItem(b) for b in displayed]
        self._store.splice(0, self._store.get_n_items(), items)

        cols_summary = ", ".join(
            dict(ALL_COLUMNS)[k] for k in self._view_config.visible_columns
        )
        self._title_widget.set_subtitle(
            f"Showing {len(displayed)} of {total_for_mode} Port Bindings  •  Columns: {cols_summary}"
        )

        if not displayed:
            self._update_detail_panel(None)
            return

        selected_idx = 0
        if prev_key is not None:
            for idx in range(self._sort_model.get_n_items()):
                item = self._sort_model.get_item(idx)
                if isinstance(item, BindingRowItem):
                    ib = item.binding
                    if (ib.protocol, ib.port, ib.pid) == prev_key:
                        selected_idx = idx
                        break
        self._selection.set_selected(selected_idx)
        sel_item = self._selection.get_selected_item()
        if isinstance(sel_item, BindingRowItem):
            self._update_detail_panel(sel_item.binding)

    def _on_selection_changed(
        self, selection: Gtk.SingleSelection, *_: object
    ) -> None:
        item = selection.get_selected_item()
        if isinstance(item, BindingRowItem):
            self._update_detail_panel(item.binding)
        else:
            self._update_detail_panel(None)

    def _update_detail_panel(self, binding: Optional[PortBinding]) -> None:
        self._selected_binding = binding
        if binding is None:
            self._detail_title.set_label(
                "No Port Bindings match the current filter."
            )
            self._detail_meta.set_label("")
            self._browser_btn.set_sensitive(False)
            self._folder_btn.set_sensitive(False)
            self._copy_btn.set_sensitive(False)
            self._unit_btn.set_visible(False)
            self._term_btn.set_sensitive(False)
            self._kill_btn.set_sensitive(False)
            return

        pid_text = (
            f"PID {binding.pid}"
            if binding.pid is not None
            else "Unattributed (root/system)"
        )
        unit_suffix = (
            f"  •  Unit: {binding.managed_unit}" if binding.managed_unit else ""
        )
        self._detail_title.set_label(
            f"Port {binding.port}/{binding.protocol.value}  •  {binding.name} ({pid_text}){unit_suffix}"
        )

        addresses_text = format_binding_field(binding, "local_address")
        meta_lines = [
            f"Bound Addresses ({binding.interface_count}): {addresses_text} ({binding.bind_scope.value})   |   State: {binding.state}   |   Peer: {binding.peer_endpoint}   |   Owner: {format_binding_field(binding, 'owner')}",
            f"Command Line:  {binding.cmdline or '—'}",
            f"Working Dir:   {binding.cwd or '—'}",
        ]
        self._detail_meta.set_label("\n".join(meta_lines))

        self._browser_btn.set_sensitive(binding.protocol == Protocol.TCP)
        self._folder_btn.set_sensitive(bool(binding.cwd))
        self._copy_btn.set_sensitive(True)

        if binding.managed_unit:
            self._unit_btn.set_visible(True)
            is_docker = binding.managed_unit.startswith("docker:")
            self._unit_btn.set_label(
                "Stop Container" if is_docker else f"Stop {binding.managed_unit}"
            )
        else:
            self._unit_btn.set_visible(False)

        can_kill = not binding.is_unattributed
        self._term_btn.set_sensitive(can_kill)
        self._kill_btn.set_sensitive(can_kill)

    def _show_toast(self, text: str) -> None:
        toast = Adw.Toast.new(text)
        toast.set_timeout(3)
        self._toast_overlay.add_toast(toast)

    def _on_open_browser_clicked(self, *_: object) -> None:
        if self._selected_binding is None:
            return
        url = f"http://localhost:{self._selected_binding.port}"
        subprocess.Popen(
            ["xdg-open", url],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._show_toast(f"Opening {url} in browser…")

    def _on_open_folder_clicked(self, *_: object) -> None:
        if self._selected_binding is None or not self._selected_binding.cwd:
            return
        cwd = self._selected_binding.cwd
        subprocess.Popen(
            ["xdg-open", cwd],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._show_toast(f"Opening {cwd} in Files…")

    def _on_copy_clicked(self, *_: object) -> None:
        if self._selected_binding is None:
            return
        b = self._selected_binding
        summary = (
            f"Port: {b.port}/{b.protocol.value}\n"
            f"Name: {b.name}\n"
            f"PID: {b.pid if b.pid is not None else 'system'}\n"
            f"Addresses: {format_binding_field(b, 'local_address')} ({b.bind_scope.value})\n"
            f"Peer: {b.peer_endpoint}\n"
            f"Service/Unit: {b.managed_unit or '—'}\n"
            f"Command: {b.cmdline or '—'}\n"
            f"Directory: {b.cwd or '—'}"
        )
        display = Gdk.Display.get_default()
        if display is not None:
            clipboard = display.get_clipboard()
            clipboard.set(summary)
            self._show_toast(f"Copied Port {b.port} ({b.name}) details to clipboard")

    def _on_stop_unit_clicked(self, *_: object) -> None:
        if self._selected_binding is None or not self._selected_binding.managed_unit:
            return
        unit = self._selected_binding.managed_unit
        dialog = Adw.AlertDialog.new(
            f"Stop {unit}?",
            f"This will stop the Managed Unit '{unit}' supervising port {self._selected_binding.port} so it does not auto-respawn.",
        )
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("confirm", f"Stop {unit}")
        dialog.set_response_appearance(
            "confirm", Adw.ResponseAppearance.DESTRUCTIVE
        )
        dialog.set_default_response("confirm")
        dialog.set_close_response("cancel")
        dialog.connect("response", self._on_stop_unit_dialog_response, unit)
        dialog.present(self)

    def _on_stop_unit_dialog_response(
        self, _dialog: Adw.AlertDialog, response: str, unit: str
    ) -> None:
        if response != "confirm":
            return
        outcome = self._inspector.stop_unit(unit)
        self._show_toast(outcome.message)
        self._on_manual_refresh_clicked()

    def _on_kill_clicked(self, force: bool) -> None:
        if self._selected_binding is None or self._selected_binding.pid is None:
            return
        b = self._selected_binding
        sig_name = "SIGKILL (Force Kill)" if force else "SIGTERM (Graceful Stop)"
        unit_note = (
            f"\n\nNote: This process belongs to '{b.managed_unit}', which may restart it unless you stop the service."
            if b.managed_unit
            else ""
        )
        dialog = Adw.AlertDialog.new(
            f"Stop {b.name} (PID {b.pid})?",
            f"This will send {sig_name} to {b.name} (PID {b.pid}) holding port {b.port}/{b.protocol.value}.{unit_note}",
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
        self._on_manual_refresh_clicked()

    def _on_elevate_clicked(self, *_: object) -> None:
        if self._adapter.elevated:
            self._adapter.clear_elevated_snapshot()
            self._elevate_btn.set_label("Unlock System Ports")
            self._show_toast("Returned to standard unprivileged view")
            self.refresh_bindings()
            return

        if self._adapter.refresh_elevated_snapshot():
            self._elevate_btn.set_label("Lock System Ports")
            self._show_toast("Elevated snapshot & /proc metadata loaded via Polkit")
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
