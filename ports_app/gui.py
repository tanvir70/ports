"""Minimalist single-window Ubuntu 26.04 GTK 4 (`Gtk.ColumnView`) + Libadwaita desktop application."""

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
    padding: 2px 9px;
    border-radius: 6px;
    background: alpha(@accent_bg_color, 0.14);
    color: @accent_color;
}
.pid-cell {
    font-family: monospace;
    opacity: 0.85;
}
.count-pill {
    font-family: monospace;
    font-size: 0.85em;
    font-weight: 600;
    padding: 2px 8px;
    border-radius: 999px;
    background: alpha(@view_fg_color, 0.08);
}
.bottom-strip {
    padding: 8px 14px;
    border-top: 1px solid alpha(@borders, 0.55);
    background: alpha(@headerbar_bg_color, 0.65);
}
.drawer-strip {
    padding: 10px 16px;
    border-top: 1px solid alpha(@borders, 0.35);
    background: alpha(@card_bg_color, 0.55);
}
.mono-value {
    font-family: monospace;
    font-size: 0.92em;
}
"""

_COLUMN_FIXED_WIDTHS: Dict[str, int] = {
    "pid": 96,
    "name": 260,
    "port": 100,
    "protocol": 90,
    "local_address": 175,
    "bind_scope": 115,
    "state": 100,
    "peer_endpoint": 175,
    "managed_unit": 185,
    "cmdline": 300,
    "cwd": 240,
    "owner": 105,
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
    """Minimalist single-window port inspector with inline actions and zero modal popups."""

    def __init__(
        self,
        app: Adw.Application,
        inspector: PortInspector,
        adapter: LinuxSystemAdapter,
        config_store: ViewConfigStore,
    ) -> None:
        super().__init__(application=app, title="Ports")
        self.set_default_size(860, 600)

        self._inspector = inspector
        self._adapter = adapter
        self._config_store = config_store
        self._view_config: ViewConfig = self._config_store.load()

        self._bindings: List[PortBinding] = []
        self._selected_binding: Optional[PortBinding] = None
        self._column_check_buttons: Dict[str, Gtk.CheckButton] = {}
        self._mode_buttons: Dict[ConnectionMode, Gtk.ToggleButton] = {}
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
            ("Escape", lambda *_: (self._cancel_inline_confirm(), True)[1]),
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
            self._show_inline_confirm()
            return True
        return False

    def _build_ui(self) -> None:
        self._toast_overlay = Adw.ToastOverlay()
        self.set_content(self._toast_overlay)

        root_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self._toast_overlay.set_child(root_box)

        # Single Minimalist Header Bar
        header = Adw.HeaderBar()

        # Left: Linked mode pills (Listening | Active | All) + count badge
        mode_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        mode_box.add_css_class("linked")
        first_btn: Optional[Gtk.ToggleButton] = None
        for mode, label in (
            (ConnectionMode.LISTENING, "Listening"),
            (ConnectionMode.ACTIVE, "Active"),
            (ConnectionMode.ALL, "All"),
        ):
            btn = Gtk.ToggleButton(label=label)
            if first_btn is not None:
                btn.set_group(first_btn)
            else:
                first_btn = btn
            btn.set_active(self._view_config.connection_mode == mode)
            btn.connect("toggled", self._on_mode_pill_toggled, mode)
            self._mode_buttons[mode] = btn
            mode_box.append(btn)
        header.pack_start(mode_box)

        self._count_label = Gtk.Label(label="0")
        self._count_label.add_css_class("count-pill")
        self._count_label.set_margin_start(6)
        self._count_label.set_tooltip_text("Visible / Total Port Bindings")
        header.pack_start(self._count_label)

        # Center: Inline SearchEntry inside HeaderBar
        self._search_entry = Gtk.SearchEntry()
        self._search_entry.set_width_chars(28)
        self._search_entry.set_max_width_chars(42)
        self._search_entry.set_placeholder_text("Search port, app, PID… (Ctrl+F)")
        self._search_entry.connect("search-changed", lambda *_: self.refresh_bindings())
        header.set_title_widget(self._search_entry)

        # Right: View popover button + Polkit unlock icon + Refresh icon
        self._view_menu_btn = Gtk.MenuButton()
        self._view_menu_btn.set_icon_name("view-columns-symbolic")
        self._view_menu_btn.set_tooltip_text(
            "Configure columns (default: PID, Name, Port), filters, and grouping"
        )
        self._view_menu_btn.set_popover(self._build_view_popover())
        header.pack_end(self._view_menu_btn)

        self._elevate_btn = Gtk.Button(icon_name="changes-prevent-symbolic")
        self._elevate_btn.set_tooltip_text(
            "Unlock System Ports via Polkit (pkexec) to reveal root PIDs"
        )
        self._elevate_btn.connect("clicked", self._on_elevate_clicked)
        header.pack_end(self._elevate_btn)

        refresh_btn = Gtk.Button(icon_name="view-refresh-symbolic")
        refresh_btn.set_tooltip_text("Refresh now (Ctrl+R / F5)")
        refresh_btn.connect("clicked", lambda *_: self._on_manual_refresh_clicked())
        header.pack_end(refresh_btn)

        root_box.append(header)

        # Main Minimalist Table Canvas (Gtk.ColumnView)
        scroller = Gtk.ScrolledWindow()
        scroller.set_vexpand(True)
        scroller.set_hexpand(True)

        self._store = Gio.ListStore.new(BindingRowItem)
        self._sort_model = Gtk.SortListModel.new(model=self._store, sorter=None)
        self._selection = Gtk.SingleSelection.new(self._sort_model)
        self._selection.set_autoselect(True)
        self._selection.connect("notify::selected-item", self._on_selection_changed)

        self._column_view = Gtk.ColumnView.new(self._selection)
        self._column_view.set_show_row_separators(False)
        self._column_view.set_show_column_separators(False)
        self._sort_model.set_sorter(self._column_view.get_sorter())

        scroller.set_child(self._column_view)
        root_box.append(scroller)

        # Collapsible Inline Detail Drawer (hidden by default for minimalism, expands inside same window)
        self._details_revealer = Gtk.Revealer()
        self._details_revealer.set_transition_type(
            Gtk.RevealerTransitionType.SLIDE_UP
        )
        self._details_revealer.set_reveal_child(False)

        drawer_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        drawer_box.add_css_class("drawer-strip")
        self._detail_meta = Gtk.Label(label="")
        self._detail_meta.set_xalign(0.0)
        self._detail_meta.set_selectable(True)
        self._detail_meta.set_wrap(True)
        self._detail_meta.add_css_class("mono-value")
        self._detail_meta.add_css_class("dim-label")
        drawer_box.append(self._detail_meta)
        self._details_revealer.set_child(drawer_box)
        root_box.append(self._details_revealer)

        # Slim 1-Line Single-Window Bottom Action Bar
        bottom_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        bottom_bar.add_css_class("bottom-strip")

        self._detail_title = Gtk.Label(label="Select a port to inspect")
        self._detail_title.set_xalign(0.0)
        self._detail_title.set_hexpand(True)
        self._detail_title.set_ellipsize(Pango.EllipsizeMode.END)
        bottom_bar.append(self._detail_title)

        # Action Stack inside the bottom bar: "normal" actions vs "confirm" inline stop confirmation
        self._action_stack = Gtk.Stack()
        self._action_stack.set_transition_type(
            Gtk.StackTransitionType.CROSSFADE
        )
        self._action_stack.set_hhomogeneous(False)

        # Page 1: Normal compact actions
        normal_actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)

        self._details_toggle_btn = Gtk.ToggleButton(label="Details")
        self._details_toggle_btn.add_css_class("flat")
        self._details_toggle_btn.set_tooltip_text(
            "Toggle inline command line, directory, and interface details"
        )
        self._details_toggle_btn.connect(
            "toggled",
            lambda btn: self._details_revealer.set_reveal_child(btn.get_active()),
        )
        normal_actions.append(self._details_toggle_btn)

        self._browser_btn = Gtk.Button(icon_name="web-browser-symbolic")
        self._browser_btn.add_css_class("flat")
        self._browser_btn.set_tooltip_text("Open http://localhost:<port> in browser")
        self._browser_btn.set_sensitive(False)
        self._browser_btn.connect("clicked", self._on_open_browser_clicked)
        normal_actions.append(self._browser_btn)

        self._folder_btn = Gtk.Button(icon_name="folder-open-symbolic")
        self._folder_btn.add_css_class("flat")
        self._folder_btn.set_tooltip_text("Open working directory in Files")
        self._folder_btn.set_sensitive(False)
        self._folder_btn.connect("clicked", self._on_open_folder_clicked)
        normal_actions.append(self._folder_btn)

        self._copy_btn = Gtk.Button(icon_name="edit-copy-symbolic")
        self._copy_btn.add_css_class("flat")
        self._copy_btn.set_tooltip_text("Copy details (Ctrl+C)")
        self._copy_btn.set_sensitive(False)
        self._copy_btn.connect("clicked", self._on_copy_clicked)
        normal_actions.append(self._copy_btn)

        self._stop_trigger_btn = Gtk.Button(label="Stop")
        self._stop_trigger_btn.add_css_class("destructive-action")
        self._stop_trigger_btn.set_tooltip_text("Stop process or service (Delete)")
        self._stop_trigger_btn.set_sensitive(False)
        self._stop_trigger_btn.connect("clicked", lambda *_: self._show_inline_confirm())
        normal_actions.append(self._stop_trigger_btn)

        self._action_stack.add_named(normal_actions, "normal")

        # Page 2: Inline single-window confirmation (no popup window!)
        confirm_actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)

        self._confirm_term_btn = Gtk.Button(label="Stop (SIGTERM)")
        self._confirm_term_btn.add_css_class("suggested-action")
        self._confirm_term_btn.connect(
            "clicked", lambda *_: self._execute_inline_kill(force=False)
        )
        confirm_actions.append(self._confirm_term_btn)

        self._confirm_kill_btn = Gtk.Button(label="Force (SIGKILL)")
        self._confirm_kill_btn.add_css_class("destructive-action")
        self._confirm_kill_btn.connect(
            "clicked", lambda *_: self._execute_inline_kill(force=True)
        )
        confirm_actions.append(self._confirm_kill_btn)

        self._confirm_unit_btn = Gtk.Button(label="Stop Service")
        self._confirm_unit_btn.add_css_class("destructive-action")
        self._confirm_unit_btn.set_visible(False)
        self._confirm_unit_btn.connect(
            "clicked", lambda *_: self._execute_inline_stop_unit()
        )
        confirm_actions.append(self._confirm_unit_btn)

        cancel_btn = Gtk.Button(label="Cancel")
        cancel_btn.add_css_class("flat")
        cancel_btn.connect("clicked", lambda *_: self._cancel_inline_confirm())
        confirm_actions.append(cancel_btn)

        self._action_stack.add_named(confirm_actions, "confirm")
        bottom_bar.append(self._action_stack)

        root_box.append(bottom_bar)

        self._rebuild_columns()

    def _build_view_popover(self) -> Gtk.Popover:
        popover = Gtk.Popover()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        box.set_margin_top(12)
        box.set_margin_bottom(12)
        box.set_margin_start(14)
        box.set_margin_end(14)

        # Section 1: Quick Filters inside Popover (keeps main window clean)
        filt_heading = Gtk.Label(label="Filters")
        filt_heading.set_xalign(0.0)
        filt_heading.add_css_class("heading")
        box.append(filt_heading)

        grid = Gtk.Grid(column_spacing=10, row_spacing=6)
        self._protocol_dropdown = Gtk.DropDown.new_from_strings(
            ["All Protocols", "TCP Only", "UDP Only"]
        )
        self._scope_dropdown = Gtk.DropDown.new_from_strings(
            ["All Scopes", "Loopback", "Wildcard", "Interface", "Multicast"]
        )
        self._attribution_dropdown = Gtk.DropDown.new_from_strings(
            ["All Owners", "My Processes", "System"]
        )
        self._restore_filter_dropdowns()

        for row_idx, (title, dd) in enumerate(
            (
                ("Protocol", self._protocol_dropdown),
                ("Scope", self._scope_dropdown),
                ("Owner", self._attribution_dropdown),
            )
        ):
            lbl = Gtk.Label(label=title)
            lbl.set_xalign(0.0)
            lbl.add_css_class("dim-label")
            dd.set_hexpand(True)
            dd.connect("notify::selected", self._on_filter_dropdown_changed)
            grid.attach(lbl, 0, row_idx, 1, 1)
            grid.attach(dd, 1, row_idx, 1, 1)
        box.append(grid)

        # Behavior toggles
        self._group_switch = Gtk.CheckButton(
            label="Group multi-interface ports (e.g. ×10)"
        )
        self._group_switch.set_active(self._view_config.group_interfaces)
        self._group_switch.connect("toggled", self._on_group_interfaces_toggled)
        box.append(self._group_switch)

        self._auto_switch = Gtk.CheckButton(
            label="Auto-refresh every 3 seconds"
        )
        self._auto_switch.set_active(self._view_config.auto_refresh)
        self._auto_switch.connect("toggled", self._on_auto_refresh_toggled)
        box.append(self._auto_switch)

        sep = Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL)
        sep.set_margin_top(2)
        sep.set_margin_bottom(2)
        box.append(sep)

        # Section 2: Visible Columns (2-column compact grid)
        col_heading_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        col_heading = Gtk.Label(label="Columns")
        col_heading.set_xalign(0.0)
        col_heading.set_hexpand(True)
        col_heading.add_css_class("heading")
        col_heading_row.append(col_heading)

        default_btn = Gtk.Button(label="Default (3)")
        default_btn.add_css_class("flat")
        default_btn.set_tooltip_text("Reset to PID, Name, Port")
        default_btn.connect("clicked", self._on_preset_default_clicked)
        col_heading_row.append(default_btn)

        all_btn = Gtk.Button(label="All (12)")
        all_btn.add_css_class("flat")
        all_btn.connect("clicked", self._on_preset_all_clicked)
        col_heading_row.append(all_btn)
        box.append(col_heading_row)

        col_grid = Gtk.Grid(column_spacing=12, row_spacing=4)
        for idx, (col_key, col_label) in enumerate(ALL_COLUMNS):
            chk = Gtk.CheckButton(label=col_label)
            chk.set_active(col_key in self._view_config.visible_columns)
            chk.connect("toggled", self._on_column_check_toggled, col_key)
            self._column_check_buttons[col_key] = chk
            col_grid.attach(chk, idx % 2, idx // 2, 1, 1)
        box.append(col_grid)

        popover.set_child(box)
        return popover

    def _on_mode_pill_toggled(
        self, button: Gtk.ToggleButton, mode: ConnectionMode
    ) -> None:
        if self._updating_filters or not button.get_active():
            return
        filt = self._current_filter(override_mode=mode)
        self._view_config = self._view_config.with_filters(
            protocol=filt.protocol,
            bind_scope=filt.bind_scope,
            attribution=filt.attribution,
            connection_mode=mode,
        )
        self._config_store.save(self._view_config)
        self.refresh_bindings()

    def _sync_column_checkboxes(self) -> None:
        self._updating_checks = True
        try:
            for key, btn in self._column_check_buttons.items():
                btn.set_active(key in self._view_config.visible_columns)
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

    def _on_auto_refresh_toggled(self, button: Gtk.CheckButton) -> None:
        self._view_config = self._view_config.with_auto_refresh(button.get_active())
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

    def _current_filter(
        self, override_mode: Optional[ConnectionMode] = None
    ) -> BindingFilter:
        query = self._search_entry.get_text()
        connection_mode = override_mode or self._view_config.connection_mode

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
        lbl.set_margin_top(6)
        lbl.set_margin_bottom(6)
        lbl.set_margin_start(8)
        lbl.set_margin_end(8)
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

        if len(displayed) == total_for_mode:
            self._count_label.set_label(f"{len(displayed)}")
        else:
            self._count_label.set_label(f"{len(displayed)}/{total_for_mode}")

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
        self._cancel_inline_confirm()
        item = selection.get_selected_item()
        if isinstance(item, BindingRowItem):
            self._update_detail_panel(item.binding)
        else:
            self._update_detail_panel(None)

    def _update_detail_panel(self, binding: Optional[PortBinding]) -> None:
        self._selected_binding = binding
        if binding is None:
            self._detail_title.set_label("No matching Port Bindings")
            self._detail_meta.set_label("")
            self._browser_btn.set_sensitive(False)
            self._folder_btn.set_sensitive(False)
            self._copy_btn.set_sensitive(False)
            self._stop_trigger_btn.set_sensitive(False)
            return

        pid_part = f"PID {binding.pid}" if binding.pid is not None else "System"
        cwd_part = f"  •  {binding.cwd}" if binding.cwd else ""
        unit_part = f"  •  {binding.managed_unit}" if binding.managed_unit else ""
        self._detail_title.set_label(
            f":{binding.port}/{binding.protocol.value}   {binding.name} ({pid_part}){unit_part}{cwd_part}"
        )

        addresses_text = format_binding_field(binding, "local_address")
        meta_lines = [
            f"Addresses ({binding.interface_count}): {addresses_text} ({binding.bind_scope.value})  •  State: {binding.state}  •  Peer: {binding.peer_endpoint}  •  Owner: {format_binding_field(binding, 'owner')}",
            f"Command:   {binding.cmdline or '—'}",
            f"Directory: {binding.cwd or '—'}",
        ]
        self._detail_meta.set_label("\n".join(meta_lines))

        self._browser_btn.set_sensitive(binding.protocol == Protocol.TCP)
        self._folder_btn.set_sensitive(bool(binding.cwd))
        self._copy_btn.set_sensitive(True)
        self._stop_trigger_btn.set_sensitive(
            (not binding.is_unattributed) or bool(binding.managed_unit)
        )

    def _show_inline_confirm(self) -> None:
        if self._selected_binding is None:
            return
        b = self._selected_binding
        if b.is_unattributed and not b.managed_unit:
            return
        self._confirm_term_btn.set_visible(not b.is_unattributed)
        self._confirm_kill_btn.set_visible(not b.is_unattributed)
        if b.managed_unit:
            self._confirm_unit_btn.set_visible(True)
            self._confirm_unit_btn.set_label(f"Stop {b.managed_unit}")
        else:
            self._confirm_unit_btn.set_visible(False)
        self._action_stack.set_visible_child_name("confirm")

    def _cancel_inline_confirm(self) -> None:
        if hasattr(self, "_action_stack"):
            self._action_stack.set_visible_child_name("normal")

    def _execute_inline_kill(self, force: bool) -> None:
        self._cancel_inline_confirm()
        if self._selected_binding is None or self._selected_binding.pid is None:
            return
        outcome = self._inspector.kill_pid(self._selected_binding.pid, force=force)
        self._show_toast(outcome.message)
        self._on_manual_refresh_clicked()

    def _execute_inline_stop_unit(self) -> None:
        self._cancel_inline_confirm()
        if self._selected_binding is None or not self._selected_binding.managed_unit:
            return
        outcome = self._inspector.stop_unit(self._selected_binding.managed_unit)
        self._show_toast(outcome.message)
        self._on_manual_refresh_clicked()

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
        self._show_toast(f"Opening {url}…")

    def _on_open_folder_clicked(self, *_: object) -> None:
        if self._selected_binding is None or not self._selected_binding.cwd:
            return
        cwd = self._selected_binding.cwd
        subprocess.Popen(
            ["xdg-open", cwd],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._show_toast(f"Opening {cwd}…")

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
            self._show_toast(f"Copied Port {b.port} ({b.name})")

    def _on_elevate_clicked(self, *_: object) -> None:
        if self._adapter.elevated:
            self._adapter.clear_elevated_snapshot()
            self._elevate_btn.set_icon_name("changes-prevent-symbolic")
            self._show_toast("Returned to unprivileged view")
            self.refresh_bindings()
            return

        if self._adapter.refresh_elevated_snapshot():
            self._elevate_btn.set_icon_name("changes-allow-symbolic")
            self._show_toast("Unlocked system ports via Polkit")
            self.refresh_bindings()
        else:
            self._show_toast("Polkit elevation cancelled")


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
