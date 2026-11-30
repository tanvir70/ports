"""Command-line and Desktop GUI entrypoint for Ubuntu Port Inspector."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional, Sequence

from ports_app.inspector import (
    ALL_COLUMNS,
    BindScope,
    BindingFilter,
    ConnectionMode,
    DEFAULT_COLUMNS,
    PortBinding,
    PortInspector,
    Protocol,
    VALID_COLUMN_KEYS,
    ViewConfigStore,
)
from ports_app.linux_adapter import LinuxSystemAdapter

_MAX_CLI_CELL_WIDTH = 72


def _truncate_cell(value: str, limit: int = _MAX_CLI_CELL_WIDTH) -> str:
    if len(value) <= limit:
        return value
    return value[: limit - 1] + "…"


def format_table(
    inspector: PortInspector,
    bindings: Sequence[PortBinding],
    columns: Sequence[str] = DEFAULT_COLUMNS,
) -> str:
    active_cols = tuple(c for c in columns if c in VALID_COLUMN_KEYS) or DEFAULT_COLUMNS
    headers = dict(ALL_COLUMNS)
    raw_rows = inspector.project_rows(bindings, active_cols)
    rows = [
        {col: _truncate_cell(row[col]) for col in active_cols}
        for row in raw_rows
    ]

    widths = {col: len(headers[col]) for col in active_cols}
    for row in rows:
        for col in active_cols:
            widths[col] = max(widths[col], len(row[col]))

    header_line = "  ".join(headers[col].ljust(widths[col]) for col in active_cols)
    divider_line = "  ".join("-" * widths[col] for col in active_cols)
    body_lines = [
        "  ".join(row[col].ljust(widths[col]) for col in active_cols) for row in rows
    ]
    return "\n".join([header_line, divider_line, *body_lines])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ports",
        description=(
            "Ubuntu Port Inspector — Native GTK4/Libadwaita desktop application and CLI "
            "showing open ports, active connections, and the applications or services using them."
        ),
    )
    parser.add_argument(
        "query",
        nargs="?",
        default="",
        help="Optional filter query (port number, application name, service, PID, or directory)",
    )
    parser.add_argument(
        "--cli",
        action="store_true",
        help="Print open ports in the terminal instead of launching the desktop GUI",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output matching Port Bindings as JSON (implies --cli)",
    )
    parser.add_argument(
        "--columns",
        type=str,
        default="",
        help=(
            f"Comma-separated columns to display (default: {','.join(DEFAULT_COLUMNS)}; "
            f"available: {','.join(VALID_COLUMN_KEYS)})"
        ),
    )
    parser.add_argument(
        "--all-columns",
        action="store_true",
        help="Display all available columns",
    )
    parser.add_argument(
        "--save-columns",
        action="store_true",
        help="Save the selected --columns / --all-columns as the new default View Configuration",
    )
    parser.add_argument(
        "--mode",
        choices=["listening", "active", "all"],
        default=None,
        help="Connection Mode: listening (default), active (ESTABLISHED), or all",
    )
    parser.add_argument(
        "--group-interfaces",
        dest="group_interfaces",
        action="store_true",
        default=None,
        help="Group multi-interface bindings sharing (PID, Name, Port) into one row",
    )
    parser.add_argument(
        "--no-group-interfaces",
        dest="group_interfaces",
        action="store_false",
        help="Show every individual interface binding as its own row",
    )
    parser.add_argument(
        "--tcp",
        action="store_true",
        help="Filter to TCP ports only",
    )
    parser.add_argument(
        "--udp",
        action="store_true",
        help="Filter to UDP ports only",
    )
    parser.add_argument(
        "--scope",
        choices=["loopback", "wildcard", "interface", "multicast"],
        default=None,
        help="Filter by Bind Scope",
    )
    parser.add_argument(
        "--kill",
        type=int,
        metavar="PORT",
        default=None,
        help="Terminate the Owning Application holding PORT (SIGTERM, or SIGKILL with --force)",
    )
    parser.add_argument(
        "--stop-unit",
        type=str,
        metavar="UNIT",
        default=None,
        help="Stop a Managed Unit (systemd service or docker:<id>)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Use SIGKILL when combined with --kill PORT",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    store = ViewConfigStore()
    config = store.load()

    if args.all_columns:
        selected_columns = VALID_COLUMN_KEYS
    elif args.columns:
        parsed = tuple(
            c.strip().lower()
            for c in args.columns.split(",")
            if c.strip().lower() in VALID_COLUMN_KEYS
        )
        selected_columns = parsed or DEFAULT_COLUMNS
    else:
        selected_columns = config.visible_columns

    if args.save_columns:
        config = config.with_default_columns()
        for key in VALID_COLUMN_KEYS:
            config = config.with_column_toggled(key, key in selected_columns)
        store.save(config)

    adapter = LinuxSystemAdapter()
    inspector = PortInspector(adapter)

    if args.stop_unit:
        outcome = inspector.stop_unit(args.stop_unit)
        stream = sys.stdout if outcome.ok else sys.stderr
        print(outcome.message, file=stream)
        return 0 if outcome.ok else 1

    protocol_filter: Optional[Protocol] = None
    if args.tcp and not args.udp:
        protocol_filter = Protocol.TCP
    elif args.udp and not args.tcp:
        protocol_filter = Protocol.UDP

    if args.kill is not None:
        outcome = inspector.kill_by_port(
            args.kill, protocol=protocol_filter, force=args.force
        )
        stream = sys.stdout if outcome.ok else sys.stderr
        print(outcome.message, file=stream)
        return 0 if outcome.ok else 1

    use_cli = (
        args.cli
        or args.json
        or bool(args.query)
        or bool(args.columns)
        or args.all_columns
        or (args.mode is not None)
        or (args.group_interfaces is not None)
        or args.tcp
        or args.udp
        or (args.scope is not None)
    )

    if not use_cli:
        from ports_app.gui import run_gui

        return run_gui()

    scope_map = {
        "loopback": BindScope.LOOPBACK,
        "wildcard": BindScope.WILDCARD,
        "interface": BindScope.INTERFACE,
        "multicast": BindScope.MULTICAST,
    }
    bind_scope = scope_map[args.scope] if args.scope else None

    mode_str = args.mode or config.connection_mode.value
    conn_mode = ConnectionMode(mode_str)

    bindings = inspector.list_bindings(
        BindingFilter(
            query=args.query,
            protocol=protocol_filter,
            bind_scope=bind_scope,
            connection_mode=conn_mode,
        )
    )

    group_ifaces = (
        config.group_interfaces
        if args.group_interfaces is None
        else args.group_interfaces
    )
    if group_ifaces:
        bindings = inspector.group_bindings(bindings)

    try:
        if args.json:
            rows = inspector.project_rows(bindings, selected_columns)
            print(json.dumps(rows, indent=2))
            return 0

        print(format_table(inspector, bindings, selected_columns))
    except BrokenPipeError:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
