from pathlib import Path
import signal
import tempfile
import unittest
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ports_app.cli import format_table
from ports_app.inspector import (
    ALL_COLUMNS,
    BindScope,
    BindingFilter,
    DEFAULT_COLUMNS,
    KillOutcome,
    PortInspector,
    ProcessMeta,
    Protocol,
    ViewConfig,
    ViewConfigStore,
)


@dataclass
class FakeSystemAdapter:
    socket_table: str
    processes: Dict[int, ProcessMeta] = field(default_factory=dict)
    killed: List[Tuple[int, int]] = field(default_factory=list)
    kill_error: Optional[Exception] = None

    def read_socket_table(self) -> str:
        return self.socket_table

    def read_process_meta(self, pid: int) -> Optional[ProcessMeta]:
        return self.processes.get(pid)

    def terminate_process(self, pid: int, sig: int) -> None:
        if self.kill_error is not None:
            raise self.kill_error
        self.killed.append((pid, sig))


SAMPLE_SS_OUTPUT = """Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
udp   UNCONN 0      0      224.0.0.251:5353      0.0.0.0:*     users:(("brave",pid=44582,fd=88))
udp   UNCONN 0      0      224.0.0.251:5353      0.0.0.0:*     users:(("brave",pid=44582,fd=69))
udp   UNCONN 0      0      127.0.0.53%lo:53      0.0.0.0:*
tcp   LISTEN 0      511    127.0.0.1:3000        0.0.0.0:*     users:(("node",pid=8123,fd=21))
tcp   LISTEN 0      128    0.0.0.0:8080          0.0.0.0:*     users:(("python3",pid=45847,fd=9))
tcp   LISTEN 0      128    [::1]:5432            [::]:*        users:(("postgres",pid=1200,fd=7))
"""


class TestPortInspectorSlice1(unittest.TestCase):
    def test_lists_all_bindings_deduplicated_and_sorted_with_default_columns(self) -> None:
        adapter = FakeSystemAdapter(
            socket_table=SAMPLE_SS_OUTPUT,
            processes={
                8123: ProcessMeta(
                    cmdline="node server.js --port 3000",
                    cwd="/home/tanvirar/webapp",
                    owner="tanvirar",
                ),
                45847: ProcessMeta(
                    cmdline="python3 -m http.server 8080",
                    cwd="/home/tanvirar/api",
                    owner="tanvirar",
                ),
            },
        )
        inspector = PortInspector(adapter)

        bindings = inspector.list_bindings()

        # 2 duplicate brave FDs on 224.0.0.251:5353 collapse into 1 Port Binding -> total 5 bindings
        self.assertEqual(len(bindings), 5)

        # Sorted by Port ascending: 53, 3000, 5353, 5432, 8080
        self.assertEqual([b.port for b in bindings], [53, 3000, 5353, 5432, 8080])

        # Check unattributed system port 53 (%lo stripped from local_address, Loopback scope)
        dns = bindings[0]
        self.assertIsNone(dns.pid)
        self.assertEqual(dns.name, "System (sudo required)")
        self.assertEqual(dns.local_address, "127.0.0.53")
        self.assertEqual(dns.interface, "lo")
        self.assertEqual(dns.bind_scope, BindScope.LOOPBACK)
        self.assertTrue(dns.is_unattributed)

        # Check enriched node process on 3000
        node_binding = bindings[1]
        self.assertEqual(node_binding.pid, 8123)
        self.assertEqual(node_binding.name, "node")
        self.assertEqual(node_binding.port, 3000)
        self.assertEqual(node_binding.protocol, Protocol.TCP)
        self.assertEqual(node_binding.bind_scope, BindScope.LOOPBACK)
        self.assertEqual(node_binding.cmdline, "node server.js --port 3000")
        self.assertEqual(node_binding.cwd, "/home/tanvirar/webapp")

        # Check default projected row has PID, Name, Port in order
        projected = inspector.project_rows(bindings)
        self.assertEqual(
            projected[1],
            {"pid": "8123", "name": "node", "port": "3000"},
        )


class TestPortInspectorSlice2(unittest.TestCase):
    def setUp(self) -> None:
        self.adapter = FakeSystemAdapter(
            socket_table=SAMPLE_SS_OUTPUT,
            processes={
                8123: ProcessMeta(
                    cmdline="node server.js --port 3000",
                    cwd="/home/tanvirar/webapp",
                    owner="tanvirar",
                ),
                45847: ProcessMeta(
                    cmdline="python3 -m http.server 8080",
                    cwd="/home/tanvirar/api",
                    owner="tanvirar",
                ),
            },
        )
        self.inspector = PortInspector(self.adapter)

    def test_view_config_defaults_to_pid_name_port_and_persists_toggles(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = ViewConfigStore(Path(tmpdir) / "settings.json")
            cfg = store.load()
            self.assertEqual(tuple(cfg.visible_columns), DEFAULT_COLUMNS)

            # Toggle protocol and cwd on, then persist
            cfg = cfg.with_column_toggled("protocol", True).with_column_toggled("cwd", True)
            store.save(cfg)

            reloaded = store.load()
            self.assertEqual(
                tuple(reloaded.visible_columns),
                ("pid", "name", "port", "protocol", "cwd"),
            )

            # Show all preset and reset to default preset
            all_cfg = reloaded.with_all_columns()
            self.assertEqual(
                tuple(all_cfg.visible_columns),
                tuple(key for key, _ in ALL_COLUMNS),
            )
            reset_cfg = all_cfg.with_default_columns()
            self.assertEqual(tuple(reset_cfg.visible_columns), DEFAULT_COLUMNS)

    def test_filters_by_query_protocol_bind_scope_and_attribution(self) -> None:
        # Filter by query (port number or app name or cwd)
        by_port = self.inspector.list_bindings(BindingFilter(query="8080"))
        self.assertEqual([b.port for b in by_port], [8080])

        by_cwd = self.inspector.list_bindings(BindingFilter(query="webapp"))
        self.assertEqual([b.port for b in by_cwd], [3000])

        # Filter by Protocol
        udp_only = self.inspector.list_bindings(BindingFilter(protocol=Protocol.UDP))
        self.assertEqual([b.port for b in udp_only], [53, 5353])

        # Filter by BindScope
        wildcard_only = self.inspector.list_bindings(BindingFilter(bind_scope=BindScope.WILDCARD))
        self.assertEqual([b.port for b in wildcard_only], [8080])

        # Filter by attribution
        user_only = self.inspector.list_bindings(BindingFilter(attribution="attributed"))
        self.assertEqual([b.port for b in user_only], [3000, 5353, 5432, 8080])

        system_only = self.inspector.list_bindings(BindingFilter(attribution="unattributed"))
        self.assertEqual([b.port for b in system_only], [53])


class TestPortInspectorSlice3(unittest.TestCase):
    def setUp(self) -> None:
        self.adapter = FakeSystemAdapter(socket_table=SAMPLE_SS_OUTPUT)
        self.inspector = PortInspector(self.adapter)

    def test_kill_by_port_terminates_owning_application(self) -> None:
        outcome = self.inspector.kill_by_port(3000)
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.status, "terminated")
        self.assertEqual(outcome.pids, (8123,))
        self.assertEqual(self.adapter.killed, [(8123, signal.SIGTERM)])

        # Force kill sends SIGKILL
        force_outcome = self.inspector.kill_by_port(8080, force=True)
        self.assertTrue(force_outcome.ok)
        self.assertEqual(self.adapter.killed[-1], (45847, signal.SIGKILL))

    def test_kill_by_port_handles_not_found_unattributed_and_permission_denied(self) -> None:
        missing = self.inspector.kill_by_port(9999)
        self.assertFalse(missing.ok)
        self.assertEqual(missing.status, "not_found")

        unattributed = self.inspector.kill_by_port(53)
        self.assertFalse(unattributed.ok)
        self.assertEqual(unattributed.status, "unattributed")

        self.adapter.kill_error = PermissionError("Operation not permitted")
        denied = self.inspector.kill_by_port(3000)
        self.assertFalse(denied.ok)
        self.assertEqual(denied.status, "permission_denied")


class TestPortInspectorSlice4CliAndGui(unittest.TestCase):
    def test_format_table_renders_default_pid_name_port_and_custom_columns(self) -> None:
        adapter = FakeSystemAdapter(socket_table=SAMPLE_SS_OUTPUT)
        inspector = PortInspector(adapter)
        bindings = inspector.list_bindings(BindingFilter(query="3000"))

        default_table = format_table(inspector, bindings)
        lines = default_table.splitlines()
        self.assertIn("PID", lines[0])
        self.assertIn("Name", lines[0])
        self.assertIn("Port", lines[0])
        self.assertNotIn("Protocol", lines[0])
        self.assertIn("8123", lines[2])
        self.assertIn("node", lines[2])
        self.assertIn("3000", lines[2])

        custom_table = format_table(
            inspector,
            bindings,
            columns=("pid", "name", "port", "protocol", "bind_scope"),
        )
        custom_header = custom_table.splitlines()[0]
        self.assertIn("Protocol", custom_header)
        self.assertIn("Bind Scope", custom_header)

    def test_collapses_identical_projected_rows_when_address_column_hidden(self) -> None:
        multi_iface_ss = """Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
udp UNCONN 0 0 10.0.0.1:3702 0.0.0.0:* users:(("python3",pid=45847,fd=10))
udp UNCONN 0 0 172.17.0.1:3702 0.0.0.0:* users:(("python3",pid=45847,fd=16))
tcp LISTEN 0 128 127.0.0.53%lo:53 0.0.0.0:*
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*
"""
        inspector = PortInspector(FakeSystemAdapter(socket_table=multi_iface_ss))
        all_bindings = inspector.list_bindings()
        self.assertEqual(len(all_bindings), 4)

        # In default (pid, name, port) view, identical (pid, name, port) rows collapse to 2 unique rows
        collapsed_default = inspector.collapse_for_columns(all_bindings, DEFAULT_COLUMNS)
        self.assertEqual(len(collapsed_default), 2)

        # When protocol and local_address are visible, all 4 distinct bindings remain visible
        expanded = inspector.collapse_for_columns(
            all_bindings,
            ("pid", "name", "port", "protocol", "local_address"),
        )
        self.assertEqual(len(expanded), 4)


if __name__ == "__main__":
    unittest.main()
