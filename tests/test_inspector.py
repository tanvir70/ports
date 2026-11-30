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
    ConnectionMode,
    DEFAULT_COLUMNS,
    KillOutcome,
    PortInspector,
    ProcessMeta,
    Protocol,
    ViewConfig,
    ViewConfigStore,
    extract_managed_unit,
    resolve_service_hint,
)
from ports_app.linux_adapter import LinuxSystemAdapter


@dataclass
class FakeSystemAdapter:
    socket_table: str
    processes: Dict[int, ProcessMeta] = field(default_factory=dict)
    killed: List[Tuple[int, int]] = field(default_factory=list)
    stopped_units: List[str] = field(default_factory=list)
    kill_error: Optional[Exception] = None
    current_user: str = "tanvirar"

    def read_socket_table(self) -> str:
        return self.socket_table

    def read_process_meta(self, pid: int) -> Optional[ProcessMeta]:
        return self.processes.get(pid)

    def terminate_process(self, pid: int, sig: int) -> None:
        if self.kill_error is not None:
            raise self.kill_error
        self.killed.append((pid, sig))

    def stop_managed_unit(self, unit: str) -> None:
        if self.kill_error is not None:
            raise self.kill_error
        self.stopped_units.append(unit)

    def get_current_user(self) -> str:
        return self.current_user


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

        # Check unattributed system port 53 (%lo stripped from local_address, Loopback scope, Service Hint resolved)
        dns = bindings[0]
        self.assertIsNone(dns.pid)
        self.assertEqual(dns.service_hint, "DNS")
        self.assertEqual(dns.name, "System • DNS (sudo required)")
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

            # Toggle protocol and cwd on, plus group_interfaces and filters, then persist
            cfg = (
                cfg.with_column_toggled("protocol", True)
                .with_column_toggled("cwd", True)
                .with_group_interfaces(False)
                .with_filters(
                    protocol=Protocol.TCP,
                    bind_scope=BindScope.LOOPBACK,
                    attribution="attributed",
                    connection_mode=ConnectionMode.ACTIVE,
                )
            )
            store.save(cfg)

            reloaded = store.load()
            self.assertEqual(
                tuple(reloaded.visible_columns),
                ("pid", "name", "port", "protocol", "cwd"),
            )
            self.assertFalse(reloaded.group_interfaces)
            self.assertEqual(reloaded.protocol_filter, Protocol.TCP)
            self.assertEqual(reloaded.bind_scope_filter, BindScope.LOOPBACK)
            self.assertEqual(reloaded.attribution_filter, "attributed")
            self.assertEqual(reloaded.connection_mode, ConnectionMode.ACTIVE)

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


class TestPortInspectorSlice5ServiceHintsUnitsAndGrouping(unittest.TestCase):
    def test_resolves_well_known_developer_and_system_service_hints(self) -> None:
        self.assertEqual(resolve_service_hint(5432, Protocol.TCP), "PostgreSQL")
        self.assertEqual(resolve_service_hint(11434, Protocol.TCP), "Ollama")
        self.assertEqual(resolve_service_hint(27017, Protocol.TCP), "MongoDB")
        self.assertEqual(resolve_service_hint(6379, Protocol.TCP), "Redis")
        self.assertEqual(resolve_service_hint(53, Protocol.UDP), "DNS")
        self.assertEqual(resolve_service_hint(631, Protocol.TCP), "CUPS")

    def test_extracts_managed_systemd_service_and_docker_container_from_cgroup(self) -> None:
        self.assertEqual(
            extract_managed_unit("0::/system.slice/ollama.service\n"),
            "ollama.service",
        )
        self.assertEqual(
            extract_managed_unit(
                "0::/system.slice/system-postgresql.slice/postgresql@16-main.service\n"
            ),
            "postgresql@16-main.service",
        )
        self.assertEqual(
            extract_managed_unit(
                "0::/system.slice/docker-9f8e7d6c5b4a3210fedcba9876543210.scope\n"
            ),
            "docker:9f8e7d6c5b4a",
        )
        # User desktop session processes under /user.slice/ should not report user@ or org.gnome.Shell as a Managed Unit
        self.assertEqual(
            extract_managed_unit(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/vte-spawn-123.scope\n"
            ),
            "",
        )
        self.assertEqual(
            extract_managed_unit(
                "0::/user.slice/user-1000.slice/user@1000.service/session.slice/org.gnome.Shell@ubuntu.service\n"
            ),
            "",
        )

    def test_groups_multi_interface_bindings_and_stops_managed_unit(self) -> None:
        ss_text = """Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
udp UNCONN 0 0 10.44.66.78:3702 0.0.0.0:* users:(("python3",pid=45847,fd=10))
udp UNCONN 0 0 172.17.0.1:3702 0.0.0.0:* users:(("python3",pid=45847,fd=16))
udp UNCONN 0 0 239.255.255.250:3702 0.0.0.0:* users:(("python3",pid=45847,fd=8))
tcp LISTEN 0 128 127.0.0.1:11434 0.0.0.0:*
"""
        adapter = FakeSystemAdapter(
            socket_table=ss_text,
            processes={
                45847: ProcessMeta(
                    cmdline="python3 /usr/bin/wsdd",
                    cwd="/home/tanvirar",
                    owner="tanvirar",
                    managed_unit="wsdd.service",
                )
            },
        )
        inspector = PortInspector(adapter)
        bindings = inspector.list_bindings()
        self.assertEqual(len(bindings), 4)

        grouped = inspector.group_bindings(bindings)
        self.assertEqual(len(grouped), 2)

        wsdd_group = grouped[0]
        self.assertEqual(wsdd_group.port, 3702)
        self.assertEqual(wsdd_group.interface_count, 3)
        self.assertEqual(
            wsdd_group.bound_addresses,
            ("10.44.66.78", "172.17.0.1", "239.255.255.250"),
        )
        self.assertEqual(wsdd_group.managed_unit, "wsdd.service")

        ollama_binding = grouped[1]
        self.assertEqual(ollama_binding.port, 11434)
        self.assertEqual(ollama_binding.name, "System • Ollama (sudo required)")

        stop_res = inspector.stop_unit("wsdd.service")
        self.assertTrue(stop_res.ok)
        self.assertEqual(adapter.stopped_units, ["wsdd.service"])


class TestPortInspectorSlice6ActiveConnectionsAndPolkit(unittest.TestCase):
    def test_filters_listening_vs_active_connections_and_elevated_owners(self) -> None:
        mixed_ss = """Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 128 127.0.0.1:11434 0.0.0.0:* users:(("ollama",pid=950,fd=3))
tcp ESTAB 0 0 127.0.0.1:52100 127.0.0.1:11434 users:(("python3",pid=48100,fd=7))
tcp TIME-WAIT 0 0 127.0.0.1:39978 127.0.0.1:11434
udp UNCONN 0 0 10.44.66.78:39391 104.18.41.41:443 users:(("brave",pid=44629,fd=55))
"""
        adapter = FakeSystemAdapter(
            socket_table=mixed_ss,
            current_user="tanvirar",
            processes={
                950: ProcessMeta(
                    cmdline="/usr/local/bin/ollama serve",
                    cwd="/usr/share/ollama",
                    owner="ollama",
                    managed_unit="ollama.service",
                ),
                48100: ProcessMeta(
                    cmdline="python3 chat_client.py",
                    cwd="/home/tanvirar/ai",
                    owner="tanvirar",
                ),
            },
        )
        inspector = PortInspector(adapter)

        # Default mode is LISTENING (excludes ESTAB, TIME-WAIT, and connected UDP peers)
        listening = inspector.list_bindings()
        self.assertEqual([b.port for b in listening], [11434])

        # ACTIVE mode returns ESTAB sockets and connected UDP peers with Peer Endpoint
        active = inspector.list_bindings(
            BindingFilter(connection_mode=ConnectionMode.ACTIVE)
        )
        self.assertEqual([b.port for b in active], [39391, 52100])
        self.assertEqual(active[1].peer_endpoint, "127.0.0.1:11434")

        # ALL mode returns all 4 sockets (including TIME-WAIT)
        both = inspector.list_bindings(
            BindingFilter(connection_mode=ConnectionMode.ALL)
        )
        self.assertEqual([b.port for b in both], [11434, 39391, 39978, 52100])

        # Even when elevated (ollama has PID 950), "My Processes" (attributed) only includes current_user ("tanvirar")
        my_procs = inspector.list_bindings(
            BindingFilter(
                connection_mode=ConnectionMode.ALL,
                attribution="attributed",
            )
        )
        self.assertEqual([b.port for b in my_procs], [39391, 52100])

        system_procs = inspector.list_bindings(
            BindingFilter(
                connection_mode=ConnectionMode.ALL,
                attribution="unattributed",
            )
        )
        self.assertEqual([b.port for b in system_procs], [11434, 39978])

    def test_linux_adapter_hydrates_elevated_polkit_json_snapshot(self) -> None:
        import json

        adapter = LinuxSystemAdapter()
        payload = json.dumps(
            {
                "socket_table": 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\ntcp LISTEN 0 128 127.0.0.1:11434 0.0.0.0:* users:(("ollama",pid=950,fd=3))\n',
                "processes": {
                    "950": {
                        "cmdline": "/usr/bin/ollama serve",
                        "cwd": "/var/lib/ollama",
                        "owner": "ollama",
                        "cgroup": "0::/system.slice/ollama.service\n",
                    }
                },
            }
        )
        adapter.load_elevated_snapshot_json(payload)
        self.assertTrue(adapter.elevated)
        meta = adapter.read_process_meta(950)
        self.assertIsNotNone(meta)
        assert meta is not None
        self.assertEqual(meta.cmdline, "/usr/bin/ollama serve")
        self.assertEqual(meta.cwd, "/var/lib/ollama")
        self.assertEqual(meta.owner, "ollama")
        self.assertEqual(meta.managed_unit, "ollama.service")


if __name__ == "__main__":
    unittest.main()
