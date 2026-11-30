"""Deep module for inspecting, filtering, configuring, grouping, and terminating Linux Port Bindings."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
import ipaddress
import json
from pathlib import Path
import re
import signal
import socket
from typing import Dict, Iterable, List, Optional, Protocol as TypingProtocol, Sequence, Tuple


class Protocol(str, Enum):
    TCP = "TCP"
    UDP = "UDP"


class BindScope(str, Enum):
    LOOPBACK = "Loopback"
    WILDCARD = "Wildcard"
    INTERFACE = "Interface"
    MULTICAST = "Multicast"


class ConnectionMode(str, Enum):
    LISTENING = "listening"
    ACTIVE = "active"
    ALL = "all"


@dataclass(frozen=True)
class ProcessMeta:
    cmdline: str = ""
    cwd: str = ""
    owner: str = ""
    managed_unit: str = ""


@dataclass(frozen=True)
class KillOutcome:
    ok: bool
    status: str  # "terminated" | "not_found" | "unattributed" | "permission_denied" | "error"
    message: str
    pids: Tuple[int, ...] = ()


@dataclass(frozen=True)
class PortBinding:
    protocol: Protocol
    state: str
    local_address: str
    port: int
    pid: Optional[int]
    name: str
    bind_scope: BindScope
    interface: str = ""
    peer_endpoint: str = "*:*"
    service_hint: str = ""
    managed_unit: str = ""
    cmdline: str = ""
    cwd: str = ""
    owner: str = ""
    interface_count: int = 1
    bound_addresses: Tuple[str, ...] = ()

    @property
    def is_unattributed(self) -> bool:
        return self.pid is None

    @property
    def connection_mode(self) -> ConnectionMode:
        st = self.state.upper()
        unconnected_peer = self.peer_endpoint in ("*:*", "0.0.0.0:*", "[::]:*", "")
        if st == "LISTEN":
            return ConnectionMode.LISTENING
        if self.protocol == Protocol.UDP and st == "UNCONN" and unconnected_peer:
            return ConnectionMode.LISTENING
        if st in ("ESTAB", "ESTABLISHED", "SYN-SENT", "SYN-RECV", "CLOSE-WAIT"):
            return ConnectionMode.ACTIVE
        if self.protocol == Protocol.UDP and not unconnected_peer:
            return ConnectionMode.ACTIVE
        return ConnectionMode.ALL


class SystemAdapter(TypingProtocol):
    def read_socket_table(self) -> str:
        ...

    def read_process_meta(self, pid: int) -> Optional[ProcessMeta]:
        ...

    def terminate_process(self, pid: int, sig: int) -> None:
        ...

    def stop_managed_unit(self, unit: str) -> None:
        ...

    def get_current_user(self) -> str:
        ...


DEFAULT_COLUMNS: Tuple[str, ...] = ("pid", "name", "port")

ALL_COLUMNS: Tuple[Tuple[str, str], ...] = (
    ("pid", "PID"),
    ("name", "Name"),
    ("port", "Port"),
    ("protocol", "Protocol"),
    ("local_address", "Local Address"),
    ("bind_scope", "Bind Scope"),
    ("state", "State"),
    ("peer_endpoint", "Peer Endpoint"),
    ("managed_unit", "Service / Container"),
    ("cmdline", "Command Line"),
    ("cwd", "Working Directory"),
    ("owner", "Owner"),
)

VALID_COLUMN_KEYS: Tuple[str, ...] = tuple(k for k, _ in ALL_COLUMNS)

_WELL_KNOWN_DEV_PORTS: Dict[int, str] = {
    22: "SSH",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    631: "CUPS",
    3000: "Dev Server",
    3306: "MySQL",
    3702: "WS-Discovery",
    4200: "Angular Dev",
    5000: "Flask / Web",
    5173: "Vite Dev",
    5353: "mDNS",
    5432: "PostgreSQL",
    5672: "RabbitMQ",
    6379: "Redis",
    8000: "HTTP Dev",
    8080: "HTTP Alt",
    8443: "HTTPS Alt",
    9000: "Sonar / MinIO",
    9090: "Prometheus",
    9092: "Kafka",
    9200: "Elasticsearch",
    11211: "Memcached",
    11434: "Ollama",
    27017: "MongoDB",
}

_DOCKER_CGROUP_RE = re.compile(r"docker[-/]([0-9a-f]{12,64})")
_SYSTEMD_SERVICE_RE = re.compile(r"/([^/\s]+\.service)\b")


def resolve_service_hint(port: int, protocol: Protocol = Protocol.TCP) -> str:
    """Resolve a human-readable Service Hint for a port from dev catalog or /etc/services."""
    if port in _WELL_KNOWN_DEV_PORTS:
        return _WELL_KNOWN_DEV_PORTS[port]
    try:
        raw = socket.getservbyport(port, protocol.value.lower())
        if raw:
            return raw.upper() if len(raw) <= 4 else raw
    except OSError:
        pass
    return ""


def extract_managed_unit(cgroup_text: str) -> str:
    """Extract a system-level systemd service unit or Docker container ID from `/proc/<pid>/cgroup`."""
    if not cgroup_text:
        return ""
    for line in cgroup_text.splitlines():
        docker_match = _DOCKER_CGROUP_RE.search(line)
        if docker_match:
            return f"docker:{docker_match.group(1)[:12]}"
        if "/system.slice/" in line:
            services = _SYSTEMD_SERVICE_RE.findall(line)
            if services:
                return services[-1]
    return ""


@dataclass(frozen=True)
class BindingFilter:
    query: str = ""
    protocol: Optional[Protocol] = None
    bind_scope: Optional[BindScope] = None
    attribution: str = "all"  # "all" | "attributed" | "unattributed"
    connection_mode: ConnectionMode = ConnectionMode.LISTENING

    def matches(self, binding: PortBinding, current_user: str = "") -> bool:
        if (
            self.connection_mode != ConnectionMode.ALL
            and binding.connection_mode != self.connection_mode
        ):
            return False
        if self.protocol is not None and binding.protocol != self.protocol:
            return False
        if self.bind_scope is not None and binding.bind_scope != self.bind_scope:
            return False
        if self.attribution == "attributed":
            if binding.is_unattributed:
                return False
            if current_user and binding.owner and binding.owner != current_user:
                return False
        if self.attribution == "unattributed":
            is_system_owner = bool(
                current_user and binding.owner and binding.owner != current_user
            )
            if not (binding.is_unattributed or is_system_owner):
                return False
        q = self.query.strip().lower()
        if q:
            haystack = " ".join(
                [
                    str(binding.port),
                    binding.name,
                    str(binding.pid or ""),
                    binding.protocol.value,
                    binding.local_address,
                    " ".join(binding.bound_addresses),
                    binding.bind_scope.value,
                    binding.peer_endpoint,
                    binding.service_hint,
                    binding.managed_unit,
                    binding.cmdline,
                    binding.cwd,
                    binding.owner,
                ]
            ).lower()
            if q not in haystack:
                return False
        return True


@dataclass(frozen=True)
class ViewConfig:
    visible_columns: Tuple[str, ...] = DEFAULT_COLUMNS
    auto_refresh: bool = True
    refresh_interval_sec: int = 3
    group_interfaces: bool = True
    protocol_filter: Optional[Protocol] = None
    bind_scope_filter: Optional[BindScope] = None
    attribution_filter: str = "all"
    connection_mode: ConnectionMode = ConnectionMode.LISTENING

    def __post_init__(self) -> None:
        cleaned = tuple(c for c in self.visible_columns if c in VALID_COLUMN_KEYS)
        if not cleaned:
            cleaned = DEFAULT_COLUMNS
        object.__setattr__(self, "visible_columns", cleaned)
        if self.attribution_filter not in ("all", "attributed", "unattributed"):
            object.__setattr__(self, "attribution_filter", "all")

    def with_column_toggled(self, column_key: str, enabled: bool) -> ViewConfig:
        if column_key not in VALID_COLUMN_KEYS:
            return self
        current = set(self.visible_columns)
        if enabled:
            current.add(column_key)
        else:
            current.discard(column_key)
        ordered = tuple(k for k in VALID_COLUMN_KEYS if k in current)
        if not ordered:
            ordered = DEFAULT_COLUMNS
        return replace(self, visible_columns=ordered)

    def with_all_columns(self) -> ViewConfig:
        return replace(self, visible_columns=VALID_COLUMN_KEYS)

    def with_default_columns(self) -> ViewConfig:
        return replace(self, visible_columns=DEFAULT_COLUMNS)

    def with_group_interfaces(self, enabled: bool) -> ViewConfig:
        return replace(self, group_interfaces=enabled)

    def with_auto_refresh(self, enabled: bool) -> ViewConfig:
        return replace(self, auto_refresh=enabled)

    def with_filters(
        self,
        protocol: Optional[Protocol],
        bind_scope: Optional[BindScope],
        attribution: str,
        connection_mode: ConnectionMode = ConnectionMode.LISTENING,
    ) -> ViewConfig:
        return replace(
            self,
            protocol_filter=protocol,
            bind_scope_filter=bind_scope,
            attribution_filter=attribution,
            connection_mode=connection_mode,
        )


class ViewConfigStore:
    def __init__(self, path: Optional[Path] = None) -> None:
        self._path = path or (Path.home() / ".config" / "ubuntu-ports" / "settings.json")

    @property
    def path(self) -> Path:
        return self._path

    def load(self) -> ViewConfig:
        if not self._path.exists():
            return ViewConfig()
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            cols = tuple(data.get("visible_columns", DEFAULT_COLUMNS))
            auto_refresh = bool(data.get("auto_refresh", True))
            interval = int(data.get("refresh_interval_sec", 3))
            group_ifaces = bool(data.get("group_interfaces", True))
            raw_proto = data.get("protocol_filter")
            proto = Protocol(raw_proto) if raw_proto in ("TCP", "UDP") else None
            raw_scope = data.get("bind_scope_filter")
            scope = (
                BindScope(raw_scope)
                if raw_scope in ("Loopback", "Wildcard", "Interface", "Multicast")
                else None
            )
            attribution = str(data.get("attribution_filter", "all"))
            raw_mode = data.get("connection_mode", "listening")
            mode = (
                ConnectionMode(raw_mode)
                if raw_mode in ("listening", "active", "all")
                else ConnectionMode.LISTENING
            )
            return ViewConfig(
                visible_columns=cols,
                auto_refresh=auto_refresh,
                refresh_interval_sec=max(1, interval),
                group_interfaces=group_ifaces,
                protocol_filter=proto,
                bind_scope_filter=scope,
                attribution_filter=attribution,
                connection_mode=mode,
            )
        except Exception:
            return ViewConfig()

    def save(self, config: ViewConfig) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "visible_columns": list(config.visible_columns),
            "auto_refresh": config.auto_refresh,
            "refresh_interval_sec": config.refresh_interval_sec,
            "group_interfaces": config.group_interfaces,
            "protocol_filter": config.protocol_filter.value if config.protocol_filter else None,
            "bind_scope_filter": (
                config.bind_scope_filter.value if config.bind_scope_filter else None
            ),
            "attribution_filter": config.attribution_filter,
            "connection_mode": config.connection_mode.value,
        }
        self._path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


_USERS_PATTERN = re.compile(r'\("([^"]+)",pid=(\d+),fd=\d+\)')


def _classify_bind_scope(address: str) -> BindScope:
    if address in ("0.0.0.0", "*", "::"):
        return BindScope.WILDCARD
    try:
        ip_obj = ipaddress.ip_address(address)
        if ip_obj.is_loopback:
            return BindScope.LOOPBACK
        if ip_obj.is_multicast:
            return BindScope.MULTICAST
        if ip_obj.is_unspecified:
            return BindScope.WILDCARD
    except ValueError:
        if address.startswith("127.") or address == "localhost":
            return BindScope.LOOPBACK
    return BindScope.INTERFACE


def _parse_local_endpoint(endpoint: str) -> Optional[Tuple[str, str, int]]:
    """Return (address, interface_suffix, port) from an ss Local Address:Port token."""
    if ":" not in endpoint:
        return None
    raw_host, raw_port = endpoint.rsplit(":", 1)
    try:
        port = int(raw_port)
    except ValueError:
        return None

    host = raw_host.strip()
    if host.startswith("[") and "]" in host:
        bracket_end = host.index("]")
        inside = host[1:bracket_end]
        rest = host[bracket_end + 1 :]
        if "%" in inside:
            addr, iface = inside.split("%", 1)
        elif rest.startswith("%"):
            addr, iface = inside, rest[1:]
        else:
            addr, iface = inside, ""
        return addr, iface, port

    if "%" in host:
        addr, iface = host.split("%", 1)
    else:
        addr, iface = host, ""
    return addr, iface, port


def format_binding_field(binding: PortBinding, column_key: str) -> str:
    if column_key == "pid":
        return str(binding.pid) if binding.pid is not None else "—"
    if column_key == "name":
        if binding.interface_count > 1:
            return f"{binding.name} (×{binding.interface_count})"
        return binding.name
    if column_key == "port":
        return str(binding.port)
    if column_key == "protocol":
        return binding.protocol.value
    if column_key == "local_address":
        if len(binding.bound_addresses) > 1:
            return ", ".join(binding.bound_addresses)
        if binding.interface:
            return f"{binding.local_address}%{binding.interface}"
        return binding.local_address
    if column_key == "bind_scope":
        return binding.bind_scope.value
    if column_key == "state":
        return binding.state
    if column_key == "peer_endpoint":
        return binding.peer_endpoint or "*:*"
    if column_key == "managed_unit":
        return binding.managed_unit or "—"
    if column_key == "cmdline":
        return binding.cmdline or "—"
    if column_key == "cwd":
        return binding.cwd or "—"
    if column_key == "owner":
        if binding.owner:
            return binding.owner
        return "system" if binding.is_unattributed else "—"
    raise KeyError(f"Unknown column key: {column_key}")


class PortInspector:
    """Deep module for listing, filtering, grouping, projecting, and stopping Port Bindings."""

    def __init__(self, adapter: SystemAdapter) -> None:
        self._adapter = adapter

    def _current_user(self) -> str:
        getter = getattr(self._adapter, "get_current_user", None)
        if callable(getter):
            return str(getter())
        return ""

    def list_bindings(self, filter_spec: Optional[BindingFilter] = None) -> List[PortBinding]:
        raw = self._adapter.read_socket_table()
        seen: Dict[Tuple[str, str, str, int, str, Optional[int]], PortBinding] = {}
        meta_cache: Dict[int, Optional[ProcessMeta]] = {}

        for line in raw.splitlines():
            stripped = line.strip()
            if not stripped or stripped.lower().startswith("netid"):
                continue
            parts = stripped.split(None, 6)
            if len(parts) < 5:
                continue

            raw_protocol = parts[0].upper()
            if raw_protocol not in ("TCP", "UDP"):
                continue
            protocol = Protocol(raw_protocol)
            state = parts[1]
            local_token = parts[4]
            peer_token = parts[5] if len(parts) >= 6 else "*:*"
            process_col = parts[6] if len(parts) >= 7 else ""

            parsed_ep = _parse_local_endpoint(local_token)
            if parsed_ep is None:
                continue
            address, iface, port = parsed_ep
            bind_scope = _classify_bind_scope(address)
            service_hint = resolve_service_hint(port, protocol)

            matches = _USERS_PATTERN.findall(process_col)
            if not matches:
                key = (protocol.value, address, iface, port, peer_token, None)
                if key not in seen:
                    label = (
                        f"System • {service_hint} (sudo required)"
                        if service_hint
                        else "System (sudo required)"
                    )
                    seen[key] = PortBinding(
                        protocol=protocol,
                        state=state,
                        local_address=address,
                        port=port,
                        pid=None,
                        name=label,
                        bind_scope=bind_scope,
                        interface=iface,
                        peer_endpoint=peer_token,
                        service_hint=service_hint,
                        owner="system",
                        bound_addresses=(address,),
                    )
                continue

            for proc_name, pid_str in matches:
                pid = int(pid_str)
                key = (protocol.value, address, iface, port, peer_token, pid)
                if key in seen:
                    continue
                if pid not in meta_cache:
                    meta_cache[pid] = self._adapter.read_process_meta(pid)
                meta = meta_cache[pid]
                seen[key] = PortBinding(
                    protocol=protocol,
                    state=state,
                    local_address=address,
                    port=port,
                    pid=pid,
                    name=proc_name,
                    bind_scope=bind_scope,
                    interface=iface,
                    peer_endpoint=peer_token,
                    service_hint=service_hint,
                    managed_unit=meta.managed_unit if meta else "",
                    cmdline=meta.cmdline if meta else "",
                    cwd=meta.cwd if meta else "",
                    owner=meta.owner if meta else "",
                    bound_addresses=(address,),
                )

        ordered = sorted(
            seen.values(),
            key=lambda b: (b.port, b.protocol.value, b.pid or 0, b.local_address),
        )
        active_filter = filter_spec or BindingFilter()
        cur_user = self._current_user()
        return [b for b in ordered if active_filter.matches(b, current_user=cur_user)]

    def group_bindings(self, bindings: Sequence[PortBinding]) -> List[PortBinding]:
        """Group multi-interface bindings sharing (PID, Name, Port) into a single PortBinding."""
        groups: Dict[Tuple[Optional[int], str, int], List[PortBinding]] = {}
        order: List[Tuple[Optional[int], str, int]] = []
        for b in bindings:
            key = (b.pid, b.name, b.port)
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(b)

        result: List[PortBinding] = []
        for key in order:
            members = groups[key]
            first = members[0]
            if len(members) == 1:
                result.append(first)
                continue
            unique_addrs: List[str] = []
            for m in members:
                addr_str = f"{m.local_address}%{m.interface}" if m.interface else m.local_address
                if addr_str not in unique_addrs:
                    unique_addrs.append(addr_str)
            result.append(
                replace(
                    first,
                    interface_count=len(unique_addrs),
                    bound_addresses=tuple(unique_addrs),
                )
            )
        return result

    def project_rows(
        self,
        bindings: Sequence[PortBinding],
        columns: Sequence[str] = DEFAULT_COLUMNS,
    ) -> List[Dict[str, str]]:
        active_cols = tuple(columns) if columns else DEFAULT_COLUMNS
        return [
            {col: format_binding_field(binding, col) for col in active_cols}
            for binding in bindings
        ]

    def collapse_for_columns(
        self,
        bindings: Sequence[PortBinding],
        columns: Sequence[str] = DEFAULT_COLUMNS,
    ) -> List[PortBinding]:
        """Collapse bindings that look identical under the currently visible columns."""
        active_cols = tuple(columns) if columns else DEFAULT_COLUMNS
        seen_keys: set[Tuple[str, ...]] = set()
        result: List[PortBinding] = []
        for binding in bindings:
            key = tuple(format_binding_field(binding, col) for col in active_cols)
            if key not in seen_keys:
                seen_keys.add(key)
                result.append(binding)
        return result

    def kill_pid(self, pid: int, force: bool = False) -> KillOutcome:
        sig = signal.SIGKILL if force else signal.SIGTERM
        sig_label = "SIGKILL" if force else "SIGTERM"
        try:
            self._adapter.terminate_process(pid, int(sig))
            return KillOutcome(
                ok=True,
                status="terminated",
                message=f"Sent {sig_label} to PID {pid}.",
                pids=(pid,),
            )
        except PermissionError as exc:
            return KillOutcome(
                ok=False,
                status="permission_denied",
                message=f"Permission denied stopping PID {pid}: {exc}",
                pids=(pid,),
            )
        except Exception as exc:
            return KillOutcome(
                ok=False,
                status="error",
                message=f"Failed stopping PID {pid}: {exc}",
                pids=(pid,),
            )

    def stop_unit(self, unit: str) -> KillOutcome:
        if not unit:
            return KillOutcome(
                ok=False,
                status="not_found",
                message="No Managed Unit (systemd service or container) specified.",
            )
        stopper = getattr(self._adapter, "stop_managed_unit", None)
        if not callable(stopper):
            return KillOutcome(
                ok=False,
                status="error",
                message=f"Adapter does not support stopping Managed Unit {unit}.",
            )
        try:
            stopper(unit)
            return KillOutcome(
                ok=True,
                status="terminated",
                message=f"Stopped Managed Unit {unit}.",
            )
        except PermissionError as exc:
            return KillOutcome(
                ok=False,
                status="permission_denied",
                message=f"Permission denied stopping {unit}: {exc}",
            )
        except Exception as exc:
            return KillOutcome(
                ok=False,
                status="error",
                message=f"Failed stopping {unit}: {exc}",
            )

    def kill_by_port(
        self,
        port: int,
        protocol: Optional[Protocol] = None,
        force: bool = False,
    ) -> KillOutcome:
        matching = [
            b
            for b in self.list_bindings(BindingFilter(connection_mode=ConnectionMode.ALL))
            if b.port == port and (protocol is None or b.protocol == protocol)
        ]
        if not matching:
            return KillOutcome(
                ok=False,
                status="not_found",
                message=f"No open Port Binding found on port {port}.",
            )
        target_pids = tuple(sorted({b.pid for b in matching if b.pid is not None}))
        if not target_pids:
            return KillOutcome(
                ok=False,
                status="unattributed",
                message=(
                    f"Port {port} is an Unattributed Binding owned by a system process. "
                    "Use elevated privileges (pkexec/sudo) to inspect or stop it."
                ),
            )
        sig_label = "SIGKILL" if force else "SIGTERM"
        stopped: List[int] = []
        for pid in target_pids:
            single = self.kill_pid(pid, force=force)
            if not single.ok:
                return KillOutcome(
                    ok=False,
                    status=single.status,
                    message=f"{single.message} (on port {port})",
                    pids=tuple(stopped),
                )
            stopped.append(pid)
        return KillOutcome(
            ok=True,
            status="terminated",
            message=f"Sent {sig_label} to PID(s) {', '.join(map(str, stopped))} on port {port}.",
            pids=tuple(stopped),
        )
