# Ubuntu Port Inspector

Ubuntu Port Inspector is a Linux desktop application that reveals which local network ports are open or actively connected on the host machine and which applications, systemd services, or containers own them.

## Language

**Port Binding**:
An active reservation or connection of a transport **Protocol**, local IP address, and **Port** number on the host machine, optionally connected to a **Peer Endpoint**.
_Avoid_: Socket row, connection entry, listener

**Port**:
The numeric transport endpoint (`1`–`65535`) associated with a **Port Binding**.
_Avoid_: Endpoint number, service port

**Protocol**:
The transport layer protocol (`TCP` or `UDP`) of a **Port Binding**.
_Avoid_: Netid, transport type

**Bind Scope**:
The reachability classification of a **Port Binding** based on its local IP address: `Loopback` (only reachable on this machine), `Wildcard` (listening on all network interfaces), `Interface` (bound to a specific LAN or virtual interface IP), or `Multicast`.
_Avoid_: Exposure level, visibility, address type

**Connection Mode**:
Whether the user is inspecting `Listening` ports (`LISTEN` and `UNCONN`), `Active` established connections (`ESTAB`), or `All` sockets.
_Avoid_: Socket state tab, traffic mode

**Peer Endpoint**:
The remote `Address:Port` connected to a **Port Binding** when inspecting active connections (`*:*` for unconnected listening sockets).
_Avoid_: Remote host, destination socket

**Owning Application**:
The user-recognizable program holding a **Port Binding**, identified by its **Name** and **PID** and optionally enriched with its command line, working directory, and **Managed Unit**.
_Avoid_: Socket user, binary, daemon

**Name**:
The short executable or process name of an **Owning Application** (for example, `python3`, `node`, or `brave`), or a resolved **Service Hint** for an **Unattributed Binding**.
_Avoid_: App label, command title, program

**PID**:
The numeric Linux operating system process identifier of an **Owning Application**, or `None` for an **Unattributed Binding**.
_Avoid_: Process number, task ID

**Service Hint**:
The well-known service or developer daemon label inferred from the **Port** number (such as `PostgreSQL` for `5432`, `Ollama` for `11434`, or `MongoDB` for `27017`) when an **Unattributed Binding** hides its **PID**.
_Avoid_: Guessed app, fallback port name

**Managed Unit**:
The systemd service unit (such as `ollama.service` or `postgresql.service`) or Docker container that supervises an **Owning Application**, detected from `/proc/<pid>/cgroup`.
_Avoid_: Cgroup path, supervisor, parent daemon

**Unattributed Binding**:
A **Port Binding** whose **Owning Application** cannot be read by the current unprivileged user without elevated system privileges.
_Avoid_: Unknown port, hidden process, orphan socket

**View Configuration**:
The user's chosen set of visible columns (defaulting to **PID**, **Name**, and **Port**), multi-interface grouping preference, and active filters that control which **Port Bindings** and attributes are displayed in the application.
_Avoid_: Table prefs, column layout, display state
