# Ubuntu Port Inspector

Ubuntu Port Inspector is a Linux desktop application that reveals which local network ports are open on the host machine and which applications own them.

## Language

**Port Binding**:
An active reservation of a transport **Protocol**, local IP address, and **Port** number on the host machine.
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

**Owning Application**:
The user-recognizable program holding a **Port Binding**, identified by its **Name** and **PID** and optionally enriched with its command line and working directory.
_Avoid_: Socket user, binary, daemon

**Name**:
The short executable or process name of an **Owning Application** (for example, `python3`, `node`, or `brave`).
_Avoid_: App label, command title, program

**PID**:
The numeric Linux operating system process identifier of an **Owning Application**, or `None` for an **Unattributed Binding**.
_Avoid_: Process number, task ID

**Unattributed Binding**:
A **Port Binding** whose **Owning Application** cannot be read by the current unprivileged user without elevated system privileges.
_Avoid_: Unknown port, hidden process, orphan socket

**View Configuration**:
The user's chosen set of visible columns (defaulting to **PID**, **Name**, and **Port**) and active filters that control which **Port Bindings** and attributes are displayed in the application.
_Avoid_: Table prefs, column layout, display state
