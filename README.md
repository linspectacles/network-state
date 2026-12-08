# Network State

**Expose. Explore. Explain.**

Network State is a standalone, read-only Linux network-state inspector for interfaces, IP addresses, routes, routing policy rules, neighbour caches and logical network-device relationships.

Current release: **0.1.2**

Repository: <https://github.com/linspectacles/network-state>

<p align="center">
  <a href="https://github.com/linspectacles/linspectacles/blob/main/screenshots/applets/network-state.png">
    <img
      src="https://raw.githubusercontent.com/linspectacles/linspectacles/main/screenshots/applets/network-state.png"
      alt="Network State screenshot"
      width="900"
    >
  </a>
</p>

## Overview

**What network configuration and operational state does the running Linux kernel currently report?**

## Highlights

Network State presents six views within the LinSpectacles inventory + **Metadata Details** shell:

| View | Inventory | Filter |
| --- | --- | --- |
| **Interfaces** | Interface, Index, Kind, Admin State, Operational State, MTU, Master | Kind |
| **IP Addresses** | Address, Family, Prefix, Interface, Scope, Flags | Family |
| **Routes** | Destination, Family, Table, Gateway, Interface, Metric, Protocol, Type | Table |
| **Routing Rules** | Priority, Family, Source, Destination, Action, Table | Family |
| **Neighbours** | Address, Family, Interface, Link Address, State, Flags | State |
| **Link Topology** | Interface, Kind, Master, Parent, Relationship, Details | Kind |

Interfaces distinguish administrative UP/DOWN from kernel-reported operational state. Addresses include IPv4, IPv6, loopback, link-local, scope and lifetime information where reported. Routes include **all exposed tables** in both families, including local and non-default routes; distinct route records are preserved. Routing rules show the Routing Policy Database, defaulting to numeric ascending priority. Neighbours query all exposed neighbour states **and separately query IPv4/IPv6 proxy entries**. If a proxy query is restricted or unsupported, acquisition is reported as Partial, not complete. Link Topology reports kernel-provided relationships for bridges, bonds, VLANs, VRFs, virtual Ethernet, macvlan/ipvlan and tunnels when present; it does **not** claim to discover external cabling or switches.

Metadata Details displays detailed source attributes, including advanced or vendor/kernel-specific nested JSON fields when exposed, and explicitly lists the snapshot's acquisition state, source query, start/completion timestamps, provider and network namespace. When a value is inferred rather than reported (for example an implicit route table, lookup action, or link-kind fallback), an interpretation note explains the distinction. Missing fields are **not** treated as definite negative reports.

## Data sources and acquisition

Network State uses the **Linux rtnetlink (`NETLINK_ROUTE`) state** surfaced through **iproute2's JSON interface**, using these fixed, read-only commands (without a shell):

```text
ip -j -d link show
ip -j -d address show
ip -j -4 route show table all
ip -j -6 route show table all
ip -j -4 rule show
ip -j -6 rule show
ip -j -4 neigh show nud all
ip -j -6 neigh show nud all
ip -j -4 neigh show proxy
ip -j -6 neigh show proxy
```

The applet also reads the symbolic link `/proc/self/ns/net` to identify the **current network namespace of its own process**. In a container or sandbox, this may not be the host's initial network namespace. Network State does not automatically enumerate or enter other namespaces.

The collector validates command exit status, JSON shape and individual normalised records, including reported gateway, preferred-source and nested next-hop addresses. A route without a reported `dst` field is rejected; a default route is recognised only when explicitly reported. The supported iproute2 `0/N` destination notation is normalised according to the route's address family, while its original value is preserved in the raw attributes. Policy-rule records without a priority must carry explicit action and selector evidence. If a successful command prints a diagnostic to stderr, the acquisition is marked Partial rather than silently treating that diagnostic as absent. A malformed record is reported as an acquisition issue, while valid sibling records are retained. It reports **Collected**, **Empty**, **Partial**, **Unavailable**, **Restricted** or **Error** as applicable. In particular, Partial includes any rejected record or failed query; Empty is reserved for a complete successful acquisition with zero records. If refreshing a view fails, the previous snapshot is not passed off as freshly acquired. If one address family fails while the other succeeds, the result is identified as **Partial**. There is no fallback that silently parses human-formatted command output.

Only the initially visible view is acquired when the applet opens. Selecting an uncollected view acquires that view; returning to an already collected view reuses its snapshot. **Refresh List** acquires only the active view. Acquisition executes in a Qt worker thread to avoid blocking the interface while iproute2 responds; overlapping user requests are serialised and only the latest selected pending view is acquired. The worker and thread remain owned by a process-wide job registry independently of a Hub widget. Closing or destroying a tab requests cancellation, stops its active iproute2 subprocess and prevents publishing cancelled results. At application shutdown cancellation is requested for all jobs before bounded thread joins. An exceptional OS-stalled process startup can still prevent a strict shutdown guarantee; Qt lifecycle behaviour must be verified on the target host. Snapshots therefore have **independent acquisition start and completion timestamps** and are not represented as simultaneous; even multi-query acquisition of one view is not an atomic point-in-time kernel snapshot. Acquisition happens only following initial view selection, view selection or explicit refresh. There is no daemon, polling loop, probe or live-monitor operation.

For interpretation: an assigned IPv6 address does not prove internet connectivity; an empty neighbour cache is not proof that there are no devices nearby; a logical link relationship does not establish physical topology.

## Interface

Network State uses the LinSpectacles inventory and Metadata Details interface with independent views and synchronised filtering, selection and details. Search and filter changes clear stale selection and explicitly render the first visible row, or clear the details pane when the inventory has no matches. The bottom status is also refreshed when filters change, rather than preserving an obsolete selected-record message.

The **Options...** dialog contains the established four tabs:

- **Appearance** — show/hide Metadata Details and switch Horizontal/Vertical layout.
- **Sources** — actual providers, acquisition limits and current-namespace context.
- **Export** — select previously acquired views and optionally include Metadata Details. Never triggers a hidden scan. Outputs include per-view acquisition state, start/completion times, query counts and limitations, distinguishing Empty from Partial/failed acquisitions. Formats: Plain Text (default), CSV, JSON and Markdown.
- **About** — identity, official LinSpectacles icon, license and README → License → Repository links.

Right-click column visibility follows the standard family behaviour, with per-view hidden columns retained and at least one column always visible. The applet also preserves Metadata Details display/font settings received from its host.

## Export privacy

Exports are **not automatically redacted**. They may contain interface and MAC addresses, IPv4/IPv6 addresses, routes, neighbour IP/MAC mappings, network-namespace identifiers, and other host/network configuration details. Review exports before sharing them. No data is transmitted by Network State itself.

## Read-only and scope boundaries

This is an **ordinary-user, inspection-only** applet. It does not use privileged helpers, modify interfaces/addresses/routes/neighbours, probe other systems, capture packets, enter namespaces or perform tracing.

## Useful keyboard shortcuts

| Command | Shortcut |
| --- | --- |
| Show/hide Metadata Details | `F3` |
| Toggle Horizontal/Vertical details layout | `Ctrl+L` |
| Refresh the active view | `Shift+F5` |
| Open Options | `Ctrl+/` |

## Running from source

Requirements: Linux, Python 3, **PyQt6** and `ip` from **iproute2** with JSON output support.

The standalone launcher imports the `linspectacles_network_state` package. If your extracted source folder has a different name (for example, `network-state-main` after downloading from GitHub), rename it to `linspectacles_network_state` first. Run the following commands from its parent directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install PyQt6
python3 linspectacles_network_state/standalone.py
```

`iproute2` is a system package, not a Python dependency; on Fedora it can be installed through the distribution package manager if absent. GUI launch and data availability must be verified on the target Linux machine. Python-only source tests do not verify the graphical interface or Hub integration.

## LinSpectacles Hub

Network State runs independently, or inside **[LinSpectacles Hub](https://github.com/linspectacles/linspectacles-hub)**. The Hub is the optional workbench for applet discovery, navigation and management, while Network State retains its own source and standalone launcher.

For portable/user applets, open **Configuration... → Applets** in the Hub and add the applet ZIP. System-installed applets can be discovered from the Hub's configured system applet store.

## Source layout and LinSpectacles integration

```text
linspectacles_network_state/
├── __init__.py
├── applet.json
├── LICENSE
├── README.md
├── standalone.py
└── network_state/
    ├── __init__.py
    ├── _support.py
    ├── applet.py
    ├── collector.py
    ├── icon.png
    └── tests/
        ├── test_network_state_collector.py
        ├── test_qt_runtime.py
        └── test_semantics_006.py
```

`applet.json` declares the portable applet identity, Hub entrypoint and repository. `network_state/collector.py` owns non-Qt data acquisition and normalisation; `network_state/applet.py` owns display and interactions. 

## Source tests

The non-Qt collector tests ship with this release. From the directory containing `linspectacles_network_state/`:

```bash
python3 -m unittest discover -s linspectacles_network_state/network_state/tests -p 'test_*.py' -v
```

Collector tests use injected fixed JSON responses for normal and partial-data conditions. Cancellation tests launch a harmless local Python child process, without invoking a network-changing operation. Optional Qt tests exercise widget filtering and worker teardown with synthetic snapshots; they skip clearly when PyQt6 is not installed. Offscreen tests use synthetic snapshots and do not replace live desktop or Hub integration testing.

## Configuration

Network State retains Metadata Details visibility and layout and per-view hidden-column preferences.

## Scope

- DNS and name resolution belong to **Resolver Inspector**.
- Active sockets, connections and network throughput belong to **Resource Monitor**.
- Firewall rules, NAT and connection tracking are outside scope.
- Wi-Fi radio-specific diagnostics are outside scope.
- Device-driver and PCI hardware topology belong to **Hardware Topology**.
- NetworkManager and systemd-networkd configuration management are outside scope.

## License

GNU General Public License v3.0 or later. See [`LICENSE`](LICENSE).

## Links

- LinSpectacles organisation: <https://github.com/linspectacles/>
- LinSpectacles Hub: <https://github.com/linspectacles/linspectacles-hub>
- LinSpectacles Fedora COPR: <https://copr.fedorainfracloud.org/coprs/brunonlinespace/linspectacles/>
- Repository: <https://github.com/linspectacles/network-state>
- Issues: <https://github.com/linspectacles/network-state/issues>

<p align="center">
  <a href="https://github.com/linspectacles/network-state">
    <img
      src="network_state/icon.png"
      alt="Network State — LinSpectacles"
      width="256"
    >
  </a>
</p>
