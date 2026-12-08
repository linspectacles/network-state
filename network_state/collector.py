#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles Network State: read-only, per-view rtnetlink snapshots via iproute2 JSON.
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later
"""Collect an explicitly requested view without elevation, mutation or tracing.

Independent query failures and malformed individual records produce Partial, not a
false Empty/Collected state. Only information actually returned by iproute2 is
reported as observed; interpretations are labelled as such.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time

QUERIES = {
    "interfaces": (("-j", "-d", "link", "show"),),
    "addresses": (("-j", "-d", "address", "show"),),
    "routes": (("-j", "-4", "route", "show", "table", "all"),
               ("-j", "-6", "route", "show", "table", "all")),
    "rules": (("-j", "-4", "rule", "show"), ("-j", "-6", "rule", "show")),
    "neighbours": (("-j", "-4", "neigh", "show", "nud", "all"),
                   ("-j", "-6", "neigh", "show", "nud", "all"),
                   ("-j", "-4", "neigh", "show", "proxy"),
                   ("-j", "-6", "neigh", "show", "proxy")),
    "topology": (("-j", "-d", "link", "show"),),
}


@dataclass
class Snapshot:
    view: str
    state: str
    records: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    timestamp: str = ""  # completion time, not start time
    started_at: str = ""
    namespace: str = "Not reported"
    commands: list = field(default_factory=list)
    source: str = "iproute2 JSON (NETLINK_ROUTE)"
    successful_queries: int = 0
    attempted_queries: int = 0


def _now():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _text(value, default="Not reported"):
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value) if value else default
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def _int(value, default=-1):
    """Accept exact integer values only; never truncate floats or coerce bools.

    iproute2 emits JSON integers. ASCII decimal strings also occur in helper
    values and are accepted only if their whole content is an integer.
    """
    if type(value) is int:
        return value
    if isinstance(value, str) and re.fullmatch(r"[+-]?[0-9]+", value):
        try:
            return int(value, 10)
        except ValueError:
            pass
    return default


def _integer_field(raw, name, *, minimum=0, maximum=None):
    if name not in raw or raw[name] is None:
        return "Not reported"
    val = _int(raw[name], None)
    if val is None or val < minimum or (maximum is not None and val > maximum):
        raise ValueError(f"invalid {name}: {raw[name]!r}")
    return val


def _optional_string(item, field):
    """Only a reported string can be used as a human-readable identity/state."""
    value = item.get(field)
    if value is not None and (not isinstance(value, str) or not value.strip()):
        raise ValueError(f"invalid {field}: expected nonempty string")
    return value


def _optional_table(item, field="table"):
    """iproute2 table IDs are either names or exact nonnegative integers."""
    value = item.get(field)
    if value is None:
        return None
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and value.strip():
        return value
    raise ValueError(f"invalid {field}: expected table name or nonnegative integer")


def _name(item, field):
    value = item.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"missing or invalid {field}")
    return value


def _family(value, fallback=""):
    if value in ("inet", "IPv4", 4):
        return "IPv4"
    if value in ("inet6", "IPv6", 6):
        return "IPv6"
    return fallback or _text(value)


def _route_destination(value, family, notes):
    """Normalize only iproute2's explicit missing-RTA_DST `0/N` notation.

    iproute2 prints `dst: "0/N "` for a nonzero destination prefix length
    when RTA_DST itself is absent. This reports an all-zero network prefix,
    not a default route. The enclosing -4/-6 query determines the family.
    Never synthesize a destination when the `dst` JSON field is absent.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError("invalid route destination")
    reported = value.strip()
    match = re.fullmatch(r"0/(0|[1-9][0-9]*)", reported)
    if match:
        limit = 32 if family == "IPv4" else 128 if family == "IPv6" else None
        prefix = int(match.group(1), 10)
        if limit is None or prefix > limit:
            raise ValueError(f"invalid {family} zero-prefix route destination: {value!r}")
        canonical = f"{'0.0.0.0' if family == 'IPv4' else '::'}/{prefix}"
        notes.append(f"Route destination normalized from iproute2 dst={value!r} to {canonical} for the {family} query; original reported dst is preserved in raw attributes.")
        return canonical
    # Preserve all other valid route destinations exactly as reported.
    _ip(value, family, network=True)
    return value


def _ip(value, family, *, network=False):
    try:
        if network and value == "default":
            return
        obj = ipaddress.ip_network(value, strict=False) if network else ipaddress.ip_address(value)
        if (obj.version == 4 and family != "IPv4") or (obj.version == 6 and family != "IPv6"):
            raise ValueError("address-family mismatch")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid {family} {'prefix' if network else 'address'} {value!r}: {exc}") from exc


class AcquisitionCancelled(Exception):
    """The owner ended this foreground snapshot; it must not be shown as Empty."""


def _run_cancellable(argv, cancel_event, timeout=12):
    """Read fixed iproute2 argv; cancellation kills only this child process.

    Popen rather than subprocess.run is required here so closing a Hub applet
    does not wait for the command's full timeout. The separate injectable runner
    path remains available for deterministic non-Qt collector testing.
    """
    if cancel_event.is_set():
        raise AcquisitionCancelled()
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + timeout
    try:
        while True:
            if cancel_event.is_set():
                raise AcquisitionCancelled()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(argv, timeout)
            try:
                stdout, stderr = proc.communicate(timeout=min(0.1, remaining))
                if cancel_event.is_set():
                    raise AcquisitionCancelled()
                return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)
            except subprocess.TimeoutExpired:
                # communicate() can be called repeatedly after TimeoutExpired.
                if time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(argv, timeout)
    except (AcquisitionCancelled, subprocess.TimeoutExpired):
        if proc.poll() is None:
            proc.kill()
        try:
            proc.communicate(timeout=0.5)
        except subprocess.TimeoutExpired:
            # The direct child was killed; never wait indefinitely on inherited
            # descriptors from another process after the cancellation deadline.
            pass
        raise


def _validate_ip_attribute(raw, name, notes=None, family=None):
    """Validate a reported next-hop/address attribute; retain unusual valid families."""
    if name not in raw or raw[name] is None:
        return
    value = raw[name]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"invalid {name}: expected an IP address string")
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"invalid {name}: {value!r}") from exc
    if family in {"IPv4", "IPv6"} and parsed.version != (4 if family == "IPv4" else 6):
        if notes is not None:
            notes.append(f"Reported {name} uses IPv{parsed.version} in a {family} route; cross-family forwarding is not assumed invalid.")


def _validate_via(raw, notes=None):
    """Validate iproute2's reported RTA_VIA {family, host} representation.

    The iproute2 JSON route printer uses `host` (not `addr`) for both a
    route-level `via` and a multipath next-hop `via`. Neither the gateway
    value nor its address family may be guessed from the enclosing route.
    """
    if 'via' not in raw or raw['via'] is None:
        return
    via = raw['via']
    if not isinstance(via, dict):
        raise ValueError("invalid via: expected object containing family and host")
    expected = via.get('family')
    if expected not in ('inet', 'inet6'):
        raise ValueError("invalid via family: expected inet or inet6")
    if 'host' not in via:
        raise ValueError("invalid via: missing reported host")
    _validate_ip_attribute(via, 'host')
    parsed = ipaddress.ip_address(via['host'])
    if parsed.version != (4 if expected == 'inet' else 6):
        raise ValueError("via family does not match host")
    if notes is not None:
        notes.append("Cross-family gateway is reported as via.family and via.host; original attributes are preserved.")


def _validate_nexthops(item, notes, family):
    """Validate fields we normalize, preserve all other next-hop attributes verbatim."""
    if 'nexthops' not in item:
        return
    hops = item['nexthops']
    if not isinstance(hops, list) or not hops:
        raise ValueError('nexthops must be a nonempty array')
    for index, hop in enumerate(hops, 1):
        if not isinstance(hop, dict) or not hop:
            raise ValueError(f'invalid nexthops item {index}')
        try:
            _validate_ip_attribute(hop, 'gateway', notes, family)
            _validate_via(hop, notes)
            if 'weight' in hop:
                _integer_field(hop, 'weight', minimum=0)
        except ValueError as exc:
            raise ValueError(f'nexthops item {index}: {exc}') from exc


def _netns():
    try:
        return os.readlink("/proc/self/ns/net")
    except OSError:
        return "Not reported"


def _kind(raw, notes):
    linkinfo = raw.get("linkinfo")
    if linkinfo is not None and not isinstance(linkinfo, dict):
        raise ValueError("invalid linkinfo: expected object")
    if isinstance(linkinfo, dict):
        kind = _optional_string(linkinfo, "info_kind")
        if kind:
            return kind
    link_type = _optional_string(raw, "link_type")
    if link_type:
        notes.append("Kind shows reported link-layer type (link_type); link kind (info_kind) was not reported.")
        return link_type
    return "Not reported"


def _record(raw, display, snap, filter_values, *, notes=(), query=""):
    record = dict(display)
    record["_raw"] = raw
    record["_filter_values"] = [str(v) for v in filter_values if v is not None and str(v)]
    record["_search"] = json.dumps(raw, ensure_ascii=False, default=str, sort_keys=True)
    record["_notes"] = list(notes)
    record["_query"] = query
    record["_source"] = snap.source
    record["_namespace"] = snap.namespace
    record["_acquired"] = snap.timestamp
    record["_started"] = snap.started_at
    return record


def _interfaces_one(item, snap, query):
    if not isinstance(item, dict):
        raise ValueError("link entry must be an object")
    name = _name(item, "ifname")
    flags = item.get("flags")
    if flags is not None and (not isinstance(flags, list) or any(not isinstance(flag, str) for flag in flags)):
        raise ValueError("link flags must be an array of strings")
    notes = []
    kind = _kind(item, notes)
    _optional_string(item, "operstate")
    _optional_string(item, "master")
    _optional_string(item, "link")
    return [_record(item, {
        "interface": name,
        "index": _integer_field(item, "ifindex"),
        "kind": kind,
        "admin_state": "Not reported" if flags is None else ("UP" if "UP" in flags else "DOWN"),
        "oper_state": _text(item.get("operstate")),
        "mtu": _integer_field(item, "mtu"),
        "master": _text(item.get("master"), ""),
    }, snap, [kind], notes=notes, query=query)]


def _addresses_one(item, snap, query):
    if not isinstance(item, dict):
        raise ValueError("interface address entry must be an object")
    name = _name(item, "ifname")
    addresses = item.get("addr_info")
    if not isinstance(addresses, list):
        raise ValueError("missing or invalid addr_info array")
    index = _integer_field(item, "ifindex")
    return [(sub, name, index) for sub in addresses]


# Address-state JSON booleans in iproute2/ip/ipaddress.c::print_ifa_flags.
# These describe *reported enabled flags*, not an exhaustive statement that
# every absent Boolean flag is false. Keep unrecognized source keys in _raw.
_ADDRESS_BOOLEAN_FLAGS = (
    "secondary", "temporary", "nodad", "optimistic", "dadfailed",
    "home", "deprecated", "tentative", "permanent", "dynamic",
    "mngtmpaddr", "noprefixroute", "autojoin", "stable-privacy",
)


def _address_one(address, ifname, index, snap, query):
    if not isinstance(address, dict):
        raise ValueError("address entry must be an object")
    family = _family(address.get("family"), "")
    if family not in ("IPv4", "IPv6"):
        raise ValueError("missing or unsupported address family")
    # iproute2's print_addrinfo emits `local` for the local interface address.
    # It emits `address` only when IFA_ADDRESS differs from IFA_LOCAL: that
    # field is the *peer*, never a fallback local address. `peer` is accepted
    # when explicitly provided by a compatible producer, but never as local.
    if "local" not in address:
        raise ValueError("address entry lacks a local interface address (peer is remote)")
    local = address["local"]
    if not isinstance(local, str) or not local.strip():
        raise ValueError("invalid local interface address")
    _ip(local, family)
    prefix = _integer_field(address, "prefixlen", maximum=(32 if family == "IPv4" else 128))
    if prefix == "Not reported":
        raise ValueError("missing prefixlen for local interface address")

    notes = []
    _optional_string(address, "scope")
    for lifetime in ("valid_life_time", "preferred_life_time"):
        if lifetime in address:
            _integer_field(address, lifetime)
    reported_peer = address.get("peer")
    if "address" in address:
        _validate_ip_attribute(address, "address", family=family)
        if reported_peer is not None and reported_peer != address["address"]:
            raise ValueError("conflicting peer and address fields")
        # A redundant equal address is not a distinct peer.
        if address["address"] != local:
            reported_peer = address["address"]
            notes.append("Peer is the reported iproute2 'address' field, distinct from the local interface address.")
    for name in ("peer", "broadcast", "anycast"):
        _validate_ip_attribute(address, name, family=family)

    flags = address.get("flags")
    if flags is not None and (not isinstance(flags, list)
                              or any(not isinstance(flag, str) for flag in flags)):
        raise ValueError("address flags must be an array of strings")
    reported_flags = list(flags or [])
    flag_evidence = flags is not None
    for flag_name in _ADDRESS_BOOLEAN_FLAGS:
        if flag_name in address:
            flag_evidence = True
            value = address[flag_name]
            if type(value) is not bool:
                raise ValueError(f"invalid {flag_name}: expected a JSON Boolean")
            if value and flag_name not in reported_flags:
                reported_flags.append(flag_name)
    if "ifa_flags" in address:
        if not isinstance(address["ifa_flags"], str) or not re.fullmatch(r"[0-9a-fA-F]+", address["ifa_flags"]):
            raise ValueError("invalid ifa_flags: expected hexadecimal string")
        flag_evidence = True
        notes.append("Unrecognized address flag bits are preserved in reported ifa_flags; they are not decoded speculatively.")
    if reported_flags:
        flags_text = ", ".join(reported_flags)
    elif flag_evidence:
        flags_text = "None enabled among reported flags"
    else:
        flags_text = "Not reported"

    raw = dict(address)
    raw["interface"] = ifname
    raw["ifindex"] = index
    record = _record(raw, {
        "address": local, "family": family, "prefix": prefix,
        "interface": ifname, "scope": _text(address.get("scope")),
        "flags": flags_text,
    }, snap, [family], notes=notes, query=query)
    # Presentation-only interpretation, kept separate from the raw kernel JSON.
    record["_peer"] = reported_peer if reported_peer != local else None
    return record

def _routes_one(item, family, snap, query):
    if not isinstance(item, dict) or not item:
        raise ValueError("route entry must be a nonempty object")
    destination = item.get("dst")
    notes = []
    if destination is None:
        # The iproute2 JSON route printer explicitly emits dst="default".
        # Interface/gateway/nexthops merely describe how a route forwards;
        # none proves which destination the route has.
        raise ValueError("route lacks dst; a default destination cannot be inferred")
    destination = _route_destination(destination, family, notes)
    for name in ("gateway", "prefsrc", "src"):
        _validate_ip_attribute(item, name, notes, family)
    _validate_via(item, notes)
    _validate_nexthops(item, notes, family)
    if 'nhid' in item:
        _integer_field(item, 'nhid')
    if 'dev' in item and (not isinstance(item['dev'], str) or not item['dev'].strip()):
        raise ValueError("invalid route interface dev")
    metric = _integer_field(item, "metric")
    _optional_table(item)
    _optional_string(item, "type")
    _optional_string(item, "protocol")
    table = _text(item.get("table"), "main (implicit)")
    if item.get("table") is None:
        notes.append("Table main is the iproute2/kernel default; table was not reported explicitly.")
    route_type = _text(item.get("type"), "unicast (implicit)")
    if item.get("type") is None:
        notes.append("Route type unicast is inferred from iproute2 defaults; type was not reported explicitly.")
    gateway = item.get("gateway", "")
    if not gateway and isinstance(item.get("via"), dict):
        gateway = item["via"]["host"]
        notes.append("Gateway column shows reported via.host; its address family is preserved in the via object.")
    if not gateway and isinstance(item.get("nexthops"), list):
        gateway = ", ".join(
            str(hop["gateway"] if hop.get("gateway") else hop["via"]["host"])
            for hop in item["nexthops"] if isinstance(hop, dict)
            and (hop.get("gateway") or isinstance(hop.get("via"), dict))
        )
        if gateway:
            notes.append("Gateway summary derived from reported multipath next hops, including via.host; full next-hop data retained below.")
    return [_record(dict(item), {
        "destination": destination, "family": family, "table": table,
        "gateway": _text(gateway, ""), "interface": _text(item.get("dev"), ""),
        "metric": metric, "protocol": _text(item.get("protocol"), ""),
        "type": route_type,
    }, snap, [table], notes=notes, query=query)]


def _rules_one(item, family, snap, query):
    if not isinstance(item, dict) or not item:
        raise ValueError("policy rule must be a nonempty object")
    priority = _integer_field(item, "priority")
    selectors = ("src", "dst", "fwmark", "iif", "oif", "l3mdev", "uidrange", "sport", "dport", "ipproto", "tos", "tun_id")
    # A table alone does not establish a rule. iproute2 normally reports a
    # priority; a record without one needs a real action AND selector.
    if priority == "Not reported":
        if not (isinstance(item.get("action"), str) and item["action"].strip()
                and any(item.get(k) is not None for k in selectors)):
            raise ValueError("policy rule lacks priority and identifying action/selector evidence")
    elif not any(item.get(k) is not None for k in (*selectors, "table", "action", "goto")):
        raise ValueError("policy rule has priority but lacks action/table/selectors")
    notes = []
    _optional_table(item)
    if "action" in item:
        _optional_string(item, "action")
    for name in ("iif", "oif"):
        _optional_string(item, name)
    if priority == "Not reported":
        notes.append("Priority was not reported; order relative to other rules is not established.")
    for name in ("src", "dst"):
        value = item.get(name)
        if value is not None:
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"invalid {name} selector")
            if value not in ("all", "default"):
                _ip(value, family, network=True)
    if item.get("action"):
        if not isinstance(item["action"], str):
            raise ValueError("invalid rule action")
        action = item["action"]
    elif item.get("table") is not None:
        action = "lookup (implicit)"
        notes.append("Rule action lookup inferred from the table selector; action was not reported.")
    else:
        action = "Not reported"
    source = _text(item.get("src"), "all (implicit)")
    target = _text(item.get("dst"), "all (implicit)")
    if item.get("src") is None or item.get("dst") is None:
        notes.append("An absent source/destination selector is displayed as all (implicit), not as a reported selector.")
    return [_record(dict(item), {
        "priority": priority, "family": family, "source": source,
        "destination": target, "action": action, "table": _text(item.get("table"), ""),
    }, snap, [family], notes=notes, query=query)]


def _neighbours_one(item, family, snap, query):
    if not isinstance(item, dict) or not item:
        raise ValueError("neighbour entry must be a nonempty object")
    address = item.get("dst")
    if not isinstance(address, str) or not address.strip():
        raise ValueError("neighbour entry lacks destination address")
    _ip(address, family)
    device = _name(item, "dev")
    states = item.get("state")
    if states is not None and not (isinstance(states, str) or
                                   (isinstance(states, list) and all(isinstance(s, str) for s in states))):
        raise ValueError("neighbour state must be an array or string")
    flags = item.get("flags")
    if flags is not None and not (isinstance(flags, (str, list)) and
                                  (isinstance(flags, str) or all(isinstance(s, str) for s in flags))):
        raise ValueError("neighbour flags must be strings")
    # Link-layer address is optional (e.g. unresolved/FAILED neighbours), but
    # when reported it must be a nonempty string; never stringify objects.
    lladdr = item.get("lladdr")
    if lladdr is not None and (not isinstance(lladdr, str) or not lladdr.strip()):
        raise ValueError("invalid neighbour link address: expected a nonempty string")
    if "proxy" in item and type(item["proxy"]) is not bool:
        raise ValueError("invalid proxy flag: expected Boolean")
    is_proxy_query = "proxy" in query
    notes = []
    flag_parts = ([flags] if isinstance(flags, str) else list(flags or []))
    if is_proxy_query:
        # A proxy listing is proof of query membership, not a fabricated JSON flag.
        if not any("proxy" == str(f).lower() for f in flag_parts):
            flag_parts.append("proxy (query)")
        notes.append("Proxy classification comes from the explicit 'ip neigh show proxy' query, not necessarily from a JSON flag.")
    elif item.get("proxy") is True:
        if not any("proxy" == str(f).lower() for f in flag_parts):
            flag_parts.append("proxy")
    filter_values = (states if isinstance(states, list) else [states]) if states else ["Not reported"]
    return [_record(dict(item), {
        "address": address, "family": family, "interface": device,
        "link_address": _text(lladdr, ""),
        "state": _text(states),
        "flags": (", ".join(flag_parts) if flag_parts else
                  "Not reported" if flags is None else "None reported"),
    }, snap, filter_values, notes=notes, query=query)]



def _link_namespace_description(item):
    """Validate the reported signed iproute2 link_netnsid before display.

    The attribute may be absent. A nonnegative value is an observed namespace
    ID; a negative value reports an unknown namespace, not an actual ID.
    No other JSON type is usable as a link namespace identifier.
    """
    if "link_netnsid" not in item:
        return None
    value = item["link_netnsid"]
    if type(value) is not int:  # bool is a subclass of int: reject it.
        raise ValueError("invalid link_netnsid: expected a signed JSON integer")
    if value < 0:
        return f"namespace unknown (reported link_netnsid {value})"
    return f"namespace ID {value}"


def _topology_one(item, snap, query, link_by_index):
    if not isinstance(item, dict):
        raise ValueError("topology link must be an object")
    name = _name(item, "ifname")
    notes = []
    kind = _kind(item, notes)
    _integer_field(item, "ifindex")
    _optional_string(item, "master")
    _optional_string(item, "link")
    master = _text(item.get("master"), "")
    parent = _text(item.get("link"), "")
    link_index = _integer_field(item, "link_index") if "link_index" in item else "Not reported"
    namespace_description = _link_namespace_description(item)
    namespace_included = False
    relationship = []
    if master:
        relationship.append("Member of " + master)
    if parent:
        relationship.append("Linked to " + parent)
    elif isinstance(link_index, int):
        # link_index is not necessarily an in-namespace parent; for veth it
        # may refer to a peer. Do not claim physical parenthood.
        resolved = link_by_index.get(link_index)
        if namespace_description is not None:
            relationship.append(f"Peer/link index {link_index} ({namespace_description})")
            namespace_included = True
            notes.append("link_index may identify a device in another network namespace; not resolved as a local parent.")
        elif resolved:
            if kind in {"vlan", "macvlan", "ipvlan", "vxlan", "geneve", "gre", "gretap", "ipip", "sit"}:
                parent = f"{resolved} (via link index {link_index})"
                relationship.append("Linked to " + parent)
            else:
                parent = f"{resolved} (link index, relation unverified)"
                relationship.append("Link index " + str(link_index) + " → " + resolved)
            notes.append("Device name resolved from link_index within this link snapshot; parent/peer interpretation is not guaranteed by the index alone.")
        else:
            parent = f"ifindex {link_index} (unresolved)"
            relationship.append("Link index " + str(link_index) + " (unresolved)")
            notes.append("Reported link_index has no matching interface in this snapshot; no parent name has been invented.")
    kind_info = item.get("linkinfo") or {}
    info_data = kind_info.get("info_data")
    if info_data is not None and not isinstance(info_data, dict):
        raise ValueError("invalid linkinfo.info_data: expected object")
    info_data = info_data or {}
    if kind == "vlan" and "id" in info_data:
        vlan_id = _integer_field(info_data, "id", maximum=4094)
        relationship.append("VLAN " + str(vlan_id))
    if kind in {"bridge", "bond", "vrf"}:
        relationship.append(kind + " device")
    if namespace_description is not None and not namespace_included:
        relationship.append("Peer " + namespace_description)
    details = {k: v for k, v in info_data.items() if k in (
        "id", "mode", "table", "local", "remote", "port", "vni", "vlan_protocol", "protocol", "group")}
    return [_record(item, {
        "interface": name, "kind": kind, "master": master, "parent": parent,
        "relationship": "; ".join(relationship) if relationship else "Not reported",
        "details": _text(details, "") if details else "",
    }, snap, [kind], notes=notes, query=query)]


def _classify_failure(stderr, returncode):
    lowered = (stderr or "").lower()
    if any(k in lowered for k in ("permission denied", "operation not permitted", "access denied")):
        return "Restricted"
    if any(k in lowered for k in ("not supported", "not found", "invalid argument", "address family not supported",
                                "unknown option", "does not support", "unrecognized option", "unknown command")):
        return "Unavailable"
    return "Error"


def acquire(view, runner=subprocess.run, which=shutil.which, cancel_event=None):
    """Get an independent, validated snapshot. Supports injectable subprocess mocks."""
    if view not in QUERIES:
        raise ValueError(f"Unsupported Network State view: {view}")
    snap = Snapshot(view=view, state="Error", started_at=_now(), namespace=_netns())

    def finish():
        snap.timestamp = _now()
        for record in snap.records:
            record["_acquired"] = snap.timestamp
            record["_started"] = snap.started_at
        return snap

    executable = which("ip")
    if not executable:
        for candidate in ("/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                executable = candidate
                break
    if not executable:
        snap.state = "Unavailable"
        snap.errors.append("iproute2 'ip' executable not found. JSON acquisition unavailable.")
        return finish()

    successes = []
    failures = []
    for params in QUERIES[view]:
        if cancel_event is not None and cancel_event.is_set():
            snap.state = "Cancelled"
            snap.records.clear()
            return finish()
        query = " ".join(("ip", *params))
        snap.commands.append(query)
        snap.attempted_queries += 1
        argv = [executable, *params]
        try:
            proc = (_run_cancellable(argv, cancel_event, timeout=12)
                    if cancel_event is not None else
                    runner(argv, capture_output=True, text=True, timeout=12, check=False))
        except AcquisitionCancelled:
            snap.state = "Cancelled"
            snap.records.clear()
            return finish()
        except subprocess.TimeoutExpired:
            failures.append(("Error", f"{query}: acquisition timed out"))
            continue
        except (OSError, ValueError, UnicodeError) as exc:
            failures.append(("Error", f"{query}: {exc}"))
            continue
        if proc.returncode != 0:
            stderr = (proc.stderr or "").strip()
            failures.append((_classify_failure(stderr, proc.returncode), f"{query}: {stderr or f'exit status {proc.returncode}'}"))
            continue
        try:
            payload = json.loads(proc.stdout)
            if not isinstance(payload, list):
                raise ValueError("expected a JSON array")
        except (ValueError, TypeError) as exc:
            failures.append(("Error", f"{query}: invalid or incompatible JSON: {exc}"))
            continue
        snap.successful_queries += 1
        if (proc.stderr or "").strip():
            # Zero exit status does not make a diagnostic on stderr disappear.
            snap.errors.append(f"{query}: diagnostic reported despite success: {proc.stderr.strip()}")
        successes.append(("IPv6" if "-6" in params else "IPv4", query, payload))

    if cancel_event is not None and cancel_event.is_set():
        snap.state = "Cancelled"
        snap.records.clear()
        return finish()
    snap.errors.extend(msg for _, msg in failures)
    if not successes:
        snap.state = ("Restricted" if any(kind == "Restricted" for kind, _ in failures)
                      else "Unavailable" if failures and all(kind == "Unavailable" for kind, _ in failures)
                      else "Error")
        return finish()

    # Validate each record independently. A malformed sibling never destroys
    # valid records from the same query or another address family.
    for family, query, payload in successes:
        index_map = {}
        if view == "topology":
            for obj in payload:
                if isinstance(obj, dict) and isinstance(obj.get("ifname"), str):
                    idx = _int(obj.get("ifindex"), None)
                    if idx is not None and idx >= 0:
                        index_map[idx] = obj["ifname"]
        for number, item in enumerate(payload, 1):
            try:
                if view == "interfaces":
                    records = _interfaces_one(item, snap, query)
                elif view == "addresses":
                    records = []
                    for subidx, (value, name, idx) in enumerate(_addresses_one(item, snap, query), 1):
                        try:
                            records.append(_address_one(value, name, idx, snap, query))
                        except (ValueError, TypeError, KeyError, OverflowError) as sub_exc:
                            snap.errors.append(f"{query}: item {number} address {subidx}: {sub_exc}")
                elif view == "routes":
                    records = _routes_one(item, family, snap, query)
                elif view == "rules":
                    records = _rules_one(item, family, snap, query)
                elif view == "neighbours":
                    records = _neighbours_one(item, family, snap, query)
                else:
                    records = _topology_one(item, snap, query, index_map)
                snap.records.extend(records)
            except (ValueError, TypeError, KeyError, OverflowError) as exc:
                snap.errors.append(f"{query}: item {number}: {exc}")

    if cancel_event is not None and cancel_event.is_set():
        snap.records.clear()
        snap.state = "Cancelled"
        return finish()
    if snap.errors:
        snap.state = "Partial"
    else:
        snap.state = "Collected" if snap.records else "Empty"
    if view == "rules":
        snap.records.sort(key=lambda r: (_int(r["priority"], 2**31), r["family"]))
    return finish()


def address_sort_key(value, family=None):
    """Address-family-aware ordering, including family-specific default routes."""
    text = str(value or "")
    if text in ("default", "default (implicit)"):
        return (0, 4 if family == "IPv4" else 6 if family == "IPv6" else 0, 0, 0)
    try:
        network = ipaddress.ip_network(text, strict=False)
        return (1, network.version, int(network.network_address), network.prefixlen)
    except ValueError:
        try:
            addr = ipaddress.ip_address(text)
            return (1, addr.version, int(addr), addr.max_prefixlen)
        except ValueError:
            return (2, 0, 0, text.casefold())
