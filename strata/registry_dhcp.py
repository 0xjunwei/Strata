"""Stored DHCPv4 settings from the selected control set of an offline SYSTEM hive."""
from datetime import datetime, timedelta
from ipaddress import IPv4Address
import struct

from dissect.regf.regf import REG_DWORD, REG_SZ

from .registry_common import (GUID, MALFORMED, current_control_set, guid_keys,
                              key_time_fields, open_hive, selected_entries)

KIND = "Windows DHCP settings"
ACTION = "DHCP settings recorded"
TREE = r"Services\Tcpip\Parameters\Interfaces"
ADDRESSES = {"DhcpIPAddress": "DHCP client IPv4", "DhcpServer": "DHCP server IPv4"}
NAMES = (*ADDRESSES, "EnableDHCP", "Lease", "LeaseObtainedTime", "LeaseTerminatesTime")
LIMIT = 4096
VALUE_LIMIT = 65536
CONTEXT = ("Stored settings may be stale or overridden. Verify the host and traffic independently. "
           "Scheduled expiry cannot establish a disconnect.")


def _valid(field, value):
    if field in ADDRESSES:
        if not isinstance(value, str) or len(value) > 15:
            return False
        try:
            return str(IPv4Address(value)) == value
        except ValueError:
            return False
    return type(value) is int and 0 <= value <= (1 if field == "EnableDHCP" else 0xffffffff)


def _value(field, item):
    address = field in ADDRESSES
    if address:
        if item.type != REG_SZ or not 14 <= item.size <= 32 or item.size % 2:
            raise ValueError
    elif item.type != REG_DWORD or item.size != 4:
        raise ValueError
    if item.cell.DataLength & 0x80000000:
        if address:
            raise ValueError
        raw = item.data
    else:
        offset = item.cell.Data
        if offset % 8 or offset + 4 + item.size > item.hive.header.Length:
            raise ValueError
        allocated, cell = item.hive._cell_data(offset)
        if not allocated or len(cell) < item.size:
            raise ValueError
        raw = cell[:item.size]
    value = raw.decode("utf-16-le").removesuffix("\0") if address else struct.unpack("<I", raw)[0]
    if not _valid(field, value):
        raise ValueError
    return value


def _clock(seconds):
    # All bits set can also be a sentinel. Never substitute duration or a shared key clock.
    if seconds is None or seconds in (0, 0xffffffff):
        return None
    return (datetime(1970, 1, 1) + timedelta(seconds=seconds)).isoformat() + ".0000000Z"


def _interpret(values):
    start, end = values.get("LeaseObtainedTime"), values.get("LeaseTerminatesTime")
    when, expiry = _clock(start), _clock(end)
    fields = {"Time basis": "LeaseObtainedTime · unsigned REG_DWORD seconds since 1970-01-01 UTC",
              "Precision": "1 second",
              "Time status": "Decoded" if when else "Missing or invalid" if start is None else "Unresolved",
              "Context": CONTEXT}
    if when:
        fields["Lease obtained (UTC)"] = when
    if expiry:
        fields["Scheduled expiry (UTC)"] = expiry
    cautions = []
    if values.get("EnableDHCP") == 0:
        cautions.append("DHCP disabled")
    if values.get("Lease") == 0:
        cautions.append("Zero lease duration")
    if start in (0, 0xffffffff) or end in (0, 0xffffffff):
        cautions.append("Zero or all-ones clock left unresolved")
    if when and expiry:
        if end <= start:
            cautions.append("Expiry at or before obtained time")
        elif values.get("Lease") and end - start != values["Lease"]:
            cautions.append("Clock span differs from Lease duration")
    if cautions:
        fields["Review"] = " · ".join(cautions)
    return fields


def _target(values, guid):
    return "Client " + values["DhcpIPAddress"] if "DhcpIPAddress" in values else guid


def read(stream, emit, warn, *, check):
    check()
    try:
        hive = open_hive(stream, warn)
        if hive is None:
            return
        node, current = current_control_set(hive, check)
        control = path = node.name
        for part in TREE.split("\\"):
            node = selected_entries(node, (part,), check, children=True)[part.lower()]
            if node is None:
                return
            path += "\\" + node.name
        interfaces = guid_keys(node, check, warn, "TCP/IP interface", LIMIT)
    except MALFORMED:
        warn(r"Missing or ambiguous SYSTEM Select\Current, incomplete TCP/IP tree or over 4,096 interfaces. DHCP settings omitted.")
        return
    remaining = VALUE_LIMIT
    for node in interfaces:
        check()
        key = path + "\\" + node.name
        remaining -= node.cell.ValueList.Count
        if remaining < 0:
            warn("DHCP review stopped before exceeding 65,536 interface values.")
            return
        try:
            items = selected_entries(node, NAMES, check)
        except MALFORMED:
            warn(key + " · Invalid or ambiguous value list. DHCP settings omitted.")
            continue
        values, names = {}, []
        for field in NAMES:
            item = items[field.lower()]
            if item is not None:
                try:
                    values[field] = _value(field, item)
                    names.append(item.name)
                except MALFORMED:
                    warn(key + " · Invalid " + field + " omitted.")
        if not values:
            continue
        for clock in ("LeaseObtainedTime", "LeaseTerminatesTime"):
            if values.get(clock) in (0, 0xffffffff):
                warn(key + " · " + clock + " left unresolved. Raw DWORD retained.")
        fields = {"Registry key": key, "Interface GUID": node.name, "Select Current": current,
                  "Control set": control, "Value names": names, **values, **_interpret(values)}
        fields.update(key_time_fields(node, key, warn))
        fields["Key last write FILETIME"] = str(node.cell.LastWriteTime & ((1 << 64) - 1))
        emit(_target(values, node.name), ACTION, key, fields, time=fields.get("Lease obtained (UTC)"))


def verified(action, time, locator, path, data):
    """Recheck typed observations before comparing addresses across sources."""
    guid, current = data.get("Interface GUID"), data.get("Select Current")
    control, names = data.get("Control set"), data.get("Value names")
    values = {k: data[k] for k in NAMES if k in data}
    if (action != ACTION or not isinstance(guid, str) or not GUID.fullmatch(guid)
            or type(current) is not int or not 1 <= current <= 999
            or not isinstance(control, str) or not control.isascii() or control.lower() != f"controlset{current:03}"
            or not isinstance(locator, str) or not locator.isascii() or locator != data.get("Registry key")
            or locator.lower() != f"{control}\\{TREE}\\{guid}".lower()
            or not locator.startswith(control + "\\") or not locator.endswith("\\" + guid)
            or not values or not all(_valid(k, v) for k, v in values.items())
            or not isinstance(names, list) or len(names) != len(values)
            or not all(isinstance(n, str) and n.isascii() and n.lower() == k.lower()
                       for n, k in zip(names, values)) or path != _target(values, guid)):
        return False
    derived = _interpret(values)
    fields = (*derived, "Lease obtained (UTC)", "Scheduled expiry (UTC)", "Review")
    return time == derived.get("Lease obtained (UTC)") and all(data.get(k) == derived.get(k) for k in fields)


def query(value):
    if not value or (_valid("DhcpIPAddress", value) and _unicast(value)):
        return value
    guid = value if value.startswith("{") else "{" + value + "}"
    if GUID.fullmatch(guid):
        return guid.lower()
    raise ValueError("Enter a unicast IPv4 address, a full interface GUID or leave the field empty.")


def _unicast(value):
    # Exclude this-network, multicast, reserved and broadcast placeholders.
    return 0 < IPv4Address(value).packed[0] < 224


def addresses(data):
    for field, role in ADDRESSES.items():
        if field in data and _unicast(data[field]):
            yield role, data[field]


def citation(data):
    return {k: data[k] for k in ("Interface GUID", "Select Current", "Control set", "Registry key",
            "Value names", *NAMES, "Lease obtained (UTC)", "Scheduled expiry (UTC)", "Review", "Time status",
            "Time basis", "Precision", "Context") if k in data}
