"""Hand-rolled protobuf codec for the UBPet V10 "rosa things" protocol.

The vacuum does not speak JSON over MQTT: every payload is a protobuf
``InteractionMessage`` (schema ``interaction.proto``, package
``rosa.things.model``) whose ``application_payload`` is a second
protobuf message chosen by opcode, and whose attribute values / command
arguments are themselves protobuf messages from ``vacuum.proto``.
Both schemas were recovered from the U Vacuum app; see the protocol
report in the project notes for the full tables.

This module implements just enough of the wire format (varint,
length-delimited, 32/64-bit) to encode the requests the integration
sends and to decode the reports the vacuum sends back, tolerantly:
unknown fields are skipped everywhere. No external protobuf library
is used.
"""

from __future__ import annotations

import struct
from typing import Any, Iterator

# Wire types.
WT_VARINT = 0
WT_64BIT = 1
WT_LEN = 2
WT_32BIT = 5

# Opcodes (interaction.proto).
OP_STATUS_RESPONSE = 0
OP_READ_REQUEST = 1
OP_REPORT_DATA = 2
OP_WRITE_REQUEST = 3
OP_WRITE_RESPONSE = 4
OP_INVOKE_REQUEST = 5
OP_INVOKE_RESPONSE = 6

UINT32_MAX = 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Generic primitives
# ---------------------------------------------------------------------------


def encode_varint(value: int) -> bytes:
    """Encode a non-negative int as a protobuf varint."""
    if value < 0:
        value &= (1 << 64) - 1
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def decode_varint(data: bytes, pos: int = 0) -> tuple[int, int]:
    """Decode a varint at ``pos``; return (value, new_pos)."""
    result = 0
    shift = 0
    while pos < len(data):
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift >= 70:
            break
    raise ValueError("Truncated or overlong varint")


def _tag(field: int, wire_type: int) -> bytes:
    return encode_varint((field << 3) | wire_type)


def varint_field(field: int, value: int) -> bytes:
    """Encode a varint field, omitting it entirely when value is 0."""
    if not value:
        return b""
    return _tag(field, WT_VARINT) + encode_varint(value)


def bytes_field(field: int, payload: bytes) -> bytes:
    """Encode a length-delimited field (even when empty)."""
    return _tag(field, WT_LEN) + encode_varint(len(payload)) + payload


def string_field(field: int, value: str) -> bytes:
    """Encode a string field, omitting it when empty."""
    if not value:
        return b""
    return bytes_field(field, value.encode("utf-8"))


def float_field(field: int, value: float) -> bytes:
    """Encode a fixed32 float field."""
    return _tag(field, WT_32BIT) + struct.pack("<f", value)


def iter_fields(data: bytes) -> Iterator[tuple[int, int, Any]]:
    """Yield (field_number, wire_type, value) for every field in ``data``.

    Value is an int for varint fields, bytes for length-delimited and
    fixed-width fields. Stops silently at a malformed tail rather than
    raising, so one bad field cannot lose a whole message.
    """
    pos = 0
    size = len(data)
    while pos < size:
        try:
            tag, pos = decode_varint(data, pos)
        except ValueError:
            return
        field = tag >> 3
        wire_type = tag & 0x07
        if field == 0:
            return
        try:
            if wire_type == WT_VARINT:
                value, pos = decode_varint(data, pos)
                yield field, wire_type, value
            elif wire_type == WT_64BIT:
                if pos + 8 > size:
                    return
                yield field, wire_type, data[pos : pos + 8]
                pos += 8
            elif wire_type == WT_LEN:
                length, pos = decode_varint(data, pos)
                if pos + length > size:
                    return
                yield field, wire_type, data[pos : pos + length]
                pos += length
            elif wire_type == WT_32BIT:
                if pos + 4 > size:
                    return
                yield field, wire_type, data[pos : pos + 4]
                pos += 4
            else:
                # Groups / unknown wire types: cannot resync reliably.
                return
        except ValueError:
            return


def first_varint(data: bytes, wanted: int) -> int | None:
    """Return the first varint field ``wanted`` in a message, if any."""
    for field, wire_type, value in iter_fields(data):
        if field == wanted and wire_type == WT_VARINT:
            return int(value)
    return None


def first_bytes(data: bytes, wanted: int) -> bytes | None:
    """Return the first length-delimited field ``wanted``, if any."""
    for field, wire_type, value in iter_fields(data):
        if field == wanted and wire_type == WT_LEN:
            return bytes(value)
    return None


def all_bytes(data: bytes, wanted: int) -> list[bytes]:
    """Return every length-delimited field ``wanted`` in a message."""
    return [
        bytes(value)
        for field, wire_type, value in iter_fields(data)
        if field == wanted and wire_type == WT_LEN
    ]


def to_int32(value: int) -> int:
    """Interpret a varint as a signed int32 (proto int32 encoding)."""
    value &= UINT32_MAX
    return value - (1 << 32) if value >= (1 << 31) else value


# ---------------------------------------------------------------------------
# interaction.proto messages
# ---------------------------------------------------------------------------


def encode_interaction(
    *,
    opcode: int,
    payload: bytes,
    source_node_id: str,
    destination_node_id: str,
    message_id: str,
    exchange_id: int,
    message_flags: int = 126,
) -> bytes:
    """Serialise an InteractionMessage wrapping ``payload``."""
    out = bytearray()
    out += varint_field(1, message_flags)
    out += string_field(2, message_id)
    out += string_field(3, source_node_id)
    out += string_field(4, destination_node_id)
    out += varint_field(5, exchange_id)
    out += varint_field(6, opcode)
    out += bytes_field(7, payload)
    return bytes(out)


def decode_interaction(data: bytes) -> dict[str, Any]:
    """Parse an InteractionMessage into a plain dict (tolerant)."""
    msg: dict[str, Any] = {
        "message_flags": 0,
        "message_id": "",
        "source_node_id": "",
        "destination_node_id": "",
        "exchange_id": 0,
        "opcode": 0,
        "payload": b"",
    }
    for field, wire_type, value in iter_fields(data):
        if wire_type == WT_VARINT:
            if field == 1:
                msg["message_flags"] = value
            elif field == 5:
                msg["exchange_id"] = value
            elif field == 6:
                msg["opcode"] = value
        elif wire_type == WT_LEN:
            if field == 2:
                msg["message_id"] = value.decode("utf-8", "replace")
            elif field == 3:
                msg["source_node_id"] = value.decode("utf-8", "replace")
            elif field == 4:
                msg["destination_node_id"] = value.decode("utf-8", "replace")
            elif field == 7:
                msg["payload"] = bytes(value)
    return msg


def encode_command_path(endpoint: int, cluster: int, command: int) -> bytes:
    """Serialise a CommandPathIB."""
    out = bytearray()
    out += varint_field(1, endpoint)
    out += varint_field(2, cluster)
    out += varint_field(3, command)
    return bytes(out)


def decode_path(data: bytes) -> tuple[int, int, int]:
    """Parse a CommandPathIB / AttributePathIB / EventPathIB triple.

    All three path messages share the (endpoint, cluster, element)
    layout in fields 1-3, so one decoder serves all of them.
    """
    endpoint = cluster = element = 0
    for field, wire_type, value in iter_fields(data):
        if wire_type != WT_VARINT:
            continue
        if field == 1:
            endpoint = value
        elif field == 2:
            cluster = value
        elif field == 3:
            element = value
    return endpoint, cluster, element


def encode_invoke_request(
    path: tuple[int, int, int], command_fields: bytes = b""
) -> bytes:
    """Serialise an InvokeRequestMessage with a single command."""
    command_data = bytearray()
    command_data += bytes_field(1, encode_command_path(*path))
    if command_fields:
        command_data += bytes_field(2, command_fields)
    return bytes_field(1, bytes(command_data))


def encode_read_request(paths: list[tuple[int, int, int]]) -> bytes:
    """Serialise a ReadRequestMessage for (endpoint, cluster, attribute)s."""
    out = bytearray()
    for endpoint, cluster, attribute in paths:
        path = bytearray()
        path += varint_field(1, endpoint)
        path += varint_field(2, cluster)
        # Attribute is uint32; the wildcard -1 must be written in full
        # even though varint_field() would keep any non-zero value.
        path += _tag(3, WT_VARINT) + encode_varint(attribute & UINT32_MAX)
        out += bytes_field(1, bytes(path))
    return bytes(out)


def decode_report_data(payload: bytes) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse a ReportDataMessage.

    Returns (attribute_reports, event_reports). Each attribute report
    is {"path": (endpoint, cluster, attribute), "data_version": int,
    "data": bytes}; each event report is {"path": (endpoint, cluster,
    event), "data": bytes}.
    """
    attributes: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    for field, wire_type, value in iter_fields(payload):
        if wire_type != WT_LEN:
            continue
        if field == 2:
            # Live 2 Jan 2027: AttributeReportIB is field 2 directly,
            # containing AttributeDataIB in its field 2 (no field-1 wrapper).
            data_ib = first_bytes(value, 2) or first_bytes(value, 1) or value
            report = _decode_attribute_data(data_ib)
            if report is not None:
                attributes.append(report)
        elif field == 3:
            data_ib = first_bytes(value, 1)
            if data_ib is None:
                continue
            path_raw = first_bytes(data_ib, 1)
            event_data = first_bytes(data_ib, 5) or b""
            events.append(
                {
                    "path": decode_path(path_raw) if path_raw else (0, 0, 0),
                    "data": event_data,
                }
            )
    return attributes, events


def _decode_attribute_data(data: bytes) -> dict[str, Any] | None:
    data_version = 0
    path = (0, 0, 0)
    value_bytes = b""
    seen_path = False
    for field, wire_type, value in iter_fields(data):
        if field == 1 and wire_type == WT_VARINT:
            data_version = value
        elif field == 2 and wire_type == WT_LEN:
            path = decode_path(value)
            seen_path = True
        elif field == 3 and wire_type == WT_LEN:
            value_bytes = bytes(value)
    if not seen_path:
        return None
    return {"path": path, "data_version": data_version, "data": value_bytes}


def decode_status_response(payload: bytes) -> int:
    """Extract the Status enum from a StatusResponseMessage.

    SUCCESS (0) is the proto3 default, so a success response carries
    no field 1 on the wire at all; absence means 0.
    """
    value = first_varint(payload, 1)
    return 0 if value is None else value


def decode_invoke_response(payload: bytes) -> list[dict[str, Any]]:
    """Loosely parse an InvokeResponseMessage.

    Returns one dict per response: {"path": (endpoint, cluster,
    command) or None, "status": int or None}. The status is dug out of
    the nested CommandStatusIB/StatusIB by looking for the first
    varint field 1 inside the status sub-message.
    """
    results: list[dict[str, Any]] = []
    for response_ib in all_bytes(payload, 1):
        entry: dict[str, Any] = {"path": None, "status": None}
        command_raw = first_bytes(response_ib, 1)
        if command_raw:
            path_raw = first_bytes(command_raw, 1)
            if path_raw:
                entry["path"] = decode_path(path_raw)
        status_raw = first_bytes(response_ib, 2)
        if status_raw is not None:
            inner = first_bytes(status_raw, 1)
            status = first_varint(inner if inner is not None else status_raw, 1)
            # As with StatusResponseMessage, SUCCESS (0) is the proto3
            # default and serialises to an empty status sub-message.
            entry["status"] = 0 if status is None else status
        results.append(entry)
    return results


# ---------------------------------------------------------------------------
# vacuum.proto value messages
# ---------------------------------------------------------------------------


def encode_start_options_v2(mode: int) -> bytes:
    """Serialise StartOptionsV2 { mode = 1 } (cleaning command 100)."""
    return varint_field(1, mode)


def encode_string_value(value: str) -> bytes:
    """Serialise a google.protobuf.StringValue."""
    return bytes_field(1, value.encode("utf-8"))


def decode_int32_value(data: bytes) -> int | None:
    """Parse a google.protobuf.Int32Value (enum attributes use this)."""
    value = first_varint(data, 1)
    return None if value is None else to_int32(value)


def decode_battery_status(data: bytes) -> dict[str, Any]:
    """Parse BatteryStatus { level=1, is_charging=2, is_full=3 }."""
    battery: dict[str, Any] = {"level": None, "is_charging": False, "is_full": False}
    for field, wire_type, value in iter_fields(data):
        if wire_type != WT_VARINT:
            continue
        if field == 1:
            battery["level"] = to_int32(value)
        elif field == 2:
            battery["is_charging"] = bool(value)
        elif field == 3:
            battery["is_full"] = bool(value)
    return battery


def decode_malfunctions(data: bytes) -> list[dict[str, Any]]:
    """Parse Malfunctions { repeated Malfunction list = 1 }."""
    faults: list[dict[str, Any]] = []
    for raw in all_bytes(data, 1):
        fault: dict[str, Any] = {"fault_type": 0, "resolvable": False, "raw_code": 0}
        for field, wire_type, value in iter_fields(raw):
            if wire_type != WT_VARINT:
                continue
            if field == 1:
                fault["fault_type"] = to_int32(value)
            elif field == 2:
                fault["resolvable"] = bool(value)
            elif field == 3:
                fault["raw_code"] = to_int32(value)
        faults.append(fault)
    return faults


def _decode_map_id(data: bytes) -> str | None:
    """Parse a MapId { string uuid = 1; int64 nid = 2 }; return the uuid."""
    raw = first_bytes(data, 1)
    if raw is None:
        return None
    return raw.decode("utf-8", "replace") or None


def decode_map_list_uuids(data: bytes) -> list[str]:
    """Parse MapList { repeated Map maps = 1 }; return each map's uuid."""
    uuids: list[str] = []
    for map_raw in all_bytes(data, 1):
        mid_raw = first_bytes(map_raw, 1)
        if mid_raw:
            uuid = _decode_map_id(mid_raw)
            if uuid:
                uuids.append(uuid)
    return uuids


def decode_map_uuid(data: bytes) -> str | None:
    """Parse a Map message { MapId mid = 1; ... }; return its uuid."""
    mid_raw = first_bytes(data, 1)
    if not mid_raw:
        return None
    return _decode_map_id(mid_raw)


def decode_start_options_mid(data: bytes) -> str | None:
    """Parse StartOptions (V1) { ...; string mid = 3; ... }."""
    raw = first_bytes(data, 3)
    if raw is None:
        return None
    return raw.decode("utf-8", "replace") or None


# ---------------------------------------------------------------------------
# Attribute value decoding, keyed by (endpoint, cluster, attribute)
# ---------------------------------------------------------------------------

# Clusters whose attribute 0 is an Int32Value-wrapped enum.
_ENUM_ATTRS = {
    (0, 0, 0),  # onlineStatus
    (10, 1000, 0),  # globalState
    (10, 1002, 0),  # cleaningState
    (10, 1003, 0),  # navigationState
    (10, 1005, 1),  # map cluster plain integer
}


def decode_attribute(
    endpoint: int, cluster: int, attribute: int, data: bytes
) -> Any:
    """Decode an attribute value into a Python value where known.

    Known shapes are decoded to ints / dicts / lists; anything else is
    returned as raw bytes for the caller to keep or ignore.
    """
    key = (endpoint, cluster, attribute)
    if key in _ENUM_ATTRS:
        value = decode_int32_value(data)
        return value if value is not None else data
    if key == (10, 1001, 0):
        return decode_malfunctions(data)
    if key == (10, 1004, 0):
        return decode_battery_status(data)
    if key == (10, 1005, 0):
        return {"map_uuids": decode_map_list_uuids(data)}
    if key == (10, 1005, 2):
        return {"map_uuid": decode_map_uuid(data)}
    if key == (10, 1002, 1):
        return {"mid": decode_start_options_mid(data)}
    return data
