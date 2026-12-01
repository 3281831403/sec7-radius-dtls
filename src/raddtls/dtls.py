"""RADIUS over DTLS: message authenticator and session binding.

A request is an Access-Request whose attributes carry exactly one session
identifier and exactly one Message-Authenticator.  The authenticator is
HMAC-MD5 over the whole packet with the authenticator value replaced by zeros.
A reply echoes the request identifier, mixes the request authenticator into its
own authenticator and carries its own Message-Authenticator.
"""

from __future__ import annotations

import hashlib
import hmac

HEADER_LEN = 20
MA_ATTR = 80
SESSION_ATTR = 240
MA_LEN = 16
MAX_ATTR_VALUE = 253
ACCESS_REQUEST = 1
ACCESS_ACCEPT = 2
ACCESS_REJECT = 3
ACCESS_CHALLENGE = 11
RESPONSE_CODES = (ACCESS_ACCEPT, ACCESS_REJECT, ACCESS_CHALLENGE)
_ERROR = "invalid radius packet"


def encode_attributes(attrs):
    """Encode (type, value) pairs; the length byte counts its own header."""
    out = b""
    for atype, value in attrs:
        number = int(atype)
        if not 1 <= number <= 255:
            raise ValueError(_ERROR)
        raw = bytes(value)
        if not 1 <= len(raw) <= MAX_ATTR_VALUE:
            raise ValueError(_ERROR)
        out += bytes([number, len(raw) + 2]) + raw
    return out


def parse_attributes(raw):
    """Split an attribute block into (type, value) pairs."""
    data = bytes(raw)
    attrs = []
    position = 0
    while position < len(data):
        if position + 2 > len(data):
            raise ValueError(_ERROR)
        atype = data[position]
        length = data[position + 1]
        if length < 3:
            raise ValueError(_ERROR)
        if position + length > len(data):
            raise ValueError(_ERROR)
        attrs.append((atype, data[position + 2 : position + length]))
        position += length
    return attrs


def _zero_message_authenticator(packet):
    """Copy the packet with the sixteen authenticator bytes cleared."""
    data = bytearray(bytes(packet))
    position = HEADER_LEN
    while position + 2 <= len(data):
        atype = data[position]
        length = data[position + 1]
        if length < 2 or position + length > len(data):
            break
        if atype == MA_ATTR:
            end = min(position + 18, position + length, len(data))
            for index in range(position + 2, end):
                data[index] = 0
        position += length
    return bytes(data)


def message_authenticator(secret, packet):
    """HMAC-MD5 over the packet with the authenticator value zeroed."""
    return hmac.new(
        bytes(secret), _zero_message_authenticator(packet), hashlib.md5
    ).digest()


def derive_request_authenticator(secret, identifier, session_id, body=b""):
    """Deterministic request authenticator for one session, id and body."""
    return hmac.new(
        bytes(secret),
        b"request" + bytes(session_id) + bytes([int(identifier)]) + bytes(body),
        hashlib.md5,
    ).digest()


def new_replay_cache():
    """Empty cache keyed by identifier and request authenticator."""
    return set()


def build_request(secret, identifier, session_id, attrs=()):
    """Frame and sign an Access-Request bound to one DTLS session."""
    ident = int(identifier)
    if not 0 <= ident <= 255:
        raise ValueError(_ERROR)
    session = bytes(session_id)
    if len(session) != 8:
        raise ValueError(_ERROR)
    body = encode_attributes([(SESSION_ATTR, session)] + list(attrs))
    body += bytes([MA_ATTR, 2 + MA_LEN]) + bytes(MA_LEN)
    authenticator = derive_request_authenticator(secret, ident, session, body)
    length = HEADER_LEN + len(body)
    head = bytes([ACCESS_REQUEST, ident]) + length.to_bytes(2, "big") + authenticator
    packet = head + body
    digest = message_authenticator(secret, packet)
    return packet[: len(packet) - MA_LEN] + digest


def verify_request(secret, packet, session_id, seen=None):
    """Parse, check the session binding, verify the MAC and deduplicate."""
    cache = new_replay_cache() if seen is None else seen
    result = {
        "ok": False,
        "stage": "parse",
        "reason": "",
        "identifier": None,
        "attributes": None,
    }
    try:
        data = bytes(packet)
        if len(data) < HEADER_LEN:
            raise ValueError(_ERROR)
        if data[0] != ACCESS_REQUEST:
            raise ValueError(_ERROR)
        length = int.from_bytes(data[2:4], "big")
        if length != len(data):
            raise ValueError(_ERROR)
        attrs = parse_attributes(data[HEADER_LEN:])
    except (ValueError, TypeError):
        result["reason"] = "malformed"
        return result
    result["stage"] = "session"
    sessions = [value for atype, value in attrs if atype == SESSION_ATTR]
    if len(sessions) != 1 or sessions[0] != bytes(session_id):
        result["reason"] = "session"
        return result
    result["stage"] = "message_authenticator"
    macs = [value for atype, value in attrs if atype == MA_ATTR]
    if len(macs) != 1 or len(macs[0]) != MA_LEN:
        result["reason"] = "message_authenticator"
        return result
    if not hmac.compare_digest(message_authenticator(secret, data), bytes(macs[0])):
        result["reason"] = "message_authenticator"
        return result
    result["stage"] = "replay"
    key = (data[1], hashlib.sha256(data).digest())
    if key in cache:
        result["reason"] = "replay"
        return result
    cache.add(key)
    result["ok"] = True
    result["stage"] = "accept"
    result["identifier"] = data[1]
    result["attributes"] = attrs
    return result


def build_response(secret, request, code, attrs=()):
    """Frame and sign a reply whose authenticator mixes in the request."""
    number = int(code)
    data = bytes(request)
    if number not in RESPONSE_CODES:
        raise ValueError(_ERROR)
    if len(data) < HEADER_LEN:
        raise ValueError(_ERROR)
    identifier = data[1]
    body = encode_attributes(list(attrs))
    body += bytes([MA_ATTR, 2 + MA_LEN]) + bytes(MA_LEN)
    length = HEADER_LEN + len(body)
    authenticator = hashlib.md5(
        bytes([number, identifier])
        + length.to_bytes(2, "big")
        + data[4:20]
        + body
        + bytes(secret)
    ).digest()
    packet = (
        bytes([number, identifier]) + length.to_bytes(2, "big") + authenticator + body
    )
    digest = message_authenticator(secret, packet)
    return packet[: len(packet) - MA_LEN] + digest


def verify_response(secret, request, packet):
    """Classify a reply: identifier, code, authenticator, message MAC."""
    data = bytes(packet)
    original = bytes(request)
    if len(original) < HEADER_LEN or len(data) < HEADER_LEN:
        return {"ok": False, "reason": "malformed"}
    if data[1] != original[1]:
        return {"ok": False, "reason": "identifier"}
    if data[0] not in RESPONSE_CODES:
        return {"ok": False, "reason": "code"}
    length = int.from_bytes(data[2:4], "big")
    if length != len(data):
        return {"ok": False, "reason": "malformed"}
    cleared = _zero_message_authenticator(data)
    expected = hashlib.md5(
        cleared[0:4] + original[4:20] + cleared[20:] + bytes(secret)
    ).digest()
    if not hmac.compare_digest(expected, data[4:20]):
        return {"ok": False, "reason": "authenticator"}
    try:
        attrs = parse_attributes(data[HEADER_LEN:])
    except ValueError:
        return {"ok": False, "reason": "malformed"}
    macs = [value for atype, value in attrs if atype == MA_ATTR]
    if len(macs) != 1 or len(macs[0]) != MA_LEN:
        return {"ok": False, "reason": "message_authenticator"}
    if not hmac.compare_digest(message_authenticator(secret, data), bytes(macs[0])):
        return {"ok": False, "reason": "message_authenticator"}
    return {"ok": True, "reason": ""}