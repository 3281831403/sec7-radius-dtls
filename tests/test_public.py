"""Public smoke tests for RADIUS over DTLS."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from raddtls import (
    ACCESS_ACCEPT,
    HEADER_LEN,
    MA_ATTR,
    SESSION_ATTR,
    build_request,
    build_response,
    encode_attributes,
    message_authenticator,
    new_replay_cache,
    parse_attributes,
    verify_request,
    verify_response,
)

SECRET = b"dtls-radius-secret"
SESSION = b"\x01\x02\x03\x04\x05\x06\x07\x08"


def ref_ma(secret, packet):
    data = bytearray(packet)
    position = HEADER_LEN
    while position + 2 <= len(data):
        atype = data[position]
        length = data[position + 1]
        if length < 2 or position + length > len(data):
            break
        if atype == MA_ATTR:
            for index in range(position + 2, position + 18):
                data[index] = 0
        position += length
    return hmac.new(secret, bytes(data), hashlib.md5).digest()


def forge(secret, request, code, attrs):
    body = b"".join(bytes([t, 2 + len(v)]) + v for t, v in attrs)
    body += bytes([MA_ATTR, 18]) + bytes(16)
    ident = request[1]
    length = HEADER_LEN + len(body)
    authenticator = hashlib.md5(
        bytes([code, ident]) + length.to_bytes(2, "big") + request[4:20] + body + secret
    ).digest()
    packet = bytes([code, ident]) + length.to_bytes(2, "big") + authenticator + body
    return packet[:-16] + ref_ma(secret, packet)


def test_attribute_framing_counts_its_header() -> None:
    assert encode_attributes([(1, b"ab")]) == b"\x01\x04ab"
    assert encode_attributes([(26, b"z" * 253)])[:2] == b"\x1a\xff"
    pairs = [(240, SESSION), (1, b"user"), (30, b"\x00\x01")]
    assert parse_attributes(encode_attributes(pairs)) == pairs
    with pytest.raises(ValueError):
        encode_attributes([(1, b"")])
    with pytest.raises(ValueError):
        encode_attributes([(1, b"z" * 254)])
    with pytest.raises(ValueError):
        encode_attributes([(0, b"x")])
    with pytest.raises(ValueError):
        encode_attributes([(256, b"x")])


def test_attribute_parser_rejects_empty_and_truncated_values() -> None:
    for bad in (b"\x01\x02", b"\x01\x05ab", b"\x01\x03a\x02", b"\x01", b"\x00\x00"):
        with pytest.raises(ValueError):
            parse_attributes(bad)
    assert parse_attributes(b"\x01\x03a") == [(1, b"a")]


def test_message_authenticator_clears_sixteen_bytes() -> None:
    request = build_request(SECRET, 7, SESSION, [(1, b"user")])
    assert message_authenticator(SECRET, request) == ref_ma(SECRET, request)
    other = bytearray(request)
    other[-1] ^= 0xFF
    assert message_authenticator(SECRET, bytes(other)) == message_authenticator(
        SECRET, request
    )
    assert message_authenticator(b"other", request) != message_authenticator(
        SECRET, request
    )


def test_request_verification_binds_the_session_and_replay_cache() -> None:
    cache = new_replay_cache()
    request = build_request(SECRET, 7, SESSION, [(1, b"user")])
    accepted = verify_request(SECRET, request, SESSION, cache)
    assert accepted["ok"] is True
    assert accepted["stage"] == "accept"
    assert accepted["identifier"] == 7
    assert accepted["attributes"][0] == (SESSION_ATTR, SESSION)
    assert verify_request(SECRET, request, SESSION, cache)["reason"] == "replay"
    assert (
        verify_request(SECRET, request, b"\x00" * 8, new_replay_cache())["reason"]
        == "session"
    )
    tampered = bytearray(request)
    tampered[-12] ^= 0x01
    fresh = new_replay_cache()
    assert verify_request(SECRET, bytes(tampered), SESSION, fresh)["ok"] is False
    assert verify_request(SECRET, request[:12], SESSION, new_replay_cache())[
        "reason"
    ] == "malformed"


def test_reply_authenticator_and_message_mac() -> None:
    request = build_request(SECRET, 7, SESSION, [(1, b"user")])
    reply = build_response(SECRET, request, ACCESS_ACCEPT, [(1, b"ok")])
    assert verify_response(SECRET, request, reply) == {"ok": True, "reason": ""}
    cleared = bytearray(reply)
    cleared[-16:] = bytes(16)
    expected = hashlib.md5(
        bytes(cleared)[0:4] + request[4:20] + bytes(cleared)[20:] + SECRET
    ).digest()
    assert reply[4:20] == expected
    broken = bytearray(reply)
    broken[4] ^= 0x80
    assert verify_response(SECRET, request, bytes(broken))["reason"] == "authenticator"
    shifted = build_request(SECRET, 8, SESSION, [(1, b"user")])
    assert verify_response(SECRET, shifted, reply)["reason"] == "identifier"
    assert verify_response(SECRET, request, forge(SECRET, request, 5, [(1, b"x")]))[
        "reason"
    ] == "code"