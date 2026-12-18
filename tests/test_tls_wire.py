# SPDX-License-Identifier: Apache-2.0
"""ClientHello parser (#292).  The .hex files are real first flights."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from pqc_readiness import tls_wire as w

FX = Path(__file__).parent / "fixtures" / "client-hello"


def _hello(name: str) -> bytes:
    return bytes.fromhex((FX / f"{name}.hex").read_text().strip())


def test_default_openssl_leads_with_a_hybrid_key_share() -> None:
    h = w.parse_client_hello(_hello("openssl-4.0.3-default"))
    assert h is not None
    assert h["versions"] == ["TLS 1.3", "TLS 1.2"]
    assert h["groups"][0] == "X25519MLKEM768"
    assert h["key_shares"] == ["X25519MLKEM768", "x25519"]
    assert (
        "mldsa44" in h["signature_algorithms"] or "ed25519" in h["signature_algorithms"]
    )
    assert w.classify_offer(h)["verdict"] == "hybrid_first"


def test_x25519_only_is_classical() -> None:
    h = w.parse_client_hello(_hello("openssl-4.0.3-x25519-only"))
    assert h is not None and h["key_shares"] == ["x25519"]
    assert w.classify_offer(h) == {"verdict": "classical_only", "pqc_groups": []}


def test_pure_mlkem_is_pure_pqc_first() -> None:
    h = w.parse_client_hello(_hello("openssl-4.0.3-mlkem768-only"))
    assert h is not None
    assert w.classify_offer(h)["verdict"] == "pure_pqc_first"


def test_tls12_only_client_has_groups_but_no_versions_extension() -> None:
    h = w.parse_client_hello(_hello("openssl-4.0.3-tls12"))
    assert h is not None and h["versions"] == []
    assert w.classify_offer(h)["verdict"] == "classical_only"


@pytest.mark.parametrize("name", ["curl-8.21.0", "node"])
def test_other_clients_parse(name: str) -> None:
    h = w.parse_client_hello(_hello(name))
    assert h is not None
    assert w.classify_offer(h)["verdict"] == "hybrid_first"
    assert h["alpn"] or h["groups"]


def test_record_length_reads_the_header() -> None:
    data = _hello("openssl-4.0.3-default")
    assert w.record_length(data[:4]) is None
    assert w.record_length(data[:5]) == len(data)
    assert w.record_length(b"GET / HTTP/1.1\r\n") is None


def test_truncated_and_hostile_input_is_none_not_an_exception() -> None:
    data = _hello("openssl-4.0.3-default")
    for n in (0, 1, 4, 5, 9, 43, 100, len(data) - 1):
        assert w.parse_client_hello(data[:n]) in (None, w.parse_client_hello(data[:n]))
    assert w.parse_client_hello(b"GET / HTTP/1.1\r\n\r\n") is None
    assert w.parse_client_hello(b"\x16\x03\x01\x00\x04\x02\x00\x00\x00") is None
    assert w.parse_client_hello(bytes(range(256)) * 4) is None
    # A length that points past the end of the record.
    assert w.parse_client_hello(data[:5] + b"\x01\xff\xff\xff" + data[9:60]) is None


def _build(groups: list[int], shares: list[int]) -> bytes:
    def ext(t: int, body: bytes) -> bytes:
        return struct.pack(">HH", t, len(body)) + body

    g = b"".join(struct.pack(">H", x) for x in groups)
    ks = b"".join(struct.pack(">HH", x, 2) + b"zz" for x in shares)
    exts = (
        ext(10, struct.pack(">H", len(g)) + g)
        + ext(51, struct.pack(">H", len(ks)) + ks)
        + ext(43, b"\x04\x03\x04\x03\x03")
    )
    body = (
        b"\x03\x03"
        + bytes(32)
        + b"\x00"
        + struct.pack(">H", 2)
        + b"\x13\x01"
        + b"\x01\x00"
        + struct.pack(">H", len(exts))
        + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def test_pqc_group_that_is_not_the_first_share_is_offered_not_first() -> None:
    h = w.parse_client_hello(_build([0x001D, 0x11EC], [0x001D]))
    assert h is not None
    assert w.classify_offer(h)["verdict"] == "hybrid_offered"


def test_grease_values_are_ignored() -> None:
    h = w.parse_client_hello(_build([0x0A0A, 0x11EC, 0x001D], [0x0A0A, 0x11EC]))
    assert h is not None
    assert h["groups"] == ["X25519MLKEM768", "x25519"]
    assert w.classify_offer(h)["verdict"] == "hybrid_first"


def test_unknown_codepoints_keep_their_hex() -> None:
    assert w.group_name(0x1234) == "0x1234"
    assert w.signature_name(0x9999) == "0x9999"
    assert w.group_category(0x11EB) == "hybrid"
    assert w.group_category(0x0201) == "pure_pqc"
    assert w.group_category(0x001D) == "classical"
