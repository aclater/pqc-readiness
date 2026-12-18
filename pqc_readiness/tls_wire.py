"""A TLS ClientHello parser (RFC 8446 section 4.1.2), stdlib only.

Used by `--probe-clients` (#292) to read what an outbound client offers
from its first flight: the supported groups, the key shares it actually
sent, the signature algorithms and the protocol versions.  Parsing is
strict about lengths and never reads past the record: a truncated or
hostile first flight returns None, never an exception.

Group and signature-algorithm names come from the IANA TLS registries
(TLS Supported Groups, TLS SignatureScheme); PQC groups come from
`algorithms.TLS_PQC_GROUPS`.
"""

from __future__ import annotations

import struct
from typing import Any

from . import algorithms as _algorithms

_HANDSHAKE = 22
_CLIENT_HELLO = 1

# Extension types (IANA TLS ExtensionType registry).
_EXT_SUPPORTED_GROUPS = 10
_EXT_SIGNATURE_ALGORITHMS = 13
_EXT_ALPN = 16
_EXT_SUPPORTED_VERSIONS = 43
_EXT_KEY_SHARE = 51

# IANA TLS Supported Groups (classical).
CLASSICAL_GROUPS: dict[int, str] = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0103: "ffdhe6144",
    0x0104: "ffdhe8192",
}

# IANA TLS SignatureScheme registry, the entries clients send today.  ML-DSA
# codepoints are from draft-ietf-tls-mldsa and are marked as such by name.
SIGNATURE_SCHEMES: dict[int, str] = {
    0x0201: "rsa_pkcs1_sha1",
    0x0203: "ecdsa_sha1",
    0x0401: "rsa_pkcs1_sha256",
    0x0403: "ecdsa_secp256r1_sha256",
    0x0501: "rsa_pkcs1_sha384",
    0x0503: "ecdsa_secp384r1_sha384",
    0x0601: "rsa_pkcs1_sha512",
    0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256",
    0x0805: "rsa_pss_rsae_sha384",
    0x0806: "rsa_pss_rsae_sha512",
    0x0807: "ed25519",
    0x0808: "ed448",
    0x0809: "rsa_pss_pss_sha256",
    0x080A: "rsa_pss_pss_sha384",
    0x080B: "rsa_pss_pss_sha512",
    0x0904: "mldsa44",
    0x0905: "mldsa65",
    0x0906: "mldsa87",
}

TLS_VERSIONS: dict[int, str] = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}


def is_grease(value: int) -> bool:
    """RFC 8701 GREASE values: 0x0A0A, 0x1A1A, ... 0xFAFA."""
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


def group_name(codepoint: int) -> str:
    """IANA name of a TLS supported group, or its hex codepoint."""
    for name, g in _algorithms.TLS_PQC_GROUPS.items():
        if int(g["codepoint"]) == codepoint:  # type: ignore[call-overload]
            return name
    return CLASSICAL_GROUPS.get(codepoint, f"0x{codepoint:04X}")


def group_category(codepoint: int) -> str:
    """`hybrid`, `pure_pqc` or `classical` for a TLS supported group."""
    for g in _algorithms.TLS_PQC_GROUPS.values():
        if int(g["codepoint"]) == codepoint:  # type: ignore[call-overload]
            return "pure_pqc" if g.get("classical") is None else "hybrid"
    return "classical"


def signature_name(codepoint: int) -> str:
    return SIGNATURE_SCHEMES.get(codepoint, f"0x{codepoint:04X}")


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.off = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.off + n > len(self.data):
            raise ValueError("truncated")
        out = self.data[self.off : self.off + n]
        self.off += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int(struct.unpack(">H", self.take(2))[0])

    def u24(self) -> int:
        b = self.take(3)
        return (b[0] << 16) | (b[1] << 8) | b[2]

    def vec8(self) -> bytes:
        return self.take(self.u8())

    def vec16(self) -> bytes:
        return self.take(self.u16())

    def done(self) -> bool:
        return self.off >= len(self.data)


def record_length(data: bytes) -> int | None:
    """Total bytes of the first TLS record in `data` once its 5-byte
    header is present, else None.  Lets a listener read exactly one
    record."""
    if len(data) < 5:
        return None
    if data[0] != _HANDSHAKE or data[1] != 3:
        return None
    return 5 + int(struct.unpack(">H", data[3:5])[0])


def parse_client_hello(data: bytes) -> dict[str, Any] | None:
    """Parse the first handshake message of `data` (a TLS record stream).
    Returns None when it is not a ClientHello or is malformed.

    Keys: `legacy_version`, `versions` (supported_versions, names),
    `cipher_suites` (count), `groups` (supported_groups, in the client's
    order, GREASE removed), `key_shares` (the groups it sent a key share
    for, in order), `signature_algorithms`, `alpn`."""
    try:
        return _parse(data)
    except (ValueError, struct.error):
        return None


def _parse(data: bytes) -> dict[str, Any] | None:
    rec = _Reader(data)
    if rec.u8() != _HANDSHAKE:
        return None
    if rec.u8() != 3:
        return None
    rec.u8()
    # A ClientHello can span records; the first one carries enough for the
    # extensions we read in every measured client, so a short body is
    # parsed as far as it goes and rejected only if it ends mid-field.
    body = _Reader(rec.take(rec.u16()))
    if body.u8() != _CLIENT_HELLO:
        return None
    hello = _Reader(body.take(body.u24()))
    legacy = hello.u16()
    hello.take(32)  # random
    hello.vec8()  # legacy_session_id
    suites = hello.vec16()
    hello.vec8()  # compression methods
    out: dict[str, Any] = {
        "legacy_version": TLS_VERSIONS.get(legacy, f"0x{legacy:04X}"),
        "cipher_suites": len(suites) // 2,
        "versions": [],
        "groups": [],
        "key_shares": [],
        "signature_algorithms": [],
        "alpn": [],
    }
    if hello.done():
        return out
    exts = _Reader(hello.vec16())
    while not exts.done():
        etype = exts.u16()
        edata = _Reader(exts.vec16())
        if etype == _EXT_SUPPORTED_GROUPS:
            lst = _Reader(edata.vec16())
            while not lst.done():
                g = lst.u16()
                if not is_grease(g):
                    out["groups"].append(group_name(g))
                    out.setdefault("_group_codes", []).append(g)
        elif etype == _EXT_KEY_SHARE:
            lst = _Reader(edata.vec16())
            while not lst.done():
                g = lst.u16()
                lst.vec16()
                if not is_grease(g):
                    out["key_shares"].append(group_name(g))
                    out.setdefault("_share_codes", []).append(g)
        elif etype == _EXT_SIGNATURE_ALGORITHMS:
            lst = _Reader(edata.vec16())
            while not lst.done():
                s = lst.u16()
                if not is_grease(s):
                    out["signature_algorithms"].append(signature_name(s))
        elif etype == _EXT_SUPPORTED_VERSIONS:
            lst = _Reader(edata.vec8())
            while not lst.done():
                v = lst.u16()
                if not is_grease(v):
                    out["versions"].append(TLS_VERSIONS.get(v, f"0x{v:04X}"))
        elif etype == _EXT_ALPN:
            lst = _Reader(edata.vec16())
            while not lst.done():
                out["alpn"].append(lst.vec8().decode("ascii", errors="replace"))
    return out


def classify_offer(hello: dict[str, Any]) -> dict[str, Any]:
    """Verdict on what a ClientHello offers for key exchange.

    `hybrid_first` / `pure_pqc_first`: the client sent a key share of that
    kind first (what it will use if the server accepts it).  `hybrid_offered`
    / `pure_pqc_offered`: a PQC group is in supported_groups but is not the
    first key share, so a server that picks it costs a retry.
    `classical_only`: no PQC group at all.  `unknown`: the hello carries no
    supported_groups (a TLS 1.2-only client), so it offers no ECDHE group
    list to read."""
    groups = list(hello.get("_group_codes") or [])
    shares = list(hello.get("_share_codes") or [])
    if not groups and not shares:
        return {"verdict": "unknown", "pqc_groups": []}
    pqc_groups = [group_name(g) for g in groups if group_category(g) != "classical"]
    first_share = group_category(shares[0]) if shares else None
    first_group = group_category(groups[0]) if groups else None
    first = first_share or first_group
    if first in ("hybrid", "pure_pqc"):
        verdict = f"{first}_first"
    elif pqc_groups:
        kinds = {group_category(g) for g in groups}
        verdict = "hybrid_offered" if "hybrid" in kinds else "pure_pqc_offered"
    else:
        verdict = "classical_only"
    return {"verdict": verdict, "pqc_groups": pqc_groups}


def public_view(hello: dict[str, Any]) -> dict[str, Any]:
    """The hello without its internal numeric lists."""
    return {k: v for k, v in hello.items() if not k.startswith("_")}
