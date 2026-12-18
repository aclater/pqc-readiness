"""SSH trust inventory (`--scan-ssh-trust`, #294).

The host-key and algorithm inventory (`sshd`, `ssh_pqc`) says what sshd
offers.  This module inventories what decides who is trusted, and for how
long: the user CA named by TrustedUserCAKeys, HostCertificate files,
RevokedKeys, `@cert-authority` lines in known_hosts, and the key types in
authorized_keys and known_hosts.

Only public material is read.  Private-key files are never opened: every
path read here is named by an sshd_config directive that points at public
keys (TrustedUserCAKeys, HostCertificate, RevokedKeys), or is
`authorized_keys`, `ssh_known_hosts` or `known_hosts`.  Of
authorized_keys and known_hosts only *counts per key type* are reported:
no key material, no comments, no host names, no options, no user names.

Limits, recorded in the result: directives inside `Match` blocks are not
evaluated (sshd -T -C is not run), and home directories this user cannot
read are counted, not guessed.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import logging
import re
import struct
from typing import Any

from .. import _platform as _platform
from .. import registry as _registry
from ..detect import config_read as _config_read
from ..detect import config_sshd as _sshd
from ..detect import protocols as _protocols

log = logging.getLogger("pqc-readiness")

SYSTEM_KNOWN_HOSTS = ("/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2")
DEFAULT_AUTHORIZED_KEYS = (".ssh/authorized_keys", ".ssh/authorized_keys2")
# Public-key files can be long (a fleet-wide authorized_keys), but a
# scanned tree may be hostile: bound every read and the number of homes.
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_HOMES = 2000
MAX_KEYS_PER_FILE = 50000

_CERT_SUFFIX = "-cert-v01@openssh.com"
_KEY_TYPE_PREFIXES = (
    "ssh-",
    "ecdsa-sha2-",
    "sk-ssh-",
    "sk-ecdsa-",
)
_NO_LOGIN_SHELLS = ("nologin", "false", "sync", "halt", "shutdown")
_FOREVER = 0xFFFFFFFFFFFFFFFF


def _looks_like_key_type(token: str) -> bool:
    return token.startswith(_KEY_TYPE_PREFIXES)


def _split_options(line: str) -> list[str]:
    """Whitespace-split `line`, keeping quoted option values together
    (`command="a b" ssh-ed25519 ...`)."""
    out: list[str] = []
    cur: list[str] = []
    quoted = False
    for ch in line:
        if ch == '"':
            quoted = not quoted
            cur.append(ch)
        elif ch.isspace() and not quoted:
            if cur:
                out.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur))
    return out


def key_tokens(line: str) -> tuple[str | None, list[str]] | None:
    """(marker, [key type, base64 blob]) for one authorized_keys /
    known_hosts / CA-file line, or None for blanks, comments and lines
    with no recognisable key.  `marker` is `@cert-authority` or `@revoked`
    in known_hosts, else None.  Options, host patterns and comments are
    dropped here and never leave this function."""
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    toks = _split_options(s)
    marker: str | None = None
    if toks and toks[0] in ("@cert-authority", "@revoked"):
        marker = toks.pop(0)
    for i, tok in enumerate(toks):
        if _looks_like_key_type(tok) and i + 1 < len(toks):
            return marker, [tok, toks[i + 1]]
    return None


_CERT_AUTHORITY_OPTION = re.compile(r"(?:^|,)cert-authority(?:,|$)")


def _has_cert_authority_option(line: str) -> bool:
    """Whether an authorized_keys line carries the bare `cert-authority`
    option (before the key type, outside quoted option values)."""
    for tok in _split_options(line.strip()):
        if _looks_like_key_type(tok):
            return False
        if _CERT_AUTHORITY_OPTION.search(tok):
            return True
    return False


_ssh_string = _sshd._ssh_string
_is_pqc = _protocols.is_pqc_sig_type


def _blob(b64: str) -> bytes | None:
    try:
        return base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        return None


def describe_key(tokens: list[str]) -> dict[str, Any] | None:
    """Type, size, fingerprint and PQC flag of one public key (the same
    description the host-key inventory gives)."""
    desc = _sshd.describe_public_key(" ".join(tokens))
    if desc is None:
        return None
    desc.pop("type_mismatch", None)
    return desc


# Number of wire fields that follow the nonce, per base key type, before
# the serial: the type-specific public-key fields of a certificate.
_CERT_KEY_FIELDS = {
    "ssh-rsa": 2,
    "ssh-dss": 4,
    "ssh-ed25519": 1,
    "ssh-ed448": 1,
    "ecdsa-sha2-nistp256": 2,
    "ecdsa-sha2-nistp384": 2,
    "ecdsa-sha2-nistp521": 2,
    "sk-ssh-ed25519@openssh.com": 2,
    "sk-ecdsa-sha2-nistp256@openssh.com": 3,
}


def parse_certificate(tokens: list[str]) -> dict[str, Any] | None:
    """Describe an OpenSSH certificate line (`<type>-cert-v01@openssh.com
    <base64>`): kind, validity, principal count, the CA key and the
    algorithm of the CA's signature.  The key id and principal names are
    not reported.  A certificate over a key type this parser has no layout
    for is reported with its type and `parsed: false`."""
    cert_type = tokens[0]
    if not cert_type.endswith(_CERT_SUFFIX):
        return None
    base = cert_type[: -len(_CERT_SUFFIX)]
    out: dict[str, Any] = {
        "type": cert_type,
        "key_type": base,
        "pqc": _is_pqc(base),
        "parsed": False,
    }
    blob = _blob(tokens[1])
    nfields = _CERT_KEY_FIELDS.get(base)
    if blob is None or nfields is None:
        out["reason"] = "not base64" if blob is None else "unknown key layout"
        return out
    try:
        _inner, off = _ssh_string(blob, 0)
        _nonce, off = _ssh_string(blob, off)
        for _ in range(nfields):
            _f, off = _ssh_string(blob, off)
        serial, kind = struct.unpack_from(">QI", blob, off)
        off += 12
        _key_id, off = _ssh_string(blob, off)
        principals, off = _ssh_string(blob, off)
        valid_after, valid_before = struct.unpack_from(">QQ", blob, off)
        off += 16
        _crit, off = _ssh_string(blob, off)
        _ext, off = _ssh_string(blob, off)
        _reserved, off = _ssh_string(blob, off)
        ca_blob, off = _ssh_string(blob, off)
        sig_blob, off = _ssh_string(blob, off)
        ca_type, _ = _ssh_string(ca_blob, 0)
        sig_alg, _ = _ssh_string(sig_blob, 0)
    except (ValueError, struct.error):
        out["reason"] = "truncated certificate"
        return out
    # Principals are a packed list of strings; count, never name them.
    count = 0
    p = 0
    while p < len(principals):
        try:
            _name, p = _ssh_string(principals, p)
        except ValueError:
            break
        count += 1
    ca_name = ca_type.decode(errors="replace")
    ca_desc = describe_key([ca_name, base64.b64encode(ca_blob).decode()])
    out.update(
        parsed=True,
        kind={1: "user", 2: "host"}.get(kind, "unknown"),
        serial=serial,
        principals=count,
        valid_after=None if valid_after == 0 else valid_after,
        valid_before=None if valid_before == _FOREVER else valid_before,
        ca_key=ca_desc or {"type": ca_name, "pqc": _is_pqc(ca_name)},
        signature_algorithm=sig_alg.decode(errors="replace"),
    )
    out["signature_pqc"] = _is_pqc(out["signature_algorithm"])
    return out


# --------------------------------------------------------------------------
# File readers
# --------------------------------------------------------------------------


def _read(path: str, unreadable: list[dict[str, str]]) -> str | None:
    """Text of a public-material file; None when absent or unreadable
    (the latter recorded in `unreadable`)."""
    try:
        return _config_read.read_host_text(path, max_bytes=MAX_FILE_BYTES)
    except _config_read.ConfigUnreadable as e:
        unreadable.append(e.as_entry())
        return None


def _key_lines(text: str) -> list[tuple[str | None, list[str], str]]:
    out: list[tuple[str | None, list[str], str]] = []
    for line in text.splitlines():
        kt = key_tokens(line)
        if kt is not None:
            out.append((kt[0], kt[1], line))
            if len(out) >= MAX_KEYS_PER_FILE:
                break
    return out


class _Tally:
    """Counts of keys per type; never holds key material."""

    def __init__(self) -> None:
        self.by_type: dict[str, int] = {}
        self.total = 0
        self.cert_authority = 0
        self.revoked = 0
        self.rsa_small = 0
        self.undecodable = 0

    def add(self, tokens: list[str], marker: str | None, line: str) -> None:
        self.total += 1
        self.by_type[tokens[0]] = self.by_type.get(tokens[0], 0) + 1
        if marker == "@cert-authority" or _has_cert_authority_option(line):
            self.cert_authority += 1
        if marker == "@revoked":
            self.revoked += 1
        if tokens[0] == "ssh-rsa":
            desc = describe_key(tokens)
            if desc is None:
                self.undecodable += 1
            elif int(desc.get("bits") or 0) < 2048:
                self.rsa_small += 1

    def as_dict(self) -> dict[str, Any]:
        types = dict(sorted(self.by_type.items()))
        classical = {t: n for t, n in types.items() if not _is_pqc(t)}
        out: dict[str, Any] = {
            "keys": self.total,
            "by_type": types,
            "pqc_keys": self.total - sum(classical.values()),
            "classical_keys": sum(classical.values()),
            "cert_authority": self.cert_authority,
            "dsa_keys": types.get("ssh-dss", 0),
            "rsa_keys": types.get("ssh-rsa", 0),
            "rsa_keys_under_2048_bits": self.rsa_small,
        }
        if self.revoked:
            out["revoked"] = self.revoked
        return out


# --------------------------------------------------------------------------
# sshd-side trust anchors
# --------------------------------------------------------------------------


def _main_sshd_config(unreadable: list[dict[str, str]]) -> str | None:
    for candidate in _sshd.SSHD_CONFIG_CANDIDATES:
        try:
            if _sshd._read_config(candidate) is not None:
                return candidate
        except _config_read.ConfigUnreadable as e:
            unreadable.append(e.as_entry())
            return None
    return None


def _ca_keys(paths: list[str], unreadable: list[dict[str, str]]) -> dict[str, Any]:
    files: list[dict[str, Any]] = []
    for path in paths:
        entry: dict[str, Any] = {"path": path}
        text = _read(path, unreadable)
        if text is None:
            entry["readable"] = False
            files.append(entry)
            continue
        keys: list[dict[str, Any]] = []
        for _marker, tokens, _line in _key_lines(text):
            desc = describe_key(tokens)
            if desc is not None:
                keys.append(desc)
        entry.update(readable=True, keys=keys)
        files.append(entry)
    keys_all = [k for f in files for k in f.get("keys") or []]
    return {
        "files": files,
        "keys": len(keys_all),
        "all_classical": bool(keys_all) and not any(k.get("pqc") for k in keys_all),
        "pqc_keys": sum(1 for k in keys_all if k.get("pqc")),
    }


def _host_certificates(
    paths: list[str], unreadable: list[dict[str, str]]
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for path in paths:
        entry: dict[str, Any] = {"path": path}
        text = _read(path, unreadable)
        if text is None:
            entry["readable"] = False
        else:
            cert = None
            for _m, tokens, _l in _key_lines(text):
                cert = parse_certificate(tokens)
                if cert is not None:
                    break
            if cert is None:
                entry.update(readable=True, parsed=False, reason="no certificate")
            else:
                entry.update(readable=True, **cert)
        out.append(entry)
    return out


def _revoked_keys(
    paths: list[str], unreadable: list[dict[str, str]]
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for path in paths:
        entry: dict[str, Any] = {"path": path}
        text = _read(path, unreadable)
        if text is None:
            entry["readable"] = False
        else:
            entry["readable"] = True
            if text.startswith("SSHKRL"):
                entry["format"] = "krl"
            else:
                entry["format"] = "text"
                entry["entries"] = sum(
                    1
                    for ln in text.splitlines()
                    if ln.strip() and not ln.lstrip().startswith("#")
                )
        out.append(entry)
    return out


# --------------------------------------------------------------------------
# Users' files
# --------------------------------------------------------------------------


def _home_directories(unreadable: list[dict[str, str]]) -> dict[str, tuple[str, str]]:
    """{uid-key: (home, user)} for accounts that can log in, from
    /etc/passwd.  Names are used to expand %u and never reported."""
    text = _read("/etc/passwd", unreadable)
    homes: dict[str, tuple[str, str]] = {}
    for line in (text or "").splitlines():
        f = line.split(":")
        if len(f) < 7 or not f[5].startswith("/"):
            continue
        shell = f[6].strip().rsplit("/", 1)[-1]
        if shell in _NO_LOGIN_SHELLS:
            continue
        homes.setdefault(f[5], (f[2], f[0]))
    return homes


def _expand(pattern: str, home: str, uid: str, user: str) -> str:
    out = []
    i = 0
    while i < len(pattern):
        if pattern[i] == "%" and i + 1 < len(pattern):
            c = pattern[i + 1]
            out.append({"h": home, "u": user, "U": uid, "%": "%"}.get(c, "%" + c))
            i += 2
        else:
            out.append(pattern[i])
            i += 1
    path = "".join(out)
    return path if path.startswith("/") else f"{home}/{path}"


def _tally_files(
    paths: list[str], tally: _Tally, unreadable: list[dict[str, str]]
) -> bool:
    found = False
    for path in paths:
        text = _read(path, unreadable)
        if text is None:
            continue
        found = True
        for marker, tokens, line in _key_lines(text):
            tally.add(tokens, marker, line)
    return found


def _scan_users(
    patterns: list[str], unreadable: list[dict[str, str]]
) -> dict[str, Any]:
    homes = _home_directories(unreadable)
    authorized = _Tally()
    known = _Tally()
    with_authorized = 0
    with_known = 0
    skipped = max(0, len(homes) - MAX_HOMES)
    unreadable_accounts = 0
    for home, (uid, user) in list(homes.items())[:MAX_HOMES]:
        # Paths under a home name the account: count them, never list them.
        denied: list[dict[str, str]] = []
        paths = [_expand(p, home, uid, user) for p in patterns]
        if _tally_files(paths, authorized, denied):
            with_authorized += 1
        if _tally_files([f"{home}/.ssh/known_hosts"], known, denied):
            with_known += 1
        if denied:
            unreadable_accounts += 1
    return {
        "accounts_considered": min(len(homes), MAX_HOMES),
        "accounts_skipped_by_limit": skipped,
        "accounts_with_authorized_keys": with_authorized,
        "accounts_with_known_hosts": with_known,
        "accounts_unreadable": unreadable_accounts,
        "authorized_keys": authorized.as_dict(),
        "known_hosts": known.as_dict(),
    }


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def _summary(
    ca: dict[str, Any],
    users: dict[str, Any],
    certs: list[dict[str, Any]],
    ssh_client: dict[str, Any] | None,
    system_known: dict[str, Any],
) -> dict[str, Any]:
    ak = users["authorized_keys"]
    classical_user_keys = ak["keys"] > 0 and ak["pqc_keys"] == 0
    cert_classical = [
        c
        for c in certs
        if c.get("parsed")
        and not c.get("signature_pqc")
        and not (c.get("ca_key") or {}).get("pqc")
    ]
    legacy = (
        ak["dsa_keys"]
        + ak["rsa_keys_under_2048_bits"]
        + system_known.get("dsa_keys", 0)
        + users["known_hosts"]["dsa_keys"]
    )
    can_sign = (ssh_client or {}).get("openssh_supports_pqc_signatures")
    return {
        "user_ca_all_classical": ca["all_classical"] if ca["keys"] else None,
        "authorized_keys_all_classical": classical_user_keys,
        "host_certificates_classical_ca": len(cert_classical),
        "legacy_keys": legacy,
        "openssh_can_sign_pqc": can_sign if isinstance(can_sign, bool) else None,
    }


def scan_ssh_trust(ssh_client: dict[str, Any] | None = None) -> dict[str, Any]:
    """The `ssh_trust` section.  `ssh_client` is the `ssh_pqc` probe result,
    used only to say whether the installed OpenSSH can sign with a PQC
    key type."""
    unreadable: list[dict[str, str]] = []
    trust: dict[str, list[str]] = {}
    main = _main_sshd_config(unreadable)
    sshd_config: str | None = None
    if main is not None:
        cfg = _sshd.parse_sshd_config(main)
        trust = cfg["trust"]
        unreadable.extend(cfg["unreadable"])
        sshd_config = main

    def paths(key: str) -> list[str]:
        out: list[str] = []
        for value in trust.get(key, []):
            out.extend(v for v in _split_options(value) if v.lower() != "none")
        return out

    ca = _ca_keys(
        [p for p in paths("trustedusercakeys") if p.startswith("/")], unreadable
    )
    certs = _host_certificates(
        [p for p in paths("hostcertificate") if p.startswith("/")], unreadable
    )
    revoked = _revoked_keys(
        [p for p in paths("revokedkeys") if p.startswith("/")], unreadable
    )
    ak_patterns = paths("authorizedkeysfile") or list(DEFAULT_AUTHORIZED_KEYS)
    system_known = _Tally()
    _tally_files(list(SYSTEM_KNOWN_HOSTS), system_known, unreadable)
    users = _scan_users(ak_patterns, unreadable)
    result: dict[str, Any] = {
        "available": True,
        "sshd_config": sshd_config,
        "user_ca": ca,
        "host_certificates": certs,
        "revoked_keys": revoked,
        "authorized_principals_files": len(paths("authorizedprincipalsfile")),
        "authorized_keys_patterns": ak_patterns,
        "system_known_hosts": system_known.as_dict(),
        "users": users,
        "summary": _summary(ca, users, certs, ssh_client, system_known.as_dict()),
        "limits": [
            "Match blocks in sshd_config are not evaluated",
            "only counts per key type are reported for authorized_keys and "
            "known_hosts; no keys, comments, host names or user names",
        ],
    }
    if unreadable:
        result["unreadable"] = unreadable
    note = _platform.host_fs_unavailable_note(
        "SSH trust inventory", "sshd_config and the users' ~/.ssh files"
    )
    if note:
        result.update(note)
    return result


@_registry.register_arguments(58)
def add_arguments(ap: argparse.ArgumentParser) -> None:
    ap.add_argument(
        "--scan-ssh-trust",
        action="store_true",
        help=(
            "inventory SSH trust anchors from public files: TrustedUserCAKeys, "
            "HostCertificate, RevokedKeys, and key types (counts only) in "
            "authorized_keys and known_hosts; flags an all-classical CA"
        ),
    )
