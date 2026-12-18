"""A reference endpoint probe that writes observation records (`--observe`, #293).

`--aggregate DIR --observations FILE` joins "what an endpoint actually
negotiated" with host scans (#149, docs/endpoint-observations.md), but a
producer of those records was missing.  This one connects to the endpoints
you list and writes an envelope of schema 1.1 records:

- TLS: `openssl s_client` once for the negotiated group, TLS version, cipher
  and leaf certificate (public-key and signature algorithm, issuer,
  validity, SHA-256 of the DER), then once with `-groups X25519` to learn
  whether a classical-only client is still accepted.
- SSH: `ssh -vv` with authentication switched off, for the negotiated key
  exchange, host key algorithm and cipher.  No key is offered and no login
  is attempted; the user name sent is the fixed string `pqc-probe`.
- Clear text: a service that answers a TLS handshake with a non-TLS error,
  or sends a banner on connect, gets a record with `protocol: "none"`, so
  cleartext endpoints show up in the roll-up.

Safety model: nothing is probed unless `--observe` names it; the probe
connects only to those host:port pairs, one at a time, with a delay
between endpoints (`--observe-delay`), a per-command time limit and a cap
of 256 targets.  It sends no credentials and no payload beyond the
handshake (an `HTTP HEAD` is never sent).  Every external command runs as
a fixed argument list, never through a shell, with a cleaned environment.
Output format and field meanings: docs/endpoint-observations.md.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import ipaddress
import logging
import os
import re
import shutil
import socket
import subprocess
import time
from datetime import datetime, timezone
from typing import Any, Callable

from . import observations as _observations
from . import registry as _registry
from . import report as _report

log = logging.getLogger("pqc-readiness")

MAX_TARGETS = 256
DEFAULT_TIMEOUT = 10.0
DEFAULT_DELAY = 1.0
SSH_USER = "pqc-probe"

# Errors OpenSSL reports when the peer is not speaking TLS at all.
_NOT_TLS = re.compile(
    r"wrong version number|http request|packet length too long|"
    r"record layer failure|unknown protocol|first record does not look like",
    re.IGNORECASE,
)
_TARGET = re.compile(
    r"^(?P<host>\[[0-9A-Fa-f:.%a-zA-Z0-9]+\]|[^:\[\]\s]+):(?P<port>\d{1,5})"
    r"(?::(?P<proto>tls|ssh|auto))?$"
)

Runner = Callable[..., "tuple[int, str]"]


class TargetError(ValueError):
    """A target string that is not host:port[:proto]."""


def parse_target(text: str) -> tuple[str, int, str]:
    """(host, port, protocol) for `host:port[:proto]`; protocol is `auto`
    when omitted.  IPv6 addresses go in brackets: `[2001:db8::1]:443`."""
    m = _TARGET.match(text.strip())
    if not m:
        raise TargetError(f"{text!r} is not host:port[:tls|ssh|auto]")
    host = m.group("host")
    if host.startswith("["):
        host = host[1:-1]
        try:
            ipaddress.IPv6Address(host.split("%", 1)[0])
        except ValueError as e:
            raise TargetError(f"{text!r}: bad IPv6 address") from e
    port = int(m.group("port"))
    if not 1 <= port <= 65535:
        raise TargetError(f"{text!r}: port out of range")
    host_ok = _is_ip(host) or _observations._HOSTNAME.match(host)
    if not host_ok:
        raise TargetError(f"{text!r}: not a DNS name or IP address")
    return host, port, m.group("proto") or "auto"


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    return True


# ---------------------------------------------------------------------------
# Running tools
# ---------------------------------------------------------------------------


def _env() -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.lower().endswith("_proxy") and k.lower() != "sslkeylogfile"
    }
    env["LC_ALL"] = "C"
    return env


def run_tool(
    argv: list[str], timeout: float, stdin_text: str | None = None
) -> tuple[int, str]:
    """(exit code, stdout + stderr).  127 when the tool is missing, 124 on
    timeout."""
    try:
        p = subprocess.run(
            argv,
            input=stdin_text if stdin_text is not None else "",
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_env(),
            errors="replace",
        )
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except OSError as e:
        return 127, str(e)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


# ---------------------------------------------------------------------------
# Parsers (tested against captured output of real tools)
# ---------------------------------------------------------------------------

_PEM = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*(?P<body>[A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----"
)


def _clean(text: str, limit: int = 200) -> str:
    return re.sub(r"[^\x20-\x7e]", "?", text.strip())[:limit]


def parse_s_client(text: str) -> dict[str, Any]:
    """Facts from `openssl s_client` output (captured from OpenSSL 3.5 and 4.0; the
    `Server Temp Key:` line older releases print is handled too).

    `handshake` is true when a cipher was negotiated.  The group comes from
    `Negotiated TLS1.3 group:` (3.2+), else `Server Temp Key:` /
    `Peer Temp Key:`; an RSA key exchange has none."""
    out: dict[str, Any] = {"handshake": False}
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text)
    if m and m.group(1) == "<NULL>":
        m = None
    if m:
        out["group"] = m.group(1)
    else:
        m = re.search(r"(?:Server|Peer) Temp Key:\s*([^\n]+)", text)
        if m:
            parts = [p.strip() for p in m.group(1).split(",")]
            if parts[0] in ("ECDH", "DH") and len(parts) > 1:
                bits = re.match(r"(\d+)", parts[1])
                if parts[0] == "DH" and bits:
                    out["group"] = f"DH-{bits.group(1)}"
                else:
                    out["group"] = parts[1]
            elif parts[0]:
                out["group"] = parts[0]
    m = re.search(r"Protocol\s*:\s*(TLSv[\d.]+|DTLSv[\d.]+)", text)
    if m:
        out["version"] = m.group(1).replace("TLSv", "TLS ").replace("DTLSv", "DTLS ")
    m = re.search(r"Cipher is\s+(\S+)", text) or re.search(r"Cipher\s*:\s*(\S+)", text)
    if m and m.group(1) != "(NONE)":
        out["cipher"] = m.group(1)
        out["handshake"] = True
    m = _PEM.search(text)
    if m:
        out["pem"] = (
            "-----BEGIN CERTIFICATE-----\n"
            + "".join(m.group("body").split())
            + "\n-----END CERTIFICATE-----\n"
        )
    return out


def der_sha256(pem: str) -> str | None:
    body = "".join(ln for ln in pem.splitlines() if ln and not ln.startswith("-----"))
    try:
        return hashlib.sha256(base64.b64decode(body, validate=True)).hexdigest()
    except (binascii.Error, ValueError):
        return None


def _parse_cert_time(text: str) -> str | None:
    try:
        dt = datetime.strptime(text.strip(), "%b %d %H:%M:%S %Y GMT")
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_x509_text(text: str) -> dict[str, Any]:
    """Public-key algorithm, signature algorithm, issuer and validity from
    `openssl x509 -noout -text`."""
    out: dict[str, Any] = {}
    m = re.search(r"Public Key Algorithm:\s*([^\n]+)", text)
    if m:
        out["public_key_algorithm"] = m.group(1).strip()
    m = re.search(r"Signature Algorithm:\s*([^\n]+)", text)
    if m:
        out["signature_algorithm"] = m.group(1).strip()
    m = re.search(r"Issuer:\s*([^\n]+)", text)
    if m:
        out["issuer"] = _clean(m.group(1), 300)
    m = re.search(r"Not Before\s*:\s*([^\n]+)", text)
    if m and _parse_cert_time(m.group(1)):
        out["not_before"] = _parse_cert_time(m.group(1))
    m = re.search(r"Not After\s*:\s*([^\n]+)", text)
    if m and _parse_cert_time(m.group(1)):
        out["not_after"] = _parse_cert_time(m.group(1))
    return out


def parse_ssh_debug(text: str) -> dict[str, Any]:
    """Negotiated algorithms from `ssh -vv` output (`debug1: kex: ...`)."""
    out: dict[str, Any] = {}
    m = re.search(r"debug1: kex: algorithm: (\S+)", text)
    if m:
        out["kex"] = m.group(1)
    m = re.search(r"debug1: kex: host key algorithm: (\S+)", text)
    if m:
        out["host_key_algorithm"] = m.group(1)
    m = re.search(r"debug1: kex: server->client cipher: (\S+)", text)
    if m:
        out["cipher"] = m.group(1)
    return out


def ssh_failure_reason(text: str) -> str:
    """The last line ssh printed that is not a debug line."""
    lines = [
        ln for ln in text.splitlines() if ln.strip() and not ln.startswith("debug")
    ]
    return _clean(lines[-1]) if lines else "no output"


# ---------------------------------------------------------------------------
# Probes
# ---------------------------------------------------------------------------


class Prober:
    def __init__(self, timeout: float, run: Runner = run_tool) -> None:
        self.timeout = timeout
        self.run = run

    # -- helpers ------------------------------------------------------

    def _s_client(self, host: str, port: int, groups: str | None) -> tuple[int, str]:
        argv = ["openssl", "s_client", "-connect", _hostport(host, port)]
        if not _is_ip(host):
            argv += ["-servername", host]
        if groups:
            argv += ["-groups", groups]
        return self.run(argv, self.timeout)

    def sniff(self, host: str, port: int) -> tuple[str, str]:
        """(kind, detail): `ssh` or `banner` when the server speaks first,
        `silent` when it waits for the client, `error` when the connection
        failed (detail is the reason)."""
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as s:
                s.settimeout(min(1.5, self.timeout))
                try:
                    data = s.recv(64)
                except socket.timeout:
                    return "silent", ""
        except OSError as e:
            return "error", _clean(str(e))
        if data.startswith(b"SSH-"):
            return "ssh", ""
        if data:
            return "banner", _clean(data.decode("latin-1"), 40)
        return "silent", ""

    # -- one endpoint -------------------------------------------------

    def probe(
        self, host: str, port: int, proto: str
    ) -> tuple[dict[str, Any] | None, str | None]:
        """(record fields, error).  Exactly one is not None."""
        if proto == "auto":
            kind, detail = self.sniff(host, port)
            if kind == "error":
                return None, detail
            if kind == "ssh":
                proto = "ssh"
            elif kind == "banner":
                return (
                    {
                        "protocol": "none",
                        "x-evidence": "banner sent on connect, not TLS or SSH",
                    },
                    None,
                )
            else:
                proto = "tls"
        if proto == "ssh":
            return self._ssh(host, port)
        return self._tls(host, port)

    def _tls(self, host: str, port: int) -> tuple[dict[str, Any] | None, str | None]:
        if shutil.which("openssl") is None:
            return None, "openssl not found on PATH"
        rc, text = self._s_client(host, port, None)
        info = parse_s_client(text)
        if not info["handshake"]:
            if _NOT_TLS.search(text):
                return (
                    {
                        "protocol": "none",
                        "x-evidence": "TLS handshake failed: the peer is not speaking TLS",
                    },
                    None,
                )
            return None, _s_client_reason(text, rc)
        rec: dict[str, Any] = {"protocol": "tls"}
        if info.get("group"):
            rec["negotiated_group"] = info["group"]
        if info.get("version"):
            rec["tls_version"] = info["version"]
        if info.get("cipher"):
            rec["cipher"] = info["cipher"]
        pem = info.get("pem")
        if pem:
            sha = der_sha256(pem)
            if sha:
                rec["certificate_sha256"] = sha
            rc2, x509 = self.run(
                ["openssl", "x509", "-noout", "-text", "-nameopt", "RFC2253"],
                self.timeout,
                pem,
            )
            if rc2 == 0:
                x = parse_x509_text(x509)
                for src, dst in (
                    ("public_key_algorithm", "certificate_public_key_algorithm"),
                    ("signature_algorithm", "certificate_signature_algorithm"),
                    ("issuer", "certificate_issuer"),
                    ("not_before", "certificate_not_before"),
                    ("not_after", "certificate_not_after"),
                ):
                    if x.get(src):
                        rec[dst] = x[src]
        # Does the endpoint still accept a classical-only client?
        group = str(info.get("group") or "")
        accepted = [group] if group else []
        if group.lower() != "x25519":
            rc3, text3 = self._s_client(host, port, "X25519")
            classical = parse_s_client(text3)
            if classical["handshake"]:
                accepted.append(classical.get("group") or "x25519")
                rec["x-classical-client-accepted"] = True
            else:
                rec["x-classical-client-accepted"] = False
        if accepted:
            rec["offered_groups"] = accepted
        return rec, None

    def _ssh(self, host: str, port: int) -> tuple[dict[str, Any] | None, str | None]:
        if shutil.which("ssh") is None:
            return None, "ssh not found on PATH"
        argv = ssh_argv(host, port, self.timeout)
        rc, text = self.run(argv, self.timeout + 5)
        facts = parse_ssh_debug(text)
        if "kex" not in facts:
            return None, ssh_failure_reason(text)
        rec: dict[str, Any] = {"protocol": "ssh", "negotiated_group": facts["kex"]}
        if facts.get("host_key_algorithm"):
            rec["host_key_algorithm"] = facts["host_key_algorithm"]
        if facts.get("cipher"):
            rec["cipher"] = facts["cipher"]
        return rec, None


def ssh_argv(host: str, port: int, timeout: float) -> list[str]:
    """The `ssh` command line: every authentication method off, no identity
    file read, no agent, no host key stored, a fixed user name."""
    opts = [
        "PreferredAuthentications=none",
        "PubkeyAuthentication=no",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "GSSAPIAuthentication=no",
        "BatchMode=yes",
        "IdentityFile=none",
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "ForwardAgent=no",
        "StrictHostKeyChecking=no",
        "UserKnownHostsFile=/dev/null",
        "LogLevel=DEBUG2",
        f"ConnectTimeout={max(1, int(timeout))}",
    ]
    argv = ["ssh", "-vv", "-F", "/dev/null", "-l", SSH_USER, "-p", str(port)]
    for o in opts:
        argv += ["-o", o]
    return argv + [host, "true"]


def _hostport(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _s_client_reason(text: str, rc: int) -> str:
    if rc == 124:
        return "timed out"
    if rc == 127:
        return _clean(text)
    for pat in (
        r"(connect:[^\n]+)",
        r"(error:[^\n]+)",
        r"(Connection refused)",
        r"(unable to[^\n]+)",
    ):
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            return _clean(m.group(1))
    lines = [ln for ln in text.splitlines() if ln.strip()]
    return _clean(lines[-1]) if lines else f"s_client exited {rc}"


# ---------------------------------------------------------------------------
# The command
# ---------------------------------------------------------------------------


def build_record(
    host: str, port: int, fields: dict[str, Any], now: datetime | None = None
) -> dict[str, Any]:
    when = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rec: dict[str, Any] = {
        "observed_at": when,
        "protocol": fields["protocol"],
        "port": port,
        "source": {
            "category": "active-endpoint-scan",
            "name": "pqc-readiness --observe",
            "version": _report.SCRIPT_VERSION,
        },
    }
    if _is_ip(host):
        rec["ip"] = host.split("%", 1)[0]
    else:
        rec["fqdn"] = host
    rec.update({k: v for k, v in fields.items() if k != "protocol"})
    return rec


def observe(
    targets: list[str],
    timeout: float = DEFAULT_TIMEOUT,
    delay: float = DEFAULT_DELAY,
    run: Runner = run_tool,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime] | None = None,
) -> tuple[dict[str, Any], int]:
    """(envelope, exit code).  Exit 0 when every target produced a record,
    1 when at least one did not, 2 for unusable input."""
    if not targets:
        return {}, 2
    if len(targets) > MAX_TARGETS:
        raise TargetError(f"at most {MAX_TARGETS} targets per run, got {len(targets)}")
    parsed = [parse_target(t) for t in targets]
    prober = Prober(timeout, run)
    records: list[dict[str, Any]] = []
    failures: list[dict[str, str]] = []
    for i, (host, port, proto) in enumerate(parsed):
        if i and delay > 0:
            sleep(delay)
        label = f"{host}:{port}"
        fields, error = prober.probe(host, port, proto)
        if fields is None:
            failures.append({"target": label, "reason": error or "failed"})
            continue
        rec = build_record(host, port, fields, now() if now else None)
        problems = _observations.validate_record(
            rec, _observations.OBSERVATION_SCHEMA_VERSION
        )
        if problems:
            failures.append({"target": label, "reason": "; ".join(problems)})
            continue
        records.append(rec)
    envelope: dict[str, Any] = {
        "observation_schema_version": _observations.OBSERVATION_SCHEMA_VERSION,
        "observations": records,
    }
    if failures:
        envelope["x-failures"] = failures
    return envelope, 1 if failures else 0


@_registry.register_arguments(91)
def add_arguments(ap: argparse.ArgumentParser) -> None:
    ap.add_argument(
        "--observe",
        action="append",
        default=[],
        metavar="HOST:PORT[:PROTO]",
        help=(
            "CONNECT to this endpoint and write endpoint-observation records "
            "(schema 1.1) for --aggregate --observations: the negotiated group, "
            "certificate algorithms and whether a classical-only client is "
            "accepted (TLS), the key exchange and host key (SSH), or "
            "protocol none for a cleartext service.  PROTO is tls, ssh or "
            "auto (default).  Repeatable, probed one at a time.  The scanner "
            "otherwise sends nothing; this mode sends only the handshake and "
            "no credentials.  Exits when done"
        ),
    )
    ap.add_argument(
        "--observe-timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"time limit per connection for --observe (default {DEFAULT_TIMEOUT:g})",
    )
    ap.add_argument(
        "--observe-delay",
        type=float,
        default=DEFAULT_DELAY,
        metavar="SECONDS",
        help=f"pause between endpoints for --observe (default {DEFAULT_DELAY:g})",
    )
