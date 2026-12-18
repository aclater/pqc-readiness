"""What the host's outbound TLS clients actually offer (`--probe-clients`, #292).

The scanner reports what a host's libraries *can* offer and what the crypto
policy *allows*.  Clients do not all follow the policy: Go and Rust
programs, Node.js, JVMs and container tooling carry their own TLS stacks and
defaults.  For harvest-now-decrypt-later the question is whether the
ClientHello carries a hybrid key share, so this module asks each installed
client once.

How it works, and what it does not do:

- A throw-away listener binds 127.0.0.1 on an ephemeral port.  Nothing
  leaves the host and no name is resolved.  The listener reads the first
  TLS record, parses the ClientHello (see `tls_wire`) and closes the
  connection.  It never answers the handshake, so no certificate is needed
  and no key is generated.
- Each client runs once, as a fixed argument list (never through a shell),
  against `https://127.0.0.1:<port>/`, with a fresh listener, a hard
  timeout and its output discarded.  Proxy variables are removed so the
  connection cannot leave loopback.  Verification is disabled where a
  client would otherwise refuse to send a hello, which is safe because the
  peer is the listener.
- Built-in clients: curl, wget, git, python3, node, java, skopeo, podman and
  `openssl s_client`.  `--probe-client CMD` adds any other binary.
- Opt-in only: the scanner otherwise runs nothing but read-only queries.
"""

from __future__ import annotations

import argparse
import logging
import os
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import _platform as _platform
from . import registry as _registry
from . import tls_wire as _wire

log = logging.getLogger("pqc-readiness")

DEFAULT_TIMEOUT = 8.0
MAX_USER_CLIENTS = 16

_PROXY_VARS = frozenset(
    {
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "ftp_proxy",
        "no_proxy",
        "sslkeylogfile",
    }
)

_PYTHON_SNIPPET = (
    "import ssl, sys, urllib.request as u\n"
    "c = ssl.create_default_context()\n"
    "c.check_hostname = False\n"
    "c.verify_mode = ssl.CERT_NONE\n"
    "try:\n"
    "    u.urlopen(sys.argv[1], context=c, timeout=3)\n"
    "except Exception:\n"
    "    pass\n"
)
_NODE_SNIPPET = (
    "require('https').get(process.argv[1], "
    "{rejectUnauthorized: false, timeout: 3000}, () => {})"
    ".on('error', () => {}).on('timeout', function () { this.destroy(); });"
)
_JAVA_SOURCE = """\
import javax.net.ssl.*;
import java.net.*;
import java.security.cert.X509Certificate;

public class Probe {
    public static void main(String[] a) throws Exception {
        TrustManager[] t = {new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String s) {}
            public void checkServerTrusted(X509Certificate[] c, String s) {}
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }};
        SSLContext c = SSLContext.getInstance("TLS");
        c.init(null, t, null);
        HttpsURLConnection u = (HttpsURLConnection) new URL(a[0]).openConnection();
        u.setSSLSocketFactory(c.getSocketFactory());
        u.setHostnameVerifier((h, s) -> true);
        u.setConnectTimeout(3000);
        u.setReadTimeout(3000);
        try { u.getResponseCode(); } catch (Exception e) { }
    }
}
"""


@dataclass(frozen=True)
class ClientSpec:
    """One client: the binary that must be on PATH and its argument list.
    `{url}`, `{host}`, `{port}` and `{java_source}` are replaced."""

    name: str
    argv: tuple[str, ...]
    env: tuple[tuple[str, str], ...] = ()


BUILTIN_CLIENTS: tuple[ClientSpec, ...] = (
    ClientSpec(
        "curl",
        (
            "curl",
            "-q",
            "-sS",
            "-o",
            "/dev/null",
            "--noproxy",
            "*",
            "-k",
            "--connect-timeout",
            "3",
            "--max-time",
            "5",
            "{url}",
        ),
    ),
    ClientSpec(
        "wget",
        (
            "wget",
            "-q",
            "-O",
            "/dev/null",
            "--no-proxy",
            "--no-check-certificate",
            "--timeout=3",
            "--tries=1",
            "{url}",
        ),
        (("WGETRC", "/dev/null"),),
    ),
    ClientSpec(
        "git",
        (
            "git",
            "-c",
            "http.sslVerify=false",
            "-c",
            "http.proxy=",
            "ls-remote",
            "{url}x.git",
        ),
        (
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_CONFIG_NOSYSTEM", "1"),
        ),
    ),
    ClientSpec("python3", ("python3", "-I", "-c", _PYTHON_SNIPPET, "{url}")),
    ClientSpec("node", ("node", "-e", _NODE_SNIPPET, "{url}")),
    ClientSpec("java", ("java", "{java_source}", "{url}")),
    ClientSpec(
        "skopeo",
        (
            "skopeo",
            "inspect",
            "--tls-verify=false",
            "--retry-times",
            "0",
            "docker://{host}:{port}/pqc-probe:latest",
        ),
    ),
    ClientSpec(
        "podman",
        (
            "podman",
            "pull",
            "--tls-verify=false",
            "--retry",
            "0",
            "{host}:{port}/pqc-probe:latest",
        ),
    ),
    ClientSpec(
        "openssl s_client",
        ("openssl", "s_client", "-connect", "{host}:{port}", "-brief"),
    ),
)


class HelloListener:
    """A loopback listener that records the first ClientHello it receives
    and closes every connection without answering."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = int(self.sock.getsockname()[1])
        self.hello: dict[str, Any] | None = None
        self.connections = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> "HelloListener":
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        self._thread.join(timeout=2)
        self.sock.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.connections += 1
            try:
                self._read_hello(conn)
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def _read_hello(self, conn: socket.socket) -> None:
        conn.settimeout(3.0)
        data = b""
        deadline = time.monotonic() + 3.0
        try:
            while time.monotonic() < deadline:
                want = _wire.record_length(data)
                if want is not None and len(data) >= want:
                    break
                if want is None and len(data) >= 5:
                    return  # not a TLS handshake record
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
                if len(data) > 70000:
                    return
        except OSError:
            pass
        if self.hello is not None:
            return
        hello = _wire.parse_client_hello(data)
        if hello is not None:
            self.hello = hello


def _clean_env(extra: tuple[tuple[str, str], ...]) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.lower() not in _PROXY_VARS}
    env["NO_PROXY"] = "*"
    env["no_proxy"] = "*"
    env.update(dict(extra))
    return env


def _run_client(argv: list[str], env: dict[str, str], timeout: float) -> int | None:
    """Run `argv` once; exit code, or None when it had to be killed."""
    try:
        proc = subprocess.Popen(
            argv,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as e:
        log.debug("probe-clients: cannot run %s: %s", argv[0], e)
        return -1
    try:
        return proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, 9)
        except OSError:
            proc.kill()
        proc.wait()
        return None


def _expand(arg: str, port: int, java_source: str) -> str:
    return (
        arg.replace("{url}", f"https://127.0.0.1:{port}/")
        .replace("{host}", "127.0.0.1")
        .replace("{port}", str(port))
        .replace("{java_source}", java_source)
    )


def parse_user_command(text: str) -> tuple[str, tuple[str, ...]]:
    """(name, argv template) for a `--probe-client CMD` string.  A command
    without a `{url}`, `{host}` or `{port}` placeholder gets the URL as its
    last argument.  Raises ValueError for an empty command."""
    argv = shlex.split(text)
    if not argv:
        raise ValueError("empty --probe-client command")
    if not any(p in a for a in argv for p in ("{url}", "{host}", "{port}")):
        argv.append("{url}")
    return os.path.basename(argv[0]), tuple(argv)


def probe_one(
    spec: ClientSpec, timeout: float, source: str = "builtin"
) -> dict[str, Any]:
    """Run one client against a fresh listener and describe its first flight."""
    entry: dict[str, Any] = {"client": spec.name, "source": source}
    with tempfile.TemporaryDirectory(prefix="pqc-probe-") as tmp:
        java_source = ""
        if "{java_source}" in spec.argv:
            java_source = str(Path(tmp) / "Probe.java")
            Path(java_source).write_text(_JAVA_SOURCE)
        with HelloListener() as listener:
            argv0 = shutil.which(spec.argv[0])
            argv = [argv0 or spec.argv[0]] + [
                _expand(a, listener.port, java_source) for a in spec.argv[1:]
            ]
            started = time.monotonic()
            code = _run_client(argv, _clean_env(spec.env), timeout)
            # The listener thread may still be parsing the last record.
            grace = time.monotonic() + 0.5
            while listener.hello is None and time.monotonic() < grace:
                time.sleep(0.02)
            hello = listener.hello
            entry["connections"] = listener.connections
        entry["exit_code"] = code
        entry["timed_out"] = code is None
        entry["seconds"] = round(time.monotonic() - started, 2)
    if hello is None:
        entry.update(hello_received=False, verdict="no_client_hello")
        return entry
    cls = _wire.classify_offer(hello)
    view = _wire.public_view(hello)
    entry.update(
        hello_received=True,
        verdict=cls["verdict"],
        pqc_groups=cls["pqc_groups"],
        supported_groups=view["groups"],
        key_shares=view["key_shares"],
        signature_algorithms=view["signature_algorithms"],
        tls_versions=view["versions"] or [view["legacy_version"]],
        alpn=view["alpn"],
        cipher_suites=view["cipher_suites"],
    )
    return entry


def probe_clients(
    extra_commands: list[str] | None = None, timeout: float = DEFAULT_TIMEOUT
) -> dict[str, Any]:
    """The `client_tls_offers` section."""
    if _platform.HOST_PREFIX or _platform.OFFLINE_ROOT:
        return {
            "available": False,
            "reason": (
                "under --host-mount and --root the clients on PATH are the "
                "scanner's, not the host's; run --probe-clients on the host"
            ),
        }
    specs: list[tuple[ClientSpec, str]] = [(s, "builtin") for s in BUILTIN_CLIENTS]
    errors: list[str] = []
    for text in (extra_commands or [])[:MAX_USER_CLIENTS]:
        try:
            name, argv = parse_user_command(text)
        except ValueError as e:
            errors.append(str(e))
            continue
        specs.append((ClientSpec(name, argv), "user"))
    clients: list[dict[str, Any]] = []
    not_installed: list[str] = []
    for spec, source in specs:
        if shutil.which(spec.argv[0]) is None and source == "builtin":
            not_installed.append(spec.name)
            continue
        if shutil.which(spec.argv[0]) is None and not os.path.isfile(spec.argv[0]):
            clients.append({"client": spec.name, "source": source, "available": False})
            continue
        clients.append(probe_one(spec, timeout, source))
    by_verdict: dict[str, int] = {}
    for c in clients:
        v = c.get("verdict")
        if v:
            by_verdict[v] = by_verdict.get(v, 0) + 1
    out: dict[str, Any] = {
        "available": True,
        "listener": "127.0.0.1",
        "timeout_seconds": timeout,
        "clients": clients,
        "not_installed": not_installed,
        "summary": {
            "probed": sum(1 for c in clients if c.get("hello_received")),
            "by_verdict": dict(sorted(by_verdict.items())),
            "classical_only": sorted(
                str(c["client"])
                for c in clients
                if c.get("verdict") == "classical_only"
            ),
        },
    }
    if errors:
        out["errors"] = errors
    return out


_EXE_SUFFIX = re.compile(r"[0-9.]*$")


def client_matches_exe(name: str, exe: str | None, process: str | None) -> bool:
    """Whether a probed client `name` is the program a process group runs:
    same basename, ignoring a version suffix (python3 / python3.13)."""
    base = name.split()[0]
    for cand in (exe, process):
        if not cand:
            continue
        b = os.path.basename(str(cand))
        if b == base or _EXE_SUFFIX.sub("", b) == _EXE_SUFFIX.sub("", base):
            return True
    return False


@_registry.register_arguments(59)
def add_arguments(ap: argparse.ArgumentParser) -> None:
    ap.add_argument(
        "--probe-clients",
        action="store_true",
        help=(
            "run each installed outbound TLS client (curl, wget, git, python3, "
            "node, java, skopeo, podman, openssl s_client) once against a "
            "throw-away listener on 127.0.0.1 and record what its ClientHello "
            "offers (client_tls_offers); nothing leaves the host"
        ),
    )
    ap.add_argument(
        "--probe-client",
        action="append",
        default=[],
        metavar="CMD",
        help=(
            "with --probe-clients: also probe this command (split like a "
            "shell, run without one); {url}, {host} and {port} are replaced, "
            "the URL is appended when none appears.  Repeatable"
        ),
    )
    ap.add_argument(
        "--probe-clients-timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"per-client time limit for --probe-clients (default {DEFAULT_TIMEOUT:g})",
    )


# Kept for type checkers: the dataclass field default factory import.
_ = field
