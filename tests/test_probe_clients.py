# SPDX-License-Identifier: Apache-2.0
"""--probe-clients (#292): the loopback listener, client runs, the verdicts
and their effect on the deployment gap."""

from __future__ import annotations

import socket
import sys
import time
from typing import Any

import pytest

import pqc_readiness as pr
from pqc_readiness import cli, gap
from pqc_readiness import probe_clients as pc

# A client that sends a real ClientHello with no PQC group: the stdlib ssl
# module with a single classical group.
_CLASSICAL_CLIENT = (
    "import socket, ssl, sys\n"
    "c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n"
    "c.check_hostname = False\n"
    "c.verify_mode = ssl.CERT_NONE\n"
    "c.set_ecdh_curve('prime256v1')\n"
    "try:\n"
    "    s = socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=3)\n"
    "    c.wrap_socket(s)\n"
    "except Exception:\n"
    "    pass\n"
)


def _spec(code: str) -> pc.ClientSpec:
    return pc.ClientSpec("fake", (sys.executable, "-I", "-c", code, "{port}"))


def test_classical_client_is_reported_classical_only() -> None:
    out = pc.probe_one(_spec(_CLASSICAL_CLIENT), 10)
    assert out["hello_received"] is True
    assert out["verdict"] == "classical_only"
    assert out["key_shares"] == ["secp256r1"]
    assert out["pqc_groups"] == []
    assert out["timed_out"] is False


def test_client_that_sends_no_tls_has_no_client_hello() -> None:
    code = (
        "import socket, sys\n"
        "s = socket.create_connection(('127.0.0.1', int(sys.argv[1])))\n"
        "s.sendall(b'GET / HTTP/1.1\\r\\n\\r\\n')\n"
    )
    out = pc.probe_one(_spec(code), 10)
    assert out["verdict"] == "no_client_hello" and out["hello_received"] is False
    assert out["connections"] == 1


def test_a_hung_client_is_killed_at_the_timeout() -> None:
    started = time.monotonic()
    out = pc.probe_one(_spec("import time; time.sleep(30)"), 0.5)
    assert out["timed_out"] is True and out["exit_code"] is None
    assert time.monotonic() - started < 5


def test_listener_binds_loopback_only_and_never_answers() -> None:
    with pc.HelloListener() as lst:
        assert lst.sock.getsockname()[0] == "127.0.0.1"
        s = socket.create_connection(("127.0.0.1", lst.port), timeout=2)
        s.sendall(b"GET / HTTP/1.1\r\n")
        s.settimeout(3)
        assert s.recv(10) == b""  # closed, nothing sent back
        s.close()
    assert lst.hello is None


def test_environment_is_cleaned_of_proxies(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    monkeypatch.setenv("https_proxy", "http://proxy.example:3128")
    monkeypatch.setenv("SSLKEYLOGFILE", "/tmp/keys")
    env = pc._clean_env((("A", "b"),))
    assert "HTTPS_PROXY" not in env and "https_proxy" not in env
    assert "SSLKEYLOGFILE" not in env
    assert env["NO_PROXY"] == "*" and env["A"] == "b"


def test_user_command_gets_the_url_when_it_has_no_placeholder() -> None:
    name, argv = pc.parse_user_command("/opt/tools/mytool --flag")
    assert name == "mytool" and argv[-1] == "{url}"
    _, argv = pc.parse_user_command("mytool --host {host} --port {port}")
    assert "{url}" not in argv
    with pytest.raises(ValueError):
        pc.parse_user_command("   ")


def test_probe_clients_reports_installed_and_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        pc, "BUILTIN_CLIENTS", (pc.ClientSpec("nonesuch", ("no-such-binary-xyz",)),)
    )
    out = pc.probe_clients([f"{sys.executable} -I -c pass"], 5)
    assert out["available"] is True and out["not_installed"] == ["nonesuch"]
    assert out["clients"][0]["source"] == "user"
    assert out["clients"][0]["verdict"] == "no_client_hello"
    missing = pc.probe_clients(["/nonexistent/tool"], 5)
    assert missing["clients"][-1] == {
        "client": "tool",
        "source": "user",
        "available": False,
    }


def test_bad_user_command_is_an_error_not_a_crash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(pc, "BUILTIN_CLIENTS", ())
    out = pc.probe_clients([""], 5)
    assert out["errors"] == ["empty --probe-client command"]


def test_summary_counts_verdicts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pc, "BUILTIN_CLIENTS", ())
    out = pc.probe_clients([f"{sys.executable} -I -c pass"], 5)
    assert out["summary"] == {
        "probed": 0,
        "by_verdict": {"no_client_hello": 1},
        "classical_only": [],
    }


def test_not_available_with_a_host_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pr._platform, "HOST_PREFIX", "/host")
    out = pc.probe_clients([], 5)
    assert out["available"] is False and "scanner's" in out["reason"]


def test_flags_and_defaults() -> None:
    parser = cli.build_parser()
    a = parser.parse_args([])
    assert a.probe_clients is False and a.probe_client == []
    a = parser.parse_args(
        ["--probe-clients", "--probe-client", "x", "--probe-client", "y"]
    )
    assert a.probe_clients is True and a.probe_client == ["x", "y"]


def test_root_scan_rejects_the_flag() -> None:
    from pqc_readiness.detect import runtime_offline as ro

    assert ("probe_clients", "--probe-clients") in ro._INCOMPATIBLE_FLAGS


def test_exe_matching_ignores_version_suffix() -> None:
    assert pc.client_matches_exe("python3", "/usr/bin/python3.13", None)
    assert pc.client_matches_exe("curl", "/usr/bin/curl", "curl")
    assert pc.client_matches_exe("openssl s_client", "/usr/bin/openssl", None)
    assert not pc.client_matches_exe("curl", "/usr/bin/wget", "wget")
    assert not pc.client_matches_exe("git", None, None)


# -- deployment gap ---------------------------------------------------------


def _report(verdict: str, library_capable: bool = True) -> dict[str, Any]:
    r: dict[str, Any] = {
        "openssl": {"available": True, "tls_groups": {"hybrid": ["X25519MLKEM768"]}},
        "crypto_policy": {"pqc_enabled": {"tls_key_exchange": False}},
        "process_crypto_linkage": {
            "available": True,
            "groups": [
                {
                    "exe": "/usr/bin/curl",
                    "process": "curl",
                    "roles": {"client": 1},
                    "crypto_libraries": [
                        {
                            "family": "openssl",
                            "path": "/usr/lib64/libssl.so.3",
                            "library_pqc_capable": library_capable,
                        }
                    ],
                }
            ],
        },
        "client_tls_offers": {
            "available": True,
            "clients": [{"client": "curl", "hello_received": True, "verdict": verdict}],
        },
    }
    return r


def test_observed_hybrid_overrides_a_classical_policy() -> None:
    item = gap.compute_gap(_report("hybrid_first"))["clients"]["items"][0]
    assert item["state"] == "deployed"
    assert item["observed"]["verdict"] == "hybrid_first"
    assert item["evidence"]["configured"] == ["client_tls_offers.clients[0]"]
    assert item["follows_host_default"] is False


def test_observed_classical_only_is_capable_not_configured() -> None:
    g = gap.compute_gap(_report("classical_only"))
    item = g["clients"]["items"][0]
    assert item["capable"] is True and item["configured"] is False
    assert item["state"] == "capable_not_configured"
    assert "client:/usr/bin/curl:capable_not_configured" in g["gaps"]


def test_observed_classical_only_with_old_library_is_not_capable() -> None:
    item = gap.compute_gap(_report("classical_only", library_capable=False))["clients"][
        "items"
    ][0]
    assert item["state"] == "not_capable"


def test_client_without_an_observation_is_unchanged() -> None:
    r = _report("hybrid_first")
    r["client_tls_offers"]["clients"][0]["hello_received"] = False
    item = gap.compute_gap(r)["clients"]["items"][0]
    assert "observed" not in item
    assert item["configured"] is False  # from the crypto policy


def test_text_report_lists_each_client() -> None:
    r = pr.Report(
        client_tls_offers={
            "available": True,
            "clients": [
                {
                    "client": "curl",
                    "hello_received": True,
                    "verdict": "hybrid_first",
                    "key_shares": ["X25519MLKEM768", "x25519"],
                },
                {
                    "client": "old",
                    "verdict": "classical_only",
                    "key_shares": ["x25519"],
                },
            ],
            "not_installed": ["java"],
        }
    )
    text = pr.render_text(r)
    assert "hybrid key share first" in text and "classical only" in text
    assert "Not installed: java" in text
    assert pr.render_text(pr.Report(client_tls_offers={})).count("loopback probe") == 0
