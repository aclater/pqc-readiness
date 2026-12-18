# SPDX-License-Identifier: Apache-2.0
"""--observe, the reference endpoint probe (#293).  Parsers run on real
captured output (tests/fixtures/observe); the end-to-end tests run the
real tools against throw-away servers on 127.0.0.1."""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

import pqc_readiness as pr
from pqc_readiness import cli
from pqc_readiness import observations as obs
from pqc_readiness import observe as ob

FX = Path(__file__).parent / "fixtures" / "observe"
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


def _fx(name: str) -> str:
    return (FX / name).read_text()


# -- targets ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("web.example.com:443", ("web.example.com", 443, "auto")),
        ("web.example.com:8443:tls", ("web.example.com", 8443, "tls")),
        ("192.0.2.10:22:ssh", ("192.0.2.10", 22, "ssh")),
        ("[2001:db8::1]:443", ("2001:db8::1", 443, "auto")),
        ("localhost:80:auto", ("localhost", 80, "auto")),
    ],
)
def test_parse_target(text: str, expected: tuple[str, int, str]) -> None:
    assert ob.parse_target(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "web.example.com",
        "web:0",
        "web:70000",
        "web:443:ftp",
        "2001:db8::1:443",
        "bad name:1",
        "",
    ],
)
def test_bad_targets(text: str) -> None:
    with pytest.raises(ob.TargetError):
        ob.parse_target(text)


# -- parsers on real output ---------------------------------------------------


@pytest.mark.parametrize("ver", ["4.0.3", "3.5.10"])
def test_s_client_tls13_hybrid(ver: str) -> None:
    info = ob.parse_s_client(_fx(f"s_client-{ver}-tls13-ecdsa-hybrid.txt"))
    assert info["handshake"] is True
    assert info["group"] == "X25519MLKEM768"
    assert info["version"] == "TLS 1.3"
    assert info["cipher"] == "TLS_AES_256_GCM_SHA384"
    assert info["pem"].startswith("-----BEGIN CERTIFICATE-----")


@pytest.mark.parametrize("ver", ["4.0.3", "3.5.10"])
def test_s_client_classical_and_tls12(ver: str) -> None:
    c = ob.parse_s_client(_fx(f"s_client-{ver}-tls13-x25519.txt"))
    assert c["group"] == "X25519" and c["version"] == "TLS 1.3"
    t = ob.parse_s_client(_fx(f"s_client-{ver}-tls12-rsa.txt"))
    assert t["version"] == "TLS 1.2" and t["cipher"] == "ECDHE-RSA-AES256-GCM-SHA384"
    assert t["group"] == "X25519"


@pytest.mark.parametrize("ver", ["4.0.3", "3.5.10"])
def test_s_client_failures_have_no_handshake(ver: str) -> None:
    info = ob.parse_s_client(_fx(f"s_client-{ver}-plain-http.txt"))
    assert info["handshake"] is False and "group" not in info
    assert ob._NOT_TLS.search(_fx(f"s_client-{ver}-plain-http.txt"))


def test_old_server_temp_key_line_is_understood() -> None:
    text = "Server Temp Key: ECDH, prime256v1, 256 bits\nNew, TLSv1.2, Cipher is X\n"
    assert ob.parse_s_client(text)["group"] == "prime256v1"
    text = "Server Temp Key: DH, 2048 bits\nNew, TLSv1.2, Cipher is X\n"
    assert ob.parse_s_client(text)["group"] == "DH-2048"


def test_rejected_and_refused_are_not_cleartext() -> None:
    rej = _fx("s_client-4.0.3-rejected-classical.txt")
    assert ob.parse_s_client(rej)["handshake"] is False
    assert not ob._NOT_TLS.search(rej)
    assert "Connection refused" in ob._s_client_reason(
        _fx("s_client-4.0.3-refused.txt"), 1
    )


def test_certificate_facts_match_openssl() -> None:
    pem = ob.parse_s_client(_fx("s_client-4.0.3-tls13-ecdsa-hybrid.txt"))["pem"]
    x = ob.parse_x509_text(_fx("x509-text-ecdsa.txt"))
    assert x["public_key_algorithm"] == "id-ecPublicKey"
    assert x["signature_algorithm"] == "ecdsa-with-SHA256"
    assert x["issuer"] == "O=Fixture,CN=probe.example"
    assert x["not_before"].endswith("Z") and x["not_after"] > x["not_before"]
    if shutil.which("openssl"):
        fp = subprocess.run(
            ["openssl", "x509", "-noout", "-fingerprint", "-sha256"],
            input=pem,
            capture_output=True,
            text=True,
        ).stdout
        assert (
            ob.der_sha256(pem) == fp.split("=", 1)[1].replace(":", "").strip().lower()
        )
    rsa = ob.parse_x509_text(_fx("x509-text-rsa.txt"))
    assert rsa["public_key_algorithm"] == "rsaEncryption"
    assert rsa["signature_algorithm"] == "sha256WithRSAEncryption"


def test_ssh_debug_output() -> None:
    f = ob.parse_ssh_debug(_fx("ssh-vv-10.6-mlkem768x25519.txt"))
    assert f == {
        "kex": "mlkem768x25519-sha256",
        "host_key_algorithm": "ssh-ed25519",
        "cipher": "chacha20-poly1305@openssh.com",
    }
    refused = _fx("ssh-vv-10.6-refused.txt")
    assert ob.parse_ssh_debug(refused) == {}
    assert "Connection refused" in ob.ssh_failure_reason(refused)


def test_ssh_command_offers_no_credentials() -> None:
    argv = ob.ssh_argv("h.example", 2222, 7)
    opts = [argv[i + 1] for i, a in enumerate(argv) if a == "-o"]
    for needed in (
        "PreferredAuthentications=none",
        "PubkeyAuthentication=no",
        "PasswordAuthentication=no",
        "BatchMode=yes",
        "IdentityFile=none",
        "IdentityAgent=none",
        "UserKnownHostsFile=/dev/null",
    ):
        assert needed in opts
    assert argv[argv.index("-l") + 1] == ob.SSH_USER
    assert argv[argv.index("-F") + 1] == "/dev/null"
    assert argv[-2:] == ["h.example", "true"]
    assert "ConnectTimeout=7" in opts


# -- the probe with canned tool output ---------------------------------------


def _runner(replies: dict[str, str]) -> Any:
    calls: list[list[str]] = []

    def run(
        argv: list[str], timeout: float, stdin_text: str | None = None
    ) -> tuple[int, str]:
        calls.append(argv)
        if argv[:3] == ["openssl", "x509", "-noout"]:
            return 0, _fx("x509-text-ecdsa.txt")
        key = "classical" if "-groups" in argv else "default"
        return 0, replies[key]

    run.calls = calls  # type: ignore[attr-defined]
    return run


@pytest.fixture
def no_sniff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ob.Prober, "sniff", lambda self, h, p: ("silent", ""))


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl on PATH")
def test_tls_record_has_group_certificate_and_classical_answer(no_sniff: None) -> None:
    run = _runner(
        {
            "default": _fx("s_client-4.0.3-tls13-ecdsa-hybrid.txt"),
            "classical": _fx("s_client-4.0.3-tls13-x25519.txt"),
        }
    )
    env, code = ob.observe(["web.example.com:443"], run=run, now=lambda: NOW)
    assert code == 0
    assert env["observation_schema_version"] == "1.1"
    (rec,) = env["observations"]
    assert rec["protocol"] == "tls" and rec["fqdn"] == "web.example.com"
    assert rec["observed_at"] == "2026-12-18T12:00:00Z"
    assert rec["negotiated_group"] == "X25519MLKEM768"
    assert rec["offered_groups"] == ["X25519MLKEM768", "X25519"]
    assert rec["x-classical-client-accepted"] is True
    assert rec["certificate_signature_algorithm"] == "ecdsa-with-SHA256"
    assert rec["certificate_public_key_algorithm"] == "id-ecPublicKey"
    assert len(rec["certificate_sha256"]) == 64
    assert rec["source"]["category"] == "active-endpoint-scan"
    assert obs.validate_record(rec, "1.1") == []
    # SNI is sent for a DNS name.
    argv = run.calls[0]
    assert argv[argv.index("-servername") + 1] == "web.example.com"


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl on PATH")
def test_endpoint_that_refuses_classical_is_recorded(no_sniff: None) -> None:
    run = _runner(
        {
            "default": _fx("s_client-4.0.3-tls13-ecdsa-hybrid.txt"),
            "classical": _fx("s_client-4.0.3-rejected-classical.txt"),
        }
    )
    env, _ = ob.observe(["192.0.2.10:443"], run=run, now=lambda: NOW)
    rec = env["observations"][0]
    assert rec["x-classical-client-accepted"] is False
    assert rec["offered_groups"] == ["X25519MLKEM768"]
    assert rec["ip"] == "192.0.2.10" and "fqdn" not in rec
    assert "-servername" not in run.calls[0]  # no SNI for an address


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl on PATH")
def test_non_tls_port_becomes_protocol_none(no_sniff: None) -> None:
    run = _runner(
        {
            "default": _fx("s_client-4.0.3-plain-http.txt"),
            "classical": "",
        }
    )
    env, code = ob.observe(["web.example.com:8080:tls"], run=run, now=lambda: NOW)
    assert code == 0
    rec = env["observations"][0]
    assert rec["protocol"] == "none" and rec["port"] == 8080
    assert "not speaking TLS" in rec["x-evidence"]
    assert "negotiated_group" not in rec
    assert obs.validate_record(rec, "1.1") == []


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl on PATH")
def test_a_failed_target_is_reported_and_the_others_still_run(no_sniff: None) -> None:
    run = _runner(
        {
            "default": _fx("s_client-4.0.3-refused.txt"),
            "classical": "",
        }
    )
    env, code = ob.observe(
        ["a.example:443", "b.example:443"], run=run, delay=0, now=lambda: NOW
    )
    assert code == 1 and env["observations"] == []
    assert [f["target"] for f in env["x-failures"]] == [
        "a.example:443",
        "b.example:443",
    ]
    assert "refused" in env["x-failures"][0]["reason"].lower()


@pytest.mark.skipif(shutil.which("ssh") is None, reason="needs ssh on PATH")
def test_ssh_record(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ob.Prober, "sniff", lambda self, h, p: ("ssh", ""))

    def run(
        argv: list[str], timeout: float, stdin_text: str | None = None
    ) -> tuple[int, str]:
        assert argv[0] == "ssh"
        return 255, _fx("ssh-vv-10.6-mlkem768x25519.txt")

    env, code = ob.observe(["h.example:22"], run=run, now=lambda: NOW)
    rec = env["observations"][0]
    assert code == 0 and rec["protocol"] == "ssh"
    assert rec["negotiated_group"] == "mlkem768x25519-sha256"
    assert rec["host_key_algorithm"] == "ssh-ed25519"
    assert obs.classify_observed(rec)[1] == "hybrid"


def test_server_first_banner_is_cleartext(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ob.Prober, "sniff", lambda self, h, p: ("banner", "220 mail"))

    def run(*a: Any, **k: Any) -> tuple[int, str]:
        raise AssertionError("no tool should run for a cleartext banner")

    env, code = ob.observe(["mail.example:25"], run=run, now=lambda: NOW)
    assert code == 0 and env["observations"][0]["protocol"] == "none"


def test_delay_between_endpoints_and_limits(no_sniff: None) -> None:
    slept: list[float] = []

    def run(
        argv: list[str], timeout: float, stdin_text: str | None = None
    ) -> tuple[int, str]:
        return 1, "x"

    ob.observe(
        ["a.example:1", "b.example:2", "c.example:3"],
        run=run,
        delay=2.5,
        sleep=slept.append,
    )
    assert slept == [2.5, 2.5]
    with pytest.raises(ob.TargetError):
        ob.observe([f"h{i}.example:443" for i in range(ob.MAX_TARGETS + 1)])
    assert ob.observe([]) == ({}, 2)


def test_environment_drops_proxy_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://p.example:3128")
    monkeypatch.setenv("all_proxy", "socks5://p.example")
    env = ob._env()
    assert not [k for k in env if k.lower().endswith("_proxy")]
    assert env["LC_ALL"] == "C"


# -- real tools against throw-away servers on loopback ----------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def tls_server(tmp_path: Path) -> Any:
    if shutil.which("openssl") is None:
        pytest.skip("needs openssl on PATH")
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(crt),
            "-days",
            "2",
            "-subj",
            "/CN=probe.example",
        ],
        check=True,
        capture_output=True,
    )
    port = _free_port()
    proc = subprocess.Popen(
        [
            "openssl",
            "s_server",
            "-accept",
            f"127.0.0.1:{port}",
            "-cert",
            str(crt),
            "-key",
            str(key),
            "-www",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            threading.Event().wait(0.1)
    yield port
    proc.terminate()
    proc.wait()


def test_live_tls_endpoint_through_the_cli(
    tls_server: int, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "obs.json"
    code = cli.main(["--observe", f"127.0.0.1:{tls_server}", "--output", str(out)])
    assert code == 0
    env = json.loads(out.read_text())
    rec = env["observations"][0]
    assert rec["protocol"] == "tls" and rec["ip"] == "127.0.0.1"
    assert rec["certificate_issuer"] == "CN=probe.example"
    assert rec["negotiated_group"]
    # The output loads back through the aggregator's own reader.
    loaded = obs.load_observations(out)
    assert len(loaded.records) == 1 and loaded.invalid == []


def test_live_cleartext_port_is_protocol_none(tmp_path: Path) -> None:
    if shutil.which("openssl") is None:
        pytest.skip("needs openssl on PATH")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def serve() -> None:
        for _ in range(3):
            try:
                c, _a = srv.accept()
            except OSError:
                return
            try:
                c.settimeout(2)
                c.recv(4096)
                c.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
            except OSError:
                pass
            c.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    env, code = ob.observe([f"127.0.0.1:{port}"], timeout=5)
    srv.close()
    assert code == 0
    assert env["observations"][0]["protocol"] == "none"


def test_cli_rejects_a_bad_target(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--observe", "nonsense"]) == 2
    assert "--observe" in capsys.readouterr().err


def test_flag_defaults() -> None:
    a = cli.build_parser().parse_args([])
    assert a.observe == [] and a.observe_delay == 1.0 and a.observe_timeout == 10.0
    assert pr.Report is not None
