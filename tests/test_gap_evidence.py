# SPDX-License-Identifier: Apache-2.0
"""Deployment-gap verdicts that rest on weak evidence (#288, #289, #290).

All inputs are synthetic."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import pqc_readiness as pr
from pqc_readiness import aggregate, gap
from pqc_readiness.detect import protocols as protocols
from pqc_readiness.render import text as render_text
from test_gap import _OPENSSL_35, _fedora44, _listener, _with_services

# -- #288: SSH verdict from the crypto policy ------------------------------


def _unreadable_sshd() -> dict[str, Any]:
    r = _fedora44()
    r["sshd"] = {
        "available": False,
        "unreadable": [{"path": "/etc/ssh/sshd_config"}],
        "openssh_supports_pqc_kex": True,
    }
    r["crypto_policy"]["pqc_enabled"]["ssh_key_exchange_server"] = True
    return r


def test_ssh_from_policy_is_marked_unverified() -> None:
    v = gap.compute_gap(_unreadable_sshd())["protocols"]["ssh"]
    assert v["state"] == "deployed"
    assert v["basis"] == "crypto_policy"
    assert v["verified"] is False
    assert "assumed from the crypto policy" in v["note"]
    assert "not readable" in v["note"]


def test_ssh_from_sshd_is_verified() -> None:
    v = gap.compute_gap(_fedora44())["protocols"]["ssh"]
    assert v["basis"] == "sshd"
    assert v["verified"] is True
    assert "note" not in v


def test_text_report_says_the_ssh_state_is_assumed() -> None:
    r = pr.Report(pqc_deployment_gap=gap.compute_gap(_unreadable_sshd()))
    out = "\n".join(render_text._render_text_deployment_gap(r))
    assert "state assumed from the crypto policy" in out


def test_aggregate_counts_basis_separately() -> None:
    verified = _fedora44()
    rollup = aggregate.aggregate_reports([verified, _unreadable_sshd()])
    basis = rollup["pqc_deployment_gap"]["hosts_by_protocol_basis"]["ssh"]
    assert basis == {"crypto_policy": 1, "sshd": 1}


# -- #289: IPsec installed but unused --------------------------------------


def _ipsec(connections: int, enabled: bool | None) -> dict[str, Any]:
    r = _fedora44()
    r["ipsec_pqc"] = {
        "available": True,
        "implementation": "libreswan",
        "pqc": True,
        "configured": {"summary": {"connections": connections}},
    }
    if enabled is not None:
        r["ipsec_pqc"]["service_enabled"] = enabled
    return r


@pytest.mark.parametrize(
    ("connections", "enabled", "state"),
    [
        (0, False, "not_present"),
        (0, None, "not_present"),  # old report without the field
        (0, True, "capable_not_configured"),
        (2, False, "unknown"),  # connections exist: judged on them
    ],
)
def test_ipsec_needs_use_to_be_a_gap(
    connections: int, enabled: bool | None, state: str
) -> None:
    r = _ipsec(connections, enabled)
    r["crypto_policy"]["pqc_enabled"]["ike_key_exchange"] = False
    v = gap._ipsec(r)
    if connections:
        assert v["state"] != "not_present"
    else:
        assert v["state"] == state
    if state == "not_present":
        assert "no connection is configured" in v["note"]
        assert "capable_not_configured" not in gap.compute_gap(r)["gaps"]


def test_service_enabled_reads_the_unit_symlinks(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(pr._platform, "HOST_PREFIX", str(tmp_path))
    assert protocols._ipsec_service_enabled() is False
    wants = tmp_path / "etc/systemd/system/multi-user.target.wants"
    wants.mkdir(parents=True)
    (wants / "ipsec.service").symlink_to("/usr/lib/systemd/system/ipsec.service")
    assert protocols._ipsec_service_enabled() is True


def test_template_proposals_are_counted_apart_from_connections(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(pr._platform, "HOST_PREFIX", str(tmp_path))
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/ipsec.conf").write_text(
        "conn %default\n    ike=aes256-sha2_384-modp3072\n"
    )
    s = pr.detect.protocols_ike.scan_ike_proposals()["summary"]
    assert s["connections"] == 0
    assert s["default_proposals"] == s["ike_proposals"] == 1


# -- #290: listeners that are not TLS evidence -----------------------------


def test_udp_listener_is_not_a_tls_service() -> None:
    ln = {"process": "browser", "protocol": "udp", "port": 5353, "exe": "/opt/b/b"}
    assert gap._service_kind(ln) == "other"
    r = _with_services(
        _fedora44(),
        [
            _listener("browser", 5353, [_OPENSSL_35], protocol="udp"),
            _listener("httpd", 443, [_OPENSSL_35]),
        ],
    )
    svc = gap.compute_gap(r)["services"]
    assert [s["process"] for s in svc["items"]] == ["httpd"]
    assert svc["udp_listeners_skipped"] == 1


def test_tls_evidence_tells_linkage_from_known_ports() -> None:
    r = _with_services(
        _fedora44(),
        [
            _listener("httpd", 443, [_OPENSSL_35]),
            _listener("someapp", 41234, [_OPENSSL_35]),
        ],
    )
    svc = gap.compute_gap(r)["services"]
    ev = {s["process"]: s["tls_evidence"] for s in svc["items"]}
    assert ev == {"httpd": "well_known_port", "someapp": "library_linkage"}
    assert svc["linkage_only"] == 1
    rollup = aggregate.aggregate_reports([r])
    assert rollup["pqc_deployment_gap"]["services_by_tls_evidence"] == {
        "library_linkage": 1,
        "well_known_port": 1,
    }
