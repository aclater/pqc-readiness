# SPDX-License-Identifier: Apache-2.0
"""sshd pqc_required (#296) and SSH signature types (#297).  Synthetic data."""

from __future__ import annotations

import pytest

import pqc_readiness as pr
from pqc_readiness.detect import config_sshd as cs
from pqc_readiness.detect import protocols as protocols

HYBRID = ["mlkem768x25519-sha256", "sntrup761x25519-sha512"]


def test_hybrid_only_list_is_required() -> None:
    f = cs._offered_fields(HYBRID)
    assert f["pqc_offered"] is True and f["pqc_first"] is True
    assert f["pqc_required"] is True


def test_hybrid_first_with_classical_fallback_is_not_required() -> None:
    f = cs._offered_fields([HYBRID[0], "curve25519-sha256"])
    assert f["pqc_first"] is True
    assert f["pqc_required"] is False


def test_classical_only_is_not_required() -> None:
    assert cs._offered_fields(["curve25519-sha256"])["pqc_required"] is False
    assert cs._offered_fields([])["pqc_required"] is False


def test_text_and_prometheus_show_pqc_required() -> None:
    r = pr.Report(
        sshd={
            "available": True,
            "source": "sshd -T",
            "kex_offered": HYBRID,
            **cs._offered_fields(HYBRID),
        }
    )
    assert "PQC required: only hybrid methods accepted" in pr.render_text(r)
    assert "pqc_readiness_ssh_pqc_required 1" in pr.render_prometheus(r)


_KEY = """ssh-ed25519
ssh-rsa
ecdsa-sha2-nistp256
ssh-mldsa44-ed25519
ssh-mldsa44-ed25519-cert-v01@openssh.com
"""


def test_signature_types_are_classified(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(cmd, timeout=0):  # noqa: ANN001
        return (0, {"key": _KEY, "sig": "ssh-ed25519\nssh-mldsa44-ed25519\n"}[cmd[-1]])

    monkeypatch.setattr(protocols._platform, "_run", fake_run)
    out = protocols._ssh_signature_types()
    assert out["key_groups"]["hybrid"] == [
        "ssh-mldsa44-ed25519",
        "ssh-mldsa44-ed25519-cert-v01@openssh.com",
    ]
    assert "ssh-ed25519" in out["key_groups"]["classical"]
    assert out["sig_groups"]["hybrid"] == ["ssh-mldsa44-ed25519"]
    assert out["openssh_supports_pqc_signatures"] is True


def test_classical_only_build_has_no_pqc_signatures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        protocols._platform,
        "_run",
        lambda cmd, timeout=0: (0, "ssh-ed25519\nssh-rsa\n"),
    )
    assert protocols._ssh_signature_types()["openssh_supports_pqc_signatures"] is False


def test_failed_query_leaves_the_fields_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(protocols._platform, "_run", lambda cmd, timeout=0: (1, ""))
    assert protocols._ssh_signature_types() == {}


def test_effective_lists_flag_pqc_signature_types() -> None:
    assert cs._pqc_sig_in(None) is None
    assert cs._pqc_sig_in(["ssh-ed25519"]) is False
    assert cs._pqc_sig_in(["ssh-mldsa44-ed25519", "ssh-ed25519"]) is True
    out = pr.parse_sshd_t(
        "hostkeyalgorithms ssh-mldsa44-ed25519,ssh-ed25519\n"
        "pubkeyacceptedalgorithms ssh-ed25519\n"
    )
    assert out["values"]["pubkeyacceptedalgorithms"] == "ssh-ed25519"


def test_text_report_names_the_signature_types() -> None:
    r = pr.Report(
        ssh_pqc={
            "available": True,
            "pqc_kex": [],
            "kex_groups": {},
            "key_types": ["ssh-mldsa44-ed25519"],
            "key_groups": {
                "hybrid": ["ssh-mldsa44-ed25519"],
                "pure_pqc": [],
                "classical": [],
            },
        }
    )
    assert "OpenSSH sigs:  ssh-mldsa44-ed25519" in pr.render_text(r)


def test_detect_sshd_reads_signature_lists_and_pqc_required(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "etc/ssh/sshd_config"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(
        "KexAlgorithms mlkem768x25519-sha256\n"
        "HostKeyAlgorithms ssh-mldsa44-ed25519,ssh-ed25519\n"
        "PubkeyAcceptedAlgorithms ssh-ed25519\n"
    )
    monkeypatch.setattr(pr._platform, "HOST_PREFIX", str(tmp_path))
    got = cs.detect_sshd({})
    assert got["pqc_required"] is True
    assert got["pqc_host_key_algorithm_offered"] is True
    assert got["pqc_pubkey_algorithm_accepted"] is False
    assert got["pubkey_accepted_algorithms"] == ["ssh-ed25519"]


def test_gap_verdict_separates_enforced_from_deployed() -> None:
    from pqc_readiness import gap

    def rep(required: bool) -> dict:
        return {
            "sshd": {
                "available": True,
                "openssh_supports_pqc_kex": True,
                "pqc_offered": True,
                "pqc_required": required,
            }
        }

    assert gap.compute_gap(rep(True))["protocols"]["ssh"]["pqc_required"] is True
    ssh = gap.compute_gap(rep(False))["protocols"]["ssh"]
    assert ssh["state"] == "deployed" and ssh["pqc_required"] is False
    assert "pqc_required" not in gap.compute_gap({})["protocols"]["ssh"]
