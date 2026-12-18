# SPDX-License-Identifier: Apache-2.0
"""SSH authentication in the deployment gap and the signature-type
references (#297).  Synthetic data."""

from __future__ import annotations

from typing import Any

import pqc_readiness as pr
from pqc_readiness import algorithms, gap

_CAPABLE = {
    "available": True,
    "key_types": ["ssh-ed25519", "ssh-mldsa44-ed25519"],
    "key_groups": {
        "pure_pqc": [],
        "hybrid": ["ssh-mldsa44-ed25519"],
        "classical": ["ssh-ed25519"],
    },
    "openssh_supports_pqc_signatures": True,
}


def _report(
    host_keys_pqc: bool | None = False, offered: bool | None = None
) -> dict[str, Any]:
    sshd: dict[str, Any] = {"available": True}
    if host_keys_pqc is not None:
        sshd["host_keys_pqc"] = host_keys_pqc
    sshd["pqc_host_key_algorithm_offered"] = offered
    return {"ssh_pqc": dict(_CAPABLE), "sshd": sshd}


def test_capable_but_classical_host_keys_is_capable_not_configured() -> None:
    v = gap.compute_gap(_report(False))["protocols"]["ssh_auth"]
    assert v["state"] == "capable_not_configured"
    assert v["evidence"]["capable"] == ["ssh_pqc.openssh_supports_pqc_signatures"]
    assert "ssh_auth:capable_not_configured" in gap.compute_gap(_report(False))["gaps"]


def test_pqc_host_key_is_deployed() -> None:
    v = gap.compute_gap(_report(True, True))["protocols"]["ssh_auth"]
    assert v["state"] == "deployed"
    assert "same OpenSSH" in v["note"]


def test_pqc_host_key_excluded_by_algorithm_list_is_not_configured() -> None:
    v = gap.compute_gap(_report(True, False))["protocols"]["ssh_auth"]
    assert v["state"] == "capable_not_configured"


def test_client_without_pqc_signature_types_is_not_capable() -> None:
    r = _report(False)
    r["ssh_pqc"]["openssh_supports_pqc_signatures"] = False
    assert gap.compute_gap(r)["protocols"]["ssh_auth"]["state"] == "not_capable"


def test_unknown_without_signature_probe_and_independent_of_kex() -> None:
    r = _report(None)
    del r["ssh_pqc"]["openssh_supports_pqc_signatures"]
    p = gap.compute_gap(r)["protocols"]
    assert p["ssh_auth"]["state"] == "unknown"
    # The key-exchange verdict does not move with the signature verdict.
    assert (
        p["ssh"]["state"]
        == gap.compute_gap(_report(False))["protocols"]["ssh"]["state"]
    )


def test_no_ssh_is_not_present() -> None:
    assert gap.compute_gap({})["protocols"]["ssh_auth"]["state"] == "not_present"


def test_text_report_shows_the_row() -> None:
    r = pr.Report(pqc_deployment_gap=gap.compute_gap(_report(False)))
    assert "SSH-AUTH" in pr.render_text(r)


def test_signature_references_carry_the_interop_note() -> None:
    refs = algorithms.ssh_sig_references(
        ["ssh-ed25519", "ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert"]
    )
    assert set(refs) == {"ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert"}
    e = refs["ssh-mldsa44-ed25519"]
    assert e["pqc"] == "ML-DSA-44" and e["classical"] == "Ed25519"
    assert e["reference"] == "FIPS 204"
    assert "same OpenSSH release" in str(e["interoperability"])
    assert refs["ssh-mldsa44-ed25519-cert"]["certificate"] is True


def test_annotate_adds_sig_references_only_when_probed() -> None:
    ssh = dict(_CAPABLE, kex_groups={"hybrid": [], "pure_pqc": []})
    algorithms.annotate_key_exchange({}, ssh)
    assert "ssh-mldsa44-ed25519" in ssh["sig_references"]
    bare: dict[str, Any] = {"available": True, "kex_groups": {}}
    algorithms.annotate_key_exchange({}, bare)
    assert "sig_references" not in bare
