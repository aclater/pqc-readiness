# SPDX-License-Identifier: Apache-2.0
"""A failed or skipped TPM query is unknown, not "no" (#287)."""

from __future__ import annotations

import json
from typing import Any

import pytest

import pqc_readiness as pr
from pqc_readiness.detect import hardware as hw
from pqc_readiness.render import text as render_text
from test_cbom import _make_report


def _tpm_property(bom: dict[str, Any]) -> str:
    comp = next(c for c in bom["components"] if c.get("bom-ref") == "tpm/pqc")
    return next(
        p["value"] for p in comp["properties"] if p["name"] == "tpm:pqc_advertised"
    )


def test_getcap_permission_denied_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hw.shutil, "which", lambda name: "/usr/bin/tpm2_getcap")
    monkeypatch.setattr(
        hw._platform,
        "_run",
        lambda cmd, timeout=0: (
            1,
            "ERROR: Failed to open /dev/tpmrm0: Permission denied",
        ),
    )
    out = hw.detect_tpm_pqc()
    assert out["present"] is True
    assert out["pqc_advertised"] is None
    assert "permission denied" in out["note"]
    assert "tss group" in out["note"]


def test_getcap_other_failure_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hw.shutil, "which", lambda name: "/usr/bin/tpm2_getcap")
    monkeypatch.setattr(hw._platform, "_run", lambda cmd, timeout=0: (1, "boom"))
    out = hw.detect_tpm_pqc()
    assert out["pqc_advertised"] is None
    assert out["note"] == "tpm2_getcap failed"


def test_missing_tools_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hw.shutil, "which", lambda name: None)
    assert hw.detect_tpm_pqc()["pqc_advertised"] is None


def test_successful_query_stays_boolean(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hw.shutil, "which", lambda name: "/usr/bin/tpm2_getcap")
    monkeypatch.setattr(
        hw._platform, "_run", lambda cmd, timeout=0: (0, "rsa:\n sha256:\n")
    )
    assert hw.detect_tpm_pqc()["pqc_advertised"] is False


@pytest.mark.parametrize(
    ("value", "text", "cbom"),
    [(None, "unknown", "unknown"), (False, "no", "false"), (True, "yes", "true")],
)
def test_renderers_show_tri_state(value: bool | None, text: str, cbom: str) -> None:
    r = _make_report()
    r.tpm_pqc = {"present": True, "pqc_advertised": value, "note": "n"}
    line = next(ln for ln in render_text.render_text(r).splitlines() if "TPM PQC" in ln)
    assert f"advertised: {text} " in line
    assert _tpm_property(json.loads(pr.render_cbom(r))) == cbom
