# SPDX-License-Identifier: Apache-2.0
"""SSH trust inventory, --scan-ssh-trust (#294).  The keys and certificates
under tests/fixtures/ssh-trust come from ssh-keygen (see its README)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

import pqc_readiness as pr
from pqc_readiness import cli
from pqc_readiness.detect import ssh_trust as st

FX = Path(__file__).parent / "fixtures" / "ssh-trust"


def _key(name: str) -> str:
    return (FX / name).read_text().strip()


def _root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sshd_config: str) -> Path:
    monkeypatch.setattr(pr._platform, "HOST_PREFIX", str(tmp_path))
    ssh = tmp_path / "etc" / "ssh"
    ssh.mkdir(parents=True)
    (ssh / "sshd_config").write_text(sshd_config)
    for name in ("ca_ed.pub", "ca_pqc.pub", "ca_rsa.pub"):
        (ssh / name).write_text(_key(name) + "\n")
    for name in ("host_ed_edca-cert.pub", "host_ed_pqcca-cert.pub"):
        (ssh / name).write_text(_key(name) + " comment\n")
    return tmp_path


def _user(root: Path, name: str, authorized: str, known: str = "") -> None:
    ssh = root / "home" / name / ".ssh"
    ssh.mkdir(parents=True)
    (ssh / "authorized_keys").write_text(authorized)
    if known:
        (ssh / "known_hosts").write_text(known)
    passwd = root / "etc" / "passwd"
    uid = 1000 + len(passwd.read_text().splitlines()) if passwd.exists() else 1000
    with passwd.open("a") as f:
        f.write(f"{name}:x:{uid}:{uid}::/home/{name}:/bin/bash\n")


CONFIG = """\
TrustedUserCAKeys /etc/ssh/ca_ed.pub
HostCertificate /etc/ssh/host_ed_edca-cert.pub
HostCertificate /etc/ssh/host_ed_pqcca-cert.pub
RevokedKeys /etc/ssh/revoked
AuthorizedPrincipalsFile /etc/ssh/principals/%u
"""


def test_certificate_fields_match_ssh_keygen() -> None:
    edca = st.parse_certificate(_key("host_ed_edca-cert.pub").split()[:2])
    assert edca is not None and edca["parsed"] is True
    assert edca["kind"] == "host" and edca["serial"] == 3
    assert edca["principals"] == 2
    assert edca["ca_key"]["type"] == "ssh-ed25519"
    assert edca["signature_algorithm"] == "ssh-ed25519"
    assert edca["signature_pqc"] is False
    assert edca["valid_before"] > edca["valid_after"] > 0
    pqca = st.parse_certificate(_key("host_ed_pqcca-cert.pub").split()[:2])
    assert pqca is not None
    assert pqca["serial"] == 7 and pqca["principals"] == 1
    assert pqca["ca_key"]["type"] == "ssh-mldsa44-ed25519"
    assert pqca["ca_key"]["pqc"] is True
    assert pqca["signature_algorithm"] == "ssh-mldsa44-ed25519"
    assert pqca["signature_pqc"] is True


def test_certificate_report_has_no_key_id_or_principal_names() -> None:
    cert = st.parse_certificate(_key("host_ed_edca-cert.pub").split()[:2])
    text = json.dumps(cert)
    assert "a.example" not in text and "idA" not in text


def test_pqc_certificate_key_type_is_reported_unparsed() -> None:
    out = st.parse_certificate(["ssh-mldsa44-ed25519-cert-v01@openssh.com", "AAAA"])
    assert out is not None and out["parsed"] is False and out["pqc"] is True


def test_truncated_certificate_is_not_a_crash() -> None:
    tokens = _key("host_ed_edca-cert.pub").split()[:2]
    tokens[1] = tokens[1][:80]
    out = st.parse_certificate(tokens)
    assert out is not None and out["parsed"] is False


def test_scan_reads_ca_certs_and_users(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _root(tmp_path, monkeypatch, CONFIG)
    (root / "etc" / "ssh" / "revoked").write_text(
        "# list\n" + _key("user_ed.pub") + "\n"
    )
    _user(
        root,
        "alice",
        'from="10.0.0.0/8",command="a b" '
        + _key("user_ed.pub")
        + "\n"
        + _key("user_rsa1024.pub")
        + "\n",
        "host.example " + _key("user_ecdsa.pub") + "\n"
        "@cert-authority *.example " + _key("ca_ed.pub") + "\n",
    )
    _user(root, "bob", "cert-authority " + _key("ca_ed.pub") + "\n")
    out = st.scan_ssh_trust({"openssh_supports_pqc_signatures": True})
    assert out["available"] is True
    assert out["sshd_config"] == "/etc/ssh/sshd_config"
    assert [k["type"] for k in out["user_ca"]["files"][0]["keys"]] == ["ssh-ed25519"]
    assert out["user_ca"]["all_classical"] is True
    assert len(out["host_certificates"]) == 2
    assert out["revoked_keys"][0] == {
        "path": "/etc/ssh/revoked",
        "readable": True,
        "format": "text",
        "entries": 1,
    }
    assert out["authorized_principals_files"] == 1
    ak = out["users"]["authorized_keys"]
    assert ak["by_type"] == {"ssh-ed25519": 2, "ssh-rsa": 1}
    assert ak["rsa_keys_under_2048_bits"] == 1
    assert ak["cert_authority"] == 1
    kh = out["users"]["known_hosts"]
    assert kh["by_type"] == {"ecdsa-sha2-nistp256": 1, "ssh-ed25519": 1}
    assert kh["cert_authority"] == 1
    assert out["users"]["accounts_with_authorized_keys"] == 2
    s = out["summary"]
    assert s["user_ca_all_classical"] is True
    assert s["authorized_keys_all_classical"] is True
    assert s["legacy_keys"] == 1
    assert s["openssh_can_sign_pqc"] is True


def test_nothing_identifying_leaves_the_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _root(tmp_path, monkeypatch, CONFIG)
    _user(
        root,
        "alice",
        'command="secret-cmd" ' + _key("user_ed.pub") + " alice-laptop-comment\n",
        "private-host.example " + _key("user_ecdsa.pub") + "\n",
    )
    text = json.dumps(st.scan_ssh_trust({}))
    for needle in ("alice", "secret-cmd", "private-host", "laptop"):
        assert needle not in text
    # No key material of the users' keys either.
    for name in ("user_ed.pub", "user_ecdsa.pub"):
        assert _key(name).split()[1] not in text


def test_pqc_ca_and_pqc_user_key_are_not_classical(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _root(
        tmp_path,
        monkeypatch,
        "TrustedUserCAKeys /etc/ssh/ca_pqc.pub\n",
    )
    _user(root, "carol", _key("user_pqc.pub") + "\n" + _key("user_ed.pub") + "\n")
    out = st.scan_ssh_trust({})
    assert out["user_ca"]["all_classical"] is False
    assert out["user_ca"]["pqc_keys"] == 1
    assert out["users"]["authorized_keys"]["pqc_keys"] == 1
    assert out["summary"]["authorized_keys_all_classical"] is False
    assert out["summary"]["openssh_can_sign_pqc"] is None


def test_directives_after_match_and_includes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _root(
        tmp_path,
        monkeypatch,
        "Include /etc/ssh/sshd_config.d/*.conf\nMatch User x\n"
        "TrustedUserCAKeys /etc/ssh/ca_rsa.pub\n",
    )
    d = root / "etc" / "ssh" / "sshd_config.d"
    d.mkdir()
    (d / "10.conf").write_text("TrustedUserCAKeys /etc/ssh/ca_ed.pub\n")
    out = st.scan_ssh_trust({})
    paths = [f["path"] for f in out["user_ca"]["files"]]
    assert paths == ["/etc/ssh/ca_ed.pub"]


def test_no_sshd_config_still_counts_users(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pr._platform, "HOST_PREFIX", str(tmp_path))
    (tmp_path / "etc").mkdir()
    _user(tmp_path, "dave", _key("user_ed.pub") + "\n")
    out = st.scan_ssh_trust({})
    assert out["sshd_config"] is None
    assert out["user_ca"]["keys"] == 0
    assert out["summary"]["user_ca_all_classical"] is None
    assert out["users"]["authorized_keys"]["keys"] == 1


def test_nologin_accounts_are_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pr._platform, "HOST_PREFIX", str(tmp_path))
    (tmp_path / "etc").mkdir()
    _user(tmp_path, "svc", _key("user_ed.pub") + "\n")
    passwd = tmp_path / "etc" / "passwd"
    passwd.write_text(passwd.read_text().replace("/bin/bash", "/sbin/nologin"))
    assert st.scan_ssh_trust({})["users"]["accounts_considered"] == 0


def test_authorized_keys_file_patterns_expand_tokens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _root(
        tmp_path, monkeypatch, "AuthorizedKeysFile /etc/ssh/keys/%u .ssh/ak2\n"
    )
    keys = root / "etc" / "ssh" / "keys"
    keys.mkdir()
    (keys / "erin").write_text(_key("user_ecdsa.pub") + "\n")
    (root / "etc" / "passwd").write_text("erin:x:1000:1000::/home/erin:/bin/bash\n")
    out = st.scan_ssh_trust({})
    assert out["users"]["authorized_keys"]["by_type"] == {"ecdsa-sha2-nistp256": 1}


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads everything"
)
def test_unreadable_home_is_reported_not_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _root(tmp_path, monkeypatch, CONFIG)
    _user(root, "frank", _key("user_ed.pub") + "\n")
    ak = root / "home" / "frank" / ".ssh" / "authorized_keys"
    ak.chmod(0)
    try:
        out = st.scan_ssh_trust({})
    finally:
        ak.chmod(0o600)
    assert out["users"]["accounts_unreadable"] == 1
    assert "frank" not in json.dumps(out)
    assert out["users"]["authorized_keys"]["keys"] == 0


def test_oversized_file_is_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _root(tmp_path, monkeypatch, CONFIG)
    _user(root, "gina", "")
    monkeypatch.setattr(st, "MAX_FILE_BYTES", 60)
    (root / "home" / "gina" / ".ssh" / "authorized_keys").write_text(
        _key("user_ed.pub") + "\n"
    )
    out = st.scan_ssh_trust({})
    assert out["users"]["accounts_unreadable"] == 1
    assert out["users"]["authorized_keys"]["keys"] == 0


def test_key_lines_ignore_options_comments_and_garbage() -> None:
    assert st.key_tokens("# comment") is None
    assert st.key_tokens("") is None
    assert st.key_tokens("garbage not a key") is None
    t = st.key_tokens('command="x ssh-rsa y" ' + _key("user_ed.pub"))
    assert t is not None and t[1][0] == "ssh-ed25519"
    marker, toks = st.key_tokens("@revoked * " + _key("user_ed.pub")) or (None, [])
    assert marker == "@revoked" and toks[0] == "ssh-ed25519"


def test_flag_off_leaves_the_section_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parser = cli.build_parser()
    assert parser.parse_args([]).scan_ssh_trust is False
    assert parser.parse_args(["--scan-ssh-trust"]).scan_ssh_trust is True
    assert pr.Report().ssh_trust == {}


def test_text_and_sarif_for_a_classical_ca() -> None:
    summary = {
        "user_ca_all_classical": True,
        "authorized_keys_all_classical": False,
        "legacy_keys": 0,
        "openssh_can_sign_pqc": True,
    }
    r = pr.Report(
        ssh_trust={
            "available": True,
            "user_ca": {
                "files": [
                    {
                        "path": "/etc/ssh/ca.pub",
                        "readable": True,
                        "keys": [{"type": "ssh-rsa", "bits": 3072, "pqc": False}],
                    }
                ],
                "keys": 1,
            },
            "host_certificates": [],
            "users": {
                "authorized_keys": {"keys": 2, "by_type": {"ssh-ed25519": 2}},
                "known_hosts": {"keys": 0, "by_type": {}},
            },
            "summary": summary,
        }
    )
    text = pr.render_text(r)
    assert "SSH trust anchors" in text and "ssh-rsa 3072" in text
    assert "can already sign with a PQC key type" in text
    f = [x for x in pr.build_findings(r) if x.rule_id.startswith("pqc-035")]
    assert len(f) == 1 and f[0].level == "note"
    assert "can already sign" in f[0].message
    r.ssh_trust["summary"] = dict(summary, legacy_keys=2)
    f = [x for x in pr.build_findings(r) if x.rule_id.startswith("pqc-035")]
    assert f[0].level == "warning"
    r.ssh_trust["summary"] = dict(summary, user_ca_all_classical=False)
    assert not [x for x in pr.build_findings(r) if x.rule_id.startswith("pqc-035")]
