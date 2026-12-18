# pqc-035-classical-ssh-trust-anchors

**Default level:** note (warning when DSA keys, or RSA keys under 2048 bits, remain)

## What it detects

`--scan-ssh-trust` found that the key behind `TrustedUserCAKeys` is
classical, or that every key in the users' `authorized_keys` files is
classical. It also warns when DSA keys or RSA keys under 2048 bits remain
in `authorized_keys` or `known_hosts`. Only public files are read, and for
users' files only counts per key type are kept.

## Why it matters

A user CA is a long-lived signing key: whoever holds it, or breaks it,
can forge a login certificate for any account the CA is trusted for. It
has the longest trust lifetime of anything in an SSH deployment, so it is
the item to plan first. Signatures are not harvest-now-decrypt-later, so
the finding is a note; DSA and short RSA keys are weak without any
quantum computer and raise the level to warning.

- NIST FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), **final**.
- OpenSSH lists post-quantum signature types (for example
  `ssh-mldsa44-ed25519`) in `ssh -Q key`. The type name is
  OpenSSH-specific: other peers must run the same OpenSSH release.

## Remediation

- Plan a CA rotation: create a new CA key of a PQC type when every
  server and client that must trust it can use that type, publish it as a
  second `TrustedUserCAKeys` entry, re-issue certificates, then retire the
  old CA.
- Replace DSA and sub-2048-bit RSA keys now.
- The message says whether the installed OpenSSH can already sign with a
  PQC key type (`ssh_pqc.openssh_supports_pqc_signatures`).

## False positives and limitations

- `Match` blocks in `sshd_config` are not evaluated; a CA set only inside
  one is not seen.
- Home directories the scanning user cannot read are not counted. Run as
  root for a complete inventory.
- A key whose type is `ssh-rsa` may still sign with SHA-2 (`rsa-sha2-*`);
  the key type does not show which hash is used.

## Related

[pqc-009](pqc-009-classical-package-signing-keys.md),
[pqc-010](pqc-010-sshd-pqc-kex-not-offered.md).
