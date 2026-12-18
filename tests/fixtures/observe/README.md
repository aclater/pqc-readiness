# Probe output fixtures

Real output of the tools `--observe` runs, captured on 2026-12-18 against
throw-away servers on 127.0.0.1 (an `openssl s_server` with a self-signed
ECDSA P-256 certificate and one with RSA 2048, a Python HTTP server, and an
`sshd` run as an unprivileged user with a fresh Ed25519 host key). Used by
`tests/test_observe.py`.

| File | Tool and target |
| --- | --- |
| `s_client-4.0.3-*.txt` | `openssl s_client` 4.0.3: `tls13-ecdsa-hybrid` (default groups), `tls13-x25519` (`-groups X25519`), `tls12-rsa` (a TLS 1.2-only server), `plain-http` (a non-TLS port), `rejected-classical` (server limited to `MLKEM768`, client `-groups X25519`), `refused` (closed port) |
| `s_client-3.5.10-*.txt` | the same commands with OpenSSL 3.5.10 (a RHEL 10.2 image) |
| `x509-text-*.txt` | `openssl x509 -noout -text -nameopt RFC2253` of the two certificates |
| `ssh-vv-10.6-mlkem768x25519.txt` | the `ssh -vv` command line `--observe` builds, OpenSSH 10.6p1, against that sshd |
| `ssh-vv-10.6-refused.txt` | the same against a closed port |

The certificates are throw-away (subject `CN=probe.example` / `CN=legacy.example`, `O=Fixture`); their
private keys were discarded. The OpenSSL 3.5.10 captures were taken against
the same server certificate as the 4.0.3 ones.
