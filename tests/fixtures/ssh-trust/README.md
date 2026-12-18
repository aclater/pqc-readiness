# SSH trust fixtures

Public keys and host certificates generated on 2026-12-18 with OpenSSH
10.6p1 `ssh-keygen` (OpenSSL 4.0.3), then stripped of their comments. The
private halves were discarded. Used by `tests/test_ssh_trust.py`.

| File | What it is | How it was made |
| --- | --- | --- |
| `ca_ed.pub` | Ed25519 CA key | `ssh-keygen -t ed25519` |
| `ca_rsa.pub` | RSA 3072 CA key | `ssh-keygen -t rsa -b 3072` |
| `ca_pqc.pub` | ML-DSA-44 + Ed25519 CA key | `ssh-keygen -t mldsa44-ed25519` |
| `host_ed_edca-cert.pub` | Ed25519 host certificate, principals `a.example`, `b.example`, serial 3, valid 52 weeks | `ssh-keygen -s ca_ed -h -n a.example,b.example -V +52w -z 3` |
| `host_ed_pqcca-cert.pub` | Same host key, signed by the ML-DSA-44 + Ed25519 CA, serial 7 | `ssh-keygen -s ca_pqc -h -n a.example -V +52w -z 7` |
| `user_ed.pub`, `user_ecdsa.pub`, `user_rsa1024.pub`, `user_pqc.pub` | User keys of four types | `ssh-keygen -t ed25519 / ecdsa -b 256 / rsa -b 1024 / mldsa44-ed25519` |

Expected values come from `ssh-keygen -L -f` on the certificates (CA
algorithm `ssh-mldsa44-ed25519`, serial 7, one principal) and `ssh-keygen -l`
on the keys.
