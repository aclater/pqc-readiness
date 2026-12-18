# Captured ClientHello records

Each `.hex` file is the first TLS record a real client sent to a throw-away
listener on 127.0.0.1, captured on 2026-12-18 (Fedora 45, OpenSSL 4.0.3,
curl 8.21.0, Node.js 22.23.1). The listener read the record and closed the
connection. The records hold random values and ephemeral key shares, and no
server name (the target was an IP address). Used by `tests/test_tls_wire.py`.

| File | Client and options | What it offers |
| --- | --- | --- |
| `openssl-4.0.3-default.hex` | `openssl s_client -connect` | X25519MLKEM768 first key share, then x25519 |
| `openssl-4.0.3-x25519-only.hex` | `... -groups X25519` | x25519 only |
| `openssl-4.0.3-mlkem768-only.hex` | `... -groups MLKEM768` | pure ML-KEM-768 only |
| `openssl-4.0.3-tls12.hex` | `... -tls1_2` | no `supported_versions`; classical groups |
| `curl-8.21.0.hex` | `curl -k https://127.0.0.1:PORT/` | X25519MLKEM768 first |
| `node.hex` | `https.get` with `rejectUnauthorized: false` | X25519MLKEM768 first |
