# Endpoint observations

`pqc-readiness` inspects a host from the inside. It reports what the
host's libraries **can** negotiate and what its policy **allows**. A
network-side tool sees the other half: what an endpoint **actually
negotiated** with a client. `--aggregate DIR --observations FILE` joins
the two (#149), so a fleet rollup can say, per listening service, "the
library supports hybrid ML-KEM and the policy allows it, but a client
was handed X25519 anyway".

This document defines the record format, explains how records are
matched to hosts, and gives guidance for writing an adapter.

## Record format

Schema 1.1, published as JSON Schema in
[`schemas/endpoint-observation-1.1.schema.json`](schemas/endpoint-observation-1.1.schema.json).
Schema 1.0 ([`1.0`](schemas/endpoint-observation-1.0.schema.json)) is a
subset of it and still accepted.
A file is either:

- an **envelope** object, whose records inherit its version:

  ```json
  {
    "observation_schema_version": "1.1",
    "observations": [
      {
        "observed_at": "2026-10-13T11:00:00Z",
        "protocol": "tls",
        "fqdn": "web01.example.com",
        "port": 443,
        "negotiated_group": "X25519MLKEM768",
        "certificate_sha256": "…64 hex…",
        "source": {"category": "active-endpoint-scan", "name": "my-adapter", "version": "0.3"}
      }
    ]
  }
  ```

- or **JSON Lines**, one self-describing record per line, each with its
  own `observation_schema_version`.

| Key | Required | Meaning |
| --- | --- | --- |
| `observation_schema_version` | yes, unless inherited from an envelope | `MAJOR.MINOR`. This scanner reads `1.x`. |
| `observed_at` | yes | RFC 3339 date-time with an offset. |
| `protocol` | yes | `tls`, `ssh` (TCP); `quic`, `dtls`, `ikev2` (UDP); `none` (1.1, TCP): the service answered in clear text, not TLS or SSH. |
| `transport` | no | `tcp` / `udp`. If present it must agree with `protocol`. |
| `fqdn` | `fqdn` or `ip` | DNS name the tool connected to. |
| `ip` | `fqdn` or `ip` | IPv4 or IPv6 address the tool connected to. |
| `port` | yes | 1–65535. |
| `sni` | no | TLS `server_name` sent, when it differs from `fqdn` or only `ip` is known. |
| `negotiated_group` | no | TLS/QUIC/DTLS named group (IANA name, or codepoint such as `0x11EC`); SSH key exchange method; IKEv2 initial key exchange. Without it the record joins but is classed `unknown`. |
| `additional_key_exchanges` | no | IKEv2: RFC 9370 additional key exchanges (e.g. `mlkem768`). |
| `offered_groups` | no | Groups the endpoint accepted when probed. Informational. |
| `tls_version` | no | Negotiated TLS version. Informational. |
| `certificate_sha256` | no | SHA-256 of the leaf certificate DER. Secondary join key. |
| `certificate_public_key_algorithm` | no | 1.1. Leaf certificate public-key algorithm as the tool names it (`rsaEncryption`, `id-ecPublicKey`, `ML-DSA-65`). |
| `certificate_signature_algorithm` | no | 1.1. Algorithm the issuer signed the leaf certificate with (`sha256WithRSAEncryption`, `ecdsa-with-SHA256`). A certificate chain is quantum-safe only if this is. |
| `certificate_issuer`, `certificate_not_before`, `certificate_not_after` | no | 1.1. Issuer name, and validity as RFC 3339 date-times. |
| `host_key_algorithm` | no | 1.1. SSH: the server host key algorithm negotiated. |
| `cipher` | no | 1.1. The negotiated TLS cipher suite or SSH cipher. |
| `id` | no | The producer's own identifier, echoed in the output. |
| `source` | yes | `{category, name?, version?}`; see below. |
| `x-*` | no | Producer extensions, always allowed and ignored. |

`source.category` describes the kind of evidence, so consumers can weigh
it without the repository naming any product:

| Category | Kind of producer |
| --- | --- |
| `active-endpoint-scan` | A tool that connected to the endpoint and recorded the handshake. |
| `passive-network-sensor` | A sensor that observed handshakes on the wire. |
| `edge-or-proxy-log` | A CDN, load balancer or reverse proxy logging what it negotiated with the origin or client. |
| `client-telemetry` | Clients reporting the groups their connections used. |
| `manual` | Hand-entered or one-off `openssl s_client` style checks. |

Within major version 1, new minor versions only add optional keys: a
`1.2` record with a key this scanner doesn't know is accepted and the
key ignored. A `2.x` file is rejected.

Version 1.1 added the keys marked above and one `protocol` value, `none`.
A record that declares `1.0` may use neither; a reader that only knows
1.0 lists a `none` record under `observations.invalid` instead of
misclassifying it. A `none` record joins like any other (a listener on
the same TCP port), is counted under `observed: cleartext` in the rollup
and has no `capable` or `configured` verdict, since there is no
key exchange to judge. It is the record a cleartext endpoint leaves in
the fleet view.

## How records are matched

Each valid record is matched to at most one host report, trying the
strongest key first:

1. **`fqdn`** equals the report's `hostname` (case-insensitive, trailing dot ignored).
2. **`sni`** equals the report's `hostname`.
3. **`ip`** equals the address of a listener bound to a *specific*
   address in that host's `service_crypto_linkage`.
4. **Short name**: the first label of `fqdn` or `sni` equals the first
   label of the report's `hostname`.
5. **`certificate_sha256`** matches a certificate found on the host
   (`crypto_material` or `trust_store` certificates).

When a tier finds more than one host, the certificate fingerprint is used
to narrow it (basis `fqdn+certificate`, etc.). If that doesn't leave
exactly one, the record is `ambiguous` and lists the candidates; it is
never attributed to a guess.

On the matched host, the record is joined to a listener from
`--scan-services` with the same transport and port, bound to a wildcard
or specific address (a specific bind must be on the observed `ip`). A
listener in another network namespace still matches, with a note that it
is reachable only through port mapping. Loopback-only listeners never
match.

Each matched endpoint gets three labels, plus the deployment-gap `state`
derived from the first two by the same rules as the host's own
`pqc_deployment_gap` (#107), so an endpoint's state can't disagree with its
host's:

- **capable**: for TLS, QUIC and DTLS, the listener's crypto library
  version ships hybrid ML-KEM, or it is a Go binary whose default offers
  it. For SSH, the host's OpenSSH lists an ML-KEM key exchange. For IKEv2,
  the IPsec stack supports ML-KEM.
- **configured**: TLS uses the system crypto policy (`crypto_policy.pqc_enabled.tls_key_exchange`),
  falling back to the OpenSSL default groups, except for Go listeners,
  which ignore the system policy. SSH uses sshd's effective
  `KexAlgorithms` (`sshd.pqc_offered`), falling back to the policy's
  server setting. IKEv2 uses whether any configured connection offers ML-KEM.
  These are host defaults, not per-service settings.
- **observed**: `pure_pqc`, `hybrid`, `classical` or `unknown`, from
  `negotiated_group`.

The rollup counts endpoints per `{protocol, state, observed}`
(`observations.by_gap_state`). The combinations that need attention:
`deployed` but observed `classical` (a client, proxy or per-application
setting is holding it back) and `capable_not_configured` observed
`classical` (the configuration gap is live on the wire).

An observation made more than `--observations-max-age-days` (default 7)
before or after the matched host's report is flagged `stale`. It is still
joined, but a consumer should not treat it as current evidence.

The rollup format is documented under
[`--aggregate` observations join](json-output.md#--aggregate-observations-join).

## Producing records: `--observe`

`pqc-readiness --observe HOST:PORT[:PROTO]` (repeatable) is a reference
producer. It connects to the endpoints you list and writes an envelope of
1.1 records to stdout, or to `--output FILE`, then exits. `PROTO` is `tls`,
`ssh` or `auto` (the default: a server that speaks first with `SSH-` is
SSH, one that sends another banner is cleartext, anything else is tried as
TLS). IPv6 addresses go in brackets: `[2001:db8::1]:443`.

```bash
pqc-readiness --observe web.example.com:443 --observe 192.0.2.10:22 \
  --observe nas.example.com:8080 --output observations.json
pqc-readiness --aggregate reports/ --observations observations.json
```

What it records:

- **TLS** (`openssl s_client`): negotiated group, TLS version and cipher;
  the leaf certificate's public-key algorithm, **signature algorithm**,
  issuer, validity and SHA-256. It then connects once more with
  `-groups X25519`, to learn whether a classical-only client is still
  accepted: `offered_groups` lists what the endpoint accepted, and
  `x-classical-client-accepted` says it directly. An endpoint that refuses
  the classical-only client is the one a hybrid-or-nothing policy protects.
- **SSH** (`ssh -vv`, every authentication method off): the negotiated key
  exchange as `negotiated_group`, the host key algorithm and the cipher. No
  key is offered, no login is attempted, and the user name sent is the
  fixed string `pqc-probe`.
- **Cleartext**: a TLS handshake that fails with `wrong version number`
  or the like, or a banner sent on connect, gives `protocol: "none"`
  with `x-evidence` saying why. In practice this is often the most
  useful finding of a first run.

Safety model. This is the one mode in which the scanner sends anything:
it connects only to the endpoints you name, one at a time, with
`--observe-delay SECONDS` between them (default 1) and
`--observe-timeout SECONDS` per connection (default 10), at most 256 per
run. It sends only the handshake: no credentials, no payload, no HTTP
request. External commands run as fixed argument lists, never through a
shell, with proxy variables removed. A target that cannot be probed is
listed under the envelope's `x-failures` and on stderr, and the exit code
is 1; the other targets still produce records. Only probe endpoints you
are allowed to connect to.

Needs `openssl` for TLS and `ssh` for SSH on `PATH`. Parsers are tested
against captured OpenSSL 3.5 and 4.0 `s_client` output and OpenSSH 10.6
`ssh -vv` output; output of other releases is handled from their
documented format but not captured.

## Writing an adapter

Keep adapters for other tools outside this repository: they convert one
tool's output into records and nothing else. By category:

- **Active endpoint scanners:** emit one record per target and port, using
  the name you connected to as `fqdn`, the `server_name` you sent as
  `sni`, and the group the server selected as `negotiated_group`. If the
  tool enumerated accepted groups, put them in `offered_groups` too.
  Include the leaf certificate's SHA-256; it rescues matches when DNS
  names differ from hostnames.
- **Passive sensors and proxy logs:** use the server's address as `ip`,
  the SNI from the ClientHello as `sni`, and the timestamp of the
  handshake as `observed_at`.
- **SSH:** set `protocol: ssh` and the agreed key exchange method as
  `negotiated_group`.
- **IKEv2:** set the initial key exchange as `negotiated_group` and any
  RFC 9370 additional exchanges in `additional_key_exchanges`.

Validate output against the JSON Schema before handing it over;
`--aggregate` also lists any record it rejects, with the reason, under
`observations.invalid`.

## Limitations

- Reports carry no list of the host's interface addresses, so an
  `ip`-only record matches only a listener bound to that specific
  address. Most services bind the wildcard, so include `fqdn` or `sni`,
  or the certificate fingerprint, whenever you have them.
- For TLS, QUIC, DTLS and IKEv2, "configured" reflects host-wide
  defaults: per-service settings such as an `httpd`
  `SSLOpenSSLConfCmd Groups` line are not read. SSH is the exception: it
  uses sshd's effective `KexAlgorithms` (#105).
- The join reads `service_crypto_linkage`, so hosts need
  `--scan-services`. Without it, records match the host
  (`no_service_scan`) but not a listener.
