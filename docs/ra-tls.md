# Remote Attestation TLS (RA-TLS)

RA-TLS v2 appraises a peer after the TLS 1.3 handshake and before the client sends
protected application traffic. During the handshake, TLS authenticates possession
of the certificate key under the client's TLS policy. The subsequent evidence
exchange lets the client decide whether to trust the enclave that holds that key.
A successfully established TLS session alone gives no attestation verdict.

## Certificate trust chain

The enclave generates ECDSA P-256 leaf keys and signs the leaves with its
intermediary CA. The serving key has a 24-hour lifetime and can survive a
certificate re-mint that updates extension values. The enclave-wide and per-app
leaves carry identity and configuration extensions. The quote is obtained through
the evidence endpoint after the handshake. The verifier rejects retired quote
OIDs in the leaf.

[Certificate generation](../enclave/src/ratls/attestation.rs)

## Client verification

1. Connect using the expected SNI and TLS policy. Record the actual peer leaf and
   derive its SubjectPublicKeyInfo (SPKI).
2. On that TLS connection, send `POST /__privasys/attest` with protocol version
   2, the selected mode and the base64url SHA-256 of that leaf's DER SPKI.
   In challenge mode, also send a fresh 32-byte context.
3. Check the response's version, mode and freshness. Appraise the quote's
   signature chain, platform TCB, TEE type and measurement against the configured
   policy. Recompute the quote's report data using the SPKI from the actual
   connection and the mode-specific inputs. Check any required certificate
   claims and dependency commitments.
4. If the response requires client evidence, complete that exchange on the same
   connection. Use the connection for protected requests only after the
   required checks succeed.

The enclave serves evidence for the leaf actually presented on the RA-TLS
connection. The public gateway-terminated leg refuses the evidence endpoint.

Every attestation-server response must report a TCB status. The acceptable
status array adds exceptions to the secure floor (`UpToDate` and
`SWHardeningNeeded`). An empty array permits only that floor. Missing or
empty reports and `Revoked` fail appraisal.

[Egress verifier](../crates/enclave-os-egress/src/client.rs) ·
[Server dispatch](../enclave/src/ratls/server.rs)

## Challenge mode and deterministic mode

Both modes bind the evidence to the leaf key. Challenge mode also binds it to
the TLS connection.

| Mode | Inputs used in the report-data binding | Freshness |
| --- | --- | --- |
| Challenge | The client context and a TLS exporter value derived on that connection with the supplied context | The client generates a new context for the exchange and checks the evidence with its locally derived exporter value. |
| Deterministic | The evidence's `quote_time` | The server can cache a quote per leaf key. The verifier checks time against its freshness policy and uses TLS to prove live possession of the bound key. |

The protocol source defines the exporter labels, report-data derivation and time
checks. Use the mode required by the relying party's policy. If the policy
requires a connection-bound quote, use challenge mode.

[Evidence protocol and bindings](../common/src/attest.rs)

## X.509 OID extensions

The enclave-wide leaf can carry a configuration Merkle root, the node trust
extensions and module extensions. The node trust extensions are the attestation
servers hash and each module's `node_trust_oids`, such as the egress CA bundle
digest. The SNI-selected per-app leaf can carry its own configuration Merkle
root, code digest, key source, configuration hash, application ID, attested
dependency set and app extensions. An attested endpoint leaf also carries its
endpoint identity and the node trust extensions, read when the leaf is built. For app appraisal,
verify the quote against the per-app leaf selected during TLS and check that
leaf's required claims under the app's policy.

These extensions describe configuration and identity under the measured
implementation. A verifier must check the claims it depends on against expected
values after establishing the key's attested binding.

[OID registry](../common/src/oids.rs) ·
[Auditable configuration](auditable-config.md)

## Mutual RA-TLS

When a presented client certificate claims a fleet identity, the evidence
response requires a second leg and supplies a fresh client context. After
appraising the server, the client sends its own quote with `mode: "present"` on
the same TLS connection. The quote binds the client certificate key, the
server-issued context and the client-direction TLS exporter.

The server checks the pending context, quote freshness and report-data binding
before attaching the peer evidence to that connection. A TEE-aware consumer
such as Vault then appraises the evidence against its own policy before
authorizing protected operations. A TLS client certificate that proves key
possession without claiming enclave identity does not establish a TEE principal.

[Evidence handler](../enclave/src/ratls/server.rs) ·
[Vault TEE policy](../crates/enclave-os-vault/src/policy.rs)

[Protocol reference](https://github.com/Privasys/ra-tls-clients/blob/main/docs/ratls-v2.md) ·
[OID reference](https://github.com/Privasys/ra-tls-clients/blob/main/docs/oids.md)
