// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Remote attestation server verification.
//!
//! Sends raw attestation quotes to one or more attestation servers for
//! cryptographic verification (signature chain, TCB status, platform
//! identity).  Both the vault module (server-side mutual RA-TLS) and the
//! egress client (client-side RA-TLS) use this module to ensure that
//! remote quotes are genuine and not forged by a malicious host.
//!
//! The Privasys attestation server is TEE-agnostic: it supports Intel SGX,
//! Intel TDX, AMD SEV-SNP, NVIDIA Confidential Computing, and ARM CCA
//! attestation evidence.  The same `verify_quote` API works regardless of
//! the underlying hardware.
//!
//! ## Protocol
//!
//! Each attestation server exposes a JSON endpoint:
//!
//! **Request** — `POST` with `Content-Type: application/json`:
//!
//! ```json
//! {
//!   "certificate": "<base64 peer leaf DER>",
//!   "quote": "<base64 detached quote>",
//!   "binding": "<base64 report-data preimage suffix>"
//! }
//! ```
//!
//! **Response** — `200 OK` with JSON body:
//!
//! ```json
//! {
//!   "success": true,
//!   "status": "OK",
//!   "teeType": "SGX",
//!   "quoteSha256": "<lowercase SHA-256 of the raw quote>",
//!   "mrenclave": "aabbccdd...",
//!   "mrsigner": "11223344...",
//!   "tcbStatus": "UpToDate"
//! }
//! ```
//!
//! When `success` is `false`, the `error` field contains the reason.
//!
//! ## Multi-server verification
//!
//! Callers can specify multiple attestation server URLs.  The quote is
//! sent to **every** server, and **all** must return `{ "success": true }`.
//! This supports multi-party trust: the enclave operator and the secret
//! owner can each run their own verification infrastructure.
//!
//! ## Configuration
//!
//! Attestation server URLs and bearer tokens are managed centrally by
//! the enclave core (see [`enclave_os_common::attestation_servers`]).
//! The URL list is hashed into the config Merkle tree and exposed via
//! a dedicated X.509 OID (`1.3.6.1.4.1.65230.2.7`), making the
//! configuration auditable by remote verifiers.  Other modules (e.g. the
//! vault) access the configured servers via
//! [`enclave_os_common::attestation_servers::server_urls()`].

use std::string::String;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use serde::Deserialize;

use crate::attest::{evidence_binding, Evidence};
use crate::client;
use crate::root_store;

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

/// Mock attestation quote prefix (used in development / test builds).
/// Only available when the `mock` feature is enabled.
#[cfg(feature = "mock")]
const MOCK_PREFIX: &[u8] = b"MOCK_QUOTE:";

// ---------------------------------------------------------------------------
//  Response type
// ---------------------------------------------------------------------------

/// JSON response returned by an attestation verification server.
#[derive(Debug, Clone, Deserialize)]
pub struct VerifyResponse {
    /// Whether the quote passed full attestation verification.
    pub success: bool,

    /// Verification status string (e.g. `"OK"`, `"TCB_OUT_OF_DATE"`).
    #[serde(default)]
    pub status: String,

    /// Detected TEE type (`"SGX"`, `"TDX"`, `"SEV-SNP"`, etc.).
    #[serde(default, rename = "teeType")]
    pub tee_type: String,

    /// SHA-256 of the exact submitted quote, encoded as lowercase hex.
    #[serde(rename = "quoteSha256")]
    pub quote_sha256: String,

    /// Hex-encoded MRENCLAVE (SGX) extracted by the server.
    #[serde(default)]
    pub mrenclave: String,

    /// Hex-encoded MRSIGNER (SGX) extracted by the server.
    #[serde(default)]
    pub mrsigner: String,

    /// Intel platform TCB status derived by the server from PCS collateral
    /// (e.g. `"UpToDate"`, `"SWHardeningNeeded"`,
    /// `"ConfigurationAndSWHardeningNeeded"`, `"Revoked"`). Required in the
    /// current response; an empty report cannot pass TCB appraisal.
    #[serde(rename = "tcbStatus")]
    pub tcb_status: String,

    /// Error description when `success` is `false`.
    #[serde(default)]
    pub error: String,
}

// ---------------------------------------------------------------------------
//  Public API
// ---------------------------------------------------------------------------

impl VerifyResponse {
    fn accepts(&self, identity: &enclave_os_common::quote::QuoteIdentity, digest: &str) -> bool {
        use enclave_os_common::quote::TeeType;
        self.success
            && self.quote_sha256 == digest
            && match identity.tee {
                TeeType::Sgx => {
                    self.tee_type == "SGX"
                        && self.mrenclave == identity.measurement
                        && identity.mrsigner.as_ref() == Some(&self.mrsigner)
                }
                TeeType::Tdx => self.tee_type == "TDX",
            }
    }
}

/// Require a reported Intel platform TCB status under the explicit current
/// policy. The secure floor always passes; other statuses must be listed.
/// Missing status and Revoked are never accepted.
pub fn tcb_status_acceptable(status: &str, acceptable: &[String]) -> bool {
    if status.is_empty() || status == "Revoked" {
        return false;
    }
    status == "UpToDate"
        || status == "SWHardeningNeeded"
        || acceptable.iter().any(|candidate| candidate == status)
}

fn appraisal_body(peer_der: &[u8], evidence: &Evidence) -> Result<String, String> {
    if peer_der.is_empty() || evidence.quote.is_empty() {
        return Err("attestation requires a peer leaf and detached quote".into());
    }
    let binding = evidence_binding(evidence)?;
    Ok(format!(
        r#"{{"certificate":"{}","quote":"{}","binding":"{}"}}"#,
        STANDARD.encode(peer_der),
        STANDARD.encode(&evidence.quote),
        STANDARD.encode(binding),
    ))
}

/// Appraise the peer leaf and detached evidence verified on this TLS connection.
///
/// Send the leaf DER, quote and report-data binding as standard Base64 JSON.
/// Every server must affirm the exact submitted quote and its TEE identity.
///
/// The attestation server is TEE-agnostic — it auto-detects the quote
/// format (SGX, TDX, SEV-SNP, etc.) and performs the appropriate
/// cryptographic verification (signature chain, TCB status, platform
/// identity).
///
/// # Returns
///
/// * `Ok(())` when:
///   - `attestation_servers` is empty (verification skipped), or
///   - `evidence.quote` starts with `MOCK_QUOTE:` (only with `mock` feature), or
///   - every server confirmed the quote.
///
/// * `Err(String)` when:
///   - the egress root CA store is not initialised,
///   - any attestation server is unreachable, or
///   - any server returns `success: false`.
///
/// # Example
///
/// ```rust,ignore
/// use enclave_os_egress::attestation;
///
/// // Use the globally configured attestation servers
/// let servers = enclave_os_common::attestation_servers::server_urls();
/// attestation::verify_quote(&peer_der, &peer_evidence, &servers, Some(&pool))?;
/// ```
pub fn verify_quote(
    peer_der: &[u8],
    evidence: &Evidence,
    attestation_servers: &[String],
    pool: Option<&std::sync::Arc<enclave_os_common::allocation::AllocationPoolV1>>,
) -> Result<(), String> {
    verify_quote_statuses(peer_der, evidence, attestation_servers, pool).map(|_| ())
}

/// Like [`verify_quote`], but returns each server's full [`VerifyResponse`]
/// so the caller can apply policy to reported fields beyond pass/fail — in
/// particular the Intel `tcbStatus` (the vault enforces an acceptable-TCB
/// set per attestation profile). Returns an empty vec when verification was
/// skipped (no servers configured, or a mock quote in dev/test builds).
pub fn verify_quote_statuses(
    peer_der: &[u8],
    evidence: &Evidence,
    attestation_servers: &[String],
    pool: Option<&std::sync::Arc<enclave_os_common::allocation::AllocationPoolV1>>,
) -> Result<Vec<VerifyResponse>, String> {
    let quote = evidence.quote.as_slice();
    #[cfg(feature = "sgx-sim-attestation")]
    if quote.starts_with(enclave_os_common::quote::SGX_SIM_REPORT_PREFIX) {
        enclave_os_common::quote::parse_sgx_sim_report(quote)?;
        return if attestation_servers.is_empty() {
            Ok(Vec::new())
        } else {
            Err("SGX simulation evidence cannot be sent to a hardware appraisal service".into())
        };
    }
    // Nothing to verify when no servers are configured.
    if attestation_servers.is_empty() {
        return Ok(Vec::new());
    }

    // Mock quotes are used in dev/test — skip verification.
    #[cfg(feature = "mock")]
    if quote.starts_with(MOCK_PREFIX) {
        return Ok(Vec::new());
    }

    let store = root_store().ok_or_else(|| {
        "attestation verification requires the egress CA bundle \
         (EgressModule must be initialised before vault verification)"
            .to_string()
    })?;

    let identity = enclave_os_common::quote::parse_quote(quote)?;
    let digest = ring::digest::digest(&ring::digest::SHA256, quote);
    let quote_sha256 = enclave_os_common::quote::hex_encode(digest.as_ref());

    let body = appraisal_body(peer_der, evidence)?;

    let mut responses = Vec::with_capacity(attestation_servers.len());
    for server_url in attestation_servers {
        // Look up an optional bearer token from core attestation server config.
        let token = enclave_os_common::attestation_servers::token_for(server_url);
        let auth_header = token.as_deref().map(|t| {
            // Allocate the full header value; the client sends it verbatim.
            format!("Bearer {}", t)
        });

        let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        if let Some(auth) = auth_header.as_deref() {
            headers.push(("Authorization".to_string(), auth.to_string()));
        }

        let resp = client::BoundedHttpsRequest::new(
            "POST",
            server_url,
            headers.to_vec(),
            Some(body.as_bytes().to_vec()),
        )
        .and_then(|request| {
            client::https_fetch_interruptible(
                &mut client::GlobalOcallNetIo,
                &request,
                store,
                None,
                pool,
            )
        })
        .map_err(|e| format!("attestation server request to {} failed: {}", server_url, e))?;

        let result: VerifyResponse = serde_json::from_slice(&resp.body).map_err(|e| {
            format!(
                "invalid JSON response from attestation server {} (HTTP {}): {}",
                server_url, resp.status, e
            )
        })?;

        if resp.status != 200 || !result.accepts(&identity, &quote_sha256) {
            return Err(format!(
                "attestation verification failed at {} (HTTP {}): {} — {}",
                server_url, resp.status, result.status, result.error
            ));
        }
        responses.push(result);
    }

    Ok(responses)
}

#[cfg(all(test, feature = "sgx-sim-attestation"))]
mod simulation_tests {
    use super::{appraisal_body, verify_quote, Evidence, VerifyResponse, STANDARD};
    use crate::attest::AttestationMode;
    use base64::Engine;
    use enclave_os_common::quote::SGX_SIM_REPORT_PREFIX;

    #[test]
    fn typed_simulation_evidence_stays_local() {
        use enclave_os_common::quote::{parse_quote, SGX_QUOTE_MIN_SIZE};
        let mut quote = vec![0; SGX_QUOTE_MIN_SIZE];
        quote[0] = 3;
        let identity = parse_quote(&quote).unwrap();
        let digest = "11".repeat(32);
        let answer = serde_json::json!({
            "success": true, "teeType": "SGX", "quoteSha256": digest,
            "mrenclave": identity.measurement, "mrsigner": identity.mrsigner,
            "tcbStatus": "UpToDate"
        });
        let accepts = |value| {
            serde_json::from_value::<VerifyResponse>(value)
                .is_ok_and(|reply| reply.accepts(&identity, &digest))
        };
        assert!(accepts(answer.clone()));
        let mut refused = answer.clone();
        refused["success"] = serde_json::json!(false);
        assert!(!accepts(refused));
        for field in ["quoteSha256", "teeType", "mrenclave", "mrsigner", "success"] {
            let mut changed = answer.clone();
            changed[field] = serde_json::json!("22".repeat(32));
            assert!(!accepts(changed.clone()));
            changed.as_object_mut().unwrap().remove(field);
            assert!(!accepts(changed));
        }

        let leaf = [0xfb, 0xff];
        let mut evidence = Evidence {
            mode: AttestationMode::Challenge,
            tee: "sgx".into(),
            quote,
            gpu_evidence: None,
            quote_time: String::new(),
            context: Some([7; 32]),
            hctx: Some([9; 32]),
        };
        let body = appraisal_body(&leaf, &evidence).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({
                "certificate": "+/8=",
                "quote": STANDARD.encode(&evidence.quote),
                "binding": STANDARD.encode([[7u8; 32], [9; 32]].concat()),
            })
        );
        assert!(appraisal_body(&[], &evidence).is_err());
        evidence.hctx = None;
        assert!(appraisal_body(&leaf, &evidence).is_err());
        evidence.hctx = Some([9; 32]);
        evidence.quote = SGX_SIM_REPORT_PREFIX.to_vec();
        evidence.quote.extend_from_slice(&[7; 32]);
        evidence.quote.extend_from_slice(&[9; 64]);
        assert!(verify_quote(&leaf, &evidence, &[], None).is_ok());
        let urls = ["https://appraiser.invalid".into()];
        assert!(verify_quote(&leaf, &evidence, &urls, None)
            .unwrap_err()
            .contains("cannot be sent"));
    }
}
