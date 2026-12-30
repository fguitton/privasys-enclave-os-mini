// Copyright (c) Florian Guitton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Bounded full-response HTTPS over an explicitly injected network capability.

use std::io::{Read, Write};
use std::string::String;
use std::sync::Arc;
use std::vec::Vec;
use std::{error::Error, fmt};

use enclave_os_common::ocall;
use ring::digest::{digest, SHA256};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use zeroize::{Zeroize, Zeroizing};

use super::{build_client_config, exchange, RaTlsPolicy};

mod resource;
pub use resource::{
    https_fetch_resource_authorized_interruptible_detailed, HttpsBodyLimitsV1,
    ResourceBoundHttpsRequest,
};

// One admitted plaintext turn and its bounded ciphertext scratch. Both stay
// below the existing 1 MiB execution RPC payload ceiling (including framing).
const TLS_PLAINTEXT_WINDOW: usize = 256 * 1024;
const TLS_OUTPUT_WINDOW: usize = TLS_PLAINTEXT_WINDOW + 4096;
// NetSend adds its fd field inside the unchanged framed payload limit.
const _: () =
    assert!(TLS_OUTPUT_WINDOW + 4 <= enclave_os_common::rpc::MAX_HONEST_RPC_PAYLOAD_BYTES);

type ParsedHttpResponse = (u16, Vec<(String, String)>, Vec<u8>, Vec<u8>);

/// Maximum HTTP response body size (2 MiB).
pub const MAX_RESPONSE_BODY: usize = 2 * 1024 * 1024;

/// Maximum exact response header section, including status line and CRLFs.
pub const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

/// Maximum parsed response-header count.
pub const MAX_RESPONSE_HEADERS: usize = 128;

/// Maximum request body accepted by the injected full-response client.
pub const MAX_REQUEST_BODY: usize = 2 * 1024 * 1024;

/// Maximum caller-supplied HTTP headers accepted by the injected client.
pub const MAX_REQUEST_HEADERS: usize = 64;

/// Maximum combined caller-supplied header bytes.
pub const MAX_REQUEST_HEADER_BYTES: usize = 16 * 1024;

/// Maximum number of certificates retained from one authenticated peer.
pub const MAX_TLS_PEER_CERTIFICATES: usize = 16;

/// Maximum DER length of one retained peer certificate.
pub const MAX_TLS_PEER_CERTIFICATE_BYTES: usize = 64 * 1024;

/// Maximum aggregate DER length of one retained peer chain.
pub const MAX_TLS_PEER_CHAIN_BYTES: usize = 256 * 1024;

/// Stable failure phase for finality-gated callers. Protocol logic branches
/// on this closed enum rather than diagnostic strings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpsFetchFailurePhase {
    RequestRejectedBeforeDispatch,
    ConnectBeforeDispatch,
    TlsBeforeDispatch,
    PeerVerificationBeforeDispatch,
    AmbiguousAfterDispatch,
    InvalidResponseAfterDispatch,
}

/// Structured HTTPS failure retaining whether request bytes may have reached
/// the authenticated peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpsFetchError {
    pub phase: HttpsFetchFailurePhase,
    tls_evidence: Option<Box<DispatchedTlsEvidence>>,
    detail: String,
}

/// Keep the certificate commitment and its exact chain together. Allocating
/// this only after dispatch keeps the common Result return value small.
#[derive(Clone, Debug, Eq, PartialEq)]
struct DispatchedTlsEvidence {
    peer: TlsPeerCertificateEvidence,
    chain: TlsPeerCertificateChain,
}

impl HttpsFetchError {
    fn new(phase: HttpsFetchFailurePhase, detail: impl Into<String>) -> Self {
        Self {
            phase,
            tls_evidence: None,
            detail: detail.into(),
        }
    }

    fn after_dispatch(
        phase: HttpsFetchFailurePhase,
        tls_peer: TlsPeerCertificateEvidence,
        tls_peer_chain: &TlsPeerCertificateChain,
        detail: impl Into<String>,
    ) -> Self {
        debug_assert!(matches!(
            phase,
            HttpsFetchFailurePhase::AmbiguousAfterDispatch
                | HttpsFetchFailurePhase::InvalidResponseAfterDispatch
        ));
        Self {
            phase,
            tls_evidence: Some(Box::new(DispatchedTlsEvidence {
                peer: tls_peer,
                chain: tls_peer_chain.clone(),
            })),
            detail: detail.into(),
        }
    }

    #[must_use]
    pub const fn request_may_have_been_dispatched(&self) -> bool {
        matches!(
            self.phase,
            HttpsFetchFailurePhase::AmbiguousAfterDispatch
                | HttpsFetchFailurePhase::InvalidResponseAfterDispatch
        )
    }

    #[must_use]
    pub const fn tls_peer(&self) -> Option<TlsPeerCertificateEvidence> {
        match &self.tls_evidence {
            Some(evidence) => Some(evidence.peer),
            None => None,
        }
    }

    /// Return the exact bounded DER sequence observed after TLS validation.
    #[must_use]
    pub fn tls_peer_chain(&self) -> Option<&TlsPeerCertificateChain> {
        self.tls_evidence.as_ref().map(|evidence| &evidence.chain)
    }
}

impl fmt::Display for HttpsFetchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl Error for HttpsFetchError {}

/// A parsed HTTP response with status code, headers, and body.
#[derive(Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// Exact received HTTP/1.1 status/header section including its terminal
    /// CRLFCRLF.
    pub raw_header_section: Vec<u8>,
    pub tls_peer: TlsPeerCertificateEvidence,
    /// Exact bounded DER sequence validated on this connection.
    pub tls_peer_chain: TlsPeerCertificateChain,
    pub body: Vec<u8>,
}

/// Exact certificate evidence observed on the authenticated TLS connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsPeerCertificateEvidence {
    pub leaf_sha256: [u8; 32],
    pub chain_sha256: [u8; 32],
    pub certificate_count: u16,
    pub chain_bytes: u64,
}

/// Exact peer certificate sequence observed by rustls, leaf first.
///
/// The bytes are evidence material rather than an authority. Debug output is
/// deliberately redacted so a future private-PKI profile does not leak names
/// or organisation metadata through diagnostics.
#[derive(Clone, Eq, PartialEq)]
pub struct TlsPeerCertificateChain {
    certificates_der: Vec<Vec<u8>>,
}

impl TlsPeerCertificateChain {
    #[must_use]
    pub fn certificates_der(&self) -> &[Vec<u8>] {
        &self.certificates_der
    }

    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.certificates_der.iter().map(Vec::len).sum()
    }
}

impl fmt::Debug for TlsPeerCertificateChain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsPeerCertificateChain")
            .field("certificate_count", &self.certificates_der.len())
            .field("chain_bytes", &self.total_bytes())
            .field("certificates_der", &"<protected>")
            .finish()
    }
}

/// Explicit network capability injected by a role-owning composition.
///
/// The trait has no global lookup and intentionally mirrors only the bounded
/// TCP operations required by the HTTPS client. Implementations are expected
/// to make every call fence-aware and interruptible.
pub trait InterruptibleBlockingNetIo {
    /// Authorize the next plaintext body range after the prior range has
    /// drained. Headers, handshakes and bodyless requests consume no range.
    /// # Errors
    /// A refusal stops this connection before TLS takes the next bytes.
    fn admit_body_window(&mut self, offset: usize, length: usize) -> Result<(), i32>;
    fn tcp_connect(&mut self, host: &str, port: u16) -> Result<i32, i32>;
    fn send(&mut self, fd: i32, bytes: &[u8]) -> Result<usize, i32>;
    fn recv(&mut self, fd: i32, out: &mut [u8]) -> Result<usize, i32>;
    fn close(&mut self, fd: i32);
}

/// Validated, owned HTTPS request for the injected-I/O path.
#[derive(Clone, Eq, PartialEq)]
pub struct BoundedHttpsRequest {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
}

impl fmt::Debug for BoundedHttpsRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundedHttpsRequest")
            .field("method", &self.method)
            .field("url", &"<protected>")
            .field("header_count", &self.headers.len())
            .field("headers", &"<protected>")
            .field("body", &"<protected>")
            .finish()
    }
}

impl Drop for BoundedHttpsRequest {
    fn drop(&mut self) {
        self.method.zeroize();
        self.url.zeroize();
        for (name, value) in &mut self.headers {
            name.zeroize();
            value.zeroize();
        }
        self.headers.clear();
        if let Some(body) = self.body.as_mut() {
            body.zeroize();
        }
        self.body = None;
    }
}

impl BoundedHttpsRequest {
    /// Validate and own one bounded HTTPS request.
    pub fn new(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Result<Self, String> {
        let method = method.into();
        let url = url.into();
        validate_method(&method)?;
        parse_url(&url)?;
        if headers.len() > MAX_REQUEST_HEADERS {
            return Err("too many HTTP request headers".into());
        }
        let header_bytes = headers.iter().try_fold(0usize, |total, (name, value)| {
            if name.is_empty()
                || name
                    .bytes()
                    .any(|byte| !byte.is_ascii_graphic() || byte == b':')
                || value.contains('\r')
                || value.contains('\n')
            {
                return None;
            }
            total
                .checked_add(name.len())?
                .checked_add(value.len())?
                .checked_add(4)
        });
        if header_bytes.is_none_or(|length| length > MAX_REQUEST_HEADER_BYTES) {
            return Err("invalid or oversized HTTP request headers".into());
        }
        if body
            .as_ref()
            .is_some_and(|bytes| bytes.len() > MAX_REQUEST_BODY)
        {
            return Err("HTTP request body exceeds bound".into());
        }
        Ok(Self {
            method,
            url,
            headers,
            body,
        })
    }
}

/// Network I/O using the process-global OCALL vtable.
pub struct GlobalOcallNetIo;

impl InterruptibleBlockingNetIo for GlobalOcallNetIo {
    fn admit_body_window(&mut self, _: usize, _: usize) -> Result<(), i32> {
        Ok(())
    }

    fn tcp_connect(&mut self, host: &str, port: u16) -> Result<i32, i32> {
        ocall::net_tcp_connect(host, port)
    }

    fn send(&mut self, fd: i32, bytes: &[u8]) -> Result<usize, i32> {
        ocall::net_send(fd, bytes)
    }

    fn recv(&mut self, fd: i32, out: &mut [u8]) -> Result<usize, i32> {
        ocall::net_recv(fd, out)
    }

    fn close(&mut self, fd: i32) {
        ocall::net_close(fd);
    }
}

/// Perform a bounded HTTPS request using only caller-injected network I/O.
/// `pool` is the caller's original allocation origin, independent of request
/// limits. `None` is the explicit untrusted/native capability; a selected
/// trusted allocator build refuses it before configuration or network work.
pub fn https_fetch_interruptible(
    io: &mut dyn InterruptibleBlockingNetIo,
    request: &BoundedHttpsRequest,
    root_store: &RootCertStore,
    ratls: Option<&RaTlsPolicy>,

    pool: Option<&std::sync::Arc<enclave_os_common::allocation::AllocationPoolV1>>,
) -> Result<HttpResponse, String> {
    https_fetch_interruptible_detailed(io, request, root_store, ratls, pool)
        .map_err(|error| error.to_string())
}

/// Perform a bounded HTTPS request while retaining whether failure was
/// definitely before dispatch or ambiguous after request transmission.
pub fn https_fetch_interruptible_detailed(
    io: &mut dyn InterruptibleBlockingNetIo,
    request: &BoundedHttpsRequest,
    root_store: &RootCertStore,
    ratls: Option<&RaTlsPolicy>,

    pool: Option<&std::sync::Arc<enclave_os_common::allocation::AllocationPoolV1>>,
) -> Result<HttpResponse, HttpsFetchError> {
    https_fetch_authorized_interruptible_detailed(
        io,
        request,
        root_store,
        ratls,
        &mut |_| Ok(()),
        pool,
    )
}

/// Perform the normal TLS/optional RA-TLS handshake, then require the caller's
/// authorization of its exact bounded certificate chain before writing any HTTP
/// header or body. A rejected authorization closes the connection and reports
/// `PeerVerificationBeforeDispatch`; it cannot be mistaken for an uncertain send.
///
/// The callback may enforce committed certificate time and current private
/// authority. It runs once per connection, not once per body chunk. Callers must
/// still inject fence-aware, interruptible I/O to stop an authority retired during
/// a send, and validate currentness before accepting the returned observation.
pub fn https_fetch_authorized_interruptible_detailed(
    io: &mut dyn InterruptibleBlockingNetIo,
    request: &BoundedHttpsRequest,
    root_store: &RootCertStore,
    ratls: Option<&RaTlsPolicy>,
    authorize_peer: &mut dyn FnMut(&TlsPeerCertificateChain) -> Result<(), String>,

    pool: Option<&std::sync::Arc<enclave_os_common::allocation::AllocationPoolV1>>,
) -> Result<HttpResponse, HttpsFetchError> {
    fetch_authorized(
        io,
        RequestInput {
            metadata: request,
            body: request.body.as_deref(),
            response_limit: MAX_RESPONSE_BODY,
            pool,
        },
        root_store,
        ratls,
        authorize_peer,
    )
}

struct RequestInput<'a> {
    metadata: &'a BoundedHttpsRequest,
    body: Option<&'a [u8]>,
    response_limit: usize,
    pool: Option<&'a Arc<enclave_os_common::allocation::AllocationPoolV1>>,
}
struct WireRequest<'a> {
    head: Zeroizing<Vec<u8>>,
    body: &'a [u8],
    response_limit: usize,
    pool: Option<&'a Arc<enclave_os_common::allocation::AllocationPoolV1>>,
}
fn fetch_authorized(
    io: &mut dyn InterruptibleBlockingNetIo,
    input: RequestInput<'_>,
    root_store: &RootCertStore,
    ratls: Option<&RaTlsPolicy>,
    authorize_peer: &mut dyn FnMut(&TlsPeerCertificateChain) -> Result<(), String>,
) -> Result<HttpResponse, HttpsFetchError> {
    let request = input.metadata;
    let (host, port, path) = parse_url(&request.url).map_err(|error| {
        HttpsFetchError::new(HttpsFetchFailurePhase::RequestRejectedBeforeDispatch, error)
    })?;
    let mut request_head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        request.method, path, host
    );
    for (key, value) in &request.headers {
        request_head.push_str(&format!("{}: {}\r\n", key, value));
    }
    if let Some(body) = input.body {
        if !request
            .headers
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case("content-length"))
        {
            request_head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
    }
    request_head.push_str("\r\n");

    let request_bytes = WireRequest {
        head: Zeroizing::new(request_head.into_bytes()),
        body: input.body.unwrap_or_default(),
        response_limit: input.response_limit,
        pool: input.pool,
    };
    https_request_inner(
        io,
        &host,
        port,
        &request_bytes,
        root_store,
        ratls,
        authorize_peer,
    )
}

fn https_request_inner(
    io: &mut dyn InterruptibleBlockingNetIo,
    host: &str,
    port: u16,
    request: &WireRequest<'_>,
    root_store: &RootCertStore,
    ratls: Option<&RaTlsPolicy>,
    authorize_peer: &mut dyn FnMut(&TlsPeerCertificateChain) -> Result<(), String>,
) -> Result<HttpResponse, HttpsFetchError> {
    #[cfg(target_vendor = "teaclave")]
    if request.pool.is_none() {
        return Err(HttpsFetchError::new(
            HttpsFetchFailurePhase::RequestRejectedBeforeDispatch,
            "trusted HTTPS requires the original allocation pool",
        ));
    }
    let tls_config =
        build_client_config(host, root_store, ratls, request.pool).map_err(|error| {
            HttpsFetchError::new(
                HttpsFetchFailurePhase::RequestRejectedBeforeDispatch,
                error.to_string(),
            )
        })?;
    let fd = io.tcp_connect(host, port).map_err(|error| {
        HttpsFetchError::new(
            HttpsFetchFailurePhase::ConnectBeforeDispatch,
            format!("TCP connect failed: {error}"),
        )
    })?;
    let result = https_request_connected(
        io,
        fd,
        host,
        request,
        TlsSetup {
            config: tls_config,
            pool: request.pool,
            ratls,
        },
        authorize_peer,
    );
    io.close(fd);
    result
}

struct TlsSetup<'a> {
    config: super::RetainedClientConfig,
    pool: Option<&'a Arc<enclave_os_common::allocation::AllocationPoolV1>>,
    ratls: Option<&'a RaTlsPolicy>,
}
fn start_connection(
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    pool: Option<&std::sync::Arc<enclave_os_common::allocation::AllocationPoolV1>>,
) -> Result<ClientConnection, HttpsFetchError> {
    #[cfg(target_vendor = "teaclave")]
    {
        use enclave_os_common::allocation::LoanAllocator;
        let pool = pool.ok_or_else(|| {
            HttpsFetchError::new(
                HttpsFetchFailurePhase::TlsBeforeDispatch,
                "trusted HTTPS requires the original allocation pool",
            )
        })?;
        let allocator = LoanAllocator::from_pool_unpublished(pool).map_err(|_| {
            HttpsFetchError::new(
                HttpsFetchFailurePhase::TlsBeforeDispatch,
                "HTTPS TLS origin allocation refused",
            )
        })?;
        let connection =
            enclave_os_common::tls_hybrid_kx::with_handshake_budget(Some(pool), || {
                ClientConnection::new_with_allocator(
                    config,
                    server_name,
                    allocator.owned_allocator(),
                )
            })
            .map_err(|error| {
                HttpsFetchError::new(
                    HttpsFetchFailurePhase::TlsBeforeDispatch,
                    format!("TLS init failed: {error}"),
                )
            })?;
        allocator.activate_release_notification();
        Ok(connection)
    }
    #[cfg(not(target_vendor = "teaclave"))]
    {
        enclave_os_common::tls_hybrid_kx::with_handshake_budget(pool, || {
            ClientConnection::new(config, server_name)
        })
        .map_err(|error| {
            HttpsFetchError::new(
                HttpsFetchFailurePhase::TlsBeforeDispatch,
                format!("TLS init failed: {error}"),
            )
        })
    }
}

fn https_request_connected(
    io: &mut dyn InterruptibleBlockingNetIo,
    fd: i32,
    host: &str,
    request: &WireRequest<'_>,
    setup: TlsSetup<'_>,
    authorize_peer: &mut dyn FnMut(&TlsPeerCertificateChain) -> Result<(), String>,
) -> Result<HttpResponse, HttpsFetchError> {
    let server_name = setup.config.server_name(host).map_err(|error| {
        HttpsFetchError::new(
            HttpsFetchFailurePhase::RequestRejectedBeforeDispatch,
            match error {
                super::config::NameError::Allocation => "TLS config allocation refused",
                super::config::NameError::Invalid => "invalid server name",
            },
        )
    })?;
    let mut tls_conn = start_connection(setup.config.config(), server_name, setup.pool)?;
    setup.config.publish();

    tls_conn.set_buffer_limit(Some(
        (crate::attest::MAX_MESSAGE + 4096).max(TLS_OUTPUT_WINDOW),
    ));
    tls_handshake(io, fd, &mut tls_conn, setup.pool).map_err(|error| {
        HttpsFetchError::new(
            HttpsFetchFailurePhase::TlsBeforeDispatch,
            format!("TLS handshake failed: {error}"),
        )
    })?;
    if let Some(policy) = setup.ratls {
        exchange::run_blocking(
            io,
            fd,
            &mut tls_conn,
            policy,
            setup.config.identity(),
            setup.pool,
        )
        .map_err(|error| {
            HttpsFetchError::new(
                HttpsFetchFailurePhase::PeerVerificationBeforeDispatch,
                error,
            )
        })?;
    }
    let (tls_peer, tls_peer_chain) = tls_peer_certificate_evidence(&tls_conn)?;
    authorize_peer(&tls_peer_chain).map_err(|error| {
        HttpsFetchError::new(
            HttpsFetchFailurePhase::PeerVerificationBeforeDispatch,
            error,
        )
    })?;

    let headers = request.head.chunks(TLS_PLAINTEXT_WINDOW).map(|chunk| (None, chunk));
    let body = request.body.chunks(TLS_PLAINTEXT_WINDOW).enumerate()
        .map(|(index, chunk)| (Some(index * TLS_PLAINTEXT_WINDOW), chunk));
    for (offset, chunk) in headers.chain(body) {
        if let Some(offset) = offset {
            io.admit_body_window(offset, chunk.len()).map_err(|_| {
                HttpsFetchError::after_dispatch(
                    HttpsFetchFailurePhase::AmbiguousAfterDispatch,
                    tls_peer,
                    &tls_peer_chain,
                    "body authorization refused",
                )
            })?;
        }
        tls_conn.writer().write_all(chunk).map_err(|error| {
            HttpsFetchError::after_dispatch(
                HttpsFetchFailurePhase::AmbiguousAfterDispatch,
                tls_peer,
                &tls_peer_chain,
                format!("write failed: {error}"),
            )
        })?;
        flush_tls(io, fd, &mut tls_conn).map_err(|_| {
            HttpsFetchError::after_dispatch(
                HttpsFetchFailurePhase::AmbiguousAfterDispatch,
                tls_peer,
                &tls_peer_chain,
                "flush failed",
            )
        })?;
    }

    let mut response_data = Vec::new();
    let mut header_complete = false;
    let mut net_buf = vec![0u8; TLS_OUTPUT_WINDOW];
    let mut app_buf = vec![0u8; 16384];
    tls_conn.set_buffer_limit(None);

    loop {
        match io.recv(fd, &mut net_buf) {
            Ok(0) => break,
            Ok(received) => {
                let mut cursor = std::io::Cursor::new(&net_buf[..received]);
                while (cursor.position() as usize) < received {
                    match tls_conn.read_tls(&mut cursor) {
                        Ok(0) => break,
                        Ok(_) => {
                            enclave_os_common::tls_hybrid_kx::with_handshake_budget(
                                setup.pool,
                                || tls_conn.process_new_packets(),
                            )
                            .map_err(|error| {
                                HttpsFetchError::after_dispatch(
                                    HttpsFetchFailurePhase::AmbiguousAfterDispatch,
                                    tls_peer,
                                    &tls_peer_chain,
                                    format!("TLS error: {error:?}"),
                                )
                            })?;
                            loop {
                                match tls_conn.reader().read(&mut app_buf) {
                                    Ok(0) => break,
                                    Ok(read) => {
                                        if response_data.len().checked_add(read).is_none_or(
                                            |length| {
                                                length
                                                    > request.response_limit
                                                        + MAX_RESPONSE_HEADER_BYTES
                                            },
                                        ) {
                                            return Err(HttpsFetchError::after_dispatch(
                                                HttpsFetchFailurePhase::InvalidResponseAfterDispatch,
                                                tls_peer,
                                                &tls_peer_chain,
                                                "HTTP response exceeds header/body bounds",
                                            ));
                                        }
                                        response_data.extend_from_slice(&app_buf[..read]);
                                        if !header_complete {
                                            let end = response_data
                                                .windows(4)
                                                .position(|w| w == b"\r\n\r\n")
                                                .map(|n| n + 4);
                                            if end.is_some_and(|n| n > MAX_RESPONSE_HEADER_BYTES)
                                                || (end.is_none()
                                                    && response_data.len()
                                                        > MAX_RESPONSE_HEADER_BYTES)
                                            {
                                                return Err(HttpsFetchError::after_dispatch(
                                                    HttpsFetchFailurePhase::InvalidResponseAfterDispatch,
                                                    tls_peer, &tls_peer_chain, "HTTP response header exceeds bound",
                                                ));
                                            }
                                            header_complete = end.is_some();
                                        }
                                    }
                                    Err(error)
                                        if error.kind() == std::io::ErrorKind::WouldBlock =>
                                    {
                                        break
                                    }
                                    Err(error) => {
                                        return Err(HttpsFetchError::after_dispatch(
                                            HttpsFetchFailurePhase::AmbiguousAfterDispatch,
                                            tls_peer,
                                            &tls_peer_chain,
                                            format!("TLS plaintext read failed: {error}"),
                                        ))
                                    }
                                }
                            }
                        }
                        Err(error) => {
                            return Err(HttpsFetchError::after_dispatch(
                                HttpsFetchFailurePhase::AmbiguousAfterDispatch,
                                tls_peer,
                                &tls_peer_chain,
                                format!("read_tls error: {error:?}"),
                            ))
                        }
                    }
                }
            }
            Err(error) => {
                return Err(HttpsFetchError::after_dispatch(
                    HttpsFetchFailurePhase::AmbiguousAfterDispatch,
                    tls_peer,
                    &tls_peer_chain,
                    format!("network read failed: {error}"),
                ))
            }
        }
    }

    tls_conn.send_close_notify();
    let _ = flush_tls(io, fd, &mut tls_conn);
    let (status, headers, raw_header_section, body) =
        parse_http_response_with_limit(&response_data, request.response_limit).map_err(
            |error| {
                HttpsFetchError::after_dispatch(
                    HttpsFetchFailurePhase::InvalidResponseAfterDispatch,
                    tls_peer,
                    &tls_peer_chain,
                    error,
                )
            },
        )?;
    Ok(HttpResponse {
        status,
        headers,
        raw_header_section,
        tls_peer,
        tls_peer_chain,
        body,
    })
}

fn tls_peer_certificate_evidence(
    connection: &ClientConnection,
) -> Result<(TlsPeerCertificateEvidence, TlsPeerCertificateChain), HttpsFetchError> {
    let certificates = connection.peer_certificates().ok_or_else(|| {
        HttpsFetchError::new(
            HttpsFetchFailurePhase::PeerVerificationBeforeDispatch,
            "TLS peer supplied no certificate chain",
        )
    })?;
    if certificates.len() > MAX_TLS_PEER_CERTIFICATES {
        return Err(HttpsFetchError::new(
            HttpsFetchFailurePhase::PeerVerificationBeforeDispatch,
            "TLS peer certificate count exceeds bound",
        ));
    }
    let leaf = certificates.first().ok_or_else(|| {
        HttpsFetchError::new(
            HttpsFetchFailurePhase::PeerVerificationBeforeDispatch,
            "TLS peer supplied an empty certificate chain",
        )
    })?;
    let leaf_sha256 = digest(&SHA256, leaf.as_ref())
        .as_ref()
        .try_into()
        .expect("SHA-256 output is fixed width");
    let mut context = ring::digest::Context::new(&SHA256);
    let mut chain_bytes = 0usize;
    let mut certificates_der = Vec::with_capacity(certificates.len());
    for certificate in certificates {
        if certificate.as_ref().len() > MAX_TLS_PEER_CERTIFICATE_BYTES {
            return Err(HttpsFetchError::new(
                HttpsFetchFailurePhase::PeerVerificationBeforeDispatch,
                "TLS peer certificate exceeds byte bound",
            ));
        }
        chain_bytes = chain_bytes
            .checked_add(certificate.as_ref().len())
            .ok_or_else(|| {
                HttpsFetchError::new(
                    HttpsFetchFailurePhase::PeerVerificationBeforeDispatch,
                    "TLS peer certificate chain length overflow",
                )
            })?;
        if chain_bytes > MAX_TLS_PEER_CHAIN_BYTES {
            return Err(HttpsFetchError::new(
                HttpsFetchFailurePhase::PeerVerificationBeforeDispatch,
                "TLS peer certificate chain exceeds byte bound",
            ));
        }
        let length = u64::try_from(certificate.as_ref().len()).map_err(|_| {
            HttpsFetchError::new(
                HttpsFetchFailurePhase::PeerVerificationBeforeDispatch,
                "TLS peer certificate length is unrepresentable",
            )
        })?;
        context.update(&length.to_be_bytes());
        context.update(certificate.as_ref());
        certificates_der.push(certificate.as_ref().to_vec());
    }
    let chain_sha256 = context
        .finish()
        .as_ref()
        .try_into()
        .expect("SHA-256 output is fixed width");
    Ok((
        TlsPeerCertificateEvidence {
            leaf_sha256,
            chain_sha256,
            certificate_count: u16::try_from(certificates.len()).map_err(|_| {
                HttpsFetchError::new(
                    HttpsFetchFailurePhase::PeerVerificationBeforeDispatch,
                    "TLS peer certificate chain is excessive",
                )
            })?,
            chain_bytes: u64::try_from(chain_bytes).map_err(|_| {
                HttpsFetchError::new(
                    HttpsFetchFailurePhase::PeerVerificationBeforeDispatch,
                    "TLS peer certificate chain length is unrepresentable",
                )
            })?,
        },
        TlsPeerCertificateChain { certificates_der },
    ))
}

fn tls_handshake(
    io: &mut dyn InterruptibleBlockingNetIo,
    fd: i32,
    tls_conn: &mut ClientConnection,
    pool: Option<&Arc<enclave_os_common::allocation::AllocationPoolV1>>,
) -> Result<(), String> {
    loop {
        flush_tls(io, fd, tls_conn).map_err(|_| String::from("flush failed"))?;
        if !tls_conn.is_handshaking() {
            return Ok(());
        }
        let mut buffer = vec![0u8; 16384];
        match io.recv(fd, &mut buffer) {
            Ok(received) if received > 0 => {
                let mut cursor = std::io::Cursor::new(&buffer[..received]);
                while (cursor.position() as usize) < received {
                    match tls_conn.read_tls(&mut cursor) {
                        Ok(0) => break,
                        Ok(_) => {
                            enclave_os_common::tls_hybrid_kx::with_handshake_budget(pool, || {
                                tls_conn.process_new_packets()
                            })
                            .map_err(|error| error.to_string())?;
                        }
                        Err(error) => return Err(format!("read_tls: {error}")),
                    }
                }
            }
            Ok(_) => return Err("server closed before handshake completed".into()),
            Err(_) => return Err("network read error".into()),
        }
    }
}

pub(super) fn flush_tls(
    io: &mut dyn InterruptibleBlockingNetIo,
    fd: i32,
    tls_conn: &mut ClientConnection,
) -> Result<(), i32> {
    let mut buffer = vec![0u8; TLS_OUTPUT_WINDOW];
    loop {
        let mut written = 0;
        // Accumulate complete/partial rustls records before the transport call;
        // a write_tls implementation that writes one record per call still
        // shares this bounded window. No plaintext or TLS state is bypassed.
        while written < buffer.len() {
            let mut cursor = std::io::Cursor::new(&mut buffer[written..]);
            match tls_conn.write_tls(&mut cursor) {
                Ok(0) => break,
                Ok(count) => written += count,
                Err(_) => return Err(-1),
            }
        }
        if written == 0 {
            break;
        }
        let data = &buffer[..written];
        let mut offset = 0;
        while offset < data.len() {
            match io.send(fd, &data[offset..]) {
                Ok(0) => return Err(-1),
                Ok(sent) if sent <= data.len() - offset => offset += sent,
                Ok(_) => return Err(-1),
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn validate_method(method: &str) -> Result<(), String> {
    match method {
        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" => Ok(()),
        _ => Err("unsupported HTTP method".into()),
    }
}

fn parse_url(url: &str) -> Result<(String, u16, String), String> {
    let url = url.trim();
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "only https:// URLs are supported".to_string())?;
    let (host_port, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let (host, port) = match host_port.rfind(':') {
        Some(index) => {
            let port = host_port[index + 1..]
                .parse()
                .map_err(|_| "invalid port".to_string())?;
            (&host_port[..index], port)
        }
        None => (host_port, 443),
    };
    if host.is_empty() {
        return Err("empty HTTPS host".into());
    }
    Ok((host.into(), port, path.into()))
}

#[cfg(test)]
fn parse_http_response(data: &[u8]) -> Result<ParsedHttpResponse, String> {
    parse_http_response_with_limit(data, MAX_RESPONSE_BODY)
}
fn parse_http_response_with_limit(
    data: &[u8],
    maximum: usize,
) -> Result<ParsedHttpResponse, String> {
    let separator = data
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("invalid HTTP response: no header terminator")?;
    if separator + 4 > MAX_RESPONSE_HEADER_BYTES {
        return Err("invalid HTTP response: header section exceeds bound".into());
    }
    let header_bytes = &data[..separator];
    let raw_header_section = data[..separator + 4].to_vec();
    let raw_body = &data[separator + 4..];
    if raw_body.len() > maximum {
        return Err("invalid HTTP response: body exceeds bound".into());
    }
    let header_text = std::str::from_utf8(header_bytes)
        .map_err(|_| "invalid HTTP response: non-UTF-8 headers")?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().ok_or("invalid HTTP response: empty")?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("invalid HTTP response: no status")?
        .parse()
        .map_err(|_| "invalid HTTP status code")?;
    let mut headers = Vec::new();
    let mut chunked = false;
    let mut content_length = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or("invalid HTTP response: malformed header line")?;
        if headers.len() >= MAX_RESPONSE_HEADERS
            || name.is_empty()
            || name
                .bytes()
                .any(|byte| !byte.is_ascii_graphic() || byte == b':')
        {
            return Err("invalid HTTP response: invalid or excessive headers".into());
        }
        let name = name.to_string();
        let value = value.trim().to_string();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") || chunked {
                return Err("invalid HTTP response: unsupported transfer encoding".into());
            }
            chunked = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err("invalid HTTP response: duplicate content-length".into());
            }
            content_length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| "invalid HTTP response: bad content-length")?,
            );
        }
        headers.push((name, value));
    }
    if chunked && content_length.is_some() {
        return Err("invalid HTTP response: conflicting body framing".into());
    }
    let body = if chunked {
        dechunk(raw_body, maximum)?
    } else {
        if content_length.is_some_and(|length| length != raw_body.len()) {
            return Err("invalid HTTP response: truncated or excess body".into());
        }
        raw_body.to_vec()
    };
    Ok((status, headers, raw_header_section, body))
}

fn dechunk(mut data: &[u8], maximum: usize) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    loop {
        let newline = data
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or("chunked: missing size CRLF")?;
        let size_field = &data[..newline];
        let size_hex = size_field
            .split(|byte| *byte == b';')
            .next()
            .unwrap_or(size_field);
        let size = usize::from_str_radix(
            std::str::from_utf8(size_hex)
                .map_err(|_| "chunked: non-UTF-8 size")?
                .trim(),
            16,
        )
        .map_err(|_| "chunked: invalid hex size")?;
        data = &data[newline + 2..];
        if size == 0 {
            if data != b"\r\n" {
                return Err("chunked: missing final CRLF or unsupported trailers".into());
            }
            return Ok(output);
        }
        let framed_size = size
            .checked_add(2)
            .ok_or("chunked: declared size overflow")?;
        if data.len() < framed_size {
            return Err("chunked: truncated chunk".into());
        }
        output.extend_from_slice(&data[..size]);
        if &data[size..size + 2] != b"\r\n" {
            return Err("chunked: missing data CRLF".into());
        }
        data = &data[size + 2..];
        if output.len() > maximum {
            return Err("chunked: body exceeds bound".into());
        }
    }
}

#[cfg(test)]
mod tests {
    #[path = "authorized.rs"]
    mod authorized;
    use super::{
        https_fetch_interruptible, https_fetch_interruptible_detailed, parse_http_response,
        BoundedHttpsRequest, HttpsFetchFailurePhase, InterruptibleBlockingNetIo, RootCertStore,
        MAX_REQUEST_BODY, MAX_REQUEST_HEADERS, MAX_RESPONSE_HEADER_BYTES,
    };

    #[test]
    fn bounded_request_rejects_method_url_header_and_body_violations() {
        use super::{HttpsBodyLimitsV1, ResourceBoundHttpsRequest};
        let limits =
            HttpsBodyLimitsV1::new(100 * 1024 * 1024 * 1024, 100 * 1024 * 1024 * 1024).unwrap();
        assert!(HttpsBodyLimitsV1::new(u64::MAX, 0).is_err());
        assert!(HttpsBodyLimitsV1::new(0, u64::MAX).is_err());
        let bytes = vec![17; MAX_REQUEST_BODY + 1];
        let request = ResourceBoundHttpsRequest::new(
            "PUT",
            "https://example.test/",
            vec![],
            Some(&bytes),
            limits,
        )
        .unwrap();
        assert!(!format!("{request:?}").contains("example.test"));
        assert!(ResourceBoundHttpsRequest::new(
            "PUT",
            "https://example.test/",
            vec![],
            Some(&bytes),
            HttpsBodyLimitsV1::new(1, 1).unwrap()
        )
        .is_err());
        for name in ["Content-Length", "TRANSFER-encoding", "Host", "Connection"] {
            assert!(ResourceBoundHttpsRequest::new(
                "PUT",
                "https://example.test/",
                vec![(name.into(), "1".into())],
                Some(&bytes),
                limits
            )
            .is_err());
        }
        assert!(BoundedHttpsRequest::new("TRACE", "https://example.test/", vec![], None).is_err());
        assert!(BoundedHttpsRequest::new("GET", "http://example.test/", vec![], None).is_err());
        assert!(BoundedHttpsRequest::new(
            "GET",
            "https://example.test/",
            vec![("X-Test".into(), "ok\r\nInjected: true".into())],
            None,
        )
        .is_err());
        assert!(BoundedHttpsRequest::new(
            "POST",
            "https://example.test/",
            vec![],
            Some(vec![0; MAX_REQUEST_BODY + 1]),
        )
        .is_err());
        assert!(BoundedHttpsRequest::new(
            "GET",
            "https://example.test/",
            vec![("X".into(), "Y".into()); MAX_REQUEST_HEADERS + 1],
            None,
        )
        .is_err());
    }

    #[test]
    fn bounded_request_debug_never_discloses_protected_material() {
        let request = BoundedHttpsRequest::new(
            "POST",
            "https://private.fixture.test/patient/42",
            vec![("Idempotency-Key".into(), "private-operation-key".into())],
            Some(b"private-body".to_vec()),
        )
        .expect("bounded protected request");
        let debug = format!("{request:?}");
        assert!(!debug.contains("private.fixture.test"));
        assert!(!debug.contains("patient/42"));
        assert!(!debug.contains("private-operation-key"));
        assert!(!debug.contains("private-body"));
    }

    #[derive(Default)]
    struct FailingInjectedIo {
        connected: bool,
        sent: usize,
        closed: bool,
    }

    impl InterruptibleBlockingNetIo for FailingInjectedIo {
        fn admit_body_window(&mut self, _: usize, _: usize) -> Result<(), i32> {
            Ok(())
        }

        fn tcp_connect(&mut self, host: &str, port: u16) -> Result<i32, i32> {
            assert_eq!(host, "fixture.test");
            assert_eq!(port, 8443);
            self.connected = true;
            Ok(7)
        }

        fn send(&mut self, fd: i32, bytes: &[u8]) -> Result<usize, i32> {
            assert_eq!(fd, 7);
            self.sent += bytes.len();
            Ok(bytes.len())
        }

        fn recv(&mut self, fd: i32, _out: &mut [u8]) -> Result<usize, i32> {
            assert_eq!(fd, 7);
            Err(-9)
        }

        fn close(&mut self, fd: i32) {
            assert_eq!(fd, 7);
            self.closed = true;
        }
    }

    #[test]
    fn injected_transport_is_used_and_closed_on_failure() {
        let request =
            BoundedHttpsRequest::new("GET", "https://fixture.test:8443/chunk/0", vec![], None)
                .unwrap();
        let mut io = FailingInjectedIo::default();
        let error =
            https_fetch_interruptible(&mut io, &request, &RootCertStore::empty(), None, None)
                .unwrap_err();
        assert!(error.contains("network read error"));
        assert!(io.connected);
        assert!(io.sent > 0);
        assert!(io.closed);

        let mut detailed_io = FailingInjectedIo::default();
        let detailed = https_fetch_interruptible_detailed(
            &mut detailed_io,
            &request,
            &RootCertStore::empty(),
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(detailed.phase, HttpsFetchFailurePhase::TlsBeforeDispatch);
        assert!(!detailed.request_may_have_been_dispatched());
        assert!(detailed.tls_peer().is_none());
        assert!(detailed.tls_peer_chain().is_none());
        authorized::check_authorization_boundary();
    }

    #[test]
    fn response_parser_preserves_exact_headers_and_rejects_unsafe_framing() {
        let payload = vec![12; super::MAX_RESPONSE_BODY + 1];
        let mut large = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        large.extend_from_slice(&payload);
        assert!(parse_http_response(&large).is_err());
        assert_eq!(
            super::parse_http_response_with_limit(&large, payload.len())
                .unwrap()
                .3,
            payload
        );
        assert!(super::parse_http_response_with_limit(&large, payload.len() - 1).is_err());
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n";
        assert_eq!(
            super::parse_http_response_with_limit(chunked, 32)
                .unwrap()
                .3,
            b"body"
        );
        assert!(super::parse_http_response_with_limit(chunked, 3).is_err());
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Node: one\r\n\r\nbody";
        let (status, headers, raw_headers, body) = parse_http_response(raw).unwrap();
        assert_eq!(status, 200);
        assert_eq!(headers.len(), 2);
        assert_eq!(raw_headers, &raw[..raw.len() - 4]);
        assert_eq!(body, b"body");

        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nbody").is_err());
        assert!(parse_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        )
        .is_err());
        assert!(parse_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n"
        )
        .is_err());
    }

    #[test]
    fn response_parser_rejects_oversized_header_section() {
        let mut raw = b"HTTP/1.1 200 OK\r\nX-Fill: ".to_vec();
        raw.extend(vec![b'a'; MAX_RESPONSE_HEADER_BYTES]);
        raw.extend_from_slice(b"\r\n\r\n");
        assert!(parse_http_response(&raw).is_err());
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::{HttpResponse, TlsPeerCertificateChain, TlsPeerCertificateEvidence};

    #[test]
    fn response_debug_never_discloses_protected_material() {
        let response = HttpResponse {
            status: 200,
            headers: vec![("Set-Cookie".into(), "private-session-cookie".into())],
            body: b"private-body".to_vec(),
            raw_header_section: b"Set-Cookie: private-session-cookie".to_vec(),
            tls_peer: TlsPeerCertificateEvidence {
                leaf_sha256: [0; 32],
                chain_sha256: [0; 32],
                certificate_count: 0,
                chain_bytes: 0,
            },
            tls_peer_chain: TlsPeerCertificateChain {
                certificates_der: vec![],
            },
        };
        let debug = format!("{response:?}");
        assert!(!debug.contains("private-session-cookie"));
        assert!(!debug.contains("private-body"));
        assert!(!debug.contains("Set-Cookie"));
    }
}
