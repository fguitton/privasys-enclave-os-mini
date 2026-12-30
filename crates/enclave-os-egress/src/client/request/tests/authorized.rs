// Copyright (c) 2026 Florian Guitton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

//! Real loopback TLS checks extend the existing injected-transport test identity.
use crate::{
    https_fetch_authorized_interruptible_detailed,
    https_fetch_resource_authorized_interruptible_detailed, root_store_from_der,
    verify_webpki_server_certificate_chain_at, BoundedHttpsRequest, HttpsBodyLimitsV1,
    HttpsFetchFailurePhase, InterruptibleBlockingNetIo, ResourceBoundHttpsRequest,
};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

struct Wire {
    port: u16,
    stream: Option<TcpStream>,
    closed: bool,
    send_limit: usize,
    sends: usize,
    maximum_send: usize,
    maximum_receive: usize,
    admitted: usize,
    interrupt: bool,
}
impl InterruptibleBlockingNetIo for Wire {
    fn admit_body_window(&mut self, offset: usize, length: usize) -> Result<(), i32> {
        assert_eq!(offset, self.admitted);
        assert!((1..=super::super::TLS_PLAINTEXT_WINDOW).contains(&length));
        if self.interrupt && offset != 0 {
            return Err(-1);
        }
        self.admitted += length;
        Ok(())
    }

    fn tcp_connect(&mut self, host: &str, port: u16) -> Result<i32, i32> {
        assert_eq!(host, "authorized.test");
        assert_eq!(port, self.port);
        let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).map_err(|_| -1)?;
        configure(&stream);
        self.stream = Some(stream);
        Ok(1)
    }
    fn send(&mut self, fd: i32, bytes: &[u8]) -> Result<usize, i32> {
        assert_eq!(fd, 1);
        self.sends += 1;
        self.maximum_send = self.maximum_send.max(bytes.len());
        self.stream
            .as_mut()
            .unwrap()
            .write(&bytes[..bytes.len().min(self.send_limit)])
            .map_err(|_| -1)
    }
    fn recv(&mut self, fd: i32, out: &mut [u8]) -> Result<usize, i32> {
        assert_eq!(fd, 1);
        self.maximum_receive = self.maximum_receive.max(out.len());
        let count = out.len().min(if self.send_limit == usize::MAX {
            out.len()
        } else {
            73
        });
        self.stream
            .as_mut()
            .unwrap()
            .read(&mut out[..count])
            .map_err(|_| -1)
    }
    fn close(&mut self, fd: i32) {
        assert_eq!(fd, 1);
        let stream = self.stream.take().unwrap();
        if self.interrupt {
            // Drain pending TLS tickets on the loopback peer. Closing with
            // unread bytes resets TCP and can discard the admitted prefix.
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            let mut pending = stream.take(super::super::TLS_OUTPUT_WINDOW as u64);
            let drained = std::io::copy(&mut pending, &mut std::io::sink()).unwrap();
            assert!(drained < super::super::TLS_OUTPUT_WINDOW as u64);
        }
        self.closed = true;
    }
}
fn configure(stream: &TcpStream) {
    stream.set_nodelay(true).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
}

pub(super) fn check_authorization_boundary() {
    let certified = rcgen::generate_simple_self_signed(vec!["authorized.test".into()]).unwrap();
    let cert = certified.cert.der().to_vec();
    let roots = root_store_from_der([cert.clone()]).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        enclave_os_common::tls_hybrid_kx::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certified.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()).into(),
    )
    .unwrap();
    let config = Arc::new(config);
    // Valid current certificate, explicit authority denial, committed time before
    // the certificate existed, and connection loss after a real request write.
    for selection in 0..13 {
        let bulk = selection >= 4;
        let scenario = if selection == 12 { 4 } else { selection % 4 };
        let mut body = if bulk {
            vec![55; 3 * 1024 * 1024]
        } else {
            Vec::new()
        };
        body.extend_from_slice(b"protected output");
        let server_body = body.clone();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_config = Arc::clone(&config);
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            configure(&socket);
            let connection = rustls::ServerConnection::new(server_config).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, socket);
            let mut request = Vec::new();
            let mut bytes = [0; 1024];
            loop {
                match stream.read(&mut bytes) {
                    Ok(0) => break,
                    Ok(n) => request.extend_from_slice(&bytes[..n]),
                    Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(error) => panic!("loopback TLS server: {error}"),
                }
                if request.ends_with(b"protected output") {
                    if scenario == 0 {
                        let response = if bulk { server_body.as_slice() } else { &[] };
                        stream
                            .write_all(
                                format!(
                                    "HTTP/1.1 201 Created\r\nContent-Length: {}\r\n\r\n",
                                    response.len()
                                )
                                .as_bytes(),
                            )
                            .unwrap();
                        stream.write_all(response).unwrap();
                        stream.conn.send_close_notify();
                        stream.flush().unwrap();
                    }
                    break;
                }
            }
            request
        });
        let mut wire = Wire {
            port,
            stream: None,
            closed: false,
            send_limit: if selection >= 8 { usize::MAX } else { 257 },
            sends: 0,
            maximum_send: 0,
            maximum_receive: 0,
            admitted: 0,
            interrupt: scenario == 4,
        };
        let mut calls = 0;
        let mut authorize = |chain: &crate::TlsPeerCertificateChain| {
            calls += 1;
            assert_eq!(chain.certificates_der(), std::slice::from_ref(&cert));
            if scenario == 1 {
                return Err("private authority retired".into());
            }
            verify_webpki_server_certificate_chain_at(
                chain.certificates_der(),
                "authorized.test",
                &roots,
                if scenario == 2 { 0 } else { 1_800_000_000 },
            )
        };
        let url = format!("https://authorized.test:{port}/object");
        let result = if bulk {
            let limits = HttpsBodyLimitsV1::new(body.len() as u64, body.len() as u64).unwrap();
            let request =
                ResourceBoundHttpsRequest::new("PUT", url, vec![], Some(&body), limits).unwrap();
            https_fetch_resource_authorized_interruptible_detailed(
                &mut wire,
                &request,
                &roots,
                None,
                &mut authorize,
                None,
            )
        } else {
            let request = BoundedHttpsRequest::new("PUT", url, vec![], Some(body.clone())).unwrap();
            https_fetch_authorized_interruptible_detailed(
                &mut wire,
                &request,
                &roots,
                None,
                &mut authorize,
                None,
            )
        };
        let received = server.join().unwrap();
        assert!(wire.closed);
        assert_eq!(calls, 1);
        match scenario {
            0 => {
                assert_eq!(wire.admitted, body.len());
                let response = result.unwrap();
                assert_eq!(response.status, 201);
                assert_eq!(response.body, if bulk { body.clone() } else { vec![] });
                assert!(received.ends_with(&body));
                if selection >= 8 {
                    assert!(wire.maximum_send > 256 * 1024);
                    assert!(wire.maximum_send <= super::super::TLS_OUTPUT_WINDOW);
                    assert_eq!(wire.maximum_receive, super::super::TLS_OUTPUT_WINDOW);
                    assert!(
                        wire.sends < 32,
                        "bulk TLS records must share transport calls"
                    );
                    println!("BULK-TLS-AGGREGATION: bytes={} sends={} max_send={} max_recv={} FULL-BYTE PASS", body.len(), wire.sends, wire.maximum_send, wire.maximum_receive);
                }
            }
            1 | 2 => {
                let error = result.unwrap_err();
                assert_eq!(
                    error.phase,
                    HttpsFetchFailurePhase::PeerVerificationBeforeDispatch
                );
                assert!(!error.request_may_have_been_dispatched());
                assert!(received.is_empty(), "denial must precede even HTTP headers");
            }
            3 => {
                let error = result.unwrap_err();
                assert!(error.request_may_have_been_dispatched());
                assert_eq!(
                    error.tls_peer_chain().unwrap().certificates_der(),
                    std::slice::from_ref(&cert)
                );
                assert!(received.ends_with(&body));
            }
            4 => {
                assert!(result.unwrap_err().request_may_have_been_dispatched());
                let start = received.windows(4).position(|v| v == b"\r\n\r\n").unwrap() + 4;
                assert_eq!(wire.admitted, super::super::TLS_PLAINTEXT_WINDOW);
                assert_eq!(received.len() - start, wire.admitted);
                assert_eq!(&received[start..], &body[..wire.admitted]);
            }
            _ => unreachable!(),
        }
    }
}
