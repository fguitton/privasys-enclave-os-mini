//! Existing signed-SIM owner's actual selected server-cache allocation checks.
use enclave_os_common::allocation::{AllocationPoolV1, LoanAllocator};
use rustls::server::{ServerSessionMemoryCache, StoresServerSessions};
use std::sync::Arc;

#[path = "client_hello_owner_check.rs"]
mod client_hello_owner_check;
#[path = "transcript_owner_check.rs"]
mod transcript_owner_check;

#[path = "state_owner_check.rs"]
mod state_owner_check;

#[path = "send_owner_check.rs"]
mod send_owner_check;

#[path = "record_owner_check.rs"]
mod record_owner_check;

fn successful(pool: &Arc<AllocationPoolV1>) -> Result<usize, &'static str> {
    let before = pool.used();
    // The production config carrier prepays this exact Arc payload layout.
    // This primitive owner does the same before the real fallible Arc request.
    let fixed_bytes =
        enclave_os_common::allocation::shared_allocation_bytes::<ServerSessionMemoryCache>()
            .ok_or("cache Arc geometry")?;
    let fixed = pool
        .reserve_unpublished(fixed_bytes)
        .ok_or("cache Arc metadata refused")?;
    let origin = LoanAllocator::from_pool_unpublished(pool).map_err(|_| "cache origin refused")?;
    let cache = ServerSessionMemoryCache::try_new_in(8, origin.owned_allocator())
        .map_err(|_| "cache backing refused")?;
    if !cache.put(vec![7], vec![8, 9]) {
        return Err("cache entry refused");
    }
    let returned = cache.get(&[7]).ok_or("cache copy refused")?;
    let peak = fixed_bytes
        .checked_add(origin.peak_used())
        .ok_or("cache peak overflow")?;
    let taken = cache.take(&[7]).ok_or("cache transfer refused")?;
    if cache.take(&[7]).is_some() {
        return Err("cache take retained an entry");
    }
    let alias = cache.clone();
    origin.activate_release_notification();
    drop(origin);
    drop(cache);
    drop(alias);
    // Free the actual Arc backing before returning its separate fixed credit.
    drop(fixed);
    if returned.as_slice() != [8, 9] || taken.as_slice() != [8, 9] || pool.used() <= before {
        return Err("cache return lost bytes or original origin");
    }
    drop(returned);
    drop(taken);
    if pool.used() != before {
        return Err("cache final backing/origin refund");
    }
    Ok(peak)
}

/// Called only by the original signed registry's selected thread owner.
pub fn check_paid_session_cache(pool: &Arc<AllocationPoolV1>) -> Result<(), &'static str> {
    let before = pool.used();
    let peak = successful(pool)?;
    let root = enclave_os_common::allocation::shared_allocation_bytes::<AllocationPoolV1>()
        .ok_or("cache pool geometry")?;
    let metadata = LoanAllocator::required_origin_bytes().ok_or("cache origin geometry")?;
    let required = root
        .checked_add(metadata)
        .and_then(|n| n.checked_add(peak))
        .ok_or("cache measured geometry overflow")?;
    for extra in [-1_isize, 0, 1] {
        let capacity = required
            .checked_add_signed(extra)
            .ok_or("cache exact bound")?;
        let isolated = AllocationPoolV1::try_new_with_release(capacity, None)
            .ok_or("cache exact pool root")?;
        let result = successful(&isolated);
        if extra < 0 {
            if result.is_ok() {
                return Err("one-byte-short cache operation succeeded");
            }
        } else if result? != peak {
            return Err("cache exact/plus-one geometry changed");
        }
        if isolated.used() != 0 {
            return Err("cache refused/successful operation leaked credit");
        }
    }
    if pool.used() != before {
        return Err("cache owning pool not refunded");
    }
    check_p256(pool)?;
    let record_before = pool.used();
    let record_origin =
        LoanAllocator::from_pool_unpublished(pool).map_err(|_| "record send origin")?;
    for (suite, independent) in [
        (
            rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
            &ring::aead::AES_256_GCM,
        ),
        (
            rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            &ring::aead::CHACHA20_POLY1305,
        ),
    ] {
        record_owner_check::check_record_wire(suite, independent, record_origin.owned_allocator());
    }
    std::println!("TLS-RECORD-CIPHER-SIM: actual-SDK inline keys independent-AEAD byte-equality plaintext corruption-refusal PASS");
    drop(record_origin);
    if pool.used() != record_before {
        return Err("record send backing refund");
    }
    send_owner_check::check_in(pool);
    std::println!("TLS-SEND-TRANSACTION-SIM: original-pool descriptor/backing refusals inline-fit batch/growth FIFO prefix late-cipher invalidation close retry staged-refund retained-output PASS");
    check_input_buffer(pool)?;
    client_hello_owner_check::check_in(pool);
    transcript_owner_check::check_in(pool);
    state_owner_check::check();
    std::println!("TLS-STATE-CARRIER-SIM: actual-slot original-pool refusal-before-normalization Stay-same-backing Next consumed-once kernel-move error-drop final-alias-refund PASS");

    crate::sealed_config::serialization::check_in(pool)?;
    crate::sealed_config::data::check_in(pool)?;
    crate::crypto::sealing::check_in(pool)?;
    crate::rpc_client::check_config_buffers(pool)?;
    std::println!("SEALED-CONFIG-INPUT-SIM: current-v3 raw-wire malformed duplicate trailing original-pool exact-backing provided-SGX cross-wire corruption unaligned wipe refusal final-refund PASS");
    std::println!("SEALED-CONFIG-OUTPUT-SIM: current-v3-wire original-pool minus-one exact plus-one allocator-refusal unpublished-no-wake final-refund PASS");
    #[cfg(feature = "egress")]
    {
        check_incremental_origin(pool)?;
        check_sync_origin(pool)?;
        std::println!("TLS-SYNCHRONOUS-ORIGIN-SIM: current-constructor original-pool missing-origin origin-refusal child-refusal exact-close no-HTTP no-authorization final-refund PASS");
        std::println!("TLS-INCREMENTAL-ORIGIN-SIM: current-constructor original-pool retained-backing missing-origin origin-refusal child-refusal final-refund PASS");
    }
    std::println!("TLS-TRANSCRIPT-BACKING-SIM: original-pool admission-before-hash clone HRR bytes refusal aliases refund PASS");
    std::println!("TLS-CLIENTHELLO-CHILDREN-SIM: original-pool exact-backing every-refusal clone aliases wire final-refund PASS");
    std::println!("TLS-SESSION-CACHE-SIM: actual-SDK backing entry get take exact-minus-one exact plus-one aliases returned-origin final-refund PASS");
    Ok(())
}

fn p256_successful(pool: &Arc<AllocationPoolV1>) -> Result<usize, &'static str> {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let before = pool.used();
    let mut fixed_bytes = 0_usize;
    for layout in rustls::server::server_config_certificate_payload_layouts()
        .into_iter()
        .skip(2)
    {
        fixed_bytes = fixed_bytes
            .checked_add(
                enclave_os_common::allocation::shared_allocation_bytes_for_layout(layout)
                    .ok_or("P256 Arc geometry")?,
            )
            .ok_or("P256 Arc sum")?;
    }
    let fixed = pool
        .reserve_unpublished(fixed_bytes)
        .ok_or("P256 fixed metadata refused")?;
    let origin = LoanAllocator::from_pool_unpublished(pool).map_err(|_| "P256 origin refused")?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("fixtures/retained-p256-sim.pk8").as_slice(),
    ));
    let retained =
        rustls::crypto::ring::sign::try_p256_signing_key_in(&key, origin.owned_allocator())
            .map_err(|_| "P256 constructor refused")?;
    let expected = include_bytes!("fixtures/retained-p256-sim.spki").as_slice();
    if retained
        .public_key()
        .ok_or("P256 public key absent")?
        .as_ref()
        != expected
    {
        return Err("P256 independent SPKI bytes");
    }
    let peak = fixed_bytes
        .checked_add(origin.peak_used())
        .ok_or("P256 peak overflow")?;
    let signature_before = pool.used();
    let signer = retained
        .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
        .ok_or("P256 selected scheme refused")?;
    let signature = signer
        .sign(b"current signed SDK P256 owner")
        .map_err(|_| "P256 actual SDK signing refused")?;
    let copied_signature = signature.clone();
    drop(signer);
    if pool.used() != signature_before || signature.as_ref() != copied_signature.as_ref() {
        return Err("P256 signer/signature changed owned backing or bytes");
    }
    let alias = retained.clone();
    origin.activate_release_notification();
    drop(origin);
    drop(retained);
    if pool.used() <= before
        || alias.public_key().ok_or("P256 alias key absent")?.as_ref() != expected
    {
        return Err("P256 alias original origin");
    }
    drop(alias);
    // Last key Arc and its SPKI/backing die before the fixed metadata credit.
    drop(fixed);
    if pool.used() != before {
        return Err("P256 final backing/origin refund");
    }
    if signature.as_ref().is_empty() || signature.as_ref() != copied_signature.as_ref() {
        return Err("P256 inline signature lost after key/origin refund");
    }
    Ok(peak)
}
fn check_p256(pool: &Arc<AllocationPoolV1>) -> Result<(), &'static str> {
    let before = pool.used();
    let peak = p256_successful(pool)?;
    let root = enclave_os_common::allocation::shared_allocation_bytes::<AllocationPoolV1>()
        .ok_or("P256 pool root geometry")?;
    let metadata = LoanAllocator::required_origin_bytes().ok_or("P256 origin geometry")?;
    let required = root
        .checked_add(metadata)
        .and_then(|n| n.checked_add(peak))
        .ok_or("P256 exact bound overflow")?;
    for extra in [-1_isize, 0, 1] {
        let capacity = required
            .checked_add_signed(extra)
            .ok_or("P256 exact capacity")?;
        let isolated = AllocationPoolV1::try_new_with_release(capacity, None)
            .ok_or("P256 exact pool root refused")?;
        let result = p256_successful(&isolated);
        if extra < 0 {
            if result.is_ok() {
                return Err("one-byte-short P256 constructor succeeded");
            }
        } else if result? != peak {
            return Err("P256 exact geometry changed");
        }
        if isolated.used() != 0 {
            return Err("P256 partial/successful refund");
        }
    }
    if pool.used() != before {
        return Err("P256 original owning pool changed");
    }
    std::println!("TLS-P256-CONSTRUCTOR-SIM: actual-SDK metadata SPKI exact-minus-one exact plus-one aliases original-origin final-refund PASS\nTLS-P256-SIGNER-SIM: actual-SDK inline signer signature clone same-backing same-bytes after-key-origin-refund PASS");
    Ok(())
}

fn input_buffer_once(pool: &Arc<AllocationPoolV1>) -> Result<(), &'static str> {
    let before = pool.used();
    let origin = LoanAllocator::from_pool_unpublished(pool).map_err(|_| "TLS input origin")?;
    let mut acceptor = rustls::server::Acceptor::new_in(origin.owned_allocator());
    let read = acceptor.read_tls(&mut std::io::Cursor::new([7]));
    if read.as_ref().is_ok_and(|n| *n != 1) {
        return Err("TLS input byte count");
    }
    if read.is_ok() {
        origin.activate_release_notification();
    }
    drop(origin);
    if read.is_ok() && pool.used() <= before {
        return Err("TLS input lost original origin");
    }
    drop(acceptor);
    if pool.used() != before {
        return Err("TLS input backing/origin final refund");
    }
    read.map(|_| ()).map_err(|_| "TLS input backing refused")
}
fn check_input_buffer(pool: &Arc<AllocationPoolV1>) -> Result<(), &'static str> {
    input_buffer_once(pool)?;
    let root = enclave_os_common::allocation::shared_allocation_bytes::<AllocationPoolV1>()
        .ok_or("TLS input root layout")?;
    let backend =
        LoanAllocator::required_backend_bytes(rustls::server::Acceptor::initial_read_layout())
            .map_err(|_| "TLS input exact backend")?;
    let bytes = LoanAllocator::required_origin_bytes()
        .and_then(|n| n.checked_add(backend))
        .ok_or("TLS input complete layout")?;
    for extra in [-1_isize, 0, 1] {
        let isolated = AllocationPoolV1::try_new_with_release(
            root.checked_add(bytes)
                .and_then(|n| n.checked_add_signed(extra))
                .ok_or("TLS input exact bound")?,
            None,
        )
        .ok_or("TLS input pool")?;
        let result = input_buffer_once(&isolated);
        if (extra < 0 && result.is_ok()) || (extra >= 0 && result.is_err()) {
            return Err("TLS input exact boundary");
        }
        if isolated.used() != 0 {
            return Err("TLS input leaked on success/refusal");
        }
    }
    std::println!("TLS-INPUT-BUFFER-SIM: actual-SDK original-pool first-read minus-one exact plus-one allocator-lifetime final-refund PASS");
    Ok(())
}

// Actual selected trusted constructor; the native Global type cannot prove this.
// Caller supplies the same real pool as the existing signed ownership registry.
#[cfg(feature = "egress")]
fn check_incremental_origin(pool: &Arc<AllocationPoolV1>) -> Result<(), &'static str> {
    use enclave_os_egress::IncrementalTlsClient;
    let roots = rustls::RootCertStore::empty();
    let missing = IncrementalTlsClient::new("retained.invalid", &roots, None, None);
    if missing.err().as_deref()
        != Some("trusted incremental TLS requires the original allocation pool")
    {
        return Err("incremental missing origin reached handshake construction");
    }
    let before = pool.used();
    let metadata = LoanAllocator::required_origin_bytes().ok_or("incremental origin geometry")?;
    let connection =
        IncrementalTlsClient::new("retained.invalid", &roots, None, Some(pool.clone()))
            .map_err(|_| "incremental paid constructor refused")?;
    if pool.used()
        <= before
            .checked_add(metadata)
            .ok_or("incremental retained sum")?
    {
        return Err("incremental handshake backing did not retain original pool");
    }
    drop(connection);
    if pool.used() != before {
        return Err("incremental constructor backing or origin leaked credit");
    }
    // The actual trusted constructor also retains policy/identity children and
    // the explicit attested ALPN graph; no remote handshake is asserted here.
    let policy = enclave_os_egress::RaTlsPolicy {
        tee: enclave_os_egress::TeeType::Sgx,
        mr_enclave: Some([7; 32]),
        mr_signer: None,
        mr_td: None,
        report_data: enclave_os_egress::ReportDataBinding::ChallengeResponse { nonce: vec![3; 32] },
        expected_oids: Vec::new(),
        attestation_servers: vec!["https://appraiser.invalid/".to_string()],
        acceptable_tcb_statuses: Vec::new(),
        client_identity: Some(enclave_os_egress::ClientCertIdentity {
            code_hash: vec![5; 32],
            app_id: Some(vec![6; 32]),
        }),
        dependencies: Some(vec![8; 11]),
    };
    let attested =
        IncrementalTlsClient::new_attested("retained.invalid", policy, Some(pool.clone()))
            .map_err(|_| "incremental attested config/origin construction")?;
    if pool.used() <= before {
        return Err("incremental attested config lost original payer");
    }
    drop(attested);
    if pool.used() != before {
        return Err("incremental attested config/identity refund");
    }
    let root = enclave_os_common::allocation::shared_allocation_bytes::<AllocationPoolV1>()
        .ok_or("incremental pool geometry")?;
    // These are actual owner metadata layouts, never a guessed TLS input cap:
    // Configuration uses its separately derived complete fixed graph budget.
    // One short then refuses the connection origin; exact permits only that
    // origin and refuses the hybrid holder. Paying that holder lets the
    // first actual ClientHello child/backend request reach its own refusal.
    let configuration = enclave_os_egress::client::tls_configuration_allocation_bytes(
        "retained.invalid",
        &roots,
        None,
    )
    .ok_or("incremental configuration geometry")?;
    let config_short = root
        .checked_add(configuration)
        .and_then(|bytes| bytes.checked_sub(1))
        .ok_or("incremental configuration short sum")?;
    let isolated = AllocationPoolV1::try_new_with_release(config_short, None)
        .ok_or("incremental configuration root")?;
    let refused =
        IncrementalTlsClient::new("retained.invalid", &roots, None, Some(isolated.clone()));
    if refused.err().as_deref() != Some("TLS config allocation refused") || isolated.used() != 0 {
        return Err(
            "incremental configuration refusal reached handshake or leaked original credit",
        );
    }
    let only_origin = root
        .checked_add(configuration)
        .and_then(|bytes| bytes.checked_add(metadata))
        .ok_or("incremental exact origin sum")?;
    let only_origin_and_holder = only_origin
        .checked_add(enclave_os_common::tls_hybrid_kx::hybrid_kx_client_start_bytes())
        .ok_or("incremental hybrid holder bound")?;
    let origin_short = only_origin
        .checked_sub(1)
        .ok_or("incremental origin bound")?;
    for (capacity, expected) in [
        (origin_short, "incremental TLS origin allocation refused"),
        (
            only_origin,
            "incremental TLS init failed: TLS allocation refused",
        ),
        (
            only_origin_and_holder,
            "incremental TLS init failed: received corrupt message of type AllocationFailed",
        ),
    ] {
        let isolated = AllocationPoolV1::try_new_with_release(capacity, None)
            .ok_or("incremental refused pool root")?;
        let refused =
            IncrementalTlsClient::new("retained.invalid", &roots, None, Some(isolated.clone()));
        let error = refused
            .err()
            .ok_or("incremental admitted construction without actual child backing")?;
        if error != expected {
            return Err("incremental refusal did not come from the expected original owner");
        }
        drop(error);
        if isolated.used() != 0 {
            return Err("incremental refused origin or child leaked credit");
        }
    }
    Ok(())
}

// Current synchronous constructor is exercised by the existing signed owner.
// Transport refuses its first TLS write; this proves construction/refusal/close,
// never an HTTP dispatch or successful remote handshake.
#[cfg(feature = "egress")]
fn check_sync_origin(pool: &Arc<AllocationPoolV1>) -> Result<(), &'static str> {
    use enclave_os_egress::{
        https_fetch_authorized_interruptible_detailed, BoundedHttpsRequest, HttpsFetchFailurePhase,
        InterruptibleBlockingNetIo,
    };
    struct RefuseTls<'a> {
        pool: &'a Arc<AllocationPoolV1>,
        connects: usize,
        closes: usize,
        sends: usize,
        retained: usize,
    }
    impl InterruptibleBlockingNetIo for RefuseTls<'_> {
        fn admit_body_window(&mut self, _: usize, _: usize) -> Result<(), i32> {
            Ok(())
        }

        fn tcp_connect(&mut self, _host: &str, _port: u16) -> Result<i32, i32> {
            self.connects += 1;
            Ok(23)
        }
        fn send(&mut self, fd: i32, _bytes: &[u8]) -> Result<usize, i32> {
            assert_eq!(fd, 23);
            self.sends += 1;
            self.retained = self.pool.used();
            Err(-1)
        }
        fn recv(&mut self, _fd: i32, _out: &mut [u8]) -> Result<usize, i32> {
            Err(-1)
        }
        fn close(&mut self, fd: i32) {
            assert_eq!(fd, 23);
            self.closes += 1;
        }
    }
    let request = BoundedHttpsRequest::new("GET", "https://retained.invalid/", Vec::new(), None)
        .map_err(|_| "sync request fixture")?;
    let roots = rustls::RootCertStore::empty();
    let before = pool.used();
    let mut io = RefuseTls {
        pool,
        connects: 0,
        closes: 0,
        sends: 0,
        retained: 0,
    };
    let mut authorizations = 0;
    let mut authorize = |_: &enclave_os_egress::TlsPeerCertificateChain| {
        authorizations += 1;
        Ok(())
    };
    let missing = https_fetch_authorized_interruptible_detailed(
        &mut io,
        &request,
        &roots,
        None,
        &mut authorize,
        None,
    )
    .err()
    .ok_or("sync missing origin was accepted")?;
    if missing.phase != HttpsFetchFailurePhase::RequestRejectedBeforeDispatch
        || missing.to_string() != "trusted HTTPS requires the original allocation pool"
        || missing.request_may_have_been_dispatched()
        || (io.connects, io.closes, io.sends) != (0, 0, 0)
    {
        return Err("sync missing origin reached configuration or transport");
    }
    let refused = https_fetch_authorized_interruptible_detailed(
        &mut io,
        &request,
        &roots,
        None,
        &mut authorize,
        Some(pool),
    )
    .err()
    .ok_or("sync refused transport unexpectedly succeeded")?;
    let metadata = LoanAllocator::required_origin_bytes().ok_or("sync origin geometry")?;
    if refused.phase != HttpsFetchFailurePhase::TlsBeforeDispatch
        || refused.request_may_have_been_dispatched()
        || (io.connects, io.closes, io.sends) != (1, 1, 1)
        || io.retained <= before.checked_add(metadata).ok_or("sync retained sum")?
        || pool.used() != before
    {
        return Err("sync constructor/transport lost origin, phase, close or refund");
    }
    let root = enclave_os_common::allocation::shared_allocation_bytes::<AllocationPoolV1>()
        .ok_or("sync root geometry")?;
    let configuration = enclave_os_egress::client::tls_configuration_allocation_bytes(
        "retained.invalid",
        &roots,
        None,
    )
    .ok_or("sync configuration geometry")?;
    let config_short = root
        .checked_add(configuration)
        .and_then(|bytes| bytes.checked_sub(1))
        .ok_or("sync configuration short sum")?;
    let isolated = AllocationPoolV1::try_new_with_release(config_short, None)
        .ok_or("sync configuration root")?;
    let mut config_io = RefuseTls {
        pool: &isolated,
        connects: 0,
        closes: 0,
        sends: 0,
        retained: 0,
    };
    let config_error = https_fetch_authorized_interruptible_detailed(
        &mut config_io,
        &request,
        &roots,
        None,
        &mut authorize,
        Some(&isolated),
    )
    .err()
    .ok_or("sync unavailable configuration admitted")?;
    if config_error.phase != HttpsFetchFailurePhase::RequestRejectedBeforeDispatch
        || config_error.to_string() != "TLS config allocation refused"
        || config_error.request_may_have_been_dispatched()
        || (config_io.connects, config_io.closes, config_io.sends) != (0, 0, 0)
        || isolated.used() != 0
    {
        return Err("sync configuration refusal changed transport phase or original credit");
    }
    let required = root
        .checked_add(configuration)
        .and_then(|bytes| bytes.checked_add(metadata))
        .ok_or("sync origin total")?;
    let origin_short = required.checked_sub(1).ok_or("sync short capacity")?;
    let origin_and_holder = required
        .checked_add(enclave_os_common::tls_hybrid_kx::hybrid_kx_client_start_bytes())
        .ok_or("sync hybrid holder bound")?;
    for (capacity, expected) in [
        (origin_short, "HTTPS TLS origin allocation refused"),
        (required, "TLS init failed: TLS allocation refused"),
        (
            origin_and_holder,
            "TLS init failed: received corrupt message of type AllocationFailed",
        ),
    ] {
        let isolated =
            AllocationPoolV1::try_new_with_release(capacity, None).ok_or("sync isolated root")?;
        let mut io = RefuseTls {
            pool: &isolated,
            connects: 0,
            closes: 0,
            sends: 0,
            retained: 0,
        };
        let error = https_fetch_authorized_interruptible_detailed(
            &mut io,
            &request,
            &roots,
            None,
            &mut authorize,
            Some(&isolated),
        )
        .err()
        .ok_or("sync admitted unavailable origin/child")?;
        if error.phase != HttpsFetchFailurePhase::TlsBeforeDispatch
            || error.to_string() != expected
            || error.request_may_have_been_dispatched()
            || (io.connects, io.closes, io.sends) != (1, 1, 0)
            || isolated.used() != 0
        {
            std::println!(
                "SYNC-TLS-ALLOCATION: expected={expected:?} observed={error} phase={:?} transport={:?} retained={}",
                error.phase,
                (io.connects, io.closes, io.sends),
                isolated.used(),
            );
            return Err("sync refused constructor changed phase, transport or refund");
        }
    }
    if authorizations != 0 || pool.used() != before {
        return Err("sync refusal dispatched authorization or leaked original pool");
    }
    Ok(())
}
