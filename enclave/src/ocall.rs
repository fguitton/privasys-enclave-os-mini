// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! OCall wrappers – safe Rust interfaces to host services.
//!
//! Most host calls go through the shared-memory SPSC queue via `RpcClient`.
//! `ocall_notify()` wakes the host dispatcher, while the monotonic-clock
//! sampler deliberately uses the SDK time OCALL directly so it cannot contend
//! for the single control-RPC slot.
//!
//! The public API is kept identical so that `ratls/`, `https/`, and
//! `kvstore/` code does not need any changes.

use std::string::String;
use std::vec::Vec;

use crate::rpc_client::RpcClient;
use crate::untrusted_time::{checked_monotonic_millis, MonotonicTimespecError};
use sgx_types::error::SgxStatus;
use sgx_types::types::timespec;

const CLOCK_MONOTONIC: i32 = 1;

extern "C" {
    /// Trusted bridge generated from the imported `sgx_time.edl` interface.
    fn u_clock_gettime_ocall(
        result: *mut i32,
        error: *mut i32,
        clk_id: i32,
        tp: *mut timespec,
    ) -> SgxStatus;
}

/// Why an untrusted monotonic-clock sample could not be accepted.
///
/// The host remains free to lie about an otherwise well-formed value. Callers
/// must therefore use this clock only as a liveness delay, never as security
/// authority, and must reject backwards samples relative to their own last
/// accepted observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UntrustedMonotonicClockError {
    /// The enclave-to-host transition itself failed.
    OcallTransport(SgxStatus),
    /// The host `clock_gettime` call failed with this errno.
    Host(i32),
    /// A host supplied a negative `tv_sec`.
    NegativeSeconds,
    /// A host supplied `tv_nsec` outside the POSIX range.
    InvalidNanoseconds,
    /// The valid-looking fields do not fit in the public millisecond type.
    MillisecondOverflow,
}

fn monotonic_sample() -> Result<timespec, UntrustedMonotonicClockError> {
    let mut result = -1;
    let mut error = 0;
    let mut sample = timespec::default();
    let status =
        unsafe { u_clock_gettime_ocall(&mut result, &mut error, CLOCK_MONOTONIC, &mut sample) };

    if !status.is_success() {
        return Err(UntrustedMonotonicClockError::OcallTransport(status));
    }
    if result != 0 {
        return Err(UntrustedMonotonicClockError::Host(error));
    }

    Ok(sample)
}

/// Diagnostic only. An untrusted sample must never influence dispatch or authorization.
#[cfg(feature = "request-costs")]
pub(crate) fn untrusted_monotonic_nanos() -> Option<u64> {
    let sample = monotonic_sample().ok()?;
    let nanos = u64::try_from(sample.tv_nsec).ok()?;
    const SECOND: u64 = 1_000_000_000;
    if nanos >= SECOND {
        return None;
    }
    u64::try_from(sample.tv_sec)
        .ok()?
        .checked_mul(SECOND)?
        .checked_add(nanos)
}

/// Sample the host's untrusted `CLOCK_MONOTONIC` value in milliseconds.
///
/// Unlike `std::time::Instant` in the pinned SGX sysroot, this boundary never
/// unwraps an OCALL failure and never constructs an SDK time value before
/// validating both fields. Malformed host output is reported without panicking.
/// The conversion intentionally rounds down sub-millisecond precision.
pub fn untrusted_monotonic_millis() -> Result<u64, UntrustedMonotonicClockError> {
    let sample = monotonic_sample()?;
    checked_monotonic_millis(sample.tv_sec, sample.tv_nsec).map_err(|error| match error {
        MonotonicTimespecError::NegativeSeconds => UntrustedMonotonicClockError::NegativeSeconds,
        MonotonicTimespecError::InvalidNanoseconds => {
            UntrustedMonotonicClockError::InvalidNanoseconds
        }
        MonotonicTimespecError::MillisecondOverflow => {
            UntrustedMonotonicClockError::MillisecondOverflow
        }
    })
}

// ---------------------------------------------------------------------------
//  Global RPC client accessor
// ---------------------------------------------------------------------------

/// Access the control RPC client (set during `ecall_init_control_channel`).
fn rpc() -> &'static RpcClient {
    crate::control_rpc_client_ref()
}

// ==========================================================================
//  Network wrappers
// ==========================================================================

/// Create a TCP listener, bind, and listen. Returns a socket handle.
pub fn net_tcp_listen(port: u16, backlog: i32) -> Result<i32, i32> {
    rpc().net_tcp_listen(port, backlog)
}

/// Accept an incoming TCP connection. Returns (client_fd, peer_address).
pub fn net_tcp_accept(listener_fd: i32) -> Result<(i32, String), i32> {
    rpc().net_tcp_accept(listener_fd)
}

/// Connect to a remote TCP endpoint. Returns a socket handle.
pub fn net_tcp_connect(host: &str, port: u16) -> Result<i32, i32> {
    rpc().net_tcp_connect(host, port)
}

/// Send data on a socket. Returns the number of bytes sent.
pub fn net_send(fd: i32, data: &[u8]) -> Result<usize, i32> {
    rpc().net_send(fd, data)
}

/// Receive data from a socket. Returns the bytes read.
pub fn net_recv(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    let result = rpc().net_recv(fd, buf.len() as u32)?;
    let copy_len = result.len().min(buf.len());
    buf[..copy_len].copy_from_slice(&result[..copy_len]);
    Ok(copy_len)
}

/// Close a socket.
pub fn net_close(fd: i32) {
    rpc().net_close(fd);
}

// ==========================================================================
//  KV store wrappers
// ==========================================================================

/// Store an encrypted KV pair on the host in the given table.
pub fn kv_store_put(table: &[u8], enc_key: &[u8], enc_val: &[u8]) -> Result<(), i32> {
    rpc().kv_put(table, enc_key, enc_val)
}

/// Control-only synchronous write of ciphertext. The caller must seal before
/// crossing this boundary; host acknowledgement is not rollback resistance.
pub fn kv_store_put_durable(table: &[u8], key: &[u8], value: &[u8]) -> Result<(), i32> {
    rpc().kv_put_durable(table, key, value)
}

/// Current sealed configuration uses explicitly admitted persistence buffers.
pub(crate) fn config_store_get(
    pool: &std::sync::Arc<enclave_os_common::allocation::AllocationPoolV1>,
    table: &[u8],
    key: &[u8],
) -> Result<Option<crate::rpc_client::ConfigResponse>, i32> {
    rpc().config_kv_get(pool, table, key)
}

pub(crate) fn config_store_put(
    pool: &std::sync::Arc<enclave_os_common::allocation::AllocationPoolV1>,
    table: &[u8],
    key: &[u8],
    value: &[u8],
) -> Result<(), i32> {
    rpc().config_kv_put(pool, table, key, value)
}

/// Get an encrypted value from the host. Returns None if not found.
pub fn kv_store_get(
    table: &[u8],
    enc_key: &[u8],
    _max_val_size: usize,
) -> Result<Option<Vec<u8>>, i32> {
    // max_val_size is no longer needed – the RPC response carries the full value
    rpc().kv_get(table, enc_key)
}

/// Get a retained KV response using the caller's exact-sized physical owner.
/// The range addresses payload within that same allocation; no detach/copy.
/// # Errors
/// Preserves request/status refusals and returns the caller backing refusal after
/// consuming the matching response and releasing its request reservation.
pub fn kv_store_get_into<B: AsRef<[u8]> + AsMut<[u8]>>(
    table: &[u8],
    key: &[u8],
    owner: impl FnMut(usize) -> Result<B, i32>,
) -> Result<Option<(B, core::ops::Range<usize>)>, i32> {
    rpc().kv_get_into(table, key, owner)
}

/// Delete an encrypted KV entry on the host.
pub fn kv_store_delete(table: &[u8], enc_key: &[u8]) -> Result<bool, i32> {
    rpc().kv_delete(table, enc_key)
}

/// List keys in a table, optionally filtered by prefix.
pub fn kv_store_list_keys(table: &[u8], prefix: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
    rpc().kv_list_keys(table, prefix)
}

/// Apply a batch of puts/deletes atomically on the host (RocksDB WriteBatch).
pub fn kv_store_write_batch(
    table: &[u8],
    ops: &[enclave_os_common::rpc::KvBatchOp],
) -> Result<(), i32> {
    rpc().kv_write_batch(table, ops)
}

/// Borrow bounded opaque puts; uses the original control RPC and staged write.
pub fn kv_store_put_batch_borrowed(
    table: &[u8],
    records: &[(&[u8], &[u8])],
    bounds: enclave_os_common::rpc::KvPutBatchBounds,
) -> Result<(), i32> {
    rpc().kv_put_batch_borrowed(table, records, bounds)
}

/// Fetch several keys in one host round trip. Results are in request order.
pub fn kv_store_multi_get(table: &[u8], keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>, i32> {
    rpc().kv_multi_get(table, keys)
}

/// Request-bound batches; missing values remain explicit for the trusted owner.
pub fn kv_store_multi_get_bounded(
    table: &[u8],
    keys: &[&[u8]],
    maxima: &[usize],
) -> Result<Vec<Option<Vec<u8>>>, i32> {
    rpc().kv_multi_get_bounded(table, keys, maxima)
}

/// Range scan `[start, end)` returning key-value pairs, ascending.
pub fn kv_store_scan(
    table: &[u8],
    start: &[u8],
    end: &[u8],
    limit: u32,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, i32> {
    rpc().kv_scan(table, start, end, limit)
}

// ==========================================================================
//  Utility wrappers
// ==========================================================================

/// Get the current UNIX timestamp from the host.
pub fn get_current_time() -> Result<u64, i32> {
    rpc().get_current_time()
}

/// Log a message via the host.
pub fn log(level: enclave_os_common::types::LogLevel, message: &str) {
    let level_u8 = match level {
        enclave_os_common::types::LogLevel::Trace => 0,
        enclave_os_common::types::LogLevel::Debug => 1,
        enclave_os_common::types::LogLevel::Info => 2,
        enclave_os_common::types::LogLevel::Warn => 3,
        enclave_os_common::types::LogLevel::Error => 4,
    };
    rpc().log(level_u8, message);
}

/// Convenience macros for logging (enclave-side).
#[macro_export]
macro_rules! enclave_log_info {
    ($($arg:tt)*) => {
        $crate::ocall::log(
            enclave_os_common::types::LogLevel::Info,
            &format!($($arg)*)
        )
    };
}

#[macro_export]
macro_rules! enclave_log_error {
    ($($arg:tt)*) => {
        $crate::ocall::log(
            enclave_os_common::types::LogLevel::Error,
            &format!($($arg)*)
        )
    };
}

#[macro_export]
macro_rules! enclave_log_debug {
    ($($arg:tt)*) => {
        $crate::ocall::log(
            enclave_os_common::types::LogLevel::Debug,
            &format!($($arg)*)
        )
    };
}
