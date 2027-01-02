// Copyright (c) Florian Guitton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! RPC protocol over SPSC shared-memory queues.
//!
//! Replaces all individual OCALLs with a single message-passing interface.
//! The enclave serializes an `RpcRequest` into the `enc_to_host` queue;
//! the host deserializes, dispatches, and writes an `RpcResponse` back
//! into the `host_to_enc` queue.
//!
//! # Wire format
//!
//! ```text
//! Request:  [8: req_id (LE u64)] [2: method (LE u16)] [4: payload_len (LE u32)] [payload...]
//! Response: [8: req_id (LE u64)] [4: status (LE i32)]  [4: payload_len (LE u32)] [payload...]
//! ```
//!
//! Total request header:  14 bytes
//! Total response header: 16 bytes
//!
//! The payload is method-specific, serialized with a compact binary encoding
//! (postcard/serde or hand-rolled, depending on no_std constraints).

#[cfg(feature = "sgx")]
use alloc::{string::String, string::ToString, vec::Vec};

use serde::{Deserialize, Serialize};

/// Prefix of the diagnostic payload for a zero-byte SIM execution send reply.
pub const SIM_SEND_PRESSURE_REPLY: &[u8] = b"SIM-SEND-PRESSURE-1";

// ========================================================================
//  Method IDs
// ========================================================================

/// All RPC methods the enclave can call on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum RpcMethod {
    // -- Network --
    NetTcpListen = 0x0100,
    NetTcpAccept = 0x0101,
    NetTcpConnect = 0x0102,
    NetSend = 0x0103,
    NetRecv = 0x0104,
    NetClose = 0x0105,

    // -- KV Store --
    KvPut = 0x0200,
    KvGet = 0x0201,
    KvDelete = 0x0202,
    KvListKeys = 0x0203,
    KvWriteBatch = 0x0204,
    KvMultiGet = 0x0205,
    KvScan = 0x0206,
    /// Control-role-only synchronous write of an opaque sealed value.
    KvPutDurable = 0x0207,
    /// Execution-owned private scratch storage, distinct from BFT persistence.
    WorkerStorage = 0x0208,

    // -- Utility --
    GetCurrentTime = 0x0300,
    Log = 0x0301,

    // -- Attestation (DCAP quoting) --
    QeGetTargetInfo = 0x0400,
    QeGetQuote = 0x0401,

    // -- Lifecycle --
    Shutdown = 0xFF00,
}

impl RpcMethod {
    pub fn from_u16(val: u16) -> Option<Self> {
        match val {
            0x0100 => Some(Self::NetTcpListen),
            0x0101 => Some(Self::NetTcpAccept),
            0x0102 => Some(Self::NetTcpConnect),
            0x0103 => Some(Self::NetSend),
            0x0104 => Some(Self::NetRecv),
            0x0105 => Some(Self::NetClose),
            0x0200 => Some(Self::KvPut),
            0x0201 => Some(Self::KvGet),
            0x0202 => Some(Self::KvDelete),
            0x0203 => Some(Self::KvListKeys),
            0x0204 => Some(Self::KvWriteBatch),
            0x0205 => Some(Self::KvMultiGet),
            0x0206 => Some(Self::KvScan),
            0x0207 => Some(Self::KvPutDurable),
            0x0208 => Some(Self::WorkerStorage),
            0x0300 => Some(Self::GetCurrentTime),
            0x0301 => Some(Self::Log),
            0x0400 => Some(Self::QeGetTargetInfo),
            0x0401 => Some(Self::QeGetQuote),
            0xFF00 => Some(Self::Shutdown),
            _ => None,
        }
    }
}

// ========================================================================
//  Request / Response wire encoding
// ========================================================================

/// Request header size in bytes: req_id(8) + method(2) + payload_len(4) = 14.
pub const REQ_HEADER_SIZE: usize = 14;

/// Response header size in bytes: req_id(8) + status(4) + payload_len(4) = 16.
pub const RESP_HEADER_SIZE: usize = 16;

/// Validate complete RPC framing before allocation or endpoint reservation.
pub fn framed_payload_len_valid(payload: usize, header: usize, message_maximum: usize) -> bool {
    payload <= u32::MAX as usize
        && payload
            .checked_add(header)
            .is_some_and(|bytes| bytes <= message_maximum.min(crate::queue::MAX_MSG_SIZE as usize))
}

pub fn encode_request_bounded(
    req_id: u64,
    method: RpcMethod,
    payload: &[u8],
    message_maximum: usize,
) -> Option<Vec<u8>> {
    if !framed_payload_len_valid(payload.len(), REQ_HEADER_SIZE, message_maximum) {
        return None;
    }
    Some(encode_request(req_id, method, payload))
}

pub fn encode_response_bounded(
    req_id: u64,
    status: i32,
    payload: &[u8],
    message_maximum: usize,
) -> Option<Vec<u8>> {
    if !framed_payload_len_valid(payload.len(), RESP_HEADER_SIZE, message_maximum) {
        return None;
    }
    Some(encode_response(req_id, status, payload))
}

/// Encode an RPC request into a byte buffer.
///
/// Format: `[u64 req_id LE] [u16 method LE] [u32 payload_len LE] [payload]`
pub fn encode_request(req_id: u64, method: RpcMethod, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(REQ_HEADER_SIZE + payload.len());
    append_request(&mut buf, req_id, method, payload);
    buf
}

fn append_request(buf: &mut Vec<u8>, req_id: u64, method: RpcMethod, payload: &[u8]) {
    let mut header = [0; REQ_HEADER_SIZE];
    write_request_header(&mut header, req_id, method, payload.len() as u32);
    buf.extend_from_slice(&header);
    buf.extend_from_slice(payload);
}

fn write_request_header(header: &mut [u8], req_id: u64, method: RpcMethod, payload_len: u32) {
    let id_end = core::mem::size_of::<u64>();
    let method_end = id_end + core::mem::size_of::<u16>();
    header[..id_end].copy_from_slice(&req_id.to_le_bytes());
    header[id_end..method_end].copy_from_slice(&(method as u16).to_le_bytes());
    header[method_end..REQ_HEADER_SIZE].copy_from_slice(&payload_len.to_le_bytes());
}

/// Encode the current frame directly into admitted storage. Each part is an
/// existing borrowed payload segment; no intermediate payload or frame grows.
/// All bounds are checked before the destination is mutated.
pub fn encode_request_parts_into_bounded(
    req_id: u64,
    method: RpcMethod,
    parts: &[&[u8]],
    maximum: usize,
    output: &mut [u8],
) -> Option<usize> {
    let payload_len = parts
        .iter()
        .try_fold(0_usize, |total, part| total.checked_add(part.len()))?;
    if !framed_payload_len_valid(payload_len, REQ_HEADER_SIZE, maximum) {
        return None;
    }
    let length = REQ_HEADER_SIZE.checked_add(payload_len)?;
    if output.len() < length {
        return None;
    }
    let payload_len = u32::try_from(payload_len).ok()?;
    write_request_header(&mut output[..REQ_HEADER_SIZE], req_id, method, payload_len);
    let mut position = REQ_HEADER_SIZE;
    for part in parts {
        let end = position.checked_add(part.len())?;
        output[position..end].copy_from_slice(part);
        position = end;
    }
    Some(length)
}

/// Encode using the original request writer into already admitted storage.
/// Returns `None` before mutation if the complete wire or backing is too small.
/// This method never grows the buffer or allocates.
pub fn encode_request_into_bounded(
    req_id: u64,
    method: RpcMethod,
    payload: &[u8],
    maximum: usize,
    buffer: &mut Vec<u8>,
) -> Option<()> {
    if !framed_payload_len_valid(payload.len(), REQ_HEADER_SIZE, maximum) {
        return None;
    }
    let length = REQ_HEADER_SIZE.checked_add(payload.len())?;
    if buffer.capacity() < length {
        return None;
    }
    buffer.resize(length, 0);
    encode_request_parts_into_bounded(req_id, method, &[payload], maximum, buffer)?;
    Some(())
}

/// Decode an RPC request header. Returns `(req_id, method, payload)`.
pub fn decode_request(data: &[u8]) -> Option<(u64, RpcMethod, &[u8])> {
    if data.len() < REQ_HEADER_SIZE {
        return None;
    }
    let req_id = u64::from_le_bytes(data[0..8].try_into().ok()?);
    let method_raw = u16::from_le_bytes(data[8..10].try_into().ok()?);
    let payload_len = u32::from_le_bytes(data[10..14].try_into().ok()?) as usize;
    let method = RpcMethod::from_u16(method_raw)?;

    if data.len() < REQ_HEADER_SIZE + payload_len {
        return None;
    }
    let payload = &data[REQ_HEADER_SIZE..REQ_HEADER_SIZE + payload_len];
    Some((req_id, method, payload))
}

/// Encode an RPC response.
///
/// Format: `[u64 req_id LE] [i32 status LE] [u32 payload_len LE] [payload]`
pub fn encode_response(req_id: u64, status: i32, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(RESP_HEADER_SIZE + payload.len());
    buf.extend_from_slice(&req_id.to_le_bytes());
    buf.extend_from_slice(&status.to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

/// Decode an RPC response header. Returns `(req_id, status, payload)`.
pub fn decode_response(data: &[u8]) -> Option<(u64, i32, &[u8])> {
    let (request, status, payload) = decode_response_header(data, data.len())?;
    Some((request, status, &data[payload]))
}

/// Validate the current response header against a separately bounded complete
/// frame length. Extra bytes retain the ordinary decoder's existing semantics.
pub fn decode_response_header(
    header: &[u8],
    frame_length: usize,
) -> Option<(u64, i32, core::ops::Range<usize>)> {
    if header.len() < RESP_HEADER_SIZE || frame_length < RESP_HEADER_SIZE {
        return None;
    }
    let request = u64::from_le_bytes(header[..8].try_into().ok()?);
    let status = i32::from_le_bytes(header[8..12].try_into().ok()?);
    let length = u32::from_le_bytes(header[12..16].try_into().ok()?) as usize;
    let end = RESP_HEADER_SIZE.checked_add(length)?;
    (end <= frame_length).then_some((request, status, RESP_HEADER_SIZE..end))
}

mod honest;
pub use honest::*;
mod durable;
pub use durable::*;
#[cfg(test)]
mod client_tests;

// ========================================================================
//  Typed request/response payloads (compact binary encoding)
// ========================================================================

// We use a minimal hand-rolled binary encoding for each method's arguments
// and return values. This avoids pulling in a heavy serialization framework
// in the enclave (postcard is an alternative if more complex types are needed).

// -- NetTcpListen --
pub fn encode_net_tcp_listen_req(port: u16, backlog: i32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(6);
    buf.extend_from_slice(&port.to_le_bytes());
    buf.extend_from_slice(&backlog.to_le_bytes());
    buf
}
pub fn decode_net_tcp_listen_req(p: &[u8]) -> Option<(u16, i32)> {
    if p.len() < 6 {
        return None;
    }
    let port = u16::from_le_bytes(p[0..2].try_into().ok()?);
    let backlog = i32::from_le_bytes(p[2..6].try_into().ok()?);
    Some((port, backlog))
}
/// Response payload for listen: just the fd (4 bytes), status carries error.
pub fn encode_fd(fd: i32) -> Vec<u8> {
    fd.to_le_bytes().to_vec()
}
pub fn decode_fd(p: &[u8]) -> Option<i32> {
    if p.len() < 4 {
        return None;
    }
    Some(i32::from_le_bytes(p[0..4].try_into().ok()?))
}

// -- NetTcpAccept --
pub fn encode_net_tcp_accept_req(listener_fd: i32) -> Vec<u8> {
    listener_fd.to_le_bytes().to_vec()
}
pub fn decode_net_tcp_accept_req(p: &[u8]) -> Option<i32> {
    decode_fd(p)
}
/// Response: [i32 client_fd] [peer_addr as utf8 string]
pub fn encode_net_tcp_accept_resp(client_fd: i32, peer_addr: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + peer_addr.len());
    buf.extend_from_slice(&client_fd.to_le_bytes());
    buf.extend_from_slice(peer_addr.as_bytes());
    buf
}
pub fn decode_net_tcp_accept_resp(p: &[u8]) -> Option<(i32, String)> {
    if p.len() < 4 {
        return None;
    }
    let fd = i32::from_le_bytes(p[0..4].try_into().ok()?);
    let addr = core::str::from_utf8(&p[4..]).ok()?.to_string();
    Some((fd, addr))
}

// -- NetTcpConnect --
/// Payload: [u16 port] [host as utf8]
pub fn encode_net_tcp_connect_req(host: &str, port: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(2 + host.len());
    buf.extend_from_slice(&port.to_le_bytes());
    buf.extend_from_slice(host.as_bytes());
    buf
}
pub fn decode_net_tcp_connect_req(p: &[u8]) -> Option<(String, u16)> {
    if p.len() < 2 {
        return None;
    }
    let port = u16::from_le_bytes(p[0..2].try_into().ok()?);
    let host = core::str::from_utf8(&p[2..]).ok()?.to_string();
    Some((host, port))
}

// -- NetSend --
/// Payload: [i32 fd] [data bytes]
pub fn encode_net_send_req(fd: i32, data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + data.len());
    buf.extend_from_slice(&fd.to_le_bytes());
    buf.extend_from_slice(data);
    buf
}
pub fn decode_net_send_req(p: &[u8]) -> Option<(i32, &[u8])> {
    if p.len() < 4 {
        return None;
    }
    let fd = i32::from_le_bytes(p[0..4].try_into().ok()?);
    Some((fd, &p[4..]))
}
/// Response: number of bytes sent (i32)
pub fn encode_i32(v: i32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}
pub fn decode_i32(p: &[u8]) -> Option<i32> {
    if p.len() < 4 {
        return None;
    }
    Some(i32::from_le_bytes(p[0..4].try_into().ok()?))
}

// -- NetRecv --
/// Payload: [i32 fd] [u32 max_len]
pub fn encode_net_recv_req(fd: i32, max_len: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8);
    buf.extend_from_slice(&fd.to_le_bytes());
    buf.extend_from_slice(&max_len.to_le_bytes());
    buf
}
pub fn decode_net_recv_req(p: &[u8]) -> Option<(i32, u32)> {
    if p.len() < 8 {
        return None;
    }
    let fd = i32::from_le_bytes(p[0..4].try_into().ok()?);
    let max_len = u32::from_le_bytes(p[4..8].try_into().ok()?);
    Some((fd, max_len))
}
// Response payload: the raw bytes received (or empty if error/status != 0)

// -- NetClose --
/// Payload: just fd
pub fn encode_net_close_req(fd: i32) -> Vec<u8> {
    fd.to_le_bytes().to_vec()
}
pub fn decode_net_close_req(p: &[u8]) -> Option<i32> {
    decode_fd(p)
}

// -- KvPut --
/// Payload: [u16 table_len] [table] [u32 key_len] [key] [value]
pub fn encode_kv_put_req(table: &[u8], key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(2 + table.len() + 4 + key.len() + value.len());
    buf.extend_from_slice(&(table.len() as u16).to_le_bytes());
    buf.extend_from_slice(table);
    buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
    buf.extend_from_slice(key);
    buf.extend_from_slice(value);
    buf
}
pub fn decode_kv_put_req(p: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    if p.len() < 2 {
        return None;
    }
    let table_len = u16::from_le_bytes(p[0..2].try_into().ok()?) as usize;
    if p.len() < 2 + table_len + 4 {
        return None;
    }
    let table = &p[2..2 + table_len];
    let off = 2 + table_len;
    let key_len = u32::from_le_bytes(p[off..off + 4].try_into().ok()?) as usize;
    if p.len() < off + 4 + key_len {
        return None;
    }
    let key = &p[off + 4..off + 4 + key_len];
    let value = &p[off + 4 + key_len..];
    Some((table, key, value))
}

// -- KvGet --
/// Payload: [u16 table_len] [table] [key]
/// Response payload: the value bytes (status=1 if not found, status=0 if found)
pub fn encode_kv_get_req(table: &[u8], key: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(2 + table.len() + key.len());
    buf.extend_from_slice(&(table.len() as u16).to_le_bytes());
    buf.extend_from_slice(table);
    buf.extend_from_slice(key);
    buf
}
pub fn decode_kv_get_req(p: &[u8]) -> Option<(&[u8], &[u8])> {
    if p.len() < 2 {
        return None;
    }
    let table_len = u16::from_le_bytes(p[0..2].try_into().ok()?) as usize;
    if p.len() < 2 + table_len {
        return None;
    }
    let table = &p[2..2 + table_len];
    let key = &p[2 + table_len..];
    Some((table, key))
}

// -- KvDelete --
/// Payload: [u16 table_len] [table] [key]
/// Response: status=0 deleted, status=1 not found
pub fn encode_kv_delete_req(table: &[u8], key: &[u8]) -> Vec<u8> {
    encode_kv_get_req(table, key) // same wire format
}
pub fn decode_kv_delete_req(p: &[u8]) -> Option<(&[u8], &[u8])> {
    decode_kv_get_req(p) // same wire format
}

// -- KvListKeys --
/// Request payload: [u16 table_len] [table] [prefix (optional)]
/// Response payload: [u32 count] { [u32 key_len] [key] }*
pub fn encode_kv_list_keys_req(table: &[u8], prefix: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(2 + table.len() + prefix.len());
    buf.extend_from_slice(&(table.len() as u16).to_le_bytes());
    buf.extend_from_slice(table);
    buf.extend_from_slice(prefix);
    buf
}
pub fn decode_kv_list_keys_req(p: &[u8]) -> Option<(&[u8], &[u8])> {
    decode_kv_get_req(p) // same layout: table + remaining bytes = prefix
}
pub fn encode_kv_list_keys_resp(keys: &[&[u8]]) -> Vec<u8> {
    let total: usize = keys.iter().map(|k| 4 + k.len()).sum();
    let mut buf = Vec::with_capacity(4 + total);
    buf.extend_from_slice(&(keys.len() as u32).to_le_bytes());
    for key in keys {
        buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
        buf.extend_from_slice(key);
    }
    buf
}
pub fn decode_kv_list_keys_resp(p: &[u8]) -> Option<Vec<Vec<u8>>> {
    if p.len() < 4 {
        return None;
    }
    let count = u32::from_le_bytes(p[0..4].try_into().ok()?) as usize;
    let mut off = 4;
    let mut keys = Vec::with_capacity(count);
    for _ in 0..count {
        if off + 4 > p.len() {
            return None;
        }
        let kl = u32::from_le_bytes(p[off..off + 4].try_into().ok()?) as usize;
        off += 4;
        if off + kl > p.len() {
            return None;
        }
        keys.push(p[off..off + kl].to_vec());
        off += kl;
    }
    Some(keys)
}

// -- KvWriteBatch --
/// One operation in a KV write batch: a put or a delete.
///
/// The whole batch is applied atomically by the host (RocksDB `WriteBatch`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvBatchOp {
    Put { key: Vec<u8>, value: Vec<u8> },
    Delete { key: Vec<u8> },
}

/// Request payload:
/// `[u16 table_len] [table] [u32 count] { [u8 op] [u32 key_len] [key] ([u32 val_len] [value] if op == 0) }*`
/// op: 0 = put, 1 = delete.
/// Response: no payload; status 0 = whole batch committed, else nothing was.
pub fn encode_kv_write_batch_req(table: &[u8], ops: &[KvBatchOp]) -> Vec<u8> {
    let total: usize = ops
        .iter()
        .map(|op| match op {
            KvBatchOp::Put { key, value } => 1 + 4 + key.len() + 4 + value.len(),
            KvBatchOp::Delete { key } => 1 + 4 + key.len(),
        })
        .sum();
    let mut buf = Vec::with_capacity(2 + table.len() + 4 + total);
    buf.extend_from_slice(&(table.len() as u16).to_le_bytes());
    buf.extend_from_slice(table);
    buf.extend_from_slice(&(ops.len() as u32).to_le_bytes());
    for op in ops {
        match op {
            KvBatchOp::Put { key, value } => {
                buf.push(0);
                buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
                buf.extend_from_slice(key);
                buf.extend_from_slice(&(value.len() as u32).to_le_bytes());
                buf.extend_from_slice(value);
            }
            KvBatchOp::Delete { key } => {
                buf.push(1);
                buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
                buf.extend_from_slice(key);
            }
        }
    }
    buf
}
pub fn decode_kv_write_batch_req(p: &[u8]) -> Option<(&[u8], Vec<KvBatchOp>)> {
    if p.len() < 2 {
        return None;
    }
    let table_len = u16::from_le_bytes(p[0..2].try_into().ok()?) as usize;
    if p.len() < 2 + table_len + 4 {
        return None;
    }
    let table = &p[2..2 + table_len];
    let mut off = 2 + table_len;
    let count = u32::from_le_bytes(p[off..off + 4].try_into().ok()?) as usize;
    off += 4;
    let mut ops = Vec::with_capacity(count);
    for _ in 0..count {
        if off + 5 > p.len() {
            return None;
        }
        let tag = p[off];
        let key_len = u32::from_le_bytes(p[off + 1..off + 5].try_into().ok()?) as usize;
        off += 5;
        if off + key_len > p.len() {
            return None;
        }
        let key = p[off..off + key_len].to_vec();
        off += key_len;
        match tag {
            0 => {
                if off + 4 > p.len() {
                    return None;
                }
                let val_len = u32::from_le_bytes(p[off..off + 4].try_into().ok()?) as usize;
                off += 4;
                if off + val_len > p.len() {
                    return None;
                }
                let value = p[off..off + val_len].to_vec();
                off += val_len;
                ops.push(KvBatchOp::Put { key, value });
            }
            1 => ops.push(KvBatchOp::Delete { key }),
            _ => return None,
        }
    }
    Some((table, ops))
}

// -- KvMultiGet --
/// Request payload: `[u16 table_len] [table] [u32 count] { [u32 key_len] [key] }*`
/// Response payload: `[u32 count] { [u8 present] ([u32 val_len] [value] if present == 1) }*`
/// Results are in request order.
pub fn encode_kv_multi_get_req(table: &[u8], keys: &[&[u8]]) -> Vec<u8> {
    let total: usize = keys.iter().map(|k| 4 + k.len()).sum();
    let mut buf = Vec::with_capacity(2 + table.len() + 4 + total);
    buf.extend_from_slice(&(table.len() as u16).to_le_bytes());
    buf.extend_from_slice(table);
    buf.extend_from_slice(&(keys.len() as u32).to_le_bytes());
    for key in keys {
        buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
        buf.extend_from_slice(key);
    }
    buf
}
pub fn decode_kv_multi_get_req(p: &[u8]) -> Option<(&[u8], Vec<&[u8]>)> {
    if p.len() < 2 {
        return None;
    }
    let table_len = u16::from_le_bytes(p[0..2].try_into().ok()?) as usize;
    if p.len() < 2 + table_len + 4 {
        return None;
    }
    let table = &p[2..2 + table_len];
    let mut off = 2 + table_len;
    let count = u32::from_le_bytes(p[off..off + 4].try_into().ok()?) as usize;
    off += 4;
    let mut keys = Vec::with_capacity(count);
    for _ in 0..count {
        if off + 4 > p.len() {
            return None;
        }
        let kl = u32::from_le_bytes(p[off..off + 4].try_into().ok()?) as usize;
        off += 4;
        if off + kl > p.len() {
            return None;
        }
        keys.push(&p[off..off + kl]);
        off += kl;
    }
    Some((table, keys))
}
pub fn encode_kv_multi_get_resp(values: &[Option<Vec<u8>>]) -> Vec<u8> {
    let total: usize = values
        .iter()
        .map(|v| 1 + v.as_ref().map_or(0, |v| 4 + v.len()))
        .sum();
    let mut buf = Vec::with_capacity(4 + total);
    buf.extend_from_slice(&(values.len() as u32).to_le_bytes());
    for value in values {
        match value {
            Some(v) => {
                buf.push(1);
                buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
                buf.extend_from_slice(v);
            }
            None => buf.push(0),
        }
    }
    buf
}
pub fn decode_kv_multi_get_resp(p: &[u8]) -> Option<Vec<Option<Vec<u8>>>> {
    if p.len() < 4 {
        return None;
    }
    let count = u32::from_le_bytes(p[0..4].try_into().ok()?) as usize;
    let mut off = 4;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        if off + 1 > p.len() {
            return None;
        }
        let present = p[off];
        off += 1;
        match present {
            0 => values.push(None),
            1 => {
                if off + 4 > p.len() {
                    return None;
                }
                let vl = u32::from_le_bytes(p[off..off + 4].try_into().ok()?) as usize;
                off += 4;
                if off + vl > p.len() {
                    return None;
                }
                values.push(Some(p[off..off + vl].to_vec()));
                off += vl;
            }
            _ => return None,
        }
    }
    Some(values)
}

mod bounded_kv;
pub use bounded_kv::{
    bounded_kv_limits_valid, decode_kv_multi_get_resp_bounded, encode_kv_put_batch_req_borrowed,
    KvPutBatchBounds, MAX_BOUNDED_KV_BYTES, MAX_BOUNDED_KV_ITEMS,
};

// -- KvScan --
/// Request payload:
/// `[u16 table_len] [table] [u32 limit] [u32 start_len] [start] [end]`
/// Range is `[start, end)`; an empty `end` means unbounded. `limit == 0`
/// means "host default cap". Keys are raw stored bytes, sorted ascending.
/// Response payload: `[u32 count] { [u32 key_len] [key] [u32 val_len] [value] }*`
pub fn encode_kv_scan_req(table: &[u8], start: &[u8], end: &[u8], limit: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(2 + table.len() + 4 + 4 + start.len() + end.len());
    buf.extend_from_slice(&(table.len() as u16).to_le_bytes());
    buf.extend_from_slice(table);
    buf.extend_from_slice(&limit.to_le_bytes());
    buf.extend_from_slice(&(start.len() as u32).to_le_bytes());
    buf.extend_from_slice(start);
    buf.extend_from_slice(end);
    buf
}
/// Borrowed table, start, end and limit from the existing scan wire.
pub type KvScanRequest<'a> = (&'a [u8], &'a [u8], &'a [u8], u32);
pub fn decode_kv_scan_req(p: &[u8]) -> Option<KvScanRequest<'_>> {
    if p.len() < 2 {
        return None;
    }
    let table_len = u16::from_le_bytes(p[0..2].try_into().ok()?) as usize;
    if p.len() < 2 + table_len + 8 {
        return None;
    }
    let table = &p[2..2 + table_len];
    let mut off = 2 + table_len;
    let limit = u32::from_le_bytes(p[off..off + 4].try_into().ok()?);
    off += 4;
    let start_len = u32::from_le_bytes(p[off..off + 4].try_into().ok()?) as usize;
    off += 4;
    if off + start_len > p.len() {
        return None;
    }
    let start = &p[off..off + start_len];
    let end = &p[off + start_len..];
    Some((table, start, end, limit))
}
const KV_SCAN_INTEGER_BYTES: usize = core::mem::size_of::<u32>();
const KV_SCAN_ENTRY_LENGTH_BYTES: usize = 2 * KV_SCAN_INTEGER_BYTES;

/// Maximum scan response payload for a page of bounded keys and values.
/// Includes the item count and both lengths per entry. The RPC header and
/// queue frame are accounted for by their respective owners.
pub const fn key_value_scan_payload_bytes(
    items: usize,
    key_bytes: usize,
    value_bytes: usize,
) -> Option<usize> {
    if items > u32::MAX as usize || key_bytes > u32::MAX as usize || value_bytes > u32::MAX as usize
    {
        return None;
    }
    let Some(entry_bytes) = KV_SCAN_ENTRY_LENGTH_BYTES.checked_add(key_bytes) else {
        return None;
    };
    let Some(entry_bytes) = entry_bytes.checked_add(value_bytes) else {
        return None;
    };
    let Some(entries_bytes) = items.checked_mul(entry_bytes) else {
        return None;
    };
    KV_SCAN_INTEGER_BYTES.checked_add(entries_bytes)
}

pub fn encode_kv_scan_resp(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let total: usize = entries
        .iter()
        .map(|(key, value)| KV_SCAN_ENTRY_LENGTH_BYTES + key.len() + value.len())
        .sum();
    let mut buf = Vec::with_capacity(KV_SCAN_INTEGER_BYTES + total);
    buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (key, value) in entries {
        buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
        buf.extend_from_slice(key);
        buf.extend_from_slice(&(value.len() as u32).to_le_bytes());
        buf.extend_from_slice(value);
    }
    buf
}
pub fn decode_kv_scan_resp(p: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    if p.len() < KV_SCAN_INTEGER_BYTES {
        return None;
    }
    let count = u32::from_le_bytes(p[..KV_SCAN_INTEGER_BYTES].try_into().ok()?) as usize;
    let mut off = KV_SCAN_INTEGER_BYTES;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if off + KV_SCAN_INTEGER_BYTES > p.len() {
            return None;
        }
        let kl = u32::from_le_bytes(p[off..off + KV_SCAN_INTEGER_BYTES].try_into().ok()?) as usize;
        off += KV_SCAN_INTEGER_BYTES;
        if off + kl + KV_SCAN_INTEGER_BYTES > p.len() {
            return None;
        }
        let key = p[off..off + kl].to_vec();
        off += kl;
        let vl = u32::from_le_bytes(p[off..off + KV_SCAN_INTEGER_BYTES].try_into().ok()?) as usize;
        off += KV_SCAN_INTEGER_BYTES;
        if off + vl > p.len() {
            return None;
        }
        let value = p[off..off + vl].to_vec();
        off += vl;
        entries.push((key, value));
    }
    Some(entries)
}

// -- GetCurrentTime --
// Request: no payload
/// Response: [u64 timestamp LE]
pub fn encode_u64(v: u64) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}
pub fn decode_u64(p: &[u8]) -> Option<u64> {
    if p.len() < 8 {
        return None;
    }
    Some(u64::from_le_bytes(p[0..8].try_into().ok()?))
}

// -- Log --
/// Payload: [i32 level] [message utf8]
pub fn encode_log_req(level: i32, message: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + message.len());
    buf.extend_from_slice(&level.to_le_bytes());
    buf.extend_from_slice(message.as_bytes());
    buf
}
pub fn decode_log_req(p: &[u8]) -> Option<(i32, &str)> {
    if p.len() < 4 {
        return None;
    }
    let level = i32::from_le_bytes(p[0..4].try_into().ok()?);
    let msg = core::str::from_utf8(&p[4..]).ok()?;
    Some((level, msg))
}

// -- QeGetTargetInfo --
// Request: no payload
// Response: [512 bytes target_info] (sgx_target_info_t)

// -- QeGetQuote --
// Request: the raw SGX report bytes (432 bytes, sgx_report_t)
// Response: the full DCAP Quote v3 bytes (variable length)

// ========================================================================
//  Tests
// ========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // ==============================================================
    //  Request / Response header encoding
    // ==============================================================

    #[test]
    fn test_request_roundtrip() {
        let payload = b"hello";
        let encoded = encode_request(42, RpcMethod::NetTcpListen, payload);
        let (req_id, method, decoded_payload) = decode_request(&encoded).unwrap();
        assert_eq!(req_id, 42);
        assert_eq!(method, RpcMethod::NetTcpListen);
        assert_eq!(decoded_payload, payload);
        let mut supplied = vec![0; encoded.len()];
        assert_eq!(
            encode_request_parts_into_bounded(
                42,
                RpcMethod::NetTcpListen,
                &[b"he", b"l", b"lo"],
                encoded.len(),
                &mut supplied
            ),
            Some(encoded.len())
        );
        assert_eq!(supplied, encoded);
        let unchanged = vec![0xa5; encoded.len()];
        for (maximum, length) in [
            (encoded.len() - 1, encoded.len()),
            (encoded.len(), encoded.len() - 1),
        ] {
            let mut refused = unchanged.clone();
            assert!(encode_request_parts_into_bounded(
                42,
                RpcMethod::NetTcpListen,
                &[b"hello"],
                maximum,
                &mut refused[..length]
            )
            .is_none());
            assert_eq!(refused, unchanged);
        }
        let maximum = crate::queue::max_message_bytes(crate::queue::DEFAULT_QUEUE_CAPACITY);
        let exact = vec![19; maximum - REQ_HEADER_SIZE];
        assert_eq!(
            encode_request_bounded(42, RpcMethod::NetTcpListen, &exact, maximum).unwrap(),
            encode_request(42, RpcMethod::NetTcpListen, &exact),
        );
        assert!(encode_request_bounded(
            42,
            RpcMethod::NetTcpListen,
            &vec![23; exact.len() + 1],
            maximum
        )
        .is_none());
        assert!(!framed_payload_len_valid(
            usize::MAX,
            REQ_HEADER_SIZE,
            maximum
        ));
    }

    #[test]
    fn test_response_roundtrip() {
        let payload = b"world";
        let encoded = encode_response(42, 0, payload);
        let (req_id, status, decoded_payload) = decode_response(&encoded).unwrap();
        assert_eq!(req_id, 42);
        assert_eq!(status, 0);
        assert_eq!(decoded_payload, payload);
        let maximum = crate::queue::max_message_bytes(crate::queue::DEFAULT_QUEUE_CAPACITY);
        assert_eq!(
            encode_response_bounded(42, 0, payload, maximum).unwrap(),
            encoded
        );
        for bytes in [maximum - RESP_HEADER_SIZE - 1, maximum - RESP_HEADER_SIZE] {
            let body = vec![31; bytes];
            let response = encode_response_bounded(42, 0, &body, maximum).unwrap();
            assert_eq!(response, encode_response(42, 0, &body));
            assert_eq!(decode_response(&response), Some((42, 0, body.as_slice())));
        }
        assert!(
            encode_response_bounded(42, 0, &vec![29; maximum - RESP_HEADER_SIZE + 1], maximum)
                .is_none()
        );
        assert!(!framed_payload_len_valid(
            usize::MAX,
            RESP_HEADER_SIZE,
            maximum
        ));
    }

    #[test]
    fn test_request_empty_payload() {
        let encoded = encode_request(1, RpcMethod::Shutdown, &[]);
        assert_eq!(encoded.len(), REQ_HEADER_SIZE);
        let (req_id, method, payload) = decode_request(&encoded).unwrap();
        assert_eq!(req_id, 1);
        assert_eq!(method, RpcMethod::Shutdown);
        assert!(payload.is_empty());
    }

    #[test]
    fn test_response_empty_payload() {
        let encoded = encode_response(99, -1, &[]);
        assert_eq!(encoded.len(), RESP_HEADER_SIZE);
        let (req_id, status, payload) = decode_response(&encoded).unwrap();
        assert_eq!(req_id, 99);
        assert_eq!(status, -1);
        assert!(payload.is_empty());
    }

    #[test]
    fn test_request_truncated_header() {
        assert!(decode_request(&[0u8; 13]).is_none()); // 13 < 14
    }

    #[test]
    fn test_response_truncated_header() {
        assert!(decode_response(&[0u8; 15]).is_none()); // 15 < 16
    }

    #[test]
    fn test_request_truncated_payload() {
        // Header says 100 bytes of payload, but only 5 are present
        let mut buf = encode_request(1, RpcMethod::Log, &[0u8; 100]);
        buf.truncate(REQ_HEADER_SIZE + 5);
        assert!(decode_request(&buf).is_none());
    }

    #[test]
    fn test_response_truncated_payload() {
        let mut buf = encode_response(1, 0, &[0u8; 50]);
        buf.truncate(RESP_HEADER_SIZE + 10);
        assert!(decode_response(&buf).is_none());
    }

    #[test]
    fn test_request_unknown_method() {
        let mut buf = vec![0u8; REQ_HEADER_SIZE];
        // req_id = 1
        buf[0..8].copy_from_slice(&1u64.to_le_bytes());
        // method = 0xBEEF (unknown)
        buf[8..10].copy_from_slice(&0xBEEFu16.to_le_bytes());
        // payload_len = 0
        buf[10..14].copy_from_slice(&0u32.to_le_bytes());
        assert!(decode_request(&buf).is_none());
    }

    #[test]
    fn test_all_method_ids_roundtrip() {
        let methods = [
            RpcMethod::NetTcpListen,
            RpcMethod::NetTcpAccept,
            RpcMethod::NetTcpConnect,
            RpcMethod::NetSend,
            RpcMethod::NetRecv,
            RpcMethod::NetClose,
            RpcMethod::KvPut,
            RpcMethod::KvGet,
            RpcMethod::KvDelete,
            RpcMethod::KvListKeys,
            RpcMethod::KvWriteBatch,
            RpcMethod::KvMultiGet,
            RpcMethod::KvScan,
            RpcMethod::KvPutDurable,
            RpcMethod::GetCurrentTime,
            RpcMethod::Log,
            RpcMethod::Shutdown,
        ];
        for (i, &method) in methods.iter().enumerate() {
            let req_id = (i as u64) + 1;
            let payload = format!("payload_{}", i);
            let encoded = encode_request(req_id, method, payload.as_bytes());
            let (rid, m, p) = decode_request(&encoded).unwrap();
            assert_eq!(rid, req_id);
            assert_eq!(m, method);
            assert_eq!(p, payload.as_bytes());
        }
    }

    #[test]
    fn test_response_negative_status() {
        let encoded = encode_response(5, -42, b"error detail");
        let (req_id, status, payload) = decode_response(&encoded).unwrap();
        assert_eq!(req_id, 5);
        assert_eq!(status, -42);
        assert_eq!(payload, b"error detail");
    }

    fn honest_identity(role: RpcRole, method: RpcMethod) -> HonestRpcIdentity {
        HonestRpcIdentity {
            role,
            node_id: 4,
            node_generation: 7,
            operation_id: 19,
            method,
        }
    }

    #[test]
    fn honest_framed_request_and_response_echo_complete_identity() {
        let identity = honest_identity(RpcRole::Execution, RpcMethod::NetRecv);
        let request = encode_honest_request(identity, b"request").unwrap();
        let decoded = decode_honest_request(&request).unwrap();
        assert_eq!(decoded.identity, identity);
        assert_eq!(decoded.payload, b"request");

        let response = encode_honest_response(identity, -11, b"response").unwrap();
        let decoded = decode_honest_response(&response).unwrap();
        assert_eq!(decoded.identity, identity);
        assert_eq!(decoded.status, -11);
        assert_eq!(decoded.payload, b"response");
    }

    #[test]
    fn honest_framed_codec_rejects_identity_and_bound_mutations() {
        let identity = honest_identity(RpcRole::Control, RpcMethod::KvPutDurable);
        let encoded = encode_honest_response(identity, 0, b"ok").unwrap();

        for offset in [4_usize, 6, 7, 8, 16, 24, 32, 38] {
            let mut mutated = encoded.clone();
            mutated[offset] ^= 0xff;
            assert!(
                decode_honest_response_for(&mutated, identity).is_err(),
                "offset {offset} must be rejected"
            );
        }

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            decode_honest_response(&trailing),
            Err(HonestRpcFrameError::Malformed)
        );
        assert_eq!(
            encode_honest_request(identity, &vec![0; MAX_HONEST_RPC_PAYLOAD_BYTES + 1]),
            Err(HonestRpcFrameError::PayloadBound)
        );
    }

    #[test]
    fn honest_role_method_allowlist_is_closed() {
        assert!(honest_role_allows_method(
            RpcRole::Control,
            RpcMethod::KvPutDurable
        ));
        assert!(!honest_role_allows_method(
            RpcRole::Control,
            RpcMethod::NetRecv
        ));
        assert!(honest_role_allows_method(
            RpcRole::Execution,
            RpcMethod::NetRecv
        ));
        assert!(!honest_role_allows_method(
            RpcRole::Execution,
            RpcMethod::KvPutDurable
        ));
        assert!(!honest_role_allows_method(
            RpcRole::Execution,
            RpcMethod::QeGetQuote
        ));
    }

    #[test]
    fn test_large_req_id() {
        let encoded = encode_request(u64::MAX, RpcMethod::Shutdown, &[]);
        let (req_id, method, _) = decode_request(&encoded).unwrap();
        assert_eq!(req_id, u64::MAX);
        assert_eq!(method, RpcMethod::Shutdown);
    }

    // ==============================================================
    //  Typed payload encoding
    // ==============================================================

    #[test]
    fn test_net_tcp_listen_payload() {
        let encoded = encode_net_tcp_listen_req(443, 128);
        let (port, backlog) = decode_net_tcp_listen_req(&encoded).unwrap();
        assert_eq!(port, 443);
        assert_eq!(backlog, 128);
    }

    #[test]
    fn test_net_tcp_listen_boundary_values() {
        // Port 0 (ephemeral)
        let e = encode_net_tcp_listen_req(0, 0);
        let (p, b) = decode_net_tcp_listen_req(&e).unwrap();
        assert_eq!(p, 0);
        assert_eq!(b, 0);

        // Max port
        let e = encode_net_tcp_listen_req(u16::MAX, i32::MAX);
        let (p, b) = decode_net_tcp_listen_req(&e).unwrap();
        assert_eq!(p, u16::MAX);
        assert_eq!(b, i32::MAX);
    }

    #[test]
    fn test_net_tcp_listen_too_short() {
        assert!(decode_net_tcp_listen_req(&[0u8; 5]).is_none());
    }

    #[test]
    fn test_fd_roundtrip() {
        assert_eq!(decode_fd(&encode_fd(42)).unwrap(), 42);
        assert_eq!(decode_fd(&encode_fd(-1)).unwrap(), -1);
        assert_eq!(decode_fd(&encode_fd(0)).unwrap(), 0);
        assert_eq!(decode_fd(&encode_fd(i32::MAX)).unwrap(), i32::MAX);
        assert_eq!(decode_fd(&encode_fd(i32::MIN)).unwrap(), i32::MIN);
    }

    #[test]
    fn test_kv_put_payload() {
        durable::check_codec();
        let table = b"my_table";
        let key = b"my_key";
        let value = b"my_value";
        let encoded = encode_kv_put_req(table, key, value);
        let (dt, dk, dv) = decode_kv_put_req(&encoded).unwrap();
        assert_eq!(dt, table);
        assert_eq!(dk, key);
        assert_eq!(dv, value);
    }

    #[test]
    fn test_kv_put_empty_value() {
        let encoded = encode_kv_put_req(b"t", b"key", b"");
        let (dt, dk, dv) = decode_kv_put_req(&encoded).unwrap();
        assert_eq!(dt, b"t");
        assert_eq!(dk, b"key");
        assert!(dv.is_empty());
    }

    #[test]
    fn test_kv_put_empty_key() {
        let encoded = encode_kv_put_req(b"t", b"", b"value");
        let (_dt, dk, dv) = decode_kv_put_req(&encoded).unwrap();
        assert!(dk.is_empty());
        assert_eq!(dv, b"value");
    }

    #[test]
    fn test_kv_put_large() {
        let table = b"app:test";
        let key = vec![0xAA; 256];
        let value = vec![0xBB; 64000];
        let encoded = encode_kv_put_req(table, &key, &value);
        let (dt, dk, dv) = decode_kv_put_req(&encoded).unwrap();
        assert_eq!(dt, table);
        assert_eq!(dk, &key[..]);
        assert_eq!(dv, &value[..]);
    }

    #[test]
    fn test_kv_put_truncated() {
        // table_len = 3 but then key_len = 10 with not enough data
        let mut buf = vec![0u8; 2];
        buf[0..2].copy_from_slice(&3u16.to_le_bytes()); // table_len = 3
        buf.extend_from_slice(b"abc"); // table
        buf.extend_from_slice(&10u32.to_le_bytes()); // key_len = 10
        buf.extend_from_slice(&[1, 2]); // only 2 bytes of "key"
        assert!(decode_kv_put_req(&buf).is_none());
    }

    #[test]
    fn test_kv_get_req() {
        let table = b"app:myapp";
        let key = b"some_key";
        let encoded = encode_kv_get_req(table, key);
        let (dt, dk) = decode_kv_get_req(&encoded).unwrap();
        assert_eq!(dt, table);
        assert_eq!(dk, key);
    }

    #[test]
    fn test_kv_list_keys_roundtrip() {
        let table = b"app:test";
        let prefix = b"fs:";
        let encoded = encode_kv_list_keys_req(table, prefix);
        let (dt, dp) = decode_kv_list_keys_req(&encoded).unwrap();
        assert_eq!(dt, table);
        assert_eq!(dp, prefix);
    }

    #[test]
    fn test_kv_list_keys_resp_roundtrip() {
        let keys: &[&[u8]] = &[b"key1", b"key2", b"key3"];
        let encoded = encode_kv_list_keys_resp(keys);
        let decoded = decode_kv_list_keys_resp(&encoded).unwrap();
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[0], b"key1");
        assert_eq!(decoded[1], b"key2");
        assert_eq!(decoded[2], b"key3");
    }

    #[test]
    fn test_kv_write_batch_roundtrip() {
        let ops = vec![
            KvBatchOp::Put {
                key: b"k1".to_vec(),
                value: b"v1".to_vec(),
            },
            KvBatchOp::Delete {
                key: b"k2".to_vec(),
            },
            KvBatchOp::Put {
                key: b"k3".to_vec(),
                value: Vec::new(),
            },
        ];
        let encoded = encode_kv_write_batch_req(b"merkle:t:nodes", &ops);
        let (table, decoded) = decode_kv_write_batch_req(&encoded).unwrap();
        assert_eq!(table, b"merkle:t:nodes");
        assert_eq!(decoded, ops);

        // Mixed-operation encoder and host decoder are independent wire oracles.
        let bounds = KvPutBatchBounds::new(
            MAX_BOUNDED_KV_ITEMS,
            crate::types::KV_MAX_VALUE_SIZE,
            MAX_BOUNDED_KV_BYTES,
        )
        .unwrap();
        assert!(KvPutBatchBounds::new(0, 1, 1).is_none());
        assert!(KvPutBatchBounds::new(1, 0, 1).is_none());
        assert!(KvPutBatchBounds::new(1, 1, 0).is_none());
        let same_as_mixed = |table: &[u8], records: &[(&[u8], &[u8])]| {
            let owned = records
                .iter()
                .map(|(key, value)| KvBatchOp::Put {
                    key: key.to_vec(),
                    value: value.to_vec(),
                })
                .collect::<Vec<_>>();
            let mixed = encode_kv_write_batch_req(table, &owned);
            let borrowed = encode_kv_put_batch_req_borrowed(table, records, bounds).unwrap();
            assert_eq!(borrowed, mixed);
            assert_eq!(decode_kv_write_batch_req(&borrowed), Some((table, owned)));
            assert!(borrowed.len() + REQ_HEADER_SIZE <= crate::queue::MAX_MSG_SIZE as usize);
            borrowed
        };
        // Unsorted duplicate keys retain original put order, including last-write order.
        let ordered: &[(&[u8], &[u8])] = &[(b"z", b"first"), (b"a", b"second"), (b"z", b"last")];
        let wire = same_as_mixed(b"honest.source-cache-v1", ordered);
        for cut in 0..wire.len() {
            assert!(decode_kv_write_batch_req(&wire[..cut]).is_none());
        }
        let table_limit = vec![b't'; u16::MAX as usize];
        let key_limit = vec![b'k'; crate::types::KV_MAX_KEY_SIZE];
        same_as_mixed(&table_limit, &[(key_limit.as_slice(), b"value")]);
        same_as_mixed(
            b"t",
            &[(b"k".as_slice(), b"v".as_slice()); MAX_BOUNDED_KV_ITEMS],
        );
        let individual = vec![1u8; crate::types::KV_MAX_VALUE_SIZE];
        let remaining = vec![2u8; MAX_BOUNDED_KV_BYTES - individual.len()];
        same_as_mixed(
            b"t",
            &[(b"a", individual.as_slice()), (b"b", remaining.as_slice())],
        );
        assert!(encode_kv_put_batch_req_borrowed(
            b"t",
            &[
                (b"a", individual.as_slice()),
                (b"b", remaining.as_slice()),
                (b"c", b"x")
            ],
            bounds
        )
        .is_none());
        let too_large = vec![3u8; crate::types::KV_MAX_VALUE_SIZE + 1];
        assert!(
            encode_kv_put_batch_req_borrowed(b"t", &[(b"k", too_large.as_slice())], bounds)
                .is_none()
        );
        assert!(encode_kv_put_batch_req_borrowed(
            b"t",
            &[(b"k".as_slice(), b"v".as_slice()); MAX_BOUNDED_KV_ITEMS + 1],
            bounds
        )
        .is_none());
        assert!(encode_kv_put_batch_req_borrowed(b"", ordered, bounds).is_none());
        assert!(encode_kv_put_batch_req_borrowed(
            &vec![b't'; u16::MAX as usize + 1],
            ordered,
            bounds
        )
        .is_none());
        assert!(encode_kv_put_batch_req_borrowed(
            b"t",
            &[(
                vec![b'k'; crate::types::KV_MAX_KEY_SIZE + 1].as_slice(),
                b"v"
            )],
            bounds
        )
        .is_none());
        assert!(encode_kv_put_batch_req_borrowed(b"t", &[(b"", b"v")], bounds).is_none());
        assert!(encode_kv_put_batch_req_borrowed(b"t", &[(b"k", b"")], bounds).is_none());
        assert!(encode_kv_put_batch_req_borrowed(b"t", &[], bounds).is_none());
        let tighter = KvPutBatchBounds::new(2, 5, 8).unwrap();
        assert!(encode_kv_put_batch_req_borrowed(b"t", ordered, tighter).is_none());
        assert!(encode_kv_put_batch_req_borrowed(b"t", &[(b"k", b"123456")], tighter).is_none());
        assert!(encode_kv_put_batch_req_borrowed(
            b"t",
            &[(b"a", b"12345"), (b"b", b"1234")],
            tighter
        )
        .is_none());
        let accepted = &[
            (b"a".as_slice(), b"12345".as_slice()),
            (b"b".as_slice(), b"123".as_slice()),
        ];
        assert_eq!(
            encode_kv_put_batch_req_borrowed(b"t", accepted, tighter).unwrap(),
            same_as_mixed(b"t", accepted)
        );
        let intersected = KvPutBatchBounds::new(usize::MAX, usize::MAX, usize::MAX).unwrap();
        assert!(encode_kv_put_batch_req_borrowed(
            b"t",
            &[(b"k", too_large.as_slice())],
            intersected
        )
        .is_none());
        assert!(encode_kv_put_batch_req_borrowed(
            b"t",
            &[(b"k".as_slice(), b"v".as_slice()); MAX_BOUNDED_KV_ITEMS + 1],
            intersected
        )
        .is_none());
        assert!(encode_kv_put_batch_req_borrowed(
            b"t",
            &[
                (b"a", individual.as_slice()),
                (b"b", remaining.as_slice()),
                (b"c", b"x")
            ],
            intersected
        )
        .is_none());
        // The distinct mixed/delete and empty-value API remains supported above;
        // empty mixed-operation batches keep their original wire representation as well.
        assert_eq!(
            decode_kv_write_batch_req(&encode_kv_write_batch_req(b"t", &[])),
            Some((b"t".as_slice(), Vec::new()))
        );
    }

    #[test]
    fn test_kv_write_batch_empty() {
        let encoded = encode_kv_write_batch_req(b"t", &[]);
        let (table, decoded) = decode_kv_write_batch_req(&encoded).unwrap();
        assert_eq!(table, b"t");
        assert!(decoded.is_empty());
    }

    #[test]
    fn test_kv_write_batch_truncated_fails() {
        let ops = vec![KvBatchOp::Put {
            key: b"key".to_vec(),
            value: b"value".to_vec(),
        }];
        let encoded = encode_kv_write_batch_req(b"t", &ops);
        assert!(decode_kv_write_batch_req(&encoded[..encoded.len() - 1]).is_none());
    }

    #[test]
    fn test_kv_multi_get_roundtrip() {
        let keys: &[&[u8]] = &[b"a", b"", b"longer_key"];
        let encoded = encode_kv_multi_get_req(b"tbl", keys);
        let (table, decoded) = decode_kv_multi_get_req(&encoded).unwrap();
        assert_eq!(table, b"tbl");
        assert_eq!(decoded, keys);

        let values = vec![Some(b"v1".to_vec()), None, Some(Vec::new())];
        let encoded = encode_kv_multi_get_resp(&values);
        let decoded = decode_kv_multi_get_resp(&encoded).unwrap();
        assert_eq!(decoded, values);
        assert_eq!(
            decode_kv_multi_get_resp_bounded(&encoded, &[2, 1, 1]),
            Some(values)
        );
        for maxima in [&[][..], &[2, 1][..], &[1, 1, 1][..], &[2, 0, 1][..]] {
            assert!(decode_kv_multi_get_resp_bounded(&encoded, maxima).is_none());
        }
        for length in 0..encoded.len() {
            assert!(decode_kv_multi_get_resp_bounded(&encoded[..length], &[2, 1, 1]).is_none());
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(decode_kv_multi_get_resp_bounded(&trailing, &[2, 1, 1]).is_none());
        let mut substituted = encoded;
        substituted[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_kv_multi_get_resp_bounded(&substituted, &[2, 1, 1]).is_none());
        assert!(!bounded_kv_limits_valid(&[1; MAX_BOUNDED_KV_ITEMS + 1]));
        assert!(!bounded_kv_limits_valid(&[usize::MAX]));
        assert!(!bounded_kv_limits_valid(
            &[crate::types::KV_MAX_VALUE_SIZE; 2]
        ));
        assert!(bounded_kv_limits_valid(&[512 * 1024; 3]));
    }

    #[test]
    fn test_kv_scan_roundtrip() {
        let encoded = encode_kv_scan_req(b"tbl", b"start", b"end", 42);
        let (table, start, end, limit) = decode_kv_scan_req(&encoded).unwrap();
        assert_eq!(table, b"tbl");
        assert_eq!(start, b"start");
        assert_eq!(end, b"end");
        assert_eq!(limit, 42);

        // Unbounded end encodes as empty.
        let encoded = encode_kv_scan_req(b"tbl", b"", b"", 0);
        let (_, start, end, limit) = decode_kv_scan_req(&encoded).unwrap();
        assert!(start.is_empty() && end.is_empty());
        assert_eq!(limit, 0);

        let entries = vec![
            (b"k1".to_vec(), b"v1".to_vec()),
            (b"k2".to_vec(), Vec::new()),
        ];
        let encoded = encode_kv_scan_resp(&entries);
        let decoded = decode_kv_scan_resp(&encoded).unwrap();
        assert_eq!(decoded, entries);
        assert_eq!(
            encoded,
            [
                2, 0, 0, 0, 2, 0, 0, 0, b'k', b'1', 2, 0, 0, 0, b'v', b'1', 2, 0, 0, 0, b'k', b'2',
                0, 0, 0, 0,
            ]
        );
        for (items, key_bytes, value_bytes) in [(0, 0, 0), (1, 0, 0), (3, 5, 11)] {
            let page = vec![(vec![b'k'; key_bytes], vec![b'v'; value_bytes]); items];
            assert_eq!(
                key_value_scan_payload_bytes(items, key_bytes, value_bytes),
                Some(encode_kv_scan_resp(&page).len())
            );
        }

        let message_bytes = crate::queue::max_message_bytes(crate::queue::DEFAULT_QUEUE_CAPACITY);
        let fixed_bytes = RESP_HEADER_SIZE + key_value_scan_payload_bytes(1, 1, 0).unwrap();
        let maximum = message_bytes - fixed_bytes;
        for (value_bytes, fits) in [(maximum - 1, true), (maximum, true), (maximum + 1, false)] {
            let payload = key_value_scan_payload_bytes(1, 1, value_bytes).unwrap();
            assert_eq!(
                framed_payload_len_valid(payload, RESP_HEADER_SIZE, message_bytes),
                fits
            );
        }
        assert_eq!(key_value_scan_payload_bytes(2, usize::MAX, 1), None);
        assert_eq!(key_value_scan_payload_bytes(usize::MAX, 1, 1), None);
    }

    #[test]
    fn test_kv_list_keys_resp_empty() {
        let keys: &[&[u8]] = &[];
        let encoded = encode_kv_list_keys_resp(keys);
        let decoded = decode_kv_list_keys_resp(&encoded).unwrap();
        assert!(decoded.is_empty());
    }

    #[test]
    fn test_accept_resp() {
        let encoded = encode_net_tcp_accept_resp(42, "192.168.1.1:5000");
        let (fd, addr) = decode_net_tcp_accept_resp(&encoded).unwrap();
        assert_eq!(fd, 42);
        assert_eq!(addr, "192.168.1.1:5000");
    }

    #[test]
    fn test_accept_resp_ipv6() {
        let encoded = encode_net_tcp_accept_resp(100, "[::1]:443");
        let (fd, addr) = decode_net_tcp_accept_resp(&encoded).unwrap();
        assert_eq!(fd, 100);
        assert_eq!(addr, "[::1]:443");
    }

    #[test]
    fn test_connect_req_roundtrip() {
        let encoded = encode_net_tcp_connect_req("api.example.com", 443);
        let (host, port) = decode_net_tcp_connect_req(&encoded).unwrap();
        assert_eq!(host, "api.example.com");
        assert_eq!(port, 443);
    }

    #[test]
    fn test_send_req_roundtrip() {
        let data = b"HTTP/1.1 200 OK\r\n\r\n";
        let encoded = encode_net_send_req(10, data);
        let (fd, d) = decode_net_send_req(&encoded).unwrap();
        assert_eq!(fd, 10);
        assert_eq!(d, data);
    }

    #[test]
    fn test_recv_req_roundtrip() {
        let encoded = encode_net_recv_req(10, 16384);
        let (fd, max) = decode_net_recv_req(&encoded).unwrap();
        assert_eq!(fd, 10);
        assert_eq!(max, 16384);
    }

    #[test]
    fn test_close_req_roundtrip() {
        let encoded = encode_net_close_req(7);
        let fd = decode_net_close_req(&encoded).unwrap();
        assert_eq!(fd, 7);
    }

    #[test]
    fn test_i32_roundtrip() {
        assert_eq!(decode_i32(&encode_i32(0)).unwrap(), 0);
        assert_eq!(decode_i32(&encode_i32(-1)).unwrap(), -1);
        assert_eq!(decode_i32(&encode_i32(12345)).unwrap(), 12345);
    }

    #[test]
    fn test_u64_roundtrip() {
        assert_eq!(decode_u64(&encode_u64(0)).unwrap(), 0);
        assert_eq!(decode_u64(&encode_u64(u64::MAX)).unwrap(), u64::MAX);
        assert_eq!(decode_u64(&encode_u64(1709123456)).unwrap(), 1709123456);
    }

    #[test]
    fn test_log_req_roundtrip() {
        let encoded = encode_log_req(2, "Hello from enclave");
        let (level, msg) = decode_log_req(&encoded).unwrap();
        assert_eq!(level, 2);
        assert_eq!(msg, "Hello from enclave");
    }

    #[test]
    fn test_log_req_empty_message() {
        let encoded = encode_log_req(0, "");
        let (level, msg) = decode_log_req(&encoded).unwrap();
        assert_eq!(level, 0);
        assert_eq!(msg, "");
    }

    #[test]
    fn test_log_req_unicode() {
        let encoded = encode_log_req(3, "Ünïcödë 日本語 🔒");
        let (level, msg) = decode_log_req(&encoded).unwrap();
        assert_eq!(level, 3);
        assert_eq!(msg, "Ünïcödë 日本語 🔒");
    }

    // ==============================================================
    //  Request → SPSC → Response full roundtrip
    // ==============================================================

    #[test]
    fn test_rpc_over_spsc_roundtrip() {
        client_tests::check_synchronous_ownership();
        use crate::queue::{SpscConsumer, SpscProducer, SpscQueueHeader};

        fn alloc(cap: u64) -> (SpscProducer, SpscConsumer) {
            let header = Box::into_raw(Box::new(SpscQueueHeader::new(cap)));
            let buffer = vec![0u8; cap as usize];
            let buf_ptr = Box::into_raw(buffer.into_boxed_slice()) as *mut u8;
            unsafe {
                let p = SpscProducer::from_raw(header, buf_ptr);
                let c = SpscConsumer::from_raw(header, buf_ptr);
                (p, c)
            }
        }

        // Simulate enclave→host request and host→enclave response via queues
        let (enc_tx, host_rx) = alloc(8192);
        let (host_tx, enc_rx) = alloc(8192);

        // Enclave: send NetTcpListen request
        let req_id = 1u64;
        let payload = encode_net_tcp_listen_req(443, 128);
        let msg = encode_request(req_id, RpcMethod::NetTcpListen, &payload);
        enc_tx
            .send_bounded(&msg)
            .expect("fixture response fits queue");

        // Host: read, decode, respond
        let raw = host_rx.recv();
        let (rid, method, p) = decode_request(&raw).unwrap();
        assert_eq!(rid, req_id);
        assert_eq!(method, RpcMethod::NetTcpListen);
        let (port, backlog) = decode_net_tcp_listen_req(p).unwrap();
        assert_eq!(port, 443);
        assert_eq!(backlog, 128);

        // Host responds with fd=100
        let resp = encode_response(rid, 0, &encode_fd(100));
        host_tx
            .send_bounded(&resp)
            .expect("fixture response fits queue");

        // Enclave: read response
        let resp_raw = enc_rx.recv();
        let (resp_id, status, resp_payload) = decode_response(&resp_raw).unwrap();
        assert_eq!(resp_id, req_id);
        assert_eq!(status, 0);
        assert_eq!(decode_fd(resp_payload).unwrap(), 100);
    }

    #[test]
    fn test_rpc_method_from_u16_exhaustive() {
        // All valid method IDs
        assert_eq!(RpcMethod::from_u16(0x0100), Some(RpcMethod::NetTcpListen));
        assert_eq!(RpcMethod::from_u16(0x0101), Some(RpcMethod::NetTcpAccept));
        assert_eq!(RpcMethod::from_u16(0x0102), Some(RpcMethod::NetTcpConnect));
        assert_eq!(RpcMethod::from_u16(0x0103), Some(RpcMethod::NetSend));
        assert_eq!(RpcMethod::from_u16(0x0104), Some(RpcMethod::NetRecv));
        assert_eq!(RpcMethod::from_u16(0x0105), Some(RpcMethod::NetClose));
        assert_eq!(RpcMethod::from_u16(0x0200), Some(RpcMethod::KvPut));
        assert_eq!(RpcMethod::from_u16(0x0201), Some(RpcMethod::KvGet));
        assert_eq!(RpcMethod::from_u16(0x0202), Some(RpcMethod::KvDelete));
        assert_eq!(RpcMethod::from_u16(0x0203), Some(RpcMethod::KvListKeys));
        assert_eq!(RpcMethod::from_u16(0x0204), Some(RpcMethod::KvWriteBatch));
        assert_eq!(RpcMethod::from_u16(0x0205), Some(RpcMethod::KvMultiGet));
        assert_eq!(RpcMethod::from_u16(0x0206), Some(RpcMethod::KvScan));
        assert_eq!(RpcMethod::from_u16(0x0207), Some(RpcMethod::KvPutDurable));
        assert_eq!(RpcMethod::from_u16(0x0240), None);
        let mut retired = encode_request(11, RpcMethod::KvPutDurable, &[]);
        retired[8..10].copy_from_slice(&0x0240_u16.to_le_bytes());
        assert!(decode_request(&retired).is_none());
        let identity = honest_identity(RpcRole::Control, RpcMethod::KvPutDurable);
        let mut framed = encode_honest_request(identity, &[]).unwrap();
        framed[32..34].copy_from_slice(&0x0240_u16.to_le_bytes());
        assert!(decode_honest_request(&framed).is_err());
        assert_eq!(RpcMethod::from_u16(0x0300), Some(RpcMethod::GetCurrentTime));
        assert_eq!(RpcMethod::from_u16(0x0301), Some(RpcMethod::Log));
        assert_eq!(
            RpcMethod::from_u16(0x0400),
            Some(RpcMethod::QeGetTargetInfo)
        );
        assert_eq!(RpcMethod::from_u16(0x0401), Some(RpcMethod::QeGetQuote));
        assert_eq!(RpcMethod::from_u16(0xFF00), Some(RpcMethod::Shutdown));

        // Invalid IDs
        assert_eq!(RpcMethod::from_u16(0x0000), None);
        assert_eq!(RpcMethod::from_u16(0x0106), None);
        assert_eq!(RpcMethod::from_u16(0x0208), Some(RpcMethod::WorkerStorage));
        assert_eq!(RpcMethod::from_u16(0x0209), None);
        assert_eq!(RpcMethod::from_u16(0xFFFF), None);
    }
}
